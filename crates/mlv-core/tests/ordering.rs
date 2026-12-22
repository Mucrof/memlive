//! Property tests of the model.
//!
//! Histories come from a small simulation of a program whose threads call
//! mmap, munmap, mprotect, mremap, malloc, free and realloc at the same
//! time. Each call has an entry, one or two effects (the moment the kernel
//! or the allocator changes memory) and a return, at distinct moments, so
//! that the calls of different threads interleave as they do in a real
//! program: a thread can be given an address that another thread released
//! inside a call that has not returned yet. The events are stamped as the
//! collectors stamp them: a removal at the entry of its call, a creation at its
//! return, a realloc or mremap with both.
//!
//! In the histories of whole programs, malloc also gives blocks mappings of
//! their own, by the mmap, munmap and mremap it calls. Calls to malloc and
//! realloc fail. The program maps memory over what it had mapped, has a pool cut
//! from the blocks of another, and executes other programs. Meanwhile somebody
//! reads /proc, one mapping after another, and the reconciler compares each
//! reading with the model. In half of these histories eBPF tells every system
//! call. In the others the preload agent tells the program's own, and those that
//! malloc makes show in /proc alone.
//!
//! # The properties
//!
//! - Fed in timestamp order, the model ends in the simulation's true state: the
//!   same mappings, live blocks and pools, the same counts of allocations,
//!   frees, temporary blocks and lifetimes, per site and per thread, with
//!   nothing counted as lost.
//! - Delivered through the sequencer as collectors deliver it, each event a
//!   little late and some so late that they arrive after newer events were
//!   released (stragglers), it ends in the same state.
//! - After every event, whatever the order, the model is consistent: no two
//!   mappings or blocks overlap, its totals add up, and so do the sums the
//!   heap keeps per group of pages.
//! - A forked child's model goes on from its parent's to the child's true
//!   state.
//!
//! `PROPTEST_CASES` sets how many histories are tried (default 1000).

use std::collections::BTreeMap;

use mlv_core::event::{PendingCall, PendingChange, VmaSnapshot};
use mlv_core::heap::{Allocation, Lifetimes, NO_STACK, Tally, ThreadHeap};
use mlv_core::reconcile::Reconciler;
use mlv_core::sequencer::Sequencer;
use mlv_core::vma::classify;
use mlv_core::{Body, Event, Model, Perms, Source, Vma};
use proptest::prelude::*;

const STEP_NS: u64 = 1_000;
/// The sequencer's window, in steps of the simulation: an event delayed by
/// less than this is always put back in order.
const WINDOW_NS: u64 = 20 * STEP_NS;
const PAGE: u64 = 4096;
const MAP_BASE: u64 = 0x1000_0000;
const MAP_PAGES: usize = 40;
const HEAP_BASE: u64 = 0x5000_0000;
const HEAP_LEN: u64 = 3 * PAGE;
const THREADS: u32 = 4;
const PERMS: [&str; 3] = ["rw-p", "r--p", "---p"];
/// The program's pools: the second is cut from the blocks of the first.
const POOLS: [&str; 2] = ["chunks", "particles"];
/// The process that a fork makes, whose threads are numbered from it.
const CHILD: u32 = 100;

fn perms(i: usize) -> Perms {
    Perms::parse(PERMS[i]).expect("valid permissions")
}

fn page_addr(i: usize) -> u64 {
    MAP_BASE + i as u64 * PAGE
}

fn mapping(start: u64, end: u64, perms: Perms) -> Vma {
    Vma { start, end, perms, offset: 0, dev: (0, 0), inode: 0, name: None, kind: classify(perms, 0, None) }
}

/// The memory malloc gives its smaller blocks from.
fn arena() -> Vma {
    mapping(HEAP_BASE, HEAP_BASE + HEAP_LEN, perms(0))
}

/// A page of the simulated address space. `published` once the call that
/// mapped it has returned: before that, no other thread knows its address.
/// `locked` while a call that changes it (munmap, mprotect, mremap) is in
/// flight, so that two such calls never work on the same page at once. A page
/// of malloc's own is always locked: the program changes none.
#[derive(Clone, Copy, Debug)]
struct Page {
    perms: usize,
    published: bool,
    locked: bool,
}

#[derive(Clone, Copy, Debug, Default)]
struct Block {
    size: u64,
    tid: u32,
    stack: u32,
    born: u64,
    published: bool,
    locked: bool,
    /// The first page and the pages of the mapping it has to itself.
    own: Option<(usize, usize)>,
}

#[derive(Clone, Debug)]
enum Op {
    Mmap {
        pages: usize,
        perms: usize,
        at: Option<usize>,
    },
    /// An mmap over what is mapped there (`MAP_FIXED`).
    Replace {
        start: usize,
        len: usize,
        perms: usize,
    },
    Munmap {
        start: usize,
        len: usize,
    },
    Mprotect {
        start: usize,
        len: usize,
        perms: usize,
    },
    /// `to` is where the mapping is after the effect.
    Mremap {
        start: usize,
        len: usize,
        new_len: usize,
        to: Option<usize>,
    },
    Malloc {
        size: u64,
        stack: u32,
        at: Option<u64>,
    },
    Free {
        addr: u64,
        block: Option<Block>,
    },
    /// `new` is the new block's address after the first effect; the second
    /// effect releases the old block, when the new one is elsewhere.
    Realloc {
        old: u64,
        old_block: Block,
        size: u64,
        stack: u32,
        new: Option<u64>,
    },
    /// A malloc that maps `pages` for the block, a realloc that has the
    /// mapping of such a block moved or resized, and a free that unmaps it.
    /// `inner` is when the thread entered the system call.
    OwnMalloc {
        size: u64,
        stack: u32,
        pages: usize,
        inner: u64,
        at: Option<usize>,
    },
    OwnRealloc {
        old: u64,
        old_block: Block,
        size: u64,
        stack: u32,
        pages: usize,
        inner: u64,
        to: Option<usize>,
    },
    OwnFree {
        addr: u64,
        block: Block,
        inner: u64,
    },
}

impl Op {
    /// How many effects the call has, one after the other.
    fn effects(&self) -> u8 {
        match self {
            Op::Realloc { .. } => 2,
            // The system call is entered, does its work, and returns.
            Op::OwnMalloc { .. } | Op::OwnRealloc { .. } | Op::OwnFree { .. } => 3,
            _ => 1,
        }
    }

    /// The size and the call stack of a block asked for.
    fn asks(&self) -> Option<(u64, u32)> {
        match *self {
            Op::Malloc { size, stack, .. }
            | Op::Realloc { size, stack, .. }
            | Op::OwnMalloc { size, stack, .. }
            | Op::OwnRealloc { size, stack, .. } => Some((size, stack)),
            _ => None,
        }
    }
}

#[derive(Clone)]
struct Call {
    op: Op,
    entry: u64,
    effects_done: u8,
}

/// What the model should count, computed the way the model documents its
/// counting: every allocation once for its call stack and thread, every
/// free once for the stack and thread of the block it frees.
#[derive(Clone, Default)]
struct Expected {
    total: Tally,
    sites: BTreeMap<u32, Tally>,
    threads: BTreeMap<u32, ThreadHeap>,
    lifetimes: BTreeMap<u32, Lifetimes>,
    pools: BTreeMap<&'static str, Tally>,
    /// The block each thread allocated last.
    last: BTreeMap<u32, u64>,
    /// The bytes live, those of a block that is being freed not counted, and
    /// the most of them at once: the peak is no lower.
    live: u64,
    least_peak: u64,
    /// The same with those of a block being freed counted: it is no higher.
    most_peak: u64,
}

fn count_alloc(t: &mut Tally, size: u64) {
    t.live_bytes += size;
    t.live_count += 1;
    t.allocs += 1;
    t.allocated_bytes += size;
}

fn count_free(t: &mut Tally, size: u64) {
    t.live_bytes -= size;
    t.live_count -= 1;
    t.frees += 1;
}

impl Expected {
    fn alloc(&mut self, addr: u64, size: u64, tid: u32, stack: u32) {
        let thread = &mut self.threads.entry(tid).or_default().tally;
        for t in [&mut self.total, self.sites.entry(stack).or_default(), thread] {
            count_alloc(t, size);
        }
        self.last.insert(tid, addr);
        self.live += size;
        self.least_peak = self.least_peak.max(self.live);
        self.most_peak = self.most_peak.max(self.total.live_bytes);
    }

    /// The thread `freer` freed `b`, which was at `addr`, in a call entered at
    /// `at`.
    fn free(&mut self, addr: u64, b: &Block, freer: u32, at: u64) {
        let thread = &mut self.threads.entry(b.tid).or_default().tally;
        for t in [&mut self.total, self.sites.entry(b.stack).or_default(), thread] {
            count_free(t, b.size);
        }
        if b.tid != freer {
            self.threads.entry(b.tid).or_default().freed_by_others += 1;
        }
        self.threads.entry(freer).or_default().frees_done += 1;
        let life = self.lifetimes.entry(b.stack).or_default();
        life.buckets[Lifetimes::bucket(at - b.born)] += 1;
        if b.tid == freer && self.last.get(&freer) == Some(&addr) {
            self.last.remove(&freer);
            life.temporary += 1;
        }
    }
}

/// The reading of /proc under way: a mapping after another, as the kernel gives
/// them out.
#[derive(Clone)]
struct Reading {
    started_ns: u64,
    /// The page the rest begins at.
    at: usize,
    vmas: Vec<Vma>,
    calls: Vec<PendingCall>,
    /// The program executed another meanwhile: its memory is gone.
    over: bool,
}

/// What a history is made of.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Of {
    /// The calls of the program alone.
    Calls,
    /// All that a program does, whose system calls eBPF tells, those of malloc
    /// among them.
    WholeTraced,
    /// The same with the preload agent, which tells the program's own.
    WholeWithAgent,
}

#[derive(Clone)]
struct Sim {
    of: Of,
    /// The threads are numbered from here.
    first_tid: u32,
    now: u64,
    pages: Vec<Option<Page>>,
    blocks: BTreeMap<u64, Block>,
    /// The size of each block of the pools, by its pool and its address.
    pool_blocks: BTreeMap<(usize, u64), u64>,
    calls: Vec<Option<Call>>,
    reading: Option<Reading>,
    events: Vec<Event>,
    /// When each event was written, by its time (every event has a time of
    /// its own): when its call returned, after the time for a removal,
    /// which is stamped at its call's entry.
    written: BTreeMap<u64, u64>,
    expected: Expected,
    /// Rotates where free memory is looked for first.
    cursor: u64,
}

impl Sim {
    fn new(of: Of) -> Sim {
        let mut sim = Sim {
            of,
            first_tid: 1,
            now: 0,
            pages: vec![None; MAP_PAGES],
            blocks: BTreeMap::new(),
            pool_blocks: BTreeMap::new(),
            calls: (0..THREADS).map(|_| None).collect(),
            reading: None,
            events: Vec::new(),
            written: BTreeMap::new(),
            expected: Expected::default(),
            cursor: 0,
        };
        // Tracing starts with the program, and the allocator's arena is
        // mapped before anything else happens.
        sim.emit(STEP_NS, 1, Body::HeapTraced { from_start: true });
        sim.emit(2 * STEP_NS, 1, Body::map(arena()));
        sim.now = 10 * STEP_NS;
        sim
    }

    fn emit(&mut self, ts: u64, tid: u32, body: Body) {
        let src = match body {
            Body::VmaSync(_) => Source::ProcPoll,
            _ if self.of == Of::WholeWithAgent => Source::Agent,
            _ => Source::Ebpf,
        };
        self.events.push(Event { ts_ns: ts, tid, src, body });
        self.written.insert(ts, self.now.max(ts));
    }

    /// A system call of malloc's own.
    fn emit_inner(&mut self, ts: u64, tid: u32, body: Body) {
        if self.of != Of::WholeWithAgent {
            self.emit(ts, tid, body);
        }
    }

    fn vma(&self, start: usize, len: usize, p: usize) -> Vma {
        mapping(page_addr(start), page_addr(start + len), perms(p))
    }

    /// One step: the thread `choice.0` starts a call if it has none in
    /// flight, otherwise its call takes its next effect or returns. In a whole
    /// program's history, who reads /proc takes turns with the threads.
    fn step(&mut self, choice: (u8, u8, u16, u16)) {
        self.now += STEP_NS;
        let slot = choice.0 as u32 % if self.of == Of::Calls { THREADS } else { THREADS + 1 };
        if slot == THREADS {
            return self.read_proc();
        }
        let tid = self.first_tid + slot;
        let slot = slot as usize;
        self.calls[slot] = match self.calls[slot].take() {
            Some(call) => self.advance(tid, call),
            None => self.begin(tid, choice.1, choice.2, choice.3),
        };
    }

    /// Runs every call in flight to its end, and the reading of /proc.
    fn finish(&mut self) {
        for slot in 0..THREADS as usize {
            while let Some(call) = self.calls[slot].take() {
                self.now += STEP_NS;
                self.calls[slot] = self.advance(self.first_tid + slot as u32, call);
            }
        }
        while self.reading.is_some() {
            self.now += STEP_NS;
            self.read_proc();
        }
    }

    /// The mappings from page `at` on: the next one, and the page after it.
    /// Neighbours that are alike are one, as the kernel joins them.
    fn next_mapping(&self, at: usize) -> Option<(Vma, usize)> {
        let start = (at..MAP_PAGES).find(|&i| self.pages[i].is_some())?;
        let p = self.pages[start]?.perms;
        let end = (start..MAP_PAGES).find(|&i| self.pages[i].is_none_or(|page| page.perms != p)).unwrap_or(MAP_PAGES);
        Some((self.vma(start, end - start, p), end))
    }

    /// What /proc shows of the program at this moment.
    fn mappings(&self) -> Vec<Vma> {
        let mut at = 0;
        let mut out: Vec<Vma> = std::iter::from_fn(|| {
            let (vma, end) = self.next_mapping(at)?;
            at = end;
            Some(vma)
        })
        .collect();
        out.push(arena());
        out
    }

    /// Begins to read /proc, or goes on: up to three mappings a step.
    fn read_proc(&mut self) {
        let calls = self.system_calls();
        let Some(mut r) = self.reading.take() else {
            self.reading = Some(Reading { started_ns: self.now, at: 0, vmas: Vec::new(), calls, over: false });
            return;
        };
        for _ in 0..3 {
            if let Some((vma, end)) = self.next_mapping(r.at).filter(|_| !r.over) {
                r.vmas.push(vma);
                r.at = end;
                continue;
            }
            r.vmas.extend((!r.over).then(arena));
            let new: Vec<PendingCall> = calls.iter().filter(|c| !r.calls.contains(c)).copied().collect();
            r.calls.extend(new);
            let read = VmaSnapshot { vmas: r.vmas, started_ns: r.started_ns, calls: r.calls };
            return self.emit(self.now, 0, Body::VmaSync(Box::new(read)));
        }
        self.reading = Some(r);
    }

    /// The system calls in flight, which eBPF tells to who reads /proc.
    fn system_calls(&self) -> Vec<PendingCall> {
        let within = |start: usize, len: usize| PendingChange::Within(page_addr(start), page_addr(start + len));
        let somewhere = |len: usize| PendingChange::Somewhere(len as u64 * PAGE);
        let moves = |start, len, new_len| {
            let mut changes = vec![within(start, len)];
            changes.extend((new_len > len).then(|| somewhere(new_len)));
            changes
        };
        if self.of != Of::WholeTraced {
            return Vec::new();
        }
        let mut out = Vec::new();
        for (slot, call) in self.calls.iter().enumerate() {
            let Some(Call { op, entry, effects_done }) = call else { continue };
            // Of malloc's own, between its entry and its return.
            let inside = (1..3).contains(effects_done);
            let (entry_ns, changes) = match *op {
                Op::Mmap { pages, .. } => (*entry, vec![somewhere(pages)]),
                Op::Replace { start, len, .. } | Op::Munmap { start, len } | Op::Mprotect { start, len, .. } => {
                    (*entry, vec![within(start, len)])
                }
                Op::Mremap { start, len, new_len, .. } => (*entry, moves(start, len, new_len)),
                Op::OwnMalloc { pages, inner, .. } if inside => (inner, vec![somewhere(pages)]),
                Op::OwnRealloc { old_block: Block { own: Some((start, len)), .. }, pages, inner, .. } if inside => {
                    (inner, moves(start, len, pages))
                }
                Op::OwnFree { block: Block { own: Some((start, len)), .. }, inner, .. } if inside => {
                    (inner, vec![within(start, len)])
                }
                _ => continue,
            };
            let tid = self.first_tid + slot as u32;
            out.extend(changes.into_iter().map(|change| PendingCall { tid, entry_ns, change }));
        }
        out
    }

    /// The thread `tid` executes another program: the memory of this one is
    /// gone, and its calls in flight never return.
    fn exec(&mut self, tid: u32) {
        self.pages.fill(None);
        self.blocks.clear();
        self.pool_blocks.clear();
        self.calls.fill(None);
        self.expected = Expected::default();
        if let Some(r) = &mut self.reading {
            r.over = true;
        }
        self.emit_inner(self.now, tid, Body::unmap(0, u64::MAX));
        self.emit(self.now + 1, tid, Body::Exec { name: "next".into() });
        self.emit(self.now + 2, tid, Body::HeapTraced { from_start: true });
        self.emit_inner(self.now + 3, tid, Body::map(arena()));
    }

    /// The program forks, with no call in flight: what goes on is the child, in
    /// a copy of its memory.
    fn fork(&mut self) {
        self.first_tid = CHILD;
        let e = &mut self.expected;
        (e.least_peak, e.most_peak) = (e.live, e.live);
    }

    /// The blocks of the pools in these pages are gone with them.
    fn drop_pool_blocks(&mut self, start: usize, len: usize) {
        let (from, to) = (page_addr(start), page_addr(start + len));
        let expected = &mut self.expected;
        self.pool_blocks.retain(|&(pool, addr), &mut size| {
            let gone = addr < to && addr + size > from;
            if gone {
                count_free(expected.pools.entry(POOLS[pool]).or_default(), size);
            }
            !gone
        });
    }

    /// The program takes `size` bytes at `addr` from one of its pools, unless a
    /// block of that pool is there.
    fn pool_alloc(&mut self, tid: u32, pool: usize, addr: u64, size: u64) {
        if self.pool_blocks.iter().any(|(&(p, a), &s)| p == pool && a < addr + size && a + s > addr) {
            return;
        }
        self.pool_blocks.insert((pool, addr), size);
        count_alloc(self.expected.pools.entry(POOLS[pool]).or_default(), size);
        self.emit(self.now, tid, Body::PoolAlloc { pool: POOLS[pool].into(), addr, size, stack: 1 });
    }

    /// Moves or resizes the mapping of `old` pages at `s`. Its new pages are as
    /// `page`. Returns where it is then, or None if there is no room.
    fn move_pages(&mut self, s: usize, old: usize, new: usize, page: Page) -> Option<usize> {
        if new == old {
            return Some(s);
        }
        if new < old {
            self.pages[s + new..s + old].fill(None);
            self.drop_pool_blocks(s + new, old - new);
            return Some(s);
        }
        if s + new <= MAP_PAGES && self.pages[s + old..s + new].iter().all(Option::is_none) {
            self.pages[s + old..s + new].fill(Some(page));
            return Some(s);
        }
        let d = self.free_run(new)?;
        self.pages[s..s + old].fill(None);
        self.pages[d..d + new].fill(Some(page));
        self.drop_pool_blocks(s, old);
        Some(d)
    }

    /// A run of published mapped pages that no call is changing, starting
    /// at the `pick`-th such page, of at most `max` pages, all with the same
    /// permissions if `same_perms`.
    fn pick_run(&self, pick: u16, max: u16, same_perms: bool) -> Option<(usize, usize)> {
        let free = |p: &Option<Page>| p.is_some_and(|p| p.published && !p.locked);
        let starts: Vec<usize> = (0..MAP_PAGES).filter(|&i| free(&self.pages[i])).collect();
        let start = *starts.get(pick as usize % starts.len().max(1))?;
        let first = self.pages[start].expect("picked").perms;
        let run = (start..MAP_PAGES)
            .take_while(|&i| free(&self.pages[i]) && (!same_perms || self.pages[i].expect("free").perms == first))
            .count();
        Some((start, 1 + max as usize % run))
    }

    fn lock_pages(&mut self, start: usize, len: usize, locked: bool) {
        for p in self.pages[start..start + len].iter_mut().flatten() {
            p.locked = locked;
        }
    }

    /// `len` unmapped pages in a row, searched from a rotating place.
    fn free_run(&mut self, len: usize) -> Option<usize> {
        self.cursor += 7;
        (0..MAP_PAGES)
            .map(|k| (self.cursor as usize + k) % MAP_PAGES)
            .find(|&s| s + len <= MAP_PAGES && self.pages[s..s + len].iter().all(Option::is_none))
    }

    /// A 16-byte aligned place for `size` bytes in the arena, overlapping
    /// no block, searched from a rotating place.
    fn free_spot(&mut self, size: u64) -> Option<u64> {
        let slots = HEAP_LEN / 16;
        for k in 0..16 {
            self.cursor = self.cursor.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407 + k);
            let addr = HEAP_BASE + 16 * ((self.cursor >> 33) % slots);
            let end = addr + size.max(1);
            if end > HEAP_BASE + HEAP_LEN {
                continue;
            }
            let before = self.blocks.range(..end).next_back();
            if before.is_none_or(|(&a, b)| a + b.size.max(1) <= addr) {
                return Some(addr);
            }
        }
        None
    }

    /// One of the blocks that no call is changing, or with `own` one of those
    /// with a mapping of their own.
    fn pick_block(&self, pick: u16, own: bool) -> Option<(u64, Block)> {
        let ready = |b: &Block| b.published && !b.locked && (!own || b.own.is_some());
        let ready: Vec<(u64, Block)> = self.blocks.iter().filter(|(_, b)| ready(b)).map(|(a, b)| (*a, *b)).collect();
        ready.get(pick as usize % ready.len().max(1)).copied()
    }

    fn begin(&mut self, tid: u32, kind: u8, a: u16, b: u16) -> Option<Call> {
        let whole = self.of != Of::Calls;
        let kind = kind % if whole { 19 } else { 11 };
        let op = match kind {
            0 | 1 => Op::Mmap { pages: 1 + a as usize % 4, perms: b as usize % 3, at: None },
            2 => {
                let (start, len) = self.pick_run(a, b, false)?;
                self.lock_pages(start, len, true);
                Op::Munmap { start, len }
            }
            3 => {
                let (start, len) = self.pick_run(a, b, false)?;
                self.lock_pages(start, len, true);
                Op::Mprotect { start, len, perms: (b / 7) as usize % 3 }
            }
            4 => {
                let (start, len) = self.pick_run(a, b, true)?;
                self.lock_pages(start, len, true);
                Op::Mremap { start, len, new_len: 1 + (b / 5) as usize % 4, to: None }
            }
            5..=7 => {
                let size = if b.is_multiple_of(16) { 16 * (1 + a as u64 % 400) } else { 16 * (1 + a as u64 % 32) };
                // Of any size, down to none.
                let size = if whole { size - (b / 48) as u64 % 17 } else { size };
                Op::Malloc { size, stack: 1 + (b / 16) as u32 % 3, at: None }
            }
            8 | 9 => {
                let (addr, block) = self.pick_block(a, false)?;
                self.blocks.get_mut(&addr).expect("picked").locked = true;
                self.expected.live -= block.size;
                match block.own {
                    Some(_) => Op::OwnFree { addr, block, inner: 0 },
                    None => Op::Free { addr, block: None },
                }
            }
            10 | 17 => {
                let (old, old_block) = self.pick_block(a, kind == 17)?;
                self.blocks.get_mut(&old).expect("picked").locked = true;
                self.expected.live -= old_block.size;
                let (size, stack) = (16 * (1 + b as u64 % 48), 1 + (b / 48) as u32 % 3);
                if old_block.own.is_some() {
                    let pages = 1 + b as usize % 3;
                    let size = pages as u64 * PAGE - size;
                    Op::OwnRealloc { old, old_block, size, stack, pages, inner: 0, to: None }
                } else {
                    Op::Realloc { old, old_block, size, stack, new: None }
                }
            }
            11 | 12 => {
                let pages = 1 + a as usize % 3;
                let size = pages as u64 * PAGE - 16 * (1 + b as u64 % 200);
                Op::OwnMalloc { size, stack: 1 + (b / 200) as u32 % 3, pages, inner: 0, at: None }
            }
            13 => {
                let (start, len) = self.pick_run(a, b, false)?;
                self.lock_pages(start, len, true);
                Op::Replace { start, len, perms: (b / 7) as usize % 3 }
            }
            14 => {
                let (start, len) = self.pick_run(a, b, false)?;
                let size = 64 * (1 + b as u64 % 80);
                let addr = page_addr(start) + 64 * (a as u64 / 64 % 32);
                if addr + size <= page_addr(start + len) {
                    self.pool_alloc(tid, 0, addr, size);
                }
                return None;
            }
            15 => {
                // Of memory that no call is changing.
                let usable = |&(addr, size): &(u64, u64)| {
                    let page = |at: u64| ((at - MAP_BASE) / PAGE) as usize;
                    self.pages[page(addr)..=page(addr + size - 1)]
                        .iter()
                        .all(|p| p.is_some_and(|p| p.published && !p.locked))
                };
                let chunks = self.pool_blocks.range(..(1, 0)).map(|(&(_, a), &s)| (a, s));
                let chunks: Vec<(u64, u64)> = chunks.filter(usable).collect();
                let &(chunk, len) = chunks.get(a as usize % chunks.len().max(1))?;
                let size = 16 * (1 + b as u64 % 4);
                self.pool_alloc(tid, 1, chunk + 16 * (b as u64 / 4 % (len / 16 - 3)), size);
                return None;
            }
            16 => {
                let blocks: Vec<(usize, u64)> = self.pool_blocks.keys().copied().collect();
                let &(pool, addr) = blocks.get(a as usize % blocks.len().max(1))?;
                let size = self.pool_blocks.remove(&(pool, addr)).expect("picked");
                count_free(self.expected.pools.entry(POOLS[pool]).or_default(), size);
                self.emit(self.now, tid, Body::PoolFree { pool: POOLS[pool].into(), addr });
                return None;
            }
            _ => {
                if b.is_multiple_of(4) {
                    self.exec(tid);
                }
                return None;
            }
        };
        Some(Call { op, entry: self.now, effects_done: 0 })
    }

    /// The call's next effect, or its return. Returns the call while it is
    /// still in flight. A call that fails changes nothing and reports
    /// nothing, as failed calls are not recorded, but for a malloc or a realloc:
    /// in a whole program's history it is told as one that gave no block.
    fn advance(&mut self, tid: u32, mut call: Call) -> Option<Call> {
        if call.effects_done < call.op.effects() {
            call.effects_done += 1;
            if self.effect(tid, &mut call.op, call.effects_done) {
                return Some(call);
            }
            if let Op::Realloc { old_block, .. } | Op::OwnRealloc { old_block, .. } = &call.op {
                self.expected.live += old_block.size;
            }
            if let Some((size, stack)) = call.op.asks().filter(|_| self.of != Of::Calls) {
                self.emit(self.now, tid, Body::Alloc { addr: 0, size, stack });
            }
            return None;
        }
        self.ret(tid, call);
        None
    }

    fn effect(&mut self, tid: u32, op: &mut Op, n: u8) -> bool {
        let now = self.now;
        let mallocs = |perms| Page { perms, published: true, locked: true };
        match op {
            Op::Mmap { pages, perms, at } => {
                let Some(s) = self.free_run(*pages) else { return false };
                for p in &mut self.pages[s..s + *pages] {
                    *p = Some(Page { perms: *perms, published: false, locked: false });
                }
                *at = Some(s);
            }
            Op::Replace { start, len, perms } => {
                let new = Page { perms: *perms, published: false, locked: true };
                self.pages[*start..*start + *len].fill(Some(new));
                self.drop_pool_blocks(*start, *len);
            }
            Op::Munmap { start, len } => {
                self.pages[*start..*start + *len].fill(None);
                self.drop_pool_blocks(*start, *len);
            }
            Op::Mprotect { start, len, perms } => {
                for p in self.pages[*start..*start + *len].iter_mut().flatten() {
                    p.perms = *perms;
                }
            }
            Op::Mremap { start, len, new_len, to } => {
                let perms = self.pages[*start].expect("locked pages stay mapped").perms;
                *to = self.move_pages(*start, *len, *new_len, Page { perms, published: false, locked: false });
                if to.is_none() {
                    self.lock_pages(*start, *len, false);
                    return false;
                }
            }
            Op::OwnMalloc { inner, .. } | Op::OwnRealloc { inner, .. } | Op::OwnFree { inner, .. } if n == 1 => {
                *inner = now;
            }
            Op::OwnMalloc { pages, at, .. } if n == 2 => {
                *at = self.free_run(*pages);
                let Some(s) = *at else { return false };
                self.pages[s..s + *pages].fill(Some(mallocs(0)));
            }
            Op::OwnMalloc { pages, at, .. } => {
                let v = self.vma(at.expect("mapped"), *pages, 0);
                self.emit_inner(now, tid, Body::map(v));
            }
            Op::OwnRealloc { old, old_block, pages, to, .. } if n == 2 => {
                let (s, len) = old_block.own.expect("a mapping of its own");
                *to = self.move_pages(s, len, *pages, mallocs(0));
                if to.is_none() {
                    self.blocks.get_mut(old).expect("locked").locked = false;
                    return false;
                }
                self.blocks.remove(old);
            }
            Op::OwnRealloc { old_block, pages, inner, to, .. } => {
                let (s, len) = old_block.own.expect("a mapping of its own");
                let body = remap(s, len, to.expect("moved"), *pages, *inner);
                self.emit_inner(now, tid, body);
            }
            Op::OwnFree { addr, block, .. } if n == 2 => {
                let (s, len) = block.own.expect("a mapping of its own");
                self.pages[s..s + len].fill(None);
                self.blocks.remove(addr);
            }
            Op::OwnFree { block, inner, .. } => {
                let (s, len) = block.own.expect("a mapping of its own");
                self.emit_inner(*inner, tid, Body::unmap(page_addr(s), len as u64 * PAGE));
            }
            Op::Malloc { size, stack, at } => {
                let Some(addr) = self.free_spot(*size) else { return false };
                let b = Block { size: *size, stack: *stack, ..Block::default() };
                self.blocks.insert(addr, b);
                *at = Some(addr);
            }
            Op::Free { addr, block } => {
                *block = self.blocks.remove(addr);
            }
            Op::Realloc { old, old_block, size, stack, new } if n == 1 => {
                let b = Block { size: *size, stack: *stack, locked: true, ..Block::default() };
                // Shrinking may stay in place; otherwise the new block is
                // allocated first, and the old one freed after the copy.
                if *size <= old_block.size && (*size / 16) % 2 == 0 {
                    self.blocks.insert(*old, b);
                    *new = Some(*old);
                } else {
                    let Some(addr) = self.free_spot(*size) else {
                        self.blocks.get_mut(old).expect("locked").locked = false;
                        return false;
                    };
                    self.blocks.insert(addr, b);
                    *new = Some(addr);
                }
            }
            Op::Realloc { old, new, .. } => {
                if *new != Some(*old) {
                    self.blocks.remove(old);
                }
            }
        }
        true
    }

    fn ret(&mut self, tid: u32, call: Call) {
        let (entry, now) = (call.entry, self.now);
        match call.op {
            Op::Mmap { pages, perms, at } => {
                let s = at.expect("effect done");
                for p in self.pages[s..s + pages].iter_mut().flatten() {
                    p.published = true;
                }
                let v = self.vma(s, pages, perms);
                self.emit(now, tid, Body::map(v));
            }
            Op::Replace { start, len, perms } => {
                self.lock_pages(start, len, false);
                for p in self.pages[start..start + len].iter_mut().flatten() {
                    p.published = true;
                }
                let v = self.vma(start, len, perms);
                self.emit(now, tid, Body::map(v));
            }
            Op::Munmap { start, len } => {
                self.emit(entry, tid, Body::unmap(page_addr(start), len as u64 * PAGE));
            }
            Op::Mprotect { start, len, perms: p } => {
                self.lock_pages(start, len, false);
                let body =
                    Body::Protect { start: page_addr(start), len: len as u64 * PAGE, perms: perms(p), stack: NO_STACK };
                self.emit(now, tid, body);
            }
            Op::Mremap { start, len, new_len, to } => {
                let d = to.expect("effect done");
                for p in self.pages[d..d + new_len].iter_mut().flatten() {
                    p.published = true;
                    p.locked = false;
                }
                self.emit(now, tid, remap(start, len, d, new_len, entry));
            }
            Op::Malloc { size, stack, at } => {
                let addr = at.expect("effect done");
                let b = self.blocks.get_mut(&addr).expect("allocated");
                (b.tid, b.born, b.published) = (tid, now, true);
                self.expected.alloc(addr, size, tid, stack);
                self.emit(now, tid, Body::Alloc { addr, size, stack });
            }
            Op::Free { addr, block } => {
                self.expected.free(addr, &block.expect("effect done"), tid, entry);
                self.emit(entry, tid, Body::Free { addr, size: None, stack: NO_STACK });
            }
            Op::OwnMalloc { size, stack, pages, at, .. } => {
                let addr = self.own_block(at.expect("mapped"), pages, size, tid, stack);
                self.emit(now, tid, Body::Alloc { addr, size, stack });
            }
            Op::OwnRealloc { old, old_block, size, stack, pages, to, .. } => {
                self.expected.free(old, &old_block, tid, entry);
                let new = self.own_block(to.expect("moved"), pages, size, tid, stack);
                self.emit(now, tid, Body::Realloc { old, new, size, begin_ns: entry, stack });
            }
            Op::OwnFree { addr, block, .. } => {
                self.expected.free(addr, &block, tid, entry);
                self.emit(entry, tid, Body::Free { addr, size: None, stack: NO_STACK });
            }
            Op::Realloc { old, old_block, size, stack, new } => {
                let new = new.expect("effect done");
                let b = self.blocks.get_mut(&new).expect("allocated");
                (b.tid, b.born, b.published, b.locked) = (tid, now, true, false);
                self.expected.free(old, &old_block, tid, entry);
                self.expected.alloc(new, size, tid, stack);
                self.emit(now, tid, Body::Realloc { old, new, size, begin_ns: entry, stack });
            }
        }
    }

    /// The block that malloc or realloc returns in the mapping of `pages` at `s`,
    /// after its header.
    fn own_block(&mut self, s: usize, pages: usize, size: u64, tid: u32, stack: u32) -> u64 {
        let addr = page_addr(s) + 16;
        let own = Some((s, pages));
        self.blocks.insert(addr, Block { size, tid, stack, born: self.now, published: true, locked: false, own });
        self.expected.alloc(addr, size, tid, stack);
        addr
    }

    /// Runs a script of choices, and returns its events in timestamp order.
    fn run(&mut self, steps: &[(u8, u8, u16, u16)]) -> Vec<Event> {
        for &s in steps {
            self.step(s);
        }
        self.finish();
        let mut history = std::mem::take(&mut self.events);
        history.sort_by_key(|e| e.ts_ns);
        assert!(history.windows(2).all(|w| w[0].ts_ns < w[1].ts_ns), "every event has a time of its own");
        history
    }
}

fn remap(old: usize, old_len: usize, new: usize, new_len: usize, begin_ns: u64) -> Body {
    Body::Remap {
        old_start: page_addr(old),
        old_len: old_len as u64 * PAGE,
        new_start: page_addr(new),
        new_len: new_len as u64 * PAGE,
        begin_ns,
        stack: NO_STACK,
    }
}

/// Runs a script of choices and returns the history in timestamp order,
/// with the simulation at its end.
fn simulate(steps: &[(u8, u8, u16, u16)], of: Of) -> (Vec<Event>, Sim) {
    let mut sim = Sim::new(of);
    let history = sim.run(steps);
    (history, sim)
}

/// Everything the model shows that the ordering could change.
#[derive(Debug, PartialEq)]
struct State {
    pages: Vec<Option<Perms>>,
    arena_mapped: bool,
    blocks: Vec<(u64, Allocation)>,
    total: Tally,
    sites: BTreeMap<u32, Tally>,
    threads: BTreeMap<u32, ThreadHeap>,
    lifetimes: BTreeMap<u32, Lifetimes>,
    pool_blocks: Vec<(String, u64, u64)>,
    pools: BTreeMap<String, Tally>,
    inferred_frees: u64,
    frees_of_unknown: u64,
}

fn state(m: &Model) -> State {
    let heap = m.heap();
    State {
        pages: (0..MAP_PAGES).map(|i| m.vma_at(page_addr(i)).map(|v| v.perms)).collect(),
        arena_mapped: m.vma_at(HEAP_BASE).is_some_and(|v| v.end >= HEAP_BASE + HEAP_LEN),
        blocks: heap.allocations().map(|(a, al)| (a, *al)).collect(),
        total: *heap.total(),
        sites: heap.sites().iter().filter(|(_, t)| **t != Tally::default()).map(|(k, t)| (*k, *t)).collect(),
        threads: heap.threads().iter().filter(|(_, t)| **t != ThreadHeap::default()).map(|(k, t)| (*k, *t)).collect(),
        lifetimes: heap.lifetimes().iter().map(|(k, l)| (*k, *l)).collect(),
        pool_blocks: {
            let mut all: Vec<_> =
                heap.pool_blocks_in(0, u64::MAX).map(|(a, b)| (b.pool.to_string(), a, b.size)).collect();
            all.sort();
            all
        },
        pools: heap.pools().iter().map(|(k, t)| (k.to_string(), *t)).collect(),
        inferred_frees: heap.inferred_frees,
        frees_of_unknown: heap.frees_of_unknown,
    }
}

fn truth(sim: &Sim) -> State {
    let e = &sim.expected;
    State {
        pages: sim.pages.iter().map(|p| p.map(|p| perms(p.perms))).collect(),
        arena_mapped: true,
        blocks: sim
            .blocks
            .iter()
            .map(|(a, b)| (*a, Allocation { size: b.size, born_ns: b.born, tid: b.tid, stack: b.stack }))
            .collect(),
        total: e.total,
        sites: e.sites.iter().filter(|(_, t)| **t != Tally::default()).map(|(k, t)| (*k, *t)).collect(),
        threads: e.threads.iter().filter(|(_, t)| **t != ThreadHeap::default()).map(|(k, t)| (*k, *t)).collect(),
        lifetimes: e.lifetimes.clone(),
        pool_blocks: sim.pool_blocks.iter().map(|(&(pool, a), &size)| (POOLS[pool].to_string(), a, size)).collect(),
        pools: e.pools.iter().map(|(k, t)| (k.to_string(), *t)).collect(),
        inferred_frees: 0,
        frees_of_unknown: 0,
    }
}

/// What must hold after every event, in any order.
fn check_invariants(m: &Model) -> Result<(), String> {
    let vmas: Vec<&Vma> = m.vmas().collect();
    if let Some(w) = vmas.windows(2).find(|w| w[0].end > w[1].start) {
        return Err(format!("mappings overlap: {:#x}..{:#x} and {:#x}..", w[0].start, w[0].end, w[1].start));
    }
    if let Some(v) = vmas.iter().find(|v| v.start >= v.end) {
        return Err(format!("empty mapping at {:#x}", v.start));
    }
    let mapped: u64 = vmas.iter().map(|v| v.len()).sum();
    if mapped != m.mapped_bytes() {
        return Err(format!("mapped bytes {} but mappings add up to {mapped}", m.mapped_bytes()));
    }
    let heap = m.heap();
    let blocks: Vec<(u64, Allocation)> = heap.allocations().map(|(a, al)| (a, *al)).collect();
    if let Some(w) = blocks.windows(2).find(|w| w[0].0 + w[0].1.size.max(1) > w[1].0) {
        return Err(format!("blocks overlap: {:#x} and {:#x}", w[0].0, w[1].0));
    }
    let (bytes, count) = (blocks.iter().map(|(_, al)| al.size).sum::<u64>(), blocks.len() as u64);
    let total = heap.total();
    if (total.live_bytes, total.live_count, heap.len() as u64) != (bytes, count, count) {
        return Err(format!(
            "live total {} B in {} blocks, length {}, but the blocks hold {bytes} B in {count}",
            total.live_bytes,
            total.live_count,
            heap.len()
        ));
    }
    let sites = heap.sites().values().fold((0, 0), |(b, c), t| (b + t.live_bytes, c + t.live_count));
    let threads = heap.threads().values().fold((0, 0), |(b, c), t| (b + t.tally.live_bytes, c + t.tally.live_count));
    if sites != (bytes, count) || threads != (bytes, count) {
        return Err(format!("live per site {sites:?} and per thread {threads:?}, but {bytes} B in {count} blocks"));
    }
    let pools = heap.pools().values().fold((0, 0), |(b, c), t| (b + t.live_bytes, c + t.live_count));
    let held = heap.pool_blocks_in(0, u64::MAX).fold((0, 0), |(b, c), (_, block)| (b + block.size, c + 1));
    if pools != held {
        return Err(format!("live per pool {pools:?}, but the pools' blocks hold {held:?}"));
    }
    heap.check_sums()?;
    // What a model read from a recording must hold, as every model that
    // applying events makes does.
    m.check()
}

/// A model fed as the program's is: the reconciler makes corrections of each
/// reading of /proc on the way.
#[derive(Default)]
struct Fed {
    model: Model,
    reconciler: Reconciler,
}

impl Fed {
    fn apply(&mut self, e: Event, how: &str) -> Result<(), String> {
        let what = format!("{e:?}");
        let mut out = Vec::new();
        self.reconciler.pass(e, &mut out);
        for e in out {
            self.model.apply(e);
        }
        check_invariants(&self.model).map_err(|why| format!("{how}, after {what}: {why}"))
    }

    /// The model once /proc was read again, with the program at rest: before
    /// that, a mapping may differ that /proc showed as it changed.
    fn settled(mut self, sim: &Sim) -> Result<Model, String> {
        let started_ns = self.model.last_ts_ns().max(sim.now) + 100 * WINDOW_NS;
        let read = VmaSnapshot { vmas: sim.mappings(), started_ns, calls: Vec::new() };
        let e = Event::new(started_ns + STEP_NS, Source::ProcPoll, Body::VmaSync(Box::new(read)));
        self.apply(e, "at rest")?;
        Ok(self.model)
    }
}

fn apply_in_order(history: &[Event]) -> Result<Fed, String> {
    let mut fed = Fed::default();
    for e in history {
        fed.apply(e.clone(), "in order")?;
    }
    Ok(fed)
}

/// Delivers the history through a sequencer as collectors would: each
/// event arrives a little after its time, by less than the window, except
/// that `straggle` percent of the removals arrive later than that. Returns
/// the model and how many events were stragglers.
///
/// Only removals straggle, because only they are stamped before they are
/// reported: a munmap is stamped when it is entered and reported when it
/// returns, which can be long after if the thread was preempted in it,
/// while a creation or a change (mmap, mprotect, mremap, malloc, realloc)
/// is stamped when it returns, as it is reported, and comes in order with
/// the other events of its collector. A collector that falls behind as a
/// whole makes all its events late, which the window, counted from arrival,
/// puts back in order, unless another collector's newer events were
/// released meanwhile: see [`deliver_lagging`].
fn deliver(history: &[Event], seed: u64, straggle: u64) -> Result<(Fed, u64), String> {
    let mut next = random(seed);
    let mut arrivals: Vec<(u64, usize)> = history
        .iter()
        .enumerate()
        .map(|(i, e)| {
            let r = next();
            let delay = match r % 100 {
                _ if i < 2 => 0,
                x if x < straggle && e.body.is_removal() => WINDOW_NS + (r >> 8) % (8 * WINDOW_NS),
                _ => (r >> 8) % WINDOW_NS,
            };
            (e.ts_ns + delay, i)
        })
        .collect();
    arrivals.sort();
    through_sequencer(arrivals.into_iter().map(|(at, i)| (at, vec![history[i].clone()])), WINDOW_NS, "out of order")
}

/// Passes batches of events, each with when it arrives, through a sequencer
/// that holds them for `window` to the model. Returns that and how many events
/// were stragglers.
fn through_sequencer(
    arrivals: impl Iterator<Item = (u64, Vec<Event>)>,
    window: u64,
    how: &str,
) -> Result<(Fed, u64), String> {
    let mut seq = Sequencer::new(window);
    let mut fed = Fed::default();
    let (mut out, mut late) = (Vec::new(), Vec::new());
    for (at, batch) in arrivals {
        seq.release(at, &mut out);
        seq.push_batch(batch, at, &mut late);
        for e in out.drain(..).chain(late.drain(..)) {
            fed.apply(e, how)?;
        }
    }
    seq.flush(&mut out);
    for e in out.drain(..) {
        fed.apply(e, how)?;
    }
    Ok((fed, seq.stragglers()))
}

/// Delivers the history as one collector does that keeps time: each event a
/// little after it was written. An event is written when its call returns, so a
/// removal in a call that took longer than the sequencer holds events, which is
/// `window`, comes too late to be put in order.
fn deliver_as_written(
    history: &[Event],
    written: &BTreeMap<u64, u64>,
    seed: u64,
    window: u64,
) -> Result<(Fed, u64), String> {
    let mut next = random(seed);
    let mut arrivals: Vec<(u64, usize)> =
        history.iter().enumerate().map(|(i, e)| (written[&e.ts_ns] + next() % window, i)).collect();
    arrivals.sort();
    let arrivals = arrivals.into_iter().map(|(at, i)| (at, vec![history[i].clone()]));
    through_sequencer(arrivals, window, "as written")
}

/// Random numbers from `seed`.
fn random(seed: u64) -> impl FnMut() -> u64 {
    let mut rng = seed | 1;
    move || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    }
}

/// Whose events the collector brings that falls behind (see
/// [`deliver_lagging`]).
#[derive(Clone, Copy, Debug, PartialEq)]
enum Behind {
    /// All but the readings of /proc.
    All,
    /// The heap's, as the agent's reader does while eBPF tells the mappings.
    Heap,
    /// The mappings'.
    Mappings,
}

impl Behind {
    fn has(self, e: &Event) -> bool {
        let heap = matches!(
            e.body,
            Body::HeapTraced { .. }
                | Body::Alloc { .. }
                | Body::Free { .. }
                | Body::Realloc { .. }
                | Body::PoolAlloc { .. }
                | Body::PoolFree { .. }
        );
        match self {
            _ if matches!(e.body, Body::VmaSync(_)) => false,
            Behind::All => true,
            Behind::Heap => heap,
            Behind::Mappings => !heap,
        }
    }
}

/// Delivers the history as the preload agent's reader delivers it when it
/// falls behind while another collector keeps time.
///
/// Every `ROUND_NS` the reader takes what was written since its previous
/// round (an event is written when its call returns), one thread's events
/// after another's, as it reads one ring after another, from another ring
/// each round. One round in eight it is first held off its processor for
/// `stall_ns` or more. Meanwhile the /proc poller delivers an event of its
/// own every `TICK_NS`, on time, so the sequencer goes on releasing newer
/// events: what the reader brings after a stall is late by more than the
/// window, stragglers, in the order of the rings. The events that are not
/// `behind` come on time too. Returns the model and how many events were
/// stragglers.
fn deliver_lagging(
    history: &[Event],
    written: &BTreeMap<u64, u64>,
    seed: u64,
    stall_ns: u64,
    behind: Behind,
) -> Result<(Fed, u64), String> {
    const ROUND_NS: u64 = 2 * STEP_NS;
    const TICK_NS: u64 = 5 * STEP_NS;
    let mut next = random(seed);
    let (mut by_writing, on_time): (Vec<_>, Vec<_>) =
        history.iter().map(|e| (written[&e.ts_ns], e)).partition(|(_, e)| behind.has(e));
    by_writing.sort_by_key(|&(at, e)| (at, e.ts_ns));
    // The reader's rounds: when each delivers, and what. Threads are
    // numbered from 1; a round's first ring is that of thread `first + 1`.
    let mut arrivals: Vec<(u64, Vec<Event>)> = Vec::new();
    let (mut now, mut taken, mut first) = (0, 0, 0);
    while taken < by_writing.len() {
        now += ROUND_NS;
        if next().is_multiple_of(8) {
            now += stall_ns + next() % stall_ns.max(1);
        }
        let upto = taken + by_writing[taken..].partition_point(|&(at, _)| at <= now);
        let mut batch: Vec<Event> = by_writing[taken..upto].iter().map(|&(_, e)| e.clone()).collect();
        taken = upto;
        first = (first + 1) % THREADS;
        batch.sort_by_key(|e| (e.tid + THREADS - 1 - first) % THREADS);
        arrivals.push((now, batch));
    }
    arrivals.extend(on_time.into_iter().map(|(at, e)| (at, vec![e.clone()])));
    // The poller's events, on time, between the program's.
    for k in 1..=now / TICK_NS {
        let ts = k * TICK_NS + STEP_NS / 2;
        arrivals.push((ts, vec![Event::new(ts, Source::ProcPoll, Body::Mark { label: "poll".into() })]));
    }
    arrivals.sort_by_key(|(at, _)| *at);
    through_sequencer(arrivals.into_iter(), WINDOW_NS, "lagging")
}

/// The first entries of two lists that differ, and what each has there.
fn differing<'a, T: PartialEq>(got: &'a [T], want: &'a [T]) -> Option<(Option<&'a T>, Option<&'a T>)> {
    (0..got.len().max(want.len())).map(|i| (got.get(i), want.get(i))).find(|(g, w)| g != w)
}

/// Compares two states; when they differ, says where first, with the
/// events of the history that touched that place.
fn same(history: &[Event], got: &State, want: &State, what: &str) -> Result<(), TestCaseError> {
    if got == want {
        return Ok(());
    }
    // The first page or block that differs, from where to where.
    let first = |g: Option<(u64, u64)>, w: Option<(u64, u64)>| {
        g.into_iter().chain(w).min().map(|(a, size)| (a, a + size.max(1)))
    };
    let (at, place) = if let Some(i) = (0..MAP_PAGES).find(|&i| got.pages[i] != want.pages[i]) {
        let page = (page_addr(i), page_addr(i + 1));
        (Some(page), format!("page {i}: {:?} instead of {:?}", got.pages[i], want.pages[i]))
    } else if let Some((g, w)) = differing(&got.blocks, &want.blocks) {
        let range = |b: &(u64, Allocation)| (b.0, b.1.size);
        (first(g.map(range), w.map(range)), format!("block {g:?} instead of {w:?}"))
    } else if let Some((g, w)) = differing(&got.pool_blocks, &want.pool_blocks) {
        let range = |b: &(String, u64, u64)| (b.1, b.2);
        (first(g.map(range), w.map(range)), format!("pool block {g:?} instead of {w:?}"))
    } else {
        (None, format!("tallies: {got:?}\ninstead of {want:?}"))
    };
    // The place, and the places mremaps moved its memory from.
    let mut places: Vec<(u64, u64)> = at.into_iter().collect();
    for _ in 0..8 {
        for e in history {
            if let Body::Remap { old_start, new_start, new_len, .. } = e.body
                && places.iter().any(|&(s, end)| new_start < end && s < new_start + new_len)
                && !places.contains(&(old_start, old_start + 1))
            {
                places.push((old_start, old_start + 1));
            }
        }
    }
    let touches = |s: u64, e: u64| places.iter().any(|&(start, end)| s < end && start < e.max(s + 1));
    let touching: Vec<String> = history
        .iter()
        .filter(|e| match &e.body {
            Body::VmaSync(read) => at.is_some() && !read.vmas.iter().any(|v| touches(v.start, v.end)),
            Body::PoolAlloc { addr, size, .. } => touches(*addr, addr + size),
            Body::PoolFree { addr, .. } => touches(*addr, *addr),
            body => body.ranges().iter().any(|&(s, end)| touches(s, end)),
        })
        .map(|e| match &e.body {
            Body::VmaSync(read) => format!("  {:>7} not in /proc, read from {}", e.ts_ns, read.started_ns),
            body => format!("  {:>7} t{} {body:?}", e.ts_ns, e.tid),
        })
        .collect();
    let at = at.map_or(String::new(), |(s, e)| format!(" (at {s:#x}-{e:#x})"));
    Err(TestCaseError::fail(format!("{what}: {place}{at}\nevents there:\n{}", touching.join("\n"))))
}

fn cases() -> u32 {
    std::env::var("PROPTEST_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(1000)
}

fn script() -> impl Strategy<Value = Vec<(u8, u8, u16, u16)>> {
    prop::collection::vec((any::<u8>(), any::<u8>(), any::<u16>(), any::<u16>()), 1..400)
}

fn whole() -> impl Strategy<Value = Of> {
    prop::sample::select(vec![Of::WholeTraced, Of::WholeWithAgent])
}

/// The state of a model without which blocks were temporary: [`deliver`] can
/// bring a free after what its thread did next, which tells no more whether the
/// thread had allocated in between. No collector does.
fn but_temporary(m: &Model) -> State {
    let mut s = state(m);
    s.lifetimes.values_mut().for_each(|l| l.temporary = 0);
    s
}

/// Of a whole program's history that ended in `fed`: the model has the true
/// state, once /proc was read again. No free was wrong.
fn ends_in_the_true_state(history: &[Event], sim: &Sim, fed: Fed, what: &str) -> Result<Model, TestCaseError> {
    let m = fed.settled(sim).map_err(TestCaseError::fail)?;
    same(history, &state(&m), &truth(sim), what)?;
    prop_assert_eq!(m.heap().error_count(), 0, "{:?}", m.heap().errors());
    Ok(m)
}

/// The most bytes that were live at once, between what it is if a realloc gives
/// its old block back as it begins, and as it ends.
fn check_peak(m: &Model, sim: &Sim) -> Result<(), TestCaseError> {
    let (peak, e) = (m.heap().peak().bytes, &sim.expected);
    prop_assert!(e.least_peak <= peak && peak <= e.most_peak, "{peak} of {}..{}", e.least_peak, e.most_peak);
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: cases(), ..ProptestConfig::default() })]

    /// In timestamp order, the model ends where the program is.
    #[test]
    fn in_order_the_model_ends_in_the_true_state(steps in script()) {
        let (history, sim) = simulate(&steps, Of::Calls);
        let m = apply_in_order(&history).map_err(TestCaseError::fail)?.model;
        same(&history, &state(&m), &truth(&sim), "in order vs the program")?;
        // The program frees only what it allocated: no wrong free.
        prop_assert_eq!(m.heap().error_count(), 0, "{:?}", m.heap().errors());
        check_peak(&m, &sim)?;
    }

    /// Out of order, with stragglers, it ends where it ends in order.
    #[test]
    fn out_of_order_the_model_ends_as_in_order(steps in script(), seed in any::<u64>(), straggle in 0u64..40) {
        let (history, _) = simulate(&steps, Of::Calls);
        let in_order = apply_in_order(&history).map_err(TestCaseError::fail)?.model;
        let m = deliver(&history, seed, straggle).map_err(TestCaseError::fail)?.0.model;
        same(&history, &but_temporary(&m), &but_temporary(&in_order), "out of order vs in order")?;
        // Delivered out of order, a free may come before its allocation:
        // it must not stay a wrong free.
        prop_assert_eq!(m.heap().error_count(), 0, "{:?}", m.heap().errors());
    }

    /// Read ring after ring by a reader that falls behind while the poller
    /// keeps time, it ends where it ends in order.
    #[test]
    fn behind_another_collector_the_model_ends_as_in_order(steps in script(), seed in any::<u64>()) {
        let (history, sim) = simulate(&steps, Of::Calls);
        let in_order = apply_in_order(&history).map_err(TestCaseError::fail)?.model;
        let lagging = deliver_lagging(&history, &sim.written, seed, 3 * WINDOW_NS, Behind::All);
        let m = lagging.map_err(TestCaseError::fail)?.0.model;
        same(&history, &state(&m), &state(&in_order), "lagging vs in order")?;
        prop_assert_eq!(m.heap().error_count(), 0, "{:?}", m.heap().errors());
    }

    /// A whole program's history, in timestamp order.
    #[test]
    fn of_a_whole_program_the_model_ends_in_the_true_state(steps in script(), of in whole()) {
        let (history, sim) = simulate(&steps, of);
        let fed = apply_in_order(&history).map_err(TestCaseError::fail)?;
        if of == Of::WholeTraced {
            // Every change was told: a reading of /proc finds none missing.
            same(&history, &state(&fed.model), &truth(&sim), "in order vs the program")?;
            prop_assert_eq!(fed.model.drift_bytes(), 0);
        }
        let m = ends_in_the_true_state(&history, &sim, fed, "in order vs the program at rest")?;
        prop_assert_eq!(m.drift_bytes(), 0);
        check_peak(&m, &sim)?;
    }

    /// It ends there too when the events of long calls come late.
    #[test]
    fn of_a_whole_program_long_calls_change_nothing(
        steps in script(), of in whole(), seed in any::<u64>(), window in 1u64..20,
    ) {
        let (history, sim) = simulate(&steps, of);
        let delivered = deliver_as_written(&history, &sim.written, seed, window * STEP_NS);
        ends_in_the_true_state(&history, &sim, delivered.map_err(TestCaseError::fail)?.0, "as written vs the program")?;
    }

    /// And when the collector of the heap's events, of the mappings' or of both
    /// falls behind.
    #[test]
    fn of_a_whole_program_a_late_collector_changes_nothing(
        steps in script(),
        of in whole(),
        seed in any::<u64>(),
        behind in prop::sample::select(vec![Behind::All, Behind::Heap, Behind::Mappings]),
    ) {
        let (history, sim) = simulate(&steps, of);
        let delivered = deliver_lagging(&history, &sim.written, seed, 3 * WINDOW_NS, behind);
        ends_in_the_true_state(&history, &sim, delivered.map_err(TestCaseError::fail)?.0, "lagging vs the program")?;
    }

    /// A child goes on with its parent's memory, blocks and figures. What it
    /// does then is its own.
    #[test]
    fn a_forked_child_ends_in_the_true_state(before in script(), after in script(), of in whole()) {
        let (history, mut sim) = simulate(&before, of);
        let fed = apply_in_order(&history).map_err(TestCaseError::fail)?;
        let parent = ends_in_the_true_state(&history, &sim, fed, "the parent")?;
        sim.now = parent.last_ts_ns() + STEP_NS;
        let model = parent.inherit(CHILD, 1, sim.now);
        sim.fork();
        let history = sim.run(&after);
        let mut fed = Fed { reconciler: Reconciler::with_shadow(model.address_space()), model };
        for e in &history {
            fed.apply(e.clone(), "in the child").map_err(TestCaseError::fail)?;
        }
        let child = ends_in_the_true_state(&history, &sim, fed, "the child")?;
        check_peak(&child, &sim)?;
    }
}

/// The histories of whole programs do hold what they are for.
#[test]
fn whole_programs_do_all_that_the_properties_are_about() {
    let mut next = random(11);
    let mut seen: BTreeMap<&str, u64> = BTreeMap::new();
    for _ in 0..200 {
        let steps: Vec<(u8, u8, u16, u16)> =
            (0..300).map(|_| next()).map(|r| (r as u8, (r >> 8) as u8, (r >> 16) as u16, (r >> 32) as u16)).collect();
        let (history, sim) = simulate(&steps, Of::WholeTraced);
        let (_, late) = deliver_as_written(&history, &sim.written, next(), 5 * STEP_NS).unwrap();
        *seen.entry("late events").or_default() += late;
        for (i, e) in history.iter().enumerate() {
            let own = |a: u64| (MAP_BASE..HEAP_BASE).contains(&a);
            let what = match e.body {
                Body::Alloc { addr: 0, .. } => "failed calls",
                Body::Alloc { addr, .. } if own(addr) => "blocks with a mapping of their own",
                Body::Realloc { old, new, .. } if own(old) && old != new => "such blocks moved",
                Body::Exec { .. } => "programs executed",
                Body::PoolAlloc { ref pool, .. } if &**pool == POOLS[1] => "blocks cut from a pool's",
                Body::VmaSync(ref read) if history[..i].iter().any(|e| e.ts_ns > read.started_ns) => {
                    if read.calls.is_empty() {
                        "readings while the program ran"
                    } else {
                        "readings with calls in progress"
                    }
                }
                _ => continue,
            };
            *seen.entry(what).or_default() += 1;
        }
        *seen.entry("temporary blocks").or_default() +=
            sim.expected.lifetimes.values().map(|l| l.temporary).sum::<u64>();
    }
    assert_eq!(seen.len(), 9, "{seen:?}");
    assert!(seen.values().all(|&n| n > 50), "{seen:?}");
}

/// The deliveries do produce stragglers, so the property above is not
/// checking in-order delivery twice.
#[test]
fn deliveries_produce_stragglers() {
    let steps: Vec<(u8, u8, u16, u16)> =
        (0..400u32).map(|i| ((i * 7) as u8, (i * 13) as u8, (i * 31) as u16, (i * 17) as u16)).collect();
    let (history, _) = simulate(&steps, Of::Calls);
    assert!(history.len() > 100, "{} events", history.len());
    let (_, stragglers) = deliver(&history, 42, 30).unwrap();
    assert!(stragglers > 5, "{stragglers} stragglers");
}

/// A reader held off its processor for many windows at a time, while the
/// poller keeps time, delivers batches of thousands of frees in the order
/// of the rings: more than the model can pair with allocations that come
/// after them (it keeps the latest 4 096 frees). This is what happened in
/// a live session with memlive's agent reader stopped for 200 ms a hundred
/// times (9 986 wrong frees), and in the emulated arm64 machine. The stragglers
/// of a batch go out in time order, so the model needs no pairing and ends as
/// in order.
#[test]
fn a_reader_far_behind_still_ends_as_in_order() {
    let mut rng = 0x2545_f491_4f6c_dd1du64;
    let steps: Vec<(u8, u8, u16, u16)> = (0..250_000)
        .map(|_| {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            (rng as u8, (rng >> 8) as u8, (rng >> 16) as u16, (rng >> 32) as u16)
        })
        .collect();
    let (history, sim) = simulate(&steps, Of::Calls);
    let frees = history.iter().filter(|e| matches!(e.body, Body::Free { .. })).count();
    let in_order = apply_in_order(&history).unwrap().model;
    let (fed, stragglers) = deliver_lagging(&history, &sim.written, 7, 2_000 * WINDOW_NS, Behind::All).unwrap();
    let m = fed.model;
    eprintln!("{} events, {frees} frees, {stragglers} stragglers", history.len());
    assert!(frees > 3 * 4096, "{frees} frees: too few to need more than the model's pairing");
    assert!(stragglers * 10 > history.len() as u64 * 9, "{stragglers} stragglers: the reader did not fall far behind");
    if let Err(e) = same(&history, &state(&m), &state(&in_order), "far behind vs in order") {
        panic!("{e}");
    }
    assert_eq!(m.heap().error_count(), 0, "{:?}", m.heap().errors());
}
