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
//! Three properties are checked on every history:
//!
//! - fed in timestamp order, the model ends in the simulation's true state:
//!   the same mappings, the same live blocks, and the same counts of
//!   allocations and frees per site and per thread, with nothing counted as
//!   lost;
//! - delivered through the sequencer as collectors deliver it, each event a
//!   little late and some so late that they arrive after newer events were
//!   released (stragglers), the model ends in the same state as in order;
//! - after every event, whatever the order, the model is consistent: no two
//!   mappings or blocks overlap, its totals add up, and so do the sums the
//!   heap keeps per group of pages.
//!
//! `PROPTEST_CASES` sets how many histories are tried (default 1000).

use std::collections::BTreeMap;

use mlv_core::heap::{Allocation, NO_STACK, Tally, ThreadHeap};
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

fn perms(i: usize) -> Perms {
    Perms::parse(PERMS[i]).expect("valid permissions")
}

fn page_addr(i: usize) -> u64 {
    MAP_BASE + i as u64 * PAGE
}

/// A page of the simulated address space. `published` once the call that
/// mapped it has returned: before that, no other thread knows its address.
/// `locked` while a call that changes it (munmap, mprotect, mremap) is in
/// flight, so that two such calls never work on the same page at once.
#[derive(Clone, Copy, Debug)]
struct Page {
    perms: usize,
    published: bool,
    locked: bool,
}

#[derive(Clone, Copy, Debug)]
struct Block {
    size: u64,
    tid: u32,
    stack: u32,
    born: u64,
    published: bool,
    locked: bool,
}

#[derive(Debug)]
enum Op {
    Mmap {
        pages: usize,
        perms: usize,
        at: Option<usize>,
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
}

struct Call {
    op: Op,
    entry: u64,
    effects_done: u8,
}

/// What the model should count, computed the way the model documents its
/// counting: every allocation once for its call stack and thread, every
/// free once for the stack and thread of the block it frees.
#[derive(Default)]
struct Expected {
    total: Tally,
    sites: BTreeMap<u32, Tally>,
    threads: BTreeMap<u32, ThreadHeap>,
}

impl Expected {
    fn alloc(&mut self, size: u64, tid: u32, stack: u32) {
        for t in
            [&mut self.total, self.sites.entry(stack).or_default(), &mut self.threads.entry(tid).or_default().tally]
        {
            t.live_bytes += size;
            t.live_count += 1;
            t.allocs += 1;
            t.allocated_bytes += size;
        }
    }

    fn free(&mut self, b: &Block, freer: u32) {
        for t in
            [&mut self.total, self.sites.entry(b.stack).or_default(), &mut self.threads.entry(b.tid).or_default().tally]
        {
            t.live_bytes -= b.size;
            t.live_count -= 1;
            t.frees += 1;
        }
        if b.tid != freer {
            self.threads.entry(b.tid).or_default().freed_by_others += 1;
        }
        self.threads.entry(freer).or_default().frees_done += 1;
    }
}

struct Sim {
    now: u64,
    pages: Vec<Option<Page>>,
    blocks: BTreeMap<u64, Block>,
    calls: Vec<Option<Call>>,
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
    fn new() -> Sim {
        let mut sim = Sim {
            now: 0,
            pages: vec![None; MAP_PAGES],
            blocks: BTreeMap::new(),
            calls: (0..THREADS).map(|_| None).collect(),
            events: Vec::new(),
            written: BTreeMap::new(),
            expected: Expected::default(),
            cursor: 0,
        };
        // Tracing starts with the program, and the allocator's arena is
        // mapped before anything else happens.
        sim.emit(STEP_NS, 1, Body::HeapTraced { from_start: true });
        let p = perms(0);
        let arena = Vma {
            start: HEAP_BASE,
            end: HEAP_BASE + HEAP_LEN,
            perms: p,
            offset: 0,
            dev: (0, 0),
            inode: 0,
            name: None,
            kind: classify(p, 0, None),
        };
        sim.emit(2 * STEP_NS, 1, Body::map(arena));
        sim.now = 10 * STEP_NS;
        sim
    }

    fn emit(&mut self, ts: u64, tid: u32, body: Body) {
        self.events.push(Event { ts_ns: ts, tid, src: Source::Ebpf, body });
        self.written.insert(ts, self.now.max(ts));
    }

    fn vma(&self, start: usize, len: usize, p: usize) -> Vma {
        let perms = perms(p);
        Vma {
            start: page_addr(start),
            end: page_addr(start + len),
            perms,
            offset: 0,
            dev: (0, 0),
            inode: 0,
            name: None,
            kind: classify(perms, 0, None),
        }
    }

    /// One step: the thread `choice.0` starts a call if it has none in
    /// flight, otherwise its call takes its next effect or returns.
    fn step(&mut self, choice: (u8, u8, u16, u16)) {
        self.now += STEP_NS;
        let tid = 1 + choice.0 as u32 % THREADS;
        let slot = (tid - 1) as usize;
        self.calls[slot] = match self.calls[slot].take() {
            Some(call) => self.advance(tid, call),
            None => self.begin(choice.1, choice.2, choice.3),
        };
    }

    /// Runs every call in flight to its end.
    fn finish(&mut self) {
        for slot in 0..THREADS as usize {
            while let Some(call) = self.calls[slot].take() {
                self.now += STEP_NS;
                self.calls[slot] = self.advance(slot as u32 + 1, call);
            }
        }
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
            if addr + size > HEAP_BASE + HEAP_LEN {
                continue;
            }
            let before = self.blocks.range(..addr + size).next_back();
            if before.is_none_or(|(&a, b)| a + b.size <= addr) {
                return Some(addr);
            }
        }
        None
    }

    fn pick_block(&self, pick: u16) -> Option<(u64, Block)> {
        let ready: Vec<(u64, Block)> =
            self.blocks.iter().filter(|(_, b)| b.published && !b.locked).map(|(a, b)| (*a, *b)).collect();
        ready.get(pick as usize % ready.len().max(1)).copied()
    }

    fn begin(&mut self, kind: u8, a: u16, b: u16) -> Option<Call> {
        let op = match kind % 11 {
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
                Op::Malloc { size, stack: 1 + (b / 16) as u32 % 3, at: None }
            }
            8 | 9 => {
                let (addr, _) = self.pick_block(a)?;
                self.blocks.get_mut(&addr).expect("picked").locked = true;
                Op::Free { addr, block: None }
            }
            _ => {
                let (old, old_block) = self.pick_block(a)?;
                self.blocks.get_mut(&old).expect("picked").locked = true;
                Op::Realloc {
                    old,
                    old_block,
                    size: 16 * (1 + b as u64 % 48),
                    stack: 1 + (b / 48) as u32 % 3,
                    new: None,
                }
            }
        };
        Some(Call { op, entry: self.now, effects_done: 0 })
    }

    /// The call's next effect, or its return. Returns the call while it is
    /// still in flight. A call that fails changes nothing and reports
    /// nothing, as failed calls are not recorded.
    fn advance(&mut self, tid: u32, mut call: Call) -> Option<Call> {
        let effects = if matches!(call.op, Op::Realloc { .. }) { 2 } else { 1 };
        if call.effects_done < effects {
            call.effects_done += 1;
            let ok = self.effect(&mut call.op, call.effects_done);
            return ok.then_some(call);
        }
        self.ret(tid, call);
        None
    }

    fn effect(&mut self, op: &mut Op, n: u8) -> bool {
        match op {
            Op::Mmap { pages, perms, at } => {
                let Some(s) = self.free_run(*pages) else { return false };
                for p in &mut self.pages[s..s + *pages] {
                    *p = Some(Page { perms: *perms, published: false, locked: false });
                }
                *at = Some(s);
            }
            Op::Munmap { start, len } => {
                for p in &mut self.pages[*start..*start + *len] {
                    *p = None;
                }
            }
            Op::Mprotect { start, len, perms } => {
                for p in self.pages[*start..*start + *len].iter_mut().flatten() {
                    p.perms = *perms;
                }
            }
            Op::Mremap { start, len, new_len, to } => {
                let (s, old, new) = (*start, *len, *new_len);
                let p = self.pages[s].expect("locked pages stay mapped").perms;
                let fresh = Some(Page { perms: p, published: false, locked: false });
                if new <= old {
                    for page in &mut self.pages[s + new..s + old] {
                        *page = None;
                    }
                    *to = Some(s);
                } else if s + new <= MAP_PAGES && self.pages[s + old..s + new].iter().all(Option::is_none) {
                    for page in &mut self.pages[s + old..s + new] {
                        *page = fresh;
                    }
                    *to = Some(s);
                } else {
                    let Some(d) = self.free_run(new) else {
                        self.lock_pages(s, old, false);
                        return false;
                    };
                    for page in &mut self.pages[s..s + old] {
                        *page = None;
                    }
                    for page in &mut self.pages[d..d + new] {
                        *page = fresh;
                    }
                    *to = Some(d);
                }
            }
            Op::Malloc { size, stack, at } => {
                let Some(addr) = self.free_spot(*size) else { return false };
                let b = Block { size: *size, tid: 0, stack: *stack, born: 0, published: false, locked: false };
                self.blocks.insert(addr, b);
                *at = Some(addr);
            }
            Op::Free { addr, block } => {
                *block = self.blocks.remove(addr);
            }
            Op::Realloc { old, old_block, size, stack, new } if n == 1 => {
                let b = Block { size: *size, tid: 0, stack: *stack, born: 0, published: false, locked: true };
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
                let body = Body::Remap {
                    old_start: page_addr(start),
                    old_len: len as u64 * PAGE,
                    new_start: page_addr(d),
                    new_len: new_len as u64 * PAGE,
                    begin_ns: entry,
                    stack: NO_STACK,
                };
                self.emit(now, tid, body);
            }
            Op::Malloc { size, stack, at } => {
                let addr = at.expect("effect done");
                let b = self.blocks.get_mut(&addr).expect("allocated");
                (b.tid, b.born, b.published) = (tid, now, true);
                self.expected.alloc(size, tid, stack);
                self.emit(now, tid, Body::Alloc { addr, size, stack });
            }
            Op::Free { addr, block } => {
                self.expected.free(&block.expect("effect done"), tid);
                self.emit(entry, tid, Body::Free { addr, size: None, stack: NO_STACK });
            }
            Op::Realloc { old, old_block, size, stack, new } => {
                let new = new.expect("effect done");
                let b = self.blocks.get_mut(&new).expect("allocated");
                (b.tid, b.born, b.published, b.locked) = (tid, now, true, false);
                self.expected.free(&old_block, tid);
                self.expected.alloc(size, tid, stack);
                self.emit(now, tid, Body::Realloc { old, new, size, begin_ns: entry, stack });
            }
        }
    }
}

/// Runs a script of choices and returns the history in timestamp order,
/// with the simulation at its end.
fn simulate(steps: &[(u8, u8, u16, u16)]) -> (Vec<Event>, Sim) {
    let mut sim = Sim::new();
    for &s in steps {
        sim.step(s);
    }
    sim.finish();
    let mut history = std::mem::take(&mut sim.events);
    history.sort_by_key(|e| e.ts_ns);
    assert!(history.windows(2).all(|w| w[0].ts_ns < w[1].ts_ns), "every event has a time of its own");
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
    heap.check_sums()?;
    // What a model read from a recording must hold, as every model that
    // applying events makes does.
    m.check()
}

fn apply_in_order(history: &[Event]) -> Result<Model, String> {
    let mut m = Model::default();
    for e in history {
        m.apply_ref(e);
        check_invariants(&m).map_err(|why| format!("in order, after {e:?}: {why}"))?;
    }
    Ok(m)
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
fn deliver(history: &[Event], seed: u64, straggle: u64) -> Result<(Model, u64), String> {
    let mut rng = seed | 1;
    let mut next = move || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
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
    let mut seq = Sequencer::new(WINDOW_NS);
    let mut m = Model::default();
    let mut out = Vec::new();
    let apply = |m: &mut Model, e: Event| -> Result<(), String> {
        let what = format!("{e:?}");
        m.apply(e);
        check_invariants(m).map_err(|why| format!("out of order, after {what}: {why}"))
    };
    for (now, i) in arrivals {
        seq.release(now, &mut out);
        for e in out.drain(..) {
            apply(&mut m, e)?;
        }
        if let Some(late) = seq.push(history[i].clone(), now) {
            apply(&mut m, late)?;
        }
    }
    seq.flush(&mut out);
    for e in out.drain(..) {
        apply(&mut m, e)?;
    }
    Ok((m, seq.stragglers()))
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
/// window, stragglers, in the order of the rings. Returns the model and
/// how many events were stragglers.
fn deliver_lagging(
    history: &[Event],
    written: &BTreeMap<u64, u64>,
    seed: u64,
    stall_ns: u64,
) -> Result<(Model, u64), String> {
    const ROUND_NS: u64 = 2 * STEP_NS;
    const TICK_NS: u64 = 5 * STEP_NS;
    let mut rng = seed | 1;
    let mut next = move || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    let mut by_writing: Vec<(u64, &Event)> = history.iter().map(|e| (written[&e.ts_ns], e)).collect();
    by_writing.sort_by_key(|&(at, e)| (at, e.ts_ns));
    // The reader's rounds: when each delivers, and what. Threads are
    // numbered from 1; a round's first ring is that of thread `first + 1`.
    let mut arrivals: Vec<(u64, Vec<Event>)> = Vec::new();
    let (mut now, mut taken, mut first) = (0, 0, 0);
    while taken < by_writing.len() {
        now += ROUND_NS;
        if next() % 8 == 0 {
            now += stall_ns + next() % stall_ns.max(1);
        }
        let upto = taken + by_writing[taken..].partition_point(|&(at, _)| at <= now);
        let mut batch: Vec<Event> = by_writing[taken..upto].iter().map(|&(_, e)| e.clone()).collect();
        taken = upto;
        first = (first + 1) % THREADS;
        batch.sort_by_key(|e| (e.tid + THREADS - 1 - first) % THREADS);
        arrivals.push((now, batch));
    }
    // The poller's events, on time, between the program's.
    for k in 1..=now / TICK_NS {
        let ts = k * TICK_NS + STEP_NS / 2;
        arrivals.push((ts, vec![Event::new(ts, Source::ProcPoll, Body::Mark { label: "poll".into() })]));
    }
    arrivals.sort_by_key(|(at, _)| *at);
    let mut seq = Sequencer::new(WINDOW_NS);
    let mut m = Model::default();
    let (mut out, mut late) = (Vec::new(), Vec::new());
    let apply = |m: &mut Model, e: Event| -> Result<(), String> {
        let what = format!("{e:?}");
        m.apply(e);
        check_invariants(m).map_err(|why| format!("lagging, after {what}: {why}"))
    };
    for (at, batch) in arrivals {
        seq.release(at, &mut out);
        for e in out.drain(..) {
            apply(&mut m, e)?;
        }
        seq.push_batch(batch, at, &mut late);
        for e in late.drain(..) {
            apply(&mut m, e)?;
        }
    }
    seq.flush(&mut out);
    for e in out.drain(..) {
        apply(&mut m, e)?;
    }
    Ok((m, seq.stragglers()))
}

/// Compares two states; when they differ, says where first, with the
/// events of the history that touched that place.
fn same(history: &[Event], got: &State, want: &State, what: &str) -> Result<(), TestCaseError> {
    if got == want {
        return Ok(());
    }
    let place = if let Some(i) = (0..MAP_PAGES).find(|&i| got.pages[i] != want.pages[i]) {
        let a = page_addr(i);
        format!("page {i} ({a:#x}): {:?} instead of {:?}", got.pages[i], want.pages[i])
    } else if got.blocks != want.blocks {
        let i = got
            .blocks
            .iter()
            .zip(&want.blocks)
            .position(|(g, w)| g != w)
            .unwrap_or(got.blocks.len().min(want.blocks.len()));
        format!("block #{i}: {:?} instead of {:?}", got.blocks.get(i), want.blocks.get(i))
    } else {
        format!("tallies: {got:?}\ninstead of {want:?}")
    };
    let addr = |s: &str| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok();
    let at = place.split(['(', ' ', ')']).find_map(|w| w.starts_with("0x").then(|| addr(w)).flatten());
    let at = at.or_else(|| {
        let i = got.blocks.iter().zip(&want.blocks).position(|(g, w)| g != w)?;
        Some(got.blocks[i].0.min(want.blocks[i].0))
    });
    // The place, and the places mremaps moved its memory from.
    let mut places: Vec<u64> = at.into_iter().collect();
    for _ in 0..8 {
        for e in history {
            if let Body::Remap { old_start, new_start, new_len, .. } = e.body
                && places.iter().any(|&a| new_start <= a && a < new_start + new_len)
                && !places.contains(&old_start)
            {
                places.push(old_start);
            }
        }
    }
    let touching: Vec<String> = history
        .iter()
        .filter(|e| e.body.ranges().iter().any(|&(s, end)| places.iter().any(|&a| s <= a && a < end.max(s + 1))))
        .map(|e| format!("  {:>7} t{} {:?}", e.ts_ns, e.tid, e.body))
        .collect();
    Err(TestCaseError::fail(format!("{what}: {place}\nevents there:\n{}", touching.join("\n"))))
}

fn cases() -> u32 {
    std::env::var("PROPTEST_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(1000)
}

fn script() -> impl Strategy<Value = Vec<(u8, u8, u16, u16)>> {
    prop::collection::vec((any::<u8>(), any::<u8>(), any::<u16>(), any::<u16>()), 1..400)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: cases(), ..ProptestConfig::default() })]

    /// In timestamp order, the model ends where the program is.
    #[test]
    fn in_order_the_model_ends_in_the_true_state(steps in script()) {
        let (history, sim) = simulate(&steps);
        let m = apply_in_order(&history).map_err(TestCaseError::fail)?;
        same(&history, &state(&m), &truth(&sim), "in order vs the program")?;
        // The program frees only what it allocated: no wrong free.
        prop_assert_eq!(m.heap().error_count(), 0, "{:?}", m.heap().errors());
    }

    /// Out of order, with stragglers, it ends where it ends in order.
    #[test]
    fn out_of_order_the_model_ends_as_in_order(steps in script(), seed in any::<u64>(), straggle in 0u64..40) {
        let (history, _) = simulate(&steps);
        let in_order = apply_in_order(&history).map_err(TestCaseError::fail)?;
        let (m, _) = deliver(&history, seed, straggle).map_err(TestCaseError::fail)?;
        same(&history, &state(&m), &state(&in_order), "out of order vs in order")?;
        // Delivered out of order, a free may come before its allocation:
        // it must not stay a wrong free.
        prop_assert_eq!(m.heap().error_count(), 0, "{:?}", m.heap().errors());
    }

    /// Read ring after ring by a reader that falls behind while the poller
    /// keeps time, it ends where it ends in order.
    #[test]
    fn behind_another_collector_the_model_ends_as_in_order(steps in script(), seed in any::<u64>()) {
        let (history, sim) = simulate(&steps);
        let in_order = apply_in_order(&history).map_err(TestCaseError::fail)?;
        let (m, _) = deliver_lagging(&history, &sim.written, seed, 3 * WINDOW_NS).map_err(TestCaseError::fail)?;
        same(&history, &state(&m), &state(&in_order), "lagging vs in order")?;
        prop_assert_eq!(m.heap().error_count(), 0, "{:?}", m.heap().errors());
    }
}

/// The deliveries do produce stragglers, so the property above is not
/// checking in-order delivery twice.
#[test]
fn deliveries_produce_stragglers() {
    let steps: Vec<(u8, u8, u16, u16)> =
        (0..400u32).map(|i| ((i * 7) as u8, (i * 13) as u8, (i * 31) as u16, (i * 17) as u16)).collect();
    let (history, _) = simulate(&steps);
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
    let (history, sim) = simulate(&steps);
    let frees = history.iter().filter(|e| matches!(e.body, Body::Free { .. })).count();
    let in_order = apply_in_order(&history).unwrap();
    let (m, stragglers) = deliver_lagging(&history, &sim.written, 7, 2_000 * WINDOW_NS).unwrap();
    eprintln!("{} events, {frees} frees, {stragglers} stragglers", history.len());
    assert!(frees > 3 * 4096, "{frees} frees: too few to need more than the model's pairing");
    assert!(stragglers * 10 > history.len() as u64 * 9, "{stragglers} stragglers: the reader did not fall far behind");
    if let Err(e) = same(&history, &state(&m), &state(&in_order), "far behind vs in order") {
        panic!("{e}");
    }
    assert_eq!(m.heap().error_count(), 0, "{:?}", m.heap().errors());
}
