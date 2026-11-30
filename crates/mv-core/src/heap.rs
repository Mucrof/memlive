//! The allocator layer: which blocks the program got from malloc and its
//! relatives, from where in the code, by which thread.
//!
//! Allocations are keyed by address. They never overlap, so the allocation
//! that may reach into a range from below is always the last one starting
//! before it, exactly as for mappings. For drawing at coarse zoom, every
//! touched page keeps a summary (allocated bytes, number of blocks, and the
//! site and thread with the most bytes in it), so a frame costs one lookup
//! per page instead of one per allocation.
//!
//! The same guarded rules as for mappings apply: a free stamped `R` removes a
//! block only if it was allocated at or before `R`, and an allocation that
//! finds an older live block in its place evicts it as an inferred free,
//! because a free must have been missed (overlap healing).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::pages::{PAGE_SIZE, RangeSet};
use crate::walk::{ChunkState, HeapWalk, WalkSummary};

/// Identifies a call stack. Stacks are interned by the collector; events
/// carry the id, and the frames come once, in a [`crate::Body::Stack`] event.
pub type StackId = u32;

/// No stack (not captured, or capture failed).
pub const NO_STACK: StackId = 0;

/// The "stack" of blocks a heap walk found that tracing had not seen
/// allocated: they were allocated before tracing started, from an unknown
/// place. Collectors number their stacks from 1 up and never reach it.
pub const WALKED: StackId = u32::MAX;

/// The "stack" of glibc's per-thread cache structures, which the allocator
/// allocates for itself without going through malloc.
pub const TCACHE_STRUCT: StackId = u32::MAX - 1;

/// How long after a heap walk a traced allocation at the address of a
/// block the walk found is taken to be that same block: the walk can stop a
/// thread inside malloc, after the allocator handed out the chunk and
/// before the allocation is reported.
const WALK_IN_PROGRESS_NS: u64 = 100_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Allocation {
    pub size: u64,
    pub born_ns: u64,
    /// Thread that allocated it.
    pub tid: u32,
    pub stack: StackId,
}

/// A captured call stack, innermost frame first, starting at the caller of
/// the allocation function. Names arrive later from the symbolizer.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stack {
    pub frames: Vec<u64>,
    pub names: Vec<Arc<str>>,
    /// Index of the first frame outside the allocator (the allocation
    /// site), once names are known.
    pub site_frame: Option<usize>,
}

impl Stack {
    /// The name of the allocation site, if known.
    pub fn site(&self) -> Option<&str> {
        self.site_frame.and_then(|i| self.names.get(i)).map(|s| &**s)
    }
}

/// Functions that are part of allocating, not reasons for it: the site of
/// an allocation is the first frame that does not start with one of these.
/// The C++ standard library is skipped as a whole: `std::vector::reserve`
/// or `std::string`'s constructor allocate on behalf of the code that
/// called them, which is the interesting place.
pub const ALLOCATOR_FRAMES: &[&str] = &[
    "malloc",
    "calloc",
    "realloc",
    "__libc_",
    "operator new",
    "operator delete",
    "std::",
    "__gnu_cxx::",
    "void std::",
    "__rust_alloc",
    "__rdl_alloc",
    "__rust_realloc",
    "alloc::",
    "<alloc::",
    "std::sys::",
    "strdup",
    "__strdup",
];

pub fn is_allocator_frame(name: &str) -> bool {
    ALLOCATOR_FRAMES.iter().any(|p| name.starts_with(p))
}

/// A block of one of the program's own pools.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolBlock {
    pub pool: Arc<str>,
    pub size: u64,
    pub born_ns: u64,
    pub tid: u32,
    pub stack: StackId,
}

/// Live and total figures for one allocation stack or thread.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tally {
    pub live_bytes: u64,
    pub live_count: u64,
    pub allocs: u64,
    pub frees: u64,
    pub allocated_bytes: u64,
}

impl Tally {
    /// A block that is live without its allocation having been seen.
    fn add_live(&mut self, size: u64) {
        self.live_bytes += size;
        self.live_count += 1;
    }

    fn add(&mut self, size: u64) {
        self.live_bytes += size;
        self.live_count += 1;
        self.allocs += 1;
        self.allocated_bytes += size;
    }

    fn remove(&mut self, size: u64) {
        self.live_bytes = self.live_bytes.saturating_sub(size);
        self.live_count = self.live_count.saturating_sub(1);
        self.frees += 1;
    }
}

/// Per-thread figures: what the thread allocated, and how its blocks were
/// freed. A producer/consumer pattern shows up as frees by other threads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadHeap {
    pub tally: Tally,
    /// Blocks this thread allocated that another thread freed.
    pub freed_by_others: u64,
    /// Blocks this thread freed (its own or others').
    pub frees_done: u64,
}

/// Summary of one page, for drawing at page granularity and above.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageHeap {
    /// Allocated bytes in the page.
    pub bytes: u32,
    /// Allocations that start in the page.
    pub starts: u32,
    /// The allocation with the most bytes in the page (its stack and thread),
    /// which gives the page its color when coloring by site or thread.
    pub top_stack: StackId,
    pub top_tid: u32,
    pub top_bytes: u32,
}

/// What a range of addresses holds, for one grid cell.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeapSummary {
    pub allocated: u64,
    pub count: u64,
    /// Bytes the allocator is known to have free (freed after tracing began).
    pub known_free: u64,
    pub top_stack: StackId,
    pub top_tid: u32,
}

/// How long frees are remembered for guarded apply.
const FREE_TOMBSTONES: usize = 4096;

/// A free seen lately, so that an allocation that happened before it but
/// is delivered after it is known to be gone already (see [`Heap::alloc`]).
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct RecentFree {
    addr: u64,
    ts: u64,
    tid: u32,
    /// No block was known at `addr` when the free came, so it was counted
    /// in `frees_of_unknown`, until its allocation turns up late.
    unknown: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Heap {
    allocs: BTreeMap<u64, Allocation>,
    pages: BTreeMap<u64, PageHeap>,
    stacks: HashMap<StackId, Stack>,
    sites: HashMap<StackId, Tally>,
    threads: HashMap<u32, ThreadHeap>,
    /// Ranges known to be free in the allocator: blocks freed while tracing,
    /// including blocks allocated before tracing whose size the free probe
    /// read from glibc's chunk header.
    known_free: RangeSet,
    /// Memory mapped while allocations were traced: everything the allocator
    /// did there is known, so nothing in it is unknown.
    fresh: RangeSet,
    /// Recent frees, oldest first.
    recent_frees: VecDeque<RecentFree>,
    /// Blocks evicted by a newer allocation that overlapped them, with the
    /// time of that allocation, oldest first: their own free may still
    /// arrive. A realloc releases its old block when it is entered but is
    /// reported when it returns, so another thread can be given the same
    /// address in between and be reported first.
    evictions: VecDeque<(u64, Allocation, u64)>,
    newest_free_ns: u64,
    total: Tally,
    /// When allocation tracing started; mappings older than this may hold
    /// blocks nobody told us about ("attach blind spot").
    pub since_ns: Option<u64>,
    /// Allocations evicted because a newer one overlapped them, whose own
    /// free has not arrived: it was missed (lost event) or happened before
    /// tracing started.
    pub inferred_frees: u64,
    /// Frees of blocks allocated before tracing started.
    pub frees_of_unknown: u64,
    /// Tracing started with the program itself: no block is unknown.
    all_known: bool,
    /// Free chunks of the latest heap walks that nothing has been allocated
    /// in since, by the address of their block: `(end, state)`.
    walked_free: BTreeMap<u64, (u64, ChunkState)>,
    /// Blocks of the program's own pools, reported through the annotation
    /// API. They usually lie inside blocks from malloc, so they are kept
    /// apart from those, with figures per pool.
    pool_blocks: BTreeMap<u64, PoolBlock>,
    pools: HashMap<Arc<str>, Tally>,
    /// The latest heap walk.
    pub last_walk: Option<WalkSummary>,
}

impl Heap {
    pub fn is_empty(&self) -> bool {
        self.since_ns.is_none() && self.allocs.is_empty()
    }

    pub fn start(&mut self, ts: u64) {
        self.since_ns.get_or_insert(ts);
    }

    /// Tracing starts together with a program (it was launched, or it
    /// executed a new one): every block it allocates will be seen, and
    /// whatever an earlier program had is gone. Stacks are kept, because
    /// their ids stay valid.
    pub fn restart(&mut self, ts: u64) {
        let stacks = std::mem::take(&mut self.stacks);
        *self = Heap { stacks, since_ns: Some(ts), all_known: true, ..Heap::default() };
    }

    /// Whether tracing started with the program, so that nothing is unknown.
    pub fn all_known(&self) -> bool {
        self.all_known
    }

    pub fn len(&self) -> usize {
        self.allocs.len()
    }

    pub fn total(&self) -> &Tally {
        &self.total
    }

    pub fn stack(&self, id: StackId) -> Option<&Stack> {
        self.stacks.get(&id)
    }

    pub fn stacks(&self) -> &HashMap<StackId, Stack> {
        &self.stacks
    }

    pub fn sites(&self) -> &HashMap<StackId, Tally> {
        &self.sites
    }

    pub fn threads(&self) -> &HashMap<u32, ThreadHeap> {
        &self.threads
    }

    pub fn add_stack(&mut self, id: StackId, frames: Vec<u64>) {
        self.stacks.entry(id).or_default().frames = frames;
    }

    pub fn name_stack(&mut self, id: StackId, names: Vec<Arc<str>>) {
        let st = self.stacks.entry(id).or_default();
        st.site_frame = names.iter().position(|n| !is_allocator_frame(n)).or(if names.is_empty() {
            None
        } else {
            Some(names.len() - 1)
        });
        st.names = names;
    }

    /// The allocation containing `addr`.
    pub fn at(&self, addr: u64) -> Option<(u64, &Allocation)> {
        self.allocs.range(..=addr).next_back().filter(|(a, al)| addr < *a + al.size.max(1)).map(|(a, al)| (*a, al))
    }

    /// Allocations that intersect `[start, end)`, in address order.
    pub fn overlapping(&self, start: u64, end: u64) -> impl Iterator<Item = (u64, &Allocation)> {
        let before = self
            .allocs
            .range(..start)
            .next_back()
            .filter(|(a, al)| *a + al.size.max(1) > start)
            .map(|(a, al)| (*a, al));
        let inside = self.allocs.range(start..end.max(start)).map(|(a, al)| (*a, al));
        before.into_iter().chain(inside)
    }

    /// Whether a block overlaps `[start, end)`: the last block starting
    /// before `end` is the only candidate that needs checking, as blocks do
    /// not overlap each other. One lookup.
    fn any_overlapping(&self, start: u64, end: u64) -> bool {
        self.allocs.range(..end.max(start + 1)).next_back().is_some_and(|(a, al)| a + al.size.max(1) > start)
    }

    pub fn next_after(&self, addr: u64) -> Option<(u64, &Allocation)> {
        self.allocs.range(addr.saturating_add(1)..).next().map(|(a, al)| (*a, al))
    }

    pub fn prev_before(&self, addr: u64) -> Option<(u64, &Allocation)> {
        self.allocs.range(..addr).next_back().map(|(a, al)| (*a, al))
    }

    pub fn allocations(&self) -> impl Iterator<Item = (u64, &Allocation)> {
        self.allocs.iter().map(|(a, al)| (*a, al))
    }

    /// Summary of `[start, end)`. Ranges of a page or more are answered from
    /// the page summaries; smaller ones from the allocations themselves.
    pub fn summary(&self, start: u64, end: u64) -> HeapSummary {
        let mut s = HeapSummary { known_free: self.known_free.covered(start, end), ..Default::default() };
        let mut top = 0u64;
        if end - start >= PAGE_SIZE && start.is_multiple_of(PAGE_SIZE) {
            for (_, p) in self.pages.range(start / PAGE_SIZE..end.div_ceil(PAGE_SIZE)) {
                s.allocated += p.bytes as u64;
                s.count += p.starts as u64;
                if p.top_bytes as u64 > top {
                    top = p.top_bytes as u64;
                    (s.top_stack, s.top_tid) = (p.top_stack, p.top_tid);
                }
            }
        } else {
            for (a, al) in self.overlapping(start, end) {
                let bytes = (a + al.size).min(end) - a.max(start);
                s.allocated += bytes;
                if a >= start {
                    s.count += 1;
                }
                if bytes > top {
                    top = bytes;
                    (s.top_stack, s.top_tid) = (al.stack, al.tid);
                }
            }
        }
        s.allocated = s.allocated.min(end - start);
        s
    }

    /// Bytes allocated in `[start, end)`.
    pub fn allocated_in(&self, start: u64, end: u64) -> u64 {
        self.overlapping(start, end).map(|(a, al)| (a + al.size).min(end) - a.max(start)).sum()
    }

    pub fn known_free(&self) -> &RangeSet {
        &self.known_free
    }

    /// `[start, end)` was mapped while allocations were traced.
    pub fn mark_fresh(&mut self, start: u64, end: u64) {
        if self.since_ns.is_some() {
            self.fresh.insert(start, end);
        }
    }

    /// Whether everything in `[start, end)` was mapped while tracing.
    pub fn is_fresh(&self, start: u64, end: u64) -> bool {
        self.all_known || self.fresh.covered(start, end) >= end - start
    }

    fn pages_of(addr: u64, size: u64) -> impl Iterator<Item = (u64, u64)> {
        let end = addr + size.max(1);
        (addr / PAGE_SIZE..end.div_ceil(PAGE_SIZE)).map(move |p| {
            let (ps, pe) = (p * PAGE_SIZE, (p + 1) * PAGE_SIZE);
            (p, end.min(pe) - addr.max(ps))
        })
    }

    fn add_to_pages(&mut self, addr: u64, al: &Allocation) {
        for (p, bytes) in Self::pages_of(addr, al.size) {
            let page = self.pages.entry(p).or_default();
            page.bytes += bytes as u32;
            if p == addr / PAGE_SIZE {
                page.starts += 1;
            }
            if bytes as u32 > page.top_bytes {
                (page.top_stack, page.top_tid, page.top_bytes) = (al.stack, al.tid, bytes as u32);
            }
        }
    }

    fn remove_from_pages(&mut self, addr: u64, al: &Allocation) {
        for (p, bytes) in Self::pages_of(addr, al.size) {
            let Some(page) = self.pages.get_mut(&p) else { continue };
            page.bytes = page.bytes.saturating_sub(bytes as u32);
            if p == addr / PAGE_SIZE {
                page.starts = page.starts.saturating_sub(1);
            }
            if page.bytes == 0 {
                self.pages.remove(&p);
                continue;
            }
            if page.top_stack == al.stack && page.top_tid == al.tid && page.top_bytes == bytes as u32 {
                // The page's largest block went away: find the new one.
                let (ps, pe) = (p * PAGE_SIZE, (p + 1) * PAGE_SIZE);
                let mut top = (NO_STACK, 0, 0u32);
                for (a, other) in self.overlapping(ps, pe) {
                    if a == addr {
                        continue;
                    }
                    let b = ((a + other.size).min(pe) - a.max(ps)) as u32;
                    if b > top.2 {
                        top = (other.stack, other.tid, b);
                    }
                }
                if let Some(page) = self.pages.get_mut(&p) {
                    (page.top_stack, page.top_tid, page.top_bytes) = top;
                }
            }
        }
    }

    fn take(&mut self, addr: u64) -> Option<Allocation> {
        let al = *self.allocs.get(&addr)?;
        self.remove_from_pages(addr, &al);
        self.allocs.remove(&addr);
        self.total.remove(al.size);
        self.sites.entry(al.stack).or_default().remove(al.size);
        self.threads.entry(al.tid).or_default().tally.remove(al.size);
        Some(al)
    }

    /// A block of `size` bytes at `addr` was allocated at `ts` by `tid`.
    pub fn alloc(&mut self, addr: u64, size: u64, tid: u32, stack: StackId, ts: u64) {
        self.start(ts);
        if addr == 0 {
            return;
        }
        // Freed after this allocation happened: already gone. Events of
        // different threads come in batches, one thread's possibly late
        // (the preload agent has a ring per thread), so a free by another
        // thread may come first and find no block. Its allocation was not
        // missed after all: the pair counts as an allocation and a free.
        if self.newest_free_ns > ts
            && let Some(f) = self.recent_frees.iter_mut().filter(|f| f.addr == addr && f.ts > ts).min_by_key(|f| f.ts)
        {
            if f.unknown {
                f.unknown = false;
                let freer = f.tid;
                self.frees_of_unknown -= 1;
                for t in [&mut self.total, self.sites.entry(stack).or_default()] {
                    t.add(size);
                    t.remove(size);
                }
                let owner = self.threads.entry(tid).or_default();
                owner.tally.add(size);
                owner.tally.remove(size);
                if freer != tid {
                    owner.freed_by_others += 1;
                }
                self.threads.entry(freer).or_default().frees_done += 1;
            }
            return;
        }
        let end = addr + size.max(1);
        // Usually nothing is there; only then is a list needed.
        if self.any_overlapping(addr, end) {
            self.evict_overlapping(addr, end, ts);
            if self.overlapping(addr, end).next().is_some() {
                // A newer block lives here: this one was freed in between.
                return;
            }
        }
        let al = Allocation { size, born_ns: ts, tid, stack };
        self.add_to_pages(addr, &al);
        self.allocs.insert(addr, al);
        self.known_free.remove(addr, end);
        self.forget_walked_free(addr, end);
        self.total.add(size);
        self.sites.entry(stack).or_default().add(size);
        self.threads.entry(tid).or_default().tally.add(size);
    }

    /// Before an allocation of `[addr, end)` at `ts`: evicts the older
    /// blocks there, whose frees were missed or are still to come, unless a
    /// newer block is there (then nothing changes).
    fn evict_overlapping(&mut self, addr: u64, end: u64, ts: u64) {
        let overlapping: Vec<(u64, Allocation)> = self.overlapping(addr, end).map(|(a, al)| (a, *al)).collect();
        if overlapping.iter().any(|(_, al)| al.born_ns > ts) {
            return;
        }
        for (a, old) in overlapping {
            self.take(a);
            // The walk stopped a thread inside malloc, and saw the block
            // this allocation reports: nothing was missed.
            if old.stack == WALKED && a == addr && ts - old.born_ns <= WALK_IN_PROGRESS_NS {
                continue;
            }
            self.inferred_frees += 1;
            self.evictions.push_back((a, old, ts));
            if self.evictions.len() > FREE_TOMBSTONES {
                self.evictions.pop_front();
            }
        }
    }

    /// `tid` freed the block at `addr` at `ts`. `size_hint` is the usable
    /// size glibc's chunk header gave, which matters for blocks allocated
    /// before tracing started.
    pub fn free(&mut self, addr: u64, size_hint: Option<u64>, tid: u32, ts: u64) {
        self.start(ts);
        if addr == 0 {
            return;
        }
        self.newest_free_ns = self.newest_free_ns.max(ts);
        if self.recent_frees.len() >= FREE_TOMBSTONES {
            self.recent_frees.pop_front();
        }
        let mut unknown = false;
        match self.allocs.get(&addr).map(|al| (al.born_ns, al.tid, al.size)) {
            Some((born, owner, size)) if born <= ts => {
                self.take(addr);
                self.known_free.insert(addr, addr + size.max(1));
                if owner != tid {
                    self.threads.entry(owner).or_default().freed_by_others += 1;
                }
                self.threads.entry(tid).or_default().frees_done += 1;
            }
            // This free belongs to an older block, which a newer one evicted
            // before the free arrived: pair them, nothing was lost.
            _ if self.pair_eviction(addr, tid, ts) => {}
            // A newer block: this free belongs to an older one, already gone.
            Some(_) => {}
            None => {
                unknown = true;
                self.frees_of_unknown += 1;
                if let Some(size) = size_hint {
                    self.known_free.insert(addr, addr + size);
                }
            }
        }
        self.recent_frees.push_back(RecentFree { addr, ts, tid, unknown });
    }

    /// Pairs a late free of `addr` at `ts` with the eviction of the block
    /// it frees, if there was one.
    fn pair_eviction(&mut self, addr: u64, tid: u32, ts: u64) -> bool {
        let Some(i) = self.evictions.iter().position(|(a, al, at)| *a == addr && al.born_ns <= ts && ts <= *at) else {
            return false;
        };
        let (_, al, _) = self.evictions.remove(i).expect("found above");
        self.inferred_frees -= 1;
        if al.tid != tid {
            self.threads.entry(al.tid).or_default().freed_by_others += 1;
        }
        self.threads.entry(tid).or_default().frees_done += 1;
        true
    }

    /// Forgets every allocation inside `[start, end)`, which is no longer
    /// mapped.
    pub fn forget_range(&mut self, start: u64, end: u64) {
        if self.allocs.is_empty() && self.known_free.is_empty() && self.fresh.is_empty() {
            return;
        }
        let inside: Vec<u64> = self.overlapping(start, end).map(|(a, _)| a).collect();
        for a in inside {
            self.take(a);
        }
        self.known_free.remove(start, end);
        self.fresh.remove(start, end);
        self.forget_walked_free(start, end);
        let pooled: Vec<u64> = self.pool_blocks_in(start, end).map(|(a, _)| a).collect();
        for a in pooled {
            self.take_pool_block(a);
        }
    }

    /// The program allocated `[addr, addr + size)` from its pool `pool` at
    /// `ts`. A block of the same pool there before was freed without the
    /// program saying so: it is replaced.
    pub fn pool_alloc(&mut self, pool: Arc<str>, addr: u64, size: u64, tid: u32, stack: StackId, ts: u64) {
        let end = addr + size.max(1);
        let stale: Vec<u64> = self.pool_blocks_in(addr, end).filter(|(_, b)| b.pool == pool).map(|(a, _)| a).collect();
        for a in stale {
            self.take_pool_block(a);
        }
        self.pools.entry(pool.clone()).or_default().add(size);
        self.pool_blocks.insert(addr, PoolBlock { pool, size, born_ns: ts, tid, stack });
    }

    /// The program freed its pool block at `addr`.
    pub fn pool_free(&mut self, pool: &str, addr: u64) {
        if self.pool_blocks.get(&addr).is_some_and(|b| &*b.pool == pool) {
            self.take_pool_block(addr);
        }
    }

    fn take_pool_block(&mut self, addr: u64) {
        if let Some(b) = self.pool_blocks.remove(&addr) {
            self.pools.entry(b.pool).or_default().remove(b.size);
        }
    }

    /// Pool blocks that intersect `[start, end)`, in address order.
    pub fn pool_blocks_in(&self, start: u64, end: u64) -> impl Iterator<Item = (u64, &PoolBlock)> {
        // Pool blocks may overlap (pools inside pools), so the one starting
        // last before `start` is not the only candidate: look back a bit.
        let before = self.pool_blocks.range(..start).rev().take(8).filter(move |(a, b)| **a + b.size.max(1) > start);
        let mut v: Vec<(u64, &PoolBlock)> = before.map(|(a, b)| (*a, b)).collect();
        v.reverse();
        v.into_iter().chain(self.pool_blocks.range(start..end.max(start)).map(|(a, b)| (*a, b)))
    }

    /// Live and total figures per pool.
    pub fn pools(&self) -> &HashMap<Arc<str>, Tally> {
        &self.pools
    }

    /// The state the latest walk found the free chunk containing `addr`
    /// in, with the chunk's block range, if nothing was allocated in that
    /// chunk since.
    pub fn walked_free_at(&self, addr: u64) -> Option<(u64, u64, ChunkState)> {
        self.walked_free.range(..=addr).next_back().filter(|(_, (end, _))| addr < *end).map(|(&s, &(e, st))| (s, e, st))
    }

    /// The free chunks of the latest walks that overlap `[start, end)` and
    /// nothing was allocated in since: `(block start, end, state)`.
    pub fn walked_free_in(&self, start: u64, end: u64) -> impl Iterator<Item = (u64, u64, ChunkState)> + '_ {
        let before = self.walked_free.range(..start).next_back().filter(|(_, (e, _))| *e > start);
        before.into_iter().chain(self.walked_free.range(start..end.max(start))).map(|(&s, &(e, st))| (s, e, st))
    }

    fn forget_walked_free(&mut self, start: u64, end: u64) {
        if self.walked_free.is_empty() {
            return;
        }
        let first = self.walked_free.range(..start).next_back().filter(|(_, (e, _))| *e > start).map(|(&s, _)| s);
        let inside: Vec<u64> = first.into_iter().chain(self.walked_free.range(start..end).map(|(&s, _)| s)).collect();
        for s in inside {
            self.walked_free.remove(&s);
        }
    }

    /// Applies what a walk of the allocator's records found at `ts` (see
    /// `crate::walk`). Blocks tracing knows stay as they are, with their
    /// call stacks. A block the walk finds and tracing never saw was
    /// allocated before tracing started; it is added with the walk's time
    /// and the `WALKED` stack. A block the model holds where the walk finds
    /// free memory was freed without the free being seen, or is being freed
    /// by a thread the walk stopped: it is evicted, and a free that arrives
    /// for it later pairs with the eviction, as for overlapping
    /// allocations. Free chunks become memory known to be free, and the
    /// walked regions become known: nothing in them is unknown any more.
    pub fn apply_walk(&mut self, walk: &HeapWalk, ts: u64) {
        self.start(ts);
        let mut summary = WalkSummary {
            ts_ns: ts,
            chunks: walk.chunks.len() as u64,
            stopped_ns: walk.stopped_ns,
            retries: walk.retries,
            skipped: walk.skipped.len() as u32,
            ..WalkSummary::default()
        };
        for &(start, end) in &walk.regions {
            self.fresh.insert(start, end);
        }
        // Blocks whose free was reported just before the walk: the walk can
        // stop a thread inside free, before glibc takes the chunk back.
        let being_freed: std::collections::HashSet<u64> = self
            .recent_frees
            .iter()
            .rev()
            .take_while(|f| f.ts + WALK_IN_PROGRESS_NS >= ts)
            .filter(|f| f.ts <= ts)
            .map(|f| f.addr)
            .collect();
        for c in &walk.chunks {
            let (block, end) = (c.block(), c.block() + c.usable());
            if c.state.is_free() {
                summary.free_bytes += c.size;
                summary.tcache_chunks += matches!(c.state, ChunkState::Tcache { .. }) as u64;
                summary.stale += self.evict_for_walk(block, c.addr + c.size, ts);
                self.known_free.insert(block, c.addr + c.size);
                self.walked_free.insert(block, (c.addr + c.size, c.state));
                continue;
            }
            summary.in_use += 1;
            if self.allocs.contains_key(&block) || being_freed.contains(&block) {
                continue;
            }
            summary.stale += self.evict_for_walk(block, end, ts);
            if self.any_overlapping(block, end) {
                // Newer than the walk.
                continue;
            }
            let (tid, stack) = match c.state {
                ChunkState::TcacheStruct { tid } => (tid, TCACHE_STRUCT),
                _ => (0, WALKED),
            };
            let al = Allocation { size: end - block, born_ns: ts, tid, stack };
            self.add_to_pages(block, &al);
            self.allocs.insert(block, al);
            self.known_free.remove(block, end);
            self.forget_walked_free(block, end);
            self.total.add_live(al.size);
            self.sites.entry(stack).or_default().add_live(al.size);
            self.threads.entry(tid).or_default().tally.add_live(al.size);
            summary.found += (stack == WALKED) as u64;
        }
        self.last_walk = Some(summary);
    }

    /// Before the walk's chunk `[start, end)` is recorded: evicts the blocks
    /// born at or before `ts` that overlap it, which the walk shows were
    /// freed, and returns how many there were.
    fn evict_for_walk(&mut self, start: u64, end: u64, ts: u64) -> u64 {
        if !self.any_overlapping(start, end) {
            return 0;
        }
        let stale: Vec<(u64, Allocation)> =
            self.overlapping(start, end).filter(|(_, al)| al.born_ns <= ts).map(|(a, al)| (a, *al)).collect();
        for &(a, old) in &stale {
            self.take(a);
            self.inferred_frees += 1;
            self.evictions.push_back((a, old, ts));
            if self.evictions.len() > FREE_TOMBSTONES {
                self.evictions.pop_front();
            }
        }
        stale.len() as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocations_frees_and_tallies() {
        let mut h = Heap::default();
        h.alloc(0x1000, 100, 1, 7, 10);
        h.alloc(0x2000, 5000, 2, 8, 11);
        assert_eq!(h.total().live_bytes, 5100);
        assert_eq!(h.at(0x1063).map(|(a, _)| a), Some(0x1000));
        assert!(h.at(0x1064).is_none());
        // Thread 2 frees thread 1's block: a cross-thread free.
        h.free(0x1000, None, 2, 12);
        assert_eq!(h.threads()[&1].freed_by_others, 1);
        assert_eq!(h.sites()[&7].live_bytes, 0);
        assert_eq!(h.known_free().covered(0x1000, 0x2000), 100);
        assert_eq!(h.summary(0x2000, 0x4000).allocated, 5000);
        assert_eq!(h.summary(0x3000, 0x3100).allocated, 0x100);
    }

    #[test]
    fn page_summaries_follow_the_largest_block() {
        let mut h = Heap::default();
        h.alloc(0x1000, 0x100, 1, 1, 1);
        h.alloc(0x1100, 0x800, 2, 2, 2);
        let s = h.summary(0x1000, 0x2000);
        assert_eq!((s.allocated, s.count, s.top_stack), (0x900, 2, 2));
        h.free(0x1100, None, 2, 3);
        let s = h.summary(0x1000, 0x2000);
        assert_eq!((s.allocated, s.top_stack, s.top_tid), (0x100, 1, 1));
    }

    #[test]
    fn late_events_do_not_undo_newer_ones() {
        let mut h = Heap::default();
        // Thread 1 frees p at 20; thread 2 gets p back at 30. The free is
        // delivered last.
        h.alloc(0x5000, 64, 1, 1, 10);
        h.alloc(0x5000, 64, 2, 2, 30);
        h.free(0x5000, None, 1, 20);
        assert_eq!(h.at(0x5000).map(|(_, al)| al.tid), Some(2));
        // The overlap evicted the old block, and the late free explains it.
        assert_eq!((h.inferred_frees, h.frees_of_unknown), (0, 0), "nothing was lost");
        // An allocation delivered after its own free is not resurrected,
        // and the free that came first, finding no block, turns out not to
        // have been of an unknown block: the pair is an allocation and a
        // free, by the threads that made them.
        let before = *h.total();
        h.free(0x9000, None, 3, 50);
        assert_eq!(h.frees_of_unknown, 1);
        h.alloc(0x9000, 64, 1, 7, 40);
        assert!(h.at(0x9000).is_none());
        assert_eq!(h.frees_of_unknown, 0, "its allocation came late");
        let t = h.total();
        assert_eq!((t.allocs, t.frees, t.live_count), (before.allocs + 1, before.frees + 1, before.live_count));
        let site = h.sites()[&7];
        assert_eq!((site.allocs, site.frees, site.live_bytes, site.allocated_bytes), (1, 1, 0, 64));
        assert_eq!(h.threads()[&1].freed_by_others, 1);
        assert_eq!(h.threads()[&3].frees_done, 1);
        // A free whose block is never seen stays one.
        h.free(0xa000, None, 3, 60);
        h.alloc(0xb000, 64, 1, 7, 55);
        assert_eq!(h.frees_of_unknown, 1);
    }

    fn walk(chunks: &[(u64, u64, ChunkState)]) -> HeapWalk {
        use crate::walk::Chunk;
        let chunks: Vec<Chunk> = chunks.iter().map(|&(addr, size, state)| Chunk { addr, size, state }).collect();
        let end = chunks.last().map_or(0, |c| c.addr + c.size);
        HeapWalk { regions: vec![(chunks[0].addr, end)], chunks, ..HeapWalk::default() }
    }

    #[test]
    fn a_walk_finds_the_blocks_from_before_tracing_and_keeps_the_traced_ones() {
        let mut h = Heap::default();
        h.start(10);
        h.alloc(0x1050, 0x20, 3, 5, 12);
        let w = walk(&[
            (0x1000, 0x40, ChunkState::InUse),
            (0x1040, 0x30, ChunkState::InUse),
            (0x1070, 0x50, ChunkState::Tcache { tid: 3 }),
            (0x10c0, 0x40, ChunkState::Binned),
            (0x1100, 0x300, ChunkState::TcacheStruct { tid: 3 }),
            (0x1400, 0xc00, ChunkState::Top),
        ]);
        assert!(!h.is_fresh(0x1000, 0x2000), "from before tracing");
        h.apply_walk(&w, 20);
        assert!(h.is_fresh(0x1000, 0x2000), "the walk accounts for all of it");
        // Found: usable size is the chunk without its header, plus the
        // first word of the next header.
        let (a, al) = h.at(0x1010).unwrap();
        assert_eq!((a, al.size, al.stack, al.born_ns), (0x1010, 0x38, WALKED, 20));
        assert_eq!(h.at(0x1050).map(|(_, al)| (al.stack, al.size)), Some((5, 0x20)), "traced, kept");
        assert_eq!(h.at(0x1110).map(|(_, al)| (al.stack, al.tid)), Some((TCACHE_STRUCT, 3)));
        assert_eq!(h.walked_free_at(0x1090).map(|(s, _, st)| (s, st)), Some((0x1080, ChunkState::Tcache { tid: 3 })));
        assert_eq!(h.known_free().covered(0x1000, 0x2000), 0x40 + 0x30 + 0xbf0);
        let s = h.last_walk.unwrap();
        // The cache structure is glibc's own, not a block of the program.
        assert_eq!((s.chunks, s.in_use, s.found, s.stale, s.tcache_chunks), (6, 3, 1, 0, 1));
        // A block found by the walk is freed like any other, and the
        // tallies do not count it as an allocation seen.
        h.free(0x1010, None, 4, 30);
        assert_eq!((h.frees_of_unknown, h.total().allocs, h.total().live_count), (0, 1, 2));
        // Allocating in a walked free chunk retires what the walk said of it.
        h.alloc(0x1080, 0x40, 3, 5, 31);
        assert!(h.walked_free_at(0x1090).is_none());
    }

    #[test]
    fn a_walk_settles_with_calls_it_interrupted() {
        let mut h = Heap::default();
        h.start(10);
        // Freed without the free being seen yet: the walk evicts it, and the
        // free arriving later pairs with the eviction.
        h.alloc(0x2010, 0x20, 1, 5, 11);
        // A free reported just before the walk, of a chunk glibc had not
        // taken back yet: the walk sees it in use, and must not revive it.
        h.alloc(0x3010, 0x20, 1, 5, 12);
        h.free(0x3010, None, 1, 19);
        h.apply_walk(
            &walk(&[
                (0x2000, 0x30, ChunkState::Tcache { tid: 1 }),
                (0x2030, 0xfd0, ChunkState::InUse),
                (0x3000, 0x30, ChunkState::InUse),
                (0x3030, 0x1000, ChunkState::Top),
            ]),
            20,
        );
        assert!(h.at(0x2010).is_none());
        assert_eq!(h.inferred_frees, 1, "looks like a missed free for now");
        h.free(0x2010, None, 1, 18);
        assert_eq!((h.inferred_frees, h.frees_of_unknown), (0, 0), "paired");
        assert!(h.at(0x3010).is_none(), "being freed");
        // A malloc in progress at the walk: the walk found its block, and
        // its report replaces that block without counting a missed free.
        assert_eq!(h.at(0x2040).map(|(_, al)| al.stack), Some(WALKED));
        h.alloc(0x2040, 0xf00, 2, 6, 21);
        assert_eq!(h.at(0x2040).map(|(_, al)| (al.stack, al.size)), Some((6, 0xf00)));
        assert_eq!(h.inferred_frees, 0);
    }

    #[test]
    fn sites_skip_allocator_frames() {
        let mut h = Heap::default();
        h.add_stack(3, vec![1, 2, 3]);
        h.name_stack(3, vec!["operator new(unsigned long)".into(), "Cache::grow()".into(), "main".into()]);
        assert_eq!(h.stack(3).and_then(|s| s.site()), Some("Cache::grow()"));
    }

    #[test]
    fn a_realloc_reported_after_the_reuse_of_its_old_block_loses_nothing() {
        // Thread 1 reallocs p into q: p is released at 10, the call returns
        // at 40. Thread 2 is given p at 20 and frees it at 30. In time
        // order of the events (the realloc is stamped at its return), the
        // reuse comes first and evicts thread 1's block.
        let mut h = Heap::default();
        let (p, q) = (0x1000, 0x2000);
        h.alloc(p, 100, 1, 1, 5);
        h.alloc(p, 80, 2, 2, 20);
        assert_eq!(h.inferred_frees, 1, "looks like a loss for now");
        h.free(p, None, 2, 30);
        h.free(p, None, 1, 10); // the realloc's release
        h.alloc(q, 200, 1, 1, 40);
        assert_eq!((h.inferred_frees, h.frees_of_unknown), (0, 0), "paired");
        assert_eq!(h.total().live_bytes, 200);
        assert_eq!(h.threads()[&1].frees_done, 1);
        // The same when thread 2 still holds the block.
        h.alloc(p, 64, 2, 2, 50);
        h.alloc(p, 32, 3, 3, 60);
        h.free(p, None, 2, 55);
        assert_eq!((h.inferred_frees, h.frees_of_unknown), (0, 0));
        assert_eq!(h.total().live_bytes, 232);
    }
}
