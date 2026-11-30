//! The allocator layer: which blocks the program got from malloc and its
//! relatives, from where in the code, by which thread.
//!
//! Everything is kept page by page, in one ordered map: the blocks that
//! start in a page, the block that reaches into it from an earlier page
//! (blocks never overlap, so there is at most one), the bytes of it known
//! to be free, and a summary for drawing at coarse zoom (allocated bytes,
//! number of blocks, and the site and thread with the most bytes in it). An
//! allocation or a free of a block within one page, the usual case, costs
//! one lookup in that map; a program allocating millions of times a second
//! needs that. A frame of the map costs one lookup per page shown, not one
//! per block.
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

/// The C library's functions that make a system call changing the
/// address space for their caller (`syscall` makes any).
pub const MAPPING_CALLS: &[&str] = &[
    "mmap",
    "mmap64",
    "__mmap",
    "__mmap64",
    "munmap",
    "__munmap",
    "mprotect",
    "__mprotect",
    "pkey_mprotect",
    "mremap",
    "__mremap",
    "madvise",
    "__madvise",
    "brk",
    "__brk",
    "sbrk",
    "__sbrk",
    "syscall",
];

/// Whether `name` (a frame's function) is one of [`MAPPING_CALLS`].
pub fn is_mapping_call(name: &str) -> bool {
    MAPPING_CALLS.contains(&name)
}

/// Whether `path` is the C library, the dynamic loader or mviewer's own
/// preload agent (a memory file, `/memfd:libmv_agent.so`), whose code
/// makes system calls on behalf of the program: their frames in a call
/// stack are the means, not the reason. The internal functions of a
/// stripped C library have no names, so they are recognized by the file
/// they are in.
pub fn is_system_library(path: &str) -> bool {
    let file = path.rsplit(['/', ':']).next().unwrap_or(path);
    ["libc.so", "libc-", "ld-linux", "ld-musl", "ld.so", "libpthread", "libmv_agent"]
        .iter()
        .any(|p| file.starts_with(p))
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

/// A hash map with a fast hash, for the small integer keys of the tallies
/// (call stacks, threads), which are looked up for every event.
pub type FastMap<K, V> = HashMap<K, V, foldhash::fast::FixedState>;

/// The block of an earlier page that reaches into a page: its range, and
/// what the page summary needs of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Incoming {
    start: u64,
    end: u64,
    stack: StackId,
    tid: u32,
}

/// What the heap knows of one page: the live blocks that start in it, the
/// block that reaches into it from an earlier page (blocks never overlap,
/// so there is at most one), the bytes of it known to be free, and a
/// summary for drawing it at page granularity and above.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Page {
    /// Live blocks starting in the page, in address order.
    blocks: Vec<(u64, Allocation)>,
    incoming: Option<Incoming>,
    /// Byte ranges of the page known to be free in the allocator, as
    /// offsets in the page (the end may be the page size): sorted, disjoint
    /// and not touching. They are kept apart from the blocks, as they were
    /// learned apart: a heap walk can report a free chunk where a block
    /// allocated after it still lives.
    free: Vec<(u16, u16)>,
    /// Bytes of live blocks in the page, the incoming one's included.
    bytes: u32,
    /// The live block with the most bytes in the page, which gives the
    /// page its color when coloring by site or thread.
    top_stack: StackId,
    top_tid: u32,
    top_bytes: u32,
}

impl Page {
    fn is_empty(&self) -> bool {
        self.blocks.is_empty() && self.incoming.is_none() && self.free.is_empty()
    }

    /// Inserts a block at position `i`. The first block of a page gets a
    /// list of exactly one: a list grows to four at once otherwise, and in
    /// a sparse heap (a block every page or two) that was 96 bytes a page.
    fn insert_block(&mut self, i: usize, addr: u64, al: Allocation) {
        if self.blocks.capacity() == 0 {
            self.blocks.reserve_exact(1);
        }
        self.blocks.insert(i, (addr, al));
    }

    /// Adds `bytes` of a block of `stack` and `tid` to the summary.
    fn add_bytes(&mut self, bytes: u32, stack: StackId, tid: u32) {
        self.bytes += bytes;
        if bytes > self.top_bytes {
            (self.top_stack, self.top_tid, self.top_bytes) = (stack, tid, bytes);
        }
    }

    /// Takes `bytes` of a block of `stack` and `tid` out of the summary,
    /// whose blocks no longer hold it. When it was the page's largest
    /// block, the next largest is found among the remaining ones.
    fn remove_bytes(&mut self, base: u64, bytes: u32, stack: StackId, tid: u32) {
        self.bytes = self.bytes.saturating_sub(bytes);
        if self.bytes == 0 {
            (self.top_stack, self.top_tid, self.top_bytes) = (NO_STACK, 0, 0);
            return;
        }
        if (self.top_stack, self.top_tid, self.top_bytes) != (stack, tid, bytes) {
            return;
        }
        let end = base + PAGE_SIZE;
        let mut top = (NO_STACK, 0, 0u32);
        if let Some(inc) = self.incoming {
            top = (inc.stack, inc.tid, (inc.end.min(end) - base) as u32);
        }
        for (a, al) in &self.blocks {
            let b = ((a + al.size).min(end) - a) as u32;
            if b > top.2 {
                top = (al.stack, al.tid, b);
            }
        }
        (self.top_stack, self.top_tid, self.top_bytes) = top;
    }

    /// Marks `[lo, hi)` of the page known to be free.
    fn insert_free(&mut self, mut lo: u16, mut hi: u16) {
        if lo >= hi {
            return;
        }
        // Absorb the pieces that overlap or touch it.
        let first = self.free.partition_point(|&(_, e)| e < lo);
        let mut last = first;
        while last < self.free.len() && self.free[last].0 <= hi {
            (lo, hi) = (lo.min(self.free[last].0), hi.max(self.free[last].1));
            last += 1;
        }
        if last == first + 1 {
            self.free[first] = (lo, hi);
        } else {
            self.free.splice(first..last, [(lo, hi)]);
        }
    }

    /// `[lo, hi)` of the page is no longer known to be free.
    fn remove_free(&mut self, lo: u16, hi: u16) {
        if lo >= hi || self.free.is_empty() {
            return;
        }
        let first = self.free.partition_point(|&(_, e)| e <= lo);
        let last = first + self.free[first..].partition_point(|&(s, _)| s < hi);
        if first == last {
            return;
        }
        let (s, e) = (self.free[first].0, self.free[last - 1].1);
        match (s < lo, e > hi) {
            (false, false) => drop(self.free.drain(first..last)),
            (true, false) => drop(self.free.splice(first..last, [(s, lo)])),
            (false, true) => drop(self.free.splice(first..last, [(hi, e)])),
            (true, true) => drop(self.free.splice(first..last, [(s, lo), (hi, e)])),
        }
    }

    /// Bytes of `[lo, hi)` of the page known to be free.
    fn free_in(&self, lo: u16, hi: u16) -> u64 {
        let first = self.free.partition_point(|&(_, e)| e <= lo);
        self.free[first..].iter().take_while(|&&(s, _)| s < hi).map(|&(s, e)| (e.min(hi) - s.max(lo)) as u64).sum()
    }
}

/// The pages `[addr, end)` touches, each with the offsets of the part in
/// it: `(page, lo, hi)`.
fn page_parts(addr: u64, end: u64) -> impl Iterator<Item = (u64, u16, u16)> {
    (addr / PAGE_SIZE..end.div_ceil(PAGE_SIZE)).map(move |p| {
        let base = p * PAGE_SIZE;
        (p, (addr.max(base) - base) as u16, (end.min(base + PAGE_SIZE) - base) as u16)
    })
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
    /// The live blocks and the memory known to be free, page by page.
    pages: BTreeMap<u64, Page>,
    /// Number of live blocks.
    count: usize,
    stacks: FastMap<StackId, Stack>,
    sites: FastMap<StackId, Tally>,
    threads: FastMap<u32, ThreadHeap>,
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
        self.since_ns.is_none() && self.count == 0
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
        self.count
    }

    pub fn total(&self) -> &Tally {
        &self.total
    }

    pub fn stack(&self, id: StackId) -> Option<&Stack> {
        self.stacks.get(&id)
    }

    pub fn stacks(&self) -> &FastMap<StackId, Stack> {
        &self.stacks
    }

    pub fn sites(&self) -> &FastMap<StackId, Tally> {
        &self.sites
    }

    pub fn threads(&self) -> &FastMap<u32, ThreadHeap> {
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

    /// The live block starting at `addr`.
    fn block(&self, addr: u64) -> Option<&Allocation> {
        let page = self.pages.get(&(addr / PAGE_SIZE))?;
        page.blocks.binary_search_by_key(&addr, |(a, _)| *a).ok().map(|i| &page.blocks[i].1)
    }

    /// The last block starting at or before `addr` (with `inclusive`) or
    /// before it, if it reaches `addr`. A block reaching `addr` starts in
    /// its page, or is the block reaching into that page.
    fn reaching(&self, addr: u64, inclusive: bool) -> Option<(u64, &Allocation)> {
        let page = self.pages.get(&(addr / PAGE_SIZE))?;
        let i = page.blocks.partition_point(|(a, _)| *a < addr || (inclusive && *a == addr));
        let (a, al) = match i {
            0 => {
                let inc = page.incoming?;
                (inc.start, self.block(inc.start)?)
            }
            _ => (page.blocks[i - 1].0, &page.blocks[i - 1].1),
        };
        (a + al.size.max(1) > addr).then_some((a, al))
    }

    /// The allocation containing `addr`.
    pub fn at(&self, addr: u64) -> Option<(u64, &Allocation)> {
        self.reaching(addr, true)
    }

    /// Allocations that intersect `[start, end)`, in address order.
    pub fn overlapping(&self, start: u64, end: u64) -> impl Iterator<Item = (u64, &Allocation)> {
        let before = self.reaching(start, false);
        let inside = (start < end)
            .then(|| self.pages.range(start / PAGE_SIZE..=(end - 1) / PAGE_SIZE))
            .into_iter()
            .flatten()
            .flat_map(move |(_, p)| {
                let first = p.blocks.partition_point(|(a, _)| *a < start);
                p.blocks[first..].iter().take_while(move |(a, _)| *a < end)
            })
            .map(|(a, al)| (*a, al));
        before.into_iter().chain(inside)
    }

    /// Whether a block overlaps `[start, end)`.
    fn any_overlapping(&self, start: u64, end: u64) -> bool {
        self.overlapping(start, end.max(start + 1)).next().is_some()
    }

    pub fn next_after(&self, addr: u64) -> Option<(u64, &Allocation)> {
        self.pages
            .range(addr / PAGE_SIZE..)
            .flat_map(|(_, p)| p.blocks.iter())
            .find(|(a, _)| *a > addr)
            .map(|(a, al)| (*a, al))
    }

    pub fn prev_before(&self, addr: u64) -> Option<(u64, &Allocation)> {
        self.pages
            .range(..=addr / PAGE_SIZE)
            .rev()
            .flat_map(|(_, p)| p.blocks.iter().rev())
            .find(|(a, _)| *a < addr)
            .map(|(a, al)| (*a, al))
    }

    pub fn allocations(&self) -> impl Iterator<Item = (u64, &Allocation)> {
        self.pages.values().flat_map(|p| p.blocks.iter().map(|(a, al)| (*a, al)))
    }

    /// Summary of `[start, end)`. Ranges of a page or more are answered from
    /// the page summaries; smaller ones from the allocations themselves.
    pub fn summary(&self, start: u64, end: u64) -> HeapSummary {
        let mut s = HeapSummary { known_free: self.known_free_in(start, end), ..Default::default() };
        let mut top = 0u64;
        if end - start >= PAGE_SIZE && start.is_multiple_of(PAGE_SIZE) {
            for (_, p) in self.pages.range(start / PAGE_SIZE..end.div_ceil(PAGE_SIZE)) {
                s.allocated += p.bytes as u64;
                s.count += p.blocks.len() as u64;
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

    /// The live block with the most bytes in `[start, end)`: the one whose
    /// site and thread [`Heap::summary`] gives, for coloring a cell by the
    /// block's age or size. For a range of pages, the page summaries say which
    /// page holds it and by its site, thread and bytes in that page which block
    /// it is; only that page's blocks are looked at.
    pub fn largest_block(&self, start: u64, end: u64) -> Option<(u64, Allocation)> {
        if end - start >= PAGE_SIZE && start.is_multiple_of(PAGE_SIZE) {
            let mut best: Option<(u64, &Page)> = None;
            for (&p, page) in self.pages.range(start / PAGE_SIZE..end.div_ceil(PAGE_SIZE)) {
                if page.top_bytes > best.map_or(0, |(_, b)| b.top_bytes) {
                    best = Some((p, page));
                }
            }
            let (p, page) = best?;
            let (base, page_end) = (p * PAGE_SIZE, (p + 1) * PAGE_SIZE);
            let top = (page.top_stack, page.top_tid, page.top_bytes);
            if let Some(inc) = page.incoming
                && (inc.stack, inc.tid, (inc.end.min(page_end) - base) as u32) == top
            {
                let first = self.pages.get(&(inc.start / PAGE_SIZE))?;
                let i = first.blocks.binary_search_by_key(&inc.start, |(a, _)| *a).ok()?;
                return Some(first.blocks[i]);
            }
            page.blocks
                .iter()
                .find(|(a, al)| (al.stack, al.tid, ((a + al.size.max(1)).min(page_end) - a) as u32) == top)
                .copied()
        } else {
            let mut best = None;
            let mut top = 0;
            for (a, al) in self.overlapping(start, end) {
                let bytes = (a + al.size).min(end) - a.max(start);
                if bytes > top {
                    (top, best) = (bytes, Some((a, *al)));
                }
            }
            best
        }
    }

    /// Bytes allocated in `[start, end)`.
    pub fn allocated_in(&self, start: u64, end: u64) -> u64 {
        self.overlapping(start, end).map(|(a, al)| (a + al.size).min(end) - a.max(start)).sum()
    }

    /// Bytes of `[start, end)` known to be free in the allocator.
    pub fn known_free_in(&self, start: u64, end: u64) -> u64 {
        if start >= end {
            return 0;
        }
        self.pages
            .range(start / PAGE_SIZE..=(end - 1) / PAGE_SIZE)
            .filter(|(_, p)| !p.free.is_empty())
            .map(|(&p, page)| {
                let base = p * PAGE_SIZE;
                let lo = (start.max(base) - base) as u16;
                let hi = (end.min(base + PAGE_SIZE) - base) as u16;
                page.free_in(lo, hi)
            })
            .sum()
    }

    /// `[start, end)` is known to be free in the allocator.
    fn insert_free(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        for (p, lo, hi) in page_parts(start, end) {
            self.pages.entry(p).or_default().insert_free(lo, hi);
        }
    }

    /// `[start, end)` is no longer known to be free.
    fn remove_free(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        let mut emptied = Vec::new();
        for (&p, page) in self.pages.range_mut(start / PAGE_SIZE..=(end - 1) / PAGE_SIZE) {
            if page.free.is_empty() {
                continue;
            }
            let base = p * PAGE_SIZE;
            page.remove_free((start.max(base) - base) as u16, (end.min(base + PAGE_SIZE) - base) as u16);
            if page.is_empty() {
                emptied.push(p);
            }
        }
        for p in emptied {
            self.pages.remove(&p);
        }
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

    /// Records a live block at `addr`, which nothing overlaps, in the pages
    /// it covers. Its tallies are the caller's.
    fn insert_block(&mut self, addr: u64, al: Allocation) {
        let end = addr + al.size.max(1);
        let first = addr / PAGE_SIZE;
        for (p, lo, hi) in page_parts(addr, end) {
            let page = self.pages.entry(p).or_default();
            if p == first {
                let i = page.blocks.partition_point(|(a, _)| *a < addr);
                page.insert_block(i, addr, al);
            } else {
                page.incoming = Some(Incoming { start: addr, end, stack: al.stack, tid: al.tid });
            }
            page.add_bytes((hi - lo) as u32, al.stack, al.tid);
        }
        self.count += 1;
    }

    /// Takes the live block at `addr` out of the pages it covers. Its
    /// tallies are the caller's.
    fn remove_block(&mut self, addr: u64) -> Option<Allocation> {
        let first = addr / PAGE_SIZE;
        let page = self.pages.get_mut(&first)?;
        let i = page.blocks.binary_search_by_key(&addr, |(a, _)| *a).ok()?;
        let (_, al) = page.blocks.remove(i);
        let end = addr + al.size.max(1);
        let mut emptied = Vec::new();
        for (p, lo, hi) in page_parts(addr, end) {
            let Some(page) = self.pages.get_mut(&p) else { continue };
            if p != first {
                page.incoming = None;
            }
            page.remove_bytes(p * PAGE_SIZE, (hi - lo) as u32, al.stack, al.tid);
            if page.is_empty() {
                emptied.push(p);
            }
        }
        for p in emptied {
            self.pages.remove(&p);
        }
        self.count -= 1;
        Some(al)
    }

    fn take(&mut self, addr: u64) -> Option<Allocation> {
        let al = self.remove_block(addr)?;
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
        let al = Allocation { size, born_ns: ts, tid, stack };
        if !self.alloc_in_one_page(addr, end, al) {
            // Usually nothing is there; only then is a list needed.
            if self.any_overlapping(addr, end) {
                self.evict_overlapping(addr, end, ts);
                if self.overlapping(addr, end).next().is_some() {
                    // A newer block lives here: this one was freed in between.
                    return;
                }
            }
            self.insert_block(addr, al);
            self.remove_free(addr, end);
        }
        self.forget_walked_free(addr, end);
        self.total.add(size);
        self.sites.entry(stack).or_default().add(size);
        self.threads.entry(tid).or_default().tally.add(size);
    }

    /// The usual allocation: a block within one page, where nothing lives.
    /// Records it with one lookup of the page, and says whether it did.
    fn alloc_in_one_page(&mut self, addr: u64, end: u64, al: Allocation) -> bool {
        let p = addr / PAGE_SIZE;
        let base = p * PAGE_SIZE;
        if end > base + PAGE_SIZE {
            return false;
        }
        let page = self.pages.entry(p).or_default();
        // Blocks do not overlap, so the last one starting before `end` is
        // the only one that may reach `addr`; before all of them, the one
        // reaching into the page.
        let i = page.blocks.partition_point(|(a, _)| *a < end);
        let blocked = match i {
            0 => page.incoming.is_some_and(|inc| inc.end > addr),
            _ => page.blocks[i - 1].0 + page.blocks[i - 1].1.size.max(1) > addr,
        };
        if blocked {
            return false;
        }
        page.insert_block(i, addr, al);
        page.add_bytes((end - addr) as u32, al.stack, al.tid);
        page.remove_free((addr - base) as u16, (end - base) as u16);
        self.count += 1;
        true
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
        match self.free_in_one_page(addr, ts) {
            Some(al) => self.count_free(al, tid),
            None => match self.block(addr).map(|al| (al.born_ns, al.size)) {
                Some((born, size)) if born <= ts => {
                    let al = self.remove_block(addr).expect("found above");
                    self.insert_free(addr, addr + size.max(1));
                    self.count_free(al, tid);
                }
                // This free belongs to an older block, which a newer one
                // evicted before the free arrived: pair them, nothing was
                // lost.
                _ if self.pair_eviction(addr, tid, ts) => {}
                // A newer block: this free belongs to an older one, already
                // gone.
                Some(_) => {}
                None => {
                    unknown = true;
                    self.frees_of_unknown += 1;
                    if let Some(size) = size_hint {
                        self.insert_free(addr, addr + size);
                    }
                }
            },
        }
        self.recent_frees.push_back(RecentFree { addr, ts, tid, unknown });
    }

    /// The usual free: of a block within one page, allocated at or before
    /// `ts`. Takes it out and marks its memory free with one lookup of the
    /// page, and returns it; otherwise changes nothing.
    fn free_in_one_page(&mut self, addr: u64, ts: u64) -> Option<Allocation> {
        let p = addr / PAGE_SIZE;
        let base = p * PAGE_SIZE;
        let page = self.pages.get_mut(&p)?;
        let i = page.blocks.binary_search_by_key(&addr, |(a, _)| *a).ok()?;
        let al = page.blocks[i].1;
        let end = addr + al.size.max(1);
        if al.born_ns > ts || end > base + PAGE_SIZE {
            return None;
        }
        page.blocks.remove(i);
        page.remove_bytes(base, (end - addr) as u32, al.stack, al.tid);
        page.insert_free((addr - base) as u16, (end - base) as u16);
        self.count -= 1;
        Some(al)
    }

    /// The tallies of a free by `tid` of the block `al`.
    fn count_free(&mut self, al: Allocation, tid: u32) {
        self.total.remove(al.size);
        self.sites.entry(al.stack).or_default().remove(al.size);
        self.threads.entry(al.tid).or_default().tally.remove(al.size);
        if al.tid != tid {
            self.threads.entry(al.tid).or_default().freed_by_others += 1;
        }
        self.threads.entry(tid).or_default().frees_done += 1;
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
        if self.pages.is_empty() && self.fresh.is_empty() {
            return;
        }
        let inside: Vec<u64> = self.overlapping(start, end).map(|(a, _)| a).collect();
        for a in inside {
            self.take(a);
        }
        self.remove_free(start, end);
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
                self.insert_free(block, c.addr + c.size);
                self.walked_free.insert(block, (c.addr + c.size, c.state));
                continue;
            }
            summary.in_use += 1;
            if self.block(block).is_some() || being_freed.contains(&block) {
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
            self.insert_block(block, al);
            self.remove_free(block, end);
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
        assert_eq!(h.known_free_in(0x1000, 0x2000), 100);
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
    fn the_largest_block_is_the_one_the_summary_names() {
        let mut h = Heap::default();
        // A page with three blocks, and a large block reaching from the
        // page before into the next two.
        h.alloc(0x10010, 0x40, 1, 1, 100);
        h.alloc(0x10100, 0x300, 2, 2, 200);
        h.alloc(0x10500, 0x20, 3, 3, 300);
        h.alloc(0x11f00, 0x1800, 4, 4, 400);
        let (a, al) = h.largest_block(0x10000, 0x11000).unwrap();
        assert_eq!((a, al.size, al.born_ns), (0x10100, 0x300, 200));
        // The second page: its own part of the large block is the largest.
        let (a, al) = h.largest_block(0x12000, 0x13000).unwrap();
        assert_eq!((a, al.size, al.tid), (0x11f00, 0x1800, 4), "found through the page it starts in");
        // Several pages: the page with the largest block, as the summary.
        let s = h.summary(0x10000, 0x14000);
        let (_, al) = h.largest_block(0x10000, 0x14000).unwrap();
        assert_eq!((al.stack, al.tid), (s.top_stack, s.top_tid));
        // Less than a page: the block with the most bytes in it.
        let (a, _) = h.largest_block(0x10000, 0x10200).unwrap();
        assert_eq!(a, 0x10100);
        assert_eq!(h.largest_block(0x20000, 0x21000), None);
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
        assert_eq!(h.known_free_in(0x1000, 0x2000), 0x40 + 0x30 + 0xbf0);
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

    /// Random allocations, frees, unmaps and walks, some of blocks spanning
    /// pages, some delivered out of order: what the pages say must agree
    /// with the blocks themselves.
    #[test]
    fn pages_agree_with_their_blocks() {
        let mut rng = 0x2545_f491_4f6c_dd1du64;
        let mut next = |n: u64| {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng % n
        };
        let base = 0x40_0000u64;
        let mut h = Heap::default();
        let mut ts = 100;
        for step in 0..30_000 {
            ts += 1 + next(10);
            let t = if next(6) == 0 { ts - next(50).min(ts) } else { ts };
            let addr = base + 16 * next(40 * PAGE_SIZE / 16);
            match next(20) {
                0..=8 => {
                    let size = if next(8) == 0 { 1 + next(3 * PAGE_SIZE) } else { 1 + next(500) };
                    h.alloc(addr, size, 1 + next(3) as u32, 1 + next(5) as u32, t);
                }
                9..=16 => {
                    let a = h.next_after(addr).map_or(addr, |(a, _)| a);
                    h.free(a, None, 1, t);
                }
                17 => h.forget_range(addr, addr + next(4 * PAGE_SIZE)),
                18 => {
                    use crate::walk::Chunk;
                    let size = 32 + 16 * next(300);
                    let state = if next(2) == 0 { ChunkState::Binned } else { ChunkState::InUse };
                    let chunks = vec![Chunk { addr, size, state }];
                    h.apply_walk(&HeapWalk { regions: vec![(addr, addr + size)], chunks, ..HeapWalk::default() }, t);
                }
                _ => h.free(addr, Some(next(200)), 2, t),
            }
            if step % 97 != 0 {
                continue;
            }
            let blocks: Vec<(u64, Allocation)> = h.allocations().map(|(a, al)| (a, *al)).collect();
            assert_eq!(blocks.len(), h.len());
            assert!(blocks.windows(2).all(|w| w[0].0 + w[0].1.size.max(1) <= w[1].0), "sorted, disjoint");
            for &(a, al) in &blocks {
                assert_eq!(h.at(a + al.size / 2).map(|(b, _)| b), Some(a));
            }
            for p in base / PAGE_SIZE - 1..base / PAGE_SIZE + 44 {
                let (ps, pe) = (p * PAGE_SIZE, (p + 1) * PAGE_SIZE);
                let s = h.summary(ps, pe);
                let clipped: Vec<(u64, &Allocation)> =
                    h.overlapping(ps, pe).map(|(a, al)| ((a + al.size).min(pe) - a.max(ps), al)).collect();
                let bytes: u64 = clipped.iter().map(|(b, _)| b).sum();
                assert_eq!(s.allocated, bytes.min(PAGE_SIZE), "bytes of page {p:#x} at step {step}");
                assert_eq!(s.count, h.overlapping(ps, pe).filter(|(a, _)| *a >= ps).count() as u64);
                let most = clipped.iter().map(|(b, _)| *b).max().unwrap_or(0);
                let top = clipped.iter().any(|(b, al)| (al.stack, al.tid, *b) == (s.top_stack, s.top_tid, most));
                assert!(most == 0 || top, "top of page {p:#x} at step {step}");
                assert!(s.known_free <= PAGE_SIZE);
            }
        }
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
