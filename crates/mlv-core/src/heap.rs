//! The allocator layer: which blocks the program got from malloc and its
//! relatives, from where in the code, by which thread.
//!
//! Everything is kept page by page: the blocks that lie in a page, the
//! bytes of it known to be free, and a summary for drawing at coarse zoom
//! (allocated bytes, number of blocks, and the block with the most bytes in
//! it). Blocks that cross into another page are kept apart, by address.
//! Each group of 64 pages (256 KiB) keeps the sums of its pages' summaries,
//! and of what the blocks across pages hold of it, with their live bytes by
//! call stack and by thread. An allocation or a free of a block within one
//! page, the usual case, costs one lookup of its group; a program
//! allocating millions of times a second needs that. A frame of the map
//! costs a lookup per group shown in cells of 256 KiB or more, and per page
//! in smaller cells: not one per block, nor per free range. Telling who
//! holds a cell's bytes reads the tallies of the groups the cell covers
//! whole, an entry per stack or thread there, and visits blocks only where
//! the cell covers a group in part ([`Heap::for_each_holding`]).
//!
//! The same guarded rules as for mappings apply: a free stamped `R` removes a
//! block only if it was allocated at or before `R`, and an allocation that
//! finds an older live block in its place evicts it as an inferred free,
//! because a free must have been missed (overlap healing).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::chunks::{ALIGNMENT, MIN_CHUNK, chunk_for, taken};
use crate::ledger::WITHOUT_NEW;
use crate::pages::{PAGE_SIZE, RangeSet, USER_END, user_end};
use crate::pools::PoolBlocks;
use crate::site::SiteRule;
use crate::stacks::{FrameName, Names, StackRef, StackTable};
use crate::stored;
use crate::units::format_size;
use crate::walk::{CHUNK_HEADER, ChunkState, HeapWalk, MallocReport, WalkSummary};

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

/// Whether a block of `stack` was found by a heap walk rather than seen
/// allocated: it has no site, and no thread or time of birth to color by.
pub fn untraced(stack: StackId) -> bool {
    matches!(stack, WALKED | TCACHE_STRUCT)
}

/// What stands for the site of a block whose `stack` is none, on the screen and
/// in every export; nothing for a call stack.
pub fn stackless(stack: StackId) -> Option<&'static str> {
    match stack {
        NO_STACK => Some("(no call stack)"),
        WALKED => Some("(allocated before tracing)"),
        TCACHE_STRUCT => Some("(glibc's per-thread caches)"),
        _ => None,
    }
}

/// The thread a block counts under when blocks are told apart by thread:
/// the thread that allocated it, or 0 for a block a heap walk found. glibc's
/// per-thread caches count there too: the walk tells their thread, but no
/// allocation of that thread made them.
pub fn holding_thread(al: &Allocation) -> u32 {
    if untraced(al.stack) { 0 } else { al.tid }
}

/// What [`Heap::for_each_holding`] tells live bytes apart by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeldBy {
    /// The block's call stack.
    Stack,
    /// The thread it counts under ([`holding_thread`]).
    Thread,
}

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

/// Whether `path` is the C library with the libraries that belong to it, the
/// dynamic loader or memlive's own preload agent (`libmlv_agent.so.<hash>`, or
/// a memory file named `/memfd:libmlv_agent.so`), whose code makes system calls
/// on behalf of the program: their frames in a call stack are the means, not the
/// reason. The internal functions of a stripped C library have no names, so they
/// are recognized by the file they are in.
pub fn is_system_library(path: &str) -> bool {
    let file = path.rsplit(['/', ':']).next().unwrap_or(path);
    const NAMES: [&str; 12] = [
        "libc.so",
        "libc-",
        "ld-linux",
        "ld-musl",
        "ld.so",
        "ld-2.",
        "libpthread",
        "libdl.so",
        "libdl-2.",
        "libresolv",
        "libnss_",
        "libmlv_agent",
    ];
    NAMES.iter().any(|p| file.starts_with(p))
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

/// The bytes saturate: a program's allocator, or the program itself, can
/// claim any sizes.
impl Tally {
    /// A block that is live without its allocation having been seen.
    fn add_live(&mut self, size: u64) {
        self.live_bytes = self.live_bytes.saturating_add(size);
        self.live_count += 1;
    }

    fn add(&mut self, size: u64) {
        self.live_bytes = self.live_bytes.saturating_add(size);
        self.live_count += 1;
        self.allocs += 1;
        self.allocated_bytes = self.allocated_bytes.saturating_add(size);
    }

    fn remove(&mut self, size: u64) {
        self.live_bytes = self.live_bytes.saturating_sub(size);
        self.live_count = self.live_count.saturating_sub(1);
        self.frees += 1;
    }

    /// As if a live block had never been allocated.
    fn undo(&mut self, size: u64) {
        self.live_bytes = self.live_bytes.saturating_sub(size);
        self.live_count = self.live_count.saturating_sub(1);
        self.allocs = self.allocs.saturating_sub(1);
        self.allocated_bytes = self.allocated_bytes.saturating_sub(size);
    }
}

/// The most bytes that were live at once, and since when.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Peak {
    pub bytes: u64,
    pub ts_ns: u64,
}

/// A program that ended by executing another, which took its place in the
/// process: what it had allocated went with its memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Replaced {
    pub ts_ns: u64,
    /// Its figures as it ended: what was live then.
    pub total: Tally,
}

/// Programs replaced whose figures a heap keeps, the latest.
pub const MAX_REPLACED: usize = 8;

/// What the heap had done by the moment the process was forked from its
/// parent, whose heap it copied: the rest is its own.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct AtFork {
    ts_ns: u64,
    total: Tally,
    errors: u64,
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

/// A free that cannot be right, found when the heap is traced from the
/// program's first instruction and nothing was lost: then every block is known,
/// and a free of anything else is wrong.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeapError {
    pub ts_ns: u64,
    pub tid: u32,
    /// The address given to free (or to realloc, with `realloc`).
    pub addr: u64,
    /// The call stack of the wrong free, if it was captured.
    pub stack: StackId,
    pub realloc: bool,
    pub kind: HeapErrorKind,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HeapErrorKind {
    /// The address lies in memory that was freed and that nothing has been
    /// allocated in since: a double free. `first` is the free before, while
    /// it is among the latest frees the heap keeps (see `recent_frees`);
    /// older, the address's biography still has it.
    DoubleFree { first: Option<FirstFree> },
    /// The address lies inside a live block, not at its start.
    Inside { block: u64, size: u64, born_ns: u64, tid: u32, stack: StackId },
    /// The address is in no block, nor in memory known to be free: not a
    /// block malloc gave (stack, static data, another allocator's memory),
    /// or one freed long ago whose memory was given back to the system.
    NotABlock,
}

/// The free before a double free.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirstFree {
    pub ts_ns: u64,
    pub tid: u32,
    pub stack: StackId,
}

/// Errors the heap keeps, the latest; all are counted.
pub const MAX_HEAP_ERRORS: usize = 256;

/// Buckets of block lifetimes: under 1 µs, then powers of two of
/// nanoseconds from 2^10 (about 1 µs) on; the last holds everything from
/// 2^40 ns (about 18 minutes) on.
pub const LIFETIME_BUCKETS: usize = 32;

/// How long the freed blocks of one stack lived, and how many of them were
/// temporary: freed by their own thread before it allocated anything else,
/// heaptrack's measure of needless churn.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lifetimes {
    pub buckets: [u32; LIFETIME_BUCKETS],
    pub temporary: u64,
}

impl Lifetimes {
    /// The bucket of a lifetime of `ns` nanoseconds.
    pub fn bucket(ns: u64) -> usize {
        if ns < 1 << 10 { 0 } else { (63 - ns.leading_zeros() as usize - 9).min(LIFETIME_BUCKETS - 1) }
    }

    /// The lifetimes bucket `i` holds, in nanoseconds: from, and up to
    /// (excluded; None for the last, which has no end).
    pub fn range(i: usize) -> (u64, Option<u64>) {
        match i {
            0 => (0, Some(1 << 10)),
            i if i >= LIFETIME_BUCKETS - 1 => (1 << 40, None),
            i => (1 << (9 + i), Some(1 << (10 + i))),
        }
    }

    /// Blocks counted.
    pub fn count(&self) -> u64 {
        self.buckets.iter().map(|&b| b as u64).sum()
    }

    /// The bucket in which half of the blocks counted are reached.
    pub fn median_bucket(&self) -> Option<usize> {
        let half = self.count().div_ceil(2);
        let mut seen = 0;
        for (i, &b) in self.buckets.iter().enumerate() {
            seen += b as u64;
            if half > 0 && seen >= half {
                return Some(i);
            }
        }
        None
    }

    /// Adds `other`'s blocks to these.
    pub fn merge(&mut self, other: &Lifetimes) {
        for (a, b) in self.buckets.iter_mut().zip(other.buckets) {
            *a = a.saturating_add(b);
        }
        self.temporary += other.temporary;
    }
}

/// A hash map with a fast hash, for the small integer keys of the tallies
/// (call stacks, threads), which are looked up for every event.
pub type FastMap<K, V> = HashMap<K, V, foldhash::fast::FixedState>;

/// A block's bytes in its page, for the page's summary.
fn page_bytes(al: &Allocation) -> u32 {
    al.size.clamp(1, PAGE_SIZE) as u32
}

/// What malloc takes for the blocks of a page: their chunks, and what lies
/// between two of them and has no room for a chunk ([`between`]). The last
/// one's chunk can end a few bytes into the next page: they count in the page
/// of its block, so that the pages of a heap add up to what its blocks take.
fn page_taken(blocks: &[(u64, Allocation)]) -> u32 {
    let chunks: u32 = blocks.iter().map(|(_, al)| chunk_for(al.size) as u32).sum();
    chunks + blocks.windows(2).map(|two| between(&two[0], &two[1])).sum::<u32>()
}

/// The bytes between the chunk of the block `a` and the block `b` after it, if
/// they are too few for a chunk: malloc gave them out with `a`.
#[inline]
fn between(a: &(u64, Allocation), b: &(u64, Allocation)) -> u32 {
    let gap = b.0.saturating_sub(a.0.saturating_add(chunk_for(a.1.size)));
    if gap < MIN_CHUNK { gap as u32 } else { 0 }
}

/// What the block at `i` makes of [`page_taken`] of `blocks`: as much more than
/// without it, and as much less.
#[inline]
fn taken_by(blocks: &[(u64, Allocation)], i: usize) -> (u32, u32) {
    let b = &blocks[i];
    let (before, after) = (i.checked_sub(1).map(|i| &blocks[i]), blocks.get(i + 1));
    let gaps = before.map_or(0, |a| between(a, b)) + after.map_or(0, |c| between(b, c));
    let without = if let (Some(a), Some(c)) = (before, after) { between(a, c) } else { 0 };
    (chunk_for(b.1.size) as u32 + gaps, without)
}

/// The bytes of the block at `addr` inside `[start, end)`, as
/// [`Heap::summary`] counts them. A block of 0 bytes (malloc(0)) counts as
/// one, as page records count it, so that a range shows the same at every
/// zoom.
pub fn part_in(addr: u64, al: &Allocation, start: u64, end: u64) -> u64 {
    (addr + al.size.max(1)).min(end).saturating_sub(addr.max(start))
}

/// What every page record holds: how many blocks of [`Heap::large`] reach
/// into the page (a block allocated in the page looks for them there only
/// if there are any), whether [`Heap::free_pages`] holds the whole page,
/// and the page's place in its group of 64 ([`PageMap`]).
#[derive(Clone, Copy, Debug, Default)]
struct Meta {
    large: u8,
    whole_free: bool,
    slot: u8,
}

/// What the heap knows of one page: the live blocks that lie wholly in it
/// (in address order), the bytes of it known to be free, and a summary for
/// drawing it at page granularity and above. Blocks that cross into
/// another page are kept apart ([`Heap::large`]), and so are pages known
/// to be free from end to end ([`Heap::free_pages`]): a record per page
/// they cover cost about a hundred bytes a page, 26 KB for a block of 1
/// MiB.
///
/// A page holding one block and nothing known free, the usual page of a
/// sparse heap (a block every page or two), is that block and the flags,
/// in 40 bytes, and its own summary. A page with several blocks or free
/// ranges keeps them in a box, with its summary.
///
/// Recordings store it as it was before it was made smaller (see
/// [`PageRecord`]), so that their format did not change.
#[derive(Clone, Debug)]
enum Page {
    /// Its flags alone, while it is being made.
    Bare(Meta),
    One(Meta, (u64, Allocation)),
    Rich(Meta, Box<RichPage>),
}

const _: () = assert!(std::mem::size_of::<Page>() == 40);

#[derive(Clone, Debug, Default)]
struct RichPage {
    blocks: Vec<(u64, Allocation)>,
    /// Bytes of the blocks.
    bytes: u32,
    /// Bytes malloc takes for them ([`chunk_for`]).
    taken: u32,
    /// The block with the most bytes, whose age or size colors the page in
    /// those modes: its stack, thread and bytes, by which
    /// [`Heap::largest_block`] finds it among the blocks.
    top: (StackId, u32, u32),
    /// Byte ranges of the page known to be free in the allocator, as
    /// offsets in the page: sorted, disjoint and not touching. They are kept
    /// apart from the blocks, as they were learned apart: a heap walk can
    /// report a free chunk where a block allocated after it still lives.
    /// Empty when the whole page is known to be free (`whole_free`).
    free: Vec<(u16, u16)>,
    /// Bytes of `free`.
    free_bytes: u32,
}

impl RichPage {
    /// Finds the block with the most bytes again (the first of equals).
    fn find_top(&mut self) {
        let mut top = (NO_STACK, 0, 0u32);
        for (_, al) in &self.blocks {
            let b = page_bytes(al);
            if b > top.2 {
                top = (al.stack, al.tid, b);
            }
        }
        self.top = top;
    }
}

impl Default for Page {
    fn default() -> Page {
        Page::Bare(Meta::default())
    }
}

/// A page as recordings store it: its blocks as a list, its free ranges,
/// and its summary in fields of its own.
#[derive(Serialize)]
struct PageRecord<'a> {
    blocks: BlocksRecord<'a>,
    free: &'a [(u16, u16)],
    bytes: u32,
    top_stack: StackId,
    top_tid: u32,
    top_bytes: u32,
    large: u8,
    whole_free: bool,
}

#[derive(Serialize)]
enum BlocksRecord<'a> {
    None,
    One(&'a (u64, Allocation)),
    Many(&'a [(u64, Allocation)]),
}

#[derive(Deserialize)]
struct PageRead {
    blocks: BlocksRead,
    free: Vec<(u16, u16)>,
    bytes: u32,
    top_stack: StackId,
    top_tid: u32,
    top_bytes: u32,
    large: u8,
    whole_free: bool,
}

#[derive(Deserialize)]
enum BlocksRead {
    None,
    One((u64, Allocation)),
    Many(Vec<(u64, Allocation)>),
}

impl Serialize for Page {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let (top_stack, top_tid, top_bytes) = self.top();
        let m = self.meta();
        PageRecord {
            blocks: match self.blocks() {
                [] => BlocksRecord::None,
                [b] => BlocksRecord::One(b),
                list => BlocksRecord::Many(list),
            },
            free: self.free(),
            bytes: self.bytes(),
            top_stack,
            top_tid,
            top_bytes,
            large: m.large,
            whole_free: m.whole_free,
        }
        .serialize(s)
    }
}

impl<'de> Deserialize<'de> for Page {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Page, D::Error> {
        let r = PageRead::deserialize(d)?;
        let meta = Meta { large: r.large, whole_free: r.whole_free, slot: 0 };
        let blocks = match r.blocks {
            BlocksRead::None => Vec::new(),
            BlocksRead::One(b) => vec![b],
            BlocksRead::Many(list) => list,
        };
        check_record(&blocks, &r.free, r.whole_free).map_err(serde::de::Error::custom)?;
        Ok(match (blocks.as_slice(), r.free.is_empty()) {
            ([], true) => Page::Bare(meta),
            ([b], true) => Page::One(meta, *b),
            _ => {
                let free_bytes = r.free.iter().map(|&(lo, hi)| u32::from(hi.saturating_sub(lo))).sum();
                let top = (r.top_stack, r.top_tid, r.top_bytes);
                let taken = page_taken(&blocks);
                let mut rich = RichPage { blocks, bytes: r.bytes, taken, top, free: r.free, free_bytes };
                // A page of one block stored no summary of its own.
                if rich.blocks.len() < 2 {
                    rich.bytes = rich.blocks.iter().map(|(_, al)| page_bytes(al)).sum();
                    rich.find_top();
                } else {
                    check_summary(&rich).map_err(serde::de::Error::custom)?;
                }
                Page::Rich(meta, Box::new(rich))
            }
        })
    }
}

/// Whether a page record read from outside holds what the heap's methods
/// keep in one: blocks that lie wholly in one page, in address order and
/// apart; free ranges within the page, in order and apart (neither
/// overlapping nor touching); and none of those when the whole page is
/// free. Its group's sums are made from it, and lookups trust that order.
fn check_record(blocks: &[(u64, Allocation)], free: &[(u16, u16)], whole_free: bool) -> Result<(), String> {
    let mut end_before: Option<u64> = None;
    for &(a, al) in blocks {
        if al.size.max(1) > PAGE_SIZE - a % PAGE_SIZE || a / PAGE_SIZE != blocks[0].0 / PAGE_SIZE {
            return Err(format!("the block at {a:#x} of {} bytes is kept in a page it does not lie in", al.size));
        }
        if end_before.is_some_and(|e| e > a) {
            return Err(format!("the block at {a:#x} comes before the one listed before it, or overlaps it"));
        }
        let Some(end) = user_end(a, al.size.max(1)) else {
            return Err(format!("the block at {a:#x} is where no program can have memory"));
        };
        end_before = Some(end);
    }
    let mut hi_before: Option<u16> = None;
    for &(lo, hi) in free {
        if lo >= hi || u64::from(hi) > PAGE_SIZE {
            return Err(format!("a page holds the free range {lo}-{hi}, which is empty or not in a page"));
        }
        if hi_before.is_some_and(|h| h >= lo) {
            return Err(format!("a page's free range {lo}-{hi} overlaps or touches the one before"));
        }
        hi_before = Some(hi);
    }
    if whole_free && !free.is_empty() {
        return Err("a page known to be free from end to end lists free ranges of its own".into());
    }
    Ok(())
}

/// Whether the summary a page of several blocks stored is theirs: their
/// bytes, and a block with the most of them, as [`Page::insert_block`]
/// and [`Page::remove_block`] keep it. Of equal blocks, the one it names
/// depends on the order they came in: it is checked against the blocks,
/// not made again, so that a replay shows what was shown live.
fn check_summary(page: &RichPage) -> Result<(), String> {
    let bytes: u32 = page.blocks.iter().map(|(_, al)| page_bytes(al)).sum();
    let most = page.blocks.iter().map(|(_, al)| page_bytes(al)).max().unwrap_or(0);
    let named = page.blocks.iter().any(|(_, al)| (al.stack, al.tid, page_bytes(al)) == page.top);
    if bytes != page.bytes || page.top.2 != most || !named {
        let first = page.blocks.first().map_or(0, |b| b.0);
        return Err(format!("the summary of the page of the block at {first:#x} is not that of its blocks"));
    }
    Ok(())
}

/// Pages in a group of [`PageMap`].
pub(crate) const GROUP_PAGES: u64 = 64;

/// Bytes a group of pages covers.
pub(crate) const GROUP_BYTES: u64 = GROUP_PAGES * PAGE_SIZE;

/// Live bytes by call stack and by thread, of the blocks of one group of
/// pages: kept for a group's page records ([`PageGroup`]), and for the
/// parts in a group of the blocks across pages shorter than a group
/// ([`LargeSums`]). A cell is drawn as the site or thread holding the most
/// of its bytes, so a cell covering whole groups reads an entry per stack
/// or thread of each, not every block there.
///
/// An entry left with no bytes is dropped: a group's entries are the
/// stacks and threads that hold some of it now. Recordings store none of
/// it; the blocks read make it again.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Holdings {
    /// Bytes by call stack.
    stacks: FastMap<StackId, u32>,
    /// Bytes by the thread each block counts under ([`holding_thread`]).
    threads: FastMap<u32, u32>,
}

impl Holdings {
    /// Counts `bytes` of `al`.
    #[inline]
    fn add(&mut self, al: &Allocation, bytes: u32) {
        *self.stacks.entry(al.stack).or_default() += bytes;
        *self.threads.entry(holding_thread(al)).or_default() += bytes;
    }

    /// Takes `bytes` of `al` out, counted before.
    #[inline]
    fn remove(&mut self, al: &Allocation, bytes: u32) {
        Holdings::take(&mut self.stacks, al.stack, bytes);
        Holdings::take(&mut self.threads, holding_thread(al), bytes);
    }

    /// Takes `bytes` out of the tally of `key`, dropped when none are left.
    #[inline]
    fn take(tallies: &mut FastMap<u32, u32>, key: u32, bytes: u32) {
        if let std::collections::hash_map::Entry::Occupied(mut e) = tallies.entry(key) {
            let left = *e.get() - bytes;
            if left == 0 {
                e.remove();
            } else {
                *e.get_mut() = left;
            }
        }
    }

    /// The bytes by `by`.
    fn by(&self, by: HeldBy) -> &FastMap<u32, u32> {
        match by {
            HeldBy::Stack => &self.stacks,
            HeldBy::Thread => &self.threads,
        }
    }
}

/// The page records, by page number: groups of 64 consecutive pages, each
/// a mask of the pages that have a record and their records in a list, in
/// order. A heap with a block every page or so has a record for most pages
/// of a group, and pays for the records themselves and little else, where
/// an ordered map of records, filled in address order, kept its nodes half
/// empty: 123 bytes per such block against 64 now. Recordings store it as
/// the ordered map it was.
///
/// Each group keeps sums over its records ([`Sums`]) and their blocks'
/// bytes by stack and thread ([`Holdings`]), brought up to date by every
/// change. A range that covers whole groups is summed a group at a time:
/// drawing a cell of 256 KiB or more costs a lookup per group under it, not
/// a visit to every page and every free range. Records change only through
/// [`PageMap::edit`] and its kin, which keep the sums and drop a record left
/// empty; their blocks only through [`Page::insert_block`] and
/// [`Page::remove_block`], which keep the holdings the edit hands them.
///
/// The groups are in a list, found by number through an ordered map of
/// their positions in it, and the four groups the latest changes found are
/// remembered with their positions. A change usually falls in one of them
/// (the threads of a program take turns, each in an arena of its own) and
/// finds it without a search of the map, which in a heap of thousands of
/// groups costs a fifth of an allocation's or a free's own time.
#[derive(Clone, Debug)]
struct PageMap {
    /// Where each group is in `groups`, by group number.
    positions: BTreeMap<u64, u32>,
    /// The groups, and empty ones where a group was dropped, whose
    /// positions `unused` keeps for the next groups made.
    groups: Vec<PageGroup>,
    unused: Vec<u32>,
    /// The groups the latest changes found, by number, with their
    /// positions; `u64::MAX` is no group's number. `oldest` is replaced
    /// next.
    recent: [(u64, u32); 4],
    oldest: usize,
    len: usize,
}

impl Default for PageMap {
    fn default() -> PageMap {
        PageMap {
            positions: BTreeMap::new(),
            groups: Vec::new(),
            unused: Vec::new(),
            recent: [(u64::MAX, 0); 4],
            oldest: 0,
            len: 0,
        }
    }
}

#[derive(Clone, Debug, Default)]
struct PageGroup {
    mask: u64,
    /// One per bit of `mask`, in order; each knows its bit (`Page::slot`).
    pages: Vec<Page>,
    sums: Sums,
    /// The bytes of the records' blocks by stack and by thread, kept apart
    /// so that the sums a frame reads for each group stay close together.
    held: Box<Holdings>,
}

/// Up to `n` of the `wanted` ones in `all`, from all over the list. It looks at
/// `n` places evenly apart, and at those between them only while it needs more.
fn spread<T>(all: &[T], n: usize, wanted: impl Fn(&T) -> bool) -> impl Iterator<Item = &T> {
    let step = all.len().div_ceil(n).max(1);
    (0..step).flat_map(move |first| all.iter().skip(first).step_by(step)).filter(move |&t| wanted(t)).take(n)
}

/// What the records of a group hold in all.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Sums {
    /// Bytes of the pages' own live blocks ([`Page::bytes`]).
    bytes: u32,
    /// Bytes malloc takes for them ([`Page::taken`]).
    taken: u32,
    /// The pages' own live blocks.
    blocks: u32,
    /// Bytes of the pages' free ranges. The pages known to be free from end
    /// to end are in [`Heap::free_pages`] instead.
    free: u32,
    /// The most bytes one block holds in a page ([`Page::top`]), and the
    /// slot of the first page with such a block.
    top: u32,
    top_slot: u8,
}

/// What one record adds to its group's sums.
#[derive(Clone, Copy, Debug, Default)]
struct Share {
    bytes: u32,
    taken: u32,
    blocks: u32,
    free: u32,
    top: u32,
}

impl Share {
    #[inline]
    fn of(page: &Page) -> Share {
        match page {
            Page::Bare(_) => Share::default(),
            Page::One(_, (_, al)) => {
                let bytes = page_bytes(al);
                Share { bytes, taken: chunk_for(al.size) as u32, blocks: 1, free: 0, top: bytes }
            }
            Page::Rich(_, r) => Share {
                bytes: r.bytes,
                taken: r.taken,
                blocks: r.blocks.len() as u32,
                free: r.free_bytes,
                top: r.top.2,
            },
        }
    }
}

impl PageGroup {
    /// Where the record of page `slot` is, or would go, in `pages`.
    fn index(&self, slot: u64) -> usize {
        (self.mask & ((1u64 << slot) - 1)).count_ones() as usize
    }

    fn has(&self, slot: u64) -> bool {
        self.mask & (1 << slot) != 0
    }

    /// Where the records of slots `lo..=hi` are in `pages`.
    fn span(&self, lo: u64, hi: u64) -> std::ops::Range<usize> {
        let upto = if hi == 63 { u64::MAX } else { (1u64 << (hi + 1)) - 1 };
        self.index(lo)..(self.mask & upto).count_ones() as usize
    }

    /// The record holding the group's largest block, with its page number,
    /// if the group holds a block.
    fn top_page(&self, key: u64) -> Option<(u64, &Page)> {
        let slot = u64::from(self.sums.top_slot);
        (self.sums.top > 0 && self.has(slot)).then(|| (key * GROUP_PAGES + slot, &self.pages[self.index(slot)]))
    }

    /// Changes the record at `i` with `f`, which a change of its blocks
    /// passes the group's holdings to, brings the sums up to date, and drops
    /// the record if it is left empty. Says whether it did.
    #[inline]
    fn edit<R>(&mut self, i: usize, f: impl FnOnce(&mut Page, &mut Holdings) -> R) -> (R, bool) {
        let page = &mut self.pages[i];
        let before = Share::of(page);
        let r = f(page, &mut self.held);
        let (after, slot) = (Share::of(page), page.meta().slot);
        // A free range holds a byte at least: a record without blocks or
        // free bytes is empty.
        let empty = after.blocks == 0 && after.free == 0;
        if empty {
            self.pages.remove(i);
            self.mask &= !(1 << slot);
        }
        self.settle(slot, before, after);
        (r, empty)
    }

    /// The sums after the record of `slot` went from `before` to `after`
    /// (a record dropped has nothing).
    #[inline]
    fn settle(&mut self, slot: u8, before: Share, after: Share) {
        let s = &mut self.sums;
        s.bytes = s.bytes - before.bytes + after.bytes;
        s.taken = s.taken - before.taken + after.taken;
        s.blocks = s.blocks - before.blocks + after.blocks;
        s.free = s.free - before.free + after.free;
        if after.top > s.top || (after.top > 0 && after.top == s.top && slot < s.top_slot) {
            (s.top, s.top_slot) = (after.top, slot);
        } else if slot == s.top_slot && after.top < before.top {
            // The first page with the largest block lost it: the largest
            // may be in another page now.
            self.find_top();
        }
    }

    /// Finds the first page with the largest block again.
    fn find_top(&mut self) {
        let mut top = (0, 0);
        for page in &self.pages {
            let bytes = page.top().2;
            if bytes > top.0 {
                top = (bytes, page.meta().slot);
            }
        }
        (self.sums.top, self.sums.top_slot) = top;
    }
}

/// What the heap knows of one page ([`Heap::pages_of_group`]).
#[derive(Clone, Copy, Debug)]
pub(crate) struct PageUse<'h> {
    /// Its place in its group.
    pub(crate) slot: usize,
    /// The live blocks that lie wholly in the page, in address order.
    pub(crate) blocks: &'h [(u64, Allocation)],
    /// Their bytes, and what malloc takes for them ([`page_taken`]).
    pub(crate) bytes: u32,
    pub(crate) taken: u32,
    /// The ranges known to be free, as offsets in the page.
    pub(crate) free: &'h [(u16, u16)],
}

/// A bit for each of the pages `first..last` of a group.
pub(crate) fn pages_between(first: u64, last: u64) -> u64 {
    let below = |n: u64| if n >= GROUP_PAGES { u64::MAX } else { (1 << n) - 1 };
    below(last) & !below(first)
}

/// The pages of group `n` that `set` holds from end to end: a bit each.
fn whole_pages(set: &RangeSet, n: u64) -> u64 {
    if set.is_empty() {
        return 0;
    }
    let base = n * GROUP_BYTES;
    let bits = |(s, e): (u64, u64)| pages_between((s - base).div_ceil(PAGE_SIZE), (e - base) / PAGE_SIZE);
    set.within(base, base + GROUP_BYTES).fold(0, |all, range| all | bits(range))
}

/// The units of `unit` bytes that `[start, end)` covers from end to end:
/// `first..last` as unit numbers, if it covers any.
fn whole_units(start: u64, end: u64, unit: u64) -> Option<(u64, u64)> {
    let (first, last) = (start.div_ceil(unit), end / unit);
    (first < last).then_some((first, last))
}

/// The pages `range` takes, as inclusive bounds; None if it takes none.
fn page_bounds(range: impl std::ops::RangeBounds<u64>) -> Option<(u64, u64)> {
    use std::ops::Bound::*;
    let lo = match range.start_bound() {
        Included(&a) => a,
        Excluded(&a) => a.checked_add(1)?,
        Unbounded => 0,
    };
    let hi = match range.end_bound() {
        Included(&b) => b,
        Excluded(&b) => b.checked_sub(1)?,
        Unbounded => u64::MAX,
    };
    (lo <= hi).then_some((lo, hi))
}

impl PageMap {
    fn len(&self) -> usize {
        self.len
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn get(&self, p: &u64) -> Option<&Page> {
        let g = &self.groups[*self.positions.get(&(p / GROUP_PAGES))? as usize];
        let slot = p % GROUP_PAGES;
        g.has(slot).then(|| &g.pages[g.index(slot)])
    }

    /// The groups whose numbers are in `numbers`, in order, with them.
    fn groups_in(
        &self,
        numbers: impl std::ops::RangeBounds<u64>,
    ) -> impl DoubleEndedIterator<Item = (u64, &PageGroup)> {
        self.positions.range(numbers).map(|(&n, &at)| (n, &self.groups[at as usize]))
    }

    /// The position of group `n`, if it holds a record.
    #[inline]
    fn find(&mut self, n: u64) -> Option<u32> {
        if let Some(&(_, at)) = self.recent.iter().find(|(m, _)| *m == n) {
            return Some(at);
        }
        let at = *self.positions.get(&n)?;
        self.remember(n, at);
        Some(at)
    }

    /// Remembers that group `n` is at `at`, in place of the oldest.
    fn remember(&mut self, n: u64, at: u32) {
        self.recent[self.oldest] = (n, at);
        self.oldest = (self.oldest + 1) % self.recent.len();
    }

    /// The position of a new, empty group `n`.
    fn make(&mut self, n: u64) -> u32 {
        let at = self.unused.pop().unwrap_or_else(|| {
            self.groups.push(PageGroup::default());
            (self.groups.len() - 1) as u32
        });
        self.positions.insert(n, at);
        self.remember(n, at);
        at
    }

    /// Drops group `n`, at `at`, left without records.
    fn drop_group(&mut self, n: u64, at: u32) {
        self.positions.remove(&n);
        self.groups[at as usize] = PageGroup::default();
        self.unused.push(at);
        for r in &mut self.recent {
            if r.0 == n {
                *r = (u64::MAX, 0);
            }
        }
    }

    /// Changes the record of page `p` with `f`, if it has one: the group's
    /// sums follow, and a record left empty is dropped. `f` is given the
    /// group's holdings, for the blocks it inserts or removes.
    fn edit<R>(&mut self, p: u64, f: impl FnOnce(&mut Page, &mut Holdings) -> R) -> Option<R> {
        let key = p / GROUP_PAGES;
        let at = self.find(key)?;
        let g = &mut self.groups[at as usize];
        let slot = p % GROUP_PAGES;
        if !g.has(slot) {
            return None;
        }
        let (r, dropped) = g.edit(g.index(slot), f);
        let gone = g.mask == 0;
        self.len -= dropped as usize;
        if gone {
            self.drop_group(key, at);
        }
        Some(r)
    }

    /// As [`PageMap::edit`], with a record made by `make` if page `p` has
    /// none. The blocks a record is made with count in the holdings.
    fn edit_or_make<R>(
        &mut self,
        p: u64,
        make: impl FnOnce() -> Page,
        f: impl FnOnce(&mut Page, &mut Holdings) -> R,
    ) -> R {
        let key = p / GROUP_PAGES;
        let at = match self.find(key) {
            Some(at) => at,
            None => self.make(key),
        };
        let g = &mut self.groups[at as usize];
        let slot = p % GROUP_PAGES;
        let i = g.index(slot);
        if !g.has(slot) {
            let mut page = make();
            page.meta_mut().slot = slot as u8;
            for (_, al) in page.blocks() {
                g.held.add(al, page_bytes(al));
            }
            let share = Share::of(&page);
            g.pages.insert(i, page);
            g.mask |= 1 << slot;
            g.settle(slot as u8, Share::default(), share);
            self.len += 1;
        }
        let (r, dropped) = g.edit(i, f);
        let gone = g.mask == 0;
        self.len -= dropped as usize;
        if gone {
            self.drop_group(key, at);
        }
        r
    }

    /// Changes each record of the pages in `range` with `f`, in order, as
    /// [`PageMap::edit`] does, but for their blocks, which stay as they are.
    fn edit_range(&mut self, range: impl std::ops::RangeBounds<u64>, mut f: impl FnMut(u64, &mut Page)) {
        let Some((lo, hi)) = page_bounds(range) else { return };
        let mut emptied = Vec::new();
        for (&key, &at) in self.positions.range(lo / GROUP_PAGES..=hi / GROUP_PAGES) {
            let g = &mut self.groups[at as usize];
            let first = if key == lo / GROUP_PAGES { lo % GROUP_PAGES } else { 0 };
            let last = if key == hi / GROUP_PAGES { hi % GROUP_PAGES } else { GROUP_PAGES - 1 };
            let std::ops::Range { start: mut i, mut end } = g.span(first, last);
            while i < end {
                let p = key * GROUP_PAGES + u64::from(g.pages[i].meta().slot);
                if g.edit(i, |page, _| f(p, page)).1 {
                    end -= 1;
                    self.len -= 1;
                } else {
                    i += 1;
                }
            }
            if g.mask == 0 {
                emptied.push((key, at));
            }
        }
        for (key, at) in emptied {
            self.drop_group(key, at);
        }
    }

    /// The records of the pages in `range`, in order, with their numbers:
    /// in each group, the slice of records the range takes, found from the
    /// mask, so that a range of a page or two costs a lookup, not a walk
    /// through its group.
    fn range(&self, range: impl std::ops::RangeBounds<u64>) -> impl DoubleEndedIterator<Item = (u64, &Page)> {
        self.range_where(range, false)
    }

    /// As [`PageMap::range`], past the groups that hold no block of their
    /// own: for visiting blocks, where whole groups of pages may hold free
    /// ranges alone.
    fn range_of_blocks(&self, range: impl std::ops::RangeBounds<u64>) -> impl DoubleEndedIterator<Item = (u64, &Page)> {
        self.range_where(range, true)
    }

    fn range_where(
        &self,
        range: impl std::ops::RangeBounds<u64>,
        blocks_only: bool,
    ) -> impl DoubleEndedIterator<Item = (u64, &Page)> {
        let bounds = page_bounds(range);
        let (lo, hi) = bounds.unwrap_or((1, 0));
        let groups = bounds.map(|_| self.groups_in(lo / GROUP_PAGES..=hi / GROUP_PAGES));
        groups.into_iter().flatten().filter(move |(_, g)| !blocks_only || g.sums.blocks > 0).flat_map(
            move |(g, group)| {
                let (first, last) = (
                    if g == lo / GROUP_PAGES { lo % GROUP_PAGES } else { 0 },
                    if g == hi / GROUP_PAGES { hi % GROUP_PAGES } else { GROUP_PAGES - 1 },
                );
                group.pages[group.span(first, last)]
                    .iter()
                    .map(move |p| (g * GROUP_PAGES + u64::from(p.meta().slot), p))
            },
        )
    }

    /// Folds the records of the pages that `[start, end)` touches into
    /// `acc`, in address order: `group` takes each group the range covers
    /// from end to end, to be counted by its sums, and `page` each record of
    /// the groups it covers in part, with its page number.
    fn fold<'a, T>(
        &'a self,
        start: u64,
        end: u64,
        mut acc: T,
        group: impl Fn(T, u64, &'a PageGroup) -> T,
        page: impl Fn(T, u64, &'a Page) -> T,
    ) -> T {
        if start >= end {
            return acc;
        }
        let (lo, hi) = (start / PAGE_SIZE, (end - 1) / PAGE_SIZE);
        for (key, g) in self.groups_in(lo / GROUP_PAGES..=hi / GROUP_PAGES) {
            let base = key * GROUP_BYTES;
            if start <= base && base.saturating_add(GROUP_BYTES) <= end {
                acc = group(acc, key, g);
                continue;
            }
            let first = if key == lo / GROUP_PAGES { lo % GROUP_PAGES } else { 0 };
            let last = if key == hi / GROUP_PAGES { hi % GROUP_PAGES } else { GROUP_PAGES - 1 };
            for p in &g.pages[g.span(first, last)] {
                acc = page(acc, key * GROUP_PAGES + u64::from(p.meta().slot), p);
            }
        }
        acc
    }

    /// The records of the groups that hold a block of their own.
    fn values_of_blocks(&self) -> impl Iterator<Item = &Page> {
        self.groups_in(..).map(|(_, g)| g).filter(|g| g.sums.blocks > 0).flat_map(|g| g.pages.iter())
    }
}

impl Serialize for PageMap {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = s.serialize_map(Some(self.len()))?;
        for (p, page) in self.range(..) {
            map.serialize_entry(&p, page)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for PageMap {
    /// Reads the map of records straight into the groups, without an
    /// ordered map in between (a sparse heap has a record per block).
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<PageMap, D::Error> {
        struct Pages;
        impl<'de> serde::de::Visitor<'de> for Pages {
            type Value = PageMap;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("page records by page number")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut access: A) -> Result<PageMap, A::Error> {
                use serde::de::Error as _;
                let mut map = PageMap::default();
                while let Some((p, page)) = access.next_entry::<u64, Page>()? {
                    // A record read from outside: its page must be one a
                    // program can have, its blocks must be in it, and there
                    // is one record a page.
                    let first = page.blocks().first().map(|b| b.0);
                    if p >= USER_END / PAGE_SIZE || first.is_some_and(|a| a / PAGE_SIZE != p) || map.get(&p).is_some() {
                        let p = p.wrapping_mul(PAGE_SIZE);
                        return Err(A::Error::custom(format!("the record of the page at {p:#x} is not that page's")));
                    }
                    map.edit_or_make(p, || page, |_, _| ());
                }
                Ok(map)
            }
        }
        d.deserialize_map(Pages)
    }
}

/// The live blocks that cross from one page into another, by address, with
/// sums per group of pages ([`GROUP_BYTES`]) that let a range of whole
/// groups count them a group at a time, as [`PageMap`] does its records.
///
/// A block shorter than a group reaches into one group or two: each
/// group's sums hold its bytes in the group, by stack and thread too, and
/// the group where it starts counts it and knows its longest. A block of a
/// group's length or more, which can cover thousands of groups, is kept
/// apart in `giants`. Blocks do not overlap, so a range meets at most one of
/// those per group's length it spans, and two more at its ends.
///
/// Recordings store the blocks alone, as the ordered map they were; the
/// sums are made again when they are read.
#[derive(Clone, Debug, Default)]
struct LargeBlocks {
    blocks: BTreeMap<u64, Allocation>,
    groups: BTreeMap<u64, LargeSums>,
    /// The blocks of [`GROUP_BYTES`] or more, by address, with their end.
    giants: BTreeMap<u64, u64>,
}

/// What blocks across pages hold of a range.
#[derive(Clone, Copy, Debug, Default)]
struct LargePart {
    bytes: u64,
    taken: u64,
    starts: u64,
}

impl LargePart {
    /// Counts the part in `[start, end)` of the block of `size` bytes at
    /// `addr`.
    fn count(&mut self, addr: u64, size: u64, start: u64, end: u64) {
        let part = (addr + size).min(end) - addr.max(start);
        self.bytes += part;
        self.taken += part + past_end(addr, size, addr + size <= end);
        self.starts += u64::from(addr >= start);
    }
}

/// What the blocks shorter than a group hold of one group.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct LargeSums {
    /// Their bytes in the group.
    bytes: u64,
    /// Bytes malloc takes there for them: what it takes past a block's end
    /// counts in the group where the block ends.
    taken: u64,
    /// How many of them start in the group.
    starts: u32,
    /// The longest of those that start in the group, by its length and its
    /// address: the first of equals.
    longest: (u64, u64),
    /// Their bytes in the group by stack and by thread, kept apart as a
    /// group's page records keep theirs.
    held: Box<Holdings>,
}

/// The blocks are read straight from their map; they change only through
/// [`LargeBlocks::insert`] and [`LargeBlocks::remove`], which keep the sums.
impl std::ops::Deref for LargeBlocks {
    type Target = BTreeMap<u64, Allocation>;

    fn deref(&self) -> &BTreeMap<u64, Allocation> {
        &self.blocks
    }
}

impl Serialize for LargeBlocks {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.blocks.serialize(s)
    }
}

impl<'de> Deserialize<'de> for LargeBlocks {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<LargeBlocks, D::Error> {
        let mut large = LargeBlocks::default();
        for (addr, al) in BTreeMap::<u64, Allocation>::deserialize(d)? {
            // The sums are made from the block's end: one read from outside
            // must cross a page as these do, and end where a program can
            // have memory.
            if across_pages(addr, &al).is_none() {
                return Err(serde::de::Error::custom(format!(
                    "the block at {addr:#x} of {} bytes is kept as one across pages, which it is not",
                    al.size
                )));
            }
            large.insert(addr, al);
        }
        Ok(large)
    }
}

/// Where the block `al` at `addr` ends, if it crosses from one page into
/// another, as the blocks [`LargeBlocks`] keeps do, and ends where a program
/// can have memory.
fn across_pages(addr: u64, al: &Allocation) -> Option<u64> {
    let end = user_end(addr, al.size).filter(|_| al.size >= 2)?;
    ((end - 1) / PAGE_SIZE > addr / PAGE_SIZE).then_some(end)
}

/// What malloc takes past the end of the block of `size` bytes at `addr`, for
/// the range that holds that end (`here`).
fn past_end(addr: u64, size: u64, here: bool) -> u64 {
    if here { taken(addr, size) - size } else { 0 }
}

impl LargeBlocks {
    fn insert(&mut self, addr: u64, al: Allocation) {
        if let Some(old) = self.blocks.insert(addr, al) {
            self.uncount(addr, &old);
        }
        if al.size >= GROUP_BYTES {
            self.giants.insert(addr, addr + al.size);
            return;
        }
        let end = addr + al.size;
        for g in addr / GROUP_BYTES..=(end - 1) / GROUP_BYTES {
            let base = g * GROUP_BYTES;
            let sums = self.groups.entry(g).or_default();
            let part = end.min(base + GROUP_BYTES) - addr.max(base);
            sums.bytes += part;
            sums.taken += part + past_end(addr, al.size, end <= base + GROUP_BYTES);
            sums.held.add(&al, part as u32);
            if addr >= base {
                sums.starts += 1;
                let (len, at) = sums.longest;
                if al.size > len || (al.size == len && addr < at) {
                    sums.longest = (al.size, addr);
                }
            }
        }
    }

    fn remove(&mut self, addr: u64) -> Option<Allocation> {
        let al = self.blocks.remove(&addr)?;
        self.uncount(addr, &al);
        Some(al)
    }

    /// Takes the block `al` at `addr`, out of `blocks` already, out of the
    /// sums.
    fn uncount(&mut self, addr: u64, al: &Allocation) {
        let size = al.size;
        if size >= GROUP_BYTES {
            self.giants.remove(&addr);
            return;
        }
        let end = addr + size;
        for g in addr / GROUP_BYTES..=(end - 1) / GROUP_BYTES {
            let base = g * GROUP_BYTES;
            let Some(sums) = self.groups.get_mut(&g) else { continue };
            let part = end.min(base + GROUP_BYTES) - addr.max(base);
            sums.bytes -= part;
            sums.taken -= part + past_end(addr, size, end <= base + GROUP_BYTES);
            sums.held.remove(al, part as u32);
            if addr >= base {
                sums.starts -= 1;
                if sums.longest.1 == addr {
                    // The longest is another block now, if any is left.
                    let left = self.blocks.range(base..base + GROUP_BYTES).filter(|(_, al)| al.size < GROUP_BYTES);
                    sums.longest =
                        left.fold((0, 0), |(len, at), (&a, al)| if al.size > len { (al.size, a) } else { (len, at) });
                }
            }
            if sums.bytes == 0 && sums.starts == 0 {
                self.groups.remove(&g);
            }
        }
    }

    /// The blocks that intersect `[start, end)`, in address order; the
    /// giants among them only with `giants`.
    fn overlapping(&self, start: u64, end: u64, giants: bool) -> impl Iterator<Item = (u64, &Allocation)> {
        let before = self.blocks.range(..start).next_back().filter(move |(a, al)| *a + al.size.max(1) > start);
        let inside = (start < end).then(|| self.blocks.range(start..end)).into_iter().flatten();
        before.into_iter().chain(inside).filter(move |(_, al)| giants || al.size < GROUP_BYTES).map(|(a, al)| (*a, al))
    }

    /// The giants that intersect `[start, end)`, by address and end.
    fn giants_in(&self, start: u64, end: u64) -> impl Iterator<Item = (u64, u64)> {
        let before = self.giants.range(..start).next_back().filter(move |(_, e)| **e > start);
        before.into_iter().chain(self.giants.range(start..end.max(start))).map(|(a, e)| (*a, *e))
    }

    /// The blocks' part in `[start, end)`: their bytes there, what malloc
    /// takes for them, and how many of them start there.
    fn in_range(&self, start: u64, end: u64) -> LargePart {
        let mut all = LargePart::default();
        let direct = |all: &mut LargePart, start: u64, end: u64, giants: bool| {
            for (a, al) in self.overlapping(start, end, giants) {
                all.count(a, al.size, start, end);
            }
        };
        if self.blocks.is_empty() || start >= end {
            return all;
        }
        let Some((first, last)) = whole_units(start, end, GROUP_BYTES) else {
            direct(&mut all, start, end, true);
            return all;
        };
        // The parts of the range before and after its whole groups, then
        // the whole groups by their sums, then the giants over it all.
        let (from, to) = (first * GROUP_BYTES, last * GROUP_BYTES);
        direct(&mut all, start, from, false);
        direct(&mut all, to, end, false);
        for sums in self.groups.range(first..last).map(|(_, s)| s) {
            all.bytes += sums.bytes;
            all.taken += sums.taken;
            all.starts += u64::from(sums.starts);
        }
        for (a, e) in self.giants_in(start, end) {
            all.count(a, e - a, start, end);
        }
        all
    }

    /// The block with the most bytes in `[start, end)`, the first of equals:
    /// its bytes there and its address.
    fn largest_in(&self, start: u64, end: u64) -> Option<(u64, u64)> {
        let mut best: Option<(u64, u64)> = None;
        let mut offer = |bytes: u64, at: u64| {
            if best.is_none_or(|(b, a)| bytes > b || (bytes == b && at < a)) {
                best = Some((bytes, at));
            }
        };
        let part = |a: u64, al: &Allocation| (a + al.size).min(end) - a.max(start);
        if self.blocks.is_empty() || start >= end {
            return None;
        }
        let Some((first, last)) = whole_units(start, end, GROUP_BYTES) else {
            for (a, al) in self.overlapping(start, end, true) {
                offer(part(a, al), a);
            }
            return best;
        };
        let (from, to) = (first * GROUP_BYTES, last * GROUP_BYTES);
        for (a, al) in self.overlapping(start, from, false).chain(self.overlapping(to, end, false)) {
            offer(part(a, al), a);
        }
        // A block that starts in a whole group ends before the group after
        // next, so inside the range, unless it starts in the last whole
        // group: one block there may reach past `end`. When that one is the
        // group's longest, each block starting there is looked at, by its
        // part in the range.
        for (&g, sums) in self.groups.range(first..last).filter(|(_, s)| s.starts > 0) {
            let (len, at) = sums.longest;
            if g + 1 < last || at + len <= end {
                offer(len, at);
            } else {
                let base = g * GROUP_BYTES;
                for (a, al) in self.blocks.range(base..base + GROUP_BYTES).filter(|(_, al)| al.size < GROUP_BYTES) {
                    offer(part(*a, al), *a);
                }
            }
        }
        for (a, e) in self.giants_in(start, end) {
            offer(e.min(end) - a.max(start), a);
        }
        best
    }
}

impl Page {
    /// A record for page `p`, which had none: what it needs to know of the
    /// large blocks and the whole free pages.
    fn fresh(large: &BTreeMap<u64, Allocation>, free_pages: &RangeSet, p: u64) -> Page {
        let base = p * PAGE_SIZE;
        let mut reaching = 0;
        if !large.is_empty() {
            reaching += large.range(..base).next_back().is_some_and(|(a, al)| a + al.size.max(1) > base) as u8;
            // Up to the page's last byte: the end of the last page of all is
            // no address.
            reaching += large.range(base..=base + (PAGE_SIZE - 1)).take(2).count() as u8;
        }
        let whole_free = !free_pages.is_empty() && free_pages.contains(base);
        Page::Bare(Meta { large: reaching, whole_free, slot: 0 })
    }

    fn meta(&self) -> &Meta {
        match self {
            Page::Bare(m) | Page::One(m, _) | Page::Rich(m, _) => m,
        }
    }

    fn meta_mut(&mut self) -> &mut Meta {
        match self {
            Page::Bare(m) | Page::One(m, _) | Page::Rich(m, _) => m,
        }
    }

    /// The live blocks lying wholly in the page, in address order.
    fn blocks(&self) -> &[(u64, Allocation)] {
        match self {
            Page::Bare(_) => &[],
            Page::One(_, b) => std::slice::from_ref(b),
            Page::Rich(_, r) => &r.blocks,
        }
    }

    /// Bytes of the page's own live blocks.
    fn bytes(&self) -> u32 {
        match self {
            Page::Bare(_) => 0,
            Page::One(_, (_, al)) => page_bytes(al),
            Page::Rich(_, r) => r.bytes,
        }
    }

    /// Bytes malloc takes for the page's own live blocks.
    fn taken(&self) -> u32 {
        match self {
            Page::Bare(_) => 0,
            Page::One(_, (_, al)) => chunk_for(al.size) as u32,
            Page::Rich(_, r) => r.taken,
        }
    }

    /// The stack, thread and bytes of the block with the most bytes.
    fn top(&self) -> (StackId, u32, u32) {
        match self {
            Page::Bare(_) => (NO_STACK, 0, 0),
            Page::One(_, (_, al)) => (al.stack, al.tid, page_bytes(al)),
            Page::Rich(_, r) => r.top,
        }
    }

    /// Byte ranges of the page known to be free (see [`RichPage::free`]).
    fn free(&self) -> &[(u16, u16)] {
        match self {
            Page::Rich(_, r) => &r.free,
            _ => &[],
        }
    }

    /// Bytes of the page known to be free in its ranges.
    fn free_bytes(&self) -> u32 {
        match self {
            Page::Rich(_, r) => r.free_bytes,
            _ => 0,
        }
    }

    fn is_empty(&self) -> bool {
        self.blocks().is_empty() && self.free().is_empty()
    }

    /// The page as a rich record, to change its list of blocks or of free
    /// ranges; [`Page::tidy`] makes it small again if it can be.
    #[inline]
    fn rich(&mut self) -> &mut RichPage {
        if !matches!(self, Page::Rich(..)) {
            let meta = *self.meta();
            let blocks = self.blocks().to_vec();
            let (bytes, taken, top) = (self.bytes(), self.taken(), self.top());
            let page = RichPage { blocks, bytes, taken, top, free: Vec::new(), free_bytes: 0 };
            *self = Page::Rich(meta, Box::new(page));
        }
        match self {
            Page::Rich(_, r) => r,
            _ => unreachable!("made rich above"),
        }
    }

    /// Back to the small record when a single block, or none, and no free
    /// range are left.
    fn tidy(&mut self) {
        if let Page::Rich(meta, r) = self
            && r.free.is_empty()
            && r.blocks.len() < 2
        {
            *self = match r.blocks.first() {
                Some(&b) => Page::One(*meta, b),
                None => Page::Bare(*meta),
            };
        }
    }

    /// Inserts `b` at position `i`, and counts it in `held`, its group's.
    /// The block with the most bytes stays the summary's unless the new one
    /// has more.
    fn insert_block(&mut self, i: usize, b: (u64, Allocation), held: &mut Holdings) {
        let bb = page_bytes(&b.1);
        held.add(&b.1, bb);
        if let Page::Bare(meta) = *self {
            *self = Page::One(meta, b);
            return;
        }
        let r = self.rich();
        r.bytes += bb;
        if bb > r.top.2 {
            r.top = (b.1.stack, b.1.tid, bb);
        }
        r.blocks.insert(i, b);
        let (more, less) = taken_by(&r.blocks, i);
        r.taken = r.taken + more - less;
    }

    /// Takes out the block at position `i`, and out of `held`, its group's.
    /// When it was the one with the most bytes, the next is found among the
    /// others.
    fn remove_block(&mut self, i: usize, held: &mut Holdings) -> (u64, Allocation) {
        if let Page::One(meta, b) = *self {
            assert_eq!(i, 0, "no block {i} to remove");
            held.remove(&b.1, page_bytes(&b.1));
            *self = Page::Bare(meta);
            return b;
        }
        let r = self.rich();
        let (more, less) = taken_by(&r.blocks, i);
        r.taken = r.taken + less - more;
        let b = r.blocks.remove(i);
        let bb = page_bytes(&b.1);
        held.remove(&b.1, bb);
        r.bytes -= bb;
        if r.top == (b.1.stack, b.1.tid, bb) {
            r.find_top();
        }
        self.tidy();
        b
    }

    /// Forgets the free ranges (the whole page is known free).
    fn clear_free(&mut self) {
        if let Page::Rich(_, r) = self {
            r.free.clear();
            r.free_bytes = 0;
        }
        self.tidy();
    }

    /// Replaces the free ranges with `free` (sorted, disjoint, not touching).
    fn set_free(&mut self, free: Vec<(u16, u16)>) {
        if free.is_empty() {
            self.clear_free();
        } else {
            let r = self.rich();
            r.free_bytes = free.iter().map(|&(lo, hi)| u32::from(hi - lo)).sum();
            r.free = free;
        }
    }

    /// Marks `[lo, hi)` of the page known to be free.
    fn insert_free(&mut self, mut lo: u16, mut hi: u16) {
        if lo >= hi {
            return;
        }
        let r = self.rich();
        let free = &mut r.free;
        // Absorb the pieces that overlap or touch it.
        let first = free.partition_point(|&(_, e)| e < lo);
        let mut last = first;
        let mut absorbed = 0;
        while last < free.len() && free[last].0 <= hi {
            absorbed += u32::from(free[last].1 - free[last].0);
            (lo, hi) = (lo.min(free[last].0), hi.max(free[last].1));
            last += 1;
        }
        r.free_bytes = r.free_bytes + u32::from(hi - lo) - absorbed;
        // The usual cases (a range alone, or grown by one beside it) without
        // a splice, which costs several times as much for one element.
        match last - first {
            0 => free.insert(first, (lo, hi)),
            1 => free[first] = (lo, hi),
            _ => {
                free[first] = (lo, hi);
                free.drain(first + 1..last);
            }
        }
    }

    /// `[lo, hi)` of the page is no longer known to be free.
    fn remove_free(&mut self, lo: u16, hi: u16) {
        if lo >= hi || self.free().is_empty() {
            return;
        }
        let r = self.rich();
        let free = &mut r.free;
        let first = free.partition_point(|&(_, e)| e <= lo);
        // The pieces it takes follow the first: one, usually.
        let last = first + free[first..].iter().take_while(|&&(s, _)| s < hi).count();
        if first == last {
            return;
        }
        let (s, e) = (free[first].0, free[last - 1].1);
        // What the pieces held, against what is left of them.
        let held: u32 = free[first..last].iter().map(|&(s, e)| u32::from(e - s)).sum();
        let left = u32::from(lo.saturating_sub(s)) + u32::from(e.saturating_sub(hi));
        r.free_bytes = r.free_bytes - held + left;
        // What is left of the pieces `[first, last)`: the part of the first
        // before `lo`, and of the last after `hi`. In place where it can be.
        match (s < lo, e > hi) {
            (false, false) if last == first + 1 => drop(free.remove(first)),
            (false, false) => drop(free.drain(first..last)),
            (true, false) => {
                free[first] = (s, lo);
                free.drain(first + 1..last);
            }
            (false, true) => {
                free[last - 1] = (hi, e);
                free.drain(first..last - 1);
            }
            (true, true) if last == first + 1 => {
                free[first] = (s, lo);
                free.insert(first + 1, (hi, e));
            }
            (true, true) => {
                free[first] = (s, lo);
                free[last - 1] = (hi, e);
                free.drain(first + 1..last - 1);
            }
        }
        self.tidy();
    }

    /// Bytes of `[lo, hi)` of the page known to be free.
    fn free_in(&self, lo: u16, hi: u16) -> u64 {
        let free = self.free();
        let first = free.partition_point(|&(_, e)| e <= lo);
        free[first..].iter().take_while(|&&(s, _)| s < hi).map(|&(s, e)| (e.min(hi) - s.max(lo)) as u64).sum()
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

/// Two iterators of blocks in address order, merged in address order: the
/// blocks within pages and the large ones.
struct ByAddress<A: Iterator, B: Iterator> {
    a: std::iter::Peekable<A>,
    b: std::iter::Peekable<B>,
}

impl<'h, A, B> Iterator for ByAddress<A, B>
where
    A: Iterator<Item = (u64, &'h Allocation)>,
    B: Iterator<Item = (u64, &'h Allocation)>,
{
    type Item = (u64, &'h Allocation);

    fn next(&mut self) -> Option<Self::Item> {
        match (self.a.peek(), self.b.peek()) {
            (Some(x), Some(y)) if y.0 < x.0 => self.b.next(),
            (Some(_), _) => self.a.next(),
            (None, _) => self.b.next(),
        }
    }
}

fn by_address<'h>(
    a: impl Iterator<Item = (u64, &'h Allocation)>,
    b: impl Iterator<Item = (u64, &'h Allocation)>,
) -> impl Iterator<Item = (u64, &'h Allocation)> {
    ByAddress { a: a.peekable(), b: b.peekable() }
}

/// What a range of addresses holds, for one grid cell. Which site or
/// thread holds the most of it is told by [`Heap::for_each_holding`], by
/// call stack rather than by site: one site has many call stacks, and only
/// the interface knows which stacks share a site's name.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeapSummary {
    /// Bytes of live blocks, as the program asked for them.
    pub allocated: u64,
    /// Bytes glibc's malloc takes for those blocks (see [`crate::chunks`]),
    /// which holds where it allocated them ([`Heap::in_glibc_chunks`]). Exact
    /// for a range within a page. The sums of whole pages miss 16 bytes where a
    /// chunk has them to spare and the next block is in another page.
    pub taken: u64,
    pub count: u64,
    /// Bytes the allocator is known to have free (freed after tracing began).
    pub known_free: u64,
}

/// The most bytes that a chunk in one of glibc's arenas holds beyond the size
/// asked for: 15 to round it up, and a rest too small for a chunk of its own,
/// which memalign leaves up to 32 bytes of. A chunk with a mapping of its own
/// can hold much more.
pub const CHUNK_SPARE: u64 = 15 + 32;

/// The program's blocks that memlive leaves out. Nobody knows where they are, so
/// memory without a block may be in use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Omitted<'a> {
    /// All but those that a filtered recording keeps, which it says in words.
    AllBut(&'a str),
    /// Those from C++'s `new`, where the tracer leaves its operators alone to not harm
    /// the program.
    FromNew,
    /// Those smaller than this many bytes (`--min-alloc`).
    SmallerThan(u64),
}

impl fmt::Display for Omitted<'_> {
    /// Why memlive does not know every block, as words that follow "because".
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Omitted::AllBut(kept) => write!(f, "the recording only keeps {kept}"),
            Omitted::FromNew => f.write_str(WITHOUT_NEW),
            Omitted::SmallerThan(size) => {
                write!(f, "--min-alloc leaves out blocks smaller than {}", format_size(*size))
            }
        }
    }
}

/// How long frees are remembered for guarded apply.
const FREE_TOMBSTONES: usize = 4096;

/// How many of the latest frees a heap walk that reaches the model late is
/// checked against at least: 16 bytes each, 1 MiB.
const WALK_GUARD_FREES: usize = 1 << 16;

/// And at most, 16 MiB, of the frees of the last [`WALK_GUARD_NS`]: a busy program
/// frees more than the others while a large heap is walked.
const WALK_GUARD_MOST: usize = 1 << 20;

/// How long after its moment a walk comes, at most, as a rule: it takes about 0.1 s for
/// a million chunks.
const WALK_GUARD_NS: u64 = 1_000_000_000;

/// The latest frees, for a heap walk that reaches the model after frees
/// newer than it: the walk saw their blocks in use, and must not bring them
/// back. A walk's event is stamped when the threads were stopped and sent once
/// they go on, and the walk of a copy is made only then. Past the sequencer's
/// window, it arrives after the program's newer events were released, a
/// straggler. Not stored in recordings: a heap loaded from a keyframe remembers
/// no free from before it, and knows that it does not.
#[derive(Clone, Debug, Default)]
struct FreeLog {
    /// When each free happened and its address, in the order applied.
    frees: VecDeque<(u64, u64)>,
    /// The newest time of a free not in `frees`, dropped for room or
    /// applied before the keyframe this heap was loaded from: a walk older
    /// than it cannot be checked against every free newer than itself.
    /// `None` until the first free after loading, which sets it from the
    /// newest free the heap knew of.
    forgotten_ns: Option<u64>,
}

impl FreeLog {
    /// A free of `addr` at `ts`; `newest_ns` is the newest free the heap
    /// knew of before it. More than [`WALK_GUARD_FREES`] are only kept if a walk has
    /// yet to find `older` blocks, those from before tracing: with these known, a block
    /// that a walk finds and the heap does not hold was freed.
    fn push(&mut self, addr: u64, ts: u64, newest_ns: u64, older: bool) {
        let forgotten = self.forgotten_ns.get_or_insert(newest_ns);
        let most = |oldest: u64| match older && oldest.saturating_add(WALK_GUARD_NS) >= ts {
            true => WALK_GUARD_MOST,
            false => WALK_GUARD_FREES,
        };
        while self.frees.front().is_some_and(|&(t, _)| self.frees.len() >= most(t))
            && let Some((t, _)) = self.frees.pop_front()
        {
            *forgotten = (*forgotten).max(t);
        }
        if self.frees.len() < WALK_GUARD_FREES && self.frees.capacity() > 2 * WALK_GUARD_FREES {
            self.frees.shrink_to(WALK_GUARD_FREES);
        }
        self.frees.push_back((ts, addr));
    }

    /// Whether every free newer than `ts` is still here, `newest_ns` being
    /// the newest free the heap knows of.
    fn holds_all_since(&self, ts: u64, newest_ns: u64) -> bool {
        self.forgotten_ns.unwrap_or(newest_ns) <= ts
    }
}

/// Blocks taken out of the heap before their own free arrived, each with
/// when it was taken, oldest first and at most [`FREE_TOMBSTONES`]: when
/// the free comes, it is paired with its block instead of being counted as
/// the free of a block never seen. Frees of blocks allocated before tracing
/// started find none, and are many after attaching: an index by address
/// spares them a search of the whole queue. It is not stored (a recording
/// keeps the queue as it was before the index existed) and is rebuilt when
/// first needed.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(transparent)]
struct Parked {
    queue: VecDeque<(u64, Allocation, u64)>,
    /// How many blocks of the queue lie at each address.
    #[serde(skip)]
    index: Option<FastMap<u64, u32>>,
}

impl Parked {
    fn push(&mut self, addr: u64, al: Allocation, at: u64) {
        self.queue.push_back((addr, al, at));
        if let Some(index) = &mut self.index {
            *index.entry(addr).or_default() += 1;
        }
        if self.queue.len() > FREE_TOMBSTONES
            && let Some((a, _, _)) = self.queue.pop_front()
        {
            self.unindex(a);
        }
    }

    fn unindex(&mut self, addr: u64) {
        if let Some(index) = &mut self.index
            && let Some(n) = index.get_mut(&addr)
        {
            *n -= 1;
            if *n == 0 {
                index.remove(&addr);
            }
        }
    }

    /// The blocks taken out of the heap last, as of `from`, may have been
    /// freed as late as `to`.
    fn postpone(&mut self, from: u64, to: u64) {
        for (_, _, at) in self.queue.iter_mut().rev().take_while(|(_, _, at)| *at == from) {
            *at = to;
        }
    }

    /// Takes out the block at `addr` that a free at `ts` frees: one
    /// allocated by then, and taken out of the heap at or after it.
    fn take(&mut self, addr: u64, ts: u64) -> Option<Allocation> {
        if self.queue.is_empty() {
            return None;
        }
        let queue = &self.queue;
        let index = self.index.get_or_insert_with(|| {
            let mut index = FastMap::default();
            for (a, _, _) in queue {
                *index.entry(*a).or_default() += 1;
            }
            index
        });
        if !index.contains_key(&addr) {
            return None;
        }
        let i = self.queue.iter().position(|(a, al, at)| *a == addr && al.born_ns <= ts && ts <= *at)?;
        let (_, al, _) = self.queue.remove(i)?;
        self.unindex(addr);
        Some(al)
    }
}

/// A free seen lately, so that an allocation that happened before it but
/// is delivered after it is known to be gone already (see [`Heap::alloc`]).
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct RecentFree {
    addr: u64,
    ts: u64,
    tid: u32,
    /// The free's call stack, when it was captured.
    stack: StackId,
    /// No block was known at `addr` when the free came, so it was counted
    /// in `frees_of_unknown`, until its allocation turns up late.
    unknown: bool,
}

/// Threads whose figures are kept without asking which of them have ended.
const MANY_THREADS: usize = 1024;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Heap {
    /// The live blocks within a page and the memory known to be free, page
    /// by page.
    pages: PageMap,
    /// Live blocks that cross from one page into another, by address.
    large: LargeBlocks,
    /// Pages known to be free from end to end, which have no record in
    /// `pages` for it (or one that says so, `Page::whole_free`).
    free_pages: RangeSet,
    /// Number of live blocks.
    count: usize,
    stacks: StackTable,
    sites: FastMap<StackId, Tally>,
    /// How long the freed blocks of each stack lived.
    lifetimes: FastMap<StackId, Lifetimes>,
    /// The last block each thread allocated, until it is freed or the
    /// thread allocates again: freed by that thread first, it was a
    /// temporary allocation (see [`Lifetimes`]).
    last_blocks: FastMap<u32, u64>,
    /// The figures of each thread that runs, and of ended ones until
    /// [`Heap::forget_ended_threads`] drops them.
    threads: FastMap<u32, ThreadHeap>,
    /// How many of `threads` were left when they were last gone through for
    /// ended ones. Not stored: at worst it is done once more.
    #[serde(skip)]
    threads_left: usize,
    /// Memory mapped while allocations were traced: everything the allocator
    /// did there is known, so nothing in it is unknown.
    fresh: RangeSet,
    /// Recent frees, oldest first.
    recent_frees: VecDeque<RecentFree>,
    /// The latest frees, for walks that come late (see [`FreeLog`]).
    #[serde(skip)]
    free_log: FreeLog,
    /// Blocks evicted by a newer allocation that overlapped them, with the
    /// time of that allocation: their own free may still arrive. A realloc
    /// releases its old block when it is entered but is reported when it
    /// returns, so another thread can be given the same address in between
    /// and be reported first.
    evictions: Parked,
    /// Blocks whose memory was unmapped, with the time of the unmap: their
    /// own free may still arrive. glibc reallocates a block mapped on its
    /// own with mremap, which is reported when it returns, inside the
    /// realloc, which is reported later.
    unmapped: Parked,
    newest_free_ns: u64,
    total: Tally,
    peak: Peak,
    /// The figures before and after the ranges forgotten since the last
    /// allocator call (see [`Heap::total_before_unmaps`]).
    unmaps: (Tally, Tally),
    /// The programs this process ran before this one, the latest at most
    /// [`MAX_REPLACED`].
    replaced: VecDeque<Replaced>,
    /// The process was forked, and runs its parent's program still.
    at_fork: Option<AtFork>,
    /// When allocation tracing started; mappings older than this may hold
    /// blocks nobody told us about ("attach blind spot").
    pub since_ns: Option<u64>,
    /// Tracing is known to have started. A walk of a heap that is not traced sets
    /// `since_ns` too. Not stored (see [`Heap::is_traced`]).
    #[serde(skip)]
    traced: bool,
    /// Allocations evicted because a newer one overlapped them, whose own
    /// free has not arrived: it was missed (lost event) or happened before
    /// tracing started.
    pub inferred_frees: u64,
    /// Frees of blocks allocated before tracing started.
    pub frees_of_unknown: u64,
    /// Tracing started with the program itself: it had no blocks before.
    all_known: bool,
    /// Blocks smaller than this are left out, as asked: they are never told. What is
    /// kept of memory seen freed still tells a block freed twice, but one of them
    /// may lie there now, so nobody is told that it is free. 0: none are left out.
    #[serde(deserialize_with = "stored::since::<35, _, _>")]
    min_size: u64,
    /// Which blocks a filtered recording keeps, in words, unless it keeps all. Not
    /// stored: its header says it, to those who replay it.
    #[serde(skip)]
    kept: Option<Arc<str>>,
    /// Whether the blocks from C++'s `new` are left out. Not stored: the message about
    /// that is (see [`WITHOUT_NEW`]).
    #[serde(skip)]
    without_new: bool,
    /// Every free is checked: tracing started with the program and nothing was
    /// lost since.
    checking: bool,
    /// The latest wrong frees, at most [`MAX_HEAP_ERRORS`], and how many
    /// there were in all.
    errors: VecDeque<HeapError>,
    error_count: u64,
    /// Free chunks of the latest heap walks that nothing has been allocated
    /// in since, by the address of their block: `(end, state)`.
    walked_free: BTreeMap<u64, (u64, ChunkState)>,
    /// Blocks of the program's own pools, reported through the annotation
    /// API. They usually lie inside blocks from malloc, so they are kept
    /// apart from those, with figures per pool.
    pool_blocks: PoolBlocks,
    pools: HashMap<Arc<str>, Tally>,
    /// The latest heap walk.
    pub last_walk: Option<WalkSummary>,
    /// What the latest heap walk read of glibc's records.
    pub malloc: Option<Arc<MallocReport>>,
}

impl Heap {
    pub fn is_empty(&self) -> bool {
        self.since_ns.is_none() && self.count == 0
    }

    pub fn start(&mut self, ts: u64) {
        self.since_ns.get_or_insert(ts);
    }

    /// Tracing starts in a program that runs already. For a forked child this says
    /// that nobody saw the fork itself. Its parent may have freed blocks since then,
    /// before this copy of its heap was made: a block that the child has can be
    /// missing here, and its free is no wrong one.
    pub fn start_late(&mut self, ts: u64) {
        if self.at_fork.is_some() {
            self.all_known = false;
            self.checking = false;
        }
        self.traced = true;
        self.start(ts);
    }

    /// Tracing starts together with a program (it was launched, or it
    /// executed a new one): every block it allocates will be seen, and
    /// whatever an earlier program had is gone. Stacks are kept, because
    /// their ids stay valid.
    ///
    /// The figures of an earlier program are kept (see [`Heap::replaced`]),
    /// unless it was a forked child's copy of its parent.
    pub fn restart(&mut self, ts: u64) {
        let total = self.total_before_unmaps();
        let mut replaced = std::mem::take(&mut self.replaced);
        if self.at_fork.is_none() && total.allocs > 0 {
            if replaced.len() == MAX_REPLACED {
                replaced.pop_front();
            }
            replaced.push_back(Replaced { ts_ns: ts, total });
        }
        let (stacks, kept) = (std::mem::take(&mut self.stacks), self.kept.take());
        let since_ns = Some(ts);
        *self =
            Heap { stacks, replaced, since_ns, kept, traced: true, all_known: true, checking: true, ..Heap::default() };
    }

    /// Blocks smaller than `min_size` are not told from here on.
    pub fn leave_out_smaller(&mut self, min_size: u64) {
        self.min_size = min_size;
    }

    /// This heap is one of a filtered recording, which only keeps the blocks that
    /// `kept` says.
    pub fn keep_only(&mut self, kept: Arc<str>) {
        self.kept = Some(kept);
    }

    /// The blocks from C++'s `new` are not told. Some malloc libraries free them with the
    /// code of `free` itself, so a free of an unknown block is no wrong one.
    pub fn leave_out_new(&mut self) {
        self.without_new = true;
        self.stop_checks();
    }

    /// The blocks that memlive leaves out, if there are such. No memory is then known to
    /// be free, or known whole.
    pub fn omitted(&self) -> Option<Omitted<'_>> {
        let kept = self.kept.as_deref().map(Omitted::AllBut);
        let from_new = self.without_new.then_some(Omitted::FromNew);
        let small = Some(self.min_size).filter(|&size| size > 0).map(Omitted::SmallerThan);
        kept.or(from_new).or(small)
    }

    /// Whether a block that a heap walk finds is left out for its size: one that can
    /// hold `usable` bytes. It must be one whose free is not told, so this goes by what
    /// the tracer goes by. Of a block from before tracing started, that is what it can
    /// hold. Of the others, it knows the size asked for.
    fn is_too_small(&self, usable: u64) -> bool {
        let spare = if self.all_known { CHUNK_SPARE } else { 0 };
        self.min_size > 0 && usable < self.min_size.saturating_add(spare)
    }

    /// Drops the blocks allocated after `ts`, as if they had never been: this heap is
    /// a copy for a process that was forked at `ts`, and its parent has gone on.
    pub fn undo_since(&mut self, ts: u64) {
        let later: Vec<u64> = self.allocations().filter(|(_, al)| al.born_ns > ts).map(|(a, _)| a).collect();
        for addr in later {
            let Some(al) = self.remove_block(addr) else { continue };
            self.total.undo(al.size);
            self.sites.entry(al.stack).or_default().undo(al.size);
            self.threads.entry(al.tid).or_default().tally.undo(al.size);
        }
    }

    /// The process was forked at `ts`: what this heap holds is a copy of its
    /// parent's, and what it does from here on is its own.
    pub fn fork(&mut self, ts: u64) {
        self.at_fork = Some(AtFork { ts_ns: ts, total: self.total, errors: self.error_count });
        self.peak = Peak { bytes: self.total.live_bytes, ts_ns: ts };
        self.replaced.clear();
        // A walk of its heap comes after all that its parent freed before.
        self.free_log = FreeLog::default();
    }

    /// The programs this process ran before this one, oldest first: the
    /// latest at most [`MAX_REPLACED`].
    pub fn replaced(&self) -> impl ExactSizeIterator<Item = &Replaced> {
        self.replaced.iter()
    }

    /// The figures before what was unmapped since the last allocator call. An
    /// exec takes away all of a program's memory, and may show as that
    /// before it shows as an exec.
    pub fn total_before_unmaps(&self) -> Tally {
        if self.total == self.unmaps.1 { self.unmaps.0 } else { self.total }
    }

    /// What the process itself did: [`Heap::total`], less the calls its
    /// parent had made when it was forked.
    pub fn own_total(&self) -> Tally {
        self.own(self.total)
    }

    /// `total`, figures of the whole heap, less the calls the process's parent
    /// had made when it was forked.
    pub fn own(&self, total: Tally) -> Tally {
        let before = self.at_fork.unwrap_or_default().total;
        Tally {
            allocs: total.allocs.saturating_sub(before.allocs),
            frees: total.frees.saturating_sub(before.frees),
            allocated_bytes: total.allocated_bytes.saturating_sub(before.allocated_bytes),
            ..total
        }
    }

    /// Whether the process was forked with the block `al` in its memory.
    pub fn forked_with(&self, al: &Allocation) -> bool {
        self.at_fork.is_some_and(|f| al.born_ns <= f.ts_ns)
    }

    /// The wrong frees the process made itself, of all that
    /// [`Heap::error_count`] counts.
    pub fn own_errors(&self) -> u64 {
        self.error_count.saturating_sub(self.at_fork.unwrap_or_default().errors)
    }

    /// The most bytes that were live at once: of a forked process, since its
    /// fork.
    pub fn peak(&self) -> Peak {
        self.peak
    }

    /// Notes a new most of live bytes.
    #[inline]
    fn note_peak(&mut self, ts: u64) {
        if self.total.live_bytes > self.peak.bytes {
            self.peak = Peak { bytes: self.total.live_bytes, ts_ns: ts };
        }
    }

    /// Whether the allocations are traced, as far as this state tells: a stored one
    /// only by those that it has seen. Without that, the blocks are those of the
    /// latest walk.
    pub fn is_traced(&self) -> bool {
        self.traced || self.total.allocs > 0 || self.frees_of_unknown > 0
    }

    /// Whether tracing started with the program, which has no blocks from before then.
    pub fn traced_from_start(&self) -> bool {
        self.all_known
    }

    /// Whether everything the allocator did is known, wherever it was: tracing started
    /// with the program, and no block is left out.
    pub fn all_known(&self) -> bool {
        self.all_known && self.omitted().is_none()
    }

    /// Whether every block is known.
    pub fn every_block_known(&self) -> bool {
        self.omitted().is_none() && self.knows_older_blocks()
    }

    /// Whether the blocks from before tracing started are known, but for those that are
    /// left out: tracing started with the program, or the latest walk found them all.
    pub fn knows_older_blocks(&self) -> bool {
        self.all_known || self.last_walk.is_some_and(|walk| walk.skipped == 0 && walk.unguarded == 0)
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn total(&self) -> &Tally {
        &self.total
    }

    pub fn stack(&self, id: StackId) -> Option<StackRef<'_>> {
        self.stacks.get(id)
    }

    /// Every call stack, by id, in no particular order.
    pub fn stacks(&self) -> impl ExactSizeIterator<Item = (StackId, StackRef<'_>)> {
        self.stacks.iter()
    }

    /// Whether memlive knows functions of Python in the program.
    pub fn is_of_python(&self) -> bool {
        self.stacks.is_of_python()
    }

    /// The names of the call stacks' frames, each held once.
    pub fn stack_names(&self) -> &Names {
        self.stacks.names()
    }

    /// The call stacks with their names, by which those of an earlier moment
    /// are named (see [`crate::Model::name_stacks_from`]).
    pub fn stack_table(&self) -> &StackTable {
        &self.stacks
    }

    /// How many call stacks the symbolizer has not named.
    pub fn unnamed_stacks(&self) -> usize {
        self.stacks.unnamed()
    }

    /// Whether the stacks not named may still be: not in a replay, whose
    /// recording has every name it will ever have.
    pub fn names_to_come(&self) -> bool {
        !self.stacks.is_final()
    }

    /// How many frames the call stacks hold in all.
    pub fn stack_frames(&self) -> u64 {
        self.stacks.frames()
    }

    /// Whether every free is checked (see [`HeapError`]).
    pub fn checks_frees(&self) -> bool {
        self.checking
    }

    /// Events were lost: from now on a free of an unknown block may be that
    /// of a block whose allocation was lost, so frees are no longer checked.
    pub fn stop_checks(&mut self) {
        self.checking = false;
    }

    /// The latest wrong frees, oldest first.
    pub fn errors(&self) -> &VecDeque<HeapError> {
        &self.errors
    }

    /// Wrong frees found so far.
    pub fn error_count(&self) -> u64 {
        self.error_count
    }

    pub fn lifetimes(&self) -> &FastMap<StackId, Lifetimes> {
        &self.lifetimes
    }

    pub fn sites(&self) -> &FastMap<StackId, Tally> {
        &self.sites
    }

    pub fn threads(&self) -> &FastMap<u32, ThreadHeap> {
        &self.threads
    }

    /// Drops the figures of the threads that have ended, as `runs` tells, and
    /// have no block left, whenever there are twice as many threads as the last
    /// time left. A program can start hundreds of thousands in hours, and every
    /// keyframe and every copy for a forked child would hold the figures of
    /// each.
    pub fn forget_ended_threads(&mut self, runs: impl Fn(u32) -> bool) {
        if self.threads.len() < 2 * self.threads_left.max(MANY_THREADS) {
            return;
        }
        self.threads.retain(|&tid, t| t.tally.live_count > 0 || runs(tid));
        self.last_blocks.retain(|&tid, _| runs(tid));
        self.threads.shrink_to_fit();
        self.last_blocks.shrink_to_fit();
        self.threads_left = self.threads.len();
    }

    pub fn add_stack(&mut self, id: StackId, frames: Vec<u64>, cut: bool) {
        self.stacks.add(id, frames, cut);
    }

    /// Names the frames of stack `id`, innermost first, each by its source.
    pub fn name_stack(&mut self, id: StackId, names: &[FrameName]) {
        self.stacks.name(id, names);
    }

    /// Gives every stack the names that `later` has for it, or stack `only`
    /// alone (see [`crate::Model::name_stacks_from`]).
    pub(crate) fn name_stacks_from(&mut self, later: &StackTable, only: Option<StackId>) {
        match only {
            Some(id) => self.stacks.name_one_from(id, later),
            None => self.stacks.name_from(later),
        }
    }

    /// The rule that tells each stack's site.
    pub fn site_rule(&self) -> &SiteRule {
        self.stacks.rule()
    }

    /// Tells each stack's site by `rule`, from now on and again for the
    /// stacks named already.
    pub fn set_site_rule(&mut self, rule: SiteRule) {
        self.stacks.set_rule(rule);
    }

    /// The live block starting at `addr`.
    fn block(&self, addr: u64) -> Option<&Allocation> {
        if let Some(page) = self.pages.get(&(addr / PAGE_SIZE))
            && let Ok(i) = page.blocks().binary_search_by_key(&addr, |(a, _)| *a)
        {
            return Some(&page.blocks()[i].1);
        }
        self.large.get(&addr)
    }

    /// The last block within `addr`'s page that starts at or before `addr`
    /// (with `inclusive`) or before it, if it reaches `addr`.
    fn local_reaching(&self, addr: u64, inclusive: bool) -> Option<(u64, &Allocation)> {
        let blocks = self.pages.get(&(addr / PAGE_SIZE))?.blocks();
        let i = blocks.partition_point(|(a, _)| *a < addr || (inclusive && *a == addr));
        let (a, al) = blocks.get(i.checked_sub(1)?)?;
        (a + al.size.max(1) > addr).then_some((*a, al))
    }

    /// The last block starting at or before `addr` (with `inclusive`) or
    /// before it, if it reaches `addr`: one within `addr`'s page, or a large
    /// one.
    fn reaching(&self, addr: u64, inclusive: bool) -> Option<(u64, &Allocation)> {
        self.local_reaching(addr, inclusive).or_else(|| {
            let last =
                if inclusive { self.large.range(..=addr).next_back() } else { self.large.range(..addr).next_back() };
            last.filter(|(a, al)| *a + al.size.max(1) > addr).map(|(a, al)| (*a, al))
        })
    }

    /// The allocation containing `addr`.
    pub fn at(&self, addr: u64) -> Option<(u64, &Allocation)> {
        self.reaching(addr, true)
    }

    /// The large blocks that intersect `[start, end)`, in address order.
    fn large_overlapping(&self, start: u64, end: u64) -> impl Iterator<Item = (u64, &Allocation)> {
        self.large.overlapping(start, end, true)
    }

    /// Allocations that intersect `[start, end)`, in address order.
    pub fn overlapping(&self, start: u64, end: u64) -> impl Iterator<Item = (u64, &Allocation)> {
        // A block within a page reaches `start` only from `start`'s page.
        let before = self.local_reaching(start, false);
        let inside = (start < end)
            .then(|| self.pages.range_of_blocks(start / PAGE_SIZE..=(end - 1) / PAGE_SIZE))
            .into_iter()
            .flatten()
            .flat_map(move |(_, p)| {
                let blocks = p.blocks();
                let first = blocks.partition_point(|(a, _)| *a < start);
                blocks[first..].iter().take_while(move |(a, _)| *a < end)
            })
            .map(|(a, al)| (*a, al));
        by_address(before.into_iter().chain(inside), self.large_overlapping(start, end))
    }

    /// Calls `f` with each live block that intersects `[start, end)`, in
    /// address order: its address, the block, and its bytes in the range
    /// ([`part_in`]). The blocks are those of [`Heap::overlapping`], visited
    /// in plain loops: telling who holds the bytes of a cell visits each
    /// block where the cell covers a group of pages in part
    /// ([`Heap::for_each_holding`]), and every block of the cell when its
    /// bytes are told apart by stack and thread at once (a thread's bytes by
    /// site), which no tally holds.
    pub fn for_each_part(&self, start: u64, end: u64, mut f: impl FnMut(u64, &Allocation, u64)) {
        if start >= end {
            return;
        }
        // A block within a page reaches `start` only from `start`'s page.
        // A large block reaching `start` comes first in `large`: two blocks
        // cannot both reach it.
        if let Some((a, al)) = self.local_reaching(start, false) {
            f(a, al, part_in(a, al, start, end));
        }
        let mut large = self.large_overlapping(start, end).peekable();
        for (_, page) in self.pages.range_of_blocks(start / PAGE_SIZE..=(end - 1) / PAGE_SIZE) {
            let blocks = page.blocks();
            let first = if blocks.first().is_some_and(|(a, _)| *a < start) {
                blocks.partition_point(|(a, _)| *a < start)
            } else {
                0
            };
            for (a, al) in &blocks[first..] {
                if *a >= end {
                    break;
                }
                while let Some((la, lal)) = large.next_if(|(la, _)| la < a) {
                    f(la, lal, part_in(la, lal, start, end));
                }
                f(*a, al, part_in(*a, al, start, end));
            }
        }
        for (la, lal) in large {
            f(la, lal, part_in(la, lal, start, end));
        }
    }

    /// Calls `f` with live bytes of `[start, end)` and the call stack or
    /// thread holding them, as `by` tells them apart: for each group of 64
    /// pages the range covers whole, each stack or thread with its bytes
    /// there, from the group's tallies; elsewhere each block with its bytes
    /// in the range ([`Heap::for_each_part`]). A stack or thread can come
    /// several times. Added up, its bytes are those of its blocks in the
    /// range, each block counting as [`part_in`] counts it.
    ///
    /// A cell of 256 KiB or more covers whole groups, and costs an entry
    /// per stack or thread of each, however many blocks it holds.
    pub fn for_each_holding(&self, start: u64, end: u64, by: HeldBy, mut f: impl FnMut(u32, u64)) {
        let key = |al: &Allocation| match by {
            HeldBy::Stack => al.stack,
            HeldBy::Thread => holding_thread(al),
        };
        let Some((first, last)) = whole_units(start, end, GROUP_BYTES) else {
            self.for_each_part(start, end, |_, al, bytes| f(key(al), bytes));
            return;
        };
        let (from, to) = (first * GROUP_BYTES, last * GROUP_BYTES);
        self.for_each_part(start, from, |_, al, bytes| f(key(al), bytes));
        // The page records' blocks, then the blocks across pages shorter
        // than a group by their parts in each.
        let pages = self.pages.groups_in(first..last).map(|(_, g)| &g.held);
        let large = self.large.groups.range(first..last).map(|(_, s)| &s.held);
        for held in pages.chain(large) {
            for (&k, &bytes) in held.by(by) {
                f(k, u64::from(bytes));
            }
        }
        self.giants_holding(from, to, by, &mut f);
        self.for_each_part(to, end, |_, al, bytes| f(key(al), bytes));
    }

    /// Calls `f` with the bytes in `[start, end)` of each block of a group's
    /// length or more, which no tally holds, and its stack or thread.
    fn giants_holding(&self, start: u64, end: u64, by: HeldBy, f: &mut impl FnMut(u32, u64)) {
        for (a, e) in self.large.giants_in(start, end) {
            if let Some(al) = self.large.get(&a) {
                let key = if by == HeldBy::Stack { al.stack } else { holding_thread(al) };
                f(key, e.min(end) - a.max(start));
            }
        }
    }

    /// Whether a block overlaps `[start, end)`.
    fn any_overlapping(&self, start: u64, end: u64) -> bool {
        self.overlapping(start, end.max(start + 1)).next().is_some()
    }

    pub fn next_after(&self, addr: u64) -> Option<(u64, &Allocation)> {
        let local = self
            .pages
            .range_of_blocks(addr / PAGE_SIZE..)
            .flat_map(|(_, p)| p.blocks().iter())
            .find(|(a, _)| *a > addr)
            .map(|(a, al)| (*a, al));
        let large = self.large.range((std::ops::Bound::Excluded(addr), std::ops::Bound::Unbounded)).next();
        match (local, large.map(|(a, al)| (*a, al))) {
            (Some(l), Some(g)) => Some(if l.0 < g.0 { l } else { g }),
            (l, g) => l.or(g),
        }
    }

    pub fn prev_before(&self, addr: u64) -> Option<(u64, &Allocation)> {
        let local = self
            .pages
            .range_of_blocks(..=addr / PAGE_SIZE)
            .rev()
            .flat_map(|(_, p)| p.blocks().iter().rev())
            .find(|(a, _)| *a < addr)
            .map(|(a, al)| (*a, al));
        let large = self.large.range(..addr).next_back().map(|(a, al)| (*a, al));
        match (local, large) {
            (Some(l), Some(g)) => Some(if l.0 > g.0 { l } else { g }),
            (l, g) => l.or(g),
        }
    }

    pub fn allocations(&self) -> impl Iterator<Item = (u64, &Allocation)> {
        let local = self.pages.values_of_blocks().flat_map(|p| p.blocks().iter().map(|(a, al)| (*a, al)));
        by_address(local, self.large.iter().map(|(a, al)| (*a, al)))
    }

    /// What the heap knows of the pages of group `n`, in order: of those that a
    /// block lies wholly in, and of those with a range known to be free. The
    /// blocks that cross into another page are told by
    /// [`Heap::across_pages`], and the pages that are free from end to end by
    /// [`Heap::free_pages_of_group`].
    pub(crate) fn pages_of_group(&self, n: u64) -> impl Iterator<Item = PageUse<'_>> {
        let knows_free = self.omitted().is_none();
        self.pages.groups_in(n..=n).flat_map(|(_, group)| &group.pages).map(move |page| PageUse {
            slot: usize::from(page.meta().slot),
            blocks: page.blocks(),
            bytes: page.bytes(),
            taken: page.taken(),
            free: if knows_free { page.free() } else { &[] },
        })
    }

    /// The pages of group `n` known to be free from end to end: a bit each, the
    /// lowest for the first page.
    pub(crate) fn free_pages_of_group(&self, n: u64) -> u64 {
        if self.omitted().is_some() { 0 } else { whole_pages(&self.free_pages, n) }
    }

    /// The pages of group `n` of which everything is known, as
    /// [`Heap::is_fresh`] tells it: a bit each, the lowest for the first page.
    pub(crate) fn fresh_pages_of_group(&self, n: u64) -> u64 {
        match self.omitted() {
            Some(_) => 0,
            None if self.all_known => u64::MAX,
            None => whole_pages(&self.fresh, n),
        }
    }

    /// The live blocks that cross from one page into another and intersect
    /// `[start, end)`, in address order.
    pub(crate) fn across_pages(&self, start: u64, end: u64) -> impl Iterator<Item = (u64, &Allocation)> {
        self.large_overlapping(start, end)
    }

    /// Summary of `[start, end)`. Ranges of a page or more are answered from
    /// the page summaries, and from the sums of their groups where they
    /// cover whole groups; smaller ones from the allocations themselves.
    pub fn summary(&self, start: u64, end: u64) -> HeapSummary {
        let mut s = HeapSummary { known_free: self.known_free_in(start, end), ..Default::default() };
        if end - start >= PAGE_SIZE && start.is_multiple_of(PAGE_SIZE) {
            // The pages the range touches, whole.
            let pages_end = end.div_ceil(PAGE_SIZE).saturating_mul(PAGE_SIZE);
            (s.allocated, s.taken, s.count) = self.pages.fold(
                start,
                pages_end,
                (0, 0, 0),
                |(b, t, n), _, g| {
                    (b + u64::from(g.sums.bytes), t + u64::from(g.sums.taken), n + u64::from(g.sums.blocks))
                },
                |(b, t, n), _, p| (b + u64::from(p.bytes()), t + u64::from(p.taken()), n + p.blocks().len() as u64),
            );
            // Blocks across pages, by their part in the range.
            let large = self.large.in_range(start, end);
            s.allocated += large.bytes;
            s.taken += large.taken;
            s.count += large.starts;
            // What is left has no room for a chunk.
            if s.taken + MIN_CHUNK > end - start {
                s.taken = end - start;
            }
        } else {
            // Where the chunk of the block before ends, which can be in the
            // range when its block ends before it.
            let chunk_of = |(a, al): (u64, &Allocation)| a.saturating_add(taken(a, al.size));
            let mut chunk_end = self.prev_before(start).map_or(0, chunk_of);
            let part = |from: u64, to: u64| to.min(end).saturating_sub(from.max(start));
            s.taken = part(0, chunk_end);
            for (a, al) in self.overlapping(start, end) {
                s.allocated += part_in(a, al, start, end);
                if a >= start {
                    s.count += 1;
                    // With the block before it, if there is no room for a chunk
                    // between the two.
                    let from = if a.saturating_sub(chunk_end) < MIN_CHUNK { chunk_end } else { a };
                    chunk_end = chunk_of((a, al));
                    s.taken += part(from, chunk_end);
                }
            }
            // The same for the block after the range.
            let next = chunk_end.saturating_add(MIN_CHUNK - ALIGNMENT);
            if chunk_end < end && end <= next && self.block(next).is_some() {
                s.taken += part(chunk_end, end);
            }
        }
        s.allocated = s.allocated.min(end - start);
        s.taken = s.taken.min(end - start);
        s
    }

    /// The live block with the most bytes in `[start, end)`, for coloring a
    /// cell by the block's age or size. For a range of pages, the page
    /// summaries say which page holds it and by its site, thread and bytes
    /// in that page which block it is; only that page's blocks are looked
    /// at. Where the range covers whole groups of pages, their sums say
    /// which page that is, and which block across pages has the most bytes.
    pub fn largest_block(&self, start: u64, end: u64) -> Option<(u64, Allocation)> {
        if end - start >= PAGE_SIZE && start.is_multiple_of(PAGE_SIZE) {
            // The first page with the largest block, a group at a time where
            // the range covers whole groups.
            let pages_end = end.div_ceil(PAGE_SIZE).saturating_mul(PAGE_SIZE);
            let more = |best: Option<(u64, &Page)>, page: &Page| page.top().2 > best.map_or(0, |(_, b)| b.top().2);
            let best = self.pages.fold(
                start,
                pages_end,
                None,
                |best, key, g| match g.top_page(key) {
                    Some((p, page)) if more(best, page) => Some((p, page)),
                    _ => best,
                },
                |best, p, page| if more(best, page) { Some((p, page)) } else { best },
            );
            // The pages' own blocks first, then a large block with more
            // bytes in the range.
            let mut top = 0;
            let found = best.and_then(|(p, page)| {
                let page_end = (p + 1) * PAGE_SIZE;
                let want = page.top();
                top = want.2 as u64;
                page.blocks()
                    .iter()
                    .find(|(a, al)| (al.stack, al.tid, ((a + al.size.max(1)).min(page_end) - a) as u32) == want)
                    .copied()
            });
            match self.large.largest_in(start, end) {
                Some((bytes, a)) if bytes > top => self.large.get(&a).map(|al| (a, *al)),
                _ => found,
            }
        } else {
            let mut best = None;
            let mut top = 0;
            for (a, al) in self.overlapping(start, end) {
                let bytes = part_in(a, al, start, end);
                if bytes > top {
                    (top, best) = (bytes, Some((a, *al)));
                }
            }
            best
        }
    }

    /// For tests: makes the sums and holdings kept per group of pages again,
    /// from the records and the blocks, and says where they differ from
    /// those kept.
    #[doc(hidden)]
    pub fn check_sums(&self) -> Result<(), String> {
        let pages = &self.pages;
        let misplaced = pages.recent.iter().find(|&&(n, at)| n != u64::MAX && pages.positions.get(&n) != Some(&at));
        if let Some((n, at)) = misplaced {
            return Err(format!("group {n:#x} is remembered at {at}, not where the map has it"));
        }
        if pages.positions.len() + pages.unused.len() != pages.groups.len() {
            let (used, unused) = (pages.positions.len(), pages.unused.len());
            return Err(format!("{used} groups and {unused} positions unused, of {}", pages.groups.len()));
        }
        let mut records = 0;
        for (key, g) in self.pages.groups_in(..) {
            if g.pages.len() != g.mask.count_ones() as usize || g.pages.is_empty() {
                return Err(format!("group {key:#x}: {} records for the mask {:#x}", g.pages.len(), g.mask));
            }
            let (mut want, mut held) = (Sums::default(), Holdings::default());
            for page in &g.pages {
                for (_, al) in page.blocks() {
                    held.add(al, page_bytes(al));
                }
                let free: u32 = page.free().iter().map(|&(lo, hi)| u32::from(hi - lo)).sum();
                if page.is_empty() || free != page.free_bytes() {
                    let slot = page.meta().slot;
                    return Err(format!("group {key:#x}, slot {slot}: {free} B free, said {}", page.free_bytes()));
                }
                let share = Share::of(page);
                if share.taken != page_taken(page.blocks()) {
                    let slot = page.meta().slot;
                    return Err(format!("group {key:#x}, slot {slot}: malloc takes {} B there, said", share.taken));
                }
                (want.bytes, want.taken) = (want.bytes + share.bytes, want.taken + share.taken);
                (want.blocks, want.free) = (want.blocks + share.blocks, want.free + share.free);
                if share.top > want.top {
                    (want.top, want.top_slot) = (share.top, page.meta().slot);
                }
            }
            // Without a block, no slot is the top's.
            if want.top == 0 {
                want.top_slot = g.sums.top_slot;
            }
            if want != g.sums {
                return Err(format!("group {key:#x}: sums {:?}, but its records hold {want:?}", g.sums));
            }
            if held != *g.held {
                return Err(format!("group {key:#x}: holdings {:?}, but its records hold {held:?}", g.held));
            }
            records += g.pages.len();
        }
        if records != self.pages.len() {
            return Err(format!("{records} records, counted {}", self.pages.len()));
        }
        let mut large = LargeBlocks::default();
        for (&a, al) in self.large.iter() {
            large.insert(a, *al);
        }
        if large.groups != self.large.groups || large.giants != self.large.giants {
            let differ = large.groups.iter().find(|(g, s)| self.large.groups.get(g) != Some(s));
            return Err(format!("the sums of blocks across pages differ, first at {differ:?}"));
        }
        Ok(())
    }

    /// Whether a heap read from outside (a keyframe) holds together as its
    /// methods keep it, past what reading its page records and its blocks
    /// across pages checks already (see `check_record`): each record
    /// knows how many blocks across pages reach into its page and whether
    /// the whole page is free; no two blocks overlap; the count of blocks
    /// is theirs; and the whole free pages are whole pages. The sums per
    /// group of pages are made again when it is read.
    pub fn check(&self) -> Result<(), String> {
        self.free_pages.check().map_err(|e| format!("the heap's free pages: {e}"))?;
        if let Some((s, e)) = self.free_pages.iter().find(|(s, e)| s % PAGE_SIZE != 0 || e % PAGE_SIZE != 0) {
            return Err(format!("the heap's free pages hold {s:#x}-{e:#x}, which are not whole pages"));
        }
        self.fresh.check().map_err(|e| format!("the memory mapped while the heap was traced: {e}"))?;
        if let Some((a, _)) = self.pool_blocks.iter().find(|&(a, b)| user_end(a, b.size.max(1)).is_none()) {
            return Err(format!("the pool block at {a:#x} is where no program can have memory"));
        }
        if let Some((s, _)) = self.walked_free.iter().find(|&(&s, &(e, _))| s > e || e > USER_END) {
            return Err(format!("the chunk at {s:#x} that a walk found free is where no program can have memory"));
        }
        // The blocks across pages and their ends, which reading them found
        // within the address space.
        let large: Vec<(u64, u64)> = self.large.iter().map(|(&a, al)| (a, a + al.size)).collect();
        if let Some(w) = large.windows(2).find(|w| w[0].1 > w[1].0) {
            return Err(format!("the blocks across pages at {:#x} and {:#x} overlap", w[0].0, w[1].0));
        }
        let mut blocks = large.len();
        // The first block across pages that ends after the start of the
        // page looked at: the records come in address order.
        let mut next = 0;
        for (p, page) in self.pages.range(..) {
            // Reading the record found its page within the address space.
            let base = p * PAGE_SIZE;
            while large.get(next).is_some_and(|&(_, end)| end <= base) {
                next += 1;
            }
            let last = base + (PAGE_SIZE - 1);
            let reaching = large[next..].iter().take_while(|&&(a, _)| a <= last).count();
            let meta = page.meta();
            if usize::from(meta.large) != reaching {
                return Err(format!(
                    "the record of the page at {base:#x} counts {} blocks across pages in it, not {reaching}",
                    meta.large
                ));
            }
            if meta.whole_free != (!self.free_pages.is_empty() && self.free_pages.contains(base)) {
                return Err(format!("the record of the page at {base:#x} says otherwise than the whole free pages"));
            }
            blocks += page.blocks().len();
        }
        if blocks != self.count {
            return Err(format!("the heap counts {} blocks, but holds {blocks}", self.count));
        }
        // The blocks within pages against those across pages.
        let mut before: Option<(u64, u64)> = None;
        for (a, al) in self.allocations() {
            if let Some((at, end)) = before
                && end > a
            {
                return Err(format!("the blocks at {at:#x} and {a:#x} overlap"));
            }
            before = Some((a, a + al.size.max(1)));
        }
        Ok(())
    }

    /// Bytes allocated in `[start, end)`.
    pub fn allocated_in(&self, start: u64, end: u64) -> u64 {
        self.overlapping(start, end).map(|(a, al)| (a + al.size).min(end) - a.max(start)).sum()
    }

    /// The memory known to be free in the allocator, `[start, end)` each, in
    /// no particular order.
    pub fn free_ranges(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        let in_pages = self.pages.range(..).flat_map(|(p, page)| {
            let base = p * PAGE_SIZE;
            page.free().iter().map(move |&(s, e)| (base + u64::from(s), base + u64::from(e)))
        });
        self.free_pages.iter().chain(in_pages).filter(|_| self.omitted().is_none())
    }

    /// Bytes of `[start, end)` known to be free in the allocator: none where blocks are
    /// left out.
    pub fn known_free_in(&self, start: u64, end: u64) -> u64 {
        if self.omitted().is_some() { 0 } else { self.freed_in(start, end) }
    }

    /// Bytes of `[start, end)` that were free when a block there was last told of. A
    /// block that is left out may lie there now.
    fn freed_in(&self, start: u64, end: u64) -> u64 {
        if start >= end {
            return 0;
        }
        let whole = if self.free_pages.is_empty() { 0 } else { self.free_pages.covered(start, end) };
        // The free ranges of the pages, a group at a time where the range
        // covers whole groups, and a page at a time where it covers whole
        // pages.
        let pieces = self.pages.fold(
            start,
            end,
            0,
            |n, _, g| n + u64::from(g.sums.free),
            |n, p, page| {
                if page.free().is_empty() {
                    return n;
                }
                let base = p * PAGE_SIZE;
                let (lo, hi) = (start.max(base) - base, end.min(base + PAGE_SIZE) - base);
                n + if hi - lo == PAGE_SIZE { u64::from(page.free_bytes()) } else { page.free_in(lo as u16, hi as u16) }
            },
        );
        whole + pieces
    }

    /// The first address in `[start, end)` known to be free in the allocator.
    pub fn first_known_free(&self, start: u64, end: u64) -> Option<u64> {
        if start >= end || self.omitted().is_some() {
            return None;
        }
        let whole = self.free_pages.within(start, end).next().map(|(s, _)| s);
        let piece = self.pages.range(start / PAGE_SIZE..=(end - 1) / PAGE_SIZE).find_map(|(p, page)| {
            let base = p * PAGE_SIZE;
            page.free().iter().find(|&&(_, e)| base + u64::from(e) > start).map(|&(s, _)| base + u64::from(s))
        });
        whole.into_iter().chain(piece).min().map(|at| at.max(start)).filter(|&at| at < end)
    }

    /// Whether the live blocks lie where glibc's malloc could have put them:
    /// each past the end of the chunk of the block before (see
    /// [`crate::chunks`]). In the heap of another allocator many do not.
    ///
    /// Looks at some pages from all over the heap, so it takes about as long for
    /// a heap of any size, unless the program has freed most of a large one. One
    /// pair of blocks in fifty may lie too close: a block whose free was lost
    /// stays where newer blocks come to be.
    pub fn in_glibc_chunks(&self) -> bool {
        // A page of tcmalloc's holds blocks of one size, and not every size is
        // too close. With 64 pages, the answer is wrong for some heaps.
        const PAGES: usize = 256;
        let groups: Vec<_> = spread(&self.pages.groups, 32, |g| g.sums.taken > 0).collect();
        let of_each = PAGES / groups.len().max(1);
        let (mut pairs, mut too_close) = (0u64, 0u64);
        for g in groups {
            for page in spread(&g.pages, of_each, |p| p.blocks().len() > 1) {
                for two in page.blocks().windows(2) {
                    pairs += 1;
                    too_close += u64::from(two[0].0.saturating_add(chunk_for(two[0].1.size)) > two[1].0);
                }
            }
        }
        too_close * 50 <= pairs
    }

    /// `[start, end)` is known to be free in the allocator. Whole pages go
    /// to `free_pages`; the parts of pages at either end to those pages.
    fn insert_free(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        let (first_whole, end_whole) = (start.div_ceil(PAGE_SIZE), end / PAGE_SIZE);
        if first_whole >= end_whole {
            for (p, lo, hi) in page_parts(start, end) {
                self.insert_free_in_page(p, lo, hi);
            }
            return;
        }
        self.free_pages.insert(first_whole * PAGE_SIZE, end_whole * PAGE_SIZE);
        self.pages.edit_range(first_whole..end_whole, |_, page| {
            page.meta_mut().whole_free = true;
            page.clear_free();
        });
        if start < first_whole * PAGE_SIZE {
            self.insert_free_in_page(start / PAGE_SIZE, (start % PAGE_SIZE) as u16, PAGE_SIZE as u16);
        }
        if end > end_whole * PAGE_SIZE {
            self.insert_free_in_page(end_whole, 0, (end % PAGE_SIZE) as u16);
        }
    }

    /// `[lo, hi)` of page `p` is known to be free.
    fn insert_free_in_page(&mut self, p: u64, lo: u16, hi: u16) {
        let (large, free_pages) = (&self.large, &self.free_pages);
        self.pages.edit_or_make(
            p,
            || Page::fresh(large, free_pages, p),
            |page, _| {
                if !page.meta().whole_free {
                    page.insert_free(lo, hi);
                }
            },
        );
    }

    /// `[start, end)` is no longer known to be free.
    fn remove_free(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        let (first, last) = (start / PAGE_SIZE, (end - 1) / PAGE_SIZE);
        if !self.free_pages.is_empty() {
            // Whole free pages the range touches are no longer whole; what
            // of the pages at either end lies outside it stays free.
            let first_whole = self.free_pages.contains(first * PAGE_SIZE);
            let last_whole = last != first && self.free_pages.contains(last * PAGE_SIZE);
            self.free_pages.remove(first * PAGE_SIZE, (last + 1).saturating_mul(PAGE_SIZE));
            self.pages.edit_range(first..=last, |_, page| page.meta_mut().whole_free = false);
            let (first_base, last_base) = (first * PAGE_SIZE, last * PAGE_SIZE);
            if first_whole && start > first_base {
                self.insert_free_in_page(first, 0, (start - first_base) as u16);
            }
            if first_whole && first == last && end < first_base + PAGE_SIZE {
                self.insert_free_in_page(first, (end - first_base) as u16, PAGE_SIZE as u16);
            }
            if last_whole && end < last_base + PAGE_SIZE {
                self.insert_free_in_page(last, (end - last_base) as u16, PAGE_SIZE as u16);
            }
        }
        self.pages.edit_range(first..=last, |p, page| {
            if !page.free().is_empty() {
                let base = p * PAGE_SIZE;
                page.remove_free((start.max(base) - base) as u16, (end.min(base + PAGE_SIZE) - base) as u16);
            }
        });
    }

    /// `[start, end)` was mapped while allocations were traced.
    pub fn mark_fresh(&mut self, start: u64, end: u64) {
        if self.since_ns.is_some() {
            self.fresh.insert(start, end);
        }
    }

    /// Where everything the allocator did is known, in address order, when
    /// that is not everywhere (see [`Heap::all_known`]).
    pub fn known_ranges(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.fresh.iter().filter(|_| self.omitted().is_none())
    }

    /// Whether everything the allocator did in `[start, end)` is known: it was mapped
    /// while tracing, or a walk read it, and no block is left out.
    pub fn is_fresh(&self, start: u64, end: u64) -> bool {
        self.omitted().is_none() && (self.all_known || self.fresh.covered(start, end) >= end - start)
    }

    /// Records a live block at `addr`, which nothing overlaps: in its page,
    /// or with the large blocks if it crosses into another page. The bytes
    /// its group holds by stack and thread follow; the heap's tallies
    /// (`total`, `sites`, `threads`) are the caller's.
    fn insert_block(&mut self, addr: u64, al: Allocation) {
        let end = addr + al.size.max(1);
        let (first, last) = (addr / PAGE_SIZE, (end - 1) / PAGE_SIZE);
        if first == last {
            let (large, free_pages) = (&self.large, &self.free_pages);
            self.pages.edit_or_make(
                first,
                || Page::fresh(large, free_pages, first),
                |page, held| {
                    let i = page.blocks().partition_point(|(a, _)| *a < addr);
                    page.insert_block(i, (addr, al), held);
                },
            );
        } else {
            self.large.insert(addr, al);
            self.pages.edit_range(first..=last, |_, page| page.meta_mut().large += 1);
        }
        self.count += 1;
    }

    /// Takes the live block at `addr` out, and out of the bytes its group
    /// holds by stack and thread. The heap's tallies are the caller's.
    fn remove_block(&mut self, addr: u64) -> Option<Allocation> {
        let p = addr / PAGE_SIZE;
        let local = self.pages.edit(p, |page, held| {
            let i = page.blocks().binary_search_by_key(&addr, |(a, _)| *a).ok()?;
            Some(page.remove_block(i, held).1)
        });
        if let Some(al) = local.flatten() {
            self.count -= 1;
            return Some(al);
        }
        let al = self.large.remove(addr)?;
        let last = (addr + al.size.max(1) - 1) / PAGE_SIZE;
        self.pages.edit_range(p..=last, |_, page| {
            let m = page.meta_mut();
            m.large = m.large.saturating_sub(1);
        });
        self.count -= 1;
        Some(al)
    }

    /// Thread `tid` has ended. glibc frees the thread's cache at that moment, and no
    /// traced call tells.
    pub fn thread_ended(&mut self, tid: u32) {
        let caches = self.malloc.iter().flat_map(|walked| &walked.caches);
        let its: Vec<u64> = caches.filter(|c| c.tid == tid).map(|c| c.addr).collect();
        for at in its {
            // Another block can be there by now.
            let cache = self.block(at).filter(|al| (al.stack, al.tid) == (TCACHE_STRUCT, tid));
            if let Some(size) = cache.map(|al| al.size) {
                self.take(at);
                self.insert_free(at, at + size);
            }
        }
    }

    fn take(&mut self, addr: u64) -> Option<Allocation> {
        let al = self.remove_block(addr)?;
        self.total.remove(al.size);
        self.sites.entry(al.stack).or_default().remove(al.size);
        self.threads.entry(al.tid).or_default().tally.remove(al.size);
        Some(al)
    }

    /// A block of `size` bytes at `addr` was allocated at `ts` by `tid`.
    /// Returns false, and keeps nothing of it, if a program cannot have
    /// memory there: an allocator can return any number, and a program can
    /// write any into the agent's ring buffers.
    pub fn alloc(&mut self, addr: u64, size: u64, tid: u32, stack: StackId, ts: u64) -> bool {
        self.start(ts);
        if addr == 0 {
            return true;
        }
        let Some(end) = user_end(addr, size.max(1)) else { return false };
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
                let (freer, freed_at) = (f.tid, f.ts);
                self.frees_of_unknown -= 1;
                // Not a wrong free after all: its block's allocation came
                // late.
                if let Some(i) = self.errors.iter().position(|e| e.addr == addr && e.ts_ns == freed_at) {
                    self.errors.remove(i);
                    self.error_count -= 1;
                }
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
                // What the thread allocated before is no longer its last.
                self.last_blocks.remove(&tid);
                self.count_lifetime(addr, Allocation { size, born_ns: ts, tid, stack }, freer, freed_at);
            }
            return true;
        }
        let al = Allocation { size, born_ns: ts, tid, stack };
        if !self.alloc_in_one_page(addr, end, al) {
            // Usually nothing is there; only then is a list needed.
            if self.any_overlapping(addr, end) {
                self.evict_overlapping(addr, end, ts);
                if self.overlapping(addr, end).next().is_some() {
                    // A newer block lives here: this one was freed in between.
                    return true;
                }
            }
            self.insert_block(addr, al);
            self.remove_free(addr, end);
        }
        // Empty unless a heap walk found free chunks: no call for every
        // allocation.
        if !self.walked_free.is_empty() {
            self.forget_walked_free(addr, end);
        }
        self.total.add(size);
        self.note_peak(ts);
        self.sites.entry(stack).or_default().add(size);
        self.threads.entry(tid).or_default().tally.add(size);
        // Through the entry, which is inlined, where `insert` is a call.
        *self.last_blocks.entry(tid).or_default() = addr;
        true
    }

    /// The usual allocation: a block within one page, where nothing lives.
    /// Records it with one lookup of the page (two when large blocks reach
    /// into the page), and says whether it did.
    fn alloc_in_one_page(&mut self, addr: u64, end: u64, al: Allocation) -> bool {
        let p = addr / PAGE_SIZE;
        let base = p * PAGE_SIZE;
        if end > base + PAGE_SIZE {
            return false;
        }
        let (large, free_pages) = (&self.large, &self.free_pages);
        // Whether the block went in, and whether the page was free from end
        // to end before it. A page made for a block that does not go in is
        // empty, and dropped.
        let done = self.pages.edit_or_make(
            p,
            || Page::fresh(large, free_pages, p),
            |page, held| {
                // Blocks do not overlap, so the last one starting before
                // `end` is the only one that may reach `addr`, among the
                // page's own blocks and among the large ones.
                let blocks = page.blocks();
                let i = blocks.partition_point(|(a, _)| *a < end);
                let blocked = (i > 0 && blocks[i - 1].0 + blocks[i - 1].1.size.max(1) > addr)
                    || (page.meta().large > 0
                        && large.range(..end).next_back().is_some_and(|(a, b)| a + b.size.max(1) > addr));
                if blocked {
                    return None;
                }
                // The free ranges first: a page left with no other record
                // than its free ranges is then small again before the block
                // goes in, rather than boxed and unboxed for every block
                // allocated there.
                let (lo, hi) = ((addr - base) as u16, (end - base) as u16);
                let whole_free = page.meta().whole_free;
                if whole_free {
                    // The page is no longer free from end to end: what is
                    // left of it is, in pieces of its own.
                    page.meta_mut().whole_free = false;
                    page.set_free([(0, lo), (hi, PAGE_SIZE as u16)].into_iter().filter(|(l, h)| l < h).collect());
                } else {
                    page.remove_free(lo, hi);
                }
                page.insert_block(i, (addr, al), held);
                Some(whole_free)
            },
        );
        let Some(whole_free) = done else { return false };
        if whole_free {
            self.free_pages.remove(base, base + PAGE_SIZE);
        }
        self.count += 1;
        true
    }

    /// Before an allocation of `[addr, end)` at `ts`: evicts the older
    /// blocks there, whose frees were missed or are still to come, unless a
    /// newer block is there (then nothing changes).
    fn evict_overlapping(&mut self, addr: u64, end: u64, ts: u64) {
        let overlapping: Vec<(u64, Allocation)> = self.overlapping(addr, end).map(|(a, al)| (a, *al)).collect();
        // A walk found this very block before its allocation is told. The list of live
        // blocks that the eBPF programs can keep is only read once a second.
        if let [(a, old)] = overlapping[..]
            && (a, old.stack) == (addr, WALKED)
            && old.born_ns > ts
            && old.size >= end - addr
        {
            self.take(a);
            return;
        }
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
            // Its thread has ended (see `thread_ended`).
            if old.stack == TCACHE_STRUCT {
                continue;
            }
            self.inferred_frees += 1;
            self.evictions.push(a, old, ts);
        }
    }

    /// `tid` freed the block at `addr` at `ts`. `size_hint` is the usable
    /// size glibc's chunk header gave, which matters for blocks allocated
    /// before tracing started.
    pub fn free(&mut self, addr: u64, size_hint: Option<u64>, tid: u32, ts: u64) {
        self.free_with(addr, size_hint, tid, ts, NO_STACK, false);
    }

    /// As [`Heap::free`], from a call whose stack is `stack`, which was a
    /// realloc's release of its old block with `realloc`: when every free
    /// is checked, a wrong one is kept as a [`HeapError`].
    pub fn free_with(&mut self, addr: u64, size_hint: Option<u64>, tid: u32, ts: u64, stack: StackId, realloc: bool) {
        self.start(ts);
        if addr == 0 {
            return;
        }
        self.free_log.push(addr, ts, self.newest_free_ns, !self.knows_older_blocks());
        self.newest_free_ns = self.newest_free_ns.max(ts);
        if self.recent_frees.len() >= FREE_TOMBSTONES {
            self.recent_frees.pop_front();
        }
        let mut unknown = false;
        match self.free_in_one_page(addr, ts) {
            Some(al) => self.count_free(addr, al, tid, ts),
            None => match self.block(addr).map(|al| (al.born_ns, al.size)) {
                Some((born, size)) if born <= ts => {
                    let al = self.remove_block(addr).expect("found above");
                    self.insert_free(addr, addr + size.max(1));
                    self.count_free(addr, al, tid, ts);
                }
                // This free belongs to an older block, which a newer one
                // evicted, or an unmap took, before the free arrived: pair
                // them, nothing was lost.
                _ if self.pair_late_free(addr, tid, ts) => {}
                // A newer block: this free belongs to an older one, already
                // gone.
                Some(_) => {}
                None => {
                    unknown = true;
                    self.frees_of_unknown += 1;
                    if self.checking {
                        self.check_free(addr, tid, ts, stack, realloc);
                    }
                    if let Some(end) = size_hint.and_then(|size| user_end(addr, size)) {
                        self.insert_free(addr, end);
                    }
                }
            },
        }
        self.recent_frees.push_back(RecentFree { addr, ts, tid, stack, unknown });
    }

    /// Keeps a free of `addr`, where no block starts, as an error: inside a
    /// block, in memory freed before, or in none (see [`HeapErrorKind`]).
    fn check_free(&mut self, addr: u64, tid: u32, ts: u64, stack: StackId, realloc: bool) {
        let kind = if let Some((block, al)) = self.at(addr) {
            HeapErrorKind::Inside { block, size: al.size, born_ns: al.born_ns, tid: al.tid, stack: al.stack }
        } else if self.freed_in(addr, addr.saturating_add(1)) == 1 {
            let first = self
                .recent_frees
                .iter()
                .rev()
                .find(|f| f.addr == addr && f.ts <= ts && !f.unknown)
                .map(|f| FirstFree { ts_ns: f.ts, tid: f.tid, stack: f.stack });
            HeapErrorKind::DoubleFree { first }
        } else {
            HeapErrorKind::NotABlock
        };
        if self.errors.len() >= MAX_HEAP_ERRORS {
            self.errors.pop_front();
        }
        self.errors.push_back(HeapError { ts_ns: ts, tid, addr, stack, realloc, kind });
        self.error_count += 1;
    }

    /// The usual free: of a block within one page, allocated at or before
    /// `ts`. Takes it out and marks its memory free with one lookup of the
    /// page, and returns it; otherwise changes nothing.
    fn free_in_one_page(&mut self, addr: u64, ts: u64) -> Option<Allocation> {
        let p = addr / PAGE_SIZE;
        let base = p * PAGE_SIZE;
        let al = self.pages.edit(p, |page, held| {
            let i = page.blocks().binary_search_by_key(&addr, |(a, _)| *a).ok()?;
            let al = page.blocks()[i].1;
            let end = addr + al.size.max(1);
            if al.born_ns > ts {
                return None;
            }
            page.remove_block(i, held);
            if !page.meta().whole_free {
                page.insert_free((addr - base) as u16, (end - base) as u16);
            }
            Some(al)
        })??;
        self.count -= 1;
        Some(al)
    }

    /// The tallies of a free by `tid` at `ts` of the block `al` at `addr`.
    fn count_free(&mut self, addr: u64, al: Allocation, tid: u32, ts: u64) {
        self.total.remove(al.size);
        self.sites.entry(al.stack).or_default().remove(al.size);
        // Usually the thread frees its own block: one lookup serves both.
        let owner = self.threads.entry(al.tid).or_default();
        owner.tally.remove(al.size);
        if al.tid == tid {
            owner.frees_done += 1;
        } else {
            owner.freed_by_others += 1;
            self.threads.entry(tid).or_default().frees_done += 1;
        }
        self.count_lifetime(addr, al, tid, ts);
    }

    /// Counts how long the block `al` at `addr` lived, which `tid` freed at
    /// `ts`, and whether it was temporary.
    fn count_lifetime(&mut self, addr: u64, al: Allocation, tid: u32, ts: u64) {
        // Its thread's last allocation, freed by that thread before it
        // allocated again. Another thread may have freed that one and been
        // given its address.
        let temporary = al.tid == tid && self.last_blocks.get(&tid) == Some(&addr);
        if temporary {
            self.last_blocks.remove(&tid);
        }
        // A block a heap walk found has no known allocation time.
        if al.stack != WALKED {
            let life = self.lifetimes.entry(al.stack).or_default();
            let b = &mut life.buckets[Lifetimes::bucket(ts.saturating_sub(al.born_ns))];
            *b = b.saturating_add(1);
            life.temporary += temporary as u64;
        }
    }

    /// Pairs a late free of `addr` at `ts` with the block it frees, if an
    /// eviction or an unmap took it out of the heap before. Its bytes were
    /// counted as freed then; what is left is who freed it, and how long it
    /// lived.
    fn pair_late_free(&mut self, addr: u64, tid: u32, ts: u64) -> bool {
        let al = if let Some(al) = self.evictions.take(addr, ts) {
            self.inferred_frees -= 1;
            al
        } else if let Some(al) = self.unmapped.take(addr, ts) {
            al
        } else {
            return false;
        };
        if al.tid != tid {
            self.threads.entry(al.tid).or_default().freed_by_others += 1;
        }
        self.threads.entry(tid).or_default().frees_done += 1;
        self.count_lifetime(addr, al, tid, ts);
        true
    }

    /// Forgets the blocks inside `[start, end)`, which was unmapped at `ts`
    /// (see [`Heap::forget_blocks`]), and what is known of its free memory.
    pub fn forget_range(&mut self, start: u64, end: u64, ts: u64) {
        self.forget_blocks(start, end, ts);
        if self.pages.is_empty() && self.large.is_empty() && self.free_pages.is_empty() && self.fresh.is_empty() {
            return;
        }
        self.remove_free(start, end);
        self.fresh.remove(start, end);
        self.forget_walked_free(start, end);
    }

    /// Forgets the blocks inside `[start, end)`, which was unmapped at `ts`,
    /// but not those allocated since: they lie in memory mapped there again,
    /// which an unmap that comes late, or a /proc snapshot (see
    /// [`crate::reconcile::correction`]), knows nothing of.
    pub fn forget_blocks(&mut self, start: u64, end: u64, ts: u64) {
        for b in self.pool_blocks.take(start, end, |b| b.born_ns <= ts) {
            self.left_pool(b);
        }
        let inside: Vec<u64> =
            self.overlapping(start, end).filter(|(_, al)| al.born_ns <= ts).map(|(a, _)| a).collect();
        if inside.is_empty() {
            return;
        }
        if self.total != self.unmaps.1 {
            self.unmaps.0 = self.total;
        }
        for a in inside {
            if let Some(al) = self.take(a) {
                self.unmapped.push(a, al, ts);
            }
        }
        self.unmaps.1 = self.total;
    }

    /// The mappings were compared with a /proc snapshot read from
    /// `started_ns` to `ts`, and what it lacked was forgotten as of
    /// `started_ns`: the blocks there were freed by the end of the read, and
    /// a free from during it may still arrive.
    pub fn compared(&mut self, started_ns: u64, ts: u64) {
        self.unmapped.postpone(started_ns, ts);
    }

    /// The program allocated `[addr, addr + size)` from its pool `pool` at
    /// `ts`. A block of the same pool there before was freed without the
    /// program saying so: it is replaced. A block of another pool there stays:
    /// this one is cut from it. Returns false, and keeps nothing of it, if a
    /// program cannot have memory there, as [`Heap::alloc`] does.
    pub fn pool_alloc(&mut self, pool: Arc<str>, addr: u64, size: u64, tid: u32, stack: StackId, ts: u64) -> bool {
        if user_end(addr, size.max(1)).is_none() {
            return false;
        }
        let block = PoolBlock { pool: pool.clone(), size, born_ns: ts, tid, stack };
        for old in self.pool_blocks.insert(addr, block) {
            self.left_pool(old);
        }
        self.pools.entry(pool).or_default().add(size);
        true
    }

    /// The program freed its block at `addr` of `pool` at `ts`.
    pub fn pool_free(&mut self, pool: &str, addr: u64, ts: u64) {
        if let Some(b) = self.pool_blocks.remove(pool, addr, ts) {
            self.left_pool(b);
        }
    }

    /// The tallies of a pool's block that is gone.
    fn left_pool(&mut self, b: PoolBlock) {
        self.pools.entry(b.pool).or_default().remove(b.size);
    }

    /// Pool blocks that intersect `[start, end)`, in address order. A pool may
    /// be cut from the blocks of another: at one address, those come first.
    pub fn pool_blocks_in(&self, start: u64, end: u64) -> impl Iterator<Item = (u64, &PoolBlock)> {
        self.pool_blocks.overlapping(start, end)
    }

    /// The same blocks, each with its bytes in `[start, end)` that no other
    /// pool's block was cut from.
    pub fn pool_shares_in(&self, start: u64, end: u64) -> Vec<(u64, &PoolBlock, u64)> {
        self.pool_blocks.shares(start, end)
    }

    /// Live and total figures per pool.
    pub fn pools(&self) -> &HashMap<Arc<str>, Tally> {
        &self.pools
    }

    /// The state the latest walk found the free chunk containing `addr`
    /// in, with the chunk's block range, if no allocation in that chunk was
    /// told since.
    pub fn walked_free_at(&self, addr: u64) -> Option<(u64, u64, ChunkState)> {
        self.walked_free.range(..=addr).next_back().filter(|(_, (end, _))| addr < *end).map(|(&s, &(e, st))| (s, e, st))
    }

    /// The free chunks of the latest walks that overlap `[start, end)`, but for
    /// those in which an allocation was told since: `(block start, end, state)`.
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
    ///
    /// A walk that comes after events newer than it (a straggler, see
    /// [`FreeLog`]) leaves the heap as if it had come in time: a block it saw
    /// in use whose free came first is not brought back, its memory free, and
    /// memory it saw free where a newer block lies now stays that block's. It
    /// is checked against the latest frees. Where it is older than the frees that
    /// the heap remembers, a block it found that the heap does not hold
    /// may have been freed since: it is not added, and unless tracing knew its
    /// memory whole, the memory is left unknown and the walk counts it
    /// (`unguarded`).
    ///
    /// Blocks that are left out for their size stay out of the heap: no free would
    /// take them away again. Only the walk's count of chunks in use has them.
    ///
    /// Returns how many chunks it passed over because a program cannot have
    /// them: smaller than a chunk's header, or where it can have no memory. The
    /// walker finds none, but a recording made by hand can hold them.
    pub fn apply_walk(&mut self, walk: &HeapWalk, ts: u64) -> u64 {
        self.start(ts);
        let mut impossible = 0;
        let mut summary = WalkSummary {
            ts_ns: ts,
            chunks: walk.chunks.len() as u64,
            stopped_ns: walk.stopped_ns,
            retries: walk.retries,
            skipped: walk.skipped.len() as u32,
            ..WalkSummary::default()
        };
        // Blocks whose free was reported just before the walk: the walk can
        // stop a thread inside free, before glibc takes the chunk back. A
        // walk that comes late, after more frees newer than it than the
        // recent frees hold, finds them in the free log, which holds more;
        // a heap loaded from a keyframe has only the recent frees for the
        // frees before it.
        let just_before = |t: u64| t.saturating_add(WALK_IN_PROGRESS_NS) >= ts;
        let being_freed: std::collections::HashSet<u64> = self
            .recent_frees
            .iter()
            .rev()
            .map(|f| (f.ts, f.addr))
            .take_while(|&(t, _)| just_before(t))
            .chain(self.free_log.frees.iter().rev().copied().take_while(|&(t, _)| just_before(t)))
            .filter(|&(t, _)| t <= ts)
            .map(|(_, a)| a)
            .collect();
        // Blocks freed after the walk whose frees came before it, and
        // whether the heap still remembers every free newer than the walk.
        let freed_since: FastMap<u64, ()> = if self.newest_free_ns > ts {
            self.free_log.frees.iter().filter(|&&(t, _)| t > ts).map(|&(_, a)| (a, ())).collect()
        } else {
            FastMap::default()
        };
        let guarded = self.free_log.holds_all_since(ts, self.newest_free_ns);
        let mut unguarded: Vec<(u64, u64)> = Vec::new();
        for c in &walk.chunks {
            if c.size < CHUNK_HEADER || user_end(c.addr, c.size).is_none() {
                impossible += 1;
                continue;
            }
            let (block, end) = (c.block(), c.block() + c.usable());
            if c.state.is_free() {
                summary.free_bytes = summary.free_bytes.saturating_add(c.size);
                summary.tcache_chunks += matches!(c.state, ChunkState::Tcache { .. }) as u64;
                summary.stale += self.evict_for_walk(block, c.addr + c.size, ts);
                if !self.insert_free_under_newer(block, c.addr + c.size) {
                    self.walked_free.insert(block, (c.addr + c.size, c.state));
                }
                continue;
            }
            summary.in_use += 1;
            // Nobody sees the end of a block that a walk found where calls of malloc are not
            // traced, nor glibc free the cache of a thread that has ended. Another block can
            // lie there by now.
            let same = |al: &Allocation| !matches!(al.stack, WALKED | TCACHE_STRUCT) || al.size == c.usable();
            if self.block(block).is_some_and(same) || being_freed.contains(&block) {
                continue;
            }
            summary.stale += self.evict_for_walk(block, end, ts);
            if self.is_too_small(c.usable()) {
                continue;
            }
            if freed_since.contains_key(&block) {
                // Freed after the walk, the free applied first: gone.
                self.insert_free_under_newer(block, end);
                continue;
            }
            if self.any_overlapping(block, end) {
                // Newer than the walk.
                continue;
            }
            // A cache structure, which glibc frees without a traced call,
            // has no free to be checked against.
            let cache = matches!(c.state, ChunkState::TcacheStruct { .. });
            if !guarded && !cache {
                // A free newer than the walk, which the heap no longer
                // remembers, may have taken it. Where tracing knew the
                // memory whole, the heap holds every block there is, and not
                // this one; elsewhere its memory is left unknown, and
                // counted.
                if !self.is_fresh(block, end) {
                    summary.unguarded += 1;
                    unguarded.push((block, end));
                }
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
        self.note_peak(ts);
        // The walked regions become known only now: memory tracing knew
        // whole before is told apart above.
        for &(start, end) in &walk.regions {
            self.fresh.insert(start, end);
        }
        for (start, end) in unguarded {
            self.fresh.remove(start, end);
        }
        self.last_walk = Some(summary);
        self.malloc = Some(Arc::new(MallocReport::of(walk, ts)));
        impossible
    }

    /// Memory a walk saw free, or a block of which it saw freed since,
    /// `[start, end)`, becomes known to be free, but for the blocks that
    /// lie there now, newer than the walk (once [`Heap::evict_for_walk`]
    /// took the older ones): as if the walk had come before them, which
    /// took their memory as they came. Returns whether there were any.
    fn insert_free_under_newer(&mut self, start: u64, end: u64) -> bool {
        self.insert_free(start, end);
        if !self.any_overlapping(start, end) {
            return false;
        }
        let newer: Vec<(u64, u64)> = self.overlapping(start, end).map(|(a, al)| (a, a + al.size.max(1))).collect();
        for (a, e) in newer {
            self.remove_free(a, e);
        }
        true
    }

    /// Before the walk's chunk `[start, end)` is recorded: evicts the blocks
    /// born at or before `ts` that overlap it, which the walk shows were
    /// freed. Returns how many of their frees were missed: that of a thread's cache
    /// cannot be traced.
    fn evict_for_walk(&mut self, start: u64, end: u64, ts: u64) -> u64 {
        if !self.any_overlapping(start, end) {
            return 0;
        }
        let stale: Vec<(u64, Allocation)> =
            self.overlapping(start, end).filter(|(_, al)| al.born_ns <= ts).map(|(a, al)| (a, *al)).collect();
        let mut missed = 0;
        for (a, old) in stale {
            self.take(a);
            if old.stack != TCACHE_STRUCT {
                missed += 1;
                self.evictions.push(a, old, ts);
            }
        }
        self.inferred_frees += missed;
        missed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrong_frees_are_told_when_every_block_is_known() {
        let mut h = Heap::default();
        // Traced from the program's first instruction.
        h.restart(1);
        assert!(h.checks_frees());
        h.alloc(0x1000, 32, 1, 7, 10);
        h.free_with(0x1000, None, 1, 20, 9, false);
        // Freed again, by another thread: a double free.
        h.free_with(0x1000, None, 2, 30, 11, false);
        // The inside of a live block.
        h.alloc(0x2000, 64, 1, 7, 40);
        h.free_with(0x2010, None, 1, 50, 12, false);
        // No block at all, given to realloc.
        h.free_with(0x9000, None, 1, 60, 13, true);
        assert_eq!(h.error_count(), 3);
        let e: Vec<&HeapError> = h.errors().iter().collect();
        assert_eq!(e[0].kind, HeapErrorKind::DoubleFree { first: Some(FirstFree { ts_ns: 20, tid: 1, stack: 9 }) });
        assert_eq!((e[0].tid, e[0].stack, e[0].addr), (2, 11, 0x1000));
        assert_eq!(e[1].kind, HeapErrorKind::Inside { block: 0x2000, size: 64, born_ns: 40, tid: 1, stack: 7 });
        assert_eq!(e[2].kind, HeapErrorKind::NotABlock);
        assert!(e[2].realloc && !e[1].realloc);
        // The heap goes on: the live block is still there.
        assert_eq!(h.total().live_bytes, 64);
    }

    #[test]
    fn a_free_whose_allocation_comes_late_is_no_error() {
        let mut h = Heap::default();
        h.restart(1);
        // Thread 2 frees a block thread 1 allocated; thread 1's events come
        // later (a ring per thread).
        h.free_with(0x3000, None, 2, 20, 5, false);
        assert_eq!(h.error_count(), 1);
        h.alloc(0x3000, 16, 1, 7, 15);
        assert_eq!(h.error_count(), 0);
        assert!(h.errors().is_empty());
    }

    #[test]
    fn frees_are_not_checked_when_attached_or_after_a_loss() {
        let mut h = Heap::default();
        // Attached: blocks from before tracing are unknown, not wrong.
        h.start(1);
        h.free_with(0x4000, None, 1, 10, 5, false);
        assert_eq!(h.error_count(), 0);
        h.restart(20);
        h.stop_checks();
        h.free_with(0x5000, None, 1, 30, 5, false);
        assert_eq!(h.error_count(), 0);
        // A child forked at a time that nobody knows: its parent may have freed
        // a block since then that the child still has.
        h.restart(40);
        h.fork(50);
        assert!(h.checks_frees() && h.traced_from_start());
        h.start_late(50);
        h.free_with(0x6000, None, 1, 60, 5, false);
        assert!(h.error_count() == 0 && !h.traced_from_start());
    }

    /// The first walk makes a heap known that nobody traces.
    #[test]
    fn a_walk_does_not_trace_a_heap() {
        use crate::walk::Chunk;
        let mut h = Heap::default();
        let chunk = Chunk { addr: 0x5000, size: 0x40, state: ChunkState::InUse };
        h.apply_walk(&HeapWalk { regions: vec![(0x5000, 0x6000)], chunks: vec![chunk], ..HeapWalk::default() }, 10);
        assert!(h.since_ns.is_some() && h.len() == 1 && !h.is_traced());
        h.start_late(20);
        assert!(h.is_traced());
        // One that comes from another memlive says so with its first call.
        let mut stored = Heap::default();
        stored.start(1);
        assert!(!stored.is_traced());
        stored.alloc(0x1000, 32, 1, 7, 10);
        assert!(stored.is_traced());
    }

    /// The most that was live at once is kept, with when. A forked process
    /// starts from what it got, and only what it did since is its own.
    #[test]
    fn the_peak_is_kept_and_a_forks_own_figures_start_at_the_fork() {
        let mut h = Heap::default();
        h.restart(1);
        h.alloc(0x1000, 100, 1, 7, 10);
        h.alloc(0x2000, 50, 1, 7, 20);
        h.free_with(0x1000, None, 1, 30, 9, false);
        h.alloc(0x3000, 100, 1, 7, 40);
        assert_eq!(h.peak(), Peak { bytes: 150, ts_ns: 20 }, "as much again is no new peak");
        h.fork(50);
        assert_eq!(h.peak(), Peak { bytes: 150, ts_ns: 50 });
        h.free_with(0x2000, None, 1, 60, 9, false);
        h.free_with(0x2000, None, 1, 70, 9, false);
        h.alloc(0x4000, 10, 1, 7, 80);
        let own = h.own_total();
        assert_eq!((own.allocs, own.frees, own.live_bytes, h.own_errors()), (1, 1, 110, 1));
        let forked_with: Vec<bool> = h.allocations().map(|(_, al)| h.forked_with(al)).collect();
        assert_eq!(forked_with, [true, false]);
        // The program it runs next took its parent's place, not its own.
        h.restart(90);
        assert_eq!(h.replaced().len(), 0);
    }

    /// A fork that is known late: what the parent allocated since is not the child's,
    /// and is in none of its figures.
    #[test]
    fn a_child_has_nothing_that_its_parent_allocated_after_the_fork() {
        let mut h = Heap::default();
        h.restart(1);
        h.alloc(0x1000, 100, 1, 7, 10);
        let (total, sites, threads) = (h.total, h.sites.clone(), h.threads.clone());
        h.alloc(0x2000, 50, 1, 7, 20);
        h.alloc(0x100000, 1 << 20, 1, 7, 30);
        h.undo_since(10);
        h.fork(10);
        assert_eq!((h.total, h.peak()), (total, Peak { bytes: 100, ts_ns: 10 }));
        assert_eq!((h.sites[&7], h.threads[&1].tally), (sites[&7], threads[&1].tally));
        assert_eq!(h.allocations().map(|(a, _)| a).collect::<Vec<_>>(), [0x1000]);
        assert_eq!((h.len(), h.own_total().allocs), (1, 0));
        assert_eq!(h.summary(0, 1 << 30).allocated, 100);
    }

    /// What a program held as another took its place is kept, also when its
    /// memory is seen to go first; the latest few are.
    #[test]
    fn what_a_program_held_as_another_replaced_it_is_kept() {
        let mut h = Heap::default();
        h.restart(1);
        h.alloc(0x1000, 100, 1, 7, 10);
        h.alloc(0x200000, 50, 1, 7, 20);
        h.forget_range(0, 0x100000, 30);
        h.forget_range(0x100000, u64::MAX, 30);
        h.restart(31);
        let first = *h.replaced().next().expect("the first program");
        assert_eq!((first.ts_ns, first.total.live_bytes, first.total.live_count), (31, 150, 2));
        assert_eq!((h.total().allocs, h.peak()), (0, Peak::default()));
        for ts in 40..60 {
            h.alloc(0x1000, ts, 1, 7, ts);
            h.restart(ts);
        }
        let kept: Vec<u64> = h.replaced().map(|r| r.total.live_bytes).collect();
        assert_eq!(kept, (60 - MAX_REPLACED as u64..60).collect::<Vec<_>>());
    }

    /// An allocator can return any number, and a program can write any into
    /// the agent's ring buffers. A block where no program can have memory is
    /// not taken, whatever else the heap holds; one that ends right below is.
    /// Frees and walks that name such addresses change nothing there.
    #[test]
    fn a_block_where_no_program_can_have_memory_is_refused() {
        let mut h = Heap::default();
        h.restart(1);
        // What the sums of blocks across pages and the lookups in a walk's
        // free chunks need: one of each.
        assert!(h.alloc(0x20_0000, 100_000, 1, 7, 10));
        assert_eq!(h.apply_walk(&walk(&[(0x1_0000, 0x40, ChunkState::Binned)]), 11), 0);
        let last_page = u64::MAX - (PAGE_SIZE - 1);
        let impossible = [
            (last_page, 64),
            (last_page, PAGE_SIZE),
            (last_page - 8, 64),
            (u64::MAX, 0),
            (0x1000, u64::MAX),
            (0x1000, u64::MAX - 0xfff),
            (USER_END, 0),
            (USER_END - 8, 9),
        ];
        for (addr, size) in impossible {
            assert!(!h.alloc(addr, size, 1, 7, 20), "{size:#x} bytes at {addr:#x}");
            assert!(!h.pool_alloc("pool".into(), addr, size, 1, 7, 20), "{size:#x} bytes at {addr:#x}");
            h.free(addr, Some(size), 1, 30);
            assert_eq!(h.known_free_in(addr, addr.saturating_add(8)), 0, "{addr:#x}");
        }
        let chunks = [(last_page, 0x40, ChunkState::InUse), (0x5_0000, u64::MAX, ChunkState::Top)];
        assert_eq!(h.apply_walk(&walk(&chunks), 40), 2);
        assert_eq!(h.apply_walk(&walk(&[(0x6_0000, 8, ChunkState::Mapped)]), 41), 1, "less than a header");
        assert_eq!((h.len(), h.total().live_bytes, h.pools().len()), (1, 100_000, 0));

        assert!(h.alloc(USER_END - 64, 64, 1, 7, 50) && h.alloc(USER_END - 0x9000, 0x8000, 1, 7, 50));
        assert_eq!(h.largest_block(0, u64::MAX).map(|(a, _)| a), Some(0x20_0000));
        h.check().and_then(|()| h.check_sums()).unwrap();
        h.free(USER_END - 0x9000, None, 1, 60);
        h.forget_range(0, u64::MAX, 70);
        assert_eq!((h.len(), h.free_ranges().count()), (0, 0));
        h.check().and_then(|()| h.check_sums()).unwrap();
    }

    #[test]
    fn lifetimes_are_counted_in_buckets_a_factor_of_two_wide() {
        assert_eq!(Lifetimes::bucket(0), 0);
        assert_eq!(Lifetimes::bucket(1023), 0);
        assert_eq!(Lifetimes::bucket(1024), 1);
        assert_eq!(Lifetimes::bucket(2047), 1);
        assert_eq!(Lifetimes::bucket(2048), 2);
        assert_eq!(Lifetimes::bucket((1 << 40) - 1), 30);
        assert_eq!(Lifetimes::bucket(1 << 40), 31);
        assert_eq!(Lifetimes::bucket(u64::MAX), 31);
        for i in 0..LIFETIME_BUCKETS {
            let (from, to) = Lifetimes::range(i);
            assert_eq!(Lifetimes::bucket(from), i);
            if let Some(to) = to {
                assert_eq!(Lifetimes::bucket(to - 1), i);
                assert_eq!(Lifetimes::bucket(to), i + 1);
            }
        }
        let mut l = Lifetimes::default();
        assert_eq!(l.median_bucket(), None);
        l.buckets[3] = 2;
        l.buckets[9] = 1;
        assert_eq!(l.median_bucket(), Some(3), "two of three");
        l.buckets[9] = 3;
        assert_eq!(l.median_bucket(), Some(9), "half is three of five");
    }

    #[test]
    fn freed_blocks_give_lifetimes_and_temporary_ones_are_counted() {
        let mut h = Heap::default();
        // Thread 1: a block freed before the thread allocated again.
        h.alloc(0x1000, 16, 1, 7, 1_000);
        h.free(0x1000, None, 1, 4_000);
        // Then two blocks; the first is freed after the second was made.
        h.alloc(0x1100, 16, 1, 7, 10_000);
        h.alloc(0x1200, 16, 1, 8, 10_500);
        h.free(0x1100, None, 1, 1_000_000);
        // Thread 2 frees thread 1's latest block: not temporary. Nor is its
        // own next one, at the same address, that thread 1 frees.
        h.free(0x1200, None, 2, 2_000_000);
        h.alloc(0x1200, 16, 2, 9, 2_100_000);
        h.free(0x1200, None, 1, 2_200_000);
        assert_eq!((h.lifetimes()[&9].temporary, h.lifetimes()[&9].count()), (0, 1));
        let l = h.lifetimes()[&7];
        assert_eq!(l.temporary, 1);
        assert_eq!(l.count(), 2);
        assert_eq!(l.buckets[Lifetimes::bucket(3_000)], 1);
        assert_eq!(l.buckets[Lifetimes::bucket(990_000)], 1);
        assert_eq!(h.lifetimes()[&8].temporary, 0);
        assert_eq!(h.lifetimes()[&8].count(), 1);
        // Blocks a heap walk found have no allocation time to measure from.
        h.alloc(0x2000, 16, 1, WALKED, 3_000_000);
        h.free(0x2000, None, 1, 4_000_000);
        assert!(!h.lifetimes().contains_key(&WALKED));
    }

    /// A block lived as long as it did, whether its free comes in time, or after
    /// a newer block took its place, its memory was unmapped, or before its own
    /// allocation.
    #[test]
    fn blocks_told_late_are_counted_by_how_long_they_lived() {
        let mut h = Heap::default();
        // How many blocks of stack 7 were freed, lived 3 µs, and were temporary.
        let lived = |h: &Heap| {
            let l = h.lifetimes()[&7];
            (l.count(), l.buckets[Lifetimes::bucket(3_000)], l.temporary)
        };
        h.alloc(0x1000, 16, 1, 7, 10_000);
        h.alloc(0x1000, 16, 2, 8, 14_000);
        h.free(0x1000, None, 1, 13_000);
        assert_eq!(lived(&h), (1, 1, 1));
        h.alloc(0x20_0000, 300 << 10, 1, 7, 20_000);
        h.forget_range(0x20_0000, 0x30_0000, 24_000);
        h.free(0x20_0000, None, 1, 23_000);
        assert_eq!(lived(&h), (2, 2, 2));
        // Thread 1 allocated it after another, which is then no longer its last.
        h.alloc(0x3000, 16, 1, 9, 30_000);
        h.free(0x4000, None, 2, 34_000);
        h.alloc(0x4000, 16, 1, 7, 31_000);
        h.free(0x3000, None, 1, 35_000);
        assert_eq!(lived(&h), (3, 3, 2));
        assert_eq!((h.lifetimes()[&9].count(), h.lifetimes()[&9].temporary), (1, 0));
    }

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
    fn a_block_of_no_bytes_counts_the_same_at_every_zoom() {
        let mut h = Heap::default();
        h.alloc(0x1010, 0, 1, 1, 1);
        h.alloc(0x1100, 32, 1, 1, 1);
        let page = h.summary(0x1000, 0x2000);
        let parts = h.summary(0x1000, 0x1080).allocated + h.summary(0x1080, 0x2000).allocated;
        assert_eq!((page.allocated, page.count), (33, 2));
        assert_eq!(parts, page.allocated);
    }

    #[test]
    fn page_records_follow_their_largest_block() {
        let mut h = Heap::default();
        h.alloc(0x1000, 0x100, 1, 1, 1);
        h.alloc(0x1100, 0x800, 2, 2, 2);
        let s = h.summary(0x1000, 0x2000);
        assert_eq!((s.allocated, s.count), (0x900, 2));
        assert_eq!(h.largest_block(0x1000, 0x3000).map(|(a, al)| (a, al.stack)), Some((0x1100, 2)));
        h.free(0x1100, None, 2, 3);
        assert_eq!(h.summary(0x1000, 0x2000).allocated, 0x100);
        assert_eq!(h.largest_block(0x1000, 0x3000).map(|(a, al)| (a, al.tid)), Some((0x1000, 1)));
    }

    #[test]
    fn the_largest_block_is_found_through_the_page_records() {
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
        // Several pages: the large block, whose 6 KiB in the range outweigh
        // the first page's largest block.
        let (a, al) = h.largest_block(0x10000, 0x14000).unwrap();
        assert_eq!((a, al.stack), (0x11f00, 4));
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

    /// Chunks of a pool from which another pool's blocks are cut, the first at
    /// the start of its chunk: every free finds the block of its own pool.
    #[test]
    fn a_pool_cut_from_the_blocks_of_another_keeps_its_own_figures() {
        let mut h = Heap::default();
        for round in 0..3 {
            h.pool_alloc("chunks".into(), 0x10000, 4096, 1, 7, 100 * round + 1);
            for i in 0..32 {
                h.pool_alloc("particles".into(), 0x10000 + 64 * i, 64, 1, 8, 100 * round + 2);
            }
            let live = |h: &Heap, pool| (h.pools()[pool].live_count, h.pools()[pool].live_bytes);
            assert_eq!((live(&h, "chunks"), live(&h, "particles")), ((1, 4096), (32, 2048)));
            for i in 0..32 {
                h.pool_free("particles", 0x10000 + 64 * i, 100 * round + 3);
            }
            h.pool_free("chunks", 0x10000, 100 * round + 4);
            assert_eq!((live(&h, "chunks"), live(&h, "particles")), ((0, 0), (0, 0)));
        }
        assert_eq!((h.pools()["chunks"].frees, h.pools()["particles"].frees), (3, 96));
        // Pools in memory where nothing was seen allocated go with it.
        h.pool_alloc("chunks".into(), 0x10000, 4096, 1, 7, 400);
        h.forget_range(0x10000, 0x11000, 500);
        assert_eq!((h.pools()["chunks"].live_count, h.pool_blocks_in(0, u64::MAX).count()), (0, 0));
    }

    /// An unmap that comes after newer events takes the blocks of its time,
    /// not those allocated since in memory mapped there again.
    #[test]
    fn a_late_unmap_leaves_the_blocks_made_after_it() {
        let mut h = Heap::default();
        h.restart(1);
        h.alloc(0x1000, 100, 1, 7, 10);
        h.pool_alloc("p".into(), 0x1010, 16, 1, 7, 11);
        h.alloc(0x8000, 3 * PAGE_SIZE, 1, 7, 30);
        h.pool_alloc("p".into(), 0x8010, 16, 1, 7, 31);
        h.forget_range(0, 0x100000, 20);
        assert_eq!(h.allocations().map(|(a, _)| a).collect::<Vec<_>>(), [0x8000]);
        assert_eq!(h.pool_blocks_in(0, 0x100000).map(|(a, _)| a).collect::<Vec<_>>(), [0x8010]);
        assert_eq!((h.total().live_count, h.pools()["p"].live_count), (1, 1));
        h.free_with(0x8000, None, 1, 40, 9, false);
        assert_eq!((h.total().live_count, h.error_count()), (0, 0));
    }

    fn walk(chunks: &[(u64, u64, ChunkState)]) -> HeapWalk {
        use crate::walk::Chunk;
        let chunks: Vec<Chunk> = chunks.iter().map(|&(addr, size, state)| Chunk { addr, size, state }).collect();
        // The size of a chunk can be an impossible one.
        let end = chunks.last().map_or(0, |c| c.addr.wrapping_add(c.size));
        HeapWalk { regions: vec![(chunks[0].addr, end)], chunks, ..HeapWalk::default() }
    }

    /// Where small blocks are left out, one may lie in any memory without a block: none
    /// of it is known, or known to be free. A block freed twice is found all the same.
    #[test]
    fn where_small_blocks_are_left_out_no_memory_is_known_to_be_free() {
        let mut h = Heap::default();
        h.restart(1);
        h.alloc(0x1_0010, 0x3000, 3, 5, 2);
        h.free_with(0x1_0010, None, 3, 3, 5, false);
        let free = |h: &Heap| (h.known_free_in(0, 0x2_0000), h.summary(0x1_0000, 0x1_4000).known_free);
        let known = |h: &Heap| (h.is_fresh(0x1_0000, 0x1_4000), h.all_known(), h.every_block_known());
        assert_eq!((free(&h), known(&h)), ((0x3000, 0x3000), (true, true, true)));
        h.leave_out_smaller(4096);
        assert_eq!(h.omitted(), Some(Omitted::SmallerThan(4096)));
        assert_eq!((free(&h), known(&h)), ((0, 0), (false, false, false)));
        assert!(h.free_ranges().next().is_none() && h.first_known_free(0, 0x2_0000).is_none());
        assert!((0..3).all(|n| h.fresh_pages_of_group(n) == 0 && h.free_pages_of_group(n) == 0));
        assert!((0..3).flat_map(|n| h.pages_of_group(n)).all(|page| page.free.is_empty()));
        assert!(h.traced_from_start(), "there are no blocks from before tracing");
        h.free_with(0x1_0010, None, 3, 4, 5, false);
        assert!(matches!(h.errors()[0].kind, HeapErrorKind::DoubleFree { first: Some(_) }), "{:?}", h.errors());
        // The tracer says it again of the next program.
        h.restart(5);
        assert_eq!((h.omitted(), h.all_known()), (None, true));
        // A filtered recording leaves out blocks of all programs.
        h.keep_only("blocks allocated by thread 7".into());
        h.restart(6);
        assert_eq!(h.omitted(), Some(Omitted::AllBut("blocks allocated by thread 7")));
        assert!(!h.all_known() && !h.every_block_known());
    }

    /// A walk finds small blocks whose frees nobody would tell: they stay out of the
    /// heap. What the walk says of them holds for that moment alone.
    #[test]
    fn a_walk_adds_no_block_that_is_left_out_for_its_size() {
        let found = |h: &Heap| h.allocations().map(|(at, _)| at).collect::<Vec<_>>();
        let mut h = Heap::default();
        h.start_late(1);
        h.leave_out_smaller(0x100);
        // Its free was missed, and a small block lies there now.
        h.alloc(0x1810, 0x200, 3, 5, 2);
        let w = walk(&[
            (0x1000, 0x100, ChunkState::InUse), // room for 0xf8 bytes
            (0x1100, 0x110, ChunkState::InUse), // for 0x108
            (0x1210, 0x5f0, ChunkState::InUse),
            (0x1800, 0x40, ChunkState::InUse),
            (0x1840, 0x7c0, ChunkState::Top),
        ]);
        h.apply_walk(&w, 20);
        assert_eq!(found(&h), [0x1110, 0x1220]);
        assert_eq!(h.last_walk.map(|walk| (walk.in_use, walk.found, walk.stale)), Some((4, 2, 1)));
        assert_eq!((h.known_free_in(0x1000, 0x2000), h.is_fresh(0x1000, 0x2000)), (0, false));
        // From the start, every size asked for was seen: a block that has just room
        // enough was asked for as a smaller one.
        let mut h = Heap::default();
        h.restart(1);
        h.leave_out_smaller(0x100);
        h.apply_walk(&w, 20);
        assert_eq!(found(&h), [0x1220]);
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
        // What the walk read of glibc's records is kept for the Heap tab.
        assert_eq!(h.malloc.as_ref().map(|m| m.ts_ns), Some(20));
        // A block found by the walk is freed like any other, and the
        // tallies do not count it as an allocation seen.
        h.free(0x1010, None, 4, 30);
        assert_eq!((h.frees_of_unknown, h.total().allocs, h.total().live_count), (0, 1, 2));
        // Allocating in a walked free chunk retires what the walk said of it.
        h.alloc(0x1080, 0x40, 3, 5, 31);
        assert!(h.walked_free_at(0x1090).is_none());
    }

    /// Where nobody sees the program's calls of malloc, another block can lie at the
    /// address of one that an earlier walk found, and in what was the next one's memory.
    #[test]
    fn a_walk_replaces_the_blocks_that_an_earlier_one_found() {
        use ChunkState::{InUse, TcacheStruct, Top};
        let then = [
            (0x1000, 0x300, TcacheStruct { tid: 3 }),
            (0x1300, 0x40, InUse),
            (0x1340, 0x40, InUse),
            (0x1380, 0x40, InUse),
            (0x13c0, 0x40, InUse),
            (0x1400, 0x300, TcacheStruct { tid: 4 }),
            (0x1700, 0x900, Top),
        ];
        // The first block takes the memory of the second as well, the third is smaller,
        // and the last is the same. The second thread has ended.
        let now = [
            (0x1000, 0x300, TcacheStruct { tid: 3 }),
            (0x1300, 0x80, InUse),
            (0x1380, 0x20, InUse),
            (0x13a0, 0x20, InUse),
            (0x13c0, 0x40, InUse),
            (0x1400, 0x40, InUse),
            (0x1440, 0xbc0, Top),
        ];
        let (mut h, mut only_now) = (Heap::default(), Heap::default());
        h.apply_walk(&walk(&then), 10);
        h.apply_walk(&walk(&now), 20);
        only_now.apply_walk(&walk(&now), 20);
        let blocks = |h: &Heap| h.overlapping(0x1000, 0x2000).map(|(a, al)| (a, al.size, al.stack)).collect::<Vec<_>>();
        assert_eq!(blocks(&h), blocks(&only_now));
        assert_eq!((h.total().live_bytes, h.total().live_count), (0x2f8 + 0x78 + 2 * 0x18 + 2 * 0x38, 6));
        assert_eq!(h.last_walk.map(|w| (w.in_use, w.found, w.stale)), Some((6, 4, 3)));
        assert_eq!(h.at(0x13d0).map(|(_, al)| al.born_ns), Some(10));
        // A walk that comes later than a newer one changes none of its blocks.
        h.apply_walk(&walk(&then), 15);
        assert_eq!(blocks(&h), blocks(&only_now));
    }

    /// A walk can find a block whose allocation is told later, as where the live blocks
    /// are listed once a second. The block has its thread, its call stack and its age
    /// then. No other block is taken for it.
    #[test]
    fn a_block_that_a_walk_found_first_gets_its_allocation() {
        use ChunkState::{InUse, Top};
        let mut h = Heap::default();
        h.apply_walk(&walk(&[(0x1000, 0x40, InUse), (0x1040, 0x40, InUse), (0x1080, 0xf80, Top)]), 10);
        let block = |h: &Heap, addr| h.block(addr).map(|al| (al.size, al.born_ns, al.tid, al.stack));
        assert_eq!(block(&h, 0x1010), Some((0x38, 10, 0, WALKED)));
        h.alloc(0x1010, 0x30, 3, 5, 7);
        assert_eq!(block(&h, 0x1010), Some((0x30, 7, 3, 5)));
        assert_eq!((h.total().live_bytes, h.total().live_count, h.inferred_frees), (0x30 + 0x38, 2, 0));
        // This one was larger than what lies there now, so it was freed before the walk.
        h.alloc(0x1050, 0x60, 3, 5, 8);
        assert_eq!(block(&h, 0x1050), Some((0x38, 10, 0, WALKED)));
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

    /// A walk can stop a thread inside free, after the free was reported but
    /// before glibc took the chunk back, so the walk sees the block in use.
    /// Late, after more newer frees than the heap keeps as tombstones, it still
    /// does not bring the block back.
    #[test]
    fn a_late_walk_after_many_frees_keeps_out_a_block_being_freed() {
        let w = walk(&[(0x1000, 0x40, ChunkState::InUse), (0x1040, 0xfc0, ChunkState::Top)]);
        let mut in_time = Heap::default();
        in_time.start(10);
        in_time.alloc(0x1010, 0x38, 1, 5, 12);
        // Reported just before the walk stopped the threads.
        in_time.free(0x1010, None, 1, 19);
        let mut late = in_time.clone();
        let after = |h: &mut Heap| {
            for i in 0..FREE_TOMBSTONES as u64 {
                h.free(0x10_0000 + 16 * i, None, 1, 30 + i);
            }
        };
        in_time.apply_walk(&w, 20);
        after(&mut in_time);
        after(&mut late);
        late.apply_walk(&w, 20);
        assert!(in_time.at(0x1010).is_none());
        assert!(late.at(0x1010).is_none(), "the block being freed came back");
    }

    /// A walk that reaches the model after events newer than it (a straggler)
    /// leaves the heap as it would have in time: no block freed since comes
    /// back, and a block allocated since in memory the walk saw free keeps it.
    #[test]
    fn a_walk_that_comes_after_newer_events_leaves_the_heap_as_in_time() {
        let w = walk(&[
            // A, from before tracing, and B, traced: both freed after the
            // walk. C, from before tracing, still held.
            (0x1000, 0x40, ChunkState::InUse),
            (0x1040, 0x40, ChunkState::InUse),
            (0x1080, 0x40, ChunkState::InUse),
            (0x10c0, 0x40, ChunkState::Binned),
            (0x1100, 0xf00, ChunkState::Top),
        ]);
        let mut in_time = Heap::default();
        in_time.start(10);
        in_time.alloc(0x1050, 0x38, 1, 5, 12);
        let mut late = in_time.clone();
        // After the walk: A and B freed, a block allocated in the top chunk.
        let after = |h: &mut Heap| {
            h.free(0x1010, None, 1, 30);
            h.free(0x1050, None, 1, 31);
            h.alloc(0x1110, 0x20, 1, 6, 32);
        };
        in_time.apply_walk(&w, 20);
        after(&mut in_time);
        after(&mut late);
        late.apply_walk(&w, 20);
        let blocks = |h: &Heap| h.allocations().map(|(a, al)| (a, al.size, al.stack)).collect::<Vec<_>>();
        assert_eq!(blocks(&late), vec![(0x1090, 0x38, WALKED), (0x1110, 0x20, 6)]);
        assert_eq!(blocks(&late), blocks(&in_time));
        for (start, end) in [(0x1000, 0x2000), (0x1010, 0x1048), (0x1050, 0x1088), (0x1110, 0x1130)] {
            assert_eq!(late.known_free_in(start, end), in_time.known_free_in(start, end), "{start:#x}-{end:#x}");
        }
        assert_eq!(late.known_free_in(0x1110, 0x1130), 0, "the newer block's");
        assert!(late.walked_free_at(0x1110).is_none() && late.walked_free_at(0x10d0).is_some());
        assert!(late.is_fresh(0x1000, 0x2000));
        assert_eq!(late.last_walk.map(|s| (s.in_use, s.found, s.unguarded)), Some((3, 1, 0)));
    }

    /// A walk older than a free the heap no longer remembers cannot be checked
    /// against it. A block it found that the heap does not hold, in memory
    /// tracing did not know whole, is not added, its memory is left unknown,
    /// and the walk counts it.
    #[test]
    fn a_walk_older_than_the_frees_remembered_leaves_what_it_cannot_check_unknown() {
        let w = walk(&[
            // A, freed after the walk, and C, still held: both from before
            // tracing.
            (0x1000, 0x40, ChunkState::InUse),
            (0x1040, 0x40, ChunkState::InUse),
            (0x1080, 0xf80, ChunkState::Top),
        ]);
        let mut h = Heap::default();
        h.start(10);
        h.free(0x1010, None, 1, 30);
        // Loaded from a keyframe here, it remembers no free before it.
        let mut loaded = h.clone();
        loaded.free_log = FreeLog::default();
        // A's free is forgotten after as many more, a while later.
        for i in 0..WALK_GUARD_FREES as u64 {
            h.free(0x10_0000 + 16 * i, None, 1, 31 + WALK_GUARD_NS + i);
        }
        assert_eq!(h.free_log.frees.len(), WALK_GUARD_FREES);
        for h in [&mut h, &mut loaded] {
            h.apply_walk(&w, 20);
            assert!(h.at(0x1010).is_none() && h.at(0x1050).is_none(), "neither is told from a block freed since");
            assert_eq!(h.last_walk.map(|s| (s.in_use, s.found, s.unguarded)), Some((2, 0, 2)));
            assert!(!h.is_fresh(0x1010, 0x1048) && !h.is_fresh(0x1050, 0x1088), "left unknown");
            assert!(h.is_fresh(0x1090, 0x2000), "the top chunk is known");
        }
        // In memory mapped while tracing, a block the heap does not hold was
        // freed: nothing is left unknown there.
        let mut known = Heap::default();
        known.start(10);
        known.mark_fresh(0x1000, 0x2000);
        known.free(0x1010, None, 1, 30);
        known.free_log = FreeLog::default();
        known.apply_walk(&w, 20);
        assert!(known.at(0x1010).is_none() && known.at(0x1050).is_none());
        assert_eq!(known.last_walk.map(|s| s.unguarded), Some(0));
        assert!(known.is_fresh(0x1000, 0x2000));
        // A walk in time is checked against nothing, and finds C.
        let mut in_time = Heap::default();
        in_time.start(10);
        in_time.apply_walk(&w, 20);
        assert_eq!(in_time.last_walk.map(|s| (s.found, s.unguarded)), Some((2, 0)));
    }

    /// The walk of a large heap comes when the program has gone on for a while. However
    /// busy the program was, the walk is checked against all that it freed. Once the
    /// older blocks are known, few frees are remembered.
    #[test]
    fn a_walk_is_checked_against_the_many_frees_of_a_busy_program() {
        let w = walk(&[
            // A, freed after the walk, and C, still held: both from before tracing.
            (0x1000, 0x40, ChunkState::InUse),
            (0x1040, 0x40, ChunkState::InUse),
            (0x1080, 0xf80, ChunkState::Top),
        ]);
        let mut h = Heap::default();
        h.start(10);
        h.free(0x1010, None, 1, 30);
        let (many, step) = (4 * WALK_GUARD_FREES as u64, 2000);
        for i in 0..many {
            h.alloc(0x10_0000 + 16 * (i % 64), 16, 1, 5, 40 + step * i);
            h.free(0x10_0000 + 16 * (i % 64), None, 1, 41 + step * i);
        }
        let mut child = h.clone();
        child.fork(40 + step * many);
        assert!(child.free_log.frees.is_empty(), "none of its parent's");
        h.apply_walk(&w, 20);
        assert_eq!(h.last_walk.map(|s| (s.in_use, s.found, s.unguarded)), Some((2, 1, 0)));
        assert!(h.at(0x1010).is_none() && h.at(0x1050).is_some());
        h.free(0x1050, None, 1, 50 + step * many);
        assert_eq!(h.free_log.frees.len(), WALK_GUARD_FREES);
        assert!(h.free_log.frees.capacity() <= 2 * WALK_GUARD_FREES);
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
                17 => h.forget_range(addr, addr + next(4 * PAGE_SIZE), ts),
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
                    h.overlapping(ps, pe).map(|(a, al)| (part_in(a, al, ps, pe), al)).collect();
                // Ranges of a page and of parts of pages, aligned or not.
                for (s0, e0) in [(ps, pe), (ps + 0x10, pe + 0x830), (ps - 0x1f8, ps + 0x8)] {
                    let mut parts = Vec::new();
                    h.for_each_part(s0, e0, |a, _, b| parts.push((a, b)));
                    let expected: Vec<(u64, u64)> =
                        h.overlapping(s0, e0).map(|(a, al)| (a, part_in(a, al, s0, e0))).collect();
                    assert_eq!(parts, expected, "parts of {s0:#x}..{e0:#x} at step {step}");
                }
                let bytes: u64 = clipped.iter().map(|(b, _)| b).sum();
                assert_eq!(s.allocated, bytes.min(PAGE_SIZE), "bytes of page {p:#x} at step {step}");
                assert_eq!(s.count, h.overlapping(ps, pe).filter(|(a, _)| *a >= ps).count() as u64);
                let most = clipped.iter().map(|(b, _)| *b).max().unwrap_or(0);
                let largest = h.largest_block(ps, pe).map(|(a, al)| part_in(a, &al, ps, pe));
                assert_eq!(largest.unwrap_or(0), most, "largest block of page {p:#x} at step {step}");
                assert!(s.known_free <= PAGE_SIZE);
            }
        }
    }

    /// `summary` as it was before groups kept sums: every page record and
    /// every large block under the range visited.
    fn summary_by_pages(h: &Heap, start: u64, end: u64) -> HeapSummary {
        let mut s = HeapSummary { known_free: known_free_by_pages(h, start, end), ..Default::default() };
        let by_pages = end - start >= PAGE_SIZE && start.is_multiple_of(PAGE_SIZE);
        if by_pages {
            for (_, p) in h.pages.range(start / PAGE_SIZE..end.div_ceil(PAGE_SIZE)) {
                s.allocated += p.bytes() as u64;
                s.taken += u64::from(page_taken(p.blocks()));
                s.count += p.blocks().len() as u64;
            }
            for (a, al) in h.large_overlapping(start, end) {
                s.allocated += (a + al.size).min(end) - a.max(start);
                let ends_here = a + al.size <= end;
                s.taken += if ends_here { a + taken(a, al.size) } else { end } - a.max(start);
                s.count += (a >= start) as u64;
            }
        } else {
            for (a, al) in h.overlapping(start, end) {
                s.allocated += part_in(a, al, start, end);
                s.count += (a >= start) as u64;
            }
            s.taken = taken_by_blocks(h, start, end);
        }
        if by_pages && s.taken + 32 > end - start {
            s.taken = end - start;
        }
        s.allocated = s.allocated.min(end - start);
        s.taken = s.taken.min(end - start);
        s
    }

    /// What malloc takes of `[start, end)`, from the chunks of all blocks of
    /// the heap, each up to the next where less than 32 bytes are between.
    fn taken_by_blocks(h: &Heap, start: u64, end: u64) -> u64 {
        let blocks: Vec<(u64, u64)> = h.allocations().map(|(a, al)| (a, a + taken(a, al.size))).collect();
        let next = blocks.iter().skip(1).map(|b| b.0).chain([u64::MAX]);
        let chunks = blocks.iter().zip(next).map(|(&(a, e), next)| (a, if next < e + 32 { next } else { e }));
        chunks.map(|(a, e)| e.min(end).saturating_sub(a.max(start))).sum()
    }

    /// `known_free_in` as it was before groups kept sums.
    fn known_free_by_pages(h: &Heap, start: u64, end: u64) -> u64 {
        let whole = h.free_pages.covered(start, end);
        let pieces: u64 = h
            .pages
            .range(start / PAGE_SIZE..=(end - 1) / PAGE_SIZE)
            .map(|(p, page)| {
                let base = p * PAGE_SIZE;
                page.free_in((start.max(base) - base) as u16, (end.min(base + PAGE_SIZE) - base) as u16)
            })
            .sum();
        whole + pieces
    }

    /// `largest_block` as it was before groups kept sums, for ranges of
    /// whole pages: the first page with the largest block, then a large
    /// block with more bytes in the range, the first of those.
    fn largest_by_pages(h: &Heap, start: u64, end: u64) -> Option<(u64, Allocation)> {
        let mut best: Option<(u64, &Page)> = None;
        for (p, page) in h.pages.range(start / PAGE_SIZE..end.div_ceil(PAGE_SIZE)) {
            if page.top().2 > best.map_or(0, |(_, b)| b.top().2) {
                best = Some((p, page));
            }
        }
        let mut top = 0;
        let mut found = best.and_then(|(p, page)| {
            let want = page.top();
            top = want.2 as u64;
            let page_end = (p + 1) * PAGE_SIZE;
            page.blocks()
                .iter()
                .find(|(a, al)| (al.stack, al.tid, ((a + al.size.max(1)).min(page_end) - a) as u32) == want)
                .copied()
        });
        for (a, al) in h.large_overlapping(start, end) {
            let bytes = (a + al.size).min(end) - a.max(start);
            if bytes > top {
                (top, found) = (bytes, Some((a, *al)));
            }
        }
        found
    }

    /// Random allocations, frees, unmaps and walks over seven groups of
    /// pages, with blocks from a few bytes to a group's length and more:
    /// the sums each group keeps must match its records after every step,
    /// and ranges summed a group at a time must give what visiting every
    /// page gave, at every cell size from a page to 2 MiB, aligned or not.
    #[test]
    fn group_sums_agree_with_the_pages_they_sum() {
        let mut rng = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = |n: u64| {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng % n
        };
        // Starting halfway into a group, so that ranges start and end in
        // groups the heap covers in part.
        let base = 0x4000_0000u64 + GROUP_BYTES / 2;
        let span = 7 * GROUP_BYTES;
        let mut h = Heap::default();
        let mut ts = 100;
        for step in 0..12_000 {
            ts += 1 + next(10);
            let t = if next(8) == 0 { ts - next(50).min(ts) } else { ts };
            let addr = base + 16 * next(span / 16);
            match next(24) {
                0..=10 => {
                    let size = match next(16) {
                        0 => GROUP_BYTES + next(2 * GROUP_BYTES),
                        1..=2 => 1 + next(GROUP_BYTES),
                        3..=5 => 1 + next(3 * PAGE_SIZE),
                        _ => 1 + next(500),
                    };
                    h.alloc(addr, size, 1 + next(3) as u32, 1 + next(5) as u32, t);
                }
                11..=18 => {
                    let a = h.next_after(addr).map_or(addr, |(a, _)| a);
                    h.free(a, None, 1, t);
                }
                19 => h.forget_range(addr, addr + next(GROUP_BYTES), ts),
                20 | 21 => {
                    use crate::walk::Chunk;
                    let chunks = if next(4) == 0 { GROUP_BYTES / 8 } else { 300 };
                    let size = 32 + 16 * next(chunks);
                    let state = if next(2) == 0 { ChunkState::Binned } else { ChunkState::InUse };
                    let chunks = vec![Chunk { addr, size, state }];
                    h.apply_walk(&HeapWalk { regions: vec![(addr, addr + size)], chunks, ..HeapWalk::default() }, t);
                }
                _ => h.free(addr, Some(next(3 * PAGE_SIZE)), 2, t),
            }
            h.check_sums().unwrap_or_else(|e| panic!("step {step}: {e}"));
            if step % 199 != 0 {
                continue;
            }
            for cell in [PAGE_SIZE, 16 * PAGE_SIZE, GROUP_BYTES, 4 * GROUP_BYTES, 8 * GROUP_BYTES] {
                let first = (base - GROUP_BYTES) / cell * cell;
                for start in (first..base + span + GROUP_BYTES).step_by(cell as usize) {
                    let end = start + cell;
                    assert_eq!(h.summary(start, end), summary_by_pages(&h, start, end), "{start:#x}+{cell:#x}, {step}");
                    let (got, want) = (h.largest_block(start, end), largest_by_pages(&h, start, end));
                    assert_eq!(got, want, "largest in {start:#x}+{cell:#x} at step {step}");
                }
            }
            for _ in 0..40 {
                let start = base - PAGE_SIZE + next(span);
                let end = start + 1 + next(3 * GROUP_BYTES);
                assert_eq!(h.known_free_in(start, end), known_free_by_pages(&h, start, end), "{start:#x}..{end:#x}");
                assert_eq!(h.summary(start, end), summary_by_pages(&h, start, end), "{start:#x}..{end:#x}");
                let start = start / PAGE_SIZE * PAGE_SIZE;
                let end = start + PAGE_SIZE * (1 + next(3 * GROUP_PAGES));
                assert_eq!(h.summary(start, end), summary_by_pages(&h, start, end), "{start:#x}..{end:#x}");
                assert_eq!(h.largest_block(start, end), largest_by_pages(&h, start, end), "{start:#x}..{end:#x}");
            }
        }
    }

    /// Bytes by stack or thread in `[start, end)`, from the tallies where the
    /// range covers whole groups.
    fn holdings(h: &Heap, start: u64, end: u64, by: HeldBy) -> BTreeMap<u32, u64> {
        let mut held = BTreeMap::new();
        h.for_each_holding(start, end, by, |k, bytes| *held.entry(k).or_default() += bytes);
        held
    }

    /// The same, from the blocks one by one.
    fn holdings_by_blocks(h: &Heap, start: u64, end: u64, by: HeldBy) -> BTreeMap<u32, u64> {
        let mut held = BTreeMap::new();
        h.for_each_part(start, end, |_, al, bytes| {
            let k = if by == HeldBy::Stack { al.stack } else { holding_thread(al) };
            *held.entry(k).or_default() += bytes;
        });
        held
    }

    /// Who holds the bytes of a range, read from the tallies of the groups
    /// it covers whole, is who holds them block by block: for blocks within
    /// a page, across pages and of a group's length or more, blocks a heap
    /// walk found (of no thread), and ranges that start and end inside
    /// groups.
    #[test]
    fn holdings_of_whole_groups_are_those_of_their_blocks() {
        let mut rng = 0x2545_f491_4f6c_dd1du64;
        let mut next = |n: u64| {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng % n
        };
        // 28 groups, 7 MiB, starting halfway into a group, for cells of up
        // to 8 MiB.
        const MIB: u64 = 1 << 20;
        let base = 0x4000_0000u64 + 3 * GROUP_BYTES + GROUP_BYTES / 2;
        let span = 28 * GROUP_BYTES;
        let mut h = Heap::default();
        let mut ts = 100;
        for step in 0..6_000 {
            ts += 1 + next(10);
            let addr = base + 16 * next(span / 16);
            match next(20) {
                0..=10 => {
                    let size = match next(16) {
                        0 => GROUP_BYTES + next(2 * GROUP_BYTES),
                        1..=2 => 1 + next(GROUP_BYTES),
                        3..=5 => 1 + next(3 * PAGE_SIZE),
                        _ => next(500),
                    };
                    h.alloc(addr, size, 1 + next(3) as u32, 1 + next(7) as u32, ts);
                }
                11..=16 => {
                    let a = h.next_after(addr).map_or(addr, |(a, _)| a);
                    h.free(a, None, 1, ts);
                }
                17 => h.forget_range(addr, addr + next(2 * MIB), ts),
                _ => {
                    use crate::walk::Chunk;
                    let chunks = if next(4) == 0 { GROUP_BYTES / 8 } else { 300 };
                    let size = 32 + 16 * next(chunks);
                    let state = match next(3) {
                        0 => ChunkState::Binned,
                        1 => ChunkState::InUse,
                        _ => ChunkState::TcacheStruct { tid: 2 },
                    };
                    let chunks = vec![Chunk { addr, size, state }];
                    h.apply_walk(&HeapWalk { regions: vec![(addr, addr + size)], chunks, ..HeapWalk::default() }, ts);
                }
            }
            h.check_sums().unwrap_or_else(|e| panic!("step {step}: {e}"));
            if step % 293 != 0 {
                continue;
            }
            for cell in [PAGE_SIZE, GROUP_BYTES, 2 * GROUP_BYTES, 2 * MIB, 4 * MIB, 8 * MIB] {
                let first = (base - 2 * MIB) / cell * cell;
                for start in (first..base + span + 2 * MIB).step_by(cell as usize) {
                    for by in [HeldBy::Stack, HeldBy::Thread] {
                        let end = start + cell;
                        let (got, want) = (holdings(&h, start, end, by), holdings_by_blocks(&h, start, end, by));
                        assert_eq!(got, want, "{by:?} in {start:#x}+{cell:#x} at step {step}");
                    }
                }
            }
            for _ in 0..40 {
                let start = base - PAGE_SIZE + next(span);
                let end = start + 1 + next(6 * MIB);
                for by in [HeldBy::Stack, HeldBy::Thread] {
                    assert_eq!(
                        holdings(&h, start, end, by),
                        holdings_by_blocks(&h, start, end, by),
                        "{start:#x}..{end:#x}"
                    );
                }
            }
        }
        assert!(h.allocations().any(|(_, al)| al.stack == TCACHE_STRUCT && holding_thread(al) == 0));
    }

    /// The largest block of a range of whole groups is the longest of a
    /// group's own unless a cell's end cuts it, and a giant counts for its
    /// part alone.
    #[test]
    fn the_largest_block_of_whole_groups_counts_what_lies_in_the_range() {
        let mut h = Heap::default();
        let g = 0x10_0000_0000u64;
        // In the first group: 12 KiB, and 20 KiB ending 4 KiB past it.
        h.alloc(g + 0x1000, 12 << 10, 1, 1, 10);
        h.alloc(g + GROUP_BYTES - 0x4000, 20 << 10, 1, 2, 11);
        let largest = |h: &Heap, start: u64, end: u64| h.largest_block(start, end).map(|(a, al)| (a, al.stack));
        assert_eq!(largest(&h, g, g + 2 * GROUP_BYTES), Some((g + GROUP_BYTES - 0x4000, 2)));
        // A cell of one group sees 16 KiB of the second block, still more
        // than the 12 KiB of the first.
        assert_eq!(largest(&h, g, g + GROUP_BYTES), Some((g + GROUP_BYTES - 0x4000, 2)));
        // With 8 KiB of it left in the group, the first block has more.
        h.free(g + GROUP_BYTES - 0x4000, None, 1, 12);
        h.alloc(g + GROUP_BYTES - 0x2000, 20 << 10, 1, 2, 13);
        assert_eq!(largest(&h, g, g + GROUP_BYTES), Some((g + 0x1000, 1)));
        assert_eq!(largest(&h, g, g + 2 * GROUP_BYTES), Some((g + GROUP_BYTES - 0x2000, 2)));
        // A giant of 1 MiB starting 768 KiB into the range: 256 KiB of it
        // in a cell of 1 MiB, more than either block.
        h.alloc(g + 3 * GROUP_BYTES, 1 << 20, 1, 3, 14);
        assert_eq!(largest(&h, g, g + 4 * GROUP_BYTES), Some((g + 3 * GROUP_BYTES, 3)));
        let s = h.summary(g, g + 4 * GROUP_BYTES);
        assert_eq!((s.allocated, s.count), ((12 << 10) + (20 << 10) + GROUP_BYTES, 3));
        h.check_sums().unwrap();
        // Freed, the giant leaves no sum behind.
        h.free(g + 3 * GROUP_BYTES, None, 1, 15);
        assert!(h.large.giants.is_empty());
        assert_eq!(largest(&h, g, g + 4 * GROUP_BYTES), Some((g + GROUP_BYTES - 0x2000, 2)));
        h.check_sums().unwrap();
    }

    #[test]
    fn blocks_across_pages_and_whole_free_pages_need_no_page_records() {
        let mut h = Heap::default();
        let base = 0x100_0000u64;
        // A block of 1 MiB from the middle of a page, and a small block
        // after it in its last page.
        h.alloc(base + 0x800, 1 << 20, 1, 7, 10);
        h.alloc(base + 0x800 + (1 << 20) + 0x10, 32, 2, 8, 11);
        assert_eq!(h.pages.len(), 1, "only the small block's page has a record");
        let middle = base + 0x8_0000;
        let s = h.summary(middle, middle + PAGE_SIZE);
        assert_eq!((s.allocated, s.count), (PAGE_SIZE, 0));
        assert_eq!(h.largest_block(middle, middle + PAGE_SIZE).map(|(a, al)| (a, al.stack)), Some((base + 0x800, 7)));
        assert_eq!(h.at(middle).map(|(a, _)| a), Some(base + 0x800));
        let last = base + (1 << 20);
        assert_eq!(h.summary(last, last + PAGE_SIZE).allocated, 0x800 + 32);
        // Freed, its whole pages are free in one range, its two partial
        // pages in pieces.
        h.free(base + 0x800, None, 1, 12);
        assert_eq!(h.known_free_in(base, base + (2 << 20)), 1 << 20);
        assert_eq!(h.pages.len(), 2, "the two partial pages");
        assert_eq!(h.known_free_in(middle + 0x10, middle + 0x30), 0x20);
        // A block in the middle of the free range cuts a whole free page.
        h.alloc(middle + 0x100, 0x100, 3, 9, 13);
        assert_eq!(h.known_free_in(middle, middle + PAGE_SIZE), PAGE_SIZE - 0x100);
        assert_eq!(h.known_free_in(base, base + (2 << 20)), (1 << 20) - 0x100);
        h.free(middle + 0x100, None, 3, 14);
        assert_eq!(h.known_free_in(middle, middle + PAGE_SIZE), PAGE_SIZE);
        // Unmapped, nothing is left.
        h.forget_range(base, base + (2 << 20), 15);
        assert_eq!((h.pages.len(), h.large.len(), h.free_pages.is_empty()), (0, 0, true));
    }

    #[test]
    fn the_stack_table_counts_its_frames() {
        let mut h = Heap::default();
        h.add_stack(3, vec![1, 2, 3], false);
        h.add_stack(5, vec![4, 5], false);
        assert_eq!(h.stack_frames(), 5);
        // Names come later and add no frame; a stack announced again with
        // other frames counts those.
        h.name_stack(3, &["a".into(), "b".into(), "c".into()]);
        h.add_stack(5, vec![6], false);
        assert_eq!(h.stack_frames(), 4);
        // Names that come before the frames make the stack, still without frames.
        h.name_stack(7, &["d".into()]);
        assert_eq!(h.stack_frames(), 4);
        h.add_stack(7, vec![8, 9], false);
        assert_eq!(h.stack_frames(), 6);
        // A program that starts again keeps the stacks, whose ids stay valid.
        h.restart(10);
        assert_eq!((h.stacks().len(), h.stack_frames()), (3, 6));
    }

    #[test]
    fn sites_skip_allocator_frames() {
        let mut h = Heap::default();
        h.add_stack(3, vec![1, 2, 3], false);
        h.name_stack(3, &["operator new(unsigned long)".into(), "Cache::grow()".into(), "main".into()]);
        assert_eq!(h.stack(3).and_then(|s| s.site()), Some("Cache::grow()"));
    }

    #[test]
    fn a_new_site_rule_names_the_stacks_named_already_again() {
        let mut h = Heap::default();
        h.add_stack(1, vec![1, 2, 3], false);
        h.name_stack(1, &["xmalloc".into(), "parse_config(char const*)".into(), "main".into()]);
        assert_eq!(h.stack(1).and_then(|s| s.site()), Some("xmalloc"));
        h.set_site_rule(SiteRule::skipping(["xmalloc"]));
        assert_eq!(h.stack(1).and_then(|s| s.site()), Some("parse_config(char const*)"));
        // Stacks named from then on follow it, and a program that starts
        // again keeps it, with its stacks.
        h.restart(10);
        h.name_stack(2, &["xmalloc".into(), "load_table(int)".into()]);
        assert_eq!(h.stack(2).and_then(|s| s.site()), Some("load_table(int)"));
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

    /// A heap read from outside must hold together. What allocations and
    /// frees made does, read back: blocks within pages, a block across
    /// pages, free ranges and whole free pages. A page record whose blocks
    /// are out of order or not in its page, or whose summary is not theirs,
    /// is refused as it is read, and so is a block across pages that lies
    /// within one or past the address space; a record that miscounts the
    /// blocks across pages in it, a count of blocks that is not theirs, and
    /// blocks that overlap are refused by the check of the whole heap.
    #[test]
    fn a_heap_read_from_outside_must_hold_together() {
        let mut h = Heap::default();
        h.restart(1);
        let base = 0x7f00_0000_0000u64;
        let blocks = [(0x10, 100), (0x200, 300), (0xf00, 0x300), (0x4000, 1 << 20), (0x20_0000, 0x10)];
        for (i, &(at, size)) in blocks.iter().enumerate() {
            h.alloc(base + at, size, 1, 1, 2 + i as u64);
        }
        h.free(base + 0x10, None, 1, 10);
        h.free(base + 0x4000, None, 1, 11);
        h.check().unwrap();
        let bytes = postcard::to_stdvec(&h).unwrap();
        let back: Heap = stored::reading(stored::NEWEST, || postcard::from_bytes(&bytes)).unwrap();
        back.check().unwrap();
        back.check_sums().unwrap();
        // Records and blocks as they are read.
        let al = |size| Allocation { size, born_ns: 1, tid: 1, stack: 1 };
        let record =
            |blocks: &[(u64, Allocation)], free: &[(u16, u16)], whole_free| check_record(blocks, free, whole_free);
        assert!(
            record(&[(base + 0x100, al(16)), (base + 0x10, al(16))], &[], false).unwrap_err().contains("comes before")
        );
        assert!(
            record(&[(base + 0x100, al(16)), (base + 0x108, al(16))], &[], false).unwrap_err().contains("overlaps")
        );
        assert!(record(&[(base + 0xff0, al(32))], &[], false).unwrap_err().contains("does not lie in"));
        assert!(
            record(&[(base, al(8)), (base + PAGE_SIZE, al(8))], &[], false).unwrap_err().contains("does not lie in")
        );
        assert!(record(&[], &[(10, 10)], false).unwrap_err().contains("empty or not in a page"));
        assert!(record(&[], &[(10, 20), (20, 30)], false).unwrap_err().contains("touches the one before"));
        assert!(record(&[], &[(10, 20)], true).unwrap_err().contains("lists free ranges of its own"));
        let last_page = u64::MAX - (PAGE_SIZE - 1);
        for blocks in [&[(last_page, al(8))], &[(last_page, al(PAGE_SIZE))]] {
            assert!(record(blocks, &[], false).unwrap_err().contains("no program can have memory"));
        }
        record(&[(base, al(8)), (base + 8, al(0))], &[(100, 200), (4000, 4096)], false).unwrap();
        let summary = |bytes, top| {
            let blocks = vec![(base, al(8)), (base + 8, al(24))];
            let taken = page_taken(&blocks);
            check_summary(&RichPage { blocks, bytes, taken, top, free: vec![], free_bytes: 0 })
        };
        summary(32, (1, 1, 24)).unwrap();
        assert!(
            summary(31, (1, 1, 24)).is_err() && summary(32, (1, 1, 8)).is_err() && summary(32, (2, 1, 24)).is_err()
        );
        assert_eq!(across_pages(base + 0xff0, &al(0x20)), Some(base + 0x1010));
        assert_eq!((across_pages(base, &al(PAGE_SIZE)), across_pages(u64::MAX - 0x10, &al(0x20))), (None, None));
        let large = |addr: u64, size| {
            let raw = postcard::to_stdvec(&BTreeMap::from([(addr, al(size))])).unwrap();
            postcard::from_bytes::<LargeBlocks>(&raw).map(|_| ())
        };
        assert!(large(base + 0xff0, 0x20).is_ok() && large(base + 0x10, 0x20).is_err());
        assert!(large(last_page - 0x10, 0x20).is_err());
        let no_blocks = Page::Bare(Meta { large: 0, whole_free: true, slot: 0 });
        let pages = |p: u64| {
            let raw = postcard::to_stdvec(&BTreeMap::from([(p, &no_blocks)])).unwrap();
            postcard::from_bytes::<PageMap>(&raw).map(|_| ())
        };
        assert!(pages(base / PAGE_SIZE).is_ok() && pages(last_page / PAGE_SIZE).is_err());
        // The whole heap.
        let broken = |change: &dyn Fn(&mut Heap)| {
            let mut b = back.clone();
            change(&mut b);
            b.check().unwrap_err()
        };
        assert!(broken(&|b| b.count += 1).contains("counts 4 blocks, but holds 3"));
        let p = (base + 0xf00) / PAGE_SIZE;
        let miscount = |b: &mut Heap| {
            b.pages.edit(p, |page, _| page.meta_mut().large = 0);
        };
        assert!(broken(&miscount).contains("counts 0 blocks across pages in it, not 1"));
        let free = |b: &mut Heap| {
            b.pages.edit(p, |page, _| page.meta_mut().whole_free = true);
        };
        assert!(broken(&free).contains("says otherwise than the whole free pages"));
        let overlap = |b: &mut Heap| {
            let al = b.large.get(&(base + 0xf00)).copied().unwrap();
            b.large.remove(base + 0xf00);
            b.large.insert(base + 0x250, Allocation { size: 0xfb0, ..al });
        };
        assert!(broken(&overlap).contains("overlap"));
        let pool_block = |b: &mut Heap| {
            let block = PoolBlock { pool: "p".into(), size: PAGE_SIZE, born_ns: 1, tid: 1, stack: 1 };
            b.pool_blocks.insert(last_page, block);
        };
        let walked = |b: &mut Heap| {
            b.walked_free.insert(base, (u64::MAX, ChunkState::Top));
        };
        for change in [&pool_block as &dyn Fn(&mut Heap), &walked] {
            assert!(broken(change).contains("no program can have memory"));
        }
    }
}
