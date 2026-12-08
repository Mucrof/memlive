//! The allocator layer: which blocks the program got from malloc and its
//! relatives, from where in the code, by which thread.
//!
//! Everything is kept page by page, in one ordered map: the blocks that
//! start in a page, the block that reaches into it from an earlier page
//! (blocks never overlap, so there is at most one), the bytes of it known
//! to be free, and a summary for drawing at coarse zoom (allocated bytes,
//! number of blocks, and the block with the most bytes in it). An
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
use crate::site::SiteRule;
use crate::walk::{ChunkState, HeapWalk, MallocReport, WalkSummary};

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
#[serde(from = "StoredStack")]
pub struct Stack {
    pub frames: Vec<u64>,
    pub names: Vec<Arc<str>>,
    /// Index of the first frame outside the allocator (the allocation
    /// site), once names are known, by the heap's [`SiteRule`].
    pub site_frame: Option<usize>,
    /// The stack went deeper than the frames kept: its outer callers are
    /// missing.
    pub cut: bool,
}

/// A stack as keyframes hold it. The site stored is the one its writer's
/// rule chose: a stack read chooses it again, by the process's rule (see
/// [`crate::site`]), while its names are at hand.
#[derive(Deserialize)]
struct StoredStack {
    frames: Vec<u64>,
    names: Vec<Arc<str>>,
    #[serde(rename = "site_frame")]
    _written_site: Option<usize>,
    cut: bool,
}

impl From<StoredStack> for Stack {
    fn from(s: StoredStack) -> Stack {
        let site_frame = SiteRule::of_process().site_frame(&s.names);
        Stack { frames: s.frames, names: s.names, site_frame, cut: s.cut }
    }
}

impl Stack {
    /// The name of the allocation site, if known.
    pub fn site(&self) -> Option<&str> {
        self.site_frame.and_then(|i| self.names.get(i)).map(|s| &**s)
    }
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

/// Whether `path` is the C library, the dynamic loader or memlive's own
/// preload agent (a memory file, `/memfd:libmlv_agent.so`), whose code
/// makes system calls on behalf of the program: their frames in a call
/// stack are the means, not the reason. The internal functions of a
/// stripped C library have no names, so they are recognized by the file
/// they are in.
pub fn is_system_library(path: &str) -> bool {
    let file = path.rsplit(['/', ':']).next().unwrap_or(path);
    ["libc.so", "libc-", "ld-linux", "ld-musl", "ld.so", "libpthread", "libmlv_agent"]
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
        Ok(match (blocks.as_slice(), r.free.is_empty()) {
            ([], true) => Page::Bare(meta),
            ([b], true) => Page::One(meta, *b),
            _ => {
                let mut rich =
                    RichPage { blocks, bytes: r.bytes, top: (r.top_stack, r.top_tid, r.top_bytes), free: r.free };
                // A page of one block stored no summary of its own.
                if rich.blocks.len() < 2 {
                    rich.bytes = rich.blocks.iter().map(|(_, al)| page_bytes(al)).sum();
                    rich.find_top();
                }
                Page::Rich(meta, Box::new(rich))
            }
        })
    }
}

/// The page records, by page number: groups of 64 consecutive pages, each
/// a mask of the pages that have a record and their records in a list, in
/// order. A heap with a block every page or so has a record for most pages
/// of a group, and pays for the records themselves and little else, where
/// an ordered map of records, filled in address order, kept its nodes half
/// empty: 123 bytes per such block against 64 now. Recordings store it as
/// the ordered map it was.
#[derive(Clone, Debug, Default)]
struct PageMap {
    groups: BTreeMap<u64, PageGroup>,
    len: usize,
}

#[derive(Clone, Debug, Default)]
struct PageGroup {
    mask: u64,
    /// One per bit of `mask`, in order; each knows its bit (`Page::slot`).
    pages: Vec<Page>,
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
        let g = self.groups.get(&(p / 64))?;
        let slot = p % 64;
        g.has(slot).then(|| &g.pages[g.index(slot)])
    }

    fn get_mut(&mut self, p: &u64) -> Option<&mut Page> {
        let g = self.groups.get_mut(&(p / 64))?;
        let slot = p % 64;
        if !g.has(slot) {
            return None;
        }
        let i = g.index(slot);
        Some(&mut g.pages[i])
    }

    /// The record of page `p`, made by `make` if it has none.
    fn get_or_insert_with(&mut self, p: u64, make: impl FnOnce() -> Page) -> &mut Page {
        let g = self.groups.entry(p / 64).or_default();
        let slot = p % 64;
        let i = g.index(slot);
        if !g.has(slot) {
            let mut page = make();
            page.meta_mut().slot = slot as u8;
            g.pages.insert(i, page);
            g.mask |= 1 << slot;
            self.len += 1;
        }
        &mut g.pages[i]
    }

    fn remove(&mut self, p: &u64) -> Option<Page> {
        let g = self.groups.get_mut(&(p / 64))?;
        let slot = p % 64;
        if !g.has(slot) {
            return None;
        }
        let i = g.index(slot);
        let page = g.pages.remove(i);
        g.mask &= !(1 << slot);
        if g.mask == 0 {
            self.groups.remove(&(p / 64));
        }
        self.len -= 1;
        Some(page)
    }

    /// The records of the pages in `range`, in order, with their numbers:
    /// in each group, the slice of records the range takes, found from the
    /// mask, so that a range of a page or two costs a lookup, not a walk
    /// through its group.
    fn range(&self, range: impl std::ops::RangeBounds<u64>) -> impl DoubleEndedIterator<Item = (u64, &Page)> {
        let bounds = page_bounds(range);
        let (lo, hi) = bounds.unwrap_or((1, 0));
        let groups = bounds.map(|_| self.groups.range(lo / 64..=hi / 64));
        groups.into_iter().flatten().flat_map(move |(&g, group)| {
            let (first, last) = (if g == lo / 64 { lo % 64 } else { 0 }, if g == hi / 64 { hi % 64 } else { 63 });
            group.pages[group.span(first, last)].iter().map(move |p| (g * 64 + p.meta().slot as u64, p))
        })
    }

    fn range_mut(&mut self, range: impl std::ops::RangeBounds<u64>) -> impl Iterator<Item = (u64, &mut Page)> {
        let bounds = page_bounds(range);
        let (lo, hi) = bounds.unwrap_or((1, 0));
        let groups = bounds.map(|_| self.groups.range_mut(lo / 64..=hi / 64));
        groups.into_iter().flatten().flat_map(move |(&g, group)| {
            let (first, last) = (if g == lo / 64 { lo % 64 } else { 0 }, if g == hi / 64 { hi % 64 } else { 63 });
            let span = group.span(first, last);
            group.pages[span].iter_mut().map(move |p| (g * 64 + p.meta().slot as u64, p))
        })
    }

    fn values(&self) -> impl Iterator<Item = &Page> {
        self.groups.values().flat_map(|g| g.pages.iter())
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
                let mut map = PageMap::default();
                while let Some((p, page)) = access.next_entry::<u64, Page>()? {
                    let mut page = page;
                    page.meta_mut().slot = (p % 64) as u8;
                    *map.get_or_insert_with(p, Page::default) = page;
                }
                Ok(map)
            }
        }
        d.deserialize_map(Pages)
    }
}

impl Page {
    /// A record for page `p`, which had none: what it needs to know of the
    /// large blocks and the whole free pages.
    fn fresh(large: &BTreeMap<u64, Allocation>, free_pages: &RangeSet, p: u64) -> Page {
        let (base, end) = (p * PAGE_SIZE, (p + 1) * PAGE_SIZE);
        let mut reaching = 0;
        if !large.is_empty() {
            reaching += large.range(..base).next_back().is_some_and(|(a, al)| a + al.size.max(1) > base) as u8;
            reaching += large.range(base..end).take(2).count() as u8;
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

    fn is_empty(&self) -> bool {
        self.blocks().is_empty() && self.free().is_empty()
    }

    /// The page as a rich record, to change its list of blocks or of free
    /// ranges; [`Page::tidy`] makes it small again if it can be.
    fn rich(&mut self) -> &mut RichPage {
        if !matches!(self, Page::Rich(..)) {
            let meta = *self.meta();
            let blocks = self.blocks().to_vec();
            let (bytes, top) = (self.bytes(), self.top());
            *self = Page::Rich(meta, Box::new(RichPage { blocks, bytes, top, free: Vec::new() }));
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

    /// Inserts `b` at position `i`. The block with the most bytes stays
    /// the summary's unless the new one has more.
    fn insert_block(&mut self, i: usize, b: (u64, Allocation)) {
        if let Page::Bare(meta) = *self {
            *self = Page::One(meta, b);
            return;
        }
        let r = self.rich();
        let bb = page_bytes(&b.1);
        r.bytes += bb;
        if bb > r.top.2 {
            r.top = (b.1.stack, b.1.tid, bb);
        }
        r.blocks.insert(i, b);
    }

    /// Takes out the block at position `i`. When it was the one with the
    /// most bytes, the next is found among the others.
    fn remove_block(&mut self, i: usize) -> (u64, Allocation) {
        if let Page::One(meta, b) = *self {
            assert_eq!(i, 0, "no block {i} to remove");
            *self = Page::Bare(meta);
            return b;
        }
        let r = self.rich();
        let b = r.blocks.remove(i);
        let bb = page_bytes(&b.1);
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
        }
        self.tidy();
    }

    /// Replaces the free ranges with `free` (sorted, disjoint, not touching).
    fn set_free(&mut self, free: Vec<(u16, u16)>) {
        if free.is_empty() {
            self.clear_free();
        } else {
            self.rich().free = free;
        }
    }

    /// Marks `[lo, hi)` of the page known to be free.
    fn insert_free(&mut self, mut lo: u16, mut hi: u16) {
        if lo >= hi {
            return;
        }
        let free = &mut self.rich().free;
        // Absorb the pieces that overlap or touch it.
        let first = free.partition_point(|&(_, e)| e < lo);
        let mut last = first;
        while last < free.len() && free[last].0 <= hi {
            (lo, hi) = (lo.min(free[last].0), hi.max(free[last].1));
            last += 1;
        }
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
        let free = &mut self.rich().free;
        let first = free.partition_point(|&(_, e)| e <= lo);
        let last = first + free[first..].partition_point(|&(s, _)| s < hi);
        if first == last {
            return;
        }
        let (s, e) = (free[first].0, free[last - 1].1);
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
/// thread holds the most of it is counted from the blocks themselves
/// ([`Heap::overlapping`]): one site has many call stacks, and only the
/// interface knows which stacks share a site's name.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeapSummary {
    pub allocated: u64,
    pub count: u64,
    /// Bytes the allocator is known to have free (freed after tracing began).
    pub known_free: u64,
}

/// How long frees are remembered for guarded apply.
const FREE_TOMBSTONES: usize = 4096;

/// How many of the latest frees a heap walk that reaches the model late is
/// checked against: 16 bytes each, 1 MiB at most.
const WALK_GUARD_FREES: usize = 1 << 16;

/// The latest frees, for a heap walk that reaches the model after frees
/// newer than it: the walk saw their blocks in use, and must not bring them
/// back. A walk's event is stamped when the threads were stopped and sent once
/// they go on; held up past the sequencer's window (memlive's walker or its
/// reader kept off a processor), it arrives after the program's newer events
/// were released, a straggler. Not stored in recordings: a heap loaded from a
/// keyframe remembers no free from before it, and knows that it does not.
#[derive(Clone, Debug, Default)]
struct FreeLog {
    /// When each free happened and its address, in the order applied, at
    /// most [`WALK_GUARD_FREES`].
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
    /// knew of before it.
    fn push(&mut self, addr: u64, ts: u64, newest_ns: u64) {
        let forgotten = self.forgotten_ns.get_or_insert(newest_ns);
        if self.frees.len() >= WALK_GUARD_FREES
            && let Some((t, _)) = self.frees.pop_front()
        {
            *forgotten = (*forgotten).max(t);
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

/// The call stacks by id, and how many frames they hold in all. A keyframe
/// carries every stack with its frames and their names, so a program that
/// makes many stacks, such as a compiler, has keyframes made mostly of them;
/// the writer spaces keyframes by this count as well as by heap blocks.
///
/// It is stored as the map alone, so that keyframes keep their encoding,
/// and the count is made again when a keyframe is read. A table read takes
/// the process's rule, by which its stacks chose their sites again (see
/// [`StoredStack`]).
#[derive(Clone, Debug, Default)]
struct StackTable {
    by_id: FastMap<StackId, Stack>,
    frames: u64,
    /// The rule that tells each stack's site.
    rule: SiteRule,
}

impl Serialize for StackTable {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.by_id.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for StackTable {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let by_id = FastMap::<StackId, Stack>::deserialize(deserializer)?;
        let frames = by_id.values().map(|st| st.frames.len() as u64).sum();
        Ok(StackTable { by_id, frames, rule: SiteRule::default() })
    }
}

impl StackTable {
    /// Each stack's site again, by the table's rule.
    fn find_sites(&mut self) {
        for st in self.by_id.values_mut() {
            st.site_frame = self.rule.site_frame(&st.names);
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Heap {
    /// The live blocks within a page and the memory known to be free, page
    /// by page.
    pages: PageMap,
    /// Live blocks that cross from one page into another, by address.
    large: BTreeMap<u64, Allocation>,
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
    threads: FastMap<u32, ThreadHeap>,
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
    pool_blocks: BTreeMap<u64, PoolBlock>,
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

    /// Tracing starts together with a program (it was launched, or it
    /// executed a new one): every block it allocates will be seen, and
    /// whatever an earlier program had is gone. Stacks are kept, because
    /// their ids stay valid.
    pub fn restart(&mut self, ts: u64) {
        let stacks = std::mem::take(&mut self.stacks);
        *self = Heap { stacks, since_ns: Some(ts), all_known: true, checking: true, ..Heap::default() };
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
        self.stacks.by_id.get(&id)
    }

    pub fn stacks(&self) -> &FastMap<StackId, Stack> {
        &self.stacks.by_id
    }

    /// How many frames the call stacks hold in all.
    pub fn stack_frames(&self) -> u64 {
        self.stacks.frames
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

    pub fn add_stack(&mut self, id: StackId, frames: Vec<u64>, cut: bool) {
        let StackTable { by_id, frames: count, .. } = &mut self.stacks;
        let st = by_id.entry(id).or_default();
        *count = *count - st.frames.len() as u64 + frames.len() as u64;
        st.frames = frames;
        st.cut = cut;
    }

    pub fn name_stack(&mut self, id: StackId, names: Vec<Arc<str>>) {
        let StackTable { by_id, rule, .. } = &mut self.stacks;
        let st = by_id.entry(id).or_default();
        st.site_frame = rule.site_frame(&names);
        st.names = names;
    }

    /// The rule that tells each stack's site.
    pub fn site_rule(&self) -> &SiteRule {
        &self.stacks.rule
    }

    /// Tells each stack's site by `rule`, from now on and again for the
    /// stacks named already.
    pub fn set_site_rule(&mut self, rule: SiteRule) {
        self.stacks.rule = rule;
        self.stacks.find_sites();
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
        let before = self.large.range(..start).next_back().filter(move |(a, al)| *a + al.size.max(1) > start);
        let inside = (start < end).then(|| self.large.range(start..end)).into_iter().flatten();
        before.into_iter().chain(inside).map(|(a, al)| (*a, al))
    }

    /// Allocations that intersect `[start, end)`, in address order.
    pub fn overlapping(&self, start: u64, end: u64) -> impl Iterator<Item = (u64, &Allocation)> {
        // A block within a page reaches `start` only from `start`'s page.
        let before = self.local_reaching(start, false);
        let inside = (start < end)
            .then(|| self.pages.range(start / PAGE_SIZE..=(end - 1) / PAGE_SIZE))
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
    /// in plain loops: drawing a cell by who holds its bytes visits every
    /// block of every cell on screen.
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
        for (_, page) in self.pages.range(start / PAGE_SIZE..=(end - 1) / PAGE_SIZE) {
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

    /// Whether a block overlaps `[start, end)`.
    fn any_overlapping(&self, start: u64, end: u64) -> bool {
        self.overlapping(start, end.max(start + 1)).next().is_some()
    }

    pub fn next_after(&self, addr: u64) -> Option<(u64, &Allocation)> {
        let local = self
            .pages
            .range(addr / PAGE_SIZE..)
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
            .range(..=addr / PAGE_SIZE)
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
        let local = self.pages.values().flat_map(|p| p.blocks().iter().map(|(a, al)| (*a, al)));
        by_address(local, self.large.iter().map(|(a, al)| (*a, al)))
    }

    /// Summary of `[start, end)`. Ranges of a page or more are answered from
    /// the page summaries; smaller ones from the allocations themselves.
    pub fn summary(&self, start: u64, end: u64) -> HeapSummary {
        let mut s = HeapSummary { known_free: self.known_free_in(start, end), ..Default::default() };
        if end - start >= PAGE_SIZE && start.is_multiple_of(PAGE_SIZE) {
            for (_, p) in self.pages.range(start / PAGE_SIZE..end.div_ceil(PAGE_SIZE)) {
                s.allocated += p.bytes() as u64;
                s.count += p.blocks().len() as u64;
            }
            // Blocks across pages, by their part in the range.
            for (a, al) in self.large_overlapping(start, end) {
                s.allocated += (a + al.size).min(end) - a.max(start);
                if a >= start {
                    s.count += 1;
                }
            }
        } else {
            for (a, al) in self.overlapping(start, end) {
                s.allocated += part_in(a, al, start, end);
                if a >= start {
                    s.count += 1;
                }
            }
        }
        s.allocated = s.allocated.min(end - start);
        s
    }

    /// The live block with the most bytes in `[start, end)`, for coloring a
    /// cell by the block's age or size. For a range of pages, the page
    /// summaries say which page holds it and by its site, thread and bytes
    /// in that page which block it is; only that page's blocks are looked
    /// at.
    pub fn largest_block(&self, start: u64, end: u64) -> Option<(u64, Allocation)> {
        if end - start >= PAGE_SIZE && start.is_multiple_of(PAGE_SIZE) {
            let mut best: Option<(u64, &Page)> = None;
            for (p, page) in self.pages.range(start / PAGE_SIZE..end.div_ceil(PAGE_SIZE)) {
                if page.top().2 > best.map_or(0, |(_, b)| b.top().2) {
                    best = Some((p, page));
                }
            }
            // The pages' own blocks first, then a large block with more
            // bytes in the range.
            let mut top = 0;
            let mut found = best.and_then(|(p, page)| {
                let page_end = (p + 1) * PAGE_SIZE;
                let want = page.top();
                top = want.2 as u64;
                page.blocks()
                    .iter()
                    .find(|(a, al)| (al.stack, al.tid, ((a + al.size.max(1)).min(page_end) - a) as u32) == want)
                    .copied()
            });
            for (a, al) in self.large_overlapping(start, end) {
                let bytes = (a + al.size).min(end) - a.max(start);
                if bytes > top {
                    (top, found) = (bytes, Some((a, *al)));
                }
            }
            found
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

    /// Bytes allocated in `[start, end)`.
    pub fn allocated_in(&self, start: u64, end: u64) -> u64 {
        self.overlapping(start, end).map(|(a, al)| (a + al.size).min(end) - a.max(start)).sum()
    }

    /// Bytes of `[start, end)` known to be free in the allocator.
    pub fn known_free_in(&self, start: u64, end: u64) -> u64 {
        if start >= end {
            return 0;
        }
        let whole = if self.free_pages.is_empty() { 0 } else { self.free_pages.covered(start, end) };
        let pieces: u64 = self
            .pages
            .range(start / PAGE_SIZE..=(end - 1) / PAGE_SIZE)
            .filter(|(_, p)| !p.free().is_empty())
            .map(|(p, page)| {
                let base = p * PAGE_SIZE;
                let lo = (start.max(base) - base) as u16;
                let hi = (end.min(base + PAGE_SIZE) - base) as u16;
                page.free_in(lo, hi)
            })
            .sum();
        whole + pieces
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
        let mut emptied = Vec::new();
        for (p, page) in self.pages.range_mut(first_whole..end_whole) {
            page.meta_mut().whole_free = true;
            page.clear_free();
            if page.is_empty() {
                emptied.push(p);
            }
        }
        for p in emptied {
            self.pages.remove(&p);
        }
        if start < first_whole * PAGE_SIZE {
            self.insert_free_in_page(start / PAGE_SIZE, (start % PAGE_SIZE) as u16, PAGE_SIZE as u16);
        }
        if end > end_whole * PAGE_SIZE {
            self.insert_free_in_page(end_whole, 0, (end % PAGE_SIZE) as u16);
        }
    }

    /// `[lo, hi)` of page `p` is known to be free.
    fn insert_free_in_page(&mut self, p: u64, lo: u16, hi: u16) {
        let page = self.pages.get_or_insert_with(p, || Page::fresh(&self.large, &self.free_pages, p));
        if !page.meta().whole_free {
            page.insert_free(lo, hi);
        }
        if page.is_empty() {
            self.pages.remove(&p);
        }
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
            self.free_pages.remove(first * PAGE_SIZE, (last + 1) * PAGE_SIZE);
            for (_, page) in self.pages.range_mut(first..=last) {
                page.meta_mut().whole_free = false;
            }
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
        let mut emptied = Vec::new();
        for (p, page) in self.pages.range_mut(first..=last) {
            if page.free().is_empty() {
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

    /// Records a live block at `addr`, which nothing overlaps: in its page,
    /// or with the large blocks if it crosses into another page. Its
    /// tallies are the caller's.
    fn insert_block(&mut self, addr: u64, al: Allocation) {
        let end = addr + al.size.max(1);
        let (first, last) = (addr / PAGE_SIZE, (end - 1) / PAGE_SIZE);
        if first == last {
            let page = self.pages.get_or_insert_with(first, || Page::fresh(&self.large, &self.free_pages, first));
            let i = page.blocks().partition_point(|(a, _)| *a < addr);
            page.insert_block(i, (addr, al));
        } else {
            self.large.insert(addr, al);
            for (_, page) in self.pages.range_mut(first..=last) {
                page.meta_mut().large += 1;
            }
        }
        self.count += 1;
    }

    /// Takes the live block at `addr` out. Its tallies are the caller's.
    fn remove_block(&mut self, addr: u64) -> Option<Allocation> {
        let p = addr / PAGE_SIZE;
        if let Some(page) = self.pages.get_mut(&p)
            && let Ok(i) = page.blocks().binary_search_by_key(&addr, |(a, _)| *a)
        {
            let (_, al) = page.remove_block(i);
            if page.is_empty() {
                self.pages.remove(&p);
            }
            self.count -= 1;
            return Some(al);
        }
        let al = self.large.remove(&addr)?;
        let last = (addr + al.size.max(1) - 1) / PAGE_SIZE;
        for (_, page) in self.pages.range_mut(p..=last) {
            let m = page.meta_mut();
            m.large = m.large.saturating_sub(1);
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
        self.last_blocks.insert(tid, addr);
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
        let page = self.pages.get_or_insert_with(p, || Page::fresh(&self.large, &self.free_pages, p));
        // Blocks do not overlap, so the last one starting before `end` is
        // the only one that may reach `addr`, among the page's own blocks and
        // among the large ones.
        let blocks = page.blocks();
        let i = blocks.partition_point(|(a, _)| *a < end);
        let blocked = (i > 0 && blocks[i - 1].0 + blocks[i - 1].1.size.max(1) > addr)
            || (page.meta().large > 0
                && self.large.range(..end).next_back().is_some_and(|(a, b)| a + b.size.max(1) > addr));
        if blocked {
            if page.is_empty() {
                self.pages.remove(&p);
            }
            return false;
        }
        // The free ranges first: a page left with no other record than
        // its free ranges is then small again before the block goes in,
        // rather than boxed and unboxed for every block allocated there.
        let (lo, hi) = ((addr - base) as u16, (end - base) as u16);
        if page.meta().whole_free {
            // The page is no longer free from end to end: what is left of
            // it is, in pieces of its own.
            page.meta_mut().whole_free = false;
            page.set_free([(0, lo), (hi, PAGE_SIZE as u16)].into_iter().filter(|(l, h)| l < h).collect());
            self.free_pages.remove(base, base + PAGE_SIZE);
        } else {
            page.remove_free(lo, hi);
        }
        page.insert_block(i, (addr, al));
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
        self.free_log.push(addr, ts, self.newest_free_ns);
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
                    if let Some(size) = size_hint {
                        self.insert_free(addr, addr + size);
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
        } else if self.known_free_in(addr, addr + 1) == 1 {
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
        let page = self.pages.get_mut(&p)?;
        let i = page.blocks().binary_search_by_key(&addr, |(a, _)| *a).ok()?;
        let al = page.blocks()[i].1;
        let end = addr + al.size.max(1);
        if al.born_ns > ts {
            return None;
        }
        page.remove_block(i);
        if !page.meta().whole_free {
            page.insert_free((addr - base) as u16, (end - base) as u16);
        }
        if page.is_empty() {
            self.pages.remove(&p);
        }
        self.count -= 1;
        Some(al)
    }

    /// The tallies of a free by `tid` at `ts` of the block `al` at `addr`.
    fn count_free(&mut self, addr: u64, al: Allocation, tid: u32, ts: u64) {
        self.total.remove(al.size);
        self.sites.entry(al.stack).or_default().remove(al.size);
        self.threads.entry(al.tid).or_default().tally.remove(al.size);
        if al.tid != tid {
            self.threads.entry(al.tid).or_default().freed_by_others += 1;
        }
        self.threads.entry(tid).or_default().frees_done += 1;
        // Its thread's last allocation, freed by that thread before it
        // allocated again.
        let temporary = self.last_blocks.get(&tid) == Some(&addr);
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
    /// counted as freed then; what is left is who freed it.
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
        true
    }

    /// Forgets every allocation inside `[start, end)`, which was unmapped
    /// at `ts`.
    pub fn forget_range(&mut self, start: u64, end: u64, ts: u64) {
        if self.pages.is_empty() && self.large.is_empty() && self.free_pages.is_empty() && self.fresh.is_empty() {
            return;
        }
        let inside: Vec<u64> = self.overlapping(start, end).map(|(a, _)| a).collect();
        for a in inside {
            if let Some(al) = self.take(a) {
                self.unmapped.push(a, al, ts);
            }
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
    ///
    /// A walk that comes after events newer than it (a straggler, see
    /// [`FreeLog`]) leaves the heap as if it had come in time: a block it saw
    /// in use whose free came first is not brought back, its memory free, and
    /// memory it saw free where a newer block lies now stays that block's. It
    /// is checked against the latest [`WALK_GUARD_FREES`] frees. Older than the
    /// frees the heap remembers, a block it found that the heap does not hold
    /// may have been freed since: it is not added, and unless tracing knew its
    /// memory whole, the memory is left unknown and the walk counts it
    /// (`unguarded`).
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
        // Blocks whose free was reported just before the walk: the walk can
        // stop a thread inside free, before glibc takes the chunk back. A
        // walk that comes late, after more frees newer than it than the
        // recent frees hold, finds them in the free log, which holds more;
        // a heap loaded from a keyframe has only the recent frees for the
        // frees before it.
        let just_before = |t: u64| t + WALK_IN_PROGRESS_NS >= ts;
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
            let (block, end) = (c.block(), c.block() + c.usable());
            if c.state.is_free() {
                summary.free_bytes += c.size;
                summary.tcache_chunks += matches!(c.state, ChunkState::Tcache { .. }) as u64;
                summary.stale += self.evict_for_walk(block, c.addr + c.size, ts);
                if !self.insert_free_under_newer(block, c.addr + c.size) {
                    self.walked_free.insert(block, (c.addr + c.size, c.state));
                }
                continue;
            }
            summary.in_use += 1;
            if self.block(block).is_some() || being_freed.contains(&block) {
                continue;
            }
            summary.stale += self.evict_for_walk(block, end, ts);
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
            self.evictions.push(a, old, ts);
        }
        stale.len() as u64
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
        // Thread 2 frees thread 1's latest block: not temporary.
        h.free(0x1200, None, 2, 2_000_000);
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
        // What the walk read of glibc's records is kept for the Malloc tab.
        assert_eq!(h.malloc.as_ref().map(|m| m.ts_ns), Some(20));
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
        // A's free is forgotten after as many more.
        for i in 0..WALK_GUARD_FREES as u64 {
            h.free(0x10_0000 + 16 * i, None, 1, 31 + i);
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
        h.forget_range(base, base + (2 << 20), 0);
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
        h.name_stack(3, vec!["a".into(), "b".into(), "c".into()]);
        h.add_stack(5, vec![6], false);
        assert_eq!(h.stack_frames(), 4);
        // Names that come before the frames make the stack, still without frames.
        h.name_stack(7, vec!["d".into()]);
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
        h.name_stack(3, vec!["operator new(unsigned long)".into(), "Cache::grow()".into(), "main".into()]);
        assert_eq!(h.stack(3).and_then(|s| s.site()), Some("Cache::grow()"));
    }

    #[test]
    fn a_new_site_rule_names_the_stacks_named_already_again() {
        let mut h = Heap::default();
        h.add_stack(1, vec![1, 2, 3], false);
        h.name_stack(1, vec!["xmalloc".into(), "parse_config(char const*)".into(), "main".into()]);
        assert_eq!(h.stack(1).and_then(|s| s.site()), Some("xmalloc"));
        h.set_site_rule(SiteRule::skipping(["xmalloc"]));
        assert_eq!(h.stack(1).and_then(|s| s.site()), Some("parse_config(char const*)"));
        // Stacks named from then on follow it, and a program that starts
        // again keeps it, with its stacks.
        h.restart(10);
        h.name_stack(2, vec!["xmalloc".into(), "load_table(int)".into()]);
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
}
