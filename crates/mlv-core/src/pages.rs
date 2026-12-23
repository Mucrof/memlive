//! Page residency: the second layer of the model.
//!
//! For every page of the address space we want to know whether it is in RAM,
//! swapped out, or was never touched. Storing a byte for each of the 2^35
//! pages of a 47-bit address space is impossible, and storing one per
//! *mapped* page is wasteful for large reservations that are almost entirely
//! untouched. So the store has two parts:
//!
//! - a set of address ranges whose state is *known* (they have been scanned),
//! - sparse 2 MiB chunks holding one flag byte per page, which exist only
//!   where at least one page is present, swapped or a guard page.
//!
//! A page inside a known range without a chunk entry is known to be absent:
//! mapped but never touched (or released). A page outside every known range
//! has not been scanned yet, and the interface says so instead of guessing.

use std::collections::BTreeMap;
use std::ops::Range;

use serde::{Deserialize, Serialize};

pub const PAGE_SIZE: u64 = 4096;
pub const CHUNK_PAGES: usize = 512;
pub const CHUNK_BYTES: u64 = PAGE_SIZE * CHUNK_PAGES as u64;

/// Where the addresses end that a program can have for its own memory,
/// whatever tag its pointers carry in their top byte. The rest is the
/// kernel's, on x86-64 and on arm64. It leaves room enough that the ends of
/// the pages below it, and of the groups that pages are kept in, are
/// addresses too.
pub const USER_END: u64 = 0xffff_0000_0000_0000;

/// Where the `len` bytes from `addr` on end, if a program can have memory
/// there (see [`USER_END`]).
#[inline]
pub fn user_end(addr: u64, len: u64) -> Option<u64> {
    addr.checked_add(len).filter(|&end| end <= USER_END)
}

/// Where the part of `[.., end)` in chunk `k` ends: the chunk's end, or
/// `end` if that comes first. The last chunk of the address space ends at
/// 2^64, which does not fit in an address, so `end` (at most `u64::MAX`)
/// always comes first there.
fn chunk_end(k: u64, end: u64) -> u64 {
    (k + 1).checked_mul(CHUNK_BYTES).map_or(end, |e| e.min(end))
}

/// `addr` rounded up to a page boundary, or the last page boundary if that
/// would overflow (the interface's view of the address space ends at
/// `u64::MAX`).
pub fn page_ceil(addr: u64) -> u64 {
    addr.checked_next_multiple_of(PAGE_SIZE).unwrap_or(u64::MAX - (PAGE_SIZE - 1))
}

/// How many mappings share the frame of a page in RAM, as a byte:
/// [`Sharers::PRIVATE`] for this mapping alone, the number of mappings from 2
/// to 253, [`Sharers::MANY`] for 254 or more, and [`Sharers::SHARED`] for
/// shared with others, but how widely is unknown (without root). After a fork,
/// every private page of the parent is shared with the child (2 mappings) until
/// one of them writes it and gets a copy of its own (copy-on-write).
pub struct Sharers;

impl Sharers {
    pub const PRIVATE: u8 = 1;
    pub const MANY: u8 = 254;
    pub const SHARED: u8 = 255;

    /// The code for `count` mappings.
    pub fn of(count: u64) -> u8 {
        count.clamp(1, Sharers::MANY as u64) as u8
    }
}

/// Pages in RAM of a range by how widely they are shared.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SharingCounts {
    /// Mapped by this process alone.
    pub private: u64,
    /// Shared with exactly one other mapping (a forked child, for example).
    pub with_one: u64,
    /// Shared with two or more other mappings.
    pub with_more: u64,
    /// Shared, how widely unknown.
    pub shared: u64,
}

impl SharingCounts {
    pub fn total(&self) -> u64 {
        self.private + self.with_one + self.with_more + self.shared
    }

    fn add(&mut self, code: u8, pages: u64) {
        match code {
            0 => {}
            Sharers::PRIVATE => self.private += pages,
            2 => self.with_one += pages,
            Sharers::SHARED => self.shared += pages,
            _ => self.with_more += pages,
        }
    }
}

/// State of one page, as reported by the kernel's pagemap interface.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PageFlags(pub u8);

impl PageFlags {
    /// Backed by a page frame right now (in RAM).
    pub const PRESENT: u8 = 1 << 0;
    /// Written out to swap.
    pub const SWAPPED: u8 = 1 << 1;
    /// File-backed or shared memory (page cache), as opposed to private anonymous.
    pub const FILE: u8 = 1 << 2;
    /// Present, but mapped to the kernel's shared zero page: read and never
    /// written, so it costs no RAM of its own.
    pub const ZERO: u8 = 1 << 3;
    /// Part of a huge page (transparent huge page or hugetlb).
    pub const HUGE: u8 = 1 << 4;
    /// Written since the soft-dirty bits were last cleared.
    pub const SOFT_DIRTY: u8 = 1 << 5;
    /// A guard page installed with MADV_GUARD_INSTALL: the program is ended
    /// if it touches one. glibc puts one at the end of each thread's stack.
    pub const GUARD: u8 = 1 << 6;

    /// The state a page with `bits` is in. A guard page is nothing but that.
    /// The kernel marks it where it otherwise notes a page's place in swap, and
    /// reports it as swapped out as well. But a guard page has no contents: in
    /// RAM, in swap or written.
    pub fn of(bits: u8) -> PageFlags {
        PageFlags(if bits & Self::GUARD != 0 { Self::GUARD } else { bits })
    }

    pub fn has(self, bit: u8) -> bool {
        self.0 & bit != 0
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// A run of consecutive pages `[start, end)` that share the same flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageRun {
    pub start: u64,
    pub end: u64,
    pub flags: PageFlags,
}

/// Page counts for a range, by state. A page can be in several categories
/// (present and file-backed and huge, for example).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageCounts {
    /// Pages whose state has been scanned. The rest are unknown.
    pub known: u64,
    pub present: u64,
    pub swapped: u64,
    pub file: u64,
    pub zero: u64,
    pub huge: u64,
    pub soft_dirty: u64,
    pub guard: u64,
}

impl PageCounts {
    fn add_page(&mut self, f: u8) {
        let bit = |b: u8| (f & b != 0) as u64;
        self.present += bit(PageFlags::PRESENT);
        self.swapped += bit(PageFlags::SWAPPED);
        self.file += bit(PageFlags::FILE);
        self.zero += bit(PageFlags::ZERO);
        self.huge += bit(PageFlags::HUGE);
        self.soft_dirty += bit(PageFlags::SOFT_DIRTY);
        self.guard += bit(PageFlags::GUARD);
    }

    pub fn add(&mut self, o: &PageCounts) {
        self.known += o.known;
        self.present += o.present;
        self.swapped += o.swapped;
        self.file += o.file;
        self.zero += o.zero;
        self.huge += o.huge;
        self.soft_dirty += o.soft_dirty;
        self.guard += o.guard;
    }

    /// Present pages that use RAM of their own (the zero page does not).
    pub fn resident(&self) -> u64 {
        self.present - self.zero.min(self.present)
    }
}

/// A set of disjoint, non-adjacent address ranges.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RangeSet {
    ranges: BTreeMap<u64, u64>,
}

impl RangeSet {
    pub fn insert(&mut self, mut start: u64, mut end: u64) {
        if start >= end {
            return;
        }
        // Usual case for freed blocks, which glibc separates by chunk
        // headers: the last range starting at or before `end` ends before
        // `start`, so nothing overlaps or touches. One lookup.
        match self.ranges.range(..=end).next_back() {
            Some((_, &e)) if e >= start => {}
            _ => {
                self.ranges.insert(start, end);
                return;
            }
        }
        // Absorb every range that overlaps or touches [start, end).
        if let Some((&s, &e)) = self.ranges.range(..=start).next_back()
            && e >= start
        {
            start = s;
            end = end.max(e);
        }
        // One at a time, without collecting them first: this runs for every
        // traced free, millions of times a second.
        while let Some((&s, &e)) = self.ranges.range(start..=end).next() {
            self.ranges.remove(&s);
            end = end.max(e);
        }
        self.ranges.insert(start, end);
    }

    pub fn remove(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        // The last range starting before `end` is the only one to check
        // first: ranges do not overlap, so if it ends at or before `start`,
        // nothing overlaps (an allocation in memory never freed, the usual
        // case besides reuse). One lookup.
        let Some((&s, &e)) = self.ranges.range(..end).next_back() else { return };
        if e <= start {
            return;
        }
        // It overlaps. If it starts at or before `start`, it is the only
        // one: no other starts between it and `end`, and those before it
        // end before it (the usual case of an allocation reusing a freed
        // block).
        if s <= start {
            self.ranges.remove(&s);
            if s < start {
                self.ranges.insert(s, start);
            }
            if e > end {
                self.ranges.insert(end, e);
            }
            return;
        }
        // Several may overlap: the one straddling `start`, then every one
        // starting inside, one at a time (no list to allocate).
        if let Some((&s, &e)) = self.ranges.range(..start).next_back()
            && e > start
        {
            self.ranges.insert(s, start);
            if e > end {
                self.ranges.insert(end, e);
                return;
            }
        }
        while let Some((&s, &e)) = self.ranges.range(start..end).next() {
            self.ranges.remove(&s);
            if e > end {
                self.ranges.insert(end, e);
            }
        }
    }

    pub fn contains(&self, addr: u64) -> bool {
        self.ranges.range(..=addr).next_back().is_some_and(|(_, &e)| e > addr)
    }

    /// Number of bytes of `[start, end)` covered by the set.
    pub fn covered(&self, start: u64, end: u64) -> u64 {
        self.within(start, end).map(|(s, e)| e - s).sum()
    }

    /// What of the set lies in `[start, end)`, `start` being below `end`:
    /// `(start, end)` each, in address order.
    pub fn within(&self, start: u64, end: u64) -> impl Iterator<Item = (u64, u64)> + '_ {
        let first = self.ranges.range(..start).next_back().filter(|&(_, &e)| e > start);
        first.into_iter().chain(self.ranges.range(start..end)).map(move |(&s, &e)| (s.max(start), e.min(end)))
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// How many ranges the set holds.
    pub fn len(&self) -> usize {
        self.ranges.len()
    }

    /// The ranges, `(start, end)`, in address order.
    pub fn iter(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.ranges.iter().map(|(&s, &e)| (s, e))
    }

    /// Whether the set holds what [`RangeSet::insert`] and
    /// [`RangeSet::remove`] keep: ranges that are not empty, in address
    /// order, each apart from the next (neither overlapping nor touching).
    /// For a set read from outside, as a keyframe holds it.
    pub fn check(&self) -> Result<(), String> {
        let mut before: Option<u64> = None;
        for (start, end) in self.iter() {
            if start >= end {
                return Err(format!("an empty range at {start:#x}"));
            }
            if before.is_some_and(|b| b >= start) {
                return Err(format!("the range at {start:#x} overlaps or touches the one before"));
            }
            before = Some(end);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Chunk {
    /// One flag byte per page; always `CHUNK_PAGES` long. (A boxed slice
    /// rather than an array, because serde cannot serialize arrays of more
    /// than 32 elements.)
    flags: Box<[u8]>,
    counts: PageCounts,
}

impl Chunk {
    fn new() -> Chunk {
        Chunk { flags: vec![0; CHUNK_PAGES].into_boxed_slice(), counts: PageCounts::default() }
    }

    fn recount(&mut self) {
        self.counts = self.counted();
    }

    /// The counts its flags make.
    fn counted(&self) -> PageCounts {
        let mut c = PageCounts::default();
        for &f in self.flags.iter() {
            if f != 0 {
                c.add_page(f);
            }
        }
        c
    }

    fn is_empty(&self) -> bool {
        self.flags.iter().all(|&f| f == 0)
    }
}

/// When the pages of a 2 MiB chunk were last seen written, or accessed.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Stamps {
    /// Per page, the time of the latest scan that found it so (0: never);
    /// always `CHUNK_PAGES` long.
    at: Box<[u64]>,
    latest: u64,
}

/// Per page, when it was last found written (or accessed), stored by 2 MiB
/// chunk and only for chunks with a page found so.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Heat(BTreeMap<u64, Stamps>);

impl Heat {
    /// Stamps the pages of `[start, end)` (page-aligned) with `ts`; 0 is none.
    fn stamp(&mut self, start: u64, end: u64, ts: u64) {
        if ts == 0 {
            return self.forget(start, end);
        }
        let mut page = start;
        while page < end {
            let k = chunk_of(page);
            let w =
                self.0.entry(k).or_insert_with(|| Stamps { at: vec![0; CHUNK_PAGES].into_boxed_slice(), latest: 0 });
            w.at[pages_in_chunk(k, page, end)].fill(ts);
            w.latest = w.latest.max(ts);
            page = chunk_end(k, end);
        }
    }

    /// Forgets the stamps of the pages of `[start, end)` (page-aligned).
    fn forget(&mut self, start: u64, end: u64) {
        for k in kept_in(&self.0, start, end) {
            let w = self.0.get_mut(&k).expect("key just listed");
            w.at[pages_in_chunk(k, start, end)].fill(0);
            w.latest = w.at.iter().copied().max().unwrap_or(0);
            if w.latest == 0 {
                self.0.remove(&k);
            }
        }
    }

    /// The latest stamp of a page of `[start, end)`, if any.
    fn latest(&self, start: u64, end: u64) -> Option<u64> {
        if start >= end || self.0.is_empty() {
            return None;
        }
        let mut latest = 0;
        for (&k, w) in self.0.range(chunk_of(start)..=chunk_of(end - 1)) {
            let base = k * CHUNK_BYTES;
            let (s, e) = (start.max(base), chunk_end(k, end));
            latest = latest.max(if s == base && e - base == CHUNK_BYTES {
                w.latest
            } else {
                w.at[page_in_chunk(s)..page_in_chunk(e - 1) + 1].iter().copied().max().unwrap_or(0)
            });
        }
        (latest > 0).then_some(latest)
    }
}

/// Residency of the whole address space.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Residency {
    known: RangeSet,
    chunks: BTreeMap<u64, Chunk>,
    /// Write heat: while it is collected, scans report pages written since the
    /// kernel's soft-dirty bits were last cleared, and each such page is
    /// stamped with the scan's time.
    written: Heat,
    /// Access heat: pages found read or written by a round of idle page
    /// tracking, stamped with the round's time.
    accessed: Heat,
    /// The pages the latest round of idle page tracking that covered them
    /// could tell about: in RAM, mapped by this process alone, and watched
    /// since the round before. About the others nothing is known.
    access_tracked: RangeSet,
    /// The copy-on-write view: per page, a [`Sharers`] code from the latest
    /// sharing scan, 0 where none said anything; by 2 MiB chunk, only where a
    /// page was found in RAM.
    sharing: BTreeMap<u64, Box<[u8]>>,
}

fn chunk_of(addr: u64) -> u64 {
    addr / CHUNK_BYTES
}

fn page_in_chunk(addr: u64) -> usize {
    ((addr % CHUNK_BYTES) / PAGE_SIZE) as usize
}

/// The pages of `[start, end)` that lie in chunk `k`, by their places in it.
fn pages_in_chunk(k: u64, start: u64, end: u64) -> Range<usize> {
    page_in_chunk(start.max(k * CHUNK_BYTES))..page_in_chunk(chunk_end(k, end) - 1) + 1
}

/// The chunks of `[start, end)` that `chunks` holds. To forget a range is to go
/// through these alone: a program can unmap most of its address space at once.
fn kept_in<T>(chunks: &BTreeMap<u64, T>, start: u64, end: u64) -> Vec<u64> {
    if start >= end {
        return Vec::new();
    }
    chunks.range(chunk_of(start)..=chunk_of(end - 1)).map(|(&k, _)| k).collect()
}

impl Residency {
    /// Records the result of scanning `[start, end)`: pages covered by `runs`
    /// have the given flags, every other page of the range is absent.
    /// Addresses are rounded to page boundaries.
    pub fn apply_scan(&mut self, start: u64, end: u64, runs: &[PageRun]) {
        let start = start - start % PAGE_SIZE;
        let end = page_ceil(end);
        if start >= end {
            return;
        }
        self.known.insert(start, end);
        self.zero_range(start, end);
        let mut touched = Vec::new();
        for run in runs {
            let s = run.start.max(start);
            let e = run.end.min(end);
            if s >= e || run.flags.is_empty() {
                continue;
            }
            let mut page = s - s % PAGE_SIZE;
            while page < e {
                let chunk_idx = chunk_of(page);
                let chunk_end = chunk_end(chunk_idx, e);
                let chunk = self.chunks.entry(chunk_idx).or_insert_with(Chunk::new);
                let (from, to) = (page_in_chunk(page), page_in_chunk(chunk_end - 1) + 1);
                chunk.flags[from..to].fill(run.flags.0);
                if touched.last() != Some(&chunk_idx) {
                    touched.push(chunk_idx);
                }
                page = chunk_end;
            }
        }
        for idx in touched {
            if let Some(c) = self.chunks.get_mut(&idx) {
                c.recount();
            }
        }
    }

    /// Makes each guard page nothing but that (see [`PageFlags::of`]), in a
    /// table read from outside: one can hold the bits as the kernel reports
    /// them.
    pub fn keep_guards_apart(&mut self) {
        for chunk in self.chunks.values_mut().filter(|c| c.counts.guard > 0) {
            chunk.flags.iter_mut().for_each(|f| *f = PageFlags::of(*f).0);
            chunk.recount();
        }
    }

    /// Forgets everything about `[start, end)`, for example because it was
    /// unmapped. Its pages become unknown again.
    pub fn clear(&mut self, start: u64, end: u64) {
        let start = start - start % PAGE_SIZE;
        let end = page_ceil(end);
        self.known.remove(start, end);
        self.zero_range(start, end);
        self.written.forget(start, end);
        self.accessed.forget(start, end);
        self.access_tracked.remove(start, end);
        self.forget_sharing(start, end);
    }

    /// The result of a sharing scan of `[start, end)`: the pages of `runs`
    /// are in RAM, with a [`Sharers`] code each; nothing is known of the
    /// others any more.
    pub fn apply_sharing(&mut self, start: u64, end: u64, runs: &[(u64, u64, u8)]) {
        let (start, end) = (start - start % PAGE_SIZE, page_ceil(end));
        self.forget_sharing(start, end);
        for &(s, e, code) in runs {
            let (s, e) = (s.max(start), e.min(end));
            if s < e {
                self.set_sharing(s - s % PAGE_SIZE, page_ceil(e), code);
            }
        }
    }

    fn set_sharing(&mut self, start: u64, end: u64, code: u8) {
        if code == 0 {
            return self.forget_sharing(start, end);
        }
        let mut page = start;
        while page < end {
            let k = chunk_of(page);
            let codes = self.sharing.entry(k).or_insert_with(|| vec![0; CHUNK_PAGES].into_boxed_slice());
            codes[pages_in_chunk(k, page, end)].fill(code);
            page = chunk_end(k, end);
        }
    }

    fn forget_sharing(&mut self, start: u64, end: u64) {
        for k in kept_in(&self.sharing, start, end) {
            let codes = self.sharing.get_mut(&k).expect("key just listed");
            codes[pages_in_chunk(k, start, end)].fill(0);
            if codes.iter().all(|&code| code == 0) {
                self.sharing.remove(&k);
            }
        }
    }

    /// The pages of `[start, end)` the latest sharing scans found in RAM,
    /// by how widely they are shared.
    pub fn sharing(&self, start: u64, end: u64) -> SharingCounts {
        let mut out = SharingCounts::default();
        if start >= end || self.sharing.is_empty() {
            return out;
        }
        for (&k, c) in self.sharing.range(chunk_of(start)..=chunk_of(end - 1)) {
            let base = k * CHUNK_BYTES;
            let (s, e) = (start.max(base), chunk_end(k, end));
            for &code in &c[page_in_chunk(s)..page_in_chunk(e - 1) + 1] {
                out.add(code, 1);
            }
        }
        out
    }

    /// The pages of `[start, end)` were found written by a scan at `ts`.
    pub fn mark_written(&mut self, start: u64, end: u64, ts: u64) {
        self.written.stamp(start - start % PAGE_SIZE, page_ceil(end), ts);
    }

    /// When a page of `[start, end)` was last found written, if ever while
    /// write heat was collected.
    pub fn last_written(&self, start: u64, end: u64) -> Option<u64> {
        self.written.latest(start, end)
    }

    /// The result of a round of idle page tracking over `[start, end)`: the
    /// pages of `tracked` could be told about, and those of `accessed`
    /// among them were read or written since the round before, which ended
    /// at `ts`. What earlier rounds said of the rest of the range no longer
    /// holds, so it is forgotten; the times pages were found accessed are
    /// kept.
    pub fn apply_accesses(&mut self, start: u64, end: u64, tracked: &[(u64, u64)], accessed: &[(u64, u64)], ts: u64) {
        let (start, end) = (start - start % PAGE_SIZE, page_ceil(end));
        // Runs clipped to the range and widened to whole pages.
        let pages = |runs: &[(u64, u64)]| -> Vec<(u64, u64)> {
            runs.iter()
                .map(|&(s, e)| (s.max(start), e.min(end)))
                .filter(|(s, e)| s < e)
                .map(|(s, e)| (s - s % PAGE_SIZE, page_ceil(e)))
                .collect()
        };
        self.access_tracked.remove(start, end);
        for (s, e) in pages(tracked) {
            self.access_tracked.insert(s, e);
        }
        for (s, e) in pages(accessed) {
            self.accessed.stamp(s, e, ts);
        }
    }

    /// When a page of `[start, end)` was last found accessed, if ever while
    /// access heat was collected.
    pub fn last_accessed(&self, start: u64, end: u64) -> Option<u64> {
        self.accessed.latest(start, end)
    }

    /// Bytes of `[start, end)` that the latest round of access heat covering
    /// them could tell about.
    pub fn access_tracked(&self, start: u64, end: u64) -> u64 {
        self.access_tracked.covered(start, end)
    }

    /// Sets the flag bytes of `[start, end)` to zero, dropping chunks that
    /// become empty.
    fn zero_range(&mut self, start: u64, end: u64) {
        for k in kept_in(&self.chunks, start, end) {
            let chunk = self.chunks.get_mut(&k).expect("key just listed");
            chunk.flags[pages_in_chunk(k, start, end)].fill(0);
            if chunk.is_empty() {
                self.chunks.remove(&k);
            } else {
                chunk.recount();
            }
        }
    }

    /// Flags of the page containing `addr`, or `None` if it was never scanned.
    pub fn page(&self, addr: u64) -> Option<PageFlags> {
        if !self.known.contains(addr) {
            return None;
        }
        let f = self.chunks.get(&chunk_of(addr)).map_or(0, |c| c.flags[page_in_chunk(addr)]);
        Some(PageFlags(f))
    }

    /// Page counts for the pages that `[start, end)` touches. A range inside
    /// one page counts that page, as a cell of the map smaller than a page
    /// shows the state of the page that holds it. Whole chunks use their
    /// cached counts, so the cost is proportional to the number of populated
    /// chunks in the range plus the pages of at most two partial chunks.
    pub fn counts(&self, start: u64, end: u64) -> PageCounts {
        if start >= end {
            return PageCounts::default();
        }
        // Scans cover whole pages, and so does `known`. Counted over the
        // pages touched, `known` agrees with the flags counted below.
        // Counted over `[start, end)` itself, a range inside one page would
        // count no page as scanned, and a page found out of RAM would read
        // as not scanned yet.
        let (page_start, page_end) = (start - start % PAGE_SIZE, page_ceil(end));
        let mut out = PageCounts { known: self.known.covered(page_start, page_end) / PAGE_SIZE, ..Default::default() };
        if self.chunks.is_empty() {
            return out;
        }
        for (&k, chunk) in self.chunks.range(chunk_of(start)..=chunk_of(end - 1)) {
            let base = k * CHUNK_BYTES;
            let s = start.max(base);
            let e = chunk_end(k, end);
            if s == base && e - base == CHUNK_BYTES {
                let mut c = chunk.counts;
                c.known = 0;
                out.add(&c);
            } else {
                for &f in &chunk.flags[page_in_chunk(s)..page_in_chunk(e - 1) + 1] {
                    if f != 0 {
                        out.add_page(f);
                    }
                }
            }
        }
        out
    }

    /// Bytes of `[start, end)` in pages that use RAM of their own: present,
    /// and not the zero page. Of a page the range covers only in part, only
    /// the range's own bytes count, so that a selection of 64 bytes holds 64
    /// bytes in RAM at most.
    pub fn resident_bytes(&self, start: u64, end: u64) -> u64 {
        if start >= end {
            return 0;
        }
        let in_ram = |addr: u64| self.page(addr).is_some_and(|f| f.has(PageFlags::PRESENT) && !f.has(PageFlags::ZERO));
        let part = |s: u64, e: u64| if in_ram(s) { e - s } else { 0 };
        let first_page = start - start % PAGE_SIZE;
        let last_page = (end - 1) - (end - 1) % PAGE_SIZE;
        if first_page == last_page {
            return part(start, end);
        }
        let whole_start = first_page + PAGE_SIZE;
        part(start, whole_start) + self.counts(whole_start, last_page).resident() * PAGE_SIZE + part(last_page, end)
    }

    /// Which of the 64 pages from `start` on use RAM of their own, a bit each,
    /// the lowest for the page at `start`: present, and not the zero page.
    /// `start` is a multiple of 64 pages.
    pub fn in_ram(&self, start: u64) -> u64 {
        debug_assert!(start.is_multiple_of(64 * PAGE_SIZE));
        let Some(chunk) = self.chunks.get(&chunk_of(start)) else { return 0 };
        match chunk.counts.resident() {
            0 => 0,
            n if n == CHUNK_PAGES as u64 => u64::MAX,
            _ => {
                let first = page_in_chunk(start);
                let uses = |f: u8| f & (PageFlags::PRESENT | PageFlags::ZERO) == PageFlags::PRESENT;
                let flags = chunk.flags[first..first + 64].iter().enumerate();
                flags.fold(0, |pages, (i, &f)| pages | u64::from(uses(f)) << i)
            }
        }
    }

    /// Where pages that use RAM may come next in `[start, end)`: none lies
    /// before the address given, and none in the range if there is no address.
    /// Passes over what is empty 2 MiB at a time.
    pub fn next_in_ram(&self, start: u64, end: u64) -> Option<u64> {
        if start >= end {
            return None;
        }
        let mut chunks = self.chunks.range(chunk_of(start)..=chunk_of(end - 1));
        chunks.find(|(_, chunk)| chunk.counts.resident() > 0).map(|(&k, _)| start.max(k * CHUNK_BYTES))
    }

    /// The first guard page in `[start, end)`.
    pub fn next_guard(&self, start: u64, end: u64) -> Option<u64> {
        if start >= end {
            return None;
        }
        let chunks = self.chunks.range(chunk_of(start)..=chunk_of(end - 1)).filter(|(_, c)| c.counts.guard > 0);
        let mut guards = chunks.flat_map(|(&k, c)| {
            let pages = pages_in_chunk(k, start, end).filter(|&i| PageFlags(c.flags[i]).has(PageFlags::GUARD));
            pages.map(move |i| k * CHUNK_BYTES + i as u64 * PAGE_SIZE)
        });
        guards.next().map(|page| page.max(start))
    }

    /// Where the guard pages that begin at `start` end, `end` at the latest.
    pub fn guards_end(&self, start: u64, end: u64) -> u64 {
        let mut at = start;
        while at < end {
            let k = chunk_of(at);
            let Some(chunk) = self.chunks.get(&k) else { break };
            let mut pages = pages_in_chunk(k, at, end);
            if let Some(i) = pages.find(|&i| !PageFlags(chunk.flags[i]).has(PageFlags::GUARD)) {
                return (k * CHUNK_BYTES + i as u64 * PAGE_SIZE).max(at);
            }
            at = chunk_end(k, end);
        }
        at
    }

    /// How many bytes of `[start, end)` lie in pages that a scan has read.
    pub fn read_in(&self, start: u64, end: u64) -> u64 {
        self.known.covered(start, end)
    }

    pub fn is_empty(&self) -> bool {
        self.known.is_empty()
    }

    /// Number of populated 2 MiB chunks, for memory-use reporting.
    pub fn chunk_count(&self) -> usize {
        self.chunks.len()
    }

    /// Whether the store holds together as its methods keep it, for one
    /// read from outside (a keyframe): ranges as [`RangeSet::check`] wants
    /// them; a flag byte, a stamp and a sharing code for each page of each
    /// 2 MiB chunk, which lookups index without a check; counts that agree
    /// with the flags; and flags only on pages scanned, so that a page
    /// counted as present is never one said not to be scanned yet.
    pub fn check(&self) -> Result<(), String> {
        self.known.check().map_err(|e| format!("the ranges scanned: {e}"))?;
        self.access_tracked.check().map_err(|e| format!("the ranges tracked for access: {e}"))?;
        // A chunk past the end of the address space would make its start
        // wrap around.
        let base = |k: u64| {
            k.checked_mul(CHUNK_BYTES)
                .ok_or_else(|| format!("a chunk of pages past the end of the address space ({k:#x})"))
        };
        for (&k, chunk) in &self.chunks {
            let base = base(k)?;
            if chunk.flags.len() != CHUNK_PAGES {
                return Err(format!("the chunk at {base:#x} holds {} flags, not {CHUNK_PAGES}", chunk.flags.len()));
            }
            if chunk.counted() != chunk.counts {
                return Err(format!("the chunk at {base:#x} counts other pages than its flags hold"));
            }
            // Usually scanned whole: one look at the ranges, not one a page.
            let end = chunk_end(k, u64::MAX);
            if self.known.covered(base, end) == end - base {
                continue;
            }
            for (i, &f) in chunk.flags.iter().enumerate() {
                let page = base + i as u64 * PAGE_SIZE;
                if f != 0 && !self.known.contains(page) {
                    return Err(format!("the page at {page:#x} has flags, but was never scanned"));
                }
            }
        }
        for (what, heat) in [("written", &self.written), ("accessed", &self.accessed)] {
            for (&k, stamps) in &heat.0 {
                let base = base(k)?;
                if stamps.at.len() != CHUNK_PAGES {
                    return Err(format!("the chunk at {base:#x} holds {} times found {what}", stamps.at.len()));
                }
            }
        }
        for (&k, codes) in &self.sharing {
            let base = base(k)?;
            if codes.len() != CHUNK_PAGES {
                return Err(format!("the chunk at {base:#x} holds {} sharing codes", codes.len()));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: u64 = PAGE_SIZE;
    const PRESENT: PageFlags = PageFlags(PageFlags::PRESENT);

    #[test]
    fn page_ceil_does_not_wrap_at_the_top_of_the_address_space() {
        assert_eq!((page_ceil(0), page_ceil(1), page_ceil(4096)), (0, 4096, 4096));
        assert_eq!(page_ceil(u64::MAX), u64::MAX - 4095);
    }

    #[test]
    fn the_last_chunk_of_the_address_space_ends_the_loops() {
        // Its end, 2^64, does not fit in an address: a loop that computed it
        // would start again at 0 and make a chunk for every 2 MiB.
        let top = u64::MAX - 2 * P + 1;
        let mut r = Residency::default();
        r.apply_scan(top, u64::MAX - P + 1, &[PageRun { start: top, end: u64::MAX - P + 1, flags: PRESENT }]);
        assert_eq!(r.chunks.len(), 1);
        assert_eq!(r.counts(top, u64::MAX).present, 1);
    }

    /// A range that ends inside the last chunk of the address space counts
    /// and changes its own pages alone, though the chunk's end, 2^64, is
    /// no address; one that ends in the last page, which no range ends
    /// after, stops at that page's start.
    #[test]
    fn a_range_that_ends_in_the_last_chunk_is_its_own_pages_alone() {
        // Two pages, then the last of the address space.
        let (a, b, last) = (u64::MAX - 3 * P + 1, u64::MAX - 2 * P + 1, u64::MAX - P + 1);
        let mut r = Residency::default();
        r.apply_scan(a, u64::MAX, &[PageRun { start: a, end: u64::MAX, flags: PRESENT }]);
        assert_eq!((r.counts(a, b).present, r.counts(a, u64::MAX).present), (1, 2));
        r.apply_sharing(a, last, &[(a, last, Sharers::PRIVATE)]);
        assert_eq!(r.sharing(a, b).private, 1);
        r.mark_written(a, b, 3);
        r.mark_written(b, u64::MAX, 5);
        assert_eq!((r.last_written(a, b), r.last_written(a, last)), (Some(3), Some(5)));
        // A scan of the first page alone leaves the second as it was.
        r.apply_scan(a, b, &[]);
        assert_eq!(r.counts(a, last).present, 1);
        r.clear(a, u64::MAX);
        assert_eq!((r.counts(a, u64::MAX).present, r.sharing(a, last).total(), r.last_written(a, last)), (0, 0, None));
        r.check().unwrap();
    }

    #[test]
    fn range_set_merges_and_splits() {
        let mut s = RangeSet::default();
        s.insert(10, 20);
        s.insert(30, 40);
        s.insert(20, 30); // touches both: one range
        assert_eq!(s.covered(0, 100), 30);
        s.remove(15, 35);
        assert_eq!(s.covered(0, 100), 10);
        assert!(s.contains(14) && !s.contains(15) && s.contains(35));
        s.insert(0, 100);
        assert_eq!(s.covered(0, 100), 100);
    }

    #[test]
    fn scan_marks_runs_and_absent_pages() {
        let mut r = Residency::default();
        assert_eq!(r.page(0x1000), None, "unscanned");
        r.apply_scan(0, 16 * P, &[PageRun { start: 2 * P, end: 5 * P, flags: PRESENT }]);
        assert_eq!(r.page(P), Some(PageFlags(0)), "scanned and absent");
        assert_eq!(r.page(3 * P), Some(PRESENT));
        let c = r.counts(0, 16 * P);
        assert_eq!((c.known, c.present), (16, 3));
    }

    #[test]
    fn a_range_inside_a_page_counts_that_page() {
        let mut r = Residency::default();
        r.apply_scan(0, 4 * P, &[PageRun { start: P, end: 2 * P, flags: PRESENT }]);
        // 16 bytes of a page found out of RAM, and 16 of a page in RAM.
        assert_eq!(r.counts(0x10, 0x20), PageCounts { known: 1, ..Default::default() });
        assert_eq!(r.counts(P + 0x10, P + 0x20), PageCounts { known: 1, present: 1, ..Default::default() });
        // A range across a page boundary counts both pages.
        assert_eq!(r.counts(P - 8, P + 8), PageCounts { known: 2, present: 1, ..Default::default() });
        // A page no scan covered stays unknown, and an empty range counts none.
        assert_eq!(r.counts(5 * P + 0x10, 5 * P + 0x20), PageCounts::default());
        assert_eq!(r.counts(P + 0x10, P + 0x10), PageCounts::default());
    }

    #[test]
    fn resident_bytes_count_only_the_ranges_own_bytes() {
        let mut r = Residency::default();
        let zero = PageFlags(PageFlags::PRESENT | PageFlags::ZERO);
        r.apply_scan(
            0,
            4 * P,
            &[PageRun { start: P, end: 3 * P, flags: PRESENT }, PageRun { start: 3 * P, end: 4 * P, flags: zero }],
        );
        assert_eq!(r.resident_bytes(P + 0x10, P + 0x50), 0x40, "64 bytes inside a page in RAM");
        assert_eq!(r.resident_bytes(0x10, 0x50), 0, "inside a page out of RAM");
        assert_eq!(r.resident_bytes(P - 0x10, P + 0x10), 0x10, "half in a page in RAM");
        assert_eq!(r.resident_bytes(0x800, 3 * P + 0x10), 2 * P, "whole pages, the zero page not");
        assert_eq!(r.resident_bytes(0, 4 * P), 2 * P);
        assert_eq!(r.resident_bytes(P, P), 0);
    }

    #[test]
    fn rescanning_replaces_previous_state() {
        let mut r = Residency::default();
        r.apply_scan(0, 8 * P, &[PageRun { start: 0, end: 8 * P, flags: PRESENT }]);
        r.apply_scan(0, 8 * P, &[PageRun { start: 0, end: P, flags: PageFlags(PageFlags::SWAPPED) }]);
        let c = r.counts(0, 8 * P);
        assert_eq!((c.present, c.swapped), (0, 1));
        assert_eq!(r.chunk_count(), 1);
        r.apply_scan(0, 8 * P, &[]);
        assert_eq!(r.chunk_count(), 0, "empty chunks are dropped");
        assert_eq!(r.counts(0, 8 * P).known, 8);
    }

    /// A table with the bits of guard pages as the kernel reports them counts
    /// them as guard pages alone, and holds together after that.
    #[test]
    fn a_guard_page_is_neither_swapped_out_nor_written() {
        let raw = PageFlags(PageFlags::GUARD | PageFlags::SWAPPED | PageFlags::SOFT_DIRTY);
        let swapped = PageFlags(PageFlags::SWAPPED);
        assert_eq!((PageFlags::of(raw.0), PageFlags::of(swapped.0)), (PageFlags(PageFlags::GUARD), swapped));
        let mut r = Residency::default();
        let runs = [
            PageRun { start: P, end: 2 * P, flags: raw },
            PageRun { start: 2 * P, end: 5 * P, flags: swapped },
            PageRun { start: 5 * P, end: 6 * P, flags: PRESENT },
        ];
        r.apply_scan(0, 8 * P, &runs);
        r.keep_guards_apart();
        let c = r.counts(0, 8 * P);
        assert_eq!((c.guard, c.swapped, c.soft_dirty, c.present), (1, 3, 0, 1));
        assert_eq!(r.page(P), Some(PageFlags(PageFlags::GUARD)));
        assert_eq!(r.check(), Ok(()));
    }

    #[test]
    fn huge_ranges_stay_cheap_and_counts_span_chunks() {
        let mut r = Residency::default();
        // A 16 TiB scan with two small resident runs far apart.
        let tib16 = 16u64 << 40;
        let runs = [
            PageRun { start: CHUNK_BYTES - P, end: CHUNK_BYTES + P, flags: PRESENT },
            PageRun { start: tib16 - P, end: tib16, flags: PRESENT },
        ];
        r.apply_scan(0, tib16, &runs);
        assert_eq!(r.chunk_count(), 3);
        let c = r.counts(0, tib16);
        assert_eq!((c.known, c.present), (tib16 / P, 3));
        // A whole populated chunk uses its cached counts.
        r.apply_scan(0, CHUNK_BYTES, &[PageRun { start: 0, end: CHUNK_BYTES, flags: PRESENT }]);
        assert_eq!(r.counts(0, 2 * CHUNK_BYTES).present, 512 + 1);
    }

    #[test]
    fn clear_forgets_state() {
        let mut r = Residency::default();
        r.apply_scan(0, 4 * P, &[PageRun { start: 0, end: 4 * P, flags: PRESENT }]);
        r.clear(P, 2 * P);
        assert_eq!(r.page(P), None);
        assert_eq!(r.counts(0, 4 * P), PageCounts { known: 3, present: 3, ..Default::default() });
    }

    /// A step for each 2 MiB of all addresses would never end.
    #[test]
    fn all_addresses_are_forgotten_at_once() {
        let (far, end) = (USER_END - 2 * P, USER_END);
        let mut r = Residency::default();
        for (s, e) in [(P, 3 * P), (far, end)] {
            r.apply_scan(s, e, &[PageRun { start: s, end: e, flags: PRESENT }]);
            r.apply_sharing(s, e, &[(s, e, Sharers::PRIVATE)]);
            r.mark_written(s, e, 7);
            r.apply_accesses(s, e, &[(s, e)], &[(s, e)], 9);
        }
        // All but the first page and the last.
        r.clear(2 * P, end - P);
        assert_eq!((r.counts(0, end).present, r.sharing(0, end).private), (2, 2));
        for (s, e) in [(P, 2 * P), (end - P, end)] {
            assert_eq!((r.last_written(s, e), r.last_accessed(s, e)), (Some(7), Some(9)));
        }
        assert_eq!((r.last_written(2 * P, end - P), r.last_accessed(2 * P, end - P)), (None, None));
        r.clear(0, end);
        assert!(r.chunks.is_empty() && r.written.0.is_empty() && r.accessed.0.is_empty() && r.sharing.is_empty());
        r.check().unwrap();
    }

    #[test]
    fn zero_pages_are_present_but_not_resident() {
        let c = PageCounts { present: 10, zero: 4, ..Default::default() };
        assert_eq!(c.resident(), 6);
    }

    /// Questions about many pages at once get the answers that the pages give one
    /// by one. Some chunks have no page in RAM, some have all, and some addresses
    /// were never scanned.
    #[test]
    fn answers_about_many_pages_agree_with_each_page() {
        const PAGES: u64 = 4 * CHUNK_PAGES as u64;
        let base = 0x7f00_0000_0000;
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut rnd = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        let kinds = [0, PageFlags::PRESENT, PageFlags::PRESENT | PageFlags::ZERO, PageFlags::SWAPPED, PageFlags::GUARD];
        for _ in 0..40 {
            let mut r = Residency::default();
            for _ in 0..rnd(12) {
                let start = rnd(PAGES);
                let end = (start + 1 + rnd(2 * CHUNK_PAGES as u64)).min(PAGES);
                let flags = PageFlags(kinds[rnd(kinds.len() as u64) as usize]);
                let (start, end) = (base + start * P, base + end * P);
                r.apply_scan(start, end, &[PageRun { start, end, flags }]);
            }
            let has = |addr: u64, bit: u8| r.page(addr).is_some_and(|f| f.has(bit));
            let in_ram = |addr: u64| has(addr, PageFlags::PRESENT) && !has(addr, PageFlags::ZERO);
            let guard = |addr: u64| has(addr, PageFlags::GUARD);
            for group in (0..PAGES).step_by(64) {
                let start = base + group * P;
                let bits = (0..64).map(|i| u64::from(in_ram(start + i * P)) << i).sum::<u64>();
                assert_eq!(r.in_ram(start), bits, "{start:#x}");
            }
            for _ in 0..200 {
                let start = rnd(PAGES);
                let (start, end) = (base + start * P, base + (start + rnd(PAGES + 1 - start)) * P);
                let pages = || (start..end).step_by(P as usize);
                assert_eq!(r.next_guard(start, end), pages().find(|&a| guard(a)), "{start:#x}-{end:#x}");
                assert_eq!(r.guards_end(start, end), pages().find(|&a| !guard(a)).unwrap_or(end));
                assert_eq!(r.read_in(start, end), pages().filter(|&a| r.page(a).is_some()).count() as u64 * P);
                // It names a chunk, not a page.
                let first = pages().find(|&a| in_ram(a));
                let next = r.next_in_ram(start, end);
                assert!(next.is_some() || first.is_none(), "{start:#x}-{end:#x}");
                assert!(next.is_none_or(|n| start <= n && n < end && first.is_none_or(|first| n <= first)));
            }
        }
    }

    #[test]
    fn range_sets_agree_with_a_plain_bitmap_under_random_changes() {
        let mut set = RangeSet::default();
        let mut bits = [false; 256];
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut rnd = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        for step in 0..20_000 {
            let start = rnd(250);
            let end = start + 1 + rnd(12).min(255 - start);
            if rnd(2) == 0 {
                set.insert(start, end);
                bits[start as usize..end as usize].fill(true);
            } else {
                set.remove(start, end);
                bits[start as usize..end as usize].fill(false);
            }
            // Same coverage, and ranges kept disjoint and apart.
            for a in 0..256u64 {
                assert_eq!(set.contains(a), bits[a as usize], "address {a} after step {step}");
            }
            let mut last_end = None;
            for (&s, &e) in &set.ranges {
                assert!(s < e && last_end.is_none_or(|l| l < s), "ranges must not touch: {:?}", set.ranges);
                last_end = Some(e);
            }
        }
    }

    /// A store read from outside must hold together: a chunk of pages
    /// shorter than its lookups expect, or past the end of the address
    /// space, counts that are not its flags', flags on pages never scanned,
    /// and ranges that are empty are refused. What applying scans made, read
    /// back, holds together.
    #[test]
    fn a_store_read_from_outside_must_hold_together() {
        let mut r = Residency::default();
        let base = 0x7f00_0000_0000;
        let present = PageFlags(PageFlags::PRESENT);
        r.apply_scan(base, base + 4 * CHUNK_BYTES, &[PageRun { start: base + P, end: base + 3 * P, flags: present }]);
        r.mark_written(base, base + P, 7);
        r.apply_sharing(base, base + CHUNK_BYTES, &[(base + P, base + 2 * P, 1)]);
        r.check().unwrap();
        let back: Residency = postcard::from_bytes(&postcard::to_stdvec(&r).unwrap()).unwrap();
        back.check().unwrap();
        let k = chunk_of(base);
        let broken = |change: &dyn Fn(&mut Residency)| {
            let mut b = r.clone();
            change(&mut b);
            b.check().unwrap_err()
        };
        let short = |n: usize| vec![1u8; n].into_boxed_slice();
        assert!(broken(&|b| b.chunks.get_mut(&k).unwrap().flags = short(10)).contains("holds 10 flags, not 512"));
        assert!(broken(&|b| b.chunks.get_mut(&k).unwrap().counts.present += 1).contains("counts other pages"));
        assert!(broken(&|b| b.known.remove(base, base + 2 * P)).contains("has flags, but was never scanned"));
        assert!(broken(&|b| b.written.0.get_mut(&k).unwrap().at = vec![7; 3].into()).contains("3 times found written"));
        assert!(broken(&|b| *b.sharing.get_mut(&k).unwrap() = short(3)).contains("holds 3 sharing codes"));
        assert!(broken(&|b| drop(b.chunks.insert(u64::MAX, Chunk::new()))).contains("past the end of the address"));
        let empty = |b: &mut Residency| {
            b.known.ranges.insert(base + 8 * CHUNK_BYTES, base + 8 * CHUNK_BYTES);
        };
        assert!(broken(&empty).contains("the ranges scanned: an empty range"));
        let touching = |b: &mut Residency| {
            b.known.ranges.insert(base + 4 * CHUNK_BYTES, base + 5 * CHUNK_BYTES);
        };
        assert!(broken(&touching).contains("overlaps or touches the one before"));
    }
}
