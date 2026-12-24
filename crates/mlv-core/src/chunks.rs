//! What glibc's malloc takes for a block, and what it has free.
//!
//! A program that asks for 24 bytes gets a chunk of 32: malloc writes the
//! chunk's size in the 8 bytes before the block, and rounds up to a multiple
//! of 16. Events tell the size that was asked for. Counted by that alone, a
//! page full of such blocks would look one quarter free, and a program that
//! never freed a block would seem to hold memory that it freed.
//!
//! # The size is computed, not read
//!
//! The chunk of a block follows from the size asked for ([`chunk_for`]). It is
//! the real one for about 98 of 100 blocks. The others have 16 bytes more:
//! when malloc cuts a block from a free chunk and the rest is too small to be
//! a chunk, the rest stays with the block. Reading the real size at every call
//! would cost the program time, and a recording does not have it.
//!
//! The 16 bytes are found where free memory is counted ([`Model::arena_use`]):
//! no chunk is that small, so such a gap between two blocks is not free. Only
//! before a free chunk do they count as part of it.
//!
//! # Other allocators
//!
//! jemalloc, mimalloc and tcmalloc write nothing before a block. They keep
//! blocks of one size side by side, closer together than glibc's chunks can
//! be, which is how [`Heap::in_glibc_chunks`] tells whether the rule holds.
//! Where it does not, what the allocator takes for a block is not known.
//!
//! [`Heap::in_glibc_chunks`]: crate::heap::Heap::in_glibc_chunks

use crate::arena::ArenaId;
use crate::heap::Allocation;
use crate::model::Model;
use crate::pages::{PAGE_SIZE, page_ceil};
use crate::vma::{Vma, VmaKind};
use crate::walk::CHUNK_HEADER;

/// Bytes of a word, glibc's `SIZE_SZ`: a chunk's size is in the word before
/// its block.
pub const WORD: u64 = 8;
/// The smallest chunk on 64-bit systems.
pub const MIN_CHUNK: u64 = 32;
/// glibc aligns chunks and their sizes to this on x86-64 and on aarch64.
pub const ALIGNMENT: u64 = 16;
/// The smallest block that glibc maps on its own, unless the program sets
/// another limit (`M_MMAP_THRESHOLD`).
pub const MAPPED_FROM: u64 = 128 << 10;
/// The most mappings that [`Model::besides_blocks`] looks at one by one.
const MANY_MAPPINGS: usize = 64;

/// The chunk size glibc gives a request of `size` bytes: room for the
/// request and the size word, aligned, and at least [`MIN_CHUNK`].
#[inline]
pub fn chunk_for(size: u64) -> u64 {
    size.saturating_add(WORD + ALIGNMENT - 1).max(MIN_CHUNK) & !(ALIGNMENT - 1)
}

/// The bytes glibc takes for the block of `size` bytes at `addr`, counted from
/// the block's start to where the block of the next chunk would start.
///
/// A large block 16 bytes into a page is one mapped on its own, which takes
/// whole pages. One large block in 256 lies there by chance, and then counts
/// up to a page too much. A request that ends in the last 8 bytes of those
/// pages gets one page more, which is left out here: a heap walk finds blocks
/// of that size without it.
///
/// Never less than `size`, however large: a damaged recording can hold a size
/// that no block has.
#[inline]
pub fn taken(addr: u64, size: u64) -> u64 {
    let taken = if size >= MAPPED_FROM && addr % PAGE_SIZE == CHUNK_HEADER {
        page_ceil(size.saturating_add(CHUNK_HEADER)) - CHUNK_HEADER
    } else {
        chunk_for(size)
    };
    taken.max(size)
}

/// Whether blocks fill a cell of `cell` bytes of which they take `taken`
/// ([`HeapSummary::taken`]). A cell of whole pages is full when the pages have
/// less left than the smallest chunk each: that much their sums can miss.
///
/// [`HeapSummary::taken`]: crate::heap::HeapSummary::taken
pub fn fills(taken: u64, cell: u64) -> bool {
    let left = cell.saturating_sub(taken);
    left == 0 || left < cell / PAGE_SIZE * MIN_CHUNK
}

/// How the memory of an arena is used ([`Model::arena_use`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArenaUse {
    /// Memory that can be used: what an arena only reserves does not count.
    pub usable: u64,
    /// How much of it is in RAM.
    pub resident: u64,
    /// The live blocks, and the bytes that the program asked for.
    pub blocks: u64,
    pub live: u64,
    /// Memory that malloc could give out.
    pub free: u64,
    /// The longest stretch of it.
    pub largest_free: u64,
}

impl ArenaUse {
    /// What malloc takes besides the bytes asked for: its sizes before the
    /// blocks, what it rounds them up to, and its own records.
    pub fn overhead(&self) -> u64 {
        self.usable.saturating_sub(self.live).saturating_sub(self.free)
    }

    /// Adds another mapping of the same arena.
    pub fn add(&mut self, other: &ArenaUse) {
        self.usable += other.usable;
        self.resident += other.resident;
        self.blocks += other.blocks;
        self.live += other.live;
        self.free += other.free;
        self.largest_free = self.largest_free.max(other.largest_free);
    }

    /// Counts `[from, to)`, which lies between two blocks, as free. With
    /// `chunks`, a gap too small to be a chunk belongs to the block before it.
    fn gap(&mut self, from: u64, to: u64, chunks: bool) {
        let gap = to.saturating_sub(from);
        if !chunks || gap >= MIN_CHUNK {
            self.free += gap;
            self.largest_free = self.largest_free.max(gap);
        }
    }
}

/// What a range of memory has besides the bytes of live blocks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Besides {
    /// What malloc takes for itself.
    pub overhead: u64,
    /// What malloc could give out.
    pub free: u64,
    /// Whether the rest of an arena there can have blocks that memlive does not know:
    /// those from before tracing, or those left out.
    pub partly_unknown: bool,
}

impl Model {
    /// How the memory of `vma` is used, a mapping of the arena `id`. With
    /// `chunks`, a block takes what glibc takes for it. Without, it takes the
    /// bytes asked for, and all the rest counts as free.
    ///
    /// With `chunks`, this gives what malloc's own records give, except that
    /// the cache of a thread counts as free unless a heap walk found it: it
    /// lies among the blocks, and nothing reports it (768 bytes a thread with
    /// glibc 2.43).
    ///
    /// Visits each live block in the mapping.
    pub fn arena_use(&self, vma: &Vma, id: ArenaId, chunks: bool) -> ArenaUse {
        if vma.perms.is_none() {
            return ArenaUse::default();
        }
        let resident = self.residency().resident_bytes(vma.start, vma.end);
        let mut used = ArenaUse { usable: vma.len(), resident, ..ArenaUse::default() };
        // Chunks cut from one stretch of memory, as an arena's are, share pages.
        let mut shared = id != ArenaId::OnTheirOwn;
        // Where what is taken so far ends, and whether there was a block.
        let (mut end, mut any) = (vma.start, false);
        for (addr, al) in self.heap().overlapping(vma.start, vma.end) {
            let asked_end = addr.saturating_add(al.size);
            let (from, to) = if chunks {
                // From the size word before the block to the next chunk's.
                (addr.saturating_sub(WORD), addr.saturating_add(taken(addr, al.size)) - WORD)
            } else {
                (addr, asked_end)
            };
            if any {
                shared |= from / PAGE_SIZE == end.saturating_sub(1) / PAGE_SIZE;
            } else if chunks {
                end = self.first_given_out(vma.start, vma.end, addr).map_or(end, |block| block - WORD);
            }
            used.gap(end, from, chunks);
            // An arena can lie in several mappings: until the next look at /proc, one that
            // grew has a piece for each step. A block counts in the one where it begins.
            used.blocks += u64::from(addr >= vma.start);
            any = true;
            used.live += asked_end.min(vma.end).saturating_sub(addr.max(vma.start));
            end = end.max(to).min(vma.end);
        }
        if !any && chunks {
            end = self.first_given_out(vma.start, vma.end, vma.end).map_or(end, |block| block - WORD);
        }
        used.gap(end, vma.end, chunks);
        if chunks && !shared && any {
            return self.mapped_on_their_own(vma, used);
        }
        used
    }

    /// `used` for a mapping whose blocks glibc mapped on their own. Nothing
    /// there is free: what a block does not fill goes away with the block. And
    /// only the pages of the blocks are malloc's, unless it is known to have
    /// made the whole mapping: the kernel shows memory that the program mapped
    /// beside a block as one mapping with it.
    fn mapped_on_their_own(&self, vma: &Vma, used: ArenaUse) -> ArenaUse {
        let mut used = ArenaUse { free: 0, largest_free: 0, ..used };
        if vma.kind != VmaKind::Malloc {
            let pages = |(addr, al): (u64, &Allocation)| {
                let first = addr.saturating_sub(CHUNK_HEADER).max(vma.start);
                (first - first % PAGE_SIZE, page_ceil(addr.saturating_add(al.size)).min(vma.end))
            };
            (used.usable, used.resident) = (0, 0);
            for (start, end) in self.heap().overlapping(vma.start, vma.end).map(pages) {
                used.usable += end - start;
                used.resident += self.residency().resident_bytes(start, end);
            }
        }
        used
    }

    /// The first block that malloc gave out in `[start, end)`, memory of an
    /// arena. What lies before it is the state of the arena, not free memory.
    /// `first_live` is the first live block, or `end`; a block freed since may
    /// have come before it. `None` when no block is known, when nothing comes
    /// before the first, or when tracing has not seen all that malloc did there.
    pub(crate) fn first_given_out(&self, start: u64, end: u64, first_live: u64) -> Option<u64> {
        let heap = self.heap();
        let first = heap.first_known_free(start, first_live).unwrap_or(first_live);
        let after_records = first < end && first >= start + CHUNK_HEADER;
        (after_records && heap.is_fresh(start, first - WORD)).then_some(first)
    }

    /// What `[start, end)` has besides the bytes of live blocks. In an arena of
    /// glibc's that tracing knows whole, it is what [`Model::arena_use`] says.
    /// Elsewhere, only blocks seen freed count as free, or nothing where blocks
    /// are left out, and another allocator's overhead as 0.
    ///
    /// Reads sums, so it takes as long for a range of any size. Of a range with
    /// very many mappings, it does not ask which are arenas.
    pub fn besides_blocks(&self, start: u64, end: u64) -> Besides {
        let heap = self.heap();
        let chunks = heap.in_glibc_chunks();
        let by_blocks = |from: u64, to: u64, arena: bool| {
            let s = heap.summary(from, to);
            let overhead = if chunks { s.taken.saturating_sub(s.allocated) } else { 0 };
            let all = s.allocated + overhead + s.known_free >= to - from;
            // Another allocator's memory is where its blocks are.
            let arena = arena || !chunks && s.allocated > 0;
            Besides { overhead, free: s.known_free, partly_unknown: arena && !all && !heap.is_fresh(from, to) }
        };
        if self.overlapping(start, end).nth(MANY_MAPPINGS).is_some() {
            return by_blocks(start, end, true);
        }
        let mut sum = Besides::default();
        let arenas = self.arenas();
        for v in self.overlapping(start, end).filter(|v| !v.perms.is_none()) {
            let (from, to) = (v.start.max(start), v.end.min(end));
            let arena = matches!(arenas.of(v), Some(ArenaId::Main | ArenaId::At(_)));
            let part = if arena && chunks && heap.is_fresh(from, to) {
                let first_live = heap.overlapping(v.start, v.end).next().map_or(v.end, |(addr, _)| addr);
                let records_end = self.first_given_out(v.start, v.end, first_live).unwrap_or(v.start);
                let records = records_end.min(to).saturating_sub(from);
                let s = heap.summary(from, to);
                let free = (to - from).saturating_sub(records + s.taken);
                Besides { overhead: (to - from - free).saturating_sub(s.allocated), free, partly_unknown: false }
            } else {
                by_blocks(from, to, arena)
            };
            sum.overhead += part.overhead;
            sum.free += part.free;
            sum.partly_unknown |= part.partly_unknown;
        }
        sum
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Body, Event, Source};
    use crate::heap::NO_STACK;
    use crate::vma::{Perms, classify};
    use crate::walk::{Chunk, ChunkState, HeapWalk};

    const HEAP: u64 = 0x5555_0000_0000;
    const MAPPED: u64 = 0x7f00_0000_0000;
    /// The cache of the first thread, which glibc puts first into the heap.
    const CACHE: u64 = 0x290;

    fn map(m: &mut Model, start: u64, len: u64, name: Option<&str>) {
        let perms = Perms::parse("rw-p").unwrap();
        let kind = classify(perms, 0, name);
        let name = name.map(Into::into);
        let vma = Vma { start, end: start + len, perms, offset: 0, dev: (0, 0), inode: 0, name, kind };
        m.apply(Event::new(1, Source::ProcPoll, Body::map(vma)));
    }

    /// A program traced from its start, with a brk heap of `len` bytes.
    fn program(len: u64) -> Model {
        let mut m = Model::default();
        m.apply(Event::new(1, Source::Agent, Body::HeapTraced { from_start: true }));
        map(&mut m, HEAP, len, Some("[heap]"));
        m
    }

    fn alloc(m: &mut Model, addr: u64, size: u64) {
        m.apply(Event::new(2, Source::Agent, Body::Alloc { addr, size, stack: 1 }));
    }

    fn free(m: &mut Model, addr: u64) {
        m.apply(Event::new(3, Source::Agent, Body::Free { addr, size: None, stack: NO_STACK }));
    }

    /// Cuts chunks for blocks of `sizes` from the start of the heap, after the
    /// thread's cache, as malloc does. Gives the blocks, and where the top
    /// chunk starts.
    fn cut(m: &mut Model, sizes: impl IntoIterator<Item = u64>) -> (Vec<u64>, u64) {
        let mut chunk = HEAP + CACHE;
        let mut blocks = Vec::new();
        for size in sizes {
            alloc(m, chunk + CHUNK_HEADER, size);
            blocks.push(chunk + CHUNK_HEADER);
            chunk += chunk_for(size);
        }
        (blocks, chunk)
    }

    fn used(m: &Model, addr: u64) -> ArenaUse {
        let vma = m.vma_at(addr).unwrap();
        m.arena_use(vma, m.arena_of(vma).unwrap(), m.heap().in_glibc_chunks())
    }

    fn besides(m: &Model, start: u64, end: u64) -> (u64, u64, bool) {
        let Besides { overhead, free, partly_unknown } = m.besides_blocks(start, end);
        (overhead, free, partly_unknown)
    }

    /// The sizes glibc documents: 8 bytes more than asked for, rounded up to
    /// 16, at least 32.
    #[test]
    fn the_chunk_of_a_block_follows_from_its_size() {
        for (size, chunk) in [(0, 32), (1, 32), (24, 32), (25, 48), (40, 48), (41, 64), (4000, 4016), (4008, 4016)] {
            assert_eq!(chunk_for(size), chunk, "{size} bytes");
            // A walk knows how much of a chunk can be used, and not what the
            // program asked for: the chunk is the same.
            assert_eq!(chunk_for(chunk - WORD), chunk);
        }
        assert_eq!(chunk_for(u64::MAX) % ALIGNMENT, 0, "no overflow");
        // Mapped on its own: whole pages, with 16 bytes before the block.
        assert_eq!(taken(MAPPED + 16, 200_000), 49 * PAGE_SIZE - 16);
        assert_eq!(taken(MAPPED + 16, 49 * PAGE_SIZE - 16), 49 * PAGE_SIZE - 16, "as a walk finds it");
        assert_eq!(taken(MAPPED + 32, 200_000), chunk_for(200_000), "inside an arena");
        assert_eq!(taken(MAPPED + 16, 24), 32, "too small to be mapped on its own");
        // Sizes that only a damaged recording can hold.
        for addr in [1, 16, MAPPED, MAPPED + 16] {
            for size in [u64::MAX - addr - 40, u64::MAX - addr - 1, u64::MAX - addr] {
                assert!(taken(addr, size) >= size, "{size:#x} bytes at {addr:#x}");
            }
        }
    }

    /// Sums of whole pages can miss 16 bytes a page. A cell within a page is
    /// exact.
    #[test]
    fn a_cell_is_full_when_it_has_no_room_for_a_chunk() {
        assert!(fills(1024, 1024) && fills(1040, 1024));
        assert!(!fills(1008, 1024), "16 bytes of a free chunk that goes on in the next cell");
        assert!(!fills(0, 16));
        assert!(fills(4096 - 16, 4096) && !fills(4096 - 32, 4096));
        assert!(fills(4 * 4096 - 64, 4 * 4096) && !fills(3 * 4096, 4 * 4096));
    }

    /// A program that only allocates has nothing free but the top of the heap,
    /// whatever the sizes of its blocks.
    #[test]
    fn what_malloc_adds_to_the_blocks_is_not_free() {
        for size in [0, 1, 24, 25, 100, 1000] {
            let mut m = program(0x21000);
            let (blocks, top) = cut(&mut m, [size; 100]);
            let u = used(&m, HEAP);
            // The top chunk's size word belongs to it, as each chunk's does.
            let left = HEAP + 0x21000 - (top + WORD);
            assert_eq!((u.blocks, u.live), (100, 100 * size), "blocks of {size} bytes");
            assert_eq!((u.free, u.largest_free), (left, left), "blocks of {size} bytes");
            assert_eq!(u.overhead(), 100 * (chunk_for(size) - size) + CACHE + WORD);
            // A freed block is free with all that malloc took for it.
            free(&mut m, blocks[50]);
            let u = used(&m, HEAP);
            assert_eq!(u.free, left + chunk_for(size), "one block of {size} bytes freed");
            assert_eq!(u.largest_free, left);
        }
    }

    /// Each step in which a heap grew can be a mapping of its own. A block that crosses
    /// from one into the next counts once, and its bytes add up.
    #[test]
    fn a_block_that_lies_in_two_mappings_counts_once() {
        let mut m = program(0x21000);
        map(&mut m, HEAP + 0x21000, 0x21000, Some("[heap]"));
        let (_, top) = cut(&mut m, [100; 3]);
        alloc(&mut m, top + 16, 0x22000);
        let parts = [used(&m, HEAP), used(&m, HEAP + 0x21000)];
        assert_eq!(parts.map(|part| part.blocks), [4, 0]);
        assert_eq!(parts.iter().map(|part| part.live).sum::<u64>(), 300 + 0x22000);
        let left = HEAP + 0x42000 - (top + chunk_for(0x22000) + WORD);
        assert_eq!(parts.map(|part| part.free), [0, left]);
    }

    /// In a program that ran before, a page can have blocks that nobody saw. It is not
    /// called free, nor full, until a walk has read it or blocks fill it.
    #[test]
    fn what_may_hold_older_blocks_is_unknown() {
        let mut m = Model::default();
        map(&mut m, HEAP, 0x21000, Some("[heap]"));
        m.apply(Event::new(1, Source::Agent, Body::HeapTraced { from_start: false }));
        let (block, page) = (HEAP + 0x1010, HEAP + 0x1000);
        alloc(&mut m, block, 100);
        assert_eq!(besides(&m, page, page + PAGE_SIZE), (12, 0, true));
        assert_eq!(besides(&m, page + 0x20, page + 0x40), (0, 0, false), "all of it is in the block");
        free(&mut m, block);
        assert_eq!(besides(&m, page, page + PAGE_SIZE), (0, 100, true), "the block seen freed");
        // Memory that malloc gets while it is traced is known whole.
        let more = Vma { start: HEAP + 0x21000, end: HEAP + 0x42000, ..m.vma_at(HEAP).unwrap().clone() };
        m.apply(Event::new(2, Source::Agent, Body::map(more)));
        alloc(&mut m, HEAP + 0x22010, 100);
        let Besides { free, partly_unknown, .. } = m.besides_blocks(HEAP + 0x22000, HEAP + 0x23000);
        assert!(free > PAGE_SIZE - 200 && !partly_unknown, "{free}");
        assert!(m.besides_blocks(HEAP, HEAP + 0x42000).partly_unknown);
    }

    /// When the rest of a free chunk is too small to be a chunk, malloc gives
    /// it out with the block: 16 bytes that the size asked for does not tell.
    #[test]
    fn a_gap_too_small_to_be_a_chunk_belongs_to_the_block_before_it() {
        let mut m = program(0x21000);
        let (first, second) = (HEAP + 0x2a0, HEAP + 0x2a0 + 64);
        alloc(&mut m, first, 40);
        alloc(&mut m, second, 40);
        let top = HEAP + 0x21000 - (second + 48 - WORD);
        let u = used(&m, HEAP);
        assert_eq!((u.free, u.largest_free), (top, top), "a chunk of 48 bytes, and 16 that are no chunk");
        // 32 bytes are one.
        let mut m = program(0x21000);
        alloc(&mut m, first, 24);
        alloc(&mut m, second, 40);
        assert_eq!(used(&m, HEAP).free, top + 32);
    }

    /// What lies before the first block is malloc's own, as long as tracing has
    /// seen everything: also when the first blocks are freed, or all of them.
    #[test]
    fn mallocs_own_records_at_the_start_of_an_arena_are_not_free() {
        let mut m = program(0x21000);
        let (blocks, _) = cut(&mut m, [100; 3]);
        for (freed, &block) in (1..).zip(&blocks) {
            free(&mut m, block);
            assert_eq!(used(&m, HEAP).overhead(), (3 - freed) * 12 + CACHE + WORD, "{freed} of 3 freed");
        }
        // Attached: what came before the first block seen may be blocks.
        let mut m = Model::default();
        map(&mut m, HEAP, 0x21000, Some("[heap]"));
        m.apply(Event::new(1, Source::Agent, Body::HeapTraced { from_start: false }));
        alloc(&mut m, HEAP + 0x1010, 24);
        assert_eq!(used(&m, HEAP).overhead(), 8);
        // Nothing allocated yet: all of it is free.
        assert_eq!(used(&program(0x21000), HEAP).free, 0x21000);
    }

    /// A brk heap as malloc leaves it after a while: chunks in use and free
    /// ones in any order, some in use with 16 bytes more than their block needs.
    /// Gives the program, and where each chunk starts, its size, and whether it
    /// is free. Where a free chunk follows those 16 bytes, nothing tells that
    /// they are not part of it: there they are.
    fn used_for_a_while(len: u64) -> (Model, Vec<(u64, u64, bool)>) {
        let mut rng = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = |n: u64| {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng % n
        };
        let mut m = program(len);
        let (mut chunks, mut freed) = (Vec::new(), Vec::new());
        let mut at = HEAP + CACHE;
        while at + 0x8000 < HEAP + len {
            // Runs of chunks in use fill pages, between runs with free ones.
            let mostly = next(3) == 0;
            for _ in 0..next(120) {
                let size = if next(20) == 0 { next(9000) } else { next(300) };
                // Two free chunks side by side would be one.
                let free = !mostly && next(4) == 0 && !chunks.last().is_some_and(|c: &(u64, u64, u64, bool)| c.3);
                alloc(&mut m, at + CHUNK_HEADER, size);
                if free {
                    freed.push(at + CHUNK_HEADER);
                }
                let more = if !free && next(30) == 0 { ALIGNMENT } else { 0 };
                chunks.push((at, chunk_for(size), more, free));
                at += chunk_for(size) + more;
            }
        }
        chunks.push((at, HEAP + len - at, 0, true));
        // The 16 bytes go to the free chunk after them, or to their own.
        let more_before = [0].into_iter().chain(chunks.iter().map(|c| c.2)).collect::<Vec<_>>();
        let free_after = chunks.iter().skip(1).map(|c| c.3).chain([false]).collect::<Vec<_>>();
        let chunks: Vec<(u64, u64, bool)> = (chunks.iter().zip(more_before).zip(free_after))
            .map(|((&(at, size, more, free), before), free_next)| match free {
                true => (at - before, size + before, true),
                false => (at, size + if free_next { 0 } else { more }, false),
            })
            .collect();
        freed.into_iter().for_each(|block| free(&mut m, block));
        (m, chunks)
    }

    /// At every size of a cell, what malloc takes of it is what its chunks in
    /// use cover, and a cell without free memory counts as taken whole.
    #[test]
    fn cells_count_what_the_chunks_in_use_cover() {
        let len = 0x20_0000;
        let (m, chunks) = used_for_a_while(len);
        assert!(m.heap().in_glibc_chunks());
        // From a chunk's size word on, as the bytes of its block are.
        let first = chunks[0].0 + CHUNK_HEADER;
        let free_of = |start: u64, end: u64| -> u64 {
            let part = |&(at, size, _): &(u64, u64, bool)| {
                (at + size + CHUNK_HEADER).min(end).saturating_sub((at + CHUNK_HEADER).max(start))
            };
            chunks.iter().filter(|c| c.2).map(part).sum()
        };
        let (mut full, mut others) = ([0; 2], 0);
        for cell in [16, 64, 256, 1024, PAGE_SIZE, 4 * PAGE_SIZE, 16 * PAGE_SIZE, 64 * PAGE_SIZE] {
            let from = first.next_multiple_of(cell.max(PAGE_SIZE));
            for start in (from..HEAP + len - cell).step_by(cell as usize).take(3000) {
                let end = start + cell;
                let (free, s) = (free_of(start, end), m.heap().summary(start, end));
                assert_eq!(besides(&m, start, end), (s.taken - s.allocated, cell - s.taken, false));
                if cell < PAGE_SIZE {
                    assert_eq!(s.taken, cell - free, "{cell} bytes at {start:#x}");
                    continue;
                }
                // At the edges of a page, the sums do not know of 16 bytes that
                // belong to a block whose neighbour is in another page.
                let edges = 2 * ALIGNMENT * cell / PAGE_SIZE;
                assert!((cell - free).abs_diff(s.taken) <= edges, "{cell} bytes at {start:#x}: {free} free, {s:?}");
                match free {
                    0 => full[usize::from(fills(s.taken, cell))] += 1,
                    _ if free >= 2 * edges => {
                        assert!(!fills(s.taken, cell), "{cell} bytes at {start:#x}: {free} free");
                        others += 1;
                    }
                    _ => {}
                }
            }
        }
        let [missed, full] = full;
        assert!(full > 100 * missed && others > 200, "{full} cells full, {missed} not, {others} with free memory");
        // The start of the heap is malloc's own, up to the first block.
        assert_eq!(besides(&m, HEAP, first), (first - HEAP, 0, false));
        let (overhead, free, _) = besides(&m, HEAP, HEAP + PAGE_SIZE);
        assert!(free.abs_diff(free_of(HEAP, HEAP + PAGE_SIZE)) <= 2 * ALIGNMENT, "{free} bytes free in the first page");
        assert_eq!(overhead + free + m.heap().allocated_in(HEAP, HEAP + PAGE_SIZE), PAGE_SIZE);
        // Over all of the heap.
        let free: Vec<u64> = chunks.iter().filter(|c| c.2).map(|c| c.1).collect();
        let u = used(&m, HEAP);
        // The top chunk's last word would be the size of a chunk after it.
        let (top, others) = free.split_last().unwrap();
        assert_eq!(u.free, free.iter().sum::<u64>() - WORD);
        assert_eq!(u.largest_free, others.iter().copied().max().max(Some(top - WORD)).unwrap());
    }

    /// The figures are those of a walk of malloc's records.
    #[test]
    fn a_walked_heap_has_free_what_the_walk_found_free() {
        let states = [
            (CACHE, ChunkState::TcacheStruct { tid: 1 }),
            (0x30, ChunkState::InUse),
            (0x50, ChunkState::Binned),
            (0x410, ChunkState::InUse),
            (0x20, ChunkState::Tcache { tid: 1 }),
            (0x40, ChunkState::InUse),
            (0x1000, ChunkState::Top),
        ];
        let mut at = HEAP;
        let mut chunks = Vec::new();
        for (size, state) in states {
            chunks.push(Chunk { addr: at, size, state });
            at += size;
        }
        let mut m = Model::default();
        map(&mut m, HEAP, at - HEAP, Some("[heap]"));
        m.apply(Event::new(1, Source::Agent, Body::HeapTraced { from_start: false }));
        let walk = HeapWalk { regions: vec![(HEAP, at)], chunks, ..HeapWalk::default() };
        m.apply(Event::new(5, Source::Walker, Body::HeapWalk(walk.into())));
        let u = used(&m, HEAP);
        // The last chunk ends the mapping, so the top has no size word of
        // another chunk after it.
        assert_eq!((u.free + WORD, u.largest_free + WORD), (0x50 + 0x20 + 0x1000, 0x1000));
    }

    /// A block mapped on its own does not fill its last page, and one that is
    /// aligned leaves more than that. None of it can be given out again.
    #[test]
    fn a_block_mapped_on_its_own_leaves_nothing_free() {
        let mut m = program(0x21000);
        map(&mut m, MAPPED, 0x31000, None);
        alloc(&mut m, MAPPED + 16, 200_000);
        let u = used(&m, MAPPED);
        assert_eq!((u.usable, u.live, u.free, u.overhead()), (0x31000, 200_000, 0, 0x31000 - 200_000));
        // Another one, aligned, which the kernel shows as one mapping with
        // memory that the program mapped itself: only the block's pages count.
        let next = MAPPED + 0x100_0000;
        map(&mut m, next, 0x41000 + 0x100_0000, None);
        alloc(&mut m, next + 0x40, 0x4_0000);
        let u = used(&m, next);
        assert_eq!((u.usable, u.live, u.free), (0x41000, 0x4_0000, 0));
        // Two blocks side by side are one mapping too.
        alloc(&mut m, next + 0x41000 + 16, 0x2_0000);
        let u = used(&m, next);
        assert_eq!((u.usable, u.live, u.free), (0x41000 + 0x21000, 0x6_0000, 0));
        // Blocks that share pages are cut from one stretch, which the main
        // arena takes when the brk heap cannot grow.
        let region = MAPPED + 0x400_0000;
        map(&mut m, region, 0x10_0000, None);
        alloc(&mut m, region + 0x10, 24);
        alloc(&mut m, region + 0x30, 24);
        assert_eq!(used(&m, region).free, 0x10_0000 - 0x48);
    }

    /// Another allocator keeps blocks of one size side by side. What it takes
    /// for them is not known: they take what the program asked for.
    #[test]
    fn blocks_closer_together_than_chunks_are_not_glibcs() {
        let mut m = Model::default();
        m.apply(Event::new(1, Source::Ebpf, Body::HeapTraced { from_start: true }));
        map(&mut m, MAPPED, 0x1_0000, None);
        // One page of blocks of 24 bytes in places of 32, where a chunk fits
        // too, then blocks of 64 bytes side by side.
        for i in 0..128 {
            alloc(&mut m, MAPPED + 32 * i, 24);
        }
        assert!(m.heap().in_glibc_chunks());
        for i in 0..300 {
            alloc(&mut m, MAPPED + 0x2000 + 64 * i, 64);
        }
        assert!(!m.heap().in_glibc_chunks());
        let u = used(&m, MAPPED);
        assert_eq!((u.live, u.free, u.overhead()), (128 * 24 + 300 * 64, 0x1_0000 - u.live, 0));
        assert_eq!(u.largest_free, 0x1_0000 - 0x2000 - 300 * 64);
        free(&mut m, MAPPED + 0x2000);
        assert_eq!(besides(&m, MAPPED + 0x2000, MAPPED + 0x3000), (0, 64, false), "the block seen freed");
    }

    /// Another allocator is told by any part of its heap: also where most
    /// pages hold blocks that glibc could have put there, and after the
    /// program has freed most of a large heap.
    #[test]
    fn another_allocators_heap_is_told_by_any_part_of_it() {
        let traced = || {
            let mut m = Model::default();
            m.apply(Event::new(1, Source::Ebpf, Body::HeapTraced { from_start: true }));
            map(&mut m, MAPPED, 0x4000_0000, None);
            m
        };
        let mut m = traced();
        for page in 0..256 {
            let (size, place) = if page % 10 == 5 { (64, 64) } else { (24, 32) };
            for at in (0..PAGE_SIZE).step_by(place) {
                alloc(&mut m, MAPPED + page * PAGE_SIZE + at, size);
            }
        }
        assert!(!m.heap().in_glibc_chunks(), "one page in ten holds blocks side by side");

        let mut m = traced();
        let far_apart = |i: u64| MAPPED + i * 0x8_0000;
        for i in 0..2000 {
            (0..10).for_each(|n| alloc(&mut m, far_apart(i) + 64 * n, 64));
        }
        for i in 0..1990 {
            (0..10).for_each(|n| free(&mut m, far_apart(i) + 64 * n));
        }
        assert!(!m.heap().in_glibc_chunks(), "after the program freed all but the last blocks");
    }

    /// A few blocks too close to each other, left by frees that were lost, do
    /// not make the heap another allocator's.
    #[test]
    fn a_few_blocks_out_of_place_change_nothing() {
        let mut m = program(0x100_0000);
        let (blocks, _) = cut(&mut m, [24; 20_000]);
        assert!(m.heap().in_glibc_chunks());
        for &block in blocks.iter().step_by(200) {
            free(&mut m, block);
            alloc(&mut m, block, 8);
            alloc(&mut m, block + 16, 8);
        }
        assert!(m.heap().in_glibc_chunks());
    }
}
