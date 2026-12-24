//! Summarizing the address range behind each grid cell.

use crate::heap::HeapSummary;
use crate::layout::Geometry;
use crate::model::Model;
use crate::pages::PageCounts;
use crate::vma::Vma;

/// Cells of this size or smaller name the block that holds them
/// ([`CellSummary::block`]), so that the map can outline each block. At 16
/// bytes, the granule glibc aligns blocks to, a cell holds bytes of at most
/// one glibc block, and the cell before a block holds its chunk header. In
/// larger cells, several small blocks share a cell, and the outline of the
/// one with the most bytes would cut across the others.
pub const BLOCK_EDGE_MAX_BYTES: u64 = 16;

/// What the grid needs to draw one cell.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CellSummary {
    /// Bytes of the cell covered by mappings, `0..=bytes_per_cell`.
    pub mapped: u64,
    /// The bytes of those that the program can use. The others are mapped
    /// without access: a guard page, or address space kept for later. An arena
    /// of glibc's keeps 64 MiB for the megabytes it uses, so memory without
    /// access decides on `dominant` and `owner` only in a cell that holds
    /// nothing else.
    pub usable: u64,
    /// Class covering the most bytes, as returned by the classifier.
    pub dominant: Option<u64>,
    /// Number of distinct mappings touching the cell.
    pub mappings: u32,
    /// Start address of the mapping covering the most bytes of the cell. Two
    /// neighbouring cells with different owners belong to different
    /// mappings, which is where the grid draws a contour.
    pub owner: Option<u64>,
    /// In cells of [`BLOCK_EDGE_MAX_BYTES`] or less: the start of the live
    /// block holding the most bytes of the cell, or of the pool's block
    /// inside it. Where it changes from one cell to the next, a block ends
    /// or begins.
    pub block: Option<u64>,
    /// Residency of the cell's pages (only pages inside mappings can have
    /// any state, because unmapping forgets residency).
    pub pages: PageCounts,
    /// The allocator's view of the cell, while allocations are traced.
    pub heap: HeapSummary,
    /// The cell belongs to the allocator: the brk heap, an arena, a mapping
    /// the allocator made, or memory holding traced blocks (see
    /// [`Model::arena_of`]).
    pub heap_like: bool,
    /// Part of a heap that may be in use, for all that is known: it has no known
    /// block and nothing known to be free. It is from before allocation tracing
    /// started, or some blocks are left out.
    pub unknown: bool,
    /// When a page of the cell was last found written, while write heat
    /// was collected.
    pub written: Option<u64>,
    /// When a page of the cell was last found read or written, while
    /// access heat was collected.
    pub accessed: Option<u64>,
    /// Whether the latest round of access heat could tell about a page of
    /// the cell.
    pub access_tracked: bool,
    /// The cell's pages in RAM by how widely they are shared, from the
    /// latest sharing scans.
    pub sharing: crate::pages::SharingCounts,
}

impl CellSummary {
    /// Mapped fraction in `[0, 1]`.
    pub fn fill(&self, bytes_per_cell: u64) -> f64 {
        self.mapped as f64 / bytes_per_cell as f64
    }

    /// Number of mapped pages in the cell.
    pub fn mapped_pages(&self) -> u64 {
        self.mapped.div_ceil(crate::pages::PAGE_SIZE)
    }
}

/// Fills `out` with one summary per cell of the row starting at `base`.
///
/// `class_of` assigns each mapping to a color class (its kind, its
/// permissions, its backing file, ...). When several mappings share a cell
/// at coarse zoom, the class covering the most bytes wins, but one that the
/// program can use always wins over one without access. `allocator`
/// tells whether a mapping is allocator memory ([`Model::arena_of`]):
/// finding out can mean looking for a block in a whole mapping, so a
/// caller drawing many rows answers it once per mapping.
///
/// Cost is O(cells + mappings in the row), independent of mapping sizes.
pub fn summarize_row(
    model: &Model,
    base: u64,
    geom: Geometry,
    class_of: impl Fn(&Vma) -> u64,
    allocator: impl Fn(&Vma) -> bool,
    out: &mut Vec<CellSummary>,
) {
    out.clear();
    let b = geom.bytes_per_cell;
    let row_end = base.saturating_add(geom.row_bytes());
    let vmas: Vec<&Vma> = model.overlapping(base, row_end).collect();
    let heap = model.heap();
    let traced = heap.since_ns.is_some();
    // Which mappings of the row are allocator memory that can hold blocks,
    // once per mapping rather than once per cell. The inaccessible rest of
    // an arena holds none: it is reserved address space, not free memory.
    let allocator: Vec<bool> = vmas.iter().map(|v| traced && !v.perms.is_none() && allocator(v)).collect();
    let mut first = 0;
    // Bytes that the program can use, then those without access: compared in
    // this order, the second decide only where there are none of the first.
    type Bytes = (u64, u64);
    let mut tally: Vec<(u64, Bytes)> = Vec::new();
    for c in 0..geom.cells_per_row() {
        let cs = base + c * b;
        let ce = cs.saturating_add(b);
        tally.clear();
        let mut summary = CellSummary::default();
        let mut owner_bytes: Bytes = (0, 0);
        let mut owner_index = 0;
        for (i, v) in vmas.iter().enumerate().skip(first) {
            if v.start >= ce {
                break;
            }
            let overlap = v.end.min(ce).saturating_sub(v.start.max(cs));
            if overlap == 0 {
                continue;
            }
            let bytes: Bytes = if v.perms.is_none() { (0, overlap) } else { (overlap, 0) };
            summary.mapped += overlap;
            summary.usable += bytes.0;
            summary.mappings += 1;
            if bytes > owner_bytes {
                owner_bytes = bytes;
                summary.owner = Some(v.start);
                owner_index = i;
            }
            let class = class_of(v);
            match tally.iter_mut().find(|(k, _)| *k == class) {
                Some((_, sum)) => *sum = (sum.0 + bytes.0, sum.1 + bytes.1),
                None => tally.push((class, bytes)),
            }
        }
        // Mappings that end inside this cell cannot reach the next one.
        while first < vmas.len() && vmas[first].end <= ce {
            first += 1;
        }
        let mut best: Option<(u64, Bytes)> = None;
        for &(k, bytes) in &tally {
            if best.is_none_or(|(_, top)| bytes > top) {
                best = Some((k, bytes));
            }
        }
        summary.dominant = best.map(|(k, _)| k);
        if summary.mapped > 0 {
            summary.pages = model.residency().counts(cs, ce);
            summary.written = model.residency().last_written(cs, ce);
            summary.accessed = model.residency().last_accessed(cs, ce);
            summary.access_tracked = model.residency().access_tracked(cs, ce) > 0;
            summary.sharing = model.residency().sharing(cs, ce);
            if traced {
                summary.heap = heap.summary(cs, ce);
                let owner = vmas[owner_index];
                let allocator = allocator[owner_index];
                summary.heap_like = allocator || summary.heap.allocated > 0;
                summary.unknown = allocator
                    && summary.heap.allocated == 0
                    && summary.heap.known_free == 0
                    && !heap.is_fresh(cs.max(owner.start), ce.min(owner.end));
                if b <= BLOCK_EDGE_MAX_BYTES {
                    summary.block = block_in(heap, cs, ce);
                }
            }
        }
        out.push(summary);
    }
}

/// The block with the most bytes in `[start, end)`: a block of one of the
/// program's pools before the heap block that holds the pool, and before a
/// block of another pool that it was cut from. A block of 0 bytes (malloc(0))
/// counts as one byte, as the cell's summary counts it.
fn block_in(heap: &crate::heap::Heap, start: u64, end: u64) -> Option<u64> {
    let inside = |a: u64, size: u64| (a + size.max(1)).min(end).saturating_sub(a.max(start));
    let pooled = heap.pool_shares_in(start, end).into_iter().max_by_key(|(.., bytes)| *bytes).map(|(a, ..)| a);
    pooled.or_else(|| heap.overlapping(start, end).max_by_key(|(a, al)| inside(*a, al.size)).map(|(a, _)| a))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Body, Event, Source};
    use crate::vma::{Perms, VmaKind, classify};

    fn add(model: &mut Model, start: u64, end: u64, perms: &str) {
        let perms = Perms::parse(perms).unwrap();
        let vma =
            Vma { start, end, perms, offset: 0, dev: (0, 0), inode: 0, name: None, kind: classify(perms, 0, None) };
        model.apply(Event::new(0, Source::ProcPoll, Body::map(vma)));
    }

    #[test]
    fn coarse_cells_report_fill_and_dominant_class() {
        let mut m = Model::default();
        add(&mut m, 0x0000, 0x3000, "rw-p"); // 12 KiB anon
        add(&mut m, 0x3000, 0x4000, "---p"); // 4 KiB guard
        add(&mut m, 0x9000, 0xa000, "---p");
        let mut out = Vec::new();
        // Cells of 16 KiB, 4 per row.
        summarize_row(&m, 0, Geometry::new(0x4000, 4), |v| v.kind as u64, |v| m.arena_of(v).is_some(), &mut out);
        assert_eq!(out.len(), 4);
        assert_eq!(out[0].mapped, 0x4000);
        assert_eq!(out[0].mappings, 2);
        assert_eq!(out[0].dominant, Some(VmaKind::Anon as u64));
        assert_eq!(out[1].mapped, 0x0);
        assert_eq!(out[1].dominant, None);
        assert_eq!(out[2].mapped, 0x1000);
        assert_eq!(out[2].dominant, Some(VmaKind::Guard as u64));
        assert!((out[2].fill(0x4000) - 0.25).abs() < 1e-9);
        // The anonymous mapping owns the first cell (12 of its 16 KiB).
        assert_eq!(out[0].owner, Some(0x0000));
        assert_eq!(out[2].owner, Some(0x9000));
    }

    /// Memory without a block may be in use once memlive leaves out small blocks, also
    /// where a large one was freed.
    #[test]
    fn heap_cells_without_a_block_are_unknown_where_small_blocks_are_left_out() {
        let mut m = Model::default();
        let agent = |ts, body| Event::new(ts, Source::Ebpf, body);
        m.apply(agent(1, Body::HeapTraced { from_start: true }));
        add(&mut m, 0x10_0000, 0x10_4000, "rw-p");
        m.apply(agent(2, Body::Alloc { addr: 0x10_0010, size: 0x800, stack: 0 }));
        m.apply(agent(2, Body::Alloc { addr: 0x10_2010, size: 0x800, stack: 0 }));
        m.apply(agent(3, Body::Free { addr: 0x10_2010, size: None, stack: 0 }));
        let unknown = |m: &Model| {
            let mut out = Vec::new();
            summarize_row(m, 0x10_0000, Geometry::new(0x1000, 4), |v| v.kind as u64, |_| true, &mut out);
            out.iter().map(|cell| (cell.unknown, cell.heap.known_free)).collect::<Vec<_>>()
        };
        assert_eq!(unknown(&m), [(false, 0), (false, 0), (false, 0x800), (false, 0)]);
        m.apply(agent(4, Body::SmallBlocksLeftOut { min_size: 1024 }));
        assert_eq!(unknown(&m), [(false, 0), (true, 0), (true, 0), (true, 0)]);
    }

    /// An arena in use for 132 KiB of its 64 MiB: whatever the size of the
    /// cells, the reservation hides none of it.
    #[test]
    fn memory_in_use_wins_over_a_reservation_of_any_size() {
        let mut m = Model::default();
        let arena = 0x7f00_0000_0000u64;
        add(&mut m, arena, arena + 0x21000, "rw-p");
        add(&mut m, arena + 0x21000, arena + 0x400_0000, "---p");
        m.apply(Event::new(1, Source::Ebpf, Body::HeapTraced { from_start: true }));
        for bytes in [0x10_0000, 0x400_0000] {
            let mut out = Vec::new();
            let geom = Geometry::new(bytes, 4);
            summarize_row(&m, arena, geom, |v| v.kind as u64, |v| m.arena_of(v).is_some(), &mut out);
            let cell = out[0];
            assert_eq!((cell.mapped, cell.usable), (bytes, 0x21000));
            assert_eq!((cell.dominant, cell.owner), (Some(VmaKind::Anon as u64), Some(arena)), "{bytes:#x} a cell");
            assert!(cell.heap_like, "the arena decides on that too");
            if bytes < 0x400_0000 {
                let rest = out[1];
                assert_eq!((rest.mapped, rest.usable), (bytes, 0));
                assert_eq!((rest.dominant, rest.owner), (Some(VmaKind::Guard as u64), Some(arena + 0x21000)));
                assert!(!rest.heap_like, "the rest holds no block");
            }
        }
    }

    #[test]
    fn cells_of_16_bytes_or_less_name_the_block_that_holds_them() {
        let mut m = Model::default();
        add(&mut m, 0x10000, 0x11000, "rw-p");
        // Two blocks where glibc puts them: 16 bytes into a chunk of 32
        // bytes, and into the chunk that follows it.
        m.apply(Event::new(1, Source::Ebpf, Body::HeapTraced { from_start: true }));
        m.apply(Event::new(2, Source::Ebpf, Body::Alloc { addr: 0x10010, size: 24, stack: 1 }));
        m.apply(Event::new(3, Source::Ebpf, Body::Alloc { addr: 0x10030, size: 40, stack: 2 }));
        let mut out = Vec::new();
        let row = |geom, out: &mut Vec<CellSummary>| {
            summarize_row(&m, 0x10000, geom, |v| v.kind as u64, |v| m.arena_of(v).is_some(), out)
        };
        row(Geometry::new(16, 8), &mut out);
        let blocks: Vec<Option<u64>> = out.iter().map(|c| c.block).collect();
        // The first chunk's header; the 24-byte block, whose last 8 bytes
        // share a cell with the second chunk's size; the 40-byte block.
        let (a, b) = (Some(0x10010), Some(0x10030));
        assert_eq!(blocks, [None, a, a, b, b, b, None, None]);
        // Cells of 32 bytes can hold parts of two blocks: none is named.
        row(Geometry::new(32, 4), &mut out);
        assert!(out.iter().all(|c| c.block.is_none()));
    }

    #[test]
    fn a_mapping_spanning_many_cells_fills_each() {
        let mut m = Model::default();
        add(&mut m, 0x1000, 0x7000, "r-xp");
        let mut out = Vec::new();
        summarize_row(&m, 0, Geometry::new(0x1000, 8), |v| v.kind as u64, |v| m.arena_of(v).is_some(), &mut out);
        let mapped: Vec<u64> = out.iter().map(|c| c.mapped).collect();
        assert_eq!(mapped, vec![0, 0x1000, 0x1000, 0x1000, 0x1000, 0x1000, 0x1000, 0]);
    }
}
