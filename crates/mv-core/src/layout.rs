//! Mapping addresses to grid lines.
//!
//! The grid shows `cells_per_row` cells of `bytes_per_cell` bytes on each
//! line. Both are powers of two, so every row starts at an address that is a
//! multiple of the row size and any cell's address can be read exactly as
//! `row base + column × bytes_per_cell`.
//!
//! The 47-bit user address space is mostly empty, so runs of rows that
//! contain no mapping are folded into a single "gap" line. The layout is
//! virtual: it stores one segment per run of rows (or per gap) rather than
//! one entry per line, because a single large reservation can span millions
//! of rows at fine granularity.

/// Smallest and largest granularity the grid offers. Below a page there is
/// nothing to show until the allocator layer exists.
pub const MIN_BYTES_PER_CELL: u64 = 4096;
pub const MAX_BYTES_PER_CELL: u64 = 1 << 36;

/// A run of at most this many empty rows between two mappings is drawn as
/// empty rows instead of a gap line, because a gap line would not save space
/// and the empty rows show the true distance.
pub const MAX_UNFOLDED_GAP_ROWS: u64 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry {
    pub bytes_per_cell: u64,
    pub cells_per_row: u64,
}

impl Geometry {
    /// # Panics
    /// If either value is not a power of two.
    pub fn new(bytes_per_cell: u64, cells_per_row: u64) -> Geometry {
        assert!(bytes_per_cell.is_power_of_two(), "bytes_per_cell must be a power of two");
        assert!(cells_per_row.is_power_of_two(), "cells_per_row must be a power of two");
        Geometry { bytes_per_cell, cells_per_row }
    }

    pub fn row_bytes(&self) -> u64 {
        self.bytes_per_cell.saturating_mul(self.cells_per_row)
    }

    pub fn row_base(&self, addr: u64) -> u64 {
        addr - addr % self.row_bytes()
    }

    pub fn column_of(&self, addr: u64) -> u64 {
        (addr % self.row_bytes()) / self.bytes_per_cell
    }

    pub fn cell_base(&self, addr: u64) -> u64 {
        addr - addr % self.bytes_per_cell
    }
}

/// Largest power of two not above `available`, at least 1.
pub fn cells_per_row_for(available: u64) -> u64 {
    if available <= 1 { 1 } else { 1u64 << (63 - available.leading_zeros()) }
}

/// One line of the grid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Line {
    Row { base: u64 },
    Gap { start: u64, end: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Segment {
    Rows { first_row: u64, count: u64 },
    Gap { start: u64, end: u64 },
}

#[derive(Clone, Debug)]
pub struct Layout {
    geom: Geometry,
    segments: Vec<Segment>,
    /// Index of the first line of each segment.
    line_starts: Vec<u64>,
    /// Address where each segment begins.
    addr_starts: Vec<u64>,
    total_lines: u64,
}

impl Layout {
    /// Builds the layout for mapped ranges `[start, end)` given in ascending,
    /// non-overlapping order.
    pub fn build(ranges: impl IntoIterator<Item = (u64, u64)>, geom: Geometry) -> Layout {
        let rb = geom.row_bytes();
        // Inclusive (first_row, last_row) spans of rows containing mappings.
        let mut spans: Vec<(u64, u64)> = Vec::new();
        for (start, end) in ranges {
            if start >= end {
                continue;
            }
            let (first, last) = (start / rb, (end - 1) / rb);
            match spans.last_mut() {
                Some(span) if first <= span.1.saturating_add(1 + MAX_UNFOLDED_GAP_ROWS) => {
                    span.1 = span.1.max(last);
                }
                _ => spans.push((first, last)),
            }
        }
        let mut layout = Layout {
            geom,
            segments: Vec::with_capacity(spans.len() * 2),
            line_starts: Vec::with_capacity(spans.len() * 2),
            addr_starts: Vec::with_capacity(spans.len() * 2),
            total_lines: 0,
        };
        for (i, &(first, last)) in spans.iter().enumerate() {
            if i > 0 {
                let start = (spans[i - 1].1 + 1) * rb;
                layout.push(Segment::Gap { start, end: first * rb }, 1, start);
            }
            layout.push(Segment::Rows { first_row: first, count: last - first + 1 }, last - first + 1, first * rb);
        }
        layout
    }

    fn push(&mut self, seg: Segment, lines: u64, addr: u64) {
        self.segments.push(seg);
        self.line_starts.push(self.total_lines);
        self.addr_starts.push(addr);
        self.total_lines += lines;
    }

    pub fn geometry(&self) -> Geometry {
        self.geom
    }

    pub fn total_lines(&self) -> u64 {
        self.total_lines
    }

    pub fn is_empty(&self) -> bool {
        self.total_lines == 0
    }

    pub fn line(&self, index: u64) -> Option<Line> {
        if index >= self.total_lines {
            return None;
        }
        let seg_idx = self.line_starts.partition_point(|&s| s <= index) - 1;
        Some(match self.segments[seg_idx] {
            Segment::Rows { first_row, .. } => {
                Line::Row { base: (first_row + index - self.line_starts[seg_idx]) * self.geom.row_bytes() }
            }
            Segment::Gap { start, end } => Line::Gap { start, end },
        })
    }

    /// Line of the row that contains `addr`, or `None` if `addr` lies in a
    /// folded gap or outside every segment.
    pub fn line_of_addr(&self, addr: u64) -> Option<u64> {
        let idx = self.addr_starts.partition_point(|&a| a <= addr).checked_sub(1)?;
        match self.segments[idx] {
            Segment::Rows { first_row, count } => {
                let row = addr / self.geom.row_bytes();
                (row < first_row + count).then(|| self.line_starts[idx] + row - first_row)
            }
            Segment::Gap { .. } => None,
        }
    }

    /// Like [`line_of_addr`](Self::line_of_addr), but an address in a gap or
    /// outside the layout snaps to the nearest row line (the following one
    /// when inside a gap). Returns `None` only for an empty layout.
    pub fn nearest_row_line(&self, addr: u64) -> Option<u64> {
        if self.is_empty() {
            return None;
        }
        if let Some(line) = self.line_of_addr(addr) {
            return Some(line);
        }
        let idx = self.addr_starts.partition_point(|&a| a <= addr);
        if idx == 0 {
            return Some(0);
        }
        match self.segments.get(idx - 1) {
            Some(Segment::Gap { .. }) => Some(self.line_starts[idx]),
            // Past the end of the last row segment.
            _ => Some(self.total_lines - 1),
        }
    }
}

/// Smallest power-of-two granularity in `[min, max]` whose layout fits in
/// `max_lines`, used for the "fit everything on screen" overview.
pub fn fit_bytes_per_cell(ranges: &[(u64, u64)], cells_per_row: u64, max_lines: u64, min: u64, max: u64) -> u64 {
    let mut b = min;
    while b < max {
        let layout = Layout::build(ranges.iter().copied(), Geometry::new(b, cells_per_row));
        if layout.total_lines() <= max_lines {
            return b;
        }
        b *= 2;
    }
    max
}

#[cfg(test)]
mod tests {
    use super::*;

    const K4: u64 = 4096;

    fn geom() -> Geometry {
        // 16 cells of 4 KiB: 64 KiB (0x10000) per row.
        Geometry::new(K4, 16)
    }

    #[test]
    fn rows_are_address_aligned_and_gaps_fold() {
        let ranges = [(0x10000, 0x30000), (0x7f00_0000_0000, 0x7f00_0001_0000)];
        let l = Layout::build(ranges, geom());
        assert_eq!(l.total_lines(), 4);
        assert_eq!(l.line(0), Some(Line::Row { base: 0x10000 }));
        assert_eq!(l.line(1), Some(Line::Row { base: 0x20000 }));
        assert_eq!(l.line(2), Some(Line::Gap { start: 0x30000, end: 0x7f00_0000_0000 }));
        assert_eq!(l.line(3), Some(Line::Row { base: 0x7f00_0000_0000 }));
        assert_eq!(l.line(4), None);
    }

    #[test]
    fn small_gaps_are_shown_as_empty_rows() {
        // Two empty rows between the mappings: not folded.
        let l = Layout::build([(0x10000, 0x20000), (0x40000, 0x50000)], geom());
        assert_eq!(l.total_lines(), 4);
        assert!((0..4).all(|i| matches!(l.line(i), Some(Line::Row { .. }))));
        // Three empty rows: folded into one gap line.
        let l = Layout::build([(0x10000, 0x20000), (0x50000, 0x60000)], geom());
        assert_eq!(l.total_lines(), 3);
        assert_eq!(l.line(1), Some(Line::Gap { start: 0x20000, end: 0x50000 }));
    }

    #[test]
    fn unaligned_mapping_occupies_every_row_it_touches() {
        let l = Layout::build([(0x1f000, 0x21000)], geom());
        assert_eq!(l.total_lines(), 2);
        assert_eq!(l.line(0), Some(Line::Row { base: 0x10000 }));
    }

    #[test]
    fn address_to_line_and_back() {
        let ranges = [(0x10000, 0x30000), (0x7f00_0000_0000, 0x7f00_0002_0000)];
        let l = Layout::build(ranges, geom());
        assert_eq!(l.line_of_addr(0x2ffff), Some(1));
        assert_eq!(l.line_of_addr(0x7f00_0001_0000), Some(4));
        assert_eq!(l.line_of_addr(0x40000), None);
        assert_eq!(l.nearest_row_line(0x40000), Some(3));
        assert_eq!(l.nearest_row_line(0x0), Some(0));
        assert_eq!(l.nearest_row_line(u64::MAX), Some(4));
    }

    #[test]
    fn huge_mappings_do_not_materialize_rows() {
        // A 16 TiB reservation at 4 KiB granularity: 256M lines, two segments.
        let l = Layout::build([(0x1000_0000_0000, 0x2000_0000_0000)], geom());
        assert_eq!(l.total_lines(), (1u64 << 44) / 0x10000);
        assert_eq!(l.line(l.total_lines() - 1), Some(Line::Row { base: 0x2000_0000_0000 - 0x10000 }));
    }

    #[test]
    fn handles_the_top_of_the_address_space() {
        // [vsyscall] sits in the last page of the 64-bit space.
        let ranges = [(0x10000, 0x20000), (0xffff_ffff_ff60_0000, 0xffff_ffff_ff60_1000)];
        let l = Layout::build(ranges, Geometry::new(1 << 30, 64));
        assert_eq!(l.total_lines(), 3);
        assert!(l.line_of_addr(0xffff_ffff_ff60_0fff).is_some());
    }

    #[test]
    fn fit_picks_the_finest_granularity_that_fits() {
        let ranges = [(0, 0x100_0000)]; // 16 MiB
        // At 64 KiB per row this needs 256 lines; at 1 MiB per row only 16.
        let b = fit_bytes_per_cell(&ranges, 16, 16, K4, MAX_BYTES_PER_CELL);
        assert_eq!(b, 0x10000);
    }

    #[test]
    fn cells_per_row_is_a_power_of_two() {
        assert_eq!(cells_per_row_for(0), 1);
        assert_eq!(cells_per_row_for(1), 1);
        assert_eq!(cells_per_row_for(63), 32);
        assert_eq!(cells_per_row_for(64), 64);
    }
}
