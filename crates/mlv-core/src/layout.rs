//! Mapping addresses to grid lines.
//!
//! The grid shows cells of `bytes_per_cell` bytes. Consecutive cells are
//! grouped into *rows* of `cells_per_row()` cells; every row starts at an
//! address that is a multiple of the row size, so a cell's address follows
//! exactly from its row and its position in the row.
//!
//! How a row's cells are placed on screen depends on the [`Curve`]:
//!
//! - **Linear** (the default): one screen line per row, cells left to right,
//!   so `address = row base + column × bytes_per_cell`.
//! - **Hilbert**: a row is a band of `side` screen lines made of square
//!   tiles of `side × side` cells. Inside a tile, cells follow a Hilbert
//!   curve, which keeps addresses that are close in memory close on screen
//!   in both directions. Clusters and fragmentation patterns stand out in
//!   overviews, at the price of offsets no longer being readable from the
//!   column.
//!
//! The 47-bit user address space is mostly empty, so runs of rows that
//! contain no mapping are folded into a single "gap" line. The layout is
//! virtual: it stores one segment per run of rows (or per gap) rather than
//! one entry per line, because a single large reservation can span millions
//! of rows at fine granularity.

/// Smallest and largest granularity the grid offers: a byte a cell, and
/// 64 GiB. Below a page a cell shows the blocks of the allocator in it, and
/// the residency of the page that holds it.
pub const MIN_BYTES_PER_CELL: u64 = 1;
pub const MAX_BYTES_PER_CELL: u64 = 1 << 36;

/// A run of at most this many empty rows between two mappings is drawn as
/// empty rows instead of a gap line, because a gap line would not save space
/// and the empty rows show the true distance.
pub const MAX_UNFOLDED_GAP_ROWS: u64 = 2;

/// How the cells of a row are arranged on screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Curve {
    Linear,
    /// Square tiles of `side × side` cells (`side` a power of two).
    Hilbert {
        side: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry {
    pub bytes_per_cell: u64,
    /// Cells per screen line.
    pub columns: u64,
    pub curve: Curve,
}

impl Geometry {
    /// A linear geometry.
    ///
    /// # Panics
    /// If either value is not a power of two.
    pub fn new(bytes_per_cell: u64, columns: u64) -> Geometry {
        assert!(bytes_per_cell.is_power_of_two(), "bytes_per_cell must be a power of two");
        assert!(columns.is_power_of_two(), "columns must be a power of two");
        Geometry { bytes_per_cell, columns, curve: Curve::Linear }
    }

    /// A Hilbert geometry with tiles of `side × side` cells.
    ///
    /// # Panics
    /// If a value is not a power of two or `columns` is smaller than `side`.
    pub fn hilbert(bytes_per_cell: u64, columns: u64, side: u64) -> Geometry {
        let mut g = Geometry::new(bytes_per_cell, columns);
        assert!(side.is_power_of_two() && side <= columns, "side must be a power of two not above columns");
        g.curve = Curve::Hilbert { side };
        g
    }

    /// The same arrangement with a different granularity.
    pub fn with_bytes_per_cell(self, bytes_per_cell: u64) -> Geometry {
        assert!(bytes_per_cell.is_power_of_two(), "bytes_per_cell must be a power of two");
        Geometry { bytes_per_cell, ..self }
    }

    /// Screen lines per row: 1 for linear, the tile side for Hilbert.
    pub fn lines_per_row(&self) -> u64 {
        match self.curve {
            Curve::Linear => 1,
            Curve::Hilbert { side } => side,
        }
    }

    pub fn cells_per_row(&self) -> u64 {
        self.columns * self.lines_per_row()
    }

    pub fn row_bytes(&self) -> u64 {
        self.bytes_per_cell.saturating_mul(self.cells_per_row())
    }

    pub fn row_base(&self, addr: u64) -> u64 {
        addr - addr % self.row_bytes()
    }

    pub fn cell_base(&self, addr: u64) -> u64 {
        addr - addr % self.bytes_per_cell
    }

    /// Index of a cell within its row, in address order.
    pub fn index_in_row(&self, addr: u64) -> u64 {
        (addr % self.row_bytes()) / self.bytes_per_cell
    }

    /// Screen position `(column, line within the row)` of the cell with
    /// address-order index `index`.
    pub fn position_of(&self, index: u64) -> (u64, u64) {
        match self.curve {
            Curve::Linear => (index, 0),
            Curve::Hilbert { side } => {
                let per_tile = side * side;
                let (x, y) = hilbert_d2xy(side, index % per_tile);
                ((index / per_tile) * side + x, y)
            }
        }
    }

    /// Address-order index of the cell at screen position `(column, sub)`.
    pub fn index_at(&self, column: u64, sub: u64) -> u64 {
        match self.curve {
            Curve::Linear => column,
            Curve::Hilbert { side } => (column / side) * side * side + hilbert_xy2d(side, column % side, sub),
        }
    }

    /// Screen position of the cell containing `addr`.
    pub fn position(&self, addr: u64) -> (u64, u64) {
        self.position_of(self.index_in_row(addr))
    }

    /// Address of the cell at `(column, sub)` of the row starting at `base`.
    pub fn cell_at(&self, base: u64, column: u64, sub: u64) -> u64 {
        base + self.index_at(column, sub) * self.bytes_per_cell
    }
}

/// Rotates/flips a quadrant, as the Hilbert curve requires.
fn hilbert_rot(n: u64, x: &mut u64, y: &mut u64, rx: u64, ry: u64) {
    if ry == 0 {
        if rx == 1 {
            *x = n - 1 - *x;
            *y = n - 1 - *y;
        }
        std::mem::swap(x, y);
    }
}

/// Position of step `d` along the Hilbert curve that fills an `n × n` square.
pub fn hilbert_d2xy(n: u64, d: u64) -> (u64, u64) {
    let (mut x, mut y) = (0, 0);
    let mut t = d;
    let mut s = 1;
    while s < n {
        let rx = 1 & (t / 2);
        let ry = 1 & (t ^ rx);
        hilbert_rot(s, &mut x, &mut y, rx, ry);
        x += s * rx;
        y += s * ry;
        t /= 4;
        s *= 2;
    }
    (x, y)
}

/// Inverse of [`hilbert_d2xy`].
pub fn hilbert_xy2d(n: u64, x: u64, y: u64) -> u64 {
    let (mut x, mut y) = (x, y);
    let mut d = 0;
    let mut s = n / 2;
    while s > 0 {
        let rx = ((x & s) > 0) as u64;
        let ry = ((y & s) > 0) as u64;
        d += s * s * ((3 * rx) ^ ry);
        hilbert_rot(n, &mut x, &mut y, rx, ry);
        s /= 2;
    }
    d
}

/// Largest power of two not above `available`, at least 1.
pub fn cells_per_row_for(available: u64) -> u64 {
    if available <= 1 { 1 } else { 1u64 << (63 - available.leading_zeros()) }
}

/// One line of the grid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Line {
    /// Line `sub` (0 for linear layouts) of the row starting at `base`.
    Row {
        base: u64,
        sub: u64,
    },
    Gap {
        start: u64,
        end: u64,
    },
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
    /// non-overlapping order, with long unmapped stretches folded.
    pub fn build(ranges: impl IntoIterator<Item = (u64, u64)>, geom: Geometry) -> Layout {
        Layout::build_at_scale(ranges, geom, true)
    }

    /// [`Layout::build`], or with `fold` false at true scale: every row from
    /// the first mapping to the last, unmapped ones included, so that distances
    /// on screen are distances in memory.
    pub fn build_at_scale(ranges: impl IntoIterator<Item = (u64, u64)>, geom: Geometry, fold: bool) -> Layout {
        let rb = geom.row_bytes();
        let lpr = geom.lines_per_row();
        // Inclusive (first_row, last_row) spans of rows containing mappings.
        let mut spans: Vec<(u64, u64)> = Vec::new();
        for (start, end) in ranges {
            if start >= end {
                continue;
            }
            let (first, last) = (start / rb, (end - 1) / rb);
            match spans.last_mut() {
                Some(span) if !fold || first <= span.1.saturating_add(1 + MAX_UNFOLDED_GAP_ROWS) => {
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
            let count = last - first + 1;
            layout.push(Segment::Rows { first_row: first, count }, count * lpr, first * rb);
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
                let offset = index - self.line_starts[seg_idx];
                let lpr = self.geom.lines_per_row();
                Line::Row { base: (first_row + offset / lpr) * self.geom.row_bytes(), sub: offset % lpr }
            }
            Segment::Gap { start, end } => Line::Gap { start, end },
        })
    }

    /// Line showing the cell that contains `addr`, or `None` if `addr` lies
    /// in a folded gap or outside every segment.
    pub fn line_of_addr(&self, addr: u64) -> Option<u64> {
        let idx = self.addr_starts.partition_point(|&a| a <= addr).checked_sub(1)?;
        match self.segments[idx] {
            Segment::Rows { first_row, count } => {
                let row = addr / self.geom.row_bytes();
                let (_, sub) = self.geom.position(addr);
                (row < first_row + count)
                    .then(|| self.line_starts[idx] + (row - first_row) * self.geom.lines_per_row() + sub)
            }
            Segment::Gap { .. } => None,
        }
    }

    /// The address `line` starts at: the first cell of a row line (in a
    /// Hilbert layout, the cell in its first column), or the start of a
    /// folded gap. `None` past the last line.
    pub fn line_start(&self, line: u64) -> Option<u64> {
        Some(match self.line(line)? {
            Line::Row { base, sub } => self.geom.cell_at(base, 0, sub),
            Line::Gap { start, .. } => start,
        })
    }

    /// The line that shows `addr`: the line of its cell, or the folded gap
    /// it lies in. `None` before the first line or past the last. The
    /// inverse of [`line_start`](Self::line_start).
    pub fn line_showing(&self, addr: u64) -> Option<u64> {
        let idx = self.addr_starts.partition_point(|&a| a <= addr).checked_sub(1)?;
        match self.segments[idx] {
            Segment::Rows { .. } => self.line_of_addr(addr),
            Segment::Gap { end, .. } => (addr < end).then_some(self.line_starts[idx]),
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

/// Smallest power-of-two granularity in `[min, max]` at which the layout of
/// `ranges` with the arrangement of `template` fits in `max_lines`, used for
/// the "fit everything on screen" overview.
pub fn fit_bytes_per_cell(ranges: &[(u64, u64)], template: Geometry, max_lines: u64, min: u64, max: u64) -> u64 {
    let mut b = min;
    while b < max {
        let layout = Layout::build(ranges.iter().copied(), template.with_bytes_per_cell(b));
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
        assert_eq!(l.line(0), Some(Line::Row { base: 0x10000, sub: 0 }));
        assert_eq!(l.line(1), Some(Line::Row { base: 0x20000, sub: 0 }));
        assert_eq!(l.line(2), Some(Line::Gap { start: 0x30000, end: 0x7f00_0000_0000 }));
        assert_eq!(l.line(3), Some(Line::Row { base: 0x7f00_0000_0000, sub: 0 }));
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
        assert_eq!(l.line(0), Some(Line::Row { base: 0x10000, sub: 0 }));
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

    /// Every line, a gap's too, is found again from the address it starts
    /// at, in linear and Hilbert layouts alike.
    #[test]
    fn a_line_is_found_from_the_address_it_starts_at() {
        let ranges = [(0x10000, 0x30000), (0x7f00_0000_0000, 0x7f00_0002_0000)];
        for g in [geom(), Geometry::hilbert(K4, 16, 4)] {
            let l = Layout::build(ranges, g);
            for line in 0..l.total_lines() {
                let start = l.line_start(line).expect("a line starts somewhere");
                assert_eq!(l.line_showing(start), Some(line), "line {line} at {start:#x}");
            }
            assert_eq!(l.line_start(l.total_lines()), None);
        }
        let l = Layout::build(ranges, geom());
        assert_eq!(l.line_start(2), Some(0x30000), "a gap starts where the rows before it end");
        assert_eq!(l.line_showing(0x40000), Some(2), "an address in a gap");
        assert_eq!(l.line_showing(0xffff), None, "before the first row");
        assert_eq!(l.line_showing(0x7f00_0002_0000), None, "past the last row");
    }

    #[test]
    fn huge_mappings_do_not_materialize_rows() {
        // A 16 TiB reservation at 4 KiB granularity: 256M lines, two segments.
        let l = Layout::build([(0x1000_0000_0000, 0x2000_0000_0000)], geom());
        assert_eq!(l.total_lines(), (1u64 << 44) / 0x10000);
        assert_eq!(l.line(l.total_lines() - 1), Some(Line::Row { base: 0x2000_0000_0000 - 0x10000, sub: 0 }));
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
        let b = fit_bytes_per_cell(&ranges, Geometry::new(K4, 16), 16, K4, MAX_BYTES_PER_CELL);
        assert_eq!(b, 0x10000);
    }

    #[test]
    fn hilbert_curve_is_a_bijection_with_unit_steps() {
        for n in [2u64, 4, 8, 16] {
            let mut seen = std::collections::HashSet::new();
            let mut prev: Option<(u64, u64)> = None;
            for d in 0..n * n {
                let (x, y) = hilbert_d2xy(n, d);
                assert!(x < n && y < n);
                assert!(seen.insert((x, y)), "visited twice");
                assert_eq!(hilbert_xy2d(n, x, y), d, "round trip");
                if let Some((px, py)) = prev {
                    assert_eq!(px.abs_diff(x) + py.abs_diff(y), 1, "consecutive cells are neighbours");
                }
                prev = Some((x, y));
            }
        }
    }

    #[test]
    fn hilbert_rows_are_bands_of_tiles() {
        // 4 KiB cells, 16 columns, 4x4 tiles: a row is 64 cells (256 KiB)
        // drawn on 4 lines.
        let g = Geometry::hilbert(K4, 16, 4);
        assert_eq!((g.cells_per_row(), g.lines_per_row(), g.row_bytes()), (64, 4, 64 * K4));
        let l = Layout::build([(0, 2 * 64 * K4)], g);
        assert_eq!(l.total_lines(), 8);
        assert_eq!(l.line(5), Some(Line::Row { base: 64 * K4, sub: 1 }));
        for idx in 0..64 {
            let addr = idx * K4;
            let (col, sub) = g.position(addr);
            assert_eq!(g.cell_at(0, col, sub), addr);
            assert_eq!(l.line_of_addr(addr), Some(sub));
        }
        // The second tile starts in column 4.
        assert_eq!(g.position(16 * K4).0 / 4, 1);
    }

    #[test]
    fn cells_per_row_is_a_power_of_two() {
        assert_eq!(cells_per_row_for(0), 1);
        assert_eq!(cells_per_row_for(1), 1);
        assert_eq!(cells_per_row_for(63), 32);
        assert_eq!(cells_per_row_for(64), 64);
    }
}
