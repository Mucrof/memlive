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
//! The 47-bit user address space is mostly empty, and much of what is mapped
//! in it holds nothing of the program's: a run of rows that hold only such
//! memory is folded into a single line (see [`Fold`]). The layout is
//! virtual: it stores one segment per run of rows (or per fold) rather than
//! one entry per line, because a single large mapping can span millions
//! of rows at fine granularity.
//!
//! The lines can also show the memory in RAM alone, without the stretches that
//! hold nothing (see [`crate::packed`]). There a cell's address does not follow from
//! its line and its column, so whoever draws or moves asks for it
//! ([`Layout::cell`], [`Layout::column_of`]).

use crate::packed::Packed;

/// Smallest and largest granularity the grid offers: a byte a cell, and
/// 64 GiB. Below a page a cell shows the blocks of the allocator in it, and
/// the residency of the page that holds it.
pub const MIN_BYTES_PER_CELL: u64 = 1;
pub const MAX_BYTES_PER_CELL: u64 = 1 << 36;

/// A run of at most this many rows that could fold is drawn as rows instead,
/// because a line of its own would save little space and the rows show the
/// true distance.
pub const MAX_UNFOLDED_ROWS: u64 = 2;

/// Memory that folds: what a run of rows holds, and nothing else.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Fold {
    /// Nothing is mapped.
    Unmapped,
    /// Mapped without access: address space kept for later, such as the rest
    /// of the 64 MiB glibc reserves for each arena, or a guard against
    /// overruns.
    Reserved,
    /// What memlive's agent maps in the program: its rings and tables.
    Agent,
}

/// A range of the address space to lay out, `[start, end)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub start: u64,
    pub end: u64,
    /// What it folds as, or `None` for memory whose rows are always drawn.
    pub fold: Option<Fold>,
}

impl Span {
    /// Memory whose rows are always drawn.
    pub fn drawn(start: u64, end: u64) -> Span {
        Span { start, end, fold: None }
    }
}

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
    Row { base: u64, sub: u64 },
    /// The whole rows `[start, end)`, which hold only `what`.
    Fold { start: u64, end: u64, what: Fold },
    /// A line of the memory in RAM ([`Layout::packed`]), whose cells begin at `start`.
    Packed { start: u64 },
}

impl Line {
    /// Whether it has cells: it is no fold.
    pub fn has_cells(&self) -> bool {
        !matches!(self, Line::Fold { .. })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Segment {
    Rows { first_row: u64, count: u64 },
    Fold { start: u64, end: u64, what: Fold },
}

#[derive(Clone, Debug)]
pub struct Layout {
    geom: Geometry,
    /// The lines, if they show only the memory in RAM. There are no segments then.
    packed: Option<Packed>,
    segments: Vec<Segment>,
    /// Index of the first line of each segment.
    line_starts: Vec<u64>,
    /// Address where each segment begins.
    addr_starts: Vec<u64>,
    total_lines: u64,
}

impl Layout {
    fn without_lines(geom: Geometry) -> Layout {
        Layout {
            geom,
            packed: None,
            segments: Vec::new(),
            line_starts: Vec::new(),
            addr_starts: Vec::new(),
            total_lines: 0,
        }
    }

    /// The layout whose lines are those of `packed`.
    pub fn of_packed(packed: Packed) -> Layout {
        let geom =
            Geometry { bytes_per_cell: packed.bytes_per_cell(), columns: packed.columns(), curve: Curve::Linear };
        Layout { total_lines: packed.total_lines(), packed: Some(packed), ..Layout::without_lines(geom) }
    }

    /// The memory in RAM that the lines show, if they show nothing else.
    pub fn packed(&self) -> Option<&Packed> {
        self.packed.as_ref()
    }

    /// Builds the layout for the mapped ranges `spans`, given in ascending,
    /// non-overlapping order, with long stretches that hold nothing of the
    /// program's folded, unmapped ones included.
    pub fn build(spans: impl IntoIterator<Item = Span>, geom: Geometry) -> Layout {
        Layout::build_at_scale(spans, geom, true)
    }

    /// [`Layout::build`], or with `fold` false at true scale: every row from
    /// the first mapping to the last, unmapped ones included, so that distances
    /// on screen are distances in memory.
    pub fn build_at_scale(spans: impl IntoIterator<Item = Span>, geom: Geometry, fold: bool) -> Layout {
        let rb = geom.row_bytes();
        let mut layout = Layout::without_lines(geom);
        let mut spans = spans.into_iter().filter(|s| s.start < s.end);
        let Some(first) = spans.next() else { return layout };
        // The first row not in the layout yet, and where the spans so far end.
        let mut next_row = first.start / rb;
        let mut end = first.end;
        if fold {
            // Spans one after the other that fold as one.
            let mut run = first.fold.map(|what| (first.start, first.end, what));
            for span in spans {
                if end < span.start {
                    layout.fold(&mut next_row, run.take());
                    layout.fold(&mut next_row, Some((end, span.start, Fold::Unmapped)));
                }
                run = match (run, span.fold) {
                    (Some((start, _, what)), Some(same)) if what == same => Some((start, span.end, what)),
                    (before, what) => {
                        layout.fold(&mut next_row, before);
                        what.map(|what| (span.start, span.end, what))
                    }
                };
                end = span.end;
            }
            layout.fold(&mut next_row, run);
        } else {
            end = spans.last().map_or(end, |s| s.end);
        }
        layout.push_rows(&mut next_row, (end - 1) / rb + 1);
        layout
    }

    /// Folds the rows that `run`, a stretch of addresses, covers whole, after
    /// the rows from `next_row` on before them. Rows it covers in part stay
    /// rows, as do those it covers whole when they are few.
    fn fold(&mut self, next_row: &mut u64, run: Option<(u64, u64, Fold)>) {
        let Some((start, end, what)) = run else { return };
        let rb = self.geom.row_bytes();
        let (first, past) = (start.div_ceil(rb), end / rb);
        if past.saturating_sub(first) > MAX_UNFOLDED_ROWS {
            self.push_rows(next_row, first);
            let start = first * rb;
            self.push(Segment::Fold { start, end: past * rb, what }, 1, start);
            *next_row = past;
        }
    }

    /// The rows from `next_row` up to `past`, if any.
    fn push_rows(&mut self, next_row: &mut u64, past: u64) {
        let (first_row, count) = (*next_row, past.saturating_sub(*next_row));
        if count > 0 {
            self.push(
                Segment::Rows { first_row, count },
                count * self.geom.lines_per_row(),
                first_row * self.geom.row_bytes(),
            );
            *next_row = past;
        }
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

    /// The segment that holds line `index`.
    fn segment_of_line(&self, index: u64) -> Option<usize> {
        (index < self.total_lines).then(|| self.line_starts.partition_point(|&s| s <= index) - 1)
    }

    pub fn line(&self, index: u64) -> Option<Line> {
        if let Some(packed) = &self.packed {
            return packed.pieces(index).next().map(|first| Line::Packed { start: first.start });
        }
        let seg_idx = self.segment_of_line(index)?;
        Some(match self.segments[seg_idx] {
            Segment::Rows { first_row, .. } => {
                let offset = index - self.line_starts[seg_idx];
                let lpr = self.geom.lines_per_row();
                Line::Row { base: (first_row + offset / lpr) * self.geom.row_bytes(), sub: offset % lpr }
            }
            Segment::Fold { start, end, what } => Line::Fold { start, end, what },
        })
    }

    /// Line showing the cell that contains `addr`, or `None` if `addr` lies
    /// in a fold or outside every segment.
    pub fn line_of_addr(&self, addr: u64) -> Option<u64> {
        if let Some(packed) = &self.packed {
            return packed.position(addr).map(|(line, _)| line);
        }
        let idx = self.addr_starts.partition_point(|&a| a <= addr).checked_sub(1)?;
        match self.segments[idx] {
            Segment::Rows { first_row, count } => {
                let row = addr / self.geom.row_bytes();
                let (_, sub) = self.geom.position(addr);
                (row < first_row + count)
                    .then(|| self.line_starts[idx] + (row - first_row) * self.geom.lines_per_row() + sub)
            }
            Segment::Fold { .. } => None,
        }
    }

    /// The column of the cell that contains `addr`, or `None` as in
    /// [`line_of_addr`](Self::line_of_addr).
    pub fn column_of(&self, addr: u64) -> Option<u64> {
        match &self.packed {
            Some(packed) => packed.position(addr).map(|(_, column)| column),
            None => self.line_of_addr(addr).map(|_| self.geom.position(addr).0),
        }
    }

    /// The address of the cell at `column` of line `line`. `None` for a fold, and
    /// where a line of the memory in RAM has no cell.
    pub fn cell(&self, line: u64, column: u64) -> Option<u64> {
        if let Some(packed) = &self.packed {
            return packed.cell(line, column);
        }
        match self.line(line)? {
            Line::Row { base, sub } if column < self.geom.columns => Some(self.geom.cell_at(base, column, sub)),
            _ => None,
        }
    }

    /// Whether line `line` goes on with what the line before it shows: rows of cells
    /// both, and among the memory in RAM, of one group.
    pub fn goes_on(&self, line: u64) -> bool {
        if let Some(packed) = &self.packed {
            return line < self.total_lines && !packed.begins_group(line);
        }
        let has_cells = |line: u64| self.line(line).is_some_and(|line| line.has_cells());
        has_cells(line) && line.checked_sub(1).is_some_and(has_cells)
    }

    /// The addresses that the cells of line `line` lie between, `[start, end)`, for a
    /// row those of the whole row. `None` for a fold.
    pub fn range(&self, line: u64) -> Option<(u64, u64)> {
        if let Some(packed) = &self.packed {
            let mut pieces = packed.pieces(line);
            let first = pieces.next()?;
            let last = pieces.last().unwrap_or(first);
            return Some((first.start, last.start.saturating_add(last.cells * self.geom.bytes_per_cell)));
        }
        match self.line(line)? {
            Line::Row { base, .. } => Some((base, base.saturating_add(self.geom.row_bytes()))),
            _ => None,
        }
    }

    /// The address `line` starts at: the first cell of a row line (in a
    /// Hilbert layout, the cell in its first column), or the start of a
    /// fold. `None` past the last line.
    pub fn line_start(&self, line: u64) -> Option<u64> {
        Some(match self.line(line)? {
            Line::Row { base, sub } => self.geom.cell_at(base, 0, sub),
            Line::Fold { start, .. } | Line::Packed { start } => start,
        })
    }

    /// The line that shows `addr`: the line of its cell, or the fold it lies
    /// in. `None` before the first line or past the last. The inverse of
    /// [`line_start`](Self::line_start).
    pub fn line_showing(&self, addr: u64) -> Option<u64> {
        if self.packed.is_some() {
            return self.line_of_addr(addr);
        }
        let idx = self.addr_starts.partition_point(|&a| a <= addr).checked_sub(1)?;
        match self.segments[idx] {
            Segment::Rows { .. } => self.line_of_addr(addr),
            Segment::Fold { end, .. } => (addr < end).then_some(self.line_starts[idx]),
        }
    }

    /// Like [`line_showing`](Self::line_showing), but an address before the
    /// first line or past the last gives the nearest of the two. Among the memory
    /// in RAM, it is the line of the cell nearest in memory. Returns `None` only for
    /// an empty layout.
    pub fn nearest_line(&self, addr: u64) -> Option<u64> {
        if let Some(packed) = &self.packed {
            return packed.nearest(addr).map(|(line, _)| line);
        }
        let last = self.total_lines.checked_sub(1)?;
        self.line_showing(addr).or(Some(if addr < self.addr_starts[0] { 0 } else { last }))
    }

    /// The row line nearest to `line` from it on, in the direction `dir`
    /// (-1 or 1), `line` itself included: the first that is no fold.
    pub fn row_line_from(&self, line: u64, dir: i64) -> Option<u64> {
        if self.packed.is_some() {
            return (line < self.total_lines).then_some(line);
        }
        let mut seg = self.segment_of_line(line)?;
        if let Segment::Rows { .. } = self.segments[seg] {
            return Some(line);
        }
        loop {
            seg = seg.checked_add_signed(dir.signum() as isize)?;
            if let Segment::Rows { count, .. } = self.segments.get(seg)? {
                let lines = count * self.geom.lines_per_row();
                return Some(self.line_starts[seg] + if dir < 0 { lines - 1 } else { 0 });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const K4: u64 = 4096;

    fn geom() -> Geometry {
        // 16 cells of 4 KiB: 64 KiB (0x10000) per row.
        Geometry::new(K4, 16)
    }

    /// The layout of memory whose rows are always drawn.
    fn build(ranges: &[(u64, u64)], geom: Geometry) -> Layout {
        Layout::build(ranges.iter().map(|&(start, end)| Span::drawn(start, end)), geom)
    }

    fn lines(l: &Layout) -> Vec<Line> {
        (0..l.total_lines()).map(|i| l.line(i).expect("a line of the layout")).collect()
    }

    const UNMAPPED: Fold = Fold::Unmapped;

    #[test]
    fn rows_are_address_aligned_and_gaps_fold() {
        let ranges = [(0x10000, 0x30000), (0x7f00_0000_0000, 0x7f00_0001_0000)];
        let l = build(&ranges, geom());
        assert_eq!(l.total_lines(), 4);
        assert_eq!(l.line(0), Some(Line::Row { base: 0x10000, sub: 0 }));
        assert_eq!(l.line(1), Some(Line::Row { base: 0x20000, sub: 0 }));
        assert_eq!(l.line(2), Some(Line::Fold { start: 0x30000, end: 0x7f00_0000_0000, what: UNMAPPED }));
        assert_eq!(l.line(3), Some(Line::Row { base: 0x7f00_0000_0000, sub: 0 }));
        assert_eq!(l.line(4), None);
    }

    #[test]
    fn small_gaps_are_shown_as_empty_rows() {
        // Two empty rows between the mappings: not folded.
        let l = build(&[(0x10000, 0x20000), (0x40000, 0x50000)], geom());
        assert_eq!(l.total_lines(), 4);
        assert!((0..4).all(|i| matches!(l.line(i), Some(Line::Row { .. }))));
        // Three empty rows: folded into one line.
        let l = build(&[(0x10000, 0x20000), (0x50000, 0x60000)], geom());
        assert_eq!(l.total_lines(), 3);
        assert_eq!(l.line(1), Some(Line::Fold { start: 0x20000, end: 0x50000, what: UNMAPPED }));
    }

    #[test]
    fn unaligned_mapping_occupies_every_row_it_touches() {
        let l = build(&[(0x1f000, 0x21000)], geom());
        assert_eq!(l.total_lines(), 2);
        assert_eq!(l.line(0), Some(Line::Row { base: 0x10000, sub: 0 }));
    }

    #[test]
    fn address_to_line_and_back() {
        let ranges = [(0x10000, 0x30000), (0x7f00_0000_0000, 0x7f00_0002_0000)];
        let l = build(&ranges, geom());
        assert_eq!(l.line_of_addr(0x2ffff), Some(1));
        assert_eq!(l.line_of_addr(0x7f00_0001_0000), Some(4));
        assert_eq!(l.line_of_addr(0x40000), None);
        assert_eq!(l.nearest_line(0x40000), Some(2), "the fold it lies in");
        assert_eq!(l.nearest_line(0x0), Some(0));
        assert_eq!(l.nearest_line(u64::MAX), Some(4));
        assert_eq!(Layout::build([], geom()).nearest_line(0x40000), None);
    }

    /// Every line, a fold's too, is found again from the address it starts
    /// at, in linear and Hilbert layouts alike.
    #[test]
    fn a_line_is_found_from_the_address_it_starts_at() {
        let ranges = [(0x10000, 0x30000), (0x7f00_0000_0000, 0x7f00_0002_0000)];
        for g in [geom(), Geometry::hilbert(K4, 16, 4)] {
            let l = build(&ranges, g);
            for line in 0..l.total_lines() {
                let start = l.line_start(line).expect("a line starts somewhere");
                assert_eq!(l.line_showing(start), Some(line), "line {line} at {start:#x}");
            }
            assert_eq!(l.line_start(l.total_lines()), None);
        }
        let l = build(&ranges, geom());
        assert_eq!(l.line_start(2), Some(0x30000), "a fold starts where the rows before it end");
        assert_eq!(l.line_showing(0x40000), Some(2), "an address in a fold");
        assert_eq!(l.line_showing(0xffff), None, "before the first row");
        assert_eq!(l.line_showing(0x7f00_0002_0000), None, "past the last row");
    }

    #[test]
    fn huge_mappings_do_not_materialize_rows() {
        // A 16 TiB reservation at 4 KiB granularity: 256M lines, two segments.
        let l = build(&[(0x1000_0000_0000, 0x2000_0000_0000)], geom());
        assert_eq!(l.total_lines(), (1u64 << 44) / 0x10000);
        assert_eq!(l.line(l.total_lines() - 1), Some(Line::Row { base: 0x2000_0000_0000 - 0x10000, sub: 0 }));
    }

    #[test]
    fn handles_the_top_of_the_address_space() {
        // [vsyscall] sits in the last page of the 64-bit space.
        let ranges = [(0x10000, 0x20000), (0xffff_ffff_ff60_0000, 0xffff_ffff_ff60_1000)];
        let l = build(&ranges, Geometry::new(1 << 30, 64));
        assert_eq!(l.total_lines(), 3);
        assert!(l.line_of_addr(0xffff_ffff_ff60_0fff).is_some());
    }

    /// An arena glibc just made: its first pages usable, the rest of its
    /// 64 MiB reserved. The rows the rest covers whole take one line. The
    /// row it shares with the usable part stays, and so does what follows.
    #[test]
    fn a_reservation_folds_into_one_line_between_the_rows_it_shares() {
        let arena = 0x7f00_0000_0000;
        let end = arena + (64 << 20);
        let spans = [
            Span::drawn(arena, arena + 0x21000),
            Span { start: arena + 0x21000, end, fold: Some(Fold::Reserved) },
            Span::drawn(end, end + 0x1000),
        ];
        let l = Layout::build(spans, geom());
        let row = |base| Line::Row { base, sub: 0 };
        let fold = Line::Fold { start: arena + 0x30000, end, what: Fold::Reserved };
        assert_eq!(lines(&l), [row(arena), row(arena + 0x10000), row(arena + 0x20000), fold, row(end)]);
        // At true scale, each row is drawn.
        let l = Layout::build_at_scale(spans, geom(), false);
        assert_eq!(l.total_lines(), 1025);
        assert!(lines(&l).iter().all(|l| matches!(l, Line::Row { .. })));
    }

    /// Memory that folds for different reasons takes a line for each, also
    /// where nothing else is mapped, and rows are found past all of them.
    #[test]
    fn each_kind_of_fold_has_a_line_of_its_own() {
        let mb = |n: u64| n << 20;
        let spans = [
            Span { start: mb(1), end: mb(2), fold: Some(Fold::Reserved) },
            Span { start: mb(2), end: mb(3), fold: Some(Fold::Reserved) },
            Span { start: mb(3), end: mb(4), fold: Some(Fold::Agent) },
            Span::drawn(mb(6), mb(6) + 0x10000),
            Span { start: mb(7), end: mb(8), fold: Some(Fold::Agent) },
        ];
        let l = Layout::build(spans, geom());
        let fold = |start, end, what| Line::Fold { start, end, what };
        assert_eq!(
            lines(&l),
            [
                fold(mb(1), mb(3), Fold::Reserved),
                fold(mb(3), mb(4), Fold::Agent),
                fold(mb(4), mb(6), UNMAPPED),
                Line::Row { base: mb(6), sub: 0 },
                fold(mb(6) + 0x10000, mb(7), UNMAPPED),
                fold(mb(7), mb(8), Fold::Agent),
            ]
        );
        assert_eq!((l.row_line_from(0, 1), l.row_line_from(5, -1)), (Some(3), Some(3)));
        assert_eq!(l.row_line_from(3, 1), Some(3), "a row itself");
        assert_eq!((l.row_line_from(4, 1), l.row_line_from(2, -1)), (None, None), "no row that way");
        let only = Layout::build([spans[0]], geom());
        assert_eq!((only.row_line_from(0, 1), only.nearest_line(0)), (None, Some(0)), "nothing but a fold");
    }

    /// The layouts of random mappings hold, row by row, what those rows hold:
    /// rows of one kind of memory that folds take one line where they are more
    /// than a few, and every address is shown by the line it belongs to.
    #[test]
    fn a_layout_is_what_its_rows_hold_one_by_one() {
        let mut state = 7u64;
        let mut below = |n: u64| {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (state >> 33) % n
        };
        // Rows of 64 KiB, mappings in quarters of a row.
        const QUARTER: u64 = 0x4000;
        const ROW: u64 = 4 * QUARTER;
        for _ in 0..3_000 {
            let mut at = below(40);
            let spans: Vec<Span> = (0..1 + below(8))
                .map(|_| {
                    at += [0, 0, below(4), below(30)][below(4) as usize];
                    let start = at;
                    at += 1 + below(24);
                    let fold = [None, None, Some(Fold::Reserved), Some(Fold::Reserved), Some(Fold::Agent)];
                    Span { start: start * QUARTER, end: at * QUARTER, fold: fold[below(5) as usize] }
                })
                .collect();
            let holds = |addr: u64| match spans.iter().find(|s| s.start <= addr && addr < s.end) {
                Some(s) => s.fold,
                None => Some(UNMAPPED),
            };
            let row_holds = |row: u64| {
                let what = holds(row * ROW);
                what.filter(|_| (1..4).all(|q| holds(row * ROW + q * QUARTER) == what))
            };
            let (mut row, past) = (spans[0].start / ROW, (at * QUARTER - 1) / ROW + 1);
            let mut expected = Vec::new();
            while row < past {
                let what = row_holds(row);
                let alike = (row..past).take_while(|&r| row_holds(r) == what).count() as u64;
                match what {
                    Some(what) if alike > MAX_UNFOLDED_ROWS => {
                        expected.push(Line::Fold { start: row * ROW, end: (row + alike) * ROW, what })
                    }
                    _ => expected.extend((row..row + alike).map(|r| Line::Row { base: r * ROW, sub: 0 })),
                }
                row += alike;
            }
            let l = Layout::build(spans.iter().copied(), geom());
            assert_eq!(lines(&l), expected, "{spans:x?}");
            for (i, line) in expected.iter().enumerate() {
                let (start, end) = match *line {
                    Line::Row { base, .. } => (base, base + ROW),
                    Line::Fold { start, end, .. } => (start, end),
                    Line::Packed { .. } => unreachable!("rows of the address space"),
                };
                for addr in [start, end - 1] {
                    assert_eq!(l.line_showing(addr), Some(i as u64), "{addr:#x} in {spans:x?}");
                }
            }
        }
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
        let l = build(&[(0, 2 * 64 * K4)], g);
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
