//! The map: what each cell of the grid shows, with its color, bar and marks, the
//! folds between the rows, the contours along the mappings' boundaries, the
//! flashes of recent changes and the ghosts of freed memory. [`crate::squares`]
//! draws the squares.

use mlv_core::cells::{CellSummary, summarize_row};
use mlv_core::layout::{Curve, Fold, Geometry, Layout, Line as GridLine, cells_per_row_for};
use mlv_core::pages::PAGE_SIZE;
use mlv_core::units::{format_size, format_size_short};
use ratatui::Frame;
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Style};
use ratatui::widgets::Block;

use crate::app::{App, screen_rows};
use crate::flashes::{Change, Recent};
use crate::paint::{FillOf, Painter, Seen};
use crate::palette::{mix, to_color};
use crate::squares::{Edges, Face, Frame as SquareFrame, Square, SquareSize};
use crate::ui::{CURSOR_RGB, FAINT, KERNEL_HALF, addr_text, address_digits, cursor_style, dim, faint, packed, put};

/// The watched cell's yellow, from which it flashes white when it changes.
const WATCH_YELLOW: (u8, u8, u8) = (230, 200, 40);

/// The outlines of mappings between large squares: a gray that no cell has.
pub(super) const OUTLINE_GRAY: (u8, u8, u8) = (105, 105, 115);

/// How a map `width` columns wide inside its border divides them: the
/// address gutter left of the grid, and the columns of a row of squares, a power
/// of two. It is the same for squares of every size.
///
/// The gutter has room for every address, unless that costs the grid half
/// its cells. The `[vsyscall]` page, which x86-64 kernels map into every
/// process, takes four digits more than the program's own addresses, and at
/// some widths those are the columns the larger grid lacks. Its address is
/// shortened there (see [`addr_text`]).
pub(super) fn gutter_and_columns(app: &App, width: u16) -> (u16, u16) {
    let least = if app.grid.size.is_dense() { 1 } else { SquareSize::Normal.columns() };
    let with = |digits: usize| {
        let gutter = digits as u16 + 1;
        (gutter, (cells_per_row_for(width.saturating_sub(gutter).into()) as u16).max(least))
    };
    let (own, all) = address_digits(app.view());
    if with(own).1 > with(all).1 { with(own) } else { with(all) }
}

/// Draws `symbol` in the foreground of `style`, keeping the background the
/// cell already has.
fn keep_bg(buf: &mut Buffer, x: u16, y: u16, symbol: &str, style: Style) {
    let bg = buf[(x, y)].bg;
    put(buf, x, y, symbol, style.bg(bg));
}

/// Draws a bracket as high as a square of `size`, from `(x, y)` down: the
/// character of `signs` that has its row for itself, or its two ends and what
/// joins them.
fn draw_bracket(buf: &mut Buffer, (x, y): (u16, u16), size: SquareSize, signs: [&str; 3], style: Style) {
    let last = size.rows() - 1;
    for row in 0..=last {
        let sign = match row {
            0 if last == 0 => signs[1],
            0 => signs[0],
            _ if row == last => signs[2],
            _ => "┃",
        };
        keep_bg(buf, x, y + row, sign, style);
    }
}

/// Reads the lines of the layout: their cells, and when those changed last.
struct Lines<'a> {
    app: &'a App,
    layout: &'a Layout,
    /// The row read last. Reading it once serves all of its screen lines (a Hilbert
    /// band spans several).
    row: Option<u64>,
    cells: Vec<CellSummary>,
    /// The same of the flashes.
    flashing: Option<u64>,
    changes: Vec<Option<Recent>>,
}

/// A cell of a line: its address, and what is in it. The memory in RAM alone leaves
/// places empty.
type Slot = Option<(u64, CellSummary)>;

/// What line `line` of the memory in RAM shows, in pieces that are one in memory: for
/// each, its first column, its first address, and a geometry in which it is a row.
fn pieces(layout: &Layout, line: u64) -> impl Iterator<Item = (usize, u64, Geometry)> + '_ {
    let geom = layout.geometry();
    let pieces = layout.packed().into_iter().flat_map(move |packed| packed.pieces(line));
    pieces.map(move |piece| (piece.column as usize, piece.start, Geometry { columns: piece.cells, ..geom }))
}

impl<'a> Lines<'a> {
    fn new(app: &'a App, layout: &'a Layout) -> Lines<'a> {
        Lines { app, layout, row: None, cells: Vec::new(), flashing: None, changes: Vec::new() }
    }

    /// The cells of line `line`, by column. None for a fold.
    fn cells(&mut self, painter: &Painter, line: u64) -> Option<Vec<Slot>> {
        let geom = self.layout.geometry();
        let read = |base: u64, geom: Geometry, out: &mut Vec<CellSummary>| {
            summarize_row(self.app.view(), base, geom, |v| painter.class_of(v), |v| painter.is_allocator(v), out)
        };
        match self.layout.line(line)? {
            GridLine::Fold { .. } => None,
            GridLine::Row { base, sub } => {
                if self.row != Some(base) {
                    read(base, geom, &mut self.cells);
                    self.row = Some(base);
                }
                let cell = |col| {
                    let index = geom.index_at(col, sub);
                    Some((base + index * geom.bytes_per_cell, self.cells.get(index as usize).copied()?))
                };
                Some((0..geom.columns).map(cell).collect())
            }
            GridLine::Packed { .. } => {
                let mut cells = vec![None; geom.columns as usize];
                for (column, start, piece) in pieces(self.layout, line) {
                    read(start, piece, &mut self.cells);
                    for (i, cell) in self.cells.iter().enumerate() {
                        cells[column + i] = Some((start + i as u64 * geom.bytes_per_cell, *cell));
                    }
                }
                Some(cells)
            }
        }
    }

    /// The latest change of each cell of line `line`, by column, while flashes are on.
    fn changes(&mut self, line: u64) -> Vec<Option<Recent>> {
        if !self.app.flashes_shown() {
            return Vec::new();
        }
        let geom = self.layout.geometry();
        let now = self.app.playhead();
        match self.layout.line(line) {
            Some(GridLine::Row { base, sub }) => {
                if self.flashing != Some(base) {
                    self.app.flashes.row(base, geom, now, &mut self.changes);
                    self.flashing = Some(base);
                }
                let change = |col| self.changes.get(geom.index_at(col, sub) as usize).copied().flatten();
                (0..geom.columns).map(change).collect()
            }
            Some(GridLine::Packed { .. }) => {
                let mut changes = vec![None; geom.columns as usize];
                for (column, start, piece) in pieces(self.layout, line) {
                    self.app.flashes.row(start, piece, now, &mut self.changes);
                    changes[column..][..self.changes.len()].copy_from_slice(&self.changes);
                }
                changes
            }
            _ => Vec::new(),
        }
    }
}

/// The two sides of the cell where the ripples started (`O`), on its own color.
/// Large ones get a white frame.
pub const START: (&str, &str) = ("(", ")");

const WHITE: (u8, u8, u8) = (255, 255, 255);

/// The ghost's color where nothing is mapped any more.
const GHOST_GRAY: (u8, u8, u8) = (140, 140, 140);

/// How far towards white a flash starts: far enough to stand out, not so
/// far that a cell changing all the time loses its color.
const FLASH_LIGHT: f64 = 0.5;

/// How often a fading flash is drawn again while nothing else changes: a
/// frame's time.
const FADE_STEP: std::time::Duration = std::time::Duration::from_millis(33);

/// A cell's color as it flashes, `strength` (1 to 0) after a change.
pub fn flash_rgb(rgb: (u8, u8, u8), strength: f64) -> (u8, u8, u8) {
    mix(rgb, WHITE, FLASH_LIGHT * strength)
}

/// The ghost's color: lighter than the cell's own until it goes.
pub fn ghost_rgb(rgb: (u8, u8, u8), strength: f64) -> (u8, u8, u8) {
    mix(rgb, WHITE, 0.2 + 0.5 * strength)
}

/// What a contour separates: mappings and, in cells of 16 bytes or less,
/// the blocks in them ([`CellSummary::block`]). There a contour outlines
/// each block, so that two blocks of one site stay apart where no chunk
/// header between them shows.
type Edge = (Option<u64>, Option<u64>);

fn edge(c: &CellSummary) -> Edge {
    (c.owner, c.block)
}

fn owners(cells: &[Slot]) -> Vec<Edge> {
    cells.iter().map(|slot| slot.as_ref().map_or((None, None), |(_, cell)| edge(cell))).collect()
}

/// Where the cells of `line` meet another mapping, `above` being the line before
/// it. A normal square is parted from unmapped memory too, by the sliver that is
/// left empty. Large ones have a gap for that, and the outline in it is for two
/// mappings that meet.
fn edges_of(above: &[Edge], line: &[Edge], size: SquareSize) -> Vec<Edges> {
    let parted = |a: Edge, b: Edge| a != b && (!size.is_large() || (a.0.is_some() && b.0.is_some()));
    let right = |line: &[Edge], col: usize| line.get(col + 1).is_some_and(|&next| parted(line[col], next));
    let top = |col: usize| line.get(col).is_some_and(|&cell| parted(above[col], cell));
    let of = |col: usize| {
        let edges = Edges { top: top(col), right: right(line, col), corner: false };
        // Four cells meet at the corner, and what parts any two of them goes
        // through it.
        Edges { corner: edges.top || edges.right || right(above, col) || top(col + 1), ..edges }
    };
    (0..line.len()).map(of).collect()
}

/// What the line of a fold says, from the fullest to the shortest. How much
/// of it is in RAM stays until last: memory without access may hold pages
/// from before it lost it.
fn fold_labels(app: &App, start: u64, end: u64, what: Fold) -> [String; 3] {
    let unmapped = app.unmapped();
    let [full, short, shortest] = match what {
        // Address 2^63 is non-canonical with both 4- and 5-level paging, so a
        // fold containing it runs from the end of user space through the hole
        // into the kernel's half.
        Fold::Unmapped if start < KERNEL_HALF && end > KERNEL_HALF => [
            &format!("{unmapped} (end of user space, then the kernel's half)"),
            &format!("{unmapped} (end of user space)"),
            unmapped,
        ],
        Fold::Unmapped => [unmapped; 3],
        Fold::Reserved => ["reserved, no access", "reserved", "reserved"],
        Fold::Agent => ["used by memlive's agent, not by the program", "used by memlive", "used by memlive"],
    };
    let size = format_size(end - start);
    let in_ram = match app.view().residency().resident_bytes(start, end) {
        0 => String::new(),
        n => format!(" ({} in RAM)", format_size_short(n)),
    };
    [format!("{size} {full}{in_ram}"), format!("{size} {short}{in_ram}"), format!("{size} {shortest}")]
}

/// Draws a fold's line: the fullest of its `labels` that fits between
/// dashes, which tell it from a row of cells, in the cursor's colors when
/// the cursor is on it.
fn draw_fold(buf: &mut Buffer, inner: Rect, sy: u16, labels: &[String; 3], cursor: Option<Style>) {
    let width = inner.width.saturating_sub(1) as usize;
    let (before, after) = if cursor.is_some() { ("[ ", " ]") } else { (" ", " ") };
    let len = |label: &str| label.chars().count() + before.len() + after.len();
    let label = labels.iter().find(|l| len(l) + 2 <= width).unwrap_or(&labels[2]);
    let len = len(label);
    let side = width.saturating_sub(len) / 2;
    let dashes = |n: usize| "┄".repeat(n);
    let text = format!("{}{before}{label}{after}{}", dashes(side), dashes(width.saturating_sub(side + len)));
    buf.set_stringn(inner.x + 1, sy, text, width, faint());
    if let Some(style) = cursor {
        buf.set_style(Rect { x: inner.x + 1 + side as u16, y: sy, width: len.min(width) as u16, height: 1 }, style);
    }
}

pub(super) fn draw_grid(f: &mut Frame, area: Rect, app: &mut App) -> Seen {
    let inner = Block::bordered().inner(area);
    let (gutter, columns) = gutter_and_columns(app, inner.width);
    let term_rows = inner.height.saturating_sub(1); // the first line is the ruler
    app.grid.room = Some((columns, term_rows));
    let in_ram = packed::gutter_and_columns(app, inner.width);
    app.grid.widths = [columns, in_ram.1];
    let (gutter, columns) = if app.grid.packed { in_ram } else { (gutter, columns) };
    let size = app.grid.squares();
    let (dense, cell_w) = (size.is_dense(), size.columns());
    let layout = app.prepare_grid((columns / cell_w).into(), term_rows.into());
    let geom = layout.geometry();
    let rows = screen_rows(&layout, app.grid.top_line, term_rows.into(), size);
    app.grid_hits = Some(crate::app::GridHits {
        layout: layout.clone(),
        x: inner.x + gutter,
        y: inner.y + 1,
        right: inner.right(),
        cell_w,
        geom,
        rows: rows.iter().flat_map(|r| std::iter::repeat_n(layout.line(r.first), r.rows as usize)).collect(),
    });
    let app: &App = app;
    let hilbert = matches!(geom.curve, Curve::Hilbert { .. });

    let title = match app.grid.packed {
        true => packed::title(app, inner.width.into()),
        false => format!(
            " map · {} per cell · {} per row{}{}{} ",
            format_size(geom.bytes_per_cell),
            format_size(geom.row_bytes()),
            if hilbert { " · Hilbert 8×8 tiles" } else { "" },
            if dense { " · dense" } else { "" },
            if app.grid.true_scale { " · true scale (u)" } else { "" },
        ),
    };
    f.render_widget(Block::bordered().title(title).border_style(faint()), area);
    let buf = f.buffer_mut();
    let mut painter = Painter::new(app);
    // A terminal one or two rows tall leaves the map no row inside its
    // border.
    if inner.height == 0 || inner.width == 0 {
        return painter.seen;
    }

    if layout.is_empty() {
        let msg = if app.grid.packed && app.view().first_vma().is_some() {
            packed::why_empty(app)
        } else if app.view().exited().is_some() {
            "the process exited before memlive could read its memory"
        } else {
            "reading the memory of the process…"
        };
        let y = inner.y + (inner.height > 1) as u16;
        buf.set_stringn(inner.x + 1, y, msg, inner.width.saturating_sub(1) as usize, dim());
        return painter.seen;
    }

    // Ruler: byte offset of every few cells (of every tile for Hilbert).
    // Below a page the offsets are in hex. They add straight onto the row's
    // address in the gutter, and stay exact where a size would round (1280
    // bytes reads "1.2K").
    let step = match geom.curve {
        Curve::Linear => 16 / u64::from(cell_w),
        Curve::Hilbert { side } => side * if dense { 2 } else { 1 },
    };
    // Without the gaps, a column stands for no offset.
    let ruled = if app.grid.packed { 0 } else { geom.columns };
    if app.grid.packed {
        packed::draw_left_out(buf, inner, app, &layout);
    }
    for col in (0..ruled).step_by(step as usize) {
        let x = inner.x + gutter + (col as u16) * cell_w;
        if x < inner.right() {
            let offset = geom.index_at(col, 0) * geom.bytes_per_cell;
            let label = match offset {
                0 => "+0".to_string(),
                _ if geom.bytes_per_cell < PAGE_SIZE => format!("+{offset:#x}"),
                _ => format!("+{}", format_size_short(offset)),
            };
            buf.set_stringn(x, inner.y, label, (inner.right() - x) as usize, faint());
        }
    }

    let cursor = app.grid.cursor;
    // The watched cell, if it is drawn at the current granularity.
    let watched = app.watch.as_ref().map(|w| geom.cell_base(w.addr));
    // Cells holding a thread's latest stack pointer.
    let sp_cells: std::collections::HashSet<u64> =
        app.view().threads().values().filter_map(|t| t.sp).map(|sp| geom.cell_base(sp)).collect();
    let found = app.marked_contents();
    let started = app.ripple_shown().map(|ripple| geom.cell_base(ripple.start.start));
    let borders = app.grid.borders;
    let truecolor = app.truecolor;
    let top = app.grid.top_line;
    let mut lines = Lines::new(app, &layout);
    // Owners of the line just above the first one drawn, so that contours
    // do not depend on where the screen happens to start.
    let before = top.checked_sub(1).and_then(|line| lines.cells(&painter, line));
    let mut above: Vec<Edge> = before.map_or_else(Vec::new, |cells| owners(&cells));

    let selection = app.selected_range();
    let now = app.playhead();
    // Flashes fade with time only while the moment shown follows the present.
    let fades = app.following() && app.time_moves();
    let mut fading = false;
    // The watched cell flashes for a second when it changes live.
    let watch_flash = match &app.watch {
        Some(w) if app.following() => w.changed_ns.map_or(0.0, |ts| Recent { ts, change: Change::Made }.strength(now)),
        _ => 0.0,
    };
    let outline = to_color(OUTLINE_GRAY, truecolor);
    for srow in rows {
        let sy = inner.y + 1 + srow.y as u16;
        match layout.line(srow.first) {
            Some(GridLine::Row { base, sub: 0 }) => {
                let cursor_row = cursor.is_some_and(|c| geom.row_base(c) == base);
                let addr_style = if cursor_row { Style::new().fg(Color::White).bold() } else { dim() };
                buf.set_string(inner.x, sy + size.middle(), addr_text(base, gutter as usize - 1), addr_style);
            }
            Some(GridLine::Row { .. }) => {}
            Some(GridLine::Fold { start, end, what }) => {
                let on_it = cursor.is_some_and(|c| start <= c && c < end);
                let style = on_it.then(|| cursor_style(truecolor));
                draw_fold(buf, inner, sy, &fold_labels(app, start, end, what), style);
                continue;
            }
            Some(GridLine::Packed { start }) => {
                let beside = Rect { y: sy + size.middle(), height: 1, ..inner };
                let line = cursor.and_then(|c| layout.line_of_addr(c));
                let here = line.is_some_and(|line| srow.first == line || srow.second == Some(line));
                packed::draw_names(buf, beside, &layout, (srow.first, start), srow.y == 0, here);
            }
            None => break,
        }
        // Below a fold, and where a group begins, the cells meet no other.
        if !layout.goes_on(srow.first) {
            above = vec![(None, None); geom.columns as usize];
        }
        let first = lines.cells(&painter, srow.first).unwrap_or_default();
        let first_flashes = lines.changes(srow.first);
        if !dense {
            let owners = owners(&first);
            let edges = if borders { edges_of(&above, &owners, size) } else { Vec::new() };
            for (col, slot) in first.iter().enumerate() {
                let x = inner.x + gutter + col as u16 * cell_w;
                if x + cell_w > inner.right() {
                    break;
                }
                let Some((addr, cell)) = slot else { continue };
                let look = painter.look(*addr, cell);
                let hit = look.is_some()
                    && found.is_some_and(|found| found.is_in(*addr, addr.saturating_add(geom.bytes_per_cell)));
                painter.seen.hits |= hit;
                let face = look.as_ref().map(|look| look.face(truecolor));
                let framed =
                    |frame| face.map_or(Face::Framed { frame, inside: None, rest: None }, |face| face.framed(frame));
                let recent = first_flashes.get(col).copied().flatten().filter(|r| r.strength(now) > 0.0);
                let (face, hit) = if cursor == Some(*addr) {
                    let frame =
                        SquareFrame { color: to_color(CURSOR_RGB, truecolor), sides: ("[", "]"), ink: Color::White };
                    (framed(frame), false)
                } else if watched == Some(*addr) {
                    painter.seen.watched = true;
                    let color = if watch_flash > 0.0 {
                        to_color(mix(WATCH_YELLOW, WHITE, watch_flash), truecolor)
                    } else {
                        Color::Yellow
                    };
                    (framed(SquareFrame { color, sides: ("<", ">"), ink: Color::Black }), false)
                } else if let Some(look) = look.as_ref().filter(|_| started == Some(*addr)) {
                    painter.seen.started = true;
                    let color = if size.is_large() { Color::White } else { look.color };
                    (framed(SquareFrame { color, sides: START, ink: Color::White }), false)
                } else {
                    fading |= recent.is_some();
                    let ghost = |rgb, r: Recent| Face::Ghost(to_color(ghost_rgb(rgb, r.strength(now)), truecolor));
                    let freed = recent.filter(|r| r.change == Change::Freed);
                    let face = match (&look, face) {
                        (Some(look), Some(_)) if sp_cells.contains(addr) => {
                            painter.seen.stack_pointers = true;
                            Face::Pointer(look.color)
                        }
                        (Some(look), Some(face)) => {
                            let rgb = if matches!(face, Face::Unknown(_)) { look.base } else { look.rgb };
                            match (freed, recent) {
                                // Heap memory freed where no block lives now: its
                                // ghost.
                                (Some(r), _) if cell.heap_like && cell.heap.count == 0 => ghost(rgb, r),
                                (_, Some(r)) => face.in_color(to_color(flash_rgb(rgb, r.strength(now)), truecolor)),
                                _ => face,
                            }
                        }
                        _ => freed.map_or(Face::Nothing(FAINT), |r| ghost(GHOST_GRAY, r)),
                    };
                    match face {
                        // Allocator memory that predates tracing: contents not
                        // known yet.
                        Face::Hatched(_) => painter.seen.hatched = true,
                        // Whether these pages are in RAM is not known yet: say so
                        // rather than draw them as if they were not.
                        Face::Unknown(_) => painter.seen.unscanned = true,
                        Face::Bar { .. } => {
                            let of = look.as_ref().and_then(|look| look.fill).map(|fill| fill.of);
                            painter.seen.heap_glyphs |= of == Some(FillOf::LiveBlocks);
                            painter.seen.solo_glyphs |= of == Some(FillOf::Solo);
                        }
                        _ => {}
                    }
                    (face, hit)
                };
                let edges = edges.get(col).copied().unwrap_or_default();
                Square { face, hit, edges, outline }.draw(buf, (x, sy), size);
            }
            above = owners;
        } else {
            let second = srow.second.and_then(|line| Some((lines.cells(&painter, line)?, lines.changes(line))));
            // In dense mode a cell is only a color, its shade residency as
            // everywhere. A character has no room for a contour, and
            // drawing boundary cells lighter or darker would read as more
            // or less in RAM: mapping boundaries are not drawn.
            let mut dense_color = |cells: &[Slot], flashes: &[Option<Recent>], col: usize| {
                let (addr, cell) = cells[col].as_ref()?;
                let look = painter.look(*addr, cell);
                if cursor == Some(*addr) {
                    return Some(to_color(CURSOR_RGB, truecolor));
                }
                let look = look?;
                // No room for a ghost here: freed memory only flashes.
                match flashes.get(col).copied().flatten().map(|r| r.strength(now)) {
                    Some(k) if k > 0.0 => {
                        fading = true;
                        Some(to_color(flash_rgb(look.rgb, k), truecolor))
                    }
                    _ => Some(look.color),
                }
            };
            for col in 0..first.len() {
                let x = inner.x + gutter + col as u16;
                if x >= inner.right() {
                    break;
                }
                let upper = dense_color(&first, &first_flashes, col);
                let lower = second.as_ref().and_then(|(s, f)| dense_color(s, f, col));
                // An empty half shows the terminal's background. The
                // foreground's default is the text color instead, so an
                // empty upper half above a mapped lower one is drawn with
                // the lower half block.
                let (glyph, style) = match (upper, lower) {
                    (Some(u), l) => ("▀", Style::new().fg(u).bg(l.unwrap_or(Color::Reset))),
                    (None, Some(l)) => ("▄", Style::new().fg(l).bg(Color::Reset)),
                    (None, None) => (" ", Style::new()),
                };
                put(buf, x, sy, glyph, style);
            }
            above = owners(second.as_ref().map_or(&first, |(s, _)| s));
        }
        // The selection (`v`): a bar in the gutter beside each row it
        // covers, and brackets at its two ends, in the cursor's color. Its
        // cells keep their look, whose colors, shades and bars all mean
        // something already. Cells of a Hilbert tile are not in address
        // order along a row: there the inspector alone tells.
        let covers = |&(start, end): &(u64, u64)| {
            first.iter().flatten().any(|(addr, _)| *addr < end && addr.saturating_add(geom.bytes_per_cell) > start)
        };
        if let Some((sel_start, sel_end)) = selection.filter(|_| !hilbert).filter(covers) {
            let mark = Style::new().fg(to_color(CURSOR_RGB, truecolor)).bold();
            for row in 0..size.rows() {
                put(buf, inner.x + gutter - 1, sy + row, "┃", mark);
            }
            for (col, slot) in first.iter().enumerate() {
                let x = inner.x + gutter + col as u16 * cell_w;
                let Some((addr, _)) = slot else { continue };
                if x + cell_w > inner.right() || dense || cursor == Some(*addr) {
                    continue;
                }
                if *addr == sel_start {
                    draw_bracket(buf, (x, sy), size, ["┏", "[", "┗"], mark);
                }
                // `selected_range` ends the last cell of the address
                // space at u64::MAX, as this does.
                if addr.saturating_add(geom.bytes_per_cell) == sel_end {
                    draw_bracket(buf, (x + cell_w - 1, sy), size, ["┓", "]", "┛"], mark);
                }
            }
        }
    }
    // What changes on the map with time alone: a flash that fades, the
    // watched cell's included, and a cell that moves on to an older step of
    // heat or age.
    if fades && (fading || watch_flash > 0.0) {
        app.redraw_by(std::time::Instant::now() + FADE_STEP);
    }
    if let Some(t) = painter.next_step() {
        app.redraw_by_ns(t);
    }
    painter.seen
}
