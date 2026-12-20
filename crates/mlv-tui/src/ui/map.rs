//! The map: the grid of cells, with their colors, bars and glyphs, the
//! folds between them, the contours along the mappings' boundaries, the
//! flashes of recent changes and the ghosts of freed memory.

use mlv_core::cells::{CellSummary, summarize_row};
use mlv_core::layout::{Curve, Fold, Geometry, Line as GridLine, cells_per_row_for};
use mlv_core::pages::PAGE_SIZE;
use mlv_core::units::{format_size, format_size_short};
use ratatui::Frame;
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Style};
use ratatui::widgets::Block;

use crate::app::{App, screen_rows};
use crate::flashes::{Change, Recent};
use crate::paint::{FillOf, Look, Painter, Seen};
use crate::palette::{mix, to_color};
use crate::ui::{CURSOR_RGB, KERNEL_HALF, addr_text, address_digits, cursor_style, dim, faint, put};

/// The watched cell's yellow, from which it flashes white when it changes.
const WATCH_YELLOW: (u8, u8, u8) = (230, 200, 40);

/// How a map `width` columns wide inside its border divides them: the
/// address gutter left of the grid, and the cells of a row, a power of two.
///
/// The gutter has room for every address, unless that costs the grid half
/// its cells. The `[vsyscall]` page, which x86-64 kernels map into every
/// process, takes four digits more than the program's own addresses, and at
/// some widths those are the columns the larger grid lacks. Its address is
/// shortened there (see [`addr_text`]).
pub(super) fn gutter_and_cells(app: &App, width: u16) -> (u16, u64) {
    let cell_w = if app.grid.dense { 1 } else { 2 };
    let with = |digits: usize| {
        let gutter = digits as u16 + 1;
        (gutter, cells_per_row_for((width.saturating_sub(gutter) / cell_w) as u64))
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

/// Summarizing a row once serves all of its screen lines (a Hilbert band
/// spans several).
#[derive(Default)]
struct RowCache {
    base: Option<u64>,
    cells: Vec<CellSummary>,
}

/// The ghost of freed memory where nothing lives now (`F`): the cell's outline,
/// its two sides.
pub const GHOST: (&str, &str) = ("▏", "▕");

/// The mark of a cell that held the contents `/` looked for, in the first of
/// its two characters: the second still shows the cell's color, shade and bar.
pub const HIT: &str = "•";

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

/// The latest change of each cell of one screen line, while flashes are on.
fn line_flashes(app: &App, cache: &mut FlashCache, geom: Geometry, base: u64, sub: u64) -> Vec<Option<Recent>> {
    if !app.grid.flashes {
        return Vec::new();
    }
    if cache.base != Some(base) {
        app.flashes.row(base, geom, app.playhead(), &mut cache.cells);
        cache.base = Some(base);
    }
    (0..geom.columns).map(|col| cache.cells.get(geom.index_at(col, sub) as usize).copied().flatten()).collect()
}

#[derive(Default)]
struct FlashCache {
    base: Option<u64>,
    cells: Vec<Option<Recent>>,
}

/// The cells of one screen line, as `(address, summary)` per column.
fn line_cells(
    painter: &Painter,
    app: &App,
    cache: &mut RowCache,
    geom: Geometry,
    base: u64,
    sub: u64,
) -> Vec<(u64, CellSummary)> {
    if cache.base != Some(base) {
        summarize_row(app.view(), base, geom, |v| painter.class_of(v), |v| painter.is_allocator(v), &mut cache.cells);
        cache.base = Some(base);
    }
    (0..geom.columns)
        .map(|col| {
            let idx = geom.index_at(col, sub);
            (base + idx * geom.bytes_per_cell, cache.cells.get(idx as usize).copied().unwrap_or_default())
        })
        .collect()
}

/// What a contour separates: mappings and, in cells of 16 bytes or less,
/// the blocks in them ([`CellSummary::block`]). There a contour outlines
/// each block, so that two blocks of one site stay apart where no chunk
/// header between them shows.
type Edge = (Option<u64>, Option<u64>);

fn edge(c: &CellSummary) -> Edge {
    (c.owner, c.block)
}

fn owners(cells: &[(u64, CellSummary)]) -> Vec<Edge> {
    cells.iter().map(|(_, c)| edge(c)).collect()
}

/// The two characters of a full block-mode cell, with a contour along its
/// top edge and/or its right edge. The contour is the sliver of the
/// character left empty, so it shows the terminal background: a thin dark
/// line, about two pixels in common fonts, exactly on the boundary between
/// two mappings. "▇" leaves the top eighth of a character empty and "▊" the
/// right quarter; characters are about twice as tall as wide, so both lines
/// come out equally thin. A character cannot leave both slivers empty, so a
/// cell with both edges keeps the vertical line in its second character.
fn contour_glyphs(right: bool, top: bool) -> (&'static str, &'static str) {
    match (right, top) {
        (false, false) => ("█", "█"),
        (false, true) => ("▇", "▇"),
        (true, false) => ("█", "▊"),
        (true, true) => ("▇", "▊"),
    }
}

/// The style and glyph of a cell in block mode, which the inspector also
/// shows for the cursor's cell: hatched, `??` in the color itself, or the
/// cell's bar in its shade.
pub(super) fn cell_style(look: &Look, truecolor: bool) -> (Style, &'static str) {
    let color = if look.unscanned() && !look.unknown { to_color(look.base, truecolor) } else { look.color };
    (Style::new().fg(color), look.glyph())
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
    let (gutter, cells) = gutter_and_cells(app, inner.width);
    let dense = app.grid.dense;
    let cell_w: u16 = if dense { 1 } else { 2 };
    let term_rows = inner.height.saturating_sub(1); // the first line is the ruler
    let layout = app.prepare_grid(cells, term_rows as u64);
    let geom = layout.geometry();
    let rows = screen_rows(&layout, app.grid.top_line, term_rows as u64, dense);
    app.grid_hits = Some(crate::app::GridHits {
        x: inner.x + gutter,
        y: inner.y + 1,
        right: inner.right(),
        cell_w,
        geom,
        rows: rows.iter().map(|r| layout.line(r.first)).collect(),
    });
    let app: &App = app;
    let hilbert = matches!(geom.curve, Curve::Hilbert { .. });

    let title = format!(
        " map · {} per cell · {} per row{}{}{} ",
        format_size(geom.bytes_per_cell),
        format_size(geom.row_bytes()),
        if hilbert { " · Hilbert 8×8 tiles" } else { "" },
        if dense { " · dense" } else { "" },
        if app.grid.true_scale { " · true scale (u)" } else { "" },
    );
    f.render_widget(Block::bordered().title(title).border_style(faint()), area);
    let buf = f.buffer_mut();
    let mut painter = Painter::new(app);
    // A terminal one or two rows tall leaves the map no row inside its
    // border.
    if inner.height == 0 || inner.width == 0 {
        return painter.seen;
    }

    if layout.is_empty() {
        let msg = if app.view().exited().is_some() {
            "the process exited before memlive could read its memory"
        } else {
            "reading the memory of the process…"
        };
        let y = inner.y + (inner.height > 1) as u16;
        buf.set_stringn(inner.x + 1, y, msg, inner.width.saturating_sub(1) as usize, dim());
        return painter.seen;
    }

    // Ruler: byte offset of every few columns (of every tile for Hilbert).
    // Below a page the offsets are in hex. They add straight onto the row's
    // address in the gutter, and stay exact where a size would round (1280
    // bytes reads "1.2K").
    let step = match geom.curve {
        Curve::Linear => 16 / cell_w as u64,
        Curve::Hilbert { side } => side * if dense { 2 } else { 1 },
    };
    for col in (0..geom.columns).step_by(step as usize) {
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
    let borders = app.grid.borders;
    let truecolor = app.truecolor;
    let top = app.grid.top_line;
    let mut cache = RowCache::default();
    // Owners of the line just above the first one drawn, so that contours
    // do not depend on where the screen happens to start.
    let mut above: Vec<Edge> = match top.checked_sub(1).and_then(|l| layout.line(l)) {
        Some(GridLine::Row { base, sub }) => owners(&line_cells(&painter, app, &mut cache, geom, base, sub)),
        _ => vec![(None, None); geom.columns as usize],
    };

    let selection = app.selected_range();
    let hilbert = app.grid.hilbert;
    let now = app.playhead();
    // Flashes fade with time only while the moment shown follows the present.
    let fades = app.following() && app.time_moves();
    let mut fading = false;
    let mut flash_cache = FlashCache::default();
    // The watched cell flashes for a second when it changes live.
    let watch_flash = match &app.watch {
        Some(w) if app.following() => w.changed_ns.map_or(0.0, |ts| Recent { ts, change: Change::Made }.strength(now)),
        _ => 0.0,
    };
    for (y, srow) in rows.into_iter().enumerate() {
        let sy = inner.y + 1 + y as u16;
        let (base, sub) = match layout.line(srow.first) {
            Some(GridLine::Row { base, sub }) => (base, sub),
            Some(GridLine::Fold { start, end, what }) => {
                let on_it = cursor.is_some_and(|c| start <= c && c < end);
                let style = on_it.then(|| cursor_style(truecolor));
                draw_fold(buf, inner, sy, &fold_labels(app, start, end, what), style);
                above = vec![(None, None); geom.columns as usize];
                continue;
            }
            None => break,
        };
        if sub == 0 {
            let cursor_row = cursor.is_some_and(|c| geom.row_base(c) == base);
            let addr_style = if cursor_row { Style::new().fg(Color::White).bold() } else { dim() };
            buf.set_string(inner.x, sy, addr_text(base, gutter as usize - 1), addr_style);
        }
        let first = line_cells(&painter, app, &mut cache, geom, base, sub);
        let first_flashes = line_flashes(app, &mut flash_cache, geom, base, sub);
        if !dense {
            for (col, (addr, cell)) in first.iter().enumerate() {
                let x = inner.x + gutter + col as u16 * 2;
                if x + 1 >= inner.right() {
                    break;
                }
                let look = painter.look(*addr, cell);
                let hit = look.is_some()
                    && found.is_some_and(|found| found.is_in(*addr, addr.saturating_add(geom.bytes_per_cell)));
                painter.seen.hits |= hit;
                if cursor == Some(*addr) {
                    let style = cursor_style(truecolor);
                    put(buf, x, sy, "[", style);
                    put(buf, x + 1, sy, "]", style);
                    continue;
                }
                if watched == Some(*addr) {
                    painter.seen.watched = true;
                    let bg = if watch_flash > 0.0 {
                        to_color(mix(WATCH_YELLOW, WHITE, watch_flash), truecolor)
                    } else {
                        Color::Yellow
                    };
                    let style = Style::new().fg(Color::Black).bg(bg).bold();
                    put(buf, x, sy, "<", style);
                    put(buf, x + 1, sy, ">", style);
                    continue;
                }
                let recent = first_flashes.get(col).copied().flatten().filter(|r| r.strength(now) > 0.0);
                fading |= recent.is_some();
                let Some(look) = look else {
                    match recent {
                        Some(r) if r.change == Change::Freed => {
                            let style = Style::new().fg(to_color(ghost_rgb(GHOST_GRAY, r.strength(now)), truecolor));
                            put(buf, x, sy, GHOST.0, style);
                            put(buf, x + 1, sy, GHOST.1, style);
                        }
                        _ => {
                            put(buf, x, sy, "·", faint());
                            put(buf, x + 1, sy, "·", faint());
                        }
                    }
                    continue;
                };
                if sp_cells.contains(addr) {
                    painter.seen.stack_pointers = true;
                    let style = Style::new().fg(Color::White).bg(look.color).bold();
                    put(buf, x, sy, if hit { HIT } else { "▸" }, style);
                    put(buf, x + 1, sy, "◂", style);
                    continue;
                }
                let (mut style, glyph) = cell_style(&look, truecolor);
                if let Some(r) = recent {
                    let k = r.strength(now);
                    let rgb = if look.unscanned() && !look.unknown { look.base } else { look.rgb };
                    // Heap memory freed where no block lives now: its ghost.
                    if r.change == Change::Freed && cell.heap_like && cell.heap.count == 0 {
                        let style = Style::new().fg(to_color(ghost_rgb(rgb, k), truecolor));
                        put(buf, x, sy, if hit { HIT } else { GHOST.0 }, style);
                        put(buf, x + 1, sy, GHOST.1, style);
                        continue;
                    }
                    style = style.fg(to_color(flash_rgb(rgb, k), truecolor));
                }
                if look.unknown {
                    // Allocator memory that predates tracing: contents not
                    // known yet.
                    painter.seen.hatched = true;
                } else if look.unscanned() {
                    // Whether these pages are in RAM is not known yet: say
                    // so rather than draw them as if they were not.
                    painter.seen.unscanned = true;
                } else {
                    painter.seen.heap_glyphs |= look.fill.is_some_and(|f| f.of == FillOf::LiveBlocks);
                    painter.seen.solo_glyphs |= look.fill.is_some_and(|f| f.of == FillOf::Solo);
                }
                let (a, b) = if glyph == "█" && borders {
                    let right = first.get(col + 1).is_some_and(|(_, next)| edge(next) != edge(cell));
                    let top_edge = above[col] != edge(cell);
                    contour_glyphs(right, top_edge)
                } else {
                    (glyph, glyph)
                };
                if hit {
                    // On the cell's color where that fills the character.
                    let behind = style.fg.filter(|_| glyph == "█").unwrap_or(Color::Reset);
                    put(buf, x, sy, HIT, Style::new().fg(Color::White).bg(behind));
                } else {
                    put(buf, x, sy, a, style);
                }
                put(buf, x + 1, sy, b, style);
            }
            above = owners(&first);
        } else {
            let second = srow.second.and_then(|l| match layout.line(l) {
                Some(GridLine::Row { base, sub }) => Some((
                    line_cells(&painter, app, &mut cache, geom, base, sub),
                    line_flashes(app, &mut flash_cache, geom, base, sub),
                )),
                _ => None,
            });
            // In dense mode a cell is only a color, its shade residency as
            // everywhere. A character has no room for a contour, and
            // drawing boundary cells lighter or darker would read as more
            // or less in RAM: mapping boundaries are not drawn.
            let mut dense_color = |cells: &[(u64, CellSummary)], flashes: &[Option<Recent>], col: usize| {
                let (addr, cell) = &cells[col];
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
        if let Some((sel_start, sel_end)) = selection.filter(|_| !hilbert)
            && let (Some((row_first, _)), Some((row_last, _))) = (first.first(), first.last())
            && *row_first < sel_end
            && row_last.saturating_add(geom.bytes_per_cell) > sel_start
        {
            let mark = Style::new().fg(to_color(CURSOR_RGB, truecolor)).bold();
            put(buf, inner.x + gutter - 1, sy, "┃", mark);
            let cell_w = if dense { 1 } else { 2 };
            for (col, (addr, _)) in first.iter().enumerate() {
                let x = inner.x + gutter + col as u16 * cell_w;
                if x + cell_w > inner.right() || dense || cursor == Some(*addr) {
                    continue;
                }
                if *addr == sel_start {
                    keep_bg(buf, x, sy, "[", mark);
                }
                // `selected_range` ends the last cell of the address
                // space at u64::MAX, as this does.
                if addr.saturating_add(geom.bytes_per_cell) == sel_end {
                    keep_bg(buf, x + 1, sy, "]", mark);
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
