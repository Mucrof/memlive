//! Drawing. Everything here reads the `App`; the only state it changes is
//! the grid's size and scroll position, through `App::prepare_grid`.

use mv_core::cells::{CellSummary, summarize_row};
use mv_core::layout::{Curve, Geometry, Line as GridLine, cells_per_row_for};
use mv_core::pages::{PAGE_SIZE, PageFlags};
use mv_core::units::{addr_width, format_size, format_size_short};
use mv_core::{Body, Event};
use ratatui::Frame;
use ratatui::buffer::Buffer;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Cell, Paragraph, Row, Table, TableState, Tabs, Wrap};

use crate::app::{App, HEX_ROW_BYTES, PromptKind, Tab, read_resident, screen_rows};
use crate::heapview::{Solo, arena_rows, short_name, site_name, site_rows};
use crate::history::Mode;
use crate::paint::{Painter, Seen, residency_shown};
use crate::palette::{ColorMode, Hue, InRam, PageState, ShadeSet, kind_rgb, mix, perms_label, to_color};

/// Narrowest inspector; it also takes the columns the grid cannot use,
/// up to [`INSPECTOR_MAX_WIDTH`], which leaves room for long names in the
/// legend.
const INSPECTOR_WIDTH: u16 = 40;
const INSPECTOR_MAX_WIDTH: u16 = 64;
/// Lines of the inspector kept for the description of the cursor's cell
/// when the legend is long.
const INSPECTOR_MIN_LINES: u16 = 16;
const KERNEL_HALF: u64 = 1 << 63;
/// Below this width the inspector would squeeze the grid too much.
const MIN_WIDTH_FOR_INSPECTOR: u16 = 90;

/// The cursor is bright red in every view. The kind, permission and page-state
/// palettes avoid saturated red so that it stands out; in the per-object
/// mode, whose hues come from hashes, the white brackets still tell it apart.
const CURSOR_RGB: (u8, u8, u8) = (255, 30, 30);

fn cursor_style(truecolor: bool) -> Style {
    Style::new().fg(Color::White).bg(to_color(CURSOR_RGB, truecolor)).bold()
}

fn dim() -> Style {
    Style::new().fg(Color::Indexed(244))
}

fn faint() -> Style {
    Style::new().fg(Color::Indexed(238))
}

pub fn draw(f: &mut Frame, app: &mut App) {
    let [header, tabs, body, timeline, status] = Layout::vertical([
        Constraint::Length(2),
        Constraint::Length(1),
        Constraint::Min(3),
        Constraint::Length(4),
        Constraint::Length(1),
    ])
    .areas(f.area());
    // The body goes first: drawing the grid re-fits the granularity, which
    // the header then reports.
    match app.tab {
        Tab::Map => {
            if body.width >= MIN_WIDTH_FOR_INSPECTOR {
                let side_width = inspector_width(app, body.width);
                let [grid, side] =
                    Layout::horizontal([Constraint::Min(20), Constraint::Length(side_width)]).areas(body);
                let seen = draw_map_body(f, grid, app);
                draw_inspector(f, side, app, &seen);
            } else {
                draw_map_body(f, body, app);
            }
        }
        Tab::Mappings => draw_mappings(f, body, app),
        Tab::Sites => draw_sites(f, body, app),
        Tab::Stats => draw_stats(f, body, app),
        Tab::Threads => draw_threads(f, body, app),
        Tab::Events => draw_events(f, body, app),
        Tab::Help => draw_help(f, body),
    }
    app.update_rates();
    draw_header(f, header, app);
    draw_tabs(f, tabs, app);
    draw_timeline(f, timeline, app);
    draw_status(f, status, app);
}

/// What the map draws, for the legend.
fn draw_map_body(f: &mut Frame, area: Rect, app: &mut App) -> Seen {
    if app.hex.is_some() { draw_hex(f, area, app) } else { draw_grid(f, area, app) }
}

/// Width of the address gutter left of the grid.
fn gutter_width(app: &App) -> u16 {
    let max_addr = app.view().vmas().next_back().map(|v| v.end - 1).unwrap_or(0);
    addr_width(max_addr) as u16 + 1
}

/// The grid uses a power of two of cells per row, so it rarely fills its
/// area exactly: the inspector takes what is left over, up to
/// [`INSPECTOR_MAX_WIDTH`].
fn inspector_width(app: &App, body_width: u16) -> u16 {
    let cell_w: u16 = if app.grid.dense { 1 } else { 2 };
    // Borders and gutter.
    let fixed = 2 + gutter_width(app);
    let cells = body_width.saturating_sub(INSPECTOR_WIDTH + fixed) / cell_w;
    let grid = fixed + cells_per_row_for(cells as u64) as u16 * cell_w;
    body_width.saturating_sub(grid).clamp(INSPECTOR_WIDTH, INSPECTOR_MAX_WIDTH)
}

// ----- header ------------------------------------------------------------

fn signal_name(sig: i32) -> &'static str {
    match sig {
        1 => "SIGHUP",
        2 => "SIGINT",
        3 => "SIGQUIT",
        4 => "SIGILL",
        5 => "SIGTRAP",
        6 => "SIGABRT",
        7 => "SIGBUS",
        8 => "SIGFPE",
        9 => "SIGKILL",
        10 => "SIGUSR1",
        11 => "SIGSEGV",
        12 => "SIGUSR2",
        13 => "SIGPIPE",
        14 => "SIGALRM",
        15 => "SIGTERM",
        _ => "signal",
    }
}

fn exit_text(app: &App) -> Option<String> {
    let info = app.view().exited()?;
    Some(match (info.code, info.signal) {
        (Some(code), _) => format!("exited with code {code}"),
        (None, Some(sig)) => format!("killed by {} ({sig})", signal_name(sig)),
        // Only a parent can collect a process's exit status.
        (None, None) => "exited (status unknown: not our child)".to_string(),
    })
}

fn draw_header(f: &mut Frame, area: Rect, app: &App) {
    let [line1, line2] = Layout::vertical([Constraint::Length(1), Constraint::Length(1)]).areas(area);
    let t = &app.target;
    let what = if t.cmdline.is_empty() { t.name.clone() } else { t.cmdline.clone() };
    let mode = if t.launched { "run" } else { "attach" };
    let left = Line::from(vec![
        " mviewer".bold(),
        Span::styled(format!(" · pid {} · {mode} · ", t.pid), dim()),
        Span::raw(what),
    ]);
    let state = match (&app.mode, exit_text(app)) {
        (Mode::Live, Some(text)) => Span::styled(format!("■ {text} "), Style::new().fg(Color::Red).bold()),
        (Mode::Live, None) => Span::styled("● LIVE ", Style::new().fg(Color::Green).bold()),
        (Mode::Frozen(_), _) => Span::styled("❚❚ PAUSED ", Style::new().fg(Color::Yellow).bold()),
        (Mode::History { .. }, _) => {
            Span::styled(format!("{} ", time_state(app)), Style::new().fg(Color::Yellow).bold())
        }
    };
    let zoom = format!("cell {}{} ", format_size(app.grid.bytes_per_cell), if app.grid.fit { " (fit)" } else { "" });
    let right = Line::from(vec![Span::raw("  "), state, Span::styled(zoom, dim())]);
    let right_width = (right.width() as u16).min(line1.width);
    let [left_area, right_area] =
        Layout::horizontal([Constraint::Min(0), Constraint::Length(right_width)]).areas(line1);
    f.render_widget(Paragraph::new(left), left_area);
    f.render_widget(Paragraph::new(right).alignment(Alignment::Right), right_area);

    let c = app.view().counters();
    let sz = |b: u64| format_size_short(b);
    let line = Line::from(vec![
        Span::styled(" RSS ", dim()),
        Span::raw(sz(c.rss)),
        Span::styled(format!(" (anon {} file {} shmem {})", sz(c.rss_anon), sz(c.rss_file), sz(c.rss_shmem)), dim()),
        Span::styled("  peak ", dim()),
        Span::raw(sz(c.rss_peak)),
        Span::styled("  swap ", dim()),
        Span::raw(sz(c.swap)),
        Span::styled("  VSZ ", dim()),
        Span::raw(sz(app.view().mapped_bytes())),
        Span::styled("  mappings ", dim()),
        Span::raw(app.view().vma_count().to_string()),
        Span::styled("  threads ", dim()),
        Span::raw(app.view().threads().len().to_string()),
        Span::styled(format!("  color: {}", app.color_mode.label()), dim()),
        Span::styled(
            if app.target.events.is_empty() { String::new() } else { format!("  events: {}", app.target.events) },
            dim(),
        ),
        // While allocations are traced: the live heap.
        if app.view().heap().since_ns.is_some() {
            let t = app.view().heap().total();
            let rate = if app.following() && app.heap_rate > 0.0 {
                format!(" · {}/s calls", format_count(app.heap_rate))
            } else {
                String::new()
            };
            Span::styled(
                format!(
                    "  heap {} in {} blocks{rate}{}",
                    format_size_short(t.live_bytes),
                    t.live_count,
                    cost_text(app)
                ),
                dim(),
            )
        } else {
            Span::raw("")
        },
        // While tracing, bytes that comparing with /proc found wrong.
        if app.view().is_traced() && app.view().syncs() > 0 {
            let drift = app.view().drift_bytes();
            let style = if drift == 0 { dim() } else { Style::new().fg(Color::Yellow) };
            Span::styled(format!(" · drift {}", format_size_short(drift)), style)
        } else {
            Span::raw("")
        },
        Span::styled(
            if app.target.residency.is_empty() { String::new() } else { format!("  pages: {}", app.target.residency) },
            dim(),
        ),
    ]);
    // Lost events make the map possibly wrong until the next /proc
    // snapshot corrects it: say so where it is seen.
    let lost = app.view().lost_events();
    let line = if lost > 0 {
        let mut spans = vec![Span::styled(
            format!(" DEGRADED: {lost} events lost "),
            Style::new().fg(Color::Black).bg(Color::Red).bold(),
        )];
        spans.extend(line.spans);
        Line::from(spans)
    } else {
        line
    };
    f.render_widget(Paragraph::new(line), line2);
}

/// What tracing allocations costs the program, as measured by the agent:
/// time per call, the share of a core that adds up to, and the time threads
/// waited for mviewer to make room in their rings.
fn cost_text(app: &App) -> String {
    let Some(c) = app.view().tracer_cost() else { return String::new() };
    if c.calls_per_s < 1.0 {
        return format!(" · tracing {:.0} ns/call", c.ns_per_call);
    }
    let pct = |cores: f64| {
        let p = cores * 100.0;
        if p < 10.0 { format!("{p:.1}%") } else { format!("{p:.0}%") }
    };
    let mut text = format!(" · tracing {:.0} ns/call = {} of a core", c.ns_per_call, pct(c.cores - c.blocked_cores));
    if c.blocked_cores >= 0.001 {
        text.push_str(&format!(" + {} waiting for mviewer", pct(c.blocked_cores)));
    }
    text
}

fn draw_tabs(f: &mut Frame, area: Rect, app: &App) {
    let titles = Tab::ALL.iter().enumerate().map(|(i, t)| format!("{} {}", i + 1, t.title()));
    let selected = Tab::ALL.iter().position(|t| *t == app.tab).unwrap_or(0);
    f.render_widget(
        Tabs::new(titles)
            .select(selected)
            .style(dim())
            .highlight_style(Style::new().fg(Color::White).bold().underlined()),
        area,
    );
}

// ----- the grid ----------------------------------------------------------

/// Glyph for a cell's mapped fraction: the "defragmenter" shading.
fn fill_glyph(fill: f64) -> &'static str {
    if fill >= 1.0 {
        "█"
    } else if fill >= 0.75 {
        "▓"
    } else if fill >= 0.5 {
        "▒"
    } else if fill > 0.0 {
        "░"
    } else {
        "·"
    }
}

fn put(buf: &mut Buffer, x: u16, y: u16, symbol: &str, style: Style) {
    if let Some(cell) = buf.cell_mut((x, y)) {
        cell.set_symbol(symbol).set_style(style);
    }
}

/// Whether the glyph of a cell shows its share in live blocks rather than
/// its mapped share: inside the allocator's memory, while allocations are
/// traced, where that tells more than "all of it is mapped".
fn shows_heap_fill(cell: &CellSummary) -> bool {
    cell.heap_like && !cell.unknown
}

/// Summarizing a row once serves all of its screen lines (a Hilbert band
/// spans several).
#[derive(Default)]
struct RowCache {
    base: Option<u64>,
    cells: Vec<CellSummary>,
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
        summarize_row(app.view(), base, geom, |v| painter.class_of(v), &mut cache.cells);
        cache.base = Some(base);
    }
    (0..geom.columns)
        .map(|col| {
            let idx = geom.index_at(col, sub);
            (base + idx * geom.bytes_per_cell, cache.cells.get(idx as usize).copied().unwrap_or_default())
        })
        .collect()
}

fn owners(cells: &[(u64, CellSummary)]) -> Vec<Option<u64>> {
    cells.iter().map(|(_, c)| c.owner).collect()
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

fn draw_gap(buf: &mut Buffer, inner: Rect, sy: u16, start: u64, end: u64) {
    let width = inner.width.saturating_sub(1) as usize;
    // Address 2^63 is non-canonical with both 4- and 5-level paging, so a
    // gap containing it runs from the end of user space through the hole
    // into the kernel's half.
    let label = if start < KERNEL_HALF && end > KERNEL_HALF {
        format!(" {} unmapped (end of user space; hole and kernel half) ", format_size(end - start))
    } else {
        format!(" {} unmapped ", format_size(end - start))
    };
    let side = width.saturating_sub(label.chars().count()) / 2;
    let text = format!("{}{label}{}", "┄".repeat(side), "┄".repeat(width.saturating_sub(side + label.chars().count())));
    buf.set_stringn(inner.x + 1, sy, text, width, faint());
}

fn draw_grid(f: &mut Frame, area: Rect, app: &mut App) -> Seen {
    let inner = Block::bordered().inner(area);
    let gutter = gutter_width(app);
    let aw = gutter - 1;
    let dense = app.grid.dense;
    let cell_w: u16 = if dense { 1 } else { 2 };
    let avail = inner.width.saturating_sub(gutter) / cell_w;
    let term_rows = inner.height.saturating_sub(1); // the first line is the ruler
    let layout = app.prepare_grid(cells_per_row_for(avail as u64), term_rows as u64);
    let app: &App = app;
    let geom = layout.geometry();
    let hilbert = matches!(geom.curve, Curve::Hilbert { .. });

    let title = format!(
        " map · {} per cell · {} per row{}{} ",
        format_size(geom.bytes_per_cell),
        format_size(geom.row_bytes()),
        if hilbert { " · Hilbert 8×8 tiles" } else { "" },
        if dense { " · dense" } else { "" },
    );
    f.render_widget(Block::bordered().title(title).border_style(faint()), area);
    let buf = f.buffer_mut();
    let mut painter = Painter::new(app);

    if layout.is_empty() {
        let msg = if app.view().exited().is_some() {
            "the process exited before any mapping was read"
        } else {
            "waiting for the first snapshot…"
        };
        buf.set_string(inner.x + 1, inner.y + 1, msg, dim());
        return painter.seen;
    }

    // Ruler: byte offset of every few columns (of every tile for Hilbert).
    let step = match geom.curve {
        Curve::Linear => 16 / cell_w as u64,
        Curve::Hilbert { side } => side * if dense { 2 } else { 1 },
    };
    for col in (0..geom.columns).step_by(step as usize) {
        let x = inner.x + gutter + (col as u16) * cell_w;
        if x < inner.right() {
            let offset = geom.index_at(col, 0) * geom.bytes_per_cell;
            let label = if offset == 0 { "+0".to_string() } else { format!("+{}", format_size_short(offset)) };
            buf.set_stringn(x, inner.y, label, (inner.right() - x) as usize, faint());
        }
    }

    let cursor = app.grid.cursor;
    // The watched cell, if it is drawn at the current granularity.
    let watched = app.watch.as_ref().map(|w| geom.cell_base(w.addr));
    // Cells holding a thread's latest stack pointer.
    let sp_cells: std::collections::HashSet<u64> =
        app.view().threads().values().filter_map(|t| t.sp).map(|sp| geom.cell_base(sp)).collect();
    let borders = app.grid.borders;
    let truecolor = app.truecolor;
    let top = app.grid.top_line;
    let mut cache = RowCache::default();
    // Owners of the line just above the first one drawn, so that contours
    // do not depend on where the screen happens to start.
    let mut above: Vec<Option<u64>> = match top.checked_sub(1).and_then(|l| layout.line(l)) {
        Some(GridLine::Row { base, sub }) => owners(&line_cells(&painter, app, &mut cache, geom, base, sub)),
        _ => vec![None; geom.columns as usize],
    };

    for (y, srow) in screen_rows(&layout, top, term_rows as u64, dense).into_iter().enumerate() {
        let sy = inner.y + 1 + y as u16;
        let (base, sub) = match layout.line(srow.first) {
            Some(GridLine::Row { base, sub }) => (base, sub),
            Some(GridLine::Gap { start, end }) => {
                draw_gap(buf, inner, sy, start, end);
                above = vec![None; geom.columns as usize];
                continue;
            }
            None => break,
        };
        if sub == 0 {
            let cursor_row = cursor.is_some_and(|c| geom.row_base(c) == base);
            let addr_style = if cursor_row { Style::new().fg(Color::White).bold() } else { dim() };
            buf.set_string(inner.x, sy, format!("{base:0w$x}", w = aw as usize), addr_style);
        }
        let first = line_cells(&painter, app, &mut cache, geom, base, sub);
        if !dense {
            for (col, (addr, cell)) in first.iter().enumerate() {
                let x = inner.x + gutter + col as u16 * 2;
                if x + 1 >= inner.right() {
                    break;
                }
                let look = painter.look(*addr, cell);
                if cursor == Some(*addr) {
                    let style = cursor_style(truecolor);
                    put(buf, x, sy, "[", style);
                    put(buf, x + 1, sy, "]", style);
                    continue;
                }
                if watched == Some(*addr) {
                    painter.seen.watched = true;
                    let style = Style::new().fg(Color::Black).bg(Color::Yellow).bold();
                    put(buf, x, sy, "<", style);
                    put(buf, x + 1, sy, ">", style);
                    continue;
                }
                let Some(look) = look else {
                    put(buf, x, sy, "·", faint());
                    put(buf, x + 1, sy, "·", faint());
                    continue;
                };
                let color = look.color;
                if sp_cells.contains(addr) {
                    painter.seen.stack_pointers = true;
                    let style = Style::new().fg(Color::White).bg(color).bold();
                    put(buf, x, sy, "▸", style);
                    put(buf, x + 1, sy, "◂", style);
                    continue;
                }
                if cell.unknown {
                    // Allocator memory that predates tracing: contents not
                    // known yet.
                    painter.seen.hatched = true;
                    put(buf, x, sy, "╱", Style::new().fg(color));
                    put(buf, x + 1, sy, "╱", Style::new().fg(color));
                    continue;
                }
                if look.unscanned() {
                    // Whether these pages are in RAM is not known yet: say
                    // so rather than draw them as if they were not.
                    painter.seen.unscanned = true;
                    let style = Style::new().fg(to_color(look.base, truecolor));
                    put(buf, x, sy, "?", style);
                    put(buf, x + 1, sy, "?", style);
                    continue;
                }
                // Bloat has no live block by definition, and memory that
                // shrank since the baseline often has none left: their glyph
                // shows how much of the cell is mapped, so that they are
                // solid patches of color rather than dots.
                let heap_fill = shows_heap_fill(cell) && !matches!(look.hue, Hue::Bloat | Hue::Shrank);
                painter.seen.heap_glyphs |= heap_fill;
                let bytes = if heap_fill { cell.heap.allocated } else { cell.mapped };
                let fill = bytes as f64 / geom.bytes_per_cell as f64;
                let (a, b) = if fill >= 1.0 && borders {
                    let right = first.get(col + 1).is_some_and(|(_, next)| next.owner != cell.owner);
                    let top_edge = above[col] != cell.owner;
                    contour_glyphs(right, top_edge)
                } else {
                    let g = fill_glyph(fill);
                    (g, g)
                };
                put(buf, x, sy, a, Style::new().fg(color));
                put(buf, x + 1, sy, b, Style::new().fg(color));
            }
            above = owners(&first);
        } else {
            let second = srow.second.and_then(|l| match layout.line(l) {
                Some(GridLine::Row { base, sub }) => Some(line_cells(&painter, app, &mut cache, geom, base, sub)),
                _ => None,
            });
            // In dense mode a cell is only a color: its shade is residency
            // as everywhere, and since a character has no room for a
            // contour, cells on a mapping boundary are drawn lighter
            // (darker would read as "not in RAM").
            let mut dense_color = |cells: &[(u64, CellSummary)], col: usize, above_owner: Option<u64>| {
                let (addr, cell) = &cells[col];
                let look = painter.look(*addr, cell);
                if cursor == Some(*addr) {
                    return Some(to_color(CURSOR_RGB, truecolor));
                }
                let look = look?;
                let boundary = (col > 0 && cells[col - 1].1.owner != cell.owner) || above_owner != cell.owner;
                Some(if borders && boundary {
                    to_color(mix(look.rgb, (255, 255, 255), DENSE_EDGE_LIGHTEN), truecolor)
                } else {
                    look.color
                })
            };
            for col in 0..first.len() {
                let x = inner.x + gutter + col as u16;
                if x >= inner.right() {
                    break;
                }
                let upper = dense_color(&first, col, above[col]);
                let lower = second.as_ref().and_then(|s| dense_color(s, col, first[col].1.owner));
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
            above = owners(second.as_ref().unwrap_or(&first));
        }
    }
    painter.seen
}

/// How much lighter dense mode draws a cell on a mapping boundary.
const DENSE_EDGE_LIGHTEN: f64 = 0.35;

// ----- hex view ----------------------------------------------------------

fn draw_hex(f: &mut Frame, area: Rect, app: &mut App) -> Seen {
    let mut seen = Seen { hex: true, ..Seen::default() };
    let block = Block::bordered()
        .title(" memory · hjkl move · f follow pointer · Backspace back · g address · x close ")
        .border_style(faint());
    let inner = block.inner(area);
    f.render_widget(block, area);
    let rows = inner.height.saturating_sub(2) as u64;
    app.hex_set_rows(rows.max(1));
    let Some(hex) = app.hex.clone() else { return seen };
    let truecolor = app.truecolor;
    let memory = app.memory.as_deref();
    let buf = f.buffer_mut();
    // One read per visible page per frame, of resident pages only.
    let mut pages: std::collections::HashMap<u64, Result<Vec<u8>, String>> = std::collections::HashMap::new();
    let mut last_note_page = None;
    for i in 0..rows {
        let addr = hex.top + i * HEX_ROW_BYTES;
        let sy = inner.y + i as u16;
        let page = addr - addr % PAGE_SIZE;
        buf.set_string(inner.x, sy, format!("{addr:016x}"), dim());
        let x0 = inner.x + 18;
        if app.view().vma_at(addr).is_none() {
            buf.set_string(x0, sy, "unmapped", faint());
            continue;
        }
        let data = pages.entry(page).or_insert_with(|| read_resident(app.view(), memory, page, PAGE_SIZE as usize));
        match data {
            Ok(bytes) => {
                let off = (addr - page) as usize;
                let line = &bytes[off..off + HEX_ROW_BYTES as usize];
                for word in 0..2 {
                    let w_addr = addr + word * 8;
                    let w = &line[word as usize * 8..word as usize * 8 + 8];
                    let value = u64::from_le_bytes(w.try_into().expect("8 bytes"));
                    // A value that points into a mapping is probably a pointer:
                    // color it like its target and underline it.
                    let mut style = match app.view().vma_at(value) {
                        Some(t) if value != 0 => {
                            *seen.hues.entry(Hue::Kind(t.kind)).or_default() += 1;
                            Style::new().fg(to_color(kind_rgb(t.kind), truecolor)).add_modifier(Modifier::UNDERLINED)
                        }
                        _ if value == 0 => faint(),
                        _ => Style::new(),
                    };
                    if w_addr == hex.cursor {
                        style = cursor_style(truecolor);
                    }
                    let text = w.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ");
                    buf.set_string(x0 + word as u16 * 25, sy, text, style);
                }
                let ascii: String =
                    line.iter().map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { '.' }).collect();
                buf.set_string(x0 + 51, sy, format!("|{ascii}|"), dim());
            }
            Err(msg) => {
                buf.set_string(x0, sy, "·· ".repeat(8).trim_end(), faint());
                buf.set_string(x0 + 25, sy, "·· ".repeat(8).trim_end(), faint());
                if last_note_page != Some(page) {
                    buf.set_stringn(x0 + 51, sy, msg.as_str(), inner.right().saturating_sub(x0 + 51) as usize, dim());
                    last_note_page = Some(page);
                }
                if hex.cursor >= addr && hex.cursor < addr + HEX_ROW_BYTES {
                    buf.set_string(x0 + ((hex.cursor - addr) / 8) as u16 * 25, sy, "▒▒", Style::new().fg(Color::White));
                }
            }
        }
    }
    let footer = match app.hex_word() {
        Ok(v) => {
            let target = app
                .view()
                .vma_at(v)
                .map(|t| format!("  → {} +{:#x}", t.display_name(), v - t.start))
                .unwrap_or_default();
            format!("{:#x}: u64 {v}  i64 {}  f64 {:e}  hex {v:#x}{target}", hex.cursor, v as i64, f64::from_bits(v))
        }
        Err(e) => format!("{:#x}: {e}", hex.cursor),
    };
    buf.set_stringn(
        inner.x,
        inner.bottom().saturating_sub(1),
        footer,
        inner.width as usize,
        Style::new().fg(Color::Yellow),
    );
    seen
}

// ----- inspector ---------------------------------------------------------

fn kv(key: &str, value: impl Into<String>) -> Line<'static> {
    Line::from(vec![Span::styled(format!("{key:<8}"), dim()), Span::raw(value.into())])
}

fn draw_inspector(f: &mut Frame, area: Rect, app: &App, seen: &Seen) {
    let block = Block::bordered().title(" inspect ").border_style(faint());
    let inner = block.inner(area);
    f.render_widget(block, area);
    let budget = inner.height.saturating_sub(INSPECTOR_MIN_LINES).max(6) as usize;
    let legend = legend_lines(app, seen, inner.width as usize, budget);
    let [top, bottom] =
        Layout::vertical([Constraint::Min(4), Constraint::Length(legend.len() as u16 + 1)]).areas(inner);

    let mut lines: Vec<Line> = Vec::new();
    let geom = app.geometry();
    // With the hex view open, describe the word under the hex cursor.
    let (cursor, cell_bytes) = match &app.hex {
        Some(h) => (Some(h.cursor), 8),
        None => (app.grid.cursor, geom.bytes_per_cell),
    };
    if let Some(cursor) = cursor {
        let cell_end = cursor.saturating_add(cell_bytes);
        lines.push(Line::from(vec![Span::styled("cursor  ", dim()), Span::raw(format!("{cursor:#x}")).bold()]));
        lines.push(kv("cell", format!("{} [{:#x} …", format_size(cell_bytes), cursor)));
        lines.push(kv("", format!("…{cell_end:#x})")));
        lines.extend(page_lines(app, cursor, cell_end));
        lines.extend(block_lines(app, cursor, cell_end));
        lines.push(Line::raw(""));
        let at_start = app.view().vma_at(cursor);
        let shown = at_start.or_else(|| app.view().overlapping(cursor, cell_end).next());
        match shown {
            Some(v) => {
                if at_start.is_none() {
                    lines.push(Line::styled("(cell start unmapped; first mapping in it)", dim()));
                }
                lines.push(Line::from(vec![
                    Span::styled("mapping ", dim()),
                    Span::raw(v.display_name().to_string()).bold(),
                ]));
                lines.push(kv("range", format!("{:#x}", v.start)));
                lines.push(kv("", format!("…{:#x}", v.end)));
                lines.push(kv("size", format!("{}  {}  {}", format_size(v.len()), v.perms, v.kind.label())));
                lines.extend(stack_lines(app, cursor, v));
                if v.is_file_backed() {
                    lines.push(kv("file", format!("offset {:#x}", v.offset)));
                    lines.push(kv("", format!("dev {:02x}:{:02x} inode {}", v.dev.0, v.dev.1, v.inode)));
                }
                let in_ram = app.view().residency().counts(v.start, v.end);
                if in_ram.known > 0 {
                    lines.push(kv(
                        "in RAM",
                        format!(
                            "{} of {}",
                            format_size_short(in_ram.resident() * PAGE_SIZE),
                            format_size_short(v.len())
                        ),
                    ));
                }
                match app.view().usage(v) {
                    Some(u) => {
                        lines
                            .push(kv("RSS", format!("{}  PSS {}", format_size_short(u.rss), format_size_short(u.pss))));
                        lines.push(kv(
                            "",
                            format!("anon {}  swap {}", format_size_short(u.anonymous), format_size_short(u.swap)),
                        ));
                        lines.push(kv(
                            "",
                            format!("private {}  shared {}", format_size_short(u.private), format_size_short(u.shared)),
                        ));
                        if u.anon_huge > 0 {
                            lines.push(kv("THP", format_size_short(u.anon_huge)));
                        }
                    }
                    None if app.view().has_usage() => lines.push(kv("RSS", "changed since last smaps sample")),
                    None => lines.push(kv("RSS", "no smaps sample (disabled or pending)")),
                }
            }
            None => {
                lines.push(Line::styled("nothing mapped in this cell", dim()));
                if let Some(p) = app.view().prev_vma(cursor) {
                    lines.push(kv("before", format!("{} ends", p.display_name())));
                    lines.push(kv("", format!("{} below", format_size(cursor.saturating_sub(p.end)))));
                }
                if let Some(n) = app.view().next_vma(cursor) {
                    lines.push(kv("after", format!("{} starts", n.display_name())));
                    lines.push(kv("", format!("{} above", format_size(n.start - cursor))));
                }
            }
        }
        let touching: Vec<_> = app.view().overlapping(cursor, cell_end).collect();
        if touching.len() > 1 {
            lines.push(Line::raw(""));
            lines.push(Line::styled(format!("{} mappings share this cell:", touching.len()), dim()));
            for v in touching.iter().take(8) {
                lines.push(Line::raw(format!(
                    " {} {} {}",
                    format_size_short(v.len()),
                    v.perms,
                    v.display_name().rsplit('/').next().unwrap_or("")
                )));
            }
            if touching.len() > 8 {
                lines.push(Line::styled(format!(" … and {} more", touching.len() - 8), dim()));
            }
        }
    } else {
        lines.push(Line::styled("no data yet", dim()));
    }
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), top);
    f.render_widget(Paragraph::new(legend), bottom);
}

/// The traced heap blocks in the cursor's cell: for a small cell each block
/// with its size, age, thread and site; for a large one the totals.
fn block_lines(app: &App, start: u64, end: u64) -> Vec<Line<'static>> {
    let heap = app.view().heap();
    if heap.since_ns.is_none() {
        return Vec::new();
    }
    let s = heap.summary(start, end);
    let mut lines = Vec::new();
    if s.allocated == 0 && s.known_free == 0 {
        return lines;
    }
    lines.push(kv(
        "heap",
        format!(
            "{} in {} blocks, {} known free",
            format_size_short(s.allocated),
            s.count,
            format_size_short(s.known_free)
        ),
    ));
    if end - start > 64 * 1024 {
        if s.allocated > 0 {
            lines.push(kv("mostly", short_name(&site_name(heap, s.top_stack)).to_string()));
        }
        return lines;
    }
    let now = app.view().last_ts_ns();
    let blocks: Vec<_> = heap.overlapping(start, end).collect();
    for (a, al) in blocks.iter().take(5) {
        let age = now.saturating_sub(al.born_ns) as f64 / 1e9;
        lines.push(Line::from(vec![
            Span::styled(format!("{a:#x} "), Style::new().fg(Color::White)),
            Span::raw(format!("{} ", format_size_short(al.size))),
            Span::styled(format!("{age:.1}s t{}", al.tid), dim()),
        ]));
        lines.push(Line::styled(format!("  {}", short_name(&site_name(heap, al.stack))), dim()));
    }
    if blocks.len() > 5 {
        lines.push(Line::styled(format!("… and {} more blocks", blocks.len() - 5), dim()));
    }
    lines
}

fn thread_label(app: &App, tid: u32) -> String {
    match app.view().threads().get(&tid) {
        Some(t) => format!("{tid} {}", t.name),
        None => tid.to_string(),
    }
}

/// What the inspector says about a thread stack under the cursor: whose it
/// is, and how deep the thread uses it. A stack grows down from its end.
fn stack_lines(app: &App, cursor: u64, v: &mv_core::Vma) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let depth = |tid: u32, top: u64| {
        let t = app.view().threads().get(&tid)?;
        let now = t.sp.filter(|sp| *sp <= top).map(|sp| format_size_short(top - sp))?;
        let deepest = t.sp_lowest.filter(|sp| *sp <= top).map(|sp| format_size_short(top - sp)).unwrap_or_default();
        Some(kv("depth", format!("{now} now, {deepest} deepest")))
    };
    if v.name.as_deref() == Some("[stack]") {
        lines.push(kv("thread", format!("{} (main)", thread_label(app, app.target.pid))));
        lines.extend(depth(app.target.pid, v.end));
        return lines;
    }
    let Some(st) = app.view().stack_in_mapping_of(cursor) else { return lines };
    let who = match st.owner {
        Some(tid) => thread_label(app, tid),
        None => format!("none: cached by glibc (last {})", thread_label(app, st.last_owner)),
    };
    if cursor >= st.end {
        lines.push(kv("part", "thread descriptor and static TLS"));
    } else if st.exact {
        lines.push(kv("part", format!("thread stack, {}", format_size_short(st.end - st.start))));
    } else {
        // Created before tracing started: bounds are the whole mapping.
        lines.push(kv("part", format!("thread stack, {} mapping", format_size_short(st.end - st.start))));
    }
    lines.push(kv("thread", who));
    if let Some(tid) = st.owner {
        lines.extend(depth(tid, st.end));
    }
    lines
}

/// Residency of the cursor's cell: one page described exactly, or counts.
fn page_lines(app: &App, start: u64, end: u64) -> Vec<Line<'static>> {
    let page_start = start - start % PAGE_SIZE;
    let page_end = end.next_multiple_of(PAGE_SIZE);
    let mapped: u64 =
        app.view().overlapping(page_start, page_end).map(|v| v.end.min(page_end) - v.start.max(page_start)).sum();
    let mapped_pages = mapped / PAGE_SIZE;
    if mapped_pages == 0 {
        return Vec::new();
    }
    if mapped_pages == 1 {
        let text = match app.view().residency().page(page_start) {
            None => "not scanned yet".to_string(),
            Some(f) => {
                let mut parts = Vec::new();
                if f.has(PageFlags::PRESENT) {
                    parts.push(if f.has(PageFlags::ZERO) { "zero page" } else { "in RAM" });
                } else if f.has(PageFlags::SWAPPED) {
                    parts.push("swapped out");
                } else {
                    parts.push("not resident");
                }
                if f.has(PageFlags::FILE) {
                    parts.push("file/shared");
                }
                if f.has(PageFlags::HUGE) {
                    parts.push("huge page");
                }
                if f.has(PageFlags::GUARD) {
                    parts.push("guard");
                }
                parts.join(", ")
            }
        };
        return vec![kv("page", text)];
    }
    let c = app.view().residency().counts(page_start, page_end);
    if c.known == 0 {
        return vec![kv("pages", format!("{mapped_pages} mapped, not scanned yet"))];
    }
    let mut out = vec![kv("pages", format!("{}/{} in RAM", c.resident(), mapped_pages))];
    let mut extra = Vec::new();
    for (n, label) in [(c.swapped, "swapped"), (c.zero, "zero"), (c.huge, "THP"), (c.file, "file")] {
        if n > 0 {
            extra.push(format!("{n} {label}"));
        }
    }
    if c.known < mapped_pages {
        extra.push(format!("{} unscanned", mapped_pages - c.known));
    }
    if !extra.is_empty() {
        out.push(kv("", extra.join(", ")));
    }
    out
}

/// The neutral color the legend shows the residency steps in.
const LEGEND_NEUTRAL: (u8, u8, u8) = (215, 215, 215);

/// What a hue stands for, in words.
fn hue_label(app: &App, hue: &Hue) -> String {
    match hue {
        Hue::Kind(k) => k.label().to_string(),
        Hue::Perms(key) => perms_label(*key),
        Hue::Anonymous => "anonymous memory".to_string(),
        Hue::Object { name, .. } if name.starts_with('/') => name.rsplit('/').next().unwrap_or(name).to_string(),
        Hue::Object { name, .. } => name.to_string(),
        Hue::Page(p) => p.label().to_string(),
        Hue::Site { name, .. } => short_name(name).to_string(),
        Hue::Thread { tid, .. } => {
            format!("{}{}", thread_label(app, *tid), if *tid == app.target.pid { " (main)" } else { "" })
        }
        Hue::Arena { id, .. } => id.label(),
        Hue::Bloat => "free but in RAM (bloat)".to_string(),
        Hue::UnknownHeap => "heap from before tracing".to_string(),
        Hue::NoBlock => "no live block".to_string(),
        Hue::SoloOther => "other blocks (solo)".to_string(),
        Hue::Grew => "grew".to_string(),
        Hue::Shrank => "shrank".to_string(),
        Hue::Same => "unchanged".to_string(),
    }
}

/// The two characters that stand for a hue in the legend, drawn as the map
/// draws it. Where brightness shows residency, the first is the color in
/// RAM and the second the color not in RAM, so that a dark cell can be
/// matched to its entry as easily as a bright one.
fn swatch(hue: &Hue, shading: bool, truecolor: bool) -> Vec<Span<'static>> {
    let shades = ShadeSet::new(hue.rgb(), truecolor);
    let style = |step| Style::new().fg(shades.color(step));
    match hue {
        Hue::UnknownHeap => vec![Span::styled("╱╱", style(InRam::All))],
        Hue::Page(PageState::Unknown) => vec![Span::styled("??", style(InRam::All))],
        _ if shading && hue.shows_residency() => {
            vec![Span::styled("█", style(InRam::All)), Span::styled("█", style(InRam::None))]
        }
        _ => vec![Span::styled("██", style(InRam::All))],
    }
}

/// The legend: what every color and glyph on screen means. It is built from
/// what the frame drew, so it neither explains colors that are not there nor
/// leaves out one that is. At most `budget` lines of `width` characters.
fn legend_lines(app: &App, seen: &Seen, width: usize, budget: usize) -> Vec<Line<'static>> {
    let truecolor = app.truecolor;
    let shading = !seen.hex && residency_shown(app);
    let dense = app.grid.dense && !seen.hex;
    let title = if seen.hex {
        "pointers: colored by the kind they point to".to_string()
    } else {
        match (&app.diff, app.color_mode) {
            (Some(b), ColorMode::Diff) => format!("color: live bytes since +{:.1}s (d)", app.timeline.rel(b.ts_ns)),
            _ => format!("color: {} (c)", app.color_mode.label()),
        }
    };
    let header = vec![Line::styled(clip(&title, width), Style::new().fg(Color::White).bold())];

    // One entry per hue drawn: the many generated colors (files, sites,
    // threads, arenas) one per line, by how much of the screen they cover;
    // the fixed palettes in their own order, two per line when they fit.
    let entry = |hue: &Hue, room: usize| {
        let mut spans = swatch(hue, shading, truecolor);
        spans.push(Span::styled(format!(" {}", clip(&hue_label(app, hue), room.saturating_sub(3))), dim()));
        spans
    };
    let mut keyed: Vec<(&Hue, u64)> = seen.hues.iter().filter(|(h, _)| h.is_keyed()).map(|(h, n)| (h, *n)).collect();
    keyed.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    let mut fixed: Vec<&Hue> = seen.hues.keys().filter(|h| !h.is_keyed()).collect();
    fixed.sort();
    // Each line with the number of hues it explains.
    let mut entries: Vec<(Line<'static>, usize)> =
        keyed.iter().map(|(h, _)| (Line::from(entry(h, width)), 1)).collect();
    let half = width / 2;
    if fixed.iter().all(|h| hue_label(app, h).chars().count() + 4 <= half) {
        for pair in fixed.chunks(2) {
            let mut spans = Vec::new();
            for h in pair {
                let mut e = entry(h, half);
                let used: usize = e.iter().map(|s| s.width()).sum();
                e.push(Span::raw(" ".repeat(half.saturating_sub(used))));
                spans.extend(e);
            }
            entries.push((Line::from(spans), pair.len()));
        }
    } else {
        entries.extend(fixed.iter().map(|h| (Line::from(entry(h, width)), 1)));
    }

    let mut footer: Vec<Line<'static>> = Vec::new();
    let note = |text: &str| Line::styled(clip(text, width), dim());
    if seen.hex {
        footer.push(note("underlined: points into a mapping (f follows)"));
    } else if app.color_mode != ColorMode::Pages {
        if shading {
            let mut spans = vec![Span::styled("in RAM ", dim())];
            for step in InRam::STEPS {
                spans.push(Span::styled("██", Style::new().fg(to_color(step.apply(LEGEND_NEUTRAL), truecolor))));
                spans.push(Span::styled(format!(" {} ", step.label()), dim()));
            }
            spans.push(Span::styled("(o)", dim()));
            footer.push(Line::from(spans));
        } else if !app.grid.shading {
            footer.push(note("in RAM: not shown (o shows it)"));
        } else {
            footer.push(note("in RAM: not known, no page scanned yet"));
        }
    }
    if !seen.hex && !dense {
        footer.push(note("mapped █ all ▓ ¾ ▒ ½ ░ less · none"));
        if seen.heap_glyphs {
            footer.push(note("  in heaps: share in live blocks"));
        }
        if seen.hatched && !seen.hues.contains_key(&Hue::UnknownHeap) {
            footer.push(note("╱╱ heap from before tracing"));
        }
        if seen.unscanned {
            footer.push(note("?? pages not scanned yet"));
        }
    }
    if dense {
        footer.push(note("dense: color only, no glyphs (D)"));
        if seen.steps.contains(&InRam::Unscanned) {
            footer.push(note("dark also: pages not scanned yet"));
        }
    }
    if app.grid.borders && !seen.hex {
        footer.push(note(if dense { "lighter: mapping boundary (b)" } else { "thin dark line: mapping boundary (b)" }));
    }
    if seen.stack_pointers {
        footer.push(note("▸◂ where a thread's stack pointer is"));
    }
    if seen.watched {
        footer.push(note("<> the watched cell (w)"));
    }
    if let Some(solo) = &app.solo {
        let who = match solo {
            Solo::Site(name) => short_name(name).to_string(),
            Solo::Thread(tid) => format!("thread {tid}"),
        };
        footer.push(note(&format!("solo: {who} (s ends it)")));
    }

    // Too long: keep at least a few entries, dropping the last notes first,
    // then shorten the list of entries.
    let min_entries = entries.len().min(3);
    while header.len() + min_entries + footer.len() > budget && !footer.is_empty() {
        footer.pop();
    }
    let room = budget.saturating_sub(header.len() + footer.len());
    let mut lines = header;
    if entries.len() > room {
        let shown = room.saturating_sub(1);
        let hidden: usize = entries[shown..].iter().map(|(_, n)| n).sum();
        lines.extend(entries.into_iter().take(shown).map(|(l, _)| l));
        lines.push(note(&format!("… and {hidden} more colors on screen")));
    } else {
        lines.extend(entries.into_iter().map(|(l, _)| l));
    }
    lines.extend(footer);
    lines
}

/// `text` cut to `width` characters, with an ellipsis if it was longer.
fn clip(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        return text.to_string();
    }
    let mut out: String = text.chars().take(width.saturating_sub(1)).collect();
    out.push('…');
    out
}

// ----- tables ------------------------------------------------------------

fn table_block(title: String) -> Block<'static> {
    Block::bordered().title(title).border_style(faint())
}

fn draw_mappings(f: &mut Frame, area: Rect, app: &mut App) {
    let rows_visible = area.height.saturating_sub(3) as u64;
    app.grid.rows_visible = rows_visible.max(1);
    let aw = addr_width(app.view().vmas().next_back().map(|v| v.end - 1).unwrap_or(0));
    let total = app.view().vma_count();
    let rows: Vec<Row> = app
        .sorted_mappings()
        .into_iter()
        .map(|v| {
            let u = app.view().usage(v);
            let num =
                |f: fn(&mv_core::VmaUsage) -> u64| u.map(|u| format_size_short(f(u))).unwrap_or_else(|| "-".into());
            let color = to_color(kind_rgb(v.kind), app.truecolor);
            Row::new(vec![
                Cell::from(format!("{:0aw$x}", v.start)),
                Cell::from(format!("{:0aw$x}", v.end)),
                Cell::from(format_size_short(v.len())),
                Cell::from(v.perms.to_string()),
                Cell::from(Span::styled(v.kind.label(), Style::new().fg(color))),
                Cell::from(num(|u| u.rss)),
                Cell::from(num(|u| u.pss)),
                Cell::from(num(|u| u.swap)),
                Cell::from(v.display_name().to_string()),
            ])
        })
        .collect();
    let aw16 = aw as u16;
    let widths = [
        Constraint::Length(aw16),
        Constraint::Length(aw16),
        Constraint::Length(7),
        Constraint::Length(4),
        Constraint::Length(14),
        Constraint::Length(7),
        Constraint::Length(7),
        Constraint::Length(7),
        Constraint::Min(10),
    ];
    let header = Row::new(["start", "end", "size", "perm", "kind", "RSS", "PSS", "swap", "name"]).style(dim().bold());
    let title =
        format!(" mappings · {total} · sorted by {} (s) · Enter shows it on the map ", app.mappings_sort.label());
    let mut state = TableState::default().with_selected(Some(app.mappings_selected.min(total.saturating_sub(1))));
    *state.offset_mut() = app.mappings_selected.saturating_sub(rows_visible.saturating_sub(1) as usize);
    let table = Table::new(rows, widths)
        .header(header)
        .block(table_block(title))
        .row_highlight_style(Style::new().bg(Color::Indexed(237)).bold());
    f.render_stateful_widget(table, area, &mut state);
}

fn rel_secs(app: &App, ts: u64) -> f64 {
    let start = app.view().event_log().front().map(|e| e.ts_ns).unwrap_or(ts);
    ts.saturating_sub(start) as f64 / 1e9
}

fn draw_threads(f: &mut Frame, area: Rect, app: &mut App) {
    let rows_visible = area.height.saturating_sub(3) as u64;
    app.grid.rows_visible = rows_visible.max(1);
    let view = app.view();
    let now = view.last_ts_ns();
    let main_stack = view.vmas().find(|v| v.name.as_deref() == Some("[stack]")).map(|v| (v.start, v.end));
    let size = |b: u64| format_size_short(b);
    let rows: Vec<Row> = view
        .threads()
        .values()
        .map(|t| {
            let main = t.tid == app.target.pid;
            let stack = if main { main_stack } else { t.stack };
            // Depth below the top of the stack, which grows down.
            let used = |sp: Option<u64>| match (stack, sp) {
                (Some((s, e)), Some(sp)) if sp >= s && sp <= e => size(e - sp),
                _ => String::new(),
            };
            let h = view.heap().threads().get(&t.tid).copied().unwrap_or_default();
            // Share of this thread's blocks that another thread freed.
            let xfree = if h.tally.frees > 0 && h.freed_by_others > 0 {
                format!("{:.0}%", 100.0 * h.freed_by_others as f64 / h.tally.frees.max(1) as f64)
            } else {
                String::new()
            };
            let traced = view.heap().since_ns.is_some();
            Row::new(vec![
                Cell::from(t.tid.to_string()),
                Cell::from(format!("{}{}", t.name, if main { " (main)" } else { "" })),
                Cell::from(format!("{:.1}s", now.saturating_sub(t.first_seen_ns) as f64 / 1e9)),
                Cell::from(if traced { size(h.tally.live_bytes) } else { String::new() }),
                Cell::from(if traced { h.tally.allocs.to_string() } else { String::new() }),
                Cell::from(if traced { h.frees_done.to_string() } else { String::new() }),
                Cell::from(xfree),
                Cell::from(stack.map(|(s, e)| size(e - s)).unwrap_or_default()),
                Cell::from(used(t.sp)),
                Cell::from(used(t.sp_lowest)),
                Cell::from(stack.map(|(s, _)| format!("{s:#x}")).unwrap_or_default()),
            ])
        })
        .collect();
    let n = rows.len();
    let header = Row::new([
        "tid",
        "name",
        "seen for",
        "live heap",
        "allocs",
        "frees",
        "x-free",
        "stack",
        "sp depth",
        "deepest",
        "stack at",
    ])
    .style(dim().bold());
    let title = if view.is_traced() {
        format!(
            " threads · {n} · traced: stacks from clone3, depth from the stack pointer when switched out · Enter shows the stack "
        )
    } else {
        format!(" threads · {n} · polled from /proc; stacks and depths need eBPF (run with sudo) ")
    };
    let mut state = TableState::default().with_selected(Some(app.threads_selected.min(n.saturating_sub(1))));
    *state.offset_mut() = app.threads_selected.saturating_sub(rows_visible.saturating_sub(1) as usize);
    let widths = [
        Constraint::Length(9),
        Constraint::Length(26),
        Constraint::Length(9),
        Constraint::Length(10),
        Constraint::Length(8),
        Constraint::Length(8),
        Constraint::Length(7),
        Constraint::Length(8),
        Constraint::Length(9),
        Constraint::Length(8),
        Constraint::Length(16),
    ];
    let table = Table::new(rows, widths)
        .header(header)
        .block(table_block(title))
        .row_highlight_style(Style::new().bg(Color::Indexed(237)).bold());
    f.render_stateful_widget(table, area, &mut state);
}

/// 1234567 as "1.2M", for rates.
fn format_count(v: f64) -> String {
    match v {
        v if v >= 1e6 => format!("{:.1}M", v / 1e6),
        v if v >= 1e3 => format!("{:.1}k", v / 1e3),
        v => format!("{v:.0}"),
    }
}

fn signed_size(v: i64) -> String {
    if v >= 0 {
        format!("+{}", format_size_short(v as u64))
    } else {
        format!("-{}", format_size_short(v.unsigned_abs()))
    }
}

/// Allocation sites by live bytes: every stack whose first frame outside the
/// allocator is the same function, together.
fn draw_sites(f: &mut Frame, area: Rect, app: &mut App) {
    let rows_visible = area.height.saturating_sub(3) as u64;
    app.grid.rows_visible = rows_visible.max(1);
    let heap = app.view().heap();
    if heap.since_ns.is_none() {
        let text = vec![
            Line::raw(""),
            Line::raw("  Allocations are not traced in this session."),
            Line::styled("  Run mviewer with sudo (eBPF uprobes on malloc and free); --alloc chooses how.", dim()),
        ];
        f.render_widget(Paragraph::new(text).block(table_block(" sites ".into())), area);
        return;
    }
    let rows = site_rows(heap, app.diff.as_ref(), app.sites_sort);
    let total = heap.total();
    let size = |b: u64| format_size_short(b);
    let table_rows: Vec<Row> = rows
        .iter()
        .map(|r| {
            let share = if total.live_bytes > 0 { 100.0 * r.live_bytes as f64 / total.live_bytes as f64 } else { 0.0 };
            let style = match &app.solo {
                Some(Solo::Site(n)) if *n == r.name => Style::new().fg(Color::Yellow),
                _ => Style::new(),
            };
            Row::new(vec![
                Cell::from(size(r.live_bytes)),
                Cell::from(format!("{share:.0}%")),
                Cell::from(r.live_count.to_string()),
                Cell::from(r.allocs.to_string()),
                Cell::from(r.frees.to_string()),
                Cell::from(size(r.allocated_bytes)),
                Cell::from(r.growth.map(signed_size).unwrap_or_default()),
                Cell::from(r.name.clone()),
            ])
            .style(style)
        })
        .collect();
    let n = table_rows.len();
    let header = Row::new([
        "live",
        "share",
        "blocks",
        "allocs",
        "frees",
        "total",
        "growth",
        "site (first frame outside the allocator)",
    ])
    .style(dim().bold());
    let diff = match &app.diff {
        Some(b) => format!(" · growth since +{:.1}s", app.timeline.rel(b.ts_ns)),
        None => " · d sets a baseline".into(),
    };
    let title = format!(
        " sites · {n} · {} live in {} blocks · sorted by {} (s){diff} · Enter shows a site on the map ",
        size(total.live_bytes),
        total.live_count,
        app.sites_sort.label()
    );
    let mut state = TableState::default().with_selected(Some(app.sites_selected.min(n.saturating_sub(1))));
    *state.offset_mut() = app.sites_selected.saturating_sub(rows_visible.saturating_sub(1) as usize);
    let widths = [
        Constraint::Length(9),
        Constraint::Length(6),
        Constraint::Length(8),
        Constraint::Length(9),
        Constraint::Length(9),
        Constraint::Length(9),
        Constraint::Length(9),
        Constraint::Min(20),
    ];
    let table = Table::new(table_rows, widths)
        .header(header)
        .block(table_block(title))
        .row_highlight_style(Style::new().bg(Color::Indexed(237)).bold());
    f.render_stateful_widget(table, area, &mut state);
}

/// Per arena: how much is live, free, resident, and how fragmented the
/// free memory is. Answers "why does RSS not drop after free": free memory that
/// stays resident is bloat.
fn draw_stats(f: &mut Frame, area: Rect, app: &mut App) {
    let heap = app.view().heap();
    let [table_area, notes] = Layout::vertical([Constraint::Min(5), Constraint::Length(7)]).areas(area);
    let rows = arena_rows(app.view());
    let size = |b: u64| format_size_short(b);
    let table_rows: Vec<Row> = rows
        .iter()
        .map(|r| {
            Row::new(vec![
                Cell::from(format!("{}{}", r.name(), if r.partly_unknown { " *" } else { "" })),
                Cell::from(size(r.usable)),
                Cell::from(size(r.resident)),
                Cell::from(size(r.live)),
                Cell::from(r.blocks.to_string()),
                Cell::from(size(r.free())),
                Cell::from(size(r.bloat())),
                Cell::from(if r.standalone() { "-".into() } else { size(r.largest_free) }),
                Cell::from(if r.standalone() { "-".into() } else { format!("{:.0}%", 100.0 * r.fragmentation()) }),
            ])
        })
        .collect();
    let header = Row::new(["arena", "usable", "in RAM", "live", "blocks", "free", "bloat", "largest free", "frag"])
        .style(dim().bold());
    let widths = [
        Constraint::Length(30),
        Constraint::Length(9),
        Constraint::Length(9),
        Constraint::Length(9),
        Constraint::Length(8),
        Constraint::Length(9),
        Constraint::Length(9),
        Constraint::Length(13),
        Constraint::Length(6),
    ];
    let t = heap.total();
    let title = format!(
        " stats · {} live in {} blocks · {} allocations, {} frees · {} frees of blocks from before tracing · {} inferred frees ",
        size(t.live_bytes),
        t.live_count,
        t.allocs,
        t.frees,
        heap.frees_of_unknown,
        heap.inferred_frees
    );
    f.render_widget(Table::new(table_rows, widths).header(header).block(table_block(title)), table_area);
    let text = vec![
        Line::styled(" usable: mapped with access · in RAM: resident pages · live: bytes in traced blocks", dim()),
        Line::styled(" free: usable minus live · bloat: in RAM minus live, memory freed but still held", dim()),
        Line::styled(" largest free: the longest stretch without a live block · frag: share of free memory", dim()),
        Line::styled("   outside it (0% = all free memory in one piece)", dim()),
        Line::styled(" * the arena existed before tracing started: blocks allocated before are not counted", dim()),
        Line::styled("   until they are freed, so live is too low and free too high there", dim()),
    ];
    f.render_widget(Paragraph::new(text), notes);
}

fn event_line(app: &App, e: &Event, aw: usize) -> Line<'static> {
    let t = Span::styled(format!("{:>9.3}s ", rel_secs(app, e.ts_ns)), dim());
    let (tag, color, text) = match &e.body {
        Body::Map(v) => (
            "map   ",
            Color::Green,
            format!(
                "{:0aw$x}-{:0aw$x} {} {:>7} {}",
                v.start,
                v.end,
                v.perms,
                format_size_short(v.len()),
                v.display_name()
            ),
        ),
        Body::Unmap { start, len } => {
            ("unmap ", Color::Red, format!("{start:0aw$x}-{:0aw$x}      {:>7}", start + len, format_size_short(*len)))
        }
        Body::ThreadStart { tid, name } => ("thread", Color::Cyan, format!("{tid} started ({name})")),
        Body::ThreadExit { tid } => ("thread", Color::Cyan, format!("{tid} exited")),
        Body::ThreadRename { tid, name } => ("thread", Color::Cyan, format!("{tid} renamed to {name}")),
        Body::Exit(_) => ("exit  ", Color::Red, exit_text(app).unwrap_or_default()),
        Body::Mark { label } => ("mark  ", Color::Yellow, label.to_string()),
        Body::Protect { start, len, perms } => (
            "prot  ",
            Color::Magenta,
            format!("{start:0aw$x}-{:0aw$x} {perms} {:>7}", start + len, format_size_short(*len)),
        ),
        Body::Remap { old_start, old_len, new_start, new_len, .. } => (
            "remap ",
            Color::Green,
            format!(
                "{old_start:0aw$x}+{} -> {new_start:0aw$x}+{}",
                format_size_short(*old_len),
                format_size_short(*new_len)
            ),
        ),
        Body::Discard { start, len } => (
            "discrd",
            Color::Blue,
            format!("{start:0aw$x}-{:0aw$x}      {:>7} pages dropped", start + len, format_size_short(*len)),
        ),
        Body::ThreadStack { tid, start, end, .. } => (
            "stack ",
            Color::Cyan,
            format!("{start:0aw$x}-{end:0aw$x} {:>12} for thread {tid}", format_size_short(end - start)),
        ),
        Body::Lost { count } if e.src == mv_core::Source::Agent => {
            ("LOST  ", Color::Red, format!("{count} allocator calls dropped by the agent (its ring was full)"))
        }
        Body::Lost { count } => ("LOST  ", Color::Red, format!("{count} events lost by the eBPF ring buffer")),
        Body::Usage(_)
        | Body::Counters(_)
        | Body::PageRuns { .. }
        | Body::Rss { .. }
        | Body::StackPointer { .. }
        | Body::VmaSync { .. }
        | Body::Synced { .. }
        | Body::Alloc { .. }
        | Body::Free { .. }
        | Body::Realloc { .. }
        | Body::Stack { .. }
        | Body::StackNames { .. }
        | Body::TracerCost { .. } => ("", Color::Reset, String::new()),
        Body::HeapTraced { from_start: false } => {
            ("heap  ", Color::Yellow, "allocation tracing started (earlier blocks are unknown)".into())
        }
        Body::HeapTraced { from_start: true } => {
            ("heap  ", Color::Yellow, "allocation tracing started with the program".into())
        }
    };
    // While tracing, a change found only by comparing with /proc is either
    // something events cannot see (a file name, the main stack growing) or
    // a missed event: mark it as such.
    let text = if e.src == mv_core::Source::Reconcile && app.view().is_traced() {
        format!("{text}  (from /proc)")
    } else {
        text
    };
    // Traced events know which thread made the change.
    let tid = if e.tid != 0 { format!("{:>7} ", e.tid) } else { "        ".to_string() };
    Line::from(vec![
        t,
        Span::styled(tid, dim()),
        Span::styled(format!("{tag} "), Style::new().fg(color)),
        Span::raw(text),
    ])
}

fn draw_events(f: &mut Frame, area: Rect, app: &mut App) {
    let height = area.height.saturating_sub(2) as usize;
    app.grid.rows_visible = height.max(1) as u64;
    let log = app.view().event_log();
    let aw = addr_width(app.view().vmas().next_back().map(|v| v.end - 1).unwrap_or(0));
    let end = log.len().saturating_sub(app.events_scroll);
    let start = end.saturating_sub(height);
    let lines: Vec<Line> = log.range(start..end).map(|e| event_line(app, e, aw)).collect();
    let follow = if app.events_scroll == 0 { "following" } else { "scrolled (End to follow)" };
    let source = if app.view().is_traced() {
        "traced through eBPF: every change, with the thread that made it"
    } else {
        "from /proc snapshots: changes shorter than one poll are not seen"
    };
    let title = format!(" events · {} kept · {follow} · {source} ", log.len());
    f.render_widget(Paragraph::new(lines).block(table_block(title)), area);
}

fn draw_help(f: &mut Frame, area: Rect) {
    let section = |s: &str| Line::styled(s.to_string(), Style::new().fg(Color::White).bold());
    let key = |k: &str, what: &str| {
        Line::from(vec![Span::styled(format!("  {k:<22}"), Style::new().fg(Color::Cyan)), Span::raw(what.to_string())])
    };
    let text = Text::from(vec![
        section("Map"),
        key("h j k l / arrows", "move the cursor one cell / row"),
        key("Shift+arrows, H J K L", "move 8 cells / rows"),
        key("PgUp PgDn Home End", "page, first row, last row"),
        key("+  Enter", "zoom in ×4 around the cursor"),
        key("-", "zoom out ×4"),
        key("Backspace", "back to the previous zoom level"),
        key("0", "fit the whole address space on screen"),
        key("Z", "fit the mapping under the cursor"),
        key("= <size>", "set the granularity, e.g. 4K, 16K, 2M (powers of two)"),
        key("[  ]", "previous / next mapping"),
        key("g <addr|name>", "go to a hex address, or the next mapping whose name contains the text"),
        key("c", "color by kind / permissions / object / page state / site / thread / arena"),
        key("o", "residency shading on/off: bright = all in RAM, darker = some, darkest = none"),
        key("b", "contours between mappings on/off"),
        key("D", "dense mode: half blocks, four times as many cells"),
        key("C", "Hilbert layout: 8×8 tiles keep nearby addresses together"),
        key("x", "hex view of the memory at the cursor (needs `mviewer run` or root)"),
        Line::raw(""),
        section("Heap (allocations are traced with eBPF uprobes when running as root)"),
        key("{  }", "previous / next traced block"),
        key("s", "solo: only the site (or, coloring by thread, the thread) under the cursor"),
        key("d", "take a baseline and color what grew (green) or shrank (orange) since; d again ends it"),
        key("Sites tab: s, Enter", "sort by live bytes, blocks, allocations, growth; show a site on the map"),
        key("Stats tab", "per arena: live, free, in RAM, bloat (free but in RAM), fragmentation"),
        Line::raw(""),
        section("Time (live sessions record a rewind buffer; `mviewer replay FILE` plays recordings)"),
        key("space", "pause (look at the past) / play / pause"),
        key(",  .", "step one event back / forward"),
        key("<  >", "one second back / forward"),
        key("(  )", "playback speed ÷2 / ×2"),
        key("^  $", "start of the recording / end (back to live)"),
        key("m  '", "set a mark / jump to the next mark"),
        key("w", "watch the cell under the cursor: playback stops when it changes"),
        Line::raw(""),
        section("Hex view"),
        key("h j k l / arrows", "move by 8-byte word / line"),
        key("f  Enter", "follow the pointer under the cursor (underlined values point into mappings)"),
        key("Backspace", "return from a followed pointer"),
        key("g <addr>", "go to an address"),
        key("x  Esc", "close the hex view"),
        Line::raw(""),
        section("Everywhere"),
        key("1-7, Tab, Shift+Tab", "switch tabs"),
        key("space", "pause the display (data keeps being collected)"),
        key("Esc", "cancel a prompt, clear the message"),
        key("q, Ctrl+C", "quit (a launched program is terminated)"),
        Line::raw(""),
        section("Mappings / Threads / Events"),
        key("j k PgUp PgDn Home End", "move / scroll"),
        key("s (Mappings)", "cycle the sort order: address, size, RSS, swap"),
        key("Enter (Mappings)", "show the selected mapping on the map"),
        Line::raw(""),
        section("Reading the map (the legend under the inspector lists every color on screen)"),
        Line::raw("  Each row starts at the address in the gutter; a cell's address is that base plus"),
        Line::raw("  column × cell size. Long unmapped stretches fold into one ┄ line."),
        Line::raw("  Color says what the memory is, by the mode c selects. Brightness says how much of a"),
        Line::raw("  cell is in RAM, in three steps: all of it, some, none (swapped-out pages and the zero"),
        Line::raw("  page count as not in RAM; the page-state mode tells them apart). ?? marks pages not"),
        Line::raw("  scanned yet. Each legend entry shows its color in RAM and, beside it, not in RAM."),
        Line::raw("  Glyphs show how much of a cell is mapped (█ all … · none); in the allocator's memory,"),
        Line::raw("  while allocations are traced, how much is in live blocks, and ╱╱ marks allocator"),
        Line::raw("  memory from before tracing started, whose contents are unknown."),
        Line::raw("  In the heap modes only live blocks and bloat (free but in RAM, magenta) are colored;"),
        Line::raw("  gray is memory without a live block. Red is always the cursor."),
        Line::raw("  The hex view reads only resident pages: reading any other page would fault it in."),
    ]);
    f.render_widget(Paragraph::new(text).block(table_block(" help ".into())), area);
}

// ----- timeline ----------------------------------------------------------

/// "▶ ×2 +12.3s" and friends: where the view stands in time.
fn time_state(app: &App) -> String {
    let at = app.timeline.rel(app.playhead());
    // How far the view is behind the present. The present keeps moving while
    // the view is paused, so this keeps growing, as it should.
    let behind = (app.timeline.rel(app.present()) - at).max(0.0);
    match &app.mode {
        Mode::History { playing, speed } => {
            let icon = if *playing { "▶" } else { "❚❚" };
            let speed = if *playing { format!(" ×{speed}") } else { String::new() };
            if app.replay {
                format!("{icon} REPLAY{speed} +{at:.1}s")
            } else {
                format!("{icon} PAST{speed} −{behind:.1}s behind live")
            }
        }
        Mode::Frozen(_) => format!("❚❚ PAUSED −{behind:.1}s behind live"),
        Mode::Live => format!("● LIVE +{at:.1}s"),
    }
}

/// RSS over the whole session as a one-line chart, with the marks and the
/// playhead underneath.
fn draw_timeline(f: &mut Frame, area: Rect, app: &App) {
    let tl = &app.timeline;
    let rec = match &app.recording {
        Some(r) => {
            let bytes = r.stats.bytes.load(std::sync::atomic::Ordering::Relaxed);
            let name = r.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let what = if r.kept { format!("REC {name}") } else { "rewind buffer".to_string() };
            format!(" · {what} {}", format_size_short(bytes))
        }
        None if app.replay => {
            app.player.as_ref().map(|p| format!(" · event {}/{}", p.position(), p.total_events())).unwrap_or_default()
        }
        None => " · no recording (rewind off)".to_string(),
    };
    let watch =
        app.watch.as_ref().map(|w| format!(" · watching {:#x} ({} changes)", w.addr, w.hits)).unwrap_or_default();
    let title = format!(
        " timeline · {} · session {:.1}s{rec}{watch} · space ,. <> () ^$ m ' w ",
        time_state(app),
        tl.rel(app.present())
    );
    let block = Block::bordered().title(title).border_style(faint());
    let inner = block.inner(area);
    f.render_widget(block, area);
    let (Some(start), w) = (tl.start, inner.width as u64) else { return };
    if w < 2 || inner.height < 2 {
        return;
    }
    // The timeline always reaches the present, also while the view is
    // paused in the past: what was recorded since then piles up, dimmed, to
    // the right of the playhead.
    let end = app.present();
    let span = end.saturating_sub(start).max(1);
    let x_of = |t: u64| ((t.saturating_sub(start) as u128 * (w - 1) as u128) / span as u128) as u64;
    // Highest RSS in each column. Counters are only reported when they
    // change, so a column without a sample carries the previous value on.
    let mut cols: Vec<Option<u64>> = vec![None; w as usize];
    for &(t, rss) in tl.samples.iter().filter(|(t, _)| *t <= end) {
        let x = x_of(t) as usize;
        cols[x] = Some(cols[x].map_or(rss, |v| v.max(rss)));
    }
    let last_x = x_of(end) as usize;
    let mut carried = 0;
    let cols: Vec<u64> = cols
        .iter()
        .enumerate()
        .map(|(x, c)| {
            if let Some(v) = c {
                carried = *v;
            }
            if x <= last_x { carried } else { 0 }
        })
        .collect();
    let peak = cols.iter().copied().max().unwrap_or(0).max(1);
    const LEVELS: [&str; 9] = [" ", "▁", "▂", "▃", "▄", "▅", "▆", "▇", "█"];
    let buf = f.buffer_mut();
    let playhead = x_of(app.playhead().clamp(start, end));
    for (x, &v) in cols.iter().enumerate() {
        let level = ((v as u128 * 8).div_ceil(peak as u128)) as usize;
        let style = if (x as u64) <= playhead { Style::new().fg(Color::Cyan) } else { faint() };
        put(buf, inner.x + x as u16, inner.y, LEVELS[level.min(8)], style);
    }
    let marks_y = inner.y + 1;
    // The peak goes on the left of the marks line, out of the way of the
    // playhead, which sits at the right end while following the present
    // (drawn there, the label used to hide it). Marks and the playhead are
    // drawn after it, so that they are never covered.
    let peak_label = format!("peak RSS {}", format_size_short(peak));
    if (peak_label.len() as u64) < w / 2 {
        buf.set_string(inner.x, marks_y, peak_label, faint());
    }
    for (t, _) in tl.marks.iter().filter(|(t, _)| *t <= end) {
        put(buf, inner.x + x_of(*t) as u16, marks_y, "◆", Style::new().fg(Color::Yellow));
    }
    put(buf, inner.x + playhead as u16, marks_y, "▲", Style::new().fg(to_color(CURSOR_RGB, app.truecolor)).bold());
}

// ----- status line ---------------------------------------------------------

fn draw_status(f: &mut Frame, area: Rect, app: &App) {
    let line = if let Some(p) = &app.prompt {
        let label = match p.kind {
            PromptKind::Goto => "go to (hex address or name): ",
            PromptKind::Granularity => "bytes per cell (4K … 64G, power of two): ",
        };
        Line::from(vec![Span::styled(label, Style::new().fg(Color::Yellow)), Span::raw(p.input.clone()), "█".into()])
    } else if let Some(s) = app.status() {
        Line::styled(format!(" {s}"), Style::new().fg(Color::Yellow))
    } else {
        let hints = match app.tab {
            Tab::Map if app.hex.is_some() => " hjkl move  f follow pointer  Backspace back  g address  x close  q quit",
            Tab::Map => {
                " hjkl move  +/- zoom  0 fit  Z fit  [ ] mapping  g goto  c color  o shade  b contour  D dense  C hilbert  x hex  ? help"
            }
            Tab::Mappings => " j/k select  Enter show on map  s sort  Tab next tab  q quit",
            _ => " j/k scroll  Tab next tab  ? help  q quit",
        };
        Line::styled(hints, dim())
    };
    f.render_widget(Paragraph::new(line), area);
}
