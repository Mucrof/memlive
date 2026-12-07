//! Drawing. Everything here reads the `App`; the only state it changes is
//! the grid's size and scroll position, through `App::prepare_grid`.

use mlv_core::cells::{CellSummary, summarize_row};
use mlv_core::heap::{HeapErrorKind, Lifetimes, StackId, TCACHE_STRUCT, WALKED};
use mlv_core::layout::{Curve, Geometry, Line as GridLine, cells_per_row_for};
use mlv_core::pages::{PAGE_SIZE, PageFlags};
use mlv_core::units::{addr_width, format_size, format_size_short};
use mlv_core::walk::ChunkState;
use mlv_core::{Body, Event};
use ratatui::Frame;
use ratatui::buffer::Buffer;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Cell, Paragraph, Row, Table, TableState, Tabs, Wrap};

use crate::app::{
    App, BiographyState, FindingsKind, FindingsState, Found, HEX_ROW_BYTES, HexSource, PromptKind, Tab, screen_rows,
};
use crate::flashes::{Change, Recent};
use crate::heapview::{
    BLOCK_LIST_MAX_CELL, CellBlock, SitesLine, Solo, arena_rows, call_site_name, cell_blocks, error_summary,
    lifetime_range, settled_error_count, settled_errors, short_name, site_name, stack_line, temporary_percent,
};
use crate::history::{Mode, Trend};
use crate::legend;
use crate::paint::{FillOf, Look, Painter, Seen};
use crate::palette::{Hue, kind_rgb, mix, to_color};
use crate::timeview;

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
/// From this terminal height on, the timeline draws the live heap and the
/// rate of events under RSS; below it, RSS alone.
const TALL_TIMELINE_FROM: u16 = 40;

/// The cursor is bright red in every view. The kind, permission and page-state
/// palettes avoid saturated red so that it stands out; in the per-object
/// mode, whose hues come from hashes, the white brackets still tell it apart.
pub(crate) const CURSOR_RGB: (u8, u8, u8) = (255, 30, 30);
/// The watched cell's yellow, from which it flashes white when it changes.
const WATCH_YELLOW: (u8, u8, u8) = (230, 200, 40);

fn cursor_style(truecolor: bool) -> Style {
    Style::new().fg(Color::White).bg(to_color(CURSOR_RGB, truecolor)).bold()
}

pub(crate) fn dim() -> Style {
    Style::new().fg(Color::Indexed(244))
}

pub(crate) fn faint() -> Style {
    Style::new().fg(Color::Indexed(238))
}

pub fn draw(f: &mut Frame, app: &mut App) {
    draw_in(f, f.area(), app);
    scrub(f.buffer_mut());
}

/// Takes out of a frame what the terminal would act on instead of showing.
/// Ratatui drops control characters, but when it draws a line or a table it
/// keeps a character without width in the cell before it, and the
/// bidirectional-text controls have none: text from the program (its name, a
/// path, a function, a mark) could reorder what follows it on screen. Run on
/// each frame once it is drawn.
pub fn scrub(buf: &mut Buffer) {
    for cell in &mut buf.content {
        if cell.symbol().chars().any(mlv_core::text::is_unsafe) {
            let kept: String = cell.symbol().chars().filter(|&c| !mlv_core::text::is_unsafe(c)).collect();
            cell.set_symbol(if kept.is_empty() { " " } else { &kept });
        }
    }
}

/// Draws `app` into `area` of the frame (all of it but the process bar,
/// when several processes are shown).
pub fn draw_in(f: &mut Frame, area: Rect, app: &mut App) {
    if app.time_view.is_some() {
        // The full-screen timeline takes the place of the tab and the
        // panel.
        let [header, tabs, body, status] =
            Layout::vertical([Constraint::Length(2), Constraint::Length(1), Constraint::Min(3), Constraint::Length(1)])
                .areas(area);
        if let Some(view) = app.time_view.as_mut() {
            view.columns = body.width.saturating_sub(2 + timeview::GUTTER);
        }
        timeview::draw_full(f, body, app);
        app.update_rates();
        draw_header(f, header, app);
        draw_tabs(f, tabs, app);
        draw_status(f, status, app);
        return;
    }
    // The timeline's three curves when there is room for them and a map.
    let timeline_rows = if area.height >= TALL_TIMELINE_FROM { 6 } else { 4 };
    let [header, tabs, body, timeline, status] = Layout::vertical([
        Constraint::Length(2),
        Constraint::Length(1),
        Constraint::Min(3),
        Constraint::Length(timeline_rows),
        Constraint::Length(1),
    ])
    .areas(area);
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
        Tab::Malloc => draw_malloc(f, body, app),
        Tab::Threads => draw_threads(f, body, app),
        Tab::Events => draw_events(f, body, app),
        Tab::Help => draw_help(f, body, app),
    }
    app.update_rates();
    draw_header(f, header, app);
    draw_tabs(f, tabs, app);
    timeview::draw_panel(f, timeline, app);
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

fn exit_text(app: &App) -> Option<String> {
    Some(app.view().exited()?.describe())
}

fn draw_header(f: &mut Frame, area: Rect, app: &App) {
    let [line1, line2] = Layout::vertical([Constraint::Length(1), Constraint::Length(1)]).areas(area);
    let t = &app.target;
    let what = if t.cmdline.is_empty() { t.name.clone() } else { t.cmdline.clone() };
    let mode = match t.parent {
        Some(parent) => format!("child of {parent}"),
        None if t.launched => "run".into(),
        None => "attach".into(),
    };
    let mut left = Line::from(vec![
        " memlive".bold(),
        Span::styled(format!(" · pid {} · {mode} · ", t.pid), dim()),
        Span::raw(what),
    ]);
    // The program it runs now, if it executed another since it started.
    if let Some((_, name)) = app.view().execs().last() {
        left.push_span(Span::styled("  ⇒ ", dim()));
        left.push_span(Span::raw(name.to_string()).bold());
    }
    let state = match (&app.mode, exit_text(app)) {
        (Mode::Live, Some(text)) => Span::styled(format!("■ {text} "), Style::new().fg(Color::Red).bold()),
        (Mode::Live, None) if app.stream_ended => {
            Span::styled("■ COLLECTION ENDED ", Style::new().fg(Color::DarkGray).bold())
        }
        (Mode::Live, None) => Span::styled("● LIVE ", Style::new().fg(Color::Green).bold()),
        (Mode::Frozen(_), _) => Span::styled("❚❚ PAUSED ", Style::new().fg(Color::Yellow).bold()),
        (Mode::History { .. }, _) => {
            Span::styled(format!("{} ", time_state(app)), Style::new().fg(Color::Yellow).bold())
        }
    };
    // Once the user quit, until the collectors have stopped and the
    // recording is closed.
    let state =
        if app.stopping { Span::styled("◌ stopping… ", Style::new().fg(Color::Yellow).bold()) } else { state };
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
        // Child processes, once there are any: all those started so far, since
        // an exit is seen only by a child's own session.
        match app.view().children().len() {
            0 => Span::raw(""),
            n => Span::styled(format!("  children started {n}"), dim()),
        },
        Span::styled(format!("  color: {}", app.color_mode.label()), dim()),
        // How changes are collected at the moment shown: what the session
        // started with, or what took over.
        {
            let method = app.view().ledger().method().map_or(app.target.events.as_str(), |(_, m)| m);
            Span::styled(if method.is_empty() { String::new() } else { format!("  events: {method}") }, dim())
        },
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
    // A loss makes its layer possibly wrong until it heals, and a collector
    // that failed stops the layers only it fed: say so where it is seen, layer
    // by layer.
    let mut spans = unread_badge(app);
    spans.extend(marked_layers(app));
    spans.extend(line.spans);
    f.render_widget(Paragraph::new(Line::from(spans)), line2);
}

/// "⚠ N": the session's messages not read yet, which opening Help reads.
fn unread_badge(app: &App) -> Vec<Span<'static>> {
    match app.unread() {
        0 => Vec::new(),
        n => vec![Span::styled(format!(" ⚠ {n} "), Style::new().fg(Color::Black).bg(Color::Yellow).bold())],
    }
}

/// Help's first section: how each layer is collected, or why it is not; each
/// layer's state; the losses; and the messages, with their time and source.
/// Live, the present's; in a replay, the recording's as of its end.
fn session_lines(app: &App) -> Vec<Line<'static>> {
    let ledger = app.session_ledger();
    let rel = |ts: u64| format!("+{:.1}s", app.timeline.rel(ts));
    let field = |name: &str, value: String| {
        Line::from(vec![Span::styled(format!("  {name:<15}"), Style::new().fg(Color::Cyan)), Span::raw(value)])
    };
    let title = if app.replay { "This session (the recording, as of its end)" } else { "This session" };
    let mut lines = vec![Line::styled(title.to_string(), Style::new().fg(Color::White).bold())];
    let method = match ledger.method() {
        Some((since, m)) if m != app.target.events && !app.target.events.is_empty() => {
            format!("{m} (since {}; at the start: {})", rel(since), app.target.events)
        }
        Some((_, m)) => m.to_string(),
        None if app.target.events.is_empty() => "unknown".to_string(),
        None => app.target.events.clone(),
    };
    lines.push(field("collection", method));
    if !app.target.residency.is_empty() {
        lines.push(field("page residency", app.target.residency.clone()));
    }
    let heap = app.view().heap();
    lines.push(field(
        "allocations",
        match heap.since_ns {
            Some(since) => format!("traced since {}", rel(since)),
            None => "not traced (see the messages)".to_string(),
        },
    ));
    let mut states: Vec<String> = Vec::new();
    for (layer, st) in ledger.layers() {
        states.push(match (st.stopped, st.degraded_since, st.healed) {
            (Some((at, by)), _, _) => format!("{}: stopped at {} ({} failed)", layer.name(), rel(at), by.describe()),
            (None, Some(since), _) => {
                format!("{}: DEGRADED since {}, {} lost", layer.name(), rel(since), ledger.lost_since(layer))
            }
            (None, None, Some((at, _))) => format!("{}: healed at {}", layer.name(), rel(at)),
            (None, None, None) => format!("{}: whole", layer.name()),
        });
    }
    lines.push(field("layers", if states.is_empty() { "all whole".to_string() } else { states.join(" · ") }));
    if ledger.losses().is_empty() {
        lines.push(field("losses", "none".to_string()));
    }
    for (i, (loss, t)) in ledger.losses().iter().enumerate() {
        let what = format!("{}: {}", loss.count_of(t.count), loss.describe());
        lines.push(field(if i == 0 { "losses" } else { "" }, what));
    }
    if ledger.notes().is_empty() {
        lines.push(field("messages", "none".to_string()));
    }
    for (i, n) in ledger.notes().iter().enumerate() {
        let times = if n.count > 1 { format!(" (×{}, last at {})", n.count, rel(n.last_ns)) } else { String::new() };
        let what = format!("{} {}: {}{times}", rel(n.first_ns), n.kind.source(), n.text);
        lines.push(field(if i == 0 { "messages" } else { "" }, what));
    }
    let (more, last) = ledger.more();
    if more > 0 {
        lines.push(field("", format!("and {more} more, not kept (the last at {})", rel(last))));
    }
    lines.push(Line::raw(""));
    lines
}

/// The header's badges for the layers of the model shown that a loss made
/// possibly wrong ("DEGRADED heap: 1204 records lost · W heals"), and for
/// those a collector's failure stopped, or the collector when it stopped
/// none ("FAILED heap (the agent) · the heap walker"). Empty when all is
/// whole.
fn marked_layers(app: &App) -> Vec<Span<'static>> {
    let ledger = app.view().ledger();
    let badge = Style::new().fg(Color::Black).bg(Color::Red).bold();
    let mut degraded = Vec::new();
    let mut failed = Vec::new();
    for (layer, st) in ledger.marked() {
        if let Some((_, by)) = st.stopped {
            failed.push(format!("{} ({})", layer.name(), by.describe()));
        } else if st.degraded_since.is_some() {
            let heals = match layer {
                mlv_core::Layer::Heap if app.walker.is_some() && app.following() => " · W heals",
                _ => "",
            };
            degraded.push(format!("{}: {} lost{heals}", layer.name(), ledger.lost_since(layer)));
        }
    }
    // A collector that failed with no layer of its own to stop (the heap
    // walker, or polling while eBPF traces) is named too.
    for c in ledger.failed() {
        if !ledger.layers().any(|(_, st)| st.stopped.is_some_and(|(_, by)| by == c)) {
            failed.push(c.describe().to_string());
        }
    }
    let mut spans = Vec::new();
    if !failed.is_empty() {
        spans.push(Span::styled(format!(" FAILED {} ", failed.join(" · ")), badge));
    }
    if !degraded.is_empty() {
        spans.push(Span::styled(format!(" DEGRADED {} ", degraded.join(" · ")), badge));
    }
    spans
}

/// What tracing allocations costs the program: as measured by the agent,
/// time per call, the share of a core that adds up to, and the time threads
/// waited for memlive to make room in their rings; with eBPF, the cost of
/// the uprobes as measured on this machine when tracing started, times the
/// calls.
fn cost_text(app: &App) -> String {
    let Some(c) = app.view().tracer_cost() else { return String::new() };
    let pct = |cores: f64| {
        let p = cores * 100.0;
        if p < 10.0 { format!("{p:.1}%") } else { format!("{p:.0}%") }
    };
    if c.estimated {
        if c.calls_per_s < 1.0 {
            return String::new();
        }
        return format!(" · uprobes ≈ {:.1} µs/call = {} of a core", c.ns_per_call / 1e3, pct(c.cores));
    }
    if c.calls_per_s < 1.0 {
        return format!(" · tracing {:.0} ns/call", c.ns_per_call);
    }
    let mut text = format!(" · tracing {:.0} ns/call = {} of a core", c.ns_per_call, pct(c.cores - c.blocked_cores));
    if c.blocked_cores >= 0.001 {
        text.push_str(&format!(" + {} waiting for memlive", pct(c.blocked_cores)));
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

/// Draws `symbol` in the foreground of `style`, keeping the background the
/// cell already has.
fn keep_bg(buf: &mut Buffer, x: u16, y: u16, symbol: &str, style: Style) {
    let bg = buf[(x, y)].bg;
    put(buf, x, y, symbol, style.bg(bg));
}

pub(crate) fn put(buf: &mut Buffer, x: u16, y: u16, symbol: &str, style: Style) {
    if let Some(cell) = buf.cell_mut((x, y)) {
        cell.set_symbol(symbol).set_style(style);
    }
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
const WHITE: (u8, u8, u8) = (255, 255, 255);
/// The ghost's color where nothing is mapped any more.
const GHOST_GRAY: (u8, u8, u8) = (140, 140, 140);
/// How far towards white a flash starts: far enough to stand out, not so
/// far that a cell changing all the time loses its color.
const FLASH_LIGHT: f64 = 0.5;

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

/// The style and glyph of a cell in block mode, which the inspector also
/// shows for the cursor's cell: hatched, `??` in the color itself, or the
/// cell's bar in its shade.
fn cell_style(look: &Look, truecolor: bool) -> (Style, &'static str) {
    let color = if look.unscanned() && !look.unknown { to_color(look.base, truecolor) } else { look.color };
    (Style::new().fg(color), look.glyph())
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
    let geom = layout.geometry();
    let rows = screen_rows(&layout, app.grid.top_line, term_rows as u64, dense);
    app.grid_hits = Some(crate::app::GridHits {
        x: inner.x + gutter,
        y: inner.y + 1,
        right: inner.right(),
        cell_w,
        geom,
        rows: rows
            .iter()
            .map(|r| match layout.line(r.first) {
                Some(GridLine::Row { base, sub }) => Some((base, sub)),
                _ => None,
            })
            .collect(),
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
            "the process exited before any mapping was read"
        } else {
            "waiting for the first snapshot…"
        };
        let y = inner.y + (inner.height > 1) as u16;
        buf.set_stringn(inner.x + 1, y, msg, inner.width.saturating_sub(1) as usize, dim());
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

    let selection = app.selected_range();
    let hilbert = app.grid.hilbert;
    let now = app.playhead();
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
        let first_flashes = line_flashes(app, &mut flash_cache, geom, base, sub);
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
                    put(buf, x, sy, "▸", style);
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
                        put(buf, x, sy, GHOST.0, style);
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
                }
                let (a, b) = if glyph == "█" && borders {
                    let right = first.get(col + 1).is_some_and(|(_, next)| next.owner != cell.owner);
                    let top_edge = above[col] != cell.owner;
                    contour_glyphs(right, top_edge)
                } else {
                    (glyph, glyph)
                };
                put(buf, x, sy, a, style);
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
                    Some(k) if k > 0.0 => Some(to_color(flash_rgb(look.rgb, k), truecolor)),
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
    painter.seen
}

// ----- hex view ----------------------------------------------------------

fn draw_hex(f: &mut Frame, area: Rect, app: &mut App) -> Seen {
    let mut seen = Seen { hex: true, ..Seen::default() };
    // The block's size does not depend on its title.
    let inner = Block::bordered().inner(area);
    let rows = inner.height.saturating_sub(2) as u64;
    app.hex_set_rows(rows.max(1));
    let Some(hex) = app.hex.clone() else { return seen };
    // In the past, the contents kept at a mark, named where they cannot be
    // missed.
    let source = app.hex_source();
    let title_style = match source {
        HexSource::Present => faint(),
        _ => Style::new().fg(Color::Yellow),
    };
    let title = match source {
        HexSource::Present => {
            " memory · hjkl move · f follow pointer · Backspace back · g address · x close ".to_string()
        }
        HexSource::Captured { ts, capture } => {
            let before = app.playhead().saturating_sub(ts) as f64 / 1e9;
            let when =
                if before < 0.001 { "this moment".to_string() } else { format!("{before:.3}s before this moment") };
            format!(
                " memory kept at {} (+{:.3}s, {when}) · hjkl move · f follow pointer · x close ",
                capture.label,
                app.timeline.rel(ts)
            )
        }
        HexSource::NotCaptured => " memory · nothing kept here up to this moment · x close ".to_string(),
    };
    let block = Block::bordered().title(Span::styled(title, title_style)).border_style(faint());
    f.render_widget(block, area);
    // One read per visible page per frame: of pages in RAM in the present,
    // of the capture shown in the past.
    let mut pages: std::collections::HashMap<u64, Result<Vec<u8>, String>> = std::collections::HashMap::new();
    for i in 0..rows {
        let page = (hex.top + i * HEX_ROW_BYTES) & !(PAGE_SIZE - 1);
        if !pages.contains_key(&page) && app.view().vma_at(hex.top + i * HEX_ROW_BYTES).is_some() {
            let read = app.hex_read(page, PAGE_SIZE as usize);
            pages.insert(page, read);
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
    let truecolor = app.truecolor;
    let buf = f.buffer_mut();
    // Everything within the view: on a narrow screen, the ASCII column
    // would run on into the inspector.
    let right = inner.right();
    let mut put = |x: u16, y: u16, text: &str, style: Style| {
        if x < right {
            buf.set_stringn(x, y, text, (right - x) as usize, style);
        }
    };
    let mut last_note_page = None;
    for i in 0..rows {
        let addr = hex.top + i * HEX_ROW_BYTES;
        let sy = inner.y + i as u16;
        let page = addr - addr % PAGE_SIZE;
        put(inner.x, sy, &format!("{addr:016x}"), dim());
        let x0 = inner.x + 18;
        if app.view().vma_at(addr).is_none() {
            put(x0, sy, "unmapped", faint());
            continue;
        }
        let Some(data) = pages.get(&page) else { continue };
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
                    put(x0 + word as u16 * 25, sy, &text, style);
                }
                let ascii: String =
                    line.iter().map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { '.' }).collect();
                put(x0 + 51, sy, &format!("|{ascii}|"), dim());
            }
            Err(msg) => {
                put(x0, sy, "·· ".repeat(8).trim_end(), faint());
                put(x0 + 25, sy, "·· ".repeat(8).trim_end(), faint());
                if last_note_page != Some(page) {
                    put(x0 + 51, sy, msg.as_str(), dim());
                    last_note_page = Some(page);
                }
                if hex.cursor >= addr && hex.cursor < addr + HEX_ROW_BYTES {
                    put(x0 + ((hex.cursor - addr) / 8) as u16 * 25, sy, "▒▒", Style::new().fg(Color::White));
                }
            }
        }
    }
    // On the last row inside the border. A view too low to have a row
    // inside shows none: that row would lie outside it, and outside the
    // screen when the terminal has no row (3 cells by 0 found it).
    if inner.height > 0 {
        buf.set_stringn(inner.x, inner.bottom() - 1, footer, inner.width as usize, Style::new().fg(Color::Yellow));
    }
    seen
}

// ----- minimap -------------------------------------------------------------

/// Rows of braille the minimap takes.
const MINIMAP_ROWS: u16 = 8;

/// The minimap: every accessible mapping of the address space, one after the
/// other without the gaps between them, in braille characters of 2 by 4 dots.
/// Each dot stands for an equal share of the mapped bytes and is lit where a
/// page of it is in RAM; each character has the color of the kind of memory
/// that covers most of it (the colors of the kind mode), and the part the map
/// shows has a lighter background. Where the terminal shows images, the minimap
/// is one instead (`draw_minimap_image`); braille works in every terminal and
/// through tmux.
fn minimap_lines(app: &App, width: usize, rows: usize) -> Vec<Line<'static>> {
    let view = app.view();
    // Reservations without access hold no memory (glibc's arenas reserve 64
    // MiB each), and the rings of memlive's own agent are not the
    // program's: both would only crowd out its memory.
    let vmas: Vec<&mlv_core::Vma> = view
        .vmas()
        .filter(|v| v.start < 1 << 63 && !v.perms.is_none())
        .filter(|v| !v.name.as_deref().is_some_and(|n| n.starts_with("/memfd:memlive-agent")))
        .collect();
    let total: u64 = vmas.iter().map(|v| v.len()).sum();
    let (pw, ph) = (width * 2, rows * 4);
    if total == 0 || pw == 0 {
        return Vec::new();
    }
    let per_dot = total.div_ceil((pw * ph) as u64).next_multiple_of(PAGE_SIZE);
    let scanned = !view.residency().is_empty();
    let mut lit = vec![false; pw * ph];
    let mut kinds = vec![[0u64; mlv_core::VmaKind::ALL.len()]; width * rows];
    let mut in_view = vec![false; width * rows];
    let shown = app.shown.get();
    let (mut d, mut left) = (0usize, per_dot);
    for v in vmas {
        let mut pos = v.start;
        while pos < v.end && d < pw * ph {
            let take = (v.end - pos).min(left);
            let (s, e) = (pos, pos + take);
            let c = (d / pw / 4) * width + (d % pw) / 2;
            lit[d] |= !scanned || view.residency().counts(s, e).resident() > 0;
            kinds[c][v.kind as usize] += take;
            in_view[c] |= shown.is_some_and(|(vs, ve)| s < ve && e > vs);
            pos = e;
            left -= take;
            if left == 0 {
                (d, left) = (d + 1, per_dot);
            }
        }
    }
    const BITS: [[u32; 2]; 4] = [[0x01, 0x08], [0x02, 0x10], [0x04, 0x20], [0x40, 0x80]];
    let mut lines = vec![Line::styled(
        format!(
            "minimap · a dot is {} · lit: {} (M)",
            format_size_short(per_dot),
            if scanned { "in RAM" } else { "mapped (no page scanned)" }
        ),
        Style::new().fg(Color::White),
    )];
    for cy in 0..rows {
        let spans: Vec<Span> = (0..width)
            .map(|cx| {
                let mut bits = 0;
                for (dy, row) in BITS.iter().enumerate() {
                    for (dx, bit) in row.iter().enumerate() {
                        if lit[(cy * 4 + dy) * pw + cx * 2 + dx] {
                            bits |= bit;
                        }
                    }
                }
                let c = cy * width + cx;
                let kind = (0..kinds[c].len()).max_by_key(|&k| kinds[c][k]).map(|k| mlv_core::VmaKind::ALL[k]);
                let mut style = Style::new();
                if let Some(k) = kind.filter(|_| kinds[c].iter().any(|&b| b > 0)) {
                    style = style.fg(to_color(kind_rgb(k), app.truecolor));
                }
                if in_view[c] {
                    style = style.bg(to_color((60, 60, 72), app.truecolor));
                }
                Span::styled(char::from_u32(0x2800 + bits).unwrap_or(' ').to_string(), style)
            })
            .collect();
        lines.push(Line::from(spans));
    }
    lines
}

/// The minimap as an image, where the terminal shows images: a pixel per equal
/// share of the mapped bytes, as braille's dots, in the color of the kind of
/// memory there (the kind mode's), dimmed where nothing of it is in RAM,
/// lighter where the map looks. A title line, then the image.
fn draw_minimap_image(f: &mut Frame, area: Rect, app: &App, g: crate::graphics::Graphics) {
    if area.height < 2 {
        return;
    }
    let view = app.view();
    let vmas: Vec<&mlv_core::Vma> = view
        .vmas()
        .filter(|v| v.start < 1 << 63 && !v.perms.is_none())
        .filter(|v| !v.name.as_deref().is_some_and(|n| n.starts_with("/memfd:memlive-agent")))
        .collect();
    let total: u64 = vmas.iter().map(|v| v.len()).sum();
    let image_area = Rect { y: area.y + 1, height: area.height - 1, ..area };
    let (_, w, h) = crate::graphics::image_size(g, image_area);
    let per_pixel = total.div_ceil((w as u64 * h as u64).max(1)).next_multiple_of(PAGE_SIZE);
    let scanned = !view.residency().is_empty();
    f.render_widget(
        Line::styled(
            format!(
                "minimap · a pixel is {} · bright: {} (M)",
                format_size_short(per_pixel),
                if scanned { "in RAM" } else { "mapped (no page scanned)" }
            ),
            Style::new().fg(Color::White),
        ),
        Rect { height: 1, ..area },
    );
    if total == 0 {
        return;
    }
    let shown = app.shown.get();
    let make = |w: u32, h: u32| {
        use crate::graphics::{dim, lighten, pixel};
        let mut img = image::RgbImage::new(w, h);
        let (mut d, mut left, last) = (0u64, per_pixel, w as u64 * h as u64);
        // The pixel's kind: the mapping that gave it the most bytes.
        let (mut best, mut best_bytes, mut lit, mut looked) = (None, 0u64, false, false);
        let mut put = |d: u64, best: Option<mlv_core::VmaKind>, lit: bool, looked: bool| {
            let rgb = best.map_or((0, 0, 0), kind_rgb);
            let c = match (lit, looked) {
                (true, true) => lighten(rgb, 0.35),
                (true, false) => rgb,
                (false, true) => lighten(dim(rgb, 0.3), 0.25),
                (false, false) => dim(rgb, 0.3),
            };
            img.put_pixel((d % w as u64) as u32, (d / w as u64) as u32, pixel(c));
        };
        for v in &vmas {
            let mut pos = v.start;
            while pos < v.end && d < last {
                let take = (v.end - pos).min(left);
                let (s, e) = (pos, pos + take);
                if take > best_bytes {
                    (best, best_bytes) = (Some(v.kind), take);
                }
                lit |= !scanned || view.residency().counts(s, e).resident() > 0;
                looked |= shown.is_some_and(|(vs, ve)| s < ve && e > vs);
                pos = e;
                left -= take;
                if left == 0 {
                    put(d, best, lit, looked);
                    (d, left, best, best_bytes, lit, looked) = (d + 1, per_pixel, None, 0, false, false);
                }
            }
        }
        // The last pixel, which the mappings may not fill.
        if best.is_some() && d < last {
            put(d, best, lit, looked);
        }
        img
    };
    app.minimap_image.with(g, image_area, view.generation(), make, |protocol| {
        f.render_widget(ratatui_image::Image::new(protocol), image_area)
    });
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
    let legend = legend::lines(app, seen, inner.width as usize, budget, std::time::Instant::now());
    let minimap_rows: u16 = if app.minimap && inner.height >= 30 { MINIMAP_ROWS } else { 0 };
    let [top, map_area, bottom] = Layout::vertical([
        Constraint::Min(4),
        Constraint::Length(if minimap_rows > 0 { minimap_rows + 2 } else { 0 }),
        Constraint::Length(legend.len() as u16 + 1),
    ])
    .areas(inner);
    if minimap_rows > 0 {
        match crate::graphics::graphics() {
            // An image where the terminal shows images.
            Some(g) => draw_minimap_image(f, map_area, app, g),
            None => {
                let lines = minimap_lines(app, map_area.width as usize, minimap_rows as usize);
                f.render_widget(Paragraph::new(lines), map_area);
            }
        }
    }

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
        if let Some((start, end)) = app.selected_range().filter(|_| app.hex.is_none()) {
            lines.extend(selection_lines(app, start, end));
        }
        if let Some(look) = &seen.cursor {
            lines.extend(look_lines(app, look));
        }
        lines.extend(error_lines(app, cursor, cell_end, inner.width as usize));
        lines.extend(page_lines(app, cursor, cell_end));
        let blocks = block_lines(app, cursor, cell_end, inner.width as usize);
        let no_blocks = blocks.is_empty();
        lines.extend(blocks);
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
                lines.extend(origin_lines(app, cursor, cell_end, no_blocks, inner.width as usize));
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

/// The range selected with `v`: where it is, and what it holds.
fn selection_lines(app: &App, start: u64, end: u64) -> Vec<Line<'static>> {
    let mark = Style::new().fg(to_color(CURSOR_RGB, app.truecolor)).bold();
    let mut lines = vec![
        Line::from(vec![Span::styled(format!("{:<8}", "select"), mark), Span::raw(format!("{start:#x}"))]),
        kv("", format!("…{end:#x}) {}", format_size(end - start))),
    ];
    let mapped: u64 = app.view().overlapping(start, end).map(|v| v.end.min(end) - v.start.max(start)).sum();
    let pages = app.view().residency().counts(start, end);
    let mut what = vec![format!("{} mapped", format_size_short(mapped))];
    if pages.known > 0 {
        what.push(format!("{} in RAM", format_size_short(pages.resident() * PAGE_SIZE)));
    }
    lines.push(kv("", what.join(", ")));
    let heap = app.view().heap();
    if heap.since_ns.is_some() {
        let s = heap.summary(start, end);
        if s.count > 0 {
            lines.push(kv("", format!("heap {} in {} blocks", format_size_short(s.allocated), s.count)));
        }
    }
    lines.push(kv("keys", "Z fit · B its history"));
    lines.push(kv("", "p who points in · v, Esc end"));
    lines
}

/// How the cursor's cell looks on the map, which the cursor hides, and
/// what its color, shade and bar say: the legend's entry for it, in words.
fn look_lines(app: &App, look: &Look) -> Vec<Line<'static>> {
    let (style, glyph) = cell_style(look, app.truecolor);
    let glyph = if app.grid.dense { "█" } else { glyph };
    let mut why = Vec::new();
    if look.unknown && !app.grid.dense {
        why.push("contents unknown".to_string());
    }
    if let Some(step) = look.in_ram {
        why.push(step.phrase().to_string());
    }
    if let Some(fill) = look.fill.filter(|_| !look.unknown && !look.unscanned()) {
        let of = match fill.of {
            FillOf::Mapped => "mapped",
            FillOf::LiveBlocks => "in live blocks",
        };
        why.push(format!("{} {of}", fill.level.phrase()));
    }
    let mut lines = vec![Line::from(vec![
        Span::styled(format!("{:<8}", "looks"), dim()),
        Span::styled(glyph.repeat(2), style),
        Span::raw(format!(" {}", legend::hue_label(app, &look.hue))),
    ])];
    if !why.is_empty() {
        lines.push(kv("", why.join(", ")));
    }
    lines
}

/// The traced heap blocks in the cursor's cell: for a small cell each block
/// with its size, age, thread and site, and the call stack of the one picked
/// with `i`; for a large one the totals.
fn block_lines(app: &App, start: u64, end: u64, width: usize) -> Vec<Line<'static>> {
    let heap = app.view().heap();
    if heap.since_ns.is_none() {
        return Vec::new();
    }
    let s = heap.summary(start, end);
    let mut lines = Vec::new();
    if s.allocated == 0 && s.known_free == 0 && heap.pool_blocks_in(start, end).next().is_none() {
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
    if end - start > BLOCK_LIST_MAX_CELL {
        if s.allocated > 0 {
            lines.push(kv("mostly", short_name(&site_name(heap, s.top_stack)).to_string()));
        }
        return lines;
    }
    let now = app.view().last_ts_ns();
    let blocks = cell_blocks(heap, start, end);
    let picked = app.picked_block(start).min(blocks.len().saturating_sub(1));
    // Five blocks at a time, the picked one among them.
    const SHOWN: usize = 5;
    let first = (picked + 1).saturating_sub(SHOWN);
    if first > 0 {
        lines.push(Line::styled(format!("… {first} blocks before"), dim()));
    }
    for (i, b) in blocks.iter().enumerate().skip(first).take(SHOWN) {
        // A block a heap walk found has no age, thread or site of its own.
        let (when, site) = match (&b.pool, b.stack) {
            (Some(pool), _) => (format!("pool {pool} t{}", b.tid), short_name(&site_name(heap, b.stack)).to_string()),
            (None, WALKED) => {
                (format!("found by the walk +{:.1}s", app.timeline.rel(b.born_ns)), site_name(heap, b.stack))
            }
            (None, TCACHE_STRUCT) => (
                format!("found by the walk +{:.1}s", app.timeline.rel(b.born_ns)),
                format!("glibc's per-thread cache of thread {}", thread_label(app, b.tid)),
            ),
            (None, _) => {
                let age = now.saturating_sub(b.born_ns) as f64 / 1e9;
                (format!("{age:.1}s t{}", b.tid), short_name(&site_name(heap, b.stack)).to_string())
            }
        };
        let mark = if blocks.len() > 1 && i == picked { "▸" } else { "" };
        lines.push(Line::from(vec![
            Span::styled(mark, Style::new().fg(Color::Yellow).bold()),
            Span::styled(format!("{:#x} ", b.addr), Style::new().fg(Color::White)),
            Span::raw(format!("{} ", format_size_short(b.size))),
            Span::styled(when, dim()),
        ]));
        lines.push(Line::styled(clip(&format!("  {site}"), width), dim()));
    }
    let after = blocks.len().saturating_sub(first + SHOWN);
    if after > 0 {
        lines.push(Line::styled(format!("… and {after} more blocks"), dim()));
    }
    if let Some(b) = blocks.get(picked) {
        lines.extend(call_stack_lines(heap, b, blocks.len(), width));
    }
    // Where glibc keeps the free memory here, as the latest walk found it.
    let free: Vec<_> = heap.walked_free_in(start, end).collect();
    for &(s, e, state) in free.iter().take(2) {
        let at = heap.last_walk.map(|w| format!(", as the walk at +{:.1}s found it", app.timeline.rel(w.ts_ns)));
        lines.push(Line::from(vec![
            Span::styled(format!("{s:#x} "), Style::new().fg(Color::White)),
            Span::raw(format!("{} free", format_size_short(e - s))),
            Span::styled(at.unwrap_or_default(), dim()),
        ]));
        lines.push(Line::styled(format!("  {}", free_chunk_place(app, state)), dim()));
    }
    if free.len() > 2 {
        lines.push(Line::styled(format!("… and {} more free chunks", free.len() - 2), dim()));
    }
    lines
}

/// Most frames of a call stack the inspector shows.
const INSPECTOR_FRAMES: usize = 12;

/// The call stack of a block, innermost frame first: the frames inside the
/// allocator dimmed, the site bold, then its callers.
fn call_stack_lines(heap: &mlv_core::heap::Heap, b: &CellBlock, of: usize, width: usize) -> Vec<Line<'static>> {
    let Some(st) = heap.stack(b.stack).filter(|st| !st.frames.is_empty()) else { return Vec::new() };
    // Said here too: the inspector may lack the rows to reach the stack's end.
    let cut = if st.cut { format!(", cut at {}", st.frames.len()) } else { String::new() };
    let which = if of > 1 { format!("{:#x}{cut} (i: next)", b.addr) } else { format!("{:#x}{cut}", b.addr) };
    let mut lines = vec![kv("stack", which)];
    for (i, &pc) in st.frames.iter().enumerate().take(INSPECTOR_FRAMES) {
        let name = st.names.get(i).map_or_else(|| format!("{pc:#x}"), |n| short_name(n).to_string());
        let style = match st.site_frame {
            Some(site) if i == site => Style::new().bold(),
            Some(site) if i < site => dim(),
            _ => Style::new(),
        };
        lines.push(Line::styled(clip(&format!("  {name}"), width), style));
    }
    if let Some(end) = stack_end(st, INSPECTOR_FRAMES) {
        lines.push(Line::styled(clip(&end, width), dim()));
    } else if st.names.is_empty() {
        lines.push(Line::styled("  (naming the frames…)", dim()));
    }
    lines
}

/// What follows the first `shown` frames of a stack: how many more it has,
/// and whether it was cut, its outer callers missing (it went deeper than
/// the frames kept).
fn stack_end(st: &mlv_core::heap::Stack, shown: usize) -> Option<String> {
    let more = st.frames.len().saturating_sub(shown);
    let n = st.frames.len();
    match (more, st.cut) {
        (0, false) => None,
        (0, true) => Some(format!("  … cut at {n} frames: the callers above not kept")),
        (more, false) => Some(format!("  … {more} more frames")),
        (more, true) => Some(format!("  … {more} more frames, cut at {n}: the callers above not kept")),
    }
}

/// Most frames of the call stack that made a mapping the inspector shows.
const ORIGIN_FRAMES: usize = 8;

/// Who made the memory under the cursor: the traced call, the function that
/// made it, its thread and time; and the call stack, innermost first, the C
/// library's and the allocator's frames dimmed and the call site bold, unless
/// the cell holds blocks whose own stacks the inspector shows.
fn origin_lines(app: &App, start: u64, end: u64, with_stack: bool, width: usize) -> Vec<Line<'static>> {
    let view = app.view();
    let Some(o) = view.origin_at(start).or_else(|| view.origins_in(start, end).next()) else { return Vec::new() };
    let mut lines = vec![
        kv(
            "made by",
            clip(&format!("{} in {}", o.call.name(), call_site_name(view, o.stack)), width.saturating_sub(8)),
        ),
        kv(
            "",
            clip(
                &format!("thread {}, +{:.1}s", thread_label(app, o.tid), app.timeline.rel(o.ts_ns)),
                width.saturating_sub(8),
            ),
        ),
    ];
    let Some(st) = view.heap().stack(o.stack).filter(|st| with_stack && !st.frames.is_empty()) else { return lines };
    if st.cut {
        lines.push(kv("", format!("its stack cut at {} frames", st.frames.len())));
    }
    let site = view.call_site(o.stack);
    for (i, &pc) in st.frames.iter().enumerate().take(ORIGIN_FRAMES) {
        let name = st.names.get(i).map_or_else(|| format!("{pc:#x}"), |n| short_name(n).to_string());
        let style = match site {
            Some(s) if i == s => Style::new().bold(),
            Some(s) if i < s => dim(),
            None => dim(),
            _ => Style::new(),
        };
        lines.push(Line::styled(clip(&format!("  {name}"), width), style));
    }
    if let Some(end) = stack_end(st, ORIGIN_FRAMES) {
        lines.push(Line::styled(clip(&end, width), dim()));
    }
    lines
}

/// Where a free chunk is kept, in words.
fn free_chunk_place(app: &App, state: ChunkState) -> String {
    match state {
        ChunkState::Tcache { tid } if tid != 0 => format!("in the cache (tcache) of thread {}", thread_label(app, tid)),
        ChunkState::Tcache { .. } => "in a thread's cache (tcache)".into(),
        ChunkState::Binned => "in a bin of its arena".into(),
        ChunkState::Top => "the top of its arena, where new chunks are cut".into(),
        other => other.describe(),
    }
}

pub(crate) fn thread_label(app: &App, tid: u32) -> String {
    match app.view().threads().get(&tid) {
        Some(t) => format!("{tid} {}", t.name),
        None => tid.to_string(),
    }
}

/// What the inspector says about a thread stack under the cursor: whose it
/// is, and how deep the thread uses it. A stack grows down from its end.
fn stack_lines(app: &App, cursor: u64, v: &mlv_core::Vma) -> Vec<Line<'static>> {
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

/// `text` cut to `width` characters, with an ellipsis if it was longer.
pub(crate) fn clip(text: &str, width: usize) -> String {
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
    // Who made each mapping, where a tracer saw it and there is room
    // beside the names.
    let made = area.width >= MADE_BY_FROM && app.view().origins_in(0, u64::MAX).next().is_some();
    let rows: Vec<Row> = app
        .sorted_mappings()
        .into_iter()
        .map(|v| {
            let u = app.view().usage(v);
            let num =
                |f: fn(&mlv_core::VmaUsage) -> u64| u.map(|u| format_size_short(f(u))).unwrap_or_else(|| "-".into());
            let color = to_color(kind_rgb(v.kind), app.truecolor);
            let mut cells = vec![
                Cell::from(format!("{:0aw$x}", v.start)),
                Cell::from(format!("{:0aw$x}", v.end)),
                Cell::from(format_size_short(v.len())),
                Cell::from(v.perms.to_string()),
                Cell::from(Span::styled(v.kind.label(), Style::new().fg(color))),
                Cell::from(num(|u| u.rss)),
                Cell::from(num(|u| u.pss)),
                Cell::from(num(|u| u.swap)),
            ];
            if made {
                cells.push(Cell::from(made_by(app, v.start)));
            }
            cells.push(Cell::from(v.display_name().to_string()));
            Row::new(cells)
        })
        .collect();
    let aw16 = aw as u16;
    let mut widths = vec![
        Constraint::Length(aw16),
        Constraint::Length(aw16),
        Constraint::Length(7),
        Constraint::Length(4),
        Constraint::Length(14),
        Constraint::Length(7),
        Constraint::Length(7),
        Constraint::Length(7),
    ];
    let mut names = vec!["start", "end", "size", "perm", "kind", "RSS", "PSS", "swap"];
    if made {
        widths.push(Constraint::Length(MADE_BY_WIDTH as u16));
        names.push("made by");
    }
    widths.push(Constraint::Min(10));
    names.push("name");
    let header = Row::new(names).style(dim().bold());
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

/// Width of the Mappings tab's "made by" column, and the narrowest tab
/// that has it.
const MADE_BY_WIDTH: usize = 26;
const MADE_BY_FROM: u16 = 140;

/// The function that made the memory at `addr` and its call, for the Mappings
/// tab: empty where no traced call did.
fn made_by(app: &App, addr: u64) -> String {
    let view = app.view();
    view.origin_at(addr)
        .map(|o| clip(&format!("{} {}", o.call.name(), call_site_name(view, o.stack)), MADE_BY_WIDTH - 1))
        .unwrap_or_default()
}

/// Seconds from where the timeline begins, as the timeline counts them.
fn rel_secs(app: &App, ts: u64) -> f64 {
    app.timeline.rel(ts)
}

/// Columns of a thread's sparkline, and the recorded time each covers.
const SPARK_COLUMNS: usize = 16;
const SPARK_STEP_NS: u64 = 2_000_000_000;

fn draw_threads(f: &mut Frame, area: Rect, app: &mut App) {
    let rows_visible = area.height.saturating_sub(3) as u64;
    app.grid.rows_visible = rows_visible.max(1);
    let view = app.view();
    let now = view.last_ts_ns();
    let playhead = app.playhead();
    let main_stack = view.vmas().find(|v| v.name.as_deref() == Some("[stack]")).map(|v| (v.start, v.end));
    let size = |b: u64| format_size_short(b);
    let traced = view.heap().since_ns.is_some();
    // Allocations a second in each step of the last 32 seconds, per
    // thread, on one scale for all threads.
    let spark: std::collections::HashMap<u32, Vec<f64>> = app
        .timeline
        .threads
        .iter()
        .map(|(tid, series)| {
            let cols = (0..SPARK_COLUMNS as u64)
                .map(|i| {
                    let t = playhead.saturating_sub((SPARK_COLUMNS as u64 - 1 - i) * SPARK_STEP_NS);
                    series.rates(t, SPARK_STEP_NS).0
                })
                .collect();
            (*tid, cols)
        })
        .collect();
    let spark_peak = spark.values().flatten().copied().fold(0.0, f64::max).max(1e-9);
    // Which arena holds each thread's live bytes: a walk over every block,
    // so done at most twice a second.
    let arenas = {
        let mut cache = app.thread_arenas.borrow_mut();
        if cache.as_ref().is_none_or(|(at, _)| at.elapsed() >= std::time::Duration::from_millis(500)) {
            *cache = Some((std::time::Instant::now(), crate::heapview::thread_arenas(view)));
        }
        cache.as_ref().map(|(_, a)| a.clone()).unwrap_or_default()
    };
    const LEVELS: [char; 9] = [' ', '▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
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
            let series = app.timeline.threads.get(&t.tid);
            let (alloc_rate, free_rate) = series.map_or((0.0, 0.0), |s| s.rates(playhead, 1_000_000_000));
            let rate = |r: f64| if traced && series.is_some() { format_count(r) } else { String::new() };
            let sparkline: String = spark
                .get(&t.tid)
                .map(|cols| {
                    cols.iter()
                        .map(|&v| {
                            if v <= 0.0 {
                                LEVELS[0]
                            } else {
                                LEVELS[((v / spark_peak * 8.0).ceil() as usize).clamp(1, 8)]
                            }
                        })
                        .collect()
                })
                .unwrap_or_default();
            let arena = match arenas.get(&t.tid) {
                Some(&(id, share)) => {
                    let name = match id {
                        mlv_core::arena::ArenaId::Main => "brk".to_string(),
                        mlv_core::arena::ArenaId::At(base) => format!("{base:x}"),
                        mlv_core::arena::ArenaId::OnTheirOwn => "own maps".to_string(),
                    };
                    format!("{name} {:.0}%", 100.0 * share)
                }
                None => String::new(),
            };
            let growth = app.diff.as_ref().filter(|_| traced).map(|b| {
                let before = b.heap.threads().get(&t.tid).map_or(0, |bt| bt.tally.live_bytes);
                signed_size(h.tally.live_bytes as i64 - before as i64)
            });
            Row::new(vec![
                Cell::from(t.tid.to_string()),
                Cell::from(format!("{}{}", t.name, if main { " (main)" } else { "" })),
                Cell::from(if traced { size(h.tally.live_bytes) } else { String::new() }),
                Cell::from(growth.unwrap_or_default()),
                Cell::from(rate(alloc_rate)),
                Cell::from(rate(free_rate)),
                Cell::from(Span::styled(sparkline, Style::new().fg(Color::Magenta))),
                Cell::from(arena),
                Cell::from(xfree),
                Cell::from(if traced { h.tally.allocs.to_string() } else { String::new() }),
                Cell::from(if traced { h.frees_done.to_string() } else { String::new() }),
                Cell::from(format!("{:.1}s", now.saturating_sub(t.first_seen_ns) as f64 / 1e9)),
                Cell::from(stack.map(|(s, e)| size(e - s)).unwrap_or_default()),
                Cell::from(used(t.sp)),
                Cell::from(used(t.sp_lowest)),
            ])
        })
        .collect();
    let n = rows.len();
    let header = Row::new([
        "tid",
        "name",
        "live heap",
        "growth",
        "alloc/s",
        "free/s",
        "allocations, 32s",
        "arena of its bytes",
        "x-free",
        "allocs",
        "frees",
        "seen for",
        "stack",
        "sp depth",
        "deepest",
    ])
    .style(dim().bold());
    let baseline = match &app.diff {
        Some(b) => format!(" · growth since +{:.1}s", app.timeline.rel(b.ts_ns)),
        None if traced => " · d: baseline".to_string(),
        None => String::new(),
    };
    let title = if view.is_traced() {
        format!(
            " threads · {n}{baseline} · traced: stacks from clone3, depth from the stack pointer when switched out · Enter shows the stack "
        )
    } else {
        format!(" threads · {n}{baseline} · polled from /proc; stacks and depths need eBPF (run with sudo) ")
    };
    let mut state = TableState::default().with_selected(Some(app.threads_selected.min(n.saturating_sub(1))));
    *state.offset_mut() = app.threads_selected.saturating_sub(rows_visible.saturating_sub(1) as usize);
    let widths = [
        Constraint::Length(8),
        Constraint::Length(20),
        Constraint::Length(9),
        Constraint::Length(8),
        Constraint::Length(8),
        Constraint::Length(8),
        Constraint::Length(SPARK_COLUMNS as u16),
        Constraint::Length(18),
        Constraint::Length(6),
        Constraint::Length(8),
        Constraint::Length(8),
        Constraint::Length(8),
        Constraint::Length(7),
        Constraint::Length(8),
        Constraint::Length(8),
    ];
    let table = Table::new(rows, widths)
        .header(header)
        .block(table_block(title))
        .row_highlight_style(Style::new().bg(Color::Indexed(237)).bold());
    f.render_stateful_widget(table, area, &mut state);
}

/// 1234567 as "1.2M", for rates.
pub(crate) fn format_count(v: f64) -> String {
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
/// allocator is the same function, together. The latest wrong free at an
/// address in `[start, end)`, with the stacks of the frees, for the inspector.
fn error_lines(app: &App, start: u64, end: u64, width: usize) -> Vec<Line<'static>> {
    let heap = app.view().heap();
    let Some(e) = settled_errors(heap, app.errors_now()).filter(|e| (start..end).contains(&e.addr)).last() else {
        return Vec::new();
    };
    let red = Style::new().fg(Color::Indexed(203)).bold();
    let n = 6;
    let wrap = |s: String| -> String {
        if s.chars().count() > width.saturating_sub(10) && width > 20 {
            s.chars().take(width - 11).collect::<String>() + "…"
        } else {
            s
        }
    };
    let mut lines = vec![
        Line::styled(error_summary(e), red),
        kv("by", format!("thread {} at +{:.3}s", e.tid, app.timeline.rel(e.ts_ns))),
        kv("", wrap(stack_line(heap, e.stack, n))),
    ];
    match &e.kind {
        HeapErrorKind::DoubleFree { first: Some(f) } => {
            lines.push(kv("before", format!("thread {} at +{:.3}s", f.tid, app.timeline.rel(f.ts_ns))));
            lines.push(kv("", wrap(stack_line(heap, f.stack, n))));
        }
        HeapErrorKind::DoubleFree { first: None } => {
            lines.push(Line::styled(
                "the free before is older than the heap keeps: B tells the address's history",
                dim(),
            ));
        }
        HeapErrorKind::Inside { block, size, born_ns, tid, stack } => {
            lines.push(kv(
                "block",
                format!("{block:#x}, {} from thread {tid} at +{:.3}s", format_size(*size), app.timeline.rel(*born_ns)),
            ));
            lines.push(kv("", wrap(stack_line(heap, *stack, n))));
        }
        HeapErrorKind::NotABlock => {}
    }
    lines.push(Line::raw(""));
    lines
}

/// The trend column of a site: its live bytes over the 32 s ending at
/// `playhead`, 16 cells of 2 s each, scaled to its own peak there, after `↗`
/// when the site only grows.
fn trend_cell(series: Option<&crate::history::SiteSeries>, playhead: u64, trend: Option<Trend>) -> Cell<'static> {
    let Some(series) = series else { return Cell::from("") };
    const LEVELS: [char; 9] = [' ', '▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let values: Vec<Option<u64>> = (0..SPARK_COLUMNS as u64)
        .map(|i| series.at(playhead.saturating_sub((SPARK_COLUMNS as u64 - 1 - i) * SPARK_STEP_NS)))
        .collect();
    let peak = values.iter().flatten().copied().max().unwrap_or(0).max(1);
    let line: String = values
        .iter()
        .map(|v| match v {
            None | Some(0) => LEVELS[0],
            Some(v) => LEVELS[((v * 8).div_ceil(peak) as usize).clamp(1, 8)],
        })
        .collect();
    let grows = trend.is_some_and(|t| t.only_grows);
    Cell::from(Line::from(vec![
        Span::styled(if grows { "↗ " } else { "  " }, Style::new().fg(Color::Indexed(209)).bold()),
        Span::styled(line, Style::new().fg(Color::Indexed(110))),
    ]))
}

/// The histogram of `l` in one line, from its shortest lifetimes to its
/// longest, with the median and the temporary allocations of `allocs`.
fn lifetime_line(l: &Lifetimes, allocs: u64) -> Line<'static> {
    let Some(median) = l.median_bucket() else {
        return Line::styled(" lifetimes: none of its blocks has been freed yet", dim());
    };
    let first = l.buckets.iter().position(|&b| b > 0).unwrap_or(0);
    let last = l.buckets.iter().rposition(|&b| b > 0).unwrap_or(first);
    let peak = l.buckets[first..=last].iter().copied().max().unwrap_or(1).max(1) as u64;
    const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let bars: String = l.buckets[first..=last]
        .iter()
        .map(|&b| if b == 0 { ' ' } else { BARS[((b as u64 * 8 - 1) / peak).min(7) as usize] })
        .collect();
    let temporary = temporary_percent(l, allocs).map(|p| format!(" · {p}% temporary")).unwrap_or_default();
    if first == last {
        return Line::from(vec![
            Span::styled(" lifetimes ", dim()),
            Span::raw(match l.count() {
                1 => format!("its one freed block lived {}{temporary}", lifetime_range(first)),
                n => format!("all {n} freed blocks lived {}{temporary}", lifetime_range(first)),
            }),
        ]);
    }
    Line::from(vec![
        Span::styled(" lifetimes ", dim()),
        Span::styled(lifetime_range(first), dim()),
        Span::raw(" "),
        Span::styled(bars, Style::new().fg(Color::Indexed(110))),
        Span::raw(" "),
        Span::styled(lifetime_range(last), dim()),
        Span::raw(format!(" · median {} · {} freed{temporary}", lifetime_range(median), l.count())),
    ])
}

fn draw_sites(f: &mut Frame, area: Rect, app: &mut App) {
    // The bottom line: the lifetimes of the selected site or path.
    let [area, lifetimes_area] = Layout::vertical([Constraint::Min(3), Constraint::Length(1)]).areas(area);
    let rows_visible = area.height.saturating_sub(3) as u64;
    app.grid.rows_visible = rows_visible.max(1);
    let heap = app.view().heap();
    if heap.since_ns.is_none() {
        let text = vec![
            Line::raw(""),
            Line::raw("  Allocations are not traced in this session."),
            Line::styled(
                "  Start the program with `memlive run`, or attach as root; the Help tab says why not.",
                dim(),
            ),
        ];
        f.render_widget(Paragraph::new(text).block(table_block(" sites ".into())), area);
        return;
    }
    let lines = app.sites_lines();
    let playhead = app.playhead();
    // Columns that would be empty: growth without a baseline, leaked
    // without a leak scan.
    let (show_growth, show_leaked) = (app.diff.is_some(), app.leaks.is_some());
    let total = heap.total();
    let size = |b: u64| format_size_short(b);
    let share = |b: u64| if total.live_bytes > 0 { 100.0 * b as f64 / total.live_bytes as f64 } else { 0.0 };
    // What the latest leak scan found unreachable and still lives, per
    // stack, and so per site and per call path.
    let leaked = app.leaks.as_ref().map(|(_, blocks)| crate::heapview::leaked_by_stack(heap, blocks));
    let mut leaked_sites: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    for (stack, (bytes, _)) in leaked.iter().flatten() {
        *leaked_sites.entry(site_name(heap, *stack)).or_default() += bytes;
    }
    let leaked_path = |stacks: &[StackId]| -> String {
        let Some(l) = &leaked else { return String::new() };
        let bytes: u64 = stacks.iter().filter_map(|s| l.get(s)).map(|t| t.0).sum();
        if bytes == 0 { String::new() } else { size(bytes) }
    };
    let table_rows: Vec<Row> = lines
        .iter()
        .map(|line| match line {
            SitesLine::Site(r) => {
                let style = match &app.solo {
                    Some(Solo::Site(n)) if *n == r.name => Style::new().fg(Color::Yellow),
                    _ => Style::new(),
                };
                let open = match app.sites_open.as_deref() {
                    _ if r.stacks == 0 => "  ",
                    Some(n) if n == r.name => "▾ ",
                    _ => "▸ ",
                };
                let trend = trend_cell(app.timeline.sites.get(&r.name), playhead, r.trend);
                let mut cells = vec![
                    Cell::from(size(r.live_bytes)),
                    Cell::from(format!("{:.0}%", share(r.live_bytes))),
                    trend,
                    Cell::from(r.live_count.to_string()),
                    Cell::from(r.allocs.to_string()),
                    Cell::from(r.frees.to_string()),
                    Cell::from(size(r.allocated_bytes)),
                    Cell::from(temporary_percent(&r.lifetimes, r.allocs).map(|p| format!("{p}%")).unwrap_or_default()),
                    Cell::from(r.lifetimes.median_bucket().map(lifetime_range).unwrap_or_default()),
                ];
                if show_growth {
                    cells.push(Cell::from(r.growth.map(signed_size).unwrap_or_default()));
                }
                if show_leaked {
                    cells.push(Cell::from(leaked_sites.get(&r.name).map(|&b| size(b)).unwrap_or_default()));
                }
                cells.push(Cell::from(Line::from(vec![Span::styled(open, dim()), Span::raw(r.name.clone())])));
                Row::new(cells).style(style)
            }
            SitesLine::Path { path, last, .. } => {
                let branch = if *last { "  └ " } else { "  ├ " };
                // A cut path says so first: its end may not fit.
                let callers = match (path.callers.is_empty(), path.cut) {
                    (true, _) => "(no callers captured)".to_string(),
                    (false, false) => format!("← {}", path.callers.join(" ← ")),
                    (false, true) => format!("(cut) ← {}", path.callers.join(" ← ")),
                };
                let stacks =
                    if path.stacks.len() > 1 { format!("  ({} stacks)", path.stacks.len()) } else { String::new() };
                let mut cells = vec![
                    Cell::from(size(path.live_bytes)),
                    Cell::from(format!("{:.0}%", share(path.live_bytes))),
                    Cell::from(""),
                    Cell::from(path.live_count.to_string()),
                    Cell::from(path.allocs.to_string()),
                    Cell::from(path.frees.to_string()),
                    Cell::from(size(path.allocated_bytes)),
                    Cell::from(
                        temporary_percent(&path.lifetimes, path.allocs).map(|p| format!("{p}%")).unwrap_or_default(),
                    ),
                    Cell::from(path.lifetimes.median_bucket().map(lifetime_range).unwrap_or_default()),
                ];
                if show_growth {
                    cells.push(Cell::from(path.growth.map(signed_size).unwrap_or_default()));
                }
                if show_leaked {
                    cells.push(Cell::from(leaked_path(&path.stacks)));
                }
                cells.push(Cell::from(Line::from(vec![
                    Span::styled(branch, dim()),
                    Span::raw(callers),
                    Span::styled(stacks, dim()),
                ])));
                Row::new(cells).style(Style::new().fg(Color::Indexed(250)))
            }
        })
        .collect();
    let n = lines.iter().filter(|l| matches!(l, SitesLine::Site(_))).count();
    let shown = table_rows.len();
    let mut header = vec!["live", "share", "trend", "blocks", "allocs", "frees", "total", "temp", "lifetime"];
    let mut widths = vec![
        Constraint::Length(9),
        Constraint::Length(6),
        Constraint::Length(18),
        Constraint::Length(8),
        Constraint::Length(9),
        Constraint::Length(9),
        Constraint::Length(9),
        Constraint::Length(5),
        Constraint::Length(12),
    ];
    if show_growth {
        header.push("growth");
        widths.push(Constraint::Length(9));
    }
    if show_leaked {
        header.push("leaked");
        widths.push(Constraint::Length(9));
    }
    header.push("site (first frame outside the allocator)");
    widths.push(Constraint::Min(20));
    let header = Row::new(header).style(dim().bold());
    let diff = match &app.diff {
        Some(b) => format!(" · growth since +{:.1}s", app.timeline.rel(b.ts_ns)),
        None => " · d: baseline".into(),
    };
    let leaks = match &app.leaks {
        Some((ts, _)) => format!(" · leaked: scan at +{:.1}s", app.timeline.rel(*ts)),
        None => " · R: leak scan".into(),
    };
    let title = format!(
        " sites · {n} · {} live in {} blocks · by {} (s){diff}{leaks} · l: call paths · Enter: on the map ",
        size(total.live_bytes),
        total.live_count,
        app.sites_sort.label()
    );
    let mut state = TableState::default().with_selected(Some(app.sites_selected.min(shown.saturating_sub(1))));
    *state.offset_mut() = app.sites_selected.saturating_sub(rows_visible.saturating_sub(1) as usize);
    let table = Table::new(table_rows, widths)
        .header(header)
        .block(table_block(title))
        .row_highlight_style(Style::new().bg(Color::Indexed(237)).bold());
    f.render_stateful_widget(table, area, &mut state);
    let selected = lines.get(app.sites_selected.min(lines.len().saturating_sub(1)));
    let lifetimes = match selected {
        Some(SitesLine::Site(r)) => Some(lifetime_line(&r.lifetimes, r.allocs)),
        Some(SitesLine::Path { path, .. }) => Some(lifetime_line(&path.lifetimes, path.allocs)),
        None => None,
    };
    if let Some(line) = lifetimes {
        f.render_widget(Paragraph::new(line), lifetimes_area);
    }
}

/// Per arena: how much is live, free, resident, and how fragmented the
/// free memory is. Answers "why does RSS not drop after free": free memory that
/// stays resident is bloat.
fn draw_stats(f: &mut Frame, area: Rect, app: &mut App) {
    let heap = app.view().heap();
    // What collection lost, at the moment shown.
    let losses = loss_lines(app);
    let losses_height = (losses.len() as u16 + 2).min(area.height / 3).max(3);
    let [table_area, losses_area, notes] =
        Layout::vertical([Constraint::Min(5), Constraint::Length(losses_height), Constraint::Length(9)]).areas(area);
    f.render_widget(
        Paragraph::new(losses)
            .wrap(Wrap { trim: false })
            .block(table_block(" losses, and the layers they touched ".into())),
        losses_area,
    );
    let rows = arena_rows(app.view());
    let size = |b: u64| format_size_short(b);
    let malloc = heap.malloc.clone();
    // What malloc_trim(0) would give back of an arena's memory in RAM at
    // the latest walk.
    let trim = |r: &crate::heapview::ArenaRow| match &malloc {
        Some(m) if m.trim_known() => size(m.trim_resident_in(r.start, r.end)),
        Some(_) => "?".to_string(),
        None => "-".to_string(),
    };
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
                Cell::from(if r.standalone() { "-".into() } else { trim(r) }),
                Cell::from(if r.standalone() { "-".into() } else { size(r.largest_free) }),
                Cell::from(if r.standalone() { "-".into() } else { format!("{:.0}%", 100.0 * r.fragmentation()) }),
            ])
        })
        .collect();
    let header =
        Row::new(["arena", "usable", "in RAM", "live", "blocks", "free", "bloat", "trim", "largest free", "frag"])
            .style(dim().bold());
    let widths = [
        Constraint::Length(27),
        Constraint::Length(9),
        Constraint::Length(9),
        Constraint::Length(9),
        Constraint::Length(8),
        Constraint::Length(9),
        Constraint::Length(9),
        Constraint::Length(9),
        Constraint::Length(13),
        Constraint::Length(6),
    ];
    let t = heap.total();
    // Traced from the start, a free of an unknown block is a wrong one;
    // attached, one of a block from before tracing.
    let unknown = if heap.checks_frees() || heap.error_count() > 0 {
        match settled_error_count(heap, app.errors_now()) {
            1 => "1 wrong free (E)".to_string(),
            n => format!("{n} wrong frees (E)"),
        }
    } else {
        format!("{} frees of blocks from before tracing", heap.frees_of_unknown)
    };
    let title = format!(
        " stats · {} live in {} blocks · {} allocations, {} frees · {unknown} · {} inferred frees ",
        size(t.live_bytes),
        t.live_count,
        t.allocs,
        t.frees,
        heap.inferred_frees
    );
    f.render_widget(Table::new(table_rows, widths).header(header).block(table_block(title)), table_area);
    let blocks = |n: u64| if n == 1 { "1 block".to_string() } else { format!("{n} blocks") };
    let walk = match heap.last_walk {
        Some(w) => format!(
            " heap walk +{:.1}s: {} chunks, {} from before tracing found, {} that tracing thought live were free, \
             threads stopped {:.1} ms{}{}{} (W walks again; A walks the whole heap)",
            app.timeline.rel(w.ts_ns),
            w.chunks,
            blocks(w.found),
            blocks(w.stale),
            w.stopped_ns as f64 / 1e6,
            if w.retries > 0 { format!(", {} retries", w.retries) } else { String::new() },
            if w.skipped > 0 { format!(", {} parts not walked", w.skipped) } else { String::new() },
            if w.unguarded > 0 {
                format!(", {} left unknown: the walk came after more frees than are remembered", blocks(w.unguarded))
            } else {
                String::new()
            },
        ),
        None if heap.all_known() => {
            " no heap walk: everything was traced from the start (W walks the heap anyway)".into()
        }
        None => " no heap walk yet: blocks from before tracing are unknown until freed (W walks the heap)".into(),
    };
    let text = vec![
        Line::styled(walk, Style::new().fg(Color::White)),
        Line::styled(" usable: mapped with access · in RAM: resident pages · live: bytes in traced blocks", dim()),
        Line::styled(" free: usable minus live · bloat: in RAM minus live, memory freed but still held", dim()),
        Line::styled(
            " trim: the part of it malloc_trim(0) would give back, at the latest walk (whole pages in free chunks, the top's end)",
            dim(),
        ),
        Line::styled(" largest free: the longest stretch without a live block · frag: share of free memory", dim()),
        Line::styled("   outside it (0% = all free memory in one piece)", dim()),
        Line::styled(" * the arena existed before tracing started: blocks allocated before are not counted", dim()),
        Line::styled("   until they are freed, so live is too low and free too high there", dim()),
    ];
    f.render_widget(Paragraph::new(text), notes);
}

/// The losses of the model shown, kind by kind, then the state of each layer
/// they touched.
fn loss_lines(app: &App) -> Vec<Line<'static>> {
    let ledger = app.view().ledger();
    let rel = |ts: u64| format!("+{:.1}s", app.timeline.rel(ts));
    let mut lines = Vec::new();
    for (loss, t) in ledger.losses() {
        let when = if t.first_ns == t.last_ns {
            format!("at {}", rel(t.first_ns))
        } else {
            format!("{} to {}, {} reports", rel(t.first_ns), rel(t.last_ns), t.reports)
        };
        let style = if loss.layer().is_some() { Style::new().fg(Color::Red) } else { Style::new().fg(Color::Yellow) };
        lines.push(Line::from(vec![
            Span::styled(format!(" {} ", loss.count_of(t.count)), style.bold()),
            Span::raw(loss.describe()),
            Span::styled(format!("  ({when})"), dim()),
        ]));
    }
    for (layer, st) in ledger.layers() {
        let state = match (st.stopped, st.degraded_since, st.healed) {
            (Some((at, by)), _, _) => format!("stopped at {}: {} failed", rel(at), by.describe()),
            (None, Some(since), _) => format!("DEGRADED since {}, {} lost since", rel(since), ledger.lost_since(layer)),
            (None, None, Some((at, how))) => format!(
                "healed at {} by {}",
                rel(at),
                match how {
                    mlv_core::ledger::Heal::Synced => "a comparison with /proc",
                    mlv_core::ledger::Heal::Walked => "a complete heap walk",
                }
            ),
            (None, None, None) => "whole".to_string(),
        };
        let style = if st.is_marked() { Style::new().fg(Color::Red) } else { dim() };
        lines.push(Line::styled(format!(" {}: {state}", layer.name()), style));
    }
    if lines.is_empty() {
        lines.push(Line::styled(" nothing lost so far", dim()));
    }
    lines
}

/// The name of an arena's bin: what it holds.
fn bin_name(index: u16) -> String {
    let (low, high) = mlv_core::walk::bin_sizes(index);
    let size = |b: u64| format_size_short(b);
    match index {
        1 => "unsorted".to_string(),
        2..=63 => format!("small {}", size(low)),
        _ if high == u64::MAX => format!("large {}+", size(low)),
        // Exact while the sizes are short enough to tell bins apart.
        _ if high <= 10 << 10 => format!("large {low}–{}B", high - 16),
        _ => format!("large {}–{}", size(low), size(high - 16)),
    }
}

/// A bar of `share` (0 to 1) in `width` cells, in eighths.
fn share_bar(share: f64, width: usize) -> String {
    const PARTS: [&str; 8] = ["", "▏", "▎", "▍", "▌", "▋", "▊", "▉"];
    let eighths = (share.clamp(0.0, 1.0) * width as f64 * 8.0).round() as usize;
    let mut s = "█".repeat(eighths / 8);
    s.push_str(PARTS[eighths % 8]);
    s
}

/// What glibc's own records said at the latest heap walk: malloc's parameters,
/// each arena's memory, top and bins, each thread's cache, and what
/// `malloc_trim(0)` would give back. For learning how malloc works, and for
/// debugging it.
fn draw_malloc(f: &mut Frame, area: Rect, app: &mut App) {
    let size = |b: u64| format_size_short(b);
    let Some(report) = app.view().heap().malloc.clone() else {
        let why = if app.replay {
            "No heap walk before this moment of the recording."
        } else {
            "No heap walk yet. W walks the heap: memlive stops the program's threads while it reads glibc's own \
             records of its memory, 1 s at most (A: for as long as the whole heap takes). It needs root, or a \
             program started with `memlive run`."
        };
        let text = vec![
            Line::raw(""),
            Line::raw(format!(" {why}")),
            Line::raw(""),
            Line::styled(
                " This tab then shows what those records said: malloc's thresholds, how much memory each arena took \
                 from the system,",
                dim(),
            ),
            Line::styled(
                " its free chunks by size (its bins), the chunks each thread keeps for itself (its cache), and what a \
                 call to malloc_trim(0)",
                dim(),
            ),
            Line::styled(" would give back to the system.", dim()),
        ];
        f.render_widget(Paragraph::new(text).wrap(Wrap { trim: false }).block(table_block(" malloc ".into())), area);
        return;
    };
    let title = format!(
        " malloc · glibc {} · walk at +{:.1}s, threads stopped {:.1} ms{} ",
        report.glibc,
        app.timeline.rel(report.ts_ns),
        report.stopped_ns as f64 / 1e6,
        if app.replay { "" } else { " · W walks again" }
    );
    // malloc's parameters, in words.
    let params = match &report.params {
        Some(p) => {
            let threshold = if p.dynamic_threshold {
                "it moves up to 32M as mapped blocks are freed"
            } else {
                "fixed by the program"
            };
            let arenas = match p.arena_max {
                0 => "up to 8 per core".to_string(),
                n => format!("up to {n}"),
            };
            vec![
                Line::from(vec![
                    Span::raw(format!(" mmap threshold {}", size(p.mmap_threshold))),
                    Span::styled(format!(": requests from it get a mapping of their own ({threshold})"), dim()),
                ]),
                Line::raw(format!(
                    " trim threshold {} · top pad {} · mapped on their own: {} blocks, {} (most {}, {}; limit {})",
                    size(p.trim_threshold),
                    size(p.top_pad),
                    p.mapped,
                    size(p.mapped_bytes),
                    p.mapped_peak,
                    size(p.mapped_bytes_peak),
                    p.mapped_limit
                )),
                Line::raw(format!(
                    " arenas: {} of {arenas} · thread caches: {} sizes up to {}, {} chunks each",
                    report.arenas.len(),
                    p.tcache_bins,
                    size(p.tcache_max_bytes),
                    p.tcache_count
                )),
            ]
        }
        None => vec![
            Line::raw(format!(
                " {} blocks mapped on their own, {} · malloc's parameters (mp_) were not found: its thresholds are \
                 not known",
                report.mapped,
                size(report.mapped_bytes)
            )),
            Line::raw(""),
        ],
    };
    // As tall as its lines need, wrapped in a narrow terminal.
    let inner = area.width.saturating_sub(2).max(1) as usize;
    let params_height = params.iter().map(|l| l.width().div_ceil(inner).max(1)).sum::<usize>() as u16 + 2;
    let arenas_height = (report.arenas.len() as u16 + 3).min(area.height / 3).max(4);
    let [params_area, arenas_area, lower, notes] = Layout::vertical([
        Constraint::Length(params_height),
        Constraint::Length(arenas_height),
        Constraint::Min(4),
        Constraint::Length(4),
    ])
    .areas(area);
    f.render_widget(Paragraph::new(params).wrap(Wrap { trim: false }).block(table_block(title)), params_area);
    // The arenas, the main one first.
    let mut arenas: Vec<&mlv_core::walk::WalkedArena> = report.arenas.iter().collect();
    arenas.sort_by_key(|a| (!a.main, a.heaps.first().map_or(a.state, |h| h.0)));
    let selected = app.malloc_selected.min(arenas.len().saturating_sub(1));
    let arena_name = |a: &mlv_core::walk::WalkedArena| match (a.main, a.heaps.first()) {
        (true, _) if a.heaps.len() > 1 => format!("main arena, {} parts", a.heaps.len()),
        (true, _) => "main arena".to_string(),
        (false, Some(&(start, _))) => format!("arena at {start:#x}"),
        (false, None) => format!("arena {:#x}", a.state),
    };
    let rows: Vec<Row> = arenas
        .iter()
        .map(|a| {
            let threads = match a.threads.as_slice() {
                [] => "-".to_string(),
                [t] => t.to_string(),
                ts => format!("{} threads", ts.len()),
            };
            let (n, bytes) = a.bins.iter().fold((0u64, 0u64), |(n, b), t| (n + t.count as u64, b + t.bytes));
            let (fast_n, fast_bytes) = a.fast.iter().fold((0u64, 0u64), |(n, b), t| (n + t.count as u64, b + t.bytes));
            Row::new(vec![
                Cell::from(arena_name(a)),
                Cell::from(threads),
                Cell::from(size(a.system_mem)),
                Cell::from(size(a.max_system_mem)),
                Cell::from(size(a.top_size)),
                Cell::from(n.to_string()),
                Cell::from(size(bytes)),
                Cell::from(if fast_n == 0 { "-".into() } else { format!("{fast_n} · {}", size(fast_bytes)) }),
                Cell::from(if a.trim_known { size(a.trim_resident()) } else { "?".into() }),
            ])
        })
        .collect();
    let header = Row::new(["arena", "threads", "from system", "most", "top", "in bins", "bytes", "fast bins", "trim"])
        .style(dim().bold());
    let widths = [
        Constraint::Length(30),
        Constraint::Length(11),
        Constraint::Length(12),
        Constraint::Length(9),
        Constraint::Length(9),
        Constraint::Length(8),
        Constraint::Length(9),
        Constraint::Length(13),
        Constraint::Length(9),
    ];
    let mut state = TableState::default().with_selected(Some(selected));
    let table = Table::new(rows, widths)
        .header(header)
        .block(table_block(" arenas · ↑ ↓ choose the one whose bins are shown ".into()))
        .row_highlight_style(Style::new().bg(Color::Indexed(237)).bold());
    f.render_stateful_widget(table, arenas_area, &mut state);
    // The chosen arena's bins, and the threads' caches.
    let [bins_area, caches_area] =
        Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)]).areas(lower);
    if let Some(a) = arenas.get(selected) {
        let total: u64 = a.bins.iter().chain(&a.fast).map(|t| t.bytes).sum();
        let bar_width = (bins_area.width as usize).saturating_sub(53).clamp(4, 24);
        let sizes = |t: &mlv_core::walk::BinTally| {
            if t.min == t.max { size(t.min) } else { format!("{}–{}", size(t.min), size(t.max)) }
        };
        let row = |name: String, t: &mlv_core::walk::BinTally| {
            Row::new(vec![
                Cell::from(name),
                Cell::from(t.count.to_string()),
                Cell::from(size(t.bytes)),
                Cell::from(sizes(t)),
                Cell::from(Span::styled(
                    share_bar(t.bytes as f64 / total.max(1) as f64, bar_width),
                    Style::new().fg(Color::Indexed(110)),
                )),
            ])
        };
        let mut rows: Vec<Row> = a.bins.iter().map(|t| row(bin_name(t.index), t)).collect();
        rows.extend(a.fast.iter().map(|t| row(format!("fast {}", size((t.index as u64 + 2) * 16)), t)));
        let empty = rows.is_empty();
        let header = Row::new(["bin", "chunks", "bytes", "sizes", "share"]).style(dim().bold());
        let widths = [
            Constraint::Length(19),
            Constraint::Length(7),
            Constraint::Length(8),
            Constraint::Length(13),
            Constraint::Min(4),
        ];
        let title = if empty {
            format!(" bins of the {}: none holds a chunk ", arena_name(a))
        } else {
            format!(" bins of the {}: {} free in them ", arena_name(a), size(total))
        };
        f.render_widget(Table::new(rows, widths).header(header).block(table_block(title)), bins_area);
    }
    let rows: Vec<Row> = report
        .caches
        .iter()
        .map(|c| {
            let (n, bytes) = c.bins.iter().fold((0u64, 0u64), |(n, b), t| (n + t.count as u64, b + t.bytes));
            let per_size: Vec<String> = c
                .bins
                .iter()
                .map(|t| format!("{}×{}", size(if t.min == t.max { t.min } else { t.max }), t.count))
                .collect();
            Row::new(vec![
                Cell::from(if c.tid == 0 { "?".to_string() } else { c.tid.to_string() }),
                Cell::from(n.to_string()),
                Cell::from(size(bytes)),
                Cell::from(per_size.join(" ")),
            ])
        })
        .collect();
    let header = Row::new(["thread", "chunks", "bytes", "chunks per size"]).style(dim().bold());
    let widths = [Constraint::Length(8), Constraint::Length(7), Constraint::Length(8), Constraint::Min(10)];
    let title = format!(" threads' caches (tcache): {} ", report.caches.len());
    f.render_widget(Table::new(rows, widths).header(header).block(table_block(title)), caches_area);
    let text = vec![
        Line::styled(
            " bins: free chunks by size, to give out again · unsorted: freed lately · small: one size each · large: \
             a range each",
            dim(),
        ),
        Line::styled(
            " fast bins (before glibc 2.43): small chunks kept unmerged · caches: chunks a thread keeps for itself, \
             without a lock",
            dim(),
        ),
        Line::styled(
            " top: the arena's end, where new chunks are cut · from system: what it took with brk or mmap",
            dim(),
        ),
        Line::styled(
            " trim: what malloc_trim(0) would give back of what is in RAM: whole pages inside free chunks, and the top's \
             end",
            dim(),
        ),
    ];
    f.render_widget(Paragraph::new(text).wrap(Wrap { trim: false }), notes);
}

fn event_line(app: &App, e: &Event, aw: usize) -> Line<'static> {
    let t = Span::styled(format!("{:>9.3}s ", rel_secs(app, e.ts_ns)), dim());
    let (tag, color, text) = match &e.body {
        Body::Map { vma: v, .. } => (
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
        Body::Unmap { start, len, .. } => {
            ("unmap ", Color::Red, format!("{start:0aw$x}-{:0aw$x}      {:>7}", start + len, format_size_short(*len)))
        }
        Body::ThreadStart { tid, name } => ("thread", Color::Cyan, format!("{tid} started ({name})")),
        Body::ThreadExit { tid } => ("thread", Color::Cyan, format!("{tid} exited")),
        Body::ThreadRename { tid, name } => ("thread", Color::Cyan, format!("{tid} renamed to {name}")),
        Body::Fork { child, name } => ("child ", Color::Cyan, format!("process {child} started ({name})")),
        Body::Exec { name } => ("exec  ", Color::White, format!("executed {name}: a new epoch")),
        Body::Exit(_) => ("exit  ", Color::Red, exit_text(app).unwrap_or_default()),
        Body::Mark { label } => ("mark  ", Color::Yellow, label.to_string()),
        Body::Contents(c) => (
            "kept  ",
            Color::Yellow,
            format!(
                "{:0aw$x}-{:0aw$x}      {:>7} contents at {}: {} in RAM, copied",
                c.start,
                c.end,
                format_size_short(c.end - c.start),
                c.label,
                format_size_short(c.copied())
            ),
        ),
        Body::Protect { start, len, perms, .. } => (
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
        Body::Discard { start, len, .. } => (
            "discrd",
            Color::Blue,
            format!("{start:0aw$x}-{:0aw$x}      {:>7} pages dropped", start + len, format_size_short(*len)),
        ),
        Body::ThreadStack { tid, start, end, .. } => (
            "stack ",
            Color::Cyan,
            format!("{start:0aw$x}-{end:0aw$x} {:>12} for thread {tid}", format_size_short(end - start)),
        ),
        // The kernel's expected second report of a first free is listed,
        // but not in the color of a loss.
        Body::Lost { loss, count } if !loss.noted() => {
            ("lost  ", Color::DarkGray, format!("{count} {}", loss.describe()))
        }
        Body::Lost { loss, count } => ("LOST  ", Color::Red, format!("{count} {}", loss.describe())),
        Body::Warning { from, text } => ("warn  ", Color::Yellow, format!("{}: {text}", from.describe())),
        Body::Fault { from, text, .. } => ("FAILED", Color::Red, format!("{} stopped: {text}", from.describe())),
        Body::Collection { method } => ("method", Color::Yellow, format!("collection now: {method}")),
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
        | Body::TracerCost { .. }
        | Body::HeapWalk(_)
        | Body::PoolAlloc { .. }
        | Body::PoolFree { .. }
        | Body::Accesses { .. }
        | Body::Sharing { .. } => ("", Color::Reset, String::new()),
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
    let text = if e.src == mlv_core::Source::Reconcile && (app.view().is_traced() || app.view().calls_traced()) {
        format!("{text}  (from /proc)")
    } else {
        text
    };
    // A traced change of the address space says which code made it.
    let text = match e.body.call_stack() {
        Some(stack) => format!("{text}  ← {}", call_site_name(app.view(), stack)),
        None => text,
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
    if app.findings.is_some() {
        draw_findings(f, area, app);
        return;
    }
    if app.biography.is_some() {
        draw_biography(f, area, app);
        return;
    }
    let log = app.view().event_log();
    let shown = app.events_shown();
    let aw = addr_width(app.view().vmas().next_back().map(|v| v.end - 1).unwrap_or(0));
    let end = shown.len().saturating_sub(app.events_scroll);
    let start = end.saturating_sub(height);
    let mut lines: Vec<Line> = shown[start..end].iter().map(|e| event_line(app, e, aw)).collect();
    let follow = if app.events_scroll == 0 { "following" } else { "scrolled (End to follow)" };
    let source = if app.view().is_traced() {
        "traced through eBPF: every change, with the thread and code that made it"
    } else if app.view().calls_traced() {
        "the program's own calls from the agent; the C library's from /proc snapshots"
    } else {
        "from /proc snapshots: changes shorter than one poll are not seen"
    };
    let title = if app.events_filter.is_empty() {
        format!(" events · {} kept · {follow} · {source} · f filters ", log.len())
    } else {
        // The log keeps no allocator calls: the recording has them, and B reads
        // them for a range.
        let range = app.events_filter.range_with(app.cursor_cell());
        let hint = if range.is_some() { " · B: its whole history, allocations included" } else { "" };
        format!(
            " events · {} of {} kept · {} · {follow}{hint} · f, Esc clears ",
            shown.len(),
            log.len(),
            filter_label(app)
        )
    };
    if shown.is_empty() && !app.events_filter.is_empty() {
        lines.push(Line::styled(" nothing in the log passes the filter", dim()));
        lines.push(Line::styled(
            " the log keeps changes to mappings and threads, not allocator calls: B reads a range's whole history",
            dim(),
        ));
    }
    f.render_widget(Paragraph::new(lines).block(table_block(title)), area);
}

/// The Events tab's filter in words, with the range it stands for.
fn filter_label(app: &App) -> String {
    let f = &app.events_filter;
    match f.range_with(app.cursor_cell()) {
        Some((s, e)) if f.range == crate::eventfilter::Range::Cell => {
            let rest = f.text.split_whitespace().filter(|w| !matches!(*w, "cell" | "here")).collect::<Vec<_>>();
            let rest = if rest.is_empty() { String::new() } else { format!(" {}", rest.join(" ")) };
            format!("cell {s:#x}+{}{rest}", format_size_short(e - s))
        }
        _ => f.text.clone(),
    }
}

/// The result of a pointer scan: who points into a range, or the blocks a leak
/// scan found unreachable.
fn draw_findings(f: &mut Frame, area: Rect, app: &App) {
    let Some(view) = &app.findings else { return };
    let height = area.height.saturating_sub(2) as usize;
    let heap = app.live().heap();
    let aw = addr_width(app.live().vmas().next_back().map(|v| v.end - 1).unwrap_or(0));
    let keys = "j k select, Enter: go there, Esc: the log";
    let what = match view.what {
        FindingsKind::WhoPoints { start, end } => format!("who points into [{start:#x}, {end:#x})"),
        FindingsKind::Leaks => "leak scan".to_string(),
    };
    let (title, lines): (String, Vec<Line>) = match &view.state {
        FindingsState::Working(_) => (
            format!(" {what} · the program is stopped and read "),
            vec![Line::styled(" its threads are stopped while its memory is read, usually for milliseconds", dim())],
        ),
        FindingsState::Failed(why) => (format!(" {what} "), vec![Line::styled(format!(" failed: {why}"), dim())]),
        FindingsState::Done(Found::Pointers(hits)) => {
            let lines = hits
                .iter()
                .map(|h| match h.holder {
                    mlv_core::pointers::Holder::Memory(at) => {
                        let place = match heap.at(at) {
                            Some((b, al)) => {
                                format!("in block {b:#x} (+{:#x}), {}", at - b, short_name(&site_name(heap, al.stack)))
                            }
                            None => {
                                app.live().vma_at(at).map(|v| format!("in {}", v.display_name())).unwrap_or_default()
                            }
                        };
                        Line::from(vec![
                            Span::styled(format!("{at:0aw$x} "), Style::new().fg(Color::White)),
                            Span::raw(format!("holds {:#x}  ", h.value)),
                            Span::styled(place, dim()),
                        ])
                    }
                    mlv_core::pointers::Holder::Register { tid, .. } => Line::from(vec![
                        Span::styled(
                            format!("{:>aw$} ", format!("register {}", h.holder.register().unwrap_or("?"))),
                            Style::new().fg(Color::White),
                        ),
                        Span::raw(format!("holds {:#x}  ", h.value)),
                        Span::styled(format!("of thread {}", thread_label(app, tid)), dim()),
                    ]),
                })
                .collect();
            (format!(" {what} · {} pointers · {keys} ", hits.len()), lines)
        }
        FindingsState::Done(Found::Leaks(r)) => {
            let bytes: u64 = r.unreachable.iter().map(|(s, e)| e - s).sum();
            let now = app.live().last_ts_ns();
            let lines = r
                .unreachable
                .iter()
                .map(|&(s, e)| {
                    let (site, age) = match heap.at(s) {
                        Some((_, al)) => (
                            short_name(&site_name(heap, al.stack)).to_string(),
                            format!("{:.1}s old", now.saturating_sub(al.born_ns) as f64 / 1e9),
                        ),
                        None => (String::new(), String::new()),
                    };
                    Line::from(vec![
                        Span::styled(format!("{s:0aw$x} "), Style::new().fg(Color::White)),
                        Span::raw(format!("{:>7}  {site}  ", format_size_short(e - s))),
                        Span::styled(age, dim()),
                    ])
                })
                .collect();
            (
                format!(
                    " {what} · {} of {} blocks unreachable, {} · roots {} and blocks {} read, stopped {:.1} ms · {keys} ",
                    r.unreachable.len(),
                    r.blocks,
                    format_size_short(bytes),
                    format_size_short(r.root_bytes),
                    format_size_short(r.block_bytes),
                    r.stopped_ns as f64 / 1e6
                ),
                lines,
            )
        }
    };
    let first = view.selected.saturating_sub(height.saturating_sub(1));
    let lines: Vec<Line> = lines
        .into_iter()
        .enumerate()
        .skip(first)
        .take(height)
        .map(|(i, l)| if i == view.selected && !view.is_empty() { l.style(Style::new().reversed()) } else { l })
        .collect();
    f.render_widget(Paragraph::new(lines).block(table_block(title)), area);
}

/// The biography of an address range, read from the recording: every event that
/// changed it, the selected one highlighted.
fn draw_biography(f: &mut Frame, area: Rect, app: &App) {
    let Some(view) = &app.biography else { return };
    let height = area.height.saturating_sub(2) as usize;
    let aw = addr_width(view.end.saturating_sub(1));
    let range = format!("[{:#x}, {:#x})", view.start, view.end);
    let (title, lines): (String, Vec<Line>) = match &view.state {
        BiographyState::Reading { progress, .. } => (
            format!(" biography of {range} · reading the recording {:.0}% ", progress * 100.0),
            vec![Line::styled(" every recorded event is read once; the interface stays usable meanwhile", dim())],
        ),
        BiographyState::Failed(why) => {
            (format!(" biography of {range} "), vec![Line::styled(format!(" could not be read: {why}"), dim())])
        }
        BiographyState::Done(b) if b.events.is_empty() => (
            format!(" biography of {range} · nothing recorded "),
            vec![Line::styled(" no recorded event changed these addresses (Esc or B: back to the log)", dim())],
        ),
        BiographyState::Done(b) => {
            let kept = if b.total > b.events.len() as u64 {
                format!(", the last {} kept", b.events.len())
            } else {
                String::new()
            };
            let shown = app.biography_shown();
            let filtered = if app.events_filter.is_empty() {
                String::new()
            } else {
                format!(" · {} shown, filter: {} (f)", shown.len(), filter_label(app))
            };
            let title = format!(
                " biography of {range} · {} events{kept}{filtered} · up to +{:.1}s · j k select, Enter: that moment, Esc: the log ",
                b.total,
                app.timeline.rel(b.scanned_to_ns)
            );
            // Keep the selection in view, near the bottom like the log.
            let selected = view.selected.min(shown.len().saturating_sub(1));
            let first = selected.saturating_sub(height.saturating_sub(1)).min(shown.len().saturating_sub(height));
            let mut lines: Vec<Line> = shown[first..(first + height).min(shown.len())]
                .iter()
                .enumerate()
                .map(|(i, &k)| {
                    let line = biography_line(app, &b.events[k].1, view.start, view.end, aw);
                    if first + i == selected { line.style(Style::new().reversed()) } else { line }
                })
                .collect();
            if shown.is_empty() {
                lines.push(Line::styled(" no event of the biography passes the filter (f changes it)", dim()));
            }
            (title, lines)
        }
    };
    f.render_widget(Paragraph::new(lines).block(table_block(title)), area);
}

/// One event of a biography: what `event_line` says, and for allocator
/// events and walks, which it does not show, what they did here.
fn biography_line(app: &App, e: &Event, start: u64, end: u64, aw: usize) -> Line<'static> {
    // Names arrive after their stacks, so the present knows the most; a
    // replay has no present, and the moment it shows knows them.
    let site = |stack| {
        let heap = if app.live().heap().stack(stack).is_some() { app.live().heap() } else { app.view().heap() };
        short_name(&site_name(heap, stack)).to_string()
    };
    let who = format!("t{}", e.tid);
    let (tag, color, text) = match &e.body {
        Body::Alloc { addr, size, stack } => {
            ("alloc ", Color::Green, format!("{addr:0aw$x} {:>7} {who:<8} {}", format_size_short(*size), site(*stack)))
        }
        Body::Free { addr, size, .. } => {
            ("free  ", Color::Red, format!("{addr:0aw$x} {:>7} {who}", size.map(format_size_short).unwrap_or_default()))
        }
        Body::PoolAlloc { pool, addr, size, stack } => (
            "pool+ ",
            Color::Green,
            format!("{addr:0aw$x} {:>7} {who:<8} {} (pool {pool})", format_size_short(*size), site(*stack)),
        ),
        Body::PoolFree { pool, addr } => ("pool- ", Color::Red, format!("{addr:0aw$x} {:>7} {who} (pool {pool})", "")),
        Body::Realloc { old, new, size, stack, .. } => (
            "realoc",
            Color::Yellow,
            format!("{old:0aw$x} -> {new:0aw$x} {:>7} {who:<8} {}", format_size_short(*size), site(*stack)),
        ),
        Body::HeapWalk(w) => {
            let here: Vec<_> = w.chunks.iter().filter(|c| c.addr < end && c.addr + c.size > start).collect();
            let text = match here.first() {
                Some(c) => format!(
                    "{:0aw$x} {:>7} {}{}",
                    c.block(),
                    format_size_short(c.size),
                    match c.state {
                        ChunkState::Tcache { .. } | ChunkState::Binned | ChunkState::Top => {
                            format!("free, {}", free_chunk_place(app, c.state))
                        }
                        other => other.describe(),
                    },
                    if here.len() > 1 { format!(" (and {} more chunks)", here.len() - 1) } else { String::new() }
                ),
                None => String::new(),
            };
            ("walk  ", Color::Cyan, text)
        }
        _ => return event_line(app, e, aw),
    };
    Line::from(vec![
        Span::styled(format!("{:>9.3}s ", rel_secs(app, e.ts_ns)), dim()),
        Span::styled(tag, Style::new().fg(color)),
        Span::raw(format!(" {text}")),
    ])
}

/// The help tab: how to read the map first, then the keys. It scrolls, since
/// it is taller than most terminals.
fn draw_help(f: &mut Frame, area: Rect, app: &mut App) {
    // Opening Help reads the session's messages.
    app.messages_read = app.session_ledger().message_count();
    let session = session_lines(app);
    let section = |s: &str| Line::styled(s.to_string(), Style::new().fg(Color::White).bold());
    let key = |k: &str, what: &str| {
        Line::from(vec![Span::styled(format!("  {k:<22}"), Style::new().fg(Color::Cyan)), Span::raw(what.to_string())])
    };
    let channel = |name: &str, what: &str| {
        Line::from(vec![
            Span::styled(format!("    {name:<7}"), Style::new().fg(Color::Cyan)),
            Span::raw(what.to_string()),
        ])
    };
    let text = Text::from(vec![
        section("Reading the map (the legend under the inspector explains every color on screen)"),
        Line::raw("  Each row starts at the address in the gutter; a cell's address is that base plus"),
        Line::raw("  column × cell size. Long unmapped stretches fold into one ┄ line. A cell says three things:"),
        channel("color", "what the memory is, by the mode c selects (kind, permissions, file, site, ...)"),
        channel("shade", "how much of it is in RAM: the color itself = all of it, darker = some, darkest = none."),
        channel("", "Swapped-out pages and the zero page are not in RAM; the page-state mode tells them apart."),
        channel("bar", "how much of it is mapped: █ all ▆ ¾ ▄ ½ ▂ less. In the allocator's memory, while"),
        channel("", "allocations are traced: how much of it is in live blocks."),
        Line::raw("  o turns shades off and on, f bars. Each legend entry shows its color in its three shades;"),
        Line::raw("  the entry of the cursor's cell is highlighted, and the inspector's 'looks' line spells out"),
        Line::raw("  what that cell shows (the cursor hides it). ?? marks pages not scanned yet, ╱╱ allocator"),
        Line::raw("  memory from before tracing started, whose contents are unknown."),
        Line::raw("  In the heap modes only live blocks and bloat (free but in RAM, magenta) are colored;"),
        Line::raw("  gray is memory without a live block. Red is always the cursor."),
        Line::raw("  The hex view reads only resident pages: reading any other page would fault it in. Memory"),
        Line::raw("  contents are never recorded unless X asks for a range's at a mark."),
        Line::raw(""),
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
        key("g <addr|name>", "go to a hex address, or the next mapping whose name contains the text, or else a"),
        key("", "function or variable of that name in the program's files (main, malloc, Cache::grow, environ);"),
        key("", "several: n N go through them. Names are read from the files on disk (symbol tables)"),
        key("c", "color by kind / permissions / object / page state / recent writes / recent accesses /"),
        key("", "sharing / site / thread / arena / block age / block size"),
        key("", "site: each heap block by the code that allocated it, and memory outside the allocator by the"),
        key("", "code that mapped it (mmap, mremap, brk), when that call was traced; the inspector's \"made by\""),
        key("", "and the Mappings tab name it, the Events tab follows each change with it (←)"),
        key("", "block age and size: each cell takes its largest block's, from orange to blue: allocated in the"),
        key("", "last second, 10 s, minute, or longer ago; up to 64 B, 1 KiB, 128 KiB, or larger"),
        key("", "recent writes: while shown live, the program's soft-dirty bits are cleared each second (it then"),
        key("", "takes a page fault per page it writes per second, about 1% of a core for the C++ testbed)"),
        key("", "recent accesses (root): each second the pages in view are marked idle, and those read or"),
        key("", "written since are found (idle page tracking); pages shared with other processes, or not in"),
        key("", "RAM, are not tracked. It costs memlive about 1 µs of kernel time per page in RAM in view"),
        key("", "sharing (copy-on-write view): pages in RAM that share their frame with other mappings; after"),
        key("", "a fork, the parent's pages are shared with the child until one of them writes and copies"),
        key("", "them. As root, how many mappings share each frame (one other: the forked child)"),
        key("o", "shades on/off: a cell's color is darker the less of it is in RAM"),
        key("f", "bars on/off: a cell's bar is as high as its mapped share (in heaps: live blocks)"),
        key("b", "contours between mappings on/off"),
        key("F", "flashes on/off: cells changed in the last second, ghosts ▏▕ of freed memory"),
        key("D", "dense mode: half blocks, four times as many cells, color only"),
        key("u", "true scale: unmapped memory drawn at its size instead of folded into one line"),
        key("C", "Hilbert layout: 8×8 tiles keep nearby addresses together"),
        key("x", "hex view of the memory at the cursor (needs `memlive run` or root)"),
        key("X", "keep the memory contents of the selection (v), else of the lines of the hex view, else of the"),
        key("", "cursor's cell, in the recording, at a new mark: the program's threads stop for the copy, so it is"),
        key("", "one moment; pages not in RAM are not read. Up to 64 MiB in RAM. In a replay, or while paused, x"),
        key("", "then shows them. The recording then holds that memory as it was: passwords and keys too"),
        Line::raw(""),
        section("Heap (allocations are traced in a program memlive starts, or as root)"),
        key("{  }", "previous / next traced block"),
        key("i  I", "next / previous block of the cursor's cell: the inspector shows its call stack, innermost"),
        key("", "frame first; \"cut at N\": it went deeper than the N frames kept, its outer callers missing"),
        key("", "(16 by default; --frames up to 64 keeps more through the preload agent)"),
        key("v", "select a range, to ask about several cells at once (an array, a run of blocks, part of a mapping):"),
        key("", "from the cell where v was pressed to the cursor's. The inspector totals what it holds (mapped, in"),
        key("", "RAM, heap blocks); Z fits it on screen, B lists what changed it over time (its biography), p finds"),
        key("", "pointers into it. v or Esc ends it"),
        key("s", "solo: only the site (or, coloring by thread, the thread) under the cursor"),
        key(
            "W",
            "walk the heap: glibc's records show every block, also from before tracing, and where free memory is kept.",
        ),
        key("", "The program's threads stand still while it walks: 1 s at most (100 ms for the walk when attaching);"),
        key("", "a heap too large to walk in that time is left out, named, its blocks from before tracing unknown"),
        key("A", "walk the whole heap, however long the program then stands still: the status says how long"),
        key(
            "B",
            "biography of the cursor's cell: every recorded event that changed it (Events tab, Enter: that moment)",
        ),
        key(
            "p",
            "who points here: pointers into the block under the hex cursor (or the cell), in memory and registers",
        ),
        key("R", "leak scan: live blocks no pointer reaches from data, stacks and registers (conservative)"),
        key("E", "the latest wrong free (double or invalid), with the stacks of the frees: launch mode, nothing lost"),
        key(
            "/  n  N",
            "find blocks by size (size 1K-4K, >1M), thread (tid N) or site, pool or mapping name; next, previous",
        ),
        key(
            "M",
            "minimap of the whole address space under the inspector: an image where the terminal shows them (kitty, sixel), braille dots elsewhere; bright where pages are in RAM",
        ),
        key("d", "take a baseline and color what grew (green) or shrank (orange) since; d again ends it"),
        key(
            "Sites tab: s, Enter",
            "sort by live bytes, blocks, allocations, temporary ones, growth, growth rate; show",
        ),
        key("", "a site on the map"),
        key("Sites tab: l  h", "open a site into its call paths (callers innermost first) / close it; a path"),
        key("", "marked (cut) went deeper than the frames kept, its outer callers missing"),
        key("Stats tab", "per arena: live, free, in RAM, bloat (free but in RAM), fragmentation, and trim:"),
        key("", "what malloc_trim(0) would give back of it at the latest heap walk (W)"),
        key("Malloc tab: ↑ ↓", "what glibc's own records said at the latest heap walk (W), to learn how malloc"),
        key("", "works and to debug it: its thresholds, each arena's memory and free lists (bins), each"),
        key("", "thread's cache, and what malloc_trim(0) would give back; ↑ ↓ choose the arena shown"),
        Line::raw(""),
        section("Time (live sessions record a rewind buffer; `memlive replay FILE` plays recordings)"),
        key("space", "pause (look at the past) / play / pause"),
        key(",  .", "step one event back / forward"),
        key("<  >", "one second back / forward"),
        key("(  )", "playback speed ÷2 / ×2"),
        key("^  $", "start of the recording / end (back to live)"),
        key("m  '", "set a mark / jump to the next mark (yours, the program's, or an exec)"),
        key("T", "while paused, hold the timeline still too: it stops growing to the present and stops counting"),
        key("", "the seconds behind live (collection and recording go on); T again lets it grow"),
        key("t", "the timeline full screen: a band per curve with its scale, the marks named as far as they fit"),
        key("  h l  H L  Home End", "move its cursor (it starts at the moment shown) by a column, eight, to an end"),
        key("  + -  0", "zoom in and out around the cursor, down to 100 ms; the whole session"),
        key("  '  \"", "the cursor to the next / previous mark"),
        key("  Enter", "show the cursor's moment (pauses a live session; needs a recording)"),
        key("  a", "scale each curve from zero, or from its lowest value in view; t or Esc closes"),
        key("w", "watch the cell under the cursor: playback stops when it changes"),
        key("", "the rewind buffer takes half the free space where it is kept, 1 GiB at most; once full,"),
        key("", "it keeps the latest part (the timeline title says from when)"),
        Line::raw(""),
        section("Hex view"),
        key("h j k l / arrows", "move by 8-byte word / line"),
        key("f  Enter", "follow the pointer under the cursor (underlined values point into mappings)"),
        key("Backspace", "return from a followed pointer"),
        key("g <addr|name>", "go to an address, a function or a variable"),
        key("X", "keep the lines on screen in the recording, at a new mark (see X above)"),
        key("x  Esc", "close the hex view"),
        key("", "in the past (a replay, or paused) it shows the latest contents kept with X, at or before the"),
        key("", "moment shown, that cover the cursor; the title names their mark and how long before that"),
        key("", "moment they were kept"),
        Line::raw(""),
        section("Mappings / Threads / Events / Help"),
        key("j k PgUp PgDn Home End", "move / scroll"),
        key("f (Events)", "filter the log or the biography shown: kinds (map unmap prot remap discard thread stack"),
        key("", "process mark lost alloc free realloc pool walk contents; vm, heap), t TID, a range (0xA-0xB,"),
        key("", "0xA+16K), cell (the cursor's, wherever it moves); Esc clears it. The log keeps changes to"),
        key("", "mappings and threads; B then reads the range's whole history, allocations included, from the"),
        key("", "recording"),
        key("s (Mappings)", "cycle the sort order: address, size, RSS, swap"),
        key("Enter (Mappings)", "show the selected mapping on the map"),
        Line::raw(""),
        section("Processes (start memlive with -f to follow the child processes the program starts)"),
        key("P", "show the next process at the same moment; the bar above the header lists them (● live,"),
        key("", "❚❚ at a moment of the past, ■ exited by then, ○ not started yet then)"),
        key("", "one clock for all: times count from the first process's start, every timeline spans them all,"),
        key("", "and pausing, moving in time or playing moves every process with the one shown"),
        key("", "each child has its own rewind buffer; a forked child opens on its parent's view (the"),
        key("", "copy-on-write view compares them); `memlive replay A.mlvr B.mlvr` shows recordings the same way"),
        Line::raw(""),
        section("Mouse"),
        key("click, drag", "on the map: move the cursor there; select from where the drag began (as v)"),
        key("wheel", "on the map: zoom in or out at the cell under the pointer; in lists: scroll; in the"),
        key("", "full-screen timeline: zoom in time. Shift selects text in most terminals; with"),
        key("", "MEMLIVE_NO_MOUSE=1 the mouse stays the terminal's (in tmux, mouse events need `mouse on`)"),
        Line::raw(""),
        section("Everywhere"),
        key("1-8, Tab, Shift+Tab", "switch tabs"),
        key("space", "pause the display (data keeps being collected)"),
        key("Esc", "cancel a prompt, clear the message"),
        key("q, Ctrl+C", "quit (a launched program is terminated)"),
    ]);
    let text = Text::from(session.into_iter().chain(text.lines).collect::<Vec<_>>());
    let total = text.lines.len() as u16;
    let last = total.saturating_sub(area.height.saturating_sub(2));
    app.help_scroll = app.help_scroll.min(last);
    let title = if last > 0 {
        format!(
            " help · lines {}–{} of {total} · j/k PgUp/PgDn scroll ",
            app.help_scroll + 1,
            (app.help_scroll + area.height.saturating_sub(2)).min(total)
        )
    } else {
        " help ".to_string()
    };
    f.render_widget(Paragraph::new(text).block(table_block(title)).scroll((app.help_scroll, 0)), area);
}

// ----- timeline ----------------------------------------------------------

/// "▶ ×2 +12.3s" and friends: where the view stands in time.
pub(crate) fn time_state(app: &App) -> String {
    let at = app.timeline.rel(app.playhead());
    // How far the view is behind the present. The present keeps moving while
    // the view is paused, so this keeps growing, as it should.
    let behind = (app.timeline.rel(app.shared_present()) - at).max(0.0);
    // Held (`T`): nothing that counts on while the clock runs.
    if app.timeline_held() {
        let what = if matches!(app.mode, Mode::Frozen(_)) { "PAUSED" } else { "PAST" };
        let icon = if matches!(app.mode, Mode::History { playing: true, .. }) { "▶" } else { "❚❚" };
        return format!("{icon} {what} +{at:.1}s, timeline held (T)");
    }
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

// ----- status line ---------------------------------------------------------

fn draw_status(f: &mut Frame, area: Rect, app: &App) {
    let line = if let Some(p) = &app.prompt {
        let label = match p.kind {
            PromptKind::Goto => "go to (hex address, mapping, function or variable): ",
            PromptKind::Granularity => "bytes per cell (4K … 64G, power of two): ",
            PromptKind::Search => "look for (size 1K-4K, >1M, <64; tid N; a site, pool or mapping name): ",
            PromptKind::EventFilter => "show events: ",
        };
        Line::from(vec![Span::styled(label, Style::new().fg(Color::Yellow)), Span::raw(p.input.clone()), "█".into()])
    } else if let Some(s) = app.status() {
        Line::styled(format!(" {s}"), Style::new().fg(Color::Yellow))
    } else {
        let hints = match app.tab {
            _ if app.time_view.is_some() => {
                " h l cursor  H L ×8  Home End  + - zoom  0 whole session  ' \" marks  Enter show that moment  a scale  t Esc close"
            }
            Tab::Map if app.hex.is_some() && app.following() && app.capturer.is_some() => {
                " hjkl move  f follow pointer  Backspace back  g address  X keep in the recording  x close  q quit"
            }
            Tab::Map if app.hex.is_some() => " hjkl move  f follow pointer  Backspace back  g address  x close  q quit",
            Tab::Map => {
                " hjkl move  +/- zoom  0 fit  Z fit  [ ] mapping  g goto  c color  o shade  f bars  b contour  D dense  C hilbert  x hex  ? help"
            }
            Tab::Mappings => " j/k select  Enter show on map  s sort  Tab next tab  q quit",
            _ => " j/k scroll  Tab next tab  ? help  q quit",
        };
        Line::styled(hints, dim())
    };
    f.render_widget(Paragraph::new(line), area);
}
