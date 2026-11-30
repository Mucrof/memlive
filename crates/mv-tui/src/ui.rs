//! Drawing. Everything here reads the `App`; the only state it changes is
//! the grid's size and scroll position, through `App::prepare_grid`.

use mv_core::cells::{CellSummary, summarize_row};
use mv_core::layout::{Line as GridLine, cells_per_row_for};
use mv_core::units::{addr_width, format_size, format_size_short};
use mv_core::{Body, Event, VmaKind};
use ratatui::Frame;
use ratatui::buffer::Buffer;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Cell, Paragraph, Row, Table, TableState, Tabs, Wrap};

use crate::app::{App, PromptKind, Tab};
use crate::palette::{ColorMode, kind_rgb, perms_legend, to_color};

const INSPECTOR_WIDTH: u16 = 40;
const KERNEL_HALF: u64 = 1 << 63;
/// Below this width the inspector would squeeze the grid too much.
const MIN_WIDTH_FOR_INSPECTOR: u16 = 90;

fn dim() -> Style {
    Style::new().fg(Color::Indexed(244))
}

fn faint() -> Style {
    Style::new().fg(Color::Indexed(238))
}

pub fn draw(f: &mut Frame, app: &mut App) {
    let [header, tabs, body, status] =
        Layout::vertical([Constraint::Length(2), Constraint::Length(1), Constraint::Min(3), Constraint::Length(1)])
            .areas(f.area());
    // The body goes first: drawing the grid re-fits the granularity, which
    // the header then reports.
    match app.tab {
        Tab::Map => {
            if body.width >= MIN_WIDTH_FOR_INSPECTOR {
                let [grid, side] =
                    Layout::horizontal([Constraint::Min(20), Constraint::Length(INSPECTOR_WIDTH)]).areas(body);
                draw_grid(f, grid, app);
                draw_inspector(f, side, app);
            } else {
                draw_grid(f, body, app);
            }
        }
        Tab::Mappings => draw_mappings(f, body, app),
        Tab::Threads => draw_threads(f, body, app),
        Tab::Events => draw_events(f, body, app),
        Tab::Help => draw_help(f, body),
    }
    draw_header(f, header, app);
    draw_tabs(f, tabs, app);
    draw_status(f, status, app);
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
    let info = app.model.exited()?;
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
    let state = if let Some(text) = exit_text(app) {
        Span::styled(format!("■ {text} "), Style::new().fg(Color::Red).bold())
    } else if app.paused {
        Span::styled(format!("❚❚ PAUSED ({} pending) ", app.pending_events()), Style::new().fg(Color::Yellow).bold())
    } else {
        Span::styled("● LIVE ", Style::new().fg(Color::Green).bold())
    };
    let zoom = format!("cell {}{} ", format_size(app.grid.bytes_per_cell), if app.grid.fit { " (fit)" } else { "" });
    let right = Line::from(vec![Span::raw("  "), state, Span::styled(zoom, dim())]);
    let right_width = (right.width() as u16).min(line1.width);
    let [left_area, right_area] =
        Layout::horizontal([Constraint::Min(0), Constraint::Length(right_width)]).areas(line1);
    f.render_widget(Paragraph::new(left), left_area);
    f.render_widget(Paragraph::new(right).alignment(Alignment::Right), right_area);

    let c = app.model.counters();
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
        Span::raw(sz(app.model.mapped_bytes())),
        Span::styled("  mappings ", dim()),
        Span::raw(app.model.vma_count().to_string()),
        Span::styled("  threads ", dim()),
        Span::raw(app.model.threads().len().to_string()),
        Span::styled(format!("  color: {}", app.color_mode.label()), dim()),
    ]);
    f.render_widget(Paragraph::new(line), line2);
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

fn draw_grid(f: &mut Frame, area: Rect, app: &mut App) {
    let block_inner = Block::bordered().inner(area);
    let max_addr = app.model.vmas().next_back().map(|v| v.end - 1).unwrap_or(0);
    let aw = addr_width(max_addr) as u16;
    let gutter = aw + 1;
    let avail_cells = block_inner.width.saturating_sub(gutter) / 2;
    let rows_visible = block_inner.height.saturating_sub(1); // first line is the ruler
    let layout = app.prepare_grid(cells_per_row_for(avail_cells as u64), rows_visible as u64);
    let geom = layout.geometry();

    let title = format!(
        " map · {} per cell · {} cells per row = {} ",
        format_size(geom.bytes_per_cell),
        geom.cells_per_row,
        format_size(geom.row_bytes())
    );
    f.render_widget(Block::bordered().title(title).border_style(faint()), area);
    let inner = block_inner;
    let buf = f.buffer_mut();

    if layout.is_empty() {
        let msg = if app.model.exited().is_some() {
            "the process exited before any mapping was read"
        } else {
            "waiting for the first snapshot…"
        };
        buf.set_string(inner.x + 1, inner.y + 1, msg, dim());
        return;
    }

    // Ruler: byte offset within the row every 8 cells.
    for col in (0..geom.cells_per_row).step_by(8) {
        let x = inner.x + gutter + (col as u16) * 2;
        if x < inner.right() {
            let offset = col * geom.bytes_per_cell;
            let label = if offset == 0 { "+0".to_string() } else { format!("+{}", format_size_short(offset)) };
            buf.set_stringn(x, inner.y, label, (inner.right() - x) as usize, faint());
        }
    }

    let cursor = app.grid.cursor;
    let mode = app.color_mode;
    let truecolor = app.truecolor;
    let mut cells: Vec<CellSummary> = Vec::with_capacity(geom.cells_per_row as usize);
    for y in 0..rows_visible {
        let line_idx = app.grid.top_line + y as u64;
        let sy = inner.y + 1 + y;
        let Some(line) = layout.line(line_idx) else { break };
        match line {
            GridLine::Row { base } => {
                let cursor_row = cursor.is_some_and(|c| geom.row_base(c) == base);
                let addr_style = if cursor_row { Style::new().fg(Color::White).bold() } else { dim() };
                buf.set_string(inner.x, sy, format!("{base:0w$x}", w = aw as usize), addr_style);
                summarize_row(&app.model, base, geom, |v| mode.class_of(v), &mut cells);
                for (i, cell) in cells.iter().enumerate() {
                    let x = inner.x + gutter + (i as u16) * 2;
                    if x + 1 >= inner.right() {
                        break;
                    }
                    let addr = base + i as u64 * geom.bytes_per_cell;
                    let color = cell.dominant.map(|k| mode.color(k, truecolor));
                    if cursor == Some(addr) {
                        let style = Style::new()
                            .fg(Color::Black)
                            .bg(color.unwrap_or(Color::Indexed(244)))
                            .add_modifier(Modifier::BOLD);
                        put(buf, x, sy, "[", style);
                        put(buf, x + 1, sy, "]", style);
                        continue;
                    }
                    let glyph = fill_glyph(cell.fill(geom.bytes_per_cell));
                    let style = match color {
                        Some(c) => Style::new().fg(c),
                        None => faint(),
                    };
                    put(buf, x, sy, glyph, style);
                    put(buf, x + 1, sy, glyph, style);
                }
            }
            GridLine::Gap { start, end } => {
                let width = inner.width.saturating_sub(1) as usize;
                // Address 2^63 is non-canonical with both 4- and 5-level
                // paging, so a gap containing it runs from the end of user
                // space through the hole into the kernel's half.
                let label = if start < KERNEL_HALF && end > KERNEL_HALF {
                    format!(" {} unmapped (end of user space; hole and kernel half) ", format_size(end - start))
                } else {
                    format!(" {} unmapped ", format_size(end - start))
                };
                let side = width.saturating_sub(label.chars().count()) / 2;
                let text = format!(
                    "{}{label}{}",
                    "┄".repeat(side),
                    "┄".repeat(width.saturating_sub(side + label.chars().count()))
                );
                buf.set_stringn(inner.x + 1, sy, text, width, faint());
            }
        }
    }
}

// ----- inspector ---------------------------------------------------------

fn kv(key: &str, value: impl Into<String>) -> Line<'static> {
    Line::from(vec![Span::styled(format!("{key:<8}"), dim()), Span::raw(value.into())])
}

fn draw_inspector(f: &mut Frame, area: Rect, app: &App) {
    let block = Block::bordered().title(" inspect ").border_style(faint());
    let inner = block.inner(area);
    f.render_widget(block, area);
    let legend = legend_lines(app);
    let [top, bottom] =
        Layout::vertical([Constraint::Min(4), Constraint::Length(legend.len() as u16 + 1)]).areas(inner);

    let mut lines: Vec<Line> = Vec::new();
    let geom = app.geometry();
    if let Some(cursor) = app.grid.cursor {
        let cell_end = cursor.saturating_add(geom.bytes_per_cell);
        lines.push(Line::from(vec![Span::styled("cursor  ", dim()), Span::raw(format!("{cursor:#x}")).bold()]));
        lines.push(kv("cell", format!("{} [{:#x} …", format_size(geom.bytes_per_cell), cursor)));
        lines.push(kv("", format!("…{cell_end:#x})")));
        lines.push(Line::raw(""));
        let at_start = app.model.vma_at(cursor);
        let shown = at_start.or_else(|| app.model.overlapping(cursor, cell_end).next());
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
                if v.is_file_backed() {
                    lines.push(kv("file", format!("offset {:#x}", v.offset)));
                    lines.push(kv("", format!("dev {:02x}:{:02x} inode {}", v.dev.0, v.dev.1, v.inode)));
                }
                match app.model.usage(v) {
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
                    None if app.model.has_usage() => lines.push(kv("RSS", "changed since last smaps sample")),
                    None => lines.push(kv("RSS", "no smaps sample (disabled or pending)")),
                }
            }
            None => {
                lines.push(Line::styled("nothing mapped in this cell", dim()));
                if let Some(p) = app.model.prev_vma(cursor) {
                    lines.push(kv("before", format!("{} ends", p.display_name())));
                    lines.push(kv("", format!("{} below", format_size(cursor.saturating_sub(p.end)))));
                }
                if let Some(n) = app.model.next_vma(cursor) {
                    lines.push(kv("after", format!("{} starts", n.display_name())));
                    lines.push(kv("", format!("{} above", format_size(n.start - cursor))));
                }
            }
        }
        let touching: Vec<_> = app.model.overlapping(cursor, cell_end).collect();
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

fn legend_lines(app: &App) -> Vec<Line<'static>> {
    // Two entries per line keep the legend from crowding out the inspector.
    let pairs = |entries: Vec<(Color, String)>| -> Vec<Line<'static>> {
        entries
            .chunks(2)
            .map(|pair| {
                let mut spans = Vec::new();
                for (color, label) in pair {
                    spans.push(Span::styled("██ ", Style::new().fg(*color)));
                    spans.push(Span::styled(format!("{label:<15}"), dim()));
                }
                Line::from(spans)
            })
            .collect()
    };
    let mut lines = vec![Line::styled(format!("color by {} (c)", app.color_mode.label()), dim())];
    match app.color_mode {
        ColorMode::Kind => lines.extend(pairs(
            VmaKind::ALL.iter().map(|k| (to_color(kind_rgb(*k), app.truecolor), k.label().to_string())).collect(),
        )),
        ColorMode::Perms => lines.extend(pairs(
            perms_legend()
                .into_iter()
                .map(|(key, label)| (ColorMode::Perms.color(key, app.truecolor), label.to_string()))
                .collect(),
        )),
        ColorMode::Object => lines.push(Line::styled("one color per backing file", dim())),
    }
    lines.push(Line::styled("█ full ▓ ≥¾ ▒ ≥½ ░ part · none", dim()));
    lines
}

// ----- tables ------------------------------------------------------------

fn table_block(title: String) -> Block<'static> {
    Block::bordered().title(title).border_style(faint())
}

fn draw_mappings(f: &mut Frame, area: Rect, app: &mut App) {
    let rows_visible = area.height.saturating_sub(3) as u64;
    app.grid.rows_visible = rows_visible.max(1);
    let aw = addr_width(app.model.vmas().next_back().map(|v| v.end - 1).unwrap_or(0));
    let total = app.model.vma_count();
    let rows: Vec<Row> = app
        .sorted_mappings()
        .into_iter()
        .map(|v| {
            let u = app.model.usage(v);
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
    let start = app.model.event_log().front().map(|e| e.ts_ns).unwrap_or(ts);
    ts.saturating_sub(start) as f64 / 1e9
}

fn draw_threads(f: &mut Frame, area: Rect, app: &mut App) {
    let rows_visible = area.height.saturating_sub(3) as u64;
    app.grid.rows_visible = rows_visible.max(1);
    let now = app.model.last_ts_ns();
    let rows: Vec<Row> = app
        .model
        .threads()
        .values()
        .map(|t| {
            let main = if t.tid == app.target.pid { " (main)" } else { "" };
            Row::new(vec![
                Cell::from(t.tid.to_string()),
                Cell::from(format!("{}{main}", t.name)),
                Cell::from(format!("{:.1}s", now.saturating_sub(t.first_seen_ns) as f64 / 1e9)),
            ])
        })
        .collect();
    let n = rows.len();
    let header = Row::new(["tid", "name", "seen for"]).style(dim().bold());
    let title = format!(" threads · {n} · stack, arena and allocation statistics arrive with eBPF tracing ");
    let mut state = TableState::default().with_selected(Some(app.threads_selected.min(n.saturating_sub(1))));
    *state.offset_mut() = app.threads_selected.saturating_sub(rows_visible.saturating_sub(1) as usize);
    let table = Table::new(rows, [Constraint::Length(9), Constraint::Length(24), Constraint::Length(10)])
        .header(header)
        .block(table_block(title))
        .row_highlight_style(Style::new().bg(Color::Indexed(237)).bold());
    f.render_stateful_widget(table, area, &mut state);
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
        Body::Usage(_) | Body::Counters(_) | Body::PageRuns { .. } => ("", Color::Reset, String::new()),
    };
    Line::from(vec![t, Span::styled(format!("{tag} "), Style::new().fg(color)), Span::raw(text)])
}

fn draw_events(f: &mut Frame, area: Rect, app: &mut App) {
    let height = area.height.saturating_sub(2) as usize;
    app.grid.rows_visible = height.max(1) as u64;
    let log = app.model.event_log();
    let aw = addr_width(app.model.vmas().next_back().map(|v| v.end - 1).unwrap_or(0));
    let end = log.len().saturating_sub(app.events_scroll);
    let start = end.saturating_sub(height);
    let lines: Vec<Line> = log.range(start..end).map(|e| event_line(app, e, aw)).collect();
    let follow = if app.events_scroll == 0 { "following" } else { "scrolled (End to follow)" };
    let title = format!(
        " events · {} kept · {follow} · from /proc snapshots: changes shorter than one poll are not seen ",
        log.len()
    );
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
        key("c", "color by kind / permissions / backing object"),
        Line::raw(""),
        section("Everywhere"),
        key("1-5, Tab, Shift+Tab", "switch tabs"),
        key("space", "pause the display (data keeps being collected)"),
        key("Esc", "cancel a prompt, clear the message"),
        key("q, Ctrl+C", "quit (a launched program is terminated)"),
        Line::raw(""),
        section("Mappings / Threads / Events"),
        key("j k PgUp PgDn Home End", "move / scroll"),
        key("s (Mappings)", "cycle the sort order: address, size, RSS, swap"),
        key("Enter (Mappings)", "show the selected mapping on the map"),
        Line::raw(""),
        section("Reading the map"),
        Line::raw("  Each row starts at the address in the gutter; a cell's address is that base plus"),
        Line::raw("  column × cell size. Glyphs show how much of a cell is mapped (█ full … · none)."),
        Line::raw("  Long unmapped stretches fold into one ┄ line; short ones stay as empty rows."),
        Line::raw("  This milestone polls /proc: residency, allocations and byte contents come later."),
    ]);
    f.render_widget(Paragraph::new(text).block(table_block(" help ".into())), area);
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
            Tab::Map => {
                " hjkl move  +/- zoom  0 fit  Z fit mapping  [ ] prev/next  g goto  = size  c color  space pause  ? help  q quit"
            }
            Tab::Mappings => " j/k select  Enter show on map  s sort  Tab next tab  q quit",
            _ => " j/k scroll  Tab next tab  ? help  q quit",
        };
        Line::styled(hints, dim())
    };
    f.render_widget(Paragraph::new(line), area);
}
