//! The Sites tab: allocation sites by live bytes, their trends and
//! lifetimes, and the call paths of an open site.

use mlv_core::heap::{Lifetimes, StackId};
use mlv_core::units::format_size_short;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Cell, Paragraph, Row, Table, TableState};

use crate::app::App;
use crate::heapview::{SitesLine, Solo, lifetime_range, site_name, temporary_percent};
use crate::history::Trend;
use crate::ui::corefile::draw_nothing;
use crate::ui::threads::{SPARK_COLUMNS, SPARK_STEP_NS};
use crate::ui::{dim, signed_size, table_block};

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

pub(super) fn draw_sites(f: &mut Frame, area: Rect, app: &mut App) {
    if app.core.is_some() {
        let why = [
            "Which code allocated a block, which thread, and when, is not in a core file.",
            "The blocks themselves are: the Stats tab counts them per arena, the Malloc tab shows glibc's own records \
             of them, and on the map c colors them by arena and by size.",
        ];
        return draw_nothing(f, area, "sites", &why);
    }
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
                let open = match app.sites.open.as_deref() {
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
    let split = if mlv_core::site::SiteRule::by_line() { " · split by line (L)" } else { " · L: by line" };
    let title = format!(
        " sites · {n} · {} live in {} blocks · by {} (s){diff}{leaks}{split} · l: call paths · Enter: on the map ",
        size(total.live_bytes),
        total.live_count,
        app.sites.sort.label()
    );
    let mut state = TableState::default().with_selected(Some(app.sites.selected.min(shown.saturating_sub(1))));
    *state.offset_mut() = app.sites.selected.saturating_sub(rows_visible.saturating_sub(1) as usize);
    let table = Table::new(table_rows, widths)
        .header(header)
        .block(table_block(title))
        .row_highlight_style(Style::new().bg(Color::Indexed(237)).bold());
    f.render_stateful_widget(table, area, &mut state);
    let selected = lines.get(app.sites.selected.min(lines.len().saturating_sub(1)));
    let lifetimes = match selected {
        Some(SitesLine::Site(r)) => Some(lifetime_line(&r.lifetimes, r.allocs)),
        Some(SitesLine::Path { path, .. }) => Some(lifetime_line(&path.lifetimes, path.allocs)),
        None => None,
    };
    if let Some(line) = lifetimes {
        f.render_widget(Paragraph::new(line), lifetimes_area);
    }
}
