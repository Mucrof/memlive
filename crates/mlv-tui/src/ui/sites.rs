//! The Sites tab: allocation sites by live bytes, their trends and
//! lifetimes, and the call paths of an open site.

use mlv_core::heap::{Lifetimes, StackId};
use mlv_core::units::{about_size_short, counted, format_size_short};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use crate::app::{App, Order, SitesThing};
use crate::heapview::{SiteSort, SitesLine, Solo, lifetime_range, site_name, temporary_percent, untraced_program};
use crate::history::Trend;
use crate::lists::{Chosen, List};
use crate::spots::Spot;
use crate::ui::corefile::draw_nothing;
use crate::ui::fit::{cuts_a_number, first_parts_of, indented};
use crate::ui::table::{Column, ListRow, Listing, draw_listing};
use crate::ui::threads::{SPARK_COLUMNS, SPARK_STEP_NS};
use crate::ui::{MIN_WIDTH_FOR_INSPECTOR, count_text, dim, names, python, signed_size, table_block};

/// The trend column of a site: its live bytes over the 32 s ending at
/// `playhead`, 16 cells of 2 s each, scaled to its own peak there, after `↗`
/// when the site only grows.
fn trend_cell(series: Option<&crate::history::SiteSeries>, playhead: u64, trend: Option<Trend>) -> Line<'static> {
    let Some(series) = series else { return Line::from("") };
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
    Line::from(vec![
        Span::styled(if grows { "↗ " } else { "  " }, Style::new().fg(Color::Indexed(209)).bold()),
        Span::styled(line, Style::new().fg(Color::Indexed(110))),
    ])
}

/// How fast a site grows, where that is known: `+7.6M/min`.
fn speed_cell(trend: Option<Trend>) -> Line<'static> {
    let Some(bytes) = trend.and_then(|t| t.per_minute()) else { return Line::from("") };
    Line::from(format!("+{}/min", about_size_short(bytes)))
}

/// The histogram of `l` in one line, from its shortest lifetimes to its
/// longest, with the median and the temporary allocations of `allocs`: those of
/// a site or a call path, as `of` says.
fn lifetime_line(of: &str, l: &Lifetimes, allocs: u64) -> Line<'static> {
    let Some(median) = l.median_bucket() else {
        return Line::styled(format!(" lifetimes: no block of the selected {of} has been freed yet"), dim());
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
                1 => format!("the only freed block lived {}{temporary}", lifetime_range(first)),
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

/// How to have allocations traced, where nothing says why they are not.
pub(super) const HOW_TO_TRACE: &str =
    "To trace them, start the program with `memlive run`, or attach as root, and leave out --alloc off.";

/// Columns of a count of blocks, and of one of calls.
const BLOCKS: u16 = 8;
const CALLS: u16 = 9;

/// Where the column of how fast a site grows stands: after its trend.
const SPEED_AT: usize = 3;

/// The columns that are there only while they have something to say. On a `narrow`
/// terminal they then stay longer than the others.
#[derive(Clone, Copy)]
struct Extra {
    /// How fast the sites grow that keep growing.
    speed: bool,
    /// What each grew by since the baseline.
    growth: bool,
    /// What the latest leak scan found of each.
    leaked: bool,
}

/// The columns, the names of the sites last.
fn columns(narrow: bool, extra: Extra) -> Vec<Column> {
    let by = Order::Sites;
    let mut columns = vec![
        Column::new(0, "live", 9, 7).sorts(by(SiteSort::Live)),
        Column::new(4, "share", 6, 4).sorts(by(SiteSort::Live)),
        Column::new(5, "trend", 18, 18).sorts(by(SiteSort::GrowthRate)),
        Column::new(3, "blocks", BLOCKS, BLOCKS).sorts(by(SiteSort::Count)),
        Column::new(6, "allocs", CALLS, CALLS).sorts(by(SiteSort::Churn)),
        Column::new(9, "frees", CALLS, CALLS),
        Column::new(8, "total", 9, 7),
        Column::new(10, "temp", 5, 4).sorts(by(SiteSort::Temporary)),
        Column::new(7, "lifetime", 12, 12),
    ];
    if extra.speed {
        columns.insert(SPEED_AT, Column::new(2, "grows by", 10, 10).sorts(by(SiteSort::GrowthRate)));
    }
    if extra.growth {
        columns.push(Column::new(1, "growth", 9, 8).sorts(by(SiteSort::Growth)));
    }
    if extra.leaked {
        columns.push(Column::new(1, "leaked", 9, 7));
    }
    let title = if narrow { "site" } else { "site (the function that allocated)" };
    columns.push(Column::names(title, 20, 24));
    columns
}

pub(super) fn draw_sites(f: &mut Frame, area: Rect, app: &mut App) {
    if app.core.is_some() {
        let why = [
            "A core file does not say which code allocated a block, which thread, or when.",
            "You can still look at the blocks: the Heap tab counts them per arena. On the map, press c to color \
             them by arena or by size.",
        ];
        return draw_nothing(f, area, "sites", &why);
    }
    let narrow = area.width < MIN_WIDTH_FOR_INSPECTOR;
    // The bottom lines: the lifetimes of the selected site or path, and what a Python
    // program allocates that is in no site.
    let missing = python::missing_objects(app.view(), area.width);
    let lines = [Constraint::Min(3), Constraint::Length(1), Constraint::Length(missing.is_some().into())];
    let [area, lifetimes_area, missing_area] = Layout::vertical(lines).areas(area);
    if let Some(missing) = missing {
        f.render_widget(missing, missing_area);
    }
    let rows_visible = area.height.saturating_sub(3) as u64;
    app.grid.rows_visible = rows_visible.max(1);
    let heap = app.view().heap();
    let untraced = untraced_program(app.view());
    if heap.since_ns.is_none() || untraced.is_some() {
        let [what, more] = match untraced {
            Some((at, name)) => [
                format!(
                    "  The program executed {name} at +{:.1}s, and memlive is not tracing the allocations of that one.",
                    app.timeline.rel(*at)
                ),
                "  The Help tab says why. To see the sites of the program before it, go back in time with `<`.".into(),
            ],
            None => [
                "  memlive is not tracing allocations in this session.".into(),
                match app.view().ledger().why_untraced() {
                    Some(why) => format!("  The reason: {why}. You can still look at the program's memory on the map."),
                    None => format!("  {HOW_TO_TRACE}"),
                },
            ],
        };
        let text = vec![Line::raw(""), Line::raw(what), Line::styled(more, dim())];
        let text = indented(text, area.width.saturating_sub(2));
        f.render_widget(Paragraph::new(text).block(table_block(" sites ".into(), area.width)), area);
        app.sites.chosen = Chosen::default();
        return;
    }
    let lines = app.sites_lines();
    let playhead = app.playhead();
    let scanned = app.leaked_stacks();
    let speed =
        |line: &SitesLine| matches!(line, SitesLine::Site(r) if r.trend.is_some_and(|t| t.per_minute().is_some()));
    let extra = Extra { speed: lines.iter().any(speed), growth: app.diff.is_some(), leaked: scanned.is_some() };
    let total = heap.total();
    let size = |b: u64| format_size_short(b);
    let share = |b: u64| if total.live_bytes > 0 { 100.0 * b as f64 / total.live_bytes as f64 } else { 0.0 };
    // What the latest leak scan found unreachable and still lives, per
    // stack, and so per site and per call path.
    let leaked = scanned.as_ref().map(|(by_stack, _)| by_stack);
    let mut leaked_sites: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    for (stack, (bytes, _)) in leaked.into_iter().flatten() {
        *leaked_sites.entry(site_name(heap, *stack)).or_default() += bytes;
    }
    let leaked_path = |stacks: &[StackId]| -> String {
        let Some(l) = leaked else { return String::new() };
        let bytes: u64 = stacks.iter().filter_map(|s| l.get(s)).map(|t| t.0).sum();
        if bytes == 0 { String::new() } else { size(bytes) }
    };
    let blocks = |n: u64| Line::from(count_text(n, BLOCKS.into()));
    let calls = |n: u64| Line::from(count_text(n, CALLS.into()));
    let shown = names::of_sites(lines.iter().filter_map(|line| match line {
        SitesLine::Site(r) => Some(r.name.as_str()),
        SitesLine::Path { .. } => None,
    }));
    let rows: Vec<ListRow> = lines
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
                    Line::from(size(r.live_bytes)),
                    Line::from(format!("{:.0}%", share(r.live_bytes))),
                    trend,
                    blocks(r.live_count),
                    calls(r.allocs),
                    calls(r.frees),
                    Line::from(size(r.allocated_bytes)),
                    Line::from(temporary_percent(&r.lifetimes, r.allocs).map(|p| format!("{p}%")).unwrap_or_default()),
                    Line::from(r.lifetimes.median_bucket().map(lifetime_range).unwrap_or_default()),
                ];
                if extra.speed {
                    cells.insert(SPEED_AT, speed_cell(r.trend));
                }
                if extra.growth {
                    cells.push(Line::from(r.growth.map(signed_size).unwrap_or_default()));
                }
                if extra.leaked {
                    cells.push(Line::from(leaked_sites.get(&r.name).map(|&b| size(b)).unwrap_or_default()));
                }
                cells.push(Line::from(vec![Span::styled(open, dim()), Span::raw(shown(&r.name).to_string())]));
                ListRow { cells, style }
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
                    Line::from(size(path.live_bytes)),
                    Line::from(format!("{:.0}%", share(path.live_bytes))),
                    Line::from(""),
                    blocks(path.live_count),
                    calls(path.allocs),
                    calls(path.frees),
                    Line::from(size(path.allocated_bytes)),
                    Line::from(
                        temporary_percent(&path.lifetimes, path.allocs).map(|p| format!("{p}%")).unwrap_or_default(),
                    ),
                    Line::from(path.lifetimes.median_bucket().map(lifetime_range).unwrap_or_default()),
                ];
                if extra.speed {
                    cells.insert(SPEED_AT, Line::from(""));
                }
                if extra.growth {
                    cells.push(Line::from(path.growth.map(signed_size).unwrap_or_default()));
                }
                if extra.leaked {
                    cells.push(Line::from(leaked_path(&path.stacks)));
                }
                cells.push(Line::from(vec![
                    Span::styled(branch, dim()),
                    Span::raw(callers),
                    Span::styled(stacks, dim()),
                ]));
                ListRow { cells, style: Style::new().fg(Color::Indexed(250)) }
            }
        })
        .collect();
    let n = lines.iter().filter(|l| matches!(l, SitesLine::Site(_))).count();
    let since = app.diff.as_ref().map(|b| format!(" · growth since +{:.1}s", app.timeline.rel(b.ts_ns)));
    let scan = scanned.as_ref().map(|(_, which)| which.as_str());
    let (baseline, scan_key) = (" · d: baseline", " · R: leak scan");
    let totals = format!(" · {} live in {}", size(total.live_bytes), counted(total.live_count, "block"));
    let sort = format!(" · by {} (s)", app.sites.sort.label());
    let title = if narrow {
        // The header has the totals as well. What growth and leaks are
        // measured from is said here alone, so it comes before them.
        let leaked = scan.map(|which| format!(" · leaked: {}", which.strip_prefix("scan ").unwrap_or(which)));
        let keys = [(since.is_none(), baseline), (leaked.is_none(), scan_key)];
        let keys: String = keys.into_iter().filter(|(shown, _)| *shown).map(|(_, key)| key).collect();
        format!(" sites · {n}{sort}{}{}{totals}{keys} ", since.unwrap_or_default(), leaked.unwrap_or_default())
    } else {
        let since = since.unwrap_or(baseline.into());
        let leaked = scan.map_or(scan_key.into(), |which| format!(" · leaked: {which}"));
        let split = if mlv_core::site::SiteRule::by_line() { " · split by line (L)" } else { " · L: by line" };
        format!(" sites · {n}{totals}{sort}{since}{leaked}{split} · l: call paths · Enter: show on map ")
    };
    let columns = columns(narrow, extra);
    let names = columns.len() - 1;
    let selected = app.sites.selected;
    let row = app.sites.chosen.row_now(selected, |thing| lines.iter().position(|line| thing.is(line)));
    let listing = Listing { title, list: Some(List::Sites), columns, rows, selected: Some(row) };
    let places = draw_listing(f, area, app, listing);
    for (row, line) in lines.iter().enumerate() {
        if let (SitesLine::Site(site), Some(name)) = (line, places.cell(row, names))
            && site.stacks > 0
        {
            app.note(Rect { width: 2, ..name }, Spot::Paths(row));
        }
    }
    app.sites.chosen.note(selected, row, places.first, places.drawn(&lines).iter().map(SitesThing::of).collect());
    app.sites.selected = row;
    let lifetimes = match lines.get(row.min(lines.len().saturating_sub(1))) {
        Some(SitesLine::Site(r)) => Some(lifetime_line("site", &r.lifetimes, r.allocs)),
        Some(SitesLine::Path { path, .. }) => Some(lifetime_line("call path", &path.lifetimes, path.allocs)),
        None => None,
    };
    if let Some(line) = lifetimes {
        let width = lifetimes_area.width as usize;
        let line = match narrow || cuts_a_number(&line.to_string(), width) {
            true => first_parts_of(line, width),
            false => line,
        };
        f.render_widget(Paragraph::new(line), lifetimes_area);
    }
}
