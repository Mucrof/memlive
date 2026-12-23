//! The Threads tab: each thread's heap, allocations and stack.

use mlv_core::units::format_size_short;
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};

use crate::app::App;
use crate::heapview::is_traced;
use crate::lists::List;
use crate::ui::table::{Column, ListRow, Listing, draw_listing};
use crate::ui::{count_text, format_count, signed_size};

/// Columns of a thread's sparkline, and the recorded time each covers.
pub(super) const SPARK_COLUMNS: usize = 16;

pub(super) const SPARK_STEP_NS: u64 = 2_000_000_000;

/// Columns of a count of allocations or frees.
const COUNT_COLUMNS: u16 = 8;

/// The columns. A thread's name has 15 characters at most, after which the
/// main thread's says that it is; a thread's id has 7 digits at most.
fn columns() -> Vec<Column> {
    vec![
        Column::new(0, "tid", 8, 7),
        Column::new(0, "name", 20, 15),
        Column::new(1, "live heap", 9, 7),
        Column::new(4, "growth", 8, 8),
        Column::new(2, "alloc/s", 8, 7),
        Column::new(5, "free/s", 8, 7),
        Column::new(3, "allocations, 32s", SPARK_COLUMNS as u16, SPARK_COLUMNS as u16),
        Column::new(7, "arenas it uses", 18, 17),
        Column::new(9, "x-free", 6, 4),
        Column::new(10, "allocs", COUNT_COLUMNS, COUNT_COLUMNS),
        Column::new(12, "frees", COUNT_COLUMNS, COUNT_COLUMNS),
        Column::new(13, "seen for", 8, 8),
        Column::new(8, "stack", 7, 7),
        Column::new(11, "sp depth", 8, 7),
        Column::new(6, "deepest", 8, 7),
    ]
}

pub(super) fn draw_threads(f: &mut Frame, area: Rect, app: &mut App) {
    let rows_visible = area.height.saturating_sub(3) as u64;
    app.grid.rows_visible = rows_visible.max(1);
    let view = app.view();
    let now = app.latest_shown();
    let playhead = app.playhead();
    let main_stack = view.vmas().find(|v| v.name.as_deref() == Some("[stack]")).map(|v| (v.start, v.end));
    let size = |b: u64| format_size_short(b);
    let traced = is_traced(view);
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
    // so done at most twice a second, and once more when the model shown
    // changed since: its count of events, or the moment of its last.
    let arenas = {
        let mut cache = app.threads.arenas.borrow_mut();
        let every = std::time::Duration::from_millis(500);
        let state = (view.generation(), view.last_ts_ns());
        let now = app.now();
        if cache.as_ref().is_none_or(|(at, _, of)| *of != state && now.saturating_duration_since(*at) >= every) {
            *cache = Some((now, crate::heapview::thread_arenas(view), state));
        }
        if let Some((at, _, of)) = cache.as_ref()
            && *of != state
        {
            app.redraw_by(*at + every);
        }
        cache.as_ref().map(|(_, a, _)| a.clone()).unwrap_or_default()
    };
    const LEVELS: [char; 9] = [' ', '▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let count = |n: u64| if traced { count_text(n, COUNT_COLUMNS as usize) } else { String::new() };
    let rows: Vec<ListRow> = view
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
                        mlv_core::arena::ArenaId::Main => "main arena".to_string(),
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
            let cells = vec![
                Line::from(t.tid.to_string()),
                Line::from(format!("{}{}", t.name, if main { " (main)" } else { "" })),
                Line::from(if traced { size(h.tally.live_bytes) } else { String::new() }),
                Line::from(growth.unwrap_or_default()),
                Line::from(rate(alloc_rate)),
                Line::from(rate(free_rate)),
                Line::from(Span::styled(sparkline, Style::new().fg(Color::Magenta))),
                Line::from(arena),
                Line::from(xfree),
                Line::from(count(h.tally.allocs)),
                Line::from(count(h.frees_done)),
                Line::from(format!("{:.1}s", now.saturating_sub(t.first_seen_ns) as f64 / 1e9)),
                Line::from(stack.map(|(s, e)| size(e - s)).unwrap_or_default()),
                Line::from(used(t.sp)),
                Line::from(used(t.sp_lowest)),
            ];
            ListRow { cells, style: Style::new() }
        })
        .collect();
    let n = rows.len();
    let baseline = match &app.diff {
        Some(b) => format!(" · growth since +{:.1}s", app.timeline.rel(b.ts_ns)),
        None if traced => " · d: baseline".to_string(),
        None => String::new(),
    };
    let title = if view.is_traced() {
        format!(
            " threads · {n}{baseline} · Enter: show the stack on the map · stack depth is measured whenever a thread \
             is switched out "
        )
    } else {
        format!(" threads · {n}{baseline} · read from /proc (run memlive with sudo to see the stacks and their depth) ")
    };
    let tids: Vec<u32> = view.threads().keys().copied().collect();
    let selected = app.threads.selected;
    let row = app.threads.chosen.row_now(selected, |tid| tids.iter().position(|t| t == tid));
    let listing = Listing { title, list: Some(List::Threads), columns: columns(), rows, selected: Some(row) };
    let places = draw_listing(f, area, app, listing);
    app.threads.chosen.note(selected, row, places.first, places.drawn(&tids).to_vec());
    app.threads.selected = row;
}
