//! The Threads tab: each thread's heap, allocations and stack.

use mlv_core::units::format_size_short;
use ratatui::Frame;
use ratatui::layout::{Constraint, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::Span;
use ratatui::widgets::{Cell, Row, Table, TableState};

use crate::app::App;
use crate::ui::{dim, format_count, signed_size, table_block};

/// Columns of a thread's sparkline, and the recorded time each covers.
pub(super) const SPARK_COLUMNS: usize = 16;

pub(super) const SPARK_STEP_NS: u64 = 2_000_000_000;

pub(super) fn draw_threads(f: &mut Frame, area: Rect, app: &mut App) {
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
    // so done at most twice a second, and once more when the model shown
    // changed since: its count of events, or the moment of its last.
    let arenas = {
        let mut cache = app.threads.arenas.borrow_mut();
        let every = std::time::Duration::from_millis(500);
        let state = (view.generation(), view.last_ts_ns());
        if cache.as_ref().is_none_or(|(at, _, of)| *of != state && at.elapsed() >= every) {
            *cache = Some((std::time::Instant::now(), crate::heapview::thread_arenas(view), state));
        }
        if let Some((at, _, of)) = cache.as_ref()
            && *of != state
        {
            app.redraw_by(*at + every);
        }
        cache.as_ref().map(|(_, a, _)| a.clone()).unwrap_or_default()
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
    let mut state = TableState::default().with_selected(Some(app.threads.selected.min(n.saturating_sub(1))));
    *state.offset_mut() = app.threads.selected.saturating_sub(rows_visible.saturating_sub(1) as usize);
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
