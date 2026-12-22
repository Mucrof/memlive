//! The Malloc tab: how glibc's malloc keeps each arena's memory, and what
//! `malloc_trim(0)` would give back.

use mlv_core::units::{counted, format_size_short};
use mlv_core::walk::{MallocReport, WalkedArena};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use crate::app::App;
use crate::heapview::malloc_report;
use crate::lists::List;
use crate::ui::corefile::NOT_WALKED;
use crate::ui::fit::{cuts_a_number, indented, joined};
use crate::ui::table::{Column, ListRow, Listing, draw_listing};
use crate::ui::{MIN_WIDTH_FOR_INSPECTOR, count_text, dim, table_block};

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

/// The first of `items` that fit in `width` columns, with spaces between
/// them, and an ellipsis if there are more: one cut short, 48B×16, would
/// read as 48B×1.
fn whole_items(items: &[String], width: usize) -> String {
    let mut text = items.join(" ");
    let mut kept = items.len();
    while text.chars().count() > width && kept > 0 {
        kept -= 1;
        text = format!("{} …", items[..kept].join(" "));
    }
    text
}

/// A bar of `share` (0 to 1) in `width` cells, in eighths.
fn share_bar(share: f64, width: usize) -> String {
    const PARTS: [&str; 8] = ["", "▏", "▎", "▍", "▌", "▋", "▊", "▉"];
    let eighths = (share.clamp(0.0, 1.0) * width as f64 * 8.0).round() as usize;
    let mut s = "█".repeat(eighths / 8);
    s.push_str(PARTS[eighths % 8]);
    s
}

/// The arenas as the tab lists them, the main one first.
pub(crate) fn in_order(report: &MallocReport) -> Vec<&WalkedArena> {
    let mut arenas: Vec<&WalkedArena> = report.arenas.iter().collect();
    arenas.sort_by_key(|a| (!a.main, start_of(a)));
    arenas
}

/// Where an arena's memory begins, or its records, before it has any.
pub(crate) fn start_of(a: &WalkedArena) -> u64 {
    a.heaps.first().map_or(a.state, |heap| heap.0)
}

/// What glibc's own records said at the latest heap walk: malloc's parameters,
/// each arena's memory, top and bins, each thread's cache, and what
/// `malloc_trim(0)` would give back. For learning how malloc works, and for
/// debugging it.
pub(super) fn draw_malloc(f: &mut Frame, area: Rect, app: &mut App) {
    let size = |b: u64| format_size_short(b);
    let Some(report) = malloc_report(app.view()).cloned() else {
        let why = if app.core.is_some() {
            NOT_WALKED
        } else if app.replay {
            "There was no heap walk before this moment of the recording."
        } else {
            "No heap walk yet. Press W to walk the heap: memlive stops the program for 1 second at most and reads \
             malloc's own records of its memory. If the heap is too large for that, press A to read all of it. This \
             needs root, or a program that you started with `memlive run`."
        };
        let text = vec![
            Line::raw(""),
            Line::raw(format!(" {why}")),
            Line::raw(""),
            Line::styled(
                " This tab then shows what those records said: malloc's thresholds, how much memory each arena took \
                 from the system, its free chunks by size (its bins), the chunks each thread keeps for itself (its \
                 cache), and what a call to malloc_trim(0) would give back to the system.",
                dim(),
            ),
        ];
        let text = indented(text, area.width.saturating_sub(2));
        f.render_widget(Paragraph::new(text).block(table_block(" malloc ".into(), area.width)), area);
        return;
    };
    let title = if app.core.is_some() {
        format!(" malloc · glibc {} · from the core file ", report.glibc)
    } else {
        format!(
            " malloc · glibc {} · heap walk at +{:.1}s, program stopped for {:.1} ms{} ",
            report.glibc,
            app.timeline.rel(report.ts_ns),
            report.stopped_ns as f64 / 1e6,
            if app.replay { "" } else { " · W: walk again" }
        )
    };
    // malloc's parameters, in words: on a narrow terminal, their values alone.
    let narrow = area.width < MIN_WIDTH_FOR_INSPECTOR;
    let params = match &report.params {
        Some(p) if narrow => {
            let part = |rank: u8, text: String| (rank, vec![Span::raw(text)]);
            let of = match p.arena_max {
                0 => "up to 8 per core".to_string(),
                n => format!("up to {n}"),
            };
            let lines = [
                vec![
                    part(0, format!("mmap threshold {}", size(p.mmap_threshold))),
                    part(1, format!("trim threshold {}", size(p.trim_threshold))),
                    part(2, format!("top pad {}", size(p.top_pad))),
                ],
                vec![
                    part(0, format!("arenas: {} of {of}", report.arenas.len())),
                    part(1, format!("thread caches: {} chunks each of {} sizes", p.tcache_count, p.tcache_bins)),
                    part(2, format!("up to {}", size(p.tcache_max_bytes))),
                ],
                vec![
                    part(
                        0,
                        format!("mapped separately: {}, {}", counted(p.mapped.into(), "block"), size(p.mapped_bytes)),
                    ),
                    part(1, format!("peak {}, {}", p.mapped_peak, size(p.mapped_bytes_peak))),
                    part(2, format!("limit {}", p.mapped_limit)),
                ],
            ];
            let room = area.width.saturating_sub(2) as usize;
            lines.into_iter().filter_map(|parts| joined(" ", parts, room)).collect()
        }
        Some(p) => {
            let threshold = if p.dynamic_threshold {
                "it grows, up to 32M, when mapped blocks are freed"
            } else {
                "set by the program"
            };
            let arenas = match p.arena_max {
                0 => "up to 8 per core".to_string(),
                n => format!("up to {n}"),
            };
            vec![
                Line::from(vec![
                    Span::raw(format!(" mmap threshold {}", size(p.mmap_threshold))),
                    Span::styled(format!(": larger blocks get their own mapping ({threshold})"), dim()),
                ]),
                Line::raw(format!(
                    " trim threshold {} · top pad {} · mapped separately: {}, {} (peak {}, {}; limit {})",
                    size(p.trim_threshold),
                    size(p.top_pad),
                    counted(p.mapped.into(), "block"),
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
                " {} mapped separately, {} · memlive did not find malloc's parameters (mp_), so its \
                 thresholds are not known",
                counted(report.mapped, "block"),
                size(report.mapped_bytes)
            )),
            Line::raw(""),
        ],
    };
    // As tall as its lines need, wrapped in a narrow terminal.
    let params = indented(params, area.width.saturating_sub(2));
    let params_height = params.len() as u16 + 2;
    let arenas_height = (report.arenas.len() as u16 + 3).min(area.height / 3).max(4);
    // A narrow terminal is most often a low one too: the notes get rows there
    // once the tables have ten.
    let notes_height = if narrow { area.height.saturating_sub(params_height + arenas_height + 10).min(8) } else { 4 };
    let [params_area, arenas_area, lower, notes] = Layout::vertical([
        Constraint::Length(params_height),
        Constraint::Length(arenas_height),
        Constraint::Min(4),
        Constraint::Length(notes_height),
    ])
    .areas(area);
    f.render_widget(Paragraph::new(params).block(table_block(title, area.width)), params_area);
    let arenas = in_order(&report);
    let starts: Vec<u64> = arenas.iter().map(|a| start_of(a)).collect();
    let was = app.malloc.selected;
    let selected = app.malloc.chosen.row_now(was, |start| starts.iter().position(|s| s == start));
    let selected = selected.min(arenas.len().saturating_sub(1));
    let arena_name = |a: &WalkedArena| match (a.main, a.heaps.first()) {
        (true, _) if a.heaps.len() > 1 => format!("main arena, {} parts", a.heaps.len()),
        (true, _) => "main arena".to_string(),
        (false, Some(&(start, _))) => format!("arena at {start:#x}"),
        (false, None) => format!("arena {:#x}", a.state),
    };
    let rows: Vec<ListRow> = arenas
        .iter()
        .map(|a| {
            let threads = match a.threads.as_slice() {
                [] => "-".to_string(),
                [t] => t.to_string(),
                ts => format!("{} threads", ts.len()),
            };
            let (n, bytes) = a.bins.iter().fold((0u64, 0u64), |(n, b), t| (n + t.count as u64, b + t.bytes));
            let (fast_n, fast_bytes) = a.fast.iter().fold((0u64, 0u64), |(n, b), t| (n + t.count as u64, b + t.bytes));
            let cells = vec![
                Line::from(arena_name(a)),
                Line::from(threads),
                Line::from(size(a.system_mem)),
                Line::from(size(a.max_system_mem)),
                Line::from(size(a.top_size)),
                Line::from(count_text(n, 8)),
                Line::from(size(bytes)),
                Line::from(if fast_n == 0 { "-".into() } else { format!("{fast_n} · {}", size(fast_bytes)) }),
                Line::from(if a.trim_known { size(a.trim_resident()) } else { "?".into() }),
            ];
            ListRow { cells, style: Style::new() }
        })
        .collect();
    let columns = vec![
        Column::new(0, "arena", 30, 24),
        Column::new(6, "threads", 11, 11),
        Column::new(1, "from system", 12, 7),
        Column::new(8, "most", 9, 7),
        Column::new(5, "top", 9, 7),
        Column::new(4, "in bins", 8, 8),
        Column::new(2, "bytes", 9, 7),
        Column::new(7, "fast bins", 13, 13),
        // No core file tells it.
        Column::new(if app.core.is_some() { 9 } else { 3 }, "trim", 9, 7),
    ];
    let listing = Listing {
        title: " arenas · ↑ ↓: choose one to see its bins ".into(),
        list: Some(List::Arenas),
        columns,
        rows,
        selected: Some(selected),
    };
    let places = draw_listing(f, arenas_area, app, listing);
    app.malloc.chosen.note(was, selected, places.first, places.drawn(&starts).to_vec());
    app.malloc.selected = selected;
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
            let cells = vec![
                Line::from(name),
                Line::from(count_text(t.count.into(), 7)),
                Line::from(size(t.bytes)),
                Line::from(sizes(t)),
                Line::from(Span::styled(
                    share_bar(t.bytes as f64 / total.max(1) as f64, bar_width),
                    Style::new().fg(Color::Indexed(110)),
                )),
            ];
            ListRow { cells, style: Style::new() }
        };
        let mut rows: Vec<ListRow> = a.bins.iter().map(|t| row(bin_name(t.index), t)).collect();
        rows.extend(a.fast.iter().map(|t| row(format!("fast {}", size((t.index as u64 + 2) * 16)), t)));
        let empty = rows.is_empty();
        let columns = vec![
            Column::new(0, "bin", 19, 18),
            Column::new(2, "chunks", 7, 7),
            Column::new(1, "bytes", 8, 7),
            Column::new(4, "sizes", 13, 13),
            Column::rest(3, "share", 4),
        ];
        let (hold, free) = match empty {
            true => ("all empty".to_string(), "all empty".to_string()),
            false => (format!("{} free in them", size(total)), format!("{} free", size(total))),
        };
        let title = format!(" bins of the {}: {hold} ", arena_name(a));
        let title = match narrow || cuts_a_number(&title, bins_area.width.saturating_sub(2) as usize) {
            true => format!(" bins: {free} · {} ", arena_name(a)),
            false => title,
        };
        draw_listing(f, bins_area, app, Listing { title, list: None, columns, rows, selected: None });
    }
    // The columns the first three leave the last, inside the border.
    let sizes_room = (caches_area.width as usize).saturating_sub(2 + 8 + 7 + 8 + 3);
    let rows: Vec<ListRow> = report
        .caches
        .iter()
        .map(|c| {
            let (n, bytes) = c.bins.iter().fold((0u64, 0u64), |(n, b), t| (n + t.count as u64, b + t.bytes));
            let per_size: Vec<String> = c
                .bins
                .iter()
                .map(|t| format!("{}×{}", size(if t.min == t.max { t.min } else { t.max }), t.count))
                .collect();
            let cells = vec![
                Line::from(if c.tid == 0 { "?".to_string() } else { c.tid.to_string() }),
                Line::from(count_text(n, 7)),
                Line::from(size(bytes)),
                Line::from(whole_items(&per_size, sizes_room)),
            ];
            ListRow { cells, style: Style::new() }
        })
        .collect();
    let columns = vec![
        Column::new(0, "thread", 8, 7),
        Column::new(1, "chunks", 7, 7),
        Column::new(0, "bytes", 8, 7),
        Column::rest(2, "chunks per size", 15),
    ];
    let title = format!(" thread caches (tcache): {} ", report.caches.len());
    draw_listing(f, caches_area, app, Listing { title, list: None, columns, rows, selected: None });
    let text = vec![
        Line::styled(
            " bins: free chunks, sorted by size · unsorted: freed recently · small: one size each · large: several \
             sizes each",
            dim(),
        ),
        Line::styled(
            " fast bins (before glibc 2.43): small chunks that are not merged · caches: chunks that a thread can \
             reuse without a lock",
            dim(),
        ),
        Line::styled(
            " top: the end of the arena, where new chunks are taken from · from system: memory that it got with brk \
             or mmap",
            dim(),
        ),
        Line::styled(" trim: how much RAM malloc_trim(0) would give back to the system", dim()),
    ];
    f.render_widget(Paragraph::new(indented(text, notes.width)), notes);
}
