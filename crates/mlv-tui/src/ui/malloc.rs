//! The Malloc tab: how glibc's malloc keeps each arena's memory, and what
//! `malloc_trim(0)` would give back.

use mlv_core::units::format_size_short;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Cell, Paragraph, Row, Table, TableState, Wrap};

use crate::app::App;
use crate::ui::corefile::NOT_WALKED;
use crate::ui::{dim, table_block};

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
pub(super) fn draw_malloc(f: &mut Frame, area: Rect, app: &mut App) {
    let size = |b: u64| format_size_short(b);
    let Some(report) = app.view().heap().malloc.clone() else {
        let why = if app.core.is_some() {
            NOT_WALKED
        } else if app.replay {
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
    let title = if app.core.is_some() {
        format!(" malloc · glibc {} · its records in the core file ", report.glibc)
    } else {
        format!(
            " malloc · glibc {} · walk at +{:.1}s, threads stopped {:.1} ms{} ",
            report.glibc,
            app.timeline.rel(report.ts_ns),
            report.stopped_ns as f64 / 1e6,
            if app.replay { "" } else { " · W walks again" }
        )
    };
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
    let selected = app.malloc.selected.min(arenas.len().saturating_sub(1));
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
