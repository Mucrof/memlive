//! The Stats tab: the heap per arena, and what collection lost, with the
//! layers the losses touched.

use mlv_core::units::format_size_short;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Cell, Paragraph, Row, Table, Wrap};

use crate::app::App;
use crate::heapview::{arena_rows, settled_error_count};
use crate::ui::corefile::{NEVER_HELD, NOT_WALKED, arena_notes, draw_nothing, parts};
use crate::ui::{dim, table_block};

/// Per arena: how much is live, free, resident, and how fragmented the
/// free memory is. Answers "why does RSS not drop after free": free memory that
/// stays resident is bloat.
pub(super) fn draw_stats(f: &mut Frame, area: Rect, app: &mut App) {
    let heap = app.view().heap();
    // What collection lost, at the moment shown.
    let losses = loss_lines(app);
    let losses_height = (losses.len() as u16 + 2).min(area.height / 3).max(3);
    // What watching costs, on top: on as many lines as it takes, up to three.
    let own = own_line(app);
    let own_height = wrapped_rows(&own, area.width).min(3);
    let [own_area, table_area, losses_area, notes] = Layout::vertical([
        Constraint::Length(own_height),
        Constraint::Min(5),
        Constraint::Length(losses_height),
        Constraint::Length(9),
    ])
    .areas(area);
    f.render_widget(Paragraph::new(own).wrap(Wrap { trim: false }), own_area);
    let title = match app.core {
        Some(_) => " what the core file lacks ",
        None => " losses, and the layers they touched ",
    };
    f.render_widget(Paragraph::new(losses).wrap(Wrap { trim: false }).block(table_block(title.into())), losses_area);
    if app.core.is_some() && heap.last_walk.is_none() {
        // Only the walk tells a core file's blocks.
        return draw_nothing(f, table_area, "stats", &[NOT_WALKED]);
    }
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
    // What was in RAM is in no core file.
    let in_ram = |b: u64| if app.core.is_some() { "?".to_string() } else { size(b) };
    let table_rows: Vec<Row> = rows
        .iter()
        .map(|r| {
            Row::new(vec![
                Cell::from(format!("{}{}", r.name(), if r.partly_unknown { " *" } else { "" })),
                Cell::from(size(r.usable)),
                Cell::from(in_ram(r.resident)),
                Cell::from(size(r.live)),
                Cell::from(r.blocks.to_string()),
                Cell::from(size(r.free())),
                Cell::from(in_ram(r.bloat())),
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
    // attached, one of a block from before tracing, or of one whose
    // allocation was lost (as root, eBPF can lose what it kept of a block,
    // which the ledger counts as a loss).
    let unknown = if heap.checks_frees() || heap.error_count() > 0 {
        match settled_error_count(heap, app.errors_now()) {
            1 => "1 wrong free (E)".to_string(),
            n => format!("{n} wrong frees (E)"),
        }
    } else {
        format!("{} frees of blocks untraced or lost", heap.frees_of_unknown)
    };
    let title = match app.core {
        Some(_) => format!(" stats · {} live in {} blocks ", size(t.live_bytes), t.live_count),
        None => format!(
            " stats · {} live in {} blocks · {} allocations, {} frees · {unknown} · {} inferred frees ",
            size(t.live_bytes),
            t.live_count,
            t.allocs,
            t.frees,
            heap.inferred_frees
        ),
    };
    f.render_widget(Table::new(table_rows, widths).header(header).block(table_block(title)), table_area);
    let blocks = |n: u64| if n == 1 { "1 block".to_string() } else { format!("{n} blocks") };
    let walk = match heap.last_walk {
        Some(w) if app.core.is_some() => format!(
            " {} chunks in glibc's records, {} of them in use{}",
            w.chunks,
            w.in_use,
            if w.skipped > 0 { format!("; {} not walked (Help says which)", parts(w.skipped)) } else { String::new() },
        ),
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
    if app.core.is_some() {
        f.render_widget(Paragraph::new(arena_notes(walk)), notes);
        return;
    }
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

/// What watching costs the machine: memlive's own CPU and memory, and its
/// rewind buffer or recording, with the most it may take and where. Under
/// `memlive view`, the viewer's: the collectors' run in `memlive serve`.
fn own_line(app: &App) -> Line<'static> {
    let f = &app.footprint;
    let mut spans = vec![Span::styled(
        if app.served { " memlive view itself:" } else { " memlive itself:" },
        Style::new().fg(Color::White),
    )];
    match (f.cpu_text(), f.rss_text()) {
        (Some(cpu), Some(rss)) => {
            spans.push(Span::raw(format!(" CPU {cpu} of a core · RSS {rss}")));
        }
        _ => spans.push(Span::styled(" CPU and memory measured once a second", dim())),
    }
    let size = |b: u64| format_size_short(b);
    match &app.recording {
        Some(r) => {
            let bytes = size(r.stats.bytes.load(std::sync::atomic::Ordering::Relaxed));
            let place = if r.in_ram { "in RAM" } else { "on disk" };
            let dir = r.path.parent().map(|d| d.display().to_string()).unwrap_or_default();
            spans.push(Span::raw(match r.limit {
                Some(limit) => format!(
                    " · rewind buffer {bytes} of at most {} ({}), {place} ({dir})",
                    size(limit.bytes),
                    limit.by.describe()
                ),
                None => format!(" · recording {bytes}, {place} ({})", r.path.display()),
            }));
        }
        None if app.replay || app.core.is_some() => {}
        None => spans.push(Span::styled(" · no rewind buffer (--no-dvr)", dim())),
    }
    if app.served {
        spans.push(Span::styled(" · the collectors run in memlive serve, whose cost this does not count", dim()));
    }
    Line::from(spans)
}

/// The rows `line` takes in `width` columns, wrapped at its spaces as the
/// paragraph that draws it wraps it.
fn wrapped_rows(line: &Line, width: u16) -> u16 {
    let width = width.max(1) as usize;
    let text: String = line.spans.iter().map(|s| s.content.as_ref()).collect();
    let (mut rows, mut used) = (1, 0);
    for (i, word) in text.split(' ').enumerate() {
        let w = Span::raw(word).width();
        let need = if i == 0 { w } else { used + 1 + w };
        if need <= width {
            used = need;
        } else {
            // On a row of its own, a word longer than the row is broken.
            rows += w.max(1).div_ceil(width);
            used = (w.max(1) - 1) % width + 1;
        }
    }
    rows.max(line.width().div_ceil(width)) as u16
}

/// The losses of the model shown, kind by kind, then the state of each layer
/// they touched.
fn loss_lines(app: &App) -> Vec<Line<'static>> {
    if let Some(core) = &app.core {
        let style = Style::new().fg(Color::Yellow);
        let lacks = core.missing.iter().map(|m| Line::styled(format!(" {m}"), style));
        return lacks.chain([Line::styled(format!(" {NEVER_HELD}"), dim())]).collect();
    }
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
