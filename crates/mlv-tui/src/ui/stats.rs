//! The Stats tab: the heap per arena, and what collection lost, with the
//! layers the losses touched.

use mlv_core::Gap;
use mlv_core::units::format_size_short;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Wrap};

use crate::app::App;
use crate::heapview::{arena_rows, settled_error_count};
use crate::ui::corefile::{NEVER_HELD, NOT_WALKED, arena_notes, draw_nothing, parts};
use crate::ui::fit::wrapped;
use crate::ui::table::{Column, ListRow, Listing, draw_listing};
use crate::ui::{MIN_WIDTH_FOR_INSPECTOR, count_text, dim, table_block};

/// Per arena: how much is live, free, resident, and how fragmented the
/// free memory is. Answers "why does RSS not drop after free": free memory that
/// stays resident is bloat.
pub(super) fn draw_stats(f: &mut Frame, area: Rect, app: &mut App) {
    let heap = app.view().heap();
    // What collection lost, at the moment shown.
    let mut losses = loss_lines(app);
    let rows =
        |lines: &[Line]| -> u16 { lines.iter().map(|line| wrapped_rows(line, area.width.saturating_sub(2))).sum() };
    let most = (area.height / 3).max(3);
    if app.core.is_some() && losses.len() > 1 && rows(&losses) + 2 > most {
        // The last line is true of every core file.
        losses.pop();
    }
    let losses_height = (rows(&losses) + 2).clamp(3, most);
    // What watching costs, on top: on as many lines as it takes, up to three,
    // each a column in, where the other lines' text starts.
    let own = own_line(app);
    let own_height = wrapped_rows(&own, area.width.saturating_sub(1)).min(3);
    let arenas = arena_rows(app.view());
    // Only the walk tells a core file's blocks.
    let unwalked = app.core.is_some() && heap.last_walk.is_none();
    // A narrow terminal is most often a low one too. There the notes take
    // the rows that the arenas leave, rather than the other way round.
    let narrow = area.width < MIN_WIDTH_FOR_INSPECTOR;
    // What the walk found is numbers, whole at every width.
    let mut notes = wrapped(walk_line(app), area.width as usize);
    notes.extend(if app.core.is_some() { arena_notes() } else { column_notes() });
    if narrow {
        notes = notes.into_iter().flat_map(|line| wrapped(line, area.width as usize)).collect();
    }
    let [table_height, notes_height] = if narrow && !unwalked {
        let room = area.height.saturating_sub(own_height + losses_height + 1);
        [Constraint::Length((arenas.len() as u16 + 3).min(room)), Constraint::Min(0)]
    } else {
        [Constraint::Min(5), Constraint::Length((notes.len() as u16).max(9))]
    };
    let [own_area, table_area, losses_area, notes_area] = Layout::vertical([
        Constraint::Length(own_height),
        table_height,
        Constraint::Length(losses_height),
        notes_height,
    ])
    .areas(area);
    let own_area = Rect { x: own_area.x + 1, width: own_area.width.saturating_sub(1), ..own_area };
    f.render_widget(Paragraph::new(own).wrap(Wrap { trim: false }), own_area);
    let title = match app.core {
        Some(_) => " what the core file lacks ",
        None => " losses, and the layers they touched ",
    };
    f.render_widget(
        Paragraph::new(losses).wrap(Wrap { trim: false }).block(table_block(title.into(), area.width)),
        losses_area,
    );
    if unwalked {
        return draw_nothing(f, table_area, "stats", &[NOT_WALKED]);
    }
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
    let rows: Vec<ListRow> = arenas
        .iter()
        .map(|r| {
            let cells = vec![
                Line::from(format!("{}{}", r.name(), if r.partly_unknown { " *" } else { "" })),
                Line::from(size(r.usable)),
                Line::from(in_ram(r.resident)),
                Line::from(size(r.live)),
                Line::from(count_text(r.blocks, 8)),
                Line::from(size(r.free())),
                Line::from(in_ram(r.bloat())),
                Line::from(if r.standalone() { "-".into() } else { trim(r) }),
                Line::from(if r.standalone() { "-".into() } else { size(r.largest_free) }),
                Line::from(if r.standalone() { "-".into() } else { format!("{:.0}%", 100.0 * r.fragmentation()) }),
            ];
            ListRow { cells, style: Style::new() }
        })
        .collect();
    // The columns that say "?" of every arena go first.
    let [in_ram, bloat, trim] = if app.core.is_some() { [10, 11, 12] } else { [2, 3, 4] };
    let columns = vec![
        Column::new(0, "arena", 27, 25),
        Column::new(7, "usable", 9, 7),
        Column::new(in_ram, "in RAM", 9, 7),
        Column::new(1, "live", 9, 7),
        Column::new(6, "blocks", 8, 8),
        Column::new(9, "free", 9, 7),
        Column::new(bloat, "bloat", 9, 7),
        Column::new(trim, "trim", 9, 7),
        Column::new(8, "largest free", 13, 7),
        Column::new(5, "frag", 6, 4),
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
    draw_listing(f, table_area, app, Listing { title, list: None, columns, rows, selected: None });
    f.render_widget(Paragraph::new(notes), notes_area);
}

/// What the latest heap walk found.
fn walk_line(app: &App) -> Line<'static> {
    let heap = app.view().heap();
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
    Line::styled(walk, Style::new().fg(Color::White))
}

/// What the columns of the table mean.
fn column_notes() -> Vec<Line<'static>> {
    vec![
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
    ]
}

/// What watching costs the machine: memlive's own CPU and memory, and its
/// rewind buffer or recording, with the most it may take and where. Under
/// `memlive view`, the viewer's: the collectors' run in `memlive serve`.
fn own_line(app: &App) -> Line<'static> {
    let f = &app.footprint;
    let mut spans = vec![Span::styled(
        if app.served { "memlive view itself:" } else { "memlive itself:" },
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
    for gap in ledger.gaps() {
        let right = match gap.right_ns {
            Some(at) => format!("what happened there is known again from {} on", rel(at)),
            None => "what happened there is unknown until the next snapshot".to_string(),
        };
        lines.push(Line::from(vec![
            Span::styled(format!(" {} ", Gap::count_of(gap.events)), Style::new().fg(Color::Red).bold()),
            Span::raw("missing from the recording, which is damaged there"),
            Span::styled(format!("  ({} to {}; {right})", rel(gap.from_ns), rel(gap.until_ns)), dim()),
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
