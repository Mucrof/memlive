//! The Stats tab: the heap per arena, and what collection lost, with the
//! layers the losses touched.

use mlv_core::Gap;
use mlv_core::units::{counted, format_size_short};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Wrap};

use crate::app::App;
use crate::heapview::{arena_rows, settled_error_count};
use crate::ui::corefile::{NEVER_HELD, NOT_WALKED, arena_notes, draw_nothing, parts};
use crate::ui::fit::{flowed, indented};
use crate::ui::table::{Column, ListRow, Listing, draw_listing};
use crate::ui::{MIN_WIDTH_FOR_INSPECTOR, count_text, dim, table_block};

/// Per arena: how much is live, free, resident, and how fragmented the
/// free memory is. Answers "why does RSS not drop after free": free memory that
/// stays resident is bloat.
pub(super) fn draw_stats(f: &mut Frame, area: Rect, app: &mut App) {
    let heap = app.view().heap();
    // What collection lost, at the moment shown.
    let mut losses = loss_lines(app);
    let flowing = |lines: Vec<Line<'static>>| -> Vec<Line<'static>> {
        lines.into_iter().flat_map(|line| flowed(line, area.width.saturating_sub(2).into(), 1)).collect()
    };
    let rows = |lines: &[Line<'static>]| flowing(lines.to_vec()).len() as u16;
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
    // Neither calls nor a walk told of any block: what the arenas hold is not
    // known, and must not read as nothing.
    let untraced = app.core.is_none() && !app.knows_blocks();
    // A narrow terminal is most often a low one too. There the notes take
    // the rows that the arenas leave, rather than the other way round.
    let narrow = area.width < MIN_WIDTH_FOR_INSPECTOR;
    // What the walk found is numbers, whole at every width.
    let mut notes = vec![if untraced { untraced_line(app) } else { walk_line(app) }];
    let chunks = arenas.iter().all(|r| r.chunks);
    let starred = !untraced && arenas.iter().any(|r| r.partly_unknown);
    notes.extend(if app.core.is_some() { arena_notes() } else { column_notes(chunks, starred) });
    let notes = indented(notes, area.width);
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
        Some(_) => " what is missing from the core file ",
        None => " lost events, and what they affect ",
    };
    f.render_widget(Paragraph::new(flowing(losses)).block(table_block(title.into(), area.width)), losses_area);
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
            let blocks = [
                size(r.used.live),
                r.overhead().map_or("?".into(), size),
                count_text(r.used.blocks, 8),
                size(r.used.free),
                in_ram(r.bloat()),
                if r.standalone() { "-".into() } else { trim(r) },
                if r.standalone() { "-".into() } else { size(r.used.largest_free) },
                if r.standalone() { "-".into() } else { format!("{:.0}%", 100.0 * r.fragmentation()) },
            ];
            let arena = [
                format!("{}{}", r.name(), if r.partly_unknown && !untraced { " *" } else { "" }),
                size(r.used.usable),
                in_ram(r.used.resident),
            ];
            let blocks = blocks.map(|text| if untraced { "?".to_string() } else { text });
            ListRow { cells: arena.into_iter().chain(blocks).map(Line::from).collect(), style: Style::new() }
        })
        .collect();
    // The columns that say "?" of every arena go first.
    let [in_ram, bloat, trim] = if app.core.is_some() { [11, 12, 13] } else { [2, 3, 4] };
    // All of them fit 120 columns.
    let columns = vec![
        Column::new(0, "arena", 25, 25),
        Column::new(7, "usable", 8, 7),
        Column::new(in_ram, "in RAM", 8, 7),
        Column::new(1, "live", 8, 7),
        Column::new(10, "overhead", 9, 7),
        Column::new(6, "blocks", 8, 8),
        Column::new(9, "free", 8, 7),
        Column::new(bloat, "bloat", 8, 7),
        Column::new(trim, "trim", 8, 7),
        Column::new(8, "largest free", 13, 7),
        Column::new(5, "frag", 5, 4),
    ];
    let t = heap.total();
    // Traced from the start, a free of an unknown block is a wrong one;
    // attached, one of a block from before tracing, or of one whose
    // allocation was lost (as root, eBPF can lose what it kept of a block,
    // which the ledger counts as a loss).
    let unknown = if heap.checks_frees() || heap.error_count() > 0 {
        match settled_error_count(heap, app.errors_now()) {
            1 => "1 bad free (E)".to_string(),
            n => format!("{n} bad frees (E)"),
        }
    } else {
        match heap.frees_of_unknown {
            1 => "1 free of an unknown block".to_string(),
            n => format!("{n} frees of unknown blocks"),
        }
    };
    let title = match app.core {
        _ if untraced => " stats · memlive does not know the program's blocks ".to_string(),
        Some(_) => format!(" stats · {} live in {} ", size(t.live_bytes), counted(t.live_count, "block")),
        None => format!(
            " stats · {} live in {} · {}, {} · {unknown} · {} ",
            size(t.live_bytes),
            counted(t.live_count, "block"),
            counted(t.allocs, "allocation"),
            counted(t.frees, "free"),
            counted(heap.inferred_frees, "missed free")
        ),
    };
    draw_listing(f, table_area, app, Listing { title, list: None, columns, rows, selected: None });
    f.render_widget(Paragraph::new(notes), notes_area);
}

/// What the `?` of the columns about blocks stand for.
fn untraced_line(app: &App) -> Line<'static> {
    let why = " ? is not known: memlive is not tracing allocations in this session, and the Help tab says why";
    let can_walk = app.walker.is_some() && app.following();
    let walk = if can_walk { ". W: walk the heap to find its blocks" } else { "" };
    Line::styled(format!("{why}{walk}"), Style::new().fg(Color::White))
}

/// What the latest heap walk found.
fn walk_line(app: &App) -> Line<'static> {
    let heap = app.view().heap();
    let blocks = |n: u64| counted(n, "block");
    let walk = match heap.last_walk {
        Some(w) if app.core.is_some() => format!(
            " malloc's records list {} chunks, {} of them in use{}",
            w.chunks,
            w.in_use,
            if w.skipped > 0 {
                format!("; memlive could not read {} (see Help)", parts(w.skipped))
            } else {
                String::new()
            },
        ),
        Some(w) => format!(
            " heap walk at +{:.1}s: {} chunks, {} from before tracing, {} already free, program stopped for {:.1} \
             ms{}{}{} (W: walk again, A: walk the whole heap)",
            app.timeline.rel(w.ts_ns),
            w.chunks,
            blocks(w.found),
            blocks(w.stale),
            w.stopped_ns as f64 / 1e6,
            if w.retries > 0 { format!(", {} retries", w.retries) } else { String::new() },
            if w.skipped > 0 { format!(", {} parts left out", w.skipped) } else { String::new() },
            if w.unguarded > 0 {
                format!(
                    ", {} still unknown because the program freed too many blocks during the walk",
                    blocks(w.unguarded)
                )
            } else {
                String::new()
            },
        ),
        None if heap.all_known() => {
            " No heap walk is needed: memlive traced the program from its start (W: walk the heap anyway)".into()
        }
        None => " No heap walk yet: memlive doesn't know the blocks from before tracing started (W: walk the heap to \
                 find them)"
            .into(),
    };
    Line::styled(walk, Style::new().fg(Color::White))
}

/// What the columns of the table mean. With `chunks`, what malloc takes for a
/// block is known; with `starred`, an arena has a star.
fn column_notes(chunks: bool, starred: bool) -> Vec<Line<'static>> {
    let overhead = if chunks {
        " overhead: what malloc needs besides the blocks: a header for each one, padding, and its own records · \
         free: the rest"
    } else {
        " overhead: not known, because the program does not use glibc's malloc · free: usable minus live, so it \
         includes the overhead"
    };
    let mut notes = vec![
        Line::styled(
            " usable: memory that the program can use · in RAM: how much of it is in RAM · live: blocks in use",
            dim(),
        ),
        Line::styled(overhead, dim()),
        Line::styled(" bloat: free memory that is still in RAM", dim()),
        Line::styled(
            " trim: how much of the bloat malloc_trim(0) would have given back at the latest heap walk",
            dim(),
        ),
        Line::styled(
            " largest free: the longest stretch without a live block · frag: how much of the free memory is outside \
             that stretch (0% = all free memory is in one piece)",
            dim(),
        ),
    ];
    if starred {
        notes.push(Line::styled(
            " * This arena existed before tracing started. memlive does not count blocks from before that, so live \
             is too low and free is too high.",
            dim(),
        ));
    }
    notes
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
        _ => spans.push(Span::styled(" CPU and memory are measured once a second", dim())),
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
        spans.push(Span::styled(" · without the cost of memlive serve, which collects the data", dim()));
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
        let told = loss.told(t.count);
        let (count, what) = told.split_once(' ').unwrap_or((&told, ""));
        lines.push(Line::from(vec![
            Span::styled(format!(" {count} "), style.bold()),
            Span::raw(what.to_string()),
            Span::styled(format!("  ({when})"), dim()),
        ]));
    }
    for gap in ledger.gaps() {
        let right = match gap.right_ns {
            Some(at) => format!("memlive knows the state again from {} on", rel(at)),
            None => "memlive does not know the state until the next snapshot".to_string(),
        };
        lines.push(Line::from(vec![
            Span::styled(format!(" {} ", Gap::count_of(gap.events)), Style::new().fg(Color::Red).bold()),
            Span::raw("missing, because the recording is damaged there"),
            Span::styled(format!("  ({} to {}; {right})", rel(gap.from_ns), rel(gap.until_ns)), dim()),
        ]));
    }
    for (layer, st) in ledger.layers() {
        let state = match (st.stopped, st.degraded_since, st.healed) {
            (Some((at, by)), _, _) => format!("stopped at {}: {} failed", rel(at), by.describe()),
            (None, Some(since), _) => {
                format!("DEGRADED since {}, {} lost", rel(since), ledger.lost_since(layer))
            }
            (None, None, Some((at, how))) => format!(
                "recovered at {} through {}",
                rel(at),
                match how {
                    mlv_core::ledger::Heal::Synced => "a comparison with /proc",
                    mlv_core::ledger::Heal::Walked => "a complete heap walk",
                }
            ),
            (None, None, None) => "complete".to_string(),
        };
        let style = if st.is_marked() { Style::new().fg(Color::Red) } else { dim() };
        lines.push(Line::styled(format!(" {}: {state}", layer.name()), style));
    }
    if lines.is_empty() {
        lines.push(Line::styled(" No events were lost so far.", dim()));
    }
    lines
}
