//! The Events tab: the event log through its filter.

use mlv_core::heap::Omitted;
use mlv_core::units::format_size_short;
use mlv_core::{Body, Event, Gap};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};

use crate::app::App;
use crate::heapview::call_site_name;
use crate::ui::corefile::draw_nothing;
use crate::ui::findings::{draw_biography, draw_findings};
use crate::ui::header::exit_text;
use crate::ui::{MIN_WIDTH_FOR_INSPECTOR, addr_text, address_digits, dim, draw_lines, mapping_name, message};

/// Seconds from where the timeline begins, as the timeline counts them.
pub(super) fn rel_secs(app: &App, ts: u64) -> f64 {
    app.timeline.rel(ts)
}

/// How the lines of events write the memory they are about.
#[derive(Clone, Copy)]
pub(super) struct Places {
    /// Digits of an address.
    pub digits: usize,
    /// On a narrow terminal, a range goes without its end, which its size
    /// tells as well, and a file without its directories.
    pub narrow: bool,
}

impl Places {
    pub(super) fn at(self, addr: u64) -> String {
        addr_text(addr, self.digits)
    }

    fn range(self, start: u64, end: u64) -> String {
        if self.narrow { self.at(start) } else { format!("{}-{}", self.at(start), self.at(end)) }
    }
}

pub(super) fn event_line(app: &App, e: &Event, places: Places) -> Line<'static> {
    let t = Span::styled(format!("{:>9.3}s ", rel_secs(app, e.ts_ns)), dim());
    let (tag, color, text) = match &e.body {
        Body::Map { vma: v, .. } => (
            "map   ",
            Color::Green,
            format!(
                "{} {} {:>7} {}",
                places.range(v.start, v.end),
                v.perms,
                format_size_short(v.len()),
                mapping_name(v, places.narrow)
            ),
        ),
        Body::Unmap { start, len, .. } => {
            let range = places.range(*start, start.saturating_add(*len));
            ("unmap ", Color::Red, format!("{range}      {:>7}", format_size_short(*len)))
        }
        Body::ThreadStart { tid, name } => ("thread", Color::Cyan, format!("{tid} started ({name})")),
        Body::ThreadExit { tid } => ("thread", Color::Cyan, format!("{tid} exited")),
        Body::ThreadRename { tid, name } => ("thread", Color::Cyan, format!("{tid} renamed to {name}")),
        Body::Fork { child, name } => ("child ", Color::Cyan, format!("process {child} started ({name})")),
        Body::Exec { name } => ("exec  ", Color::White, format!("the process now runs {name}")),
        Body::Exit(_) => ("exit  ", Color::Red, exit_text(app).unwrap_or_default()),
        Body::Mark { label } => ("mark  ", Color::Yellow, label.to_string()),
        Body::Contents(c) => (
            "saved ",
            Color::Yellow,
            format!(
                "{}      {:>7} contents saved at {}: {} in RAM",
                places.range(c.start, c.end),
                format_size_short(c.end.saturating_sub(c.start)),
                c.label,
                format_size_short(c.copied())
            ),
        ),
        Body::Protect { start, len, perms, .. } => (
            "prot  ",
            Color::Magenta,
            format!("{} {perms} {:>7}", places.range(*start, start.saturating_add(*len)), format_size_short(*len)),
        ),
        Body::Remap { old_start, old_len, new_start, new_len, .. } => (
            "remap ",
            Color::Green,
            format!(
                "{}+{} -> {}+{}",
                places.at(*old_start),
                format_size_short(*old_len),
                places.at(*new_start),
                format_size_short(*new_len)
            ),
        ),
        Body::Discard { start, len, .. } => (
            "discrd",
            Color::Blue,
            format!(
                "{}      {:>7} pages dropped",
                places.range(*start, start.saturating_add(*len)),
                format_size_short(*len)
            ),
        ),
        Body::ThreadStack { tid, start, end, .. } => (
            "stack ",
            Color::Cyan,
            format!(
                "{} {:>12} for thread {tid}",
                places.range(*start, *end),
                format_size_short(end.saturating_sub(*start))
            ),
        ),
        // The kernel's expected second report of a first free is listed,
        // but not in the color of a loss.
        Body::Lost { loss, count } if !loss.noted() => ("lost  ", Color::DarkGray, loss.told(*count)),
        Body::Lost { loss, count } => ("LOST  ", Color::Red, loss.told(*count)),
        Body::Gap { until_ns, events } => (
            "LOST  ",
            Color::Red,
            format!(
                "{} missing until +{:.3}s: the recording is damaged here",
                Gap::count_of(*events),
                app.timeline.rel(*until_ns)
            ),
        ),
        Body::Warning { from, text } => ("warn  ", Color::Yellow, format!("{}: {text}", from.describe())),
        Body::Fault { from, text, .. } => ("FAILED", Color::Red, format!("{} stopped: {text}", from.describe())),
        Body::Collection { method } => ("method", Color::Yellow, format!("data now comes from: {method}")),
        Body::Usage(_)
        | Body::Counters(_)
        | Body::PageRuns { .. }
        | Body::Rss { .. }
        | Body::StackPointer { .. }
        | Body::VmaSync(_)
        | Body::Synced { .. }
        | Body::Alloc { .. }
        | Body::Free { .. }
        | Body::Realloc { .. }
        | Body::Stack { .. }
        | Body::StackNames { .. }
        | Body::TracerCost { .. }
        | Body::HeapWalk(_)
        | Body::PoolAlloc { .. }
        | Body::PoolFree { .. }
        | Body::Accesses(_)
        | Body::Sharing { .. } => ("", Color::Reset, String::new()),
        Body::HeapTraced { from_start: false } => {
            ("heap  ", Color::Yellow, "allocation tracing started (earlier blocks are unknown)".into())
        }
        Body::HeapTraced { from_start: true } => {
            ("heap  ", Color::Yellow, "allocation tracing started with the program".into())
        }
        Body::SmallBlocksLeftOut { min_size } => ("heap  ", Color::Yellow, Omitted::SmallerThan(*min_size).to_string()),
        Body::ExitScan(scan) => ("heap  ", Color::Yellow, scan.describe()),
    };
    // While tracing, a change found only by comparing with /proc is either
    // something events cannot see (a file name, the main stack growing) or
    // a missed event: mark it as such.
    let text = if e.src == mlv_core::Source::Reconcile && (app.view().is_traced() || app.view().calls_traced()) {
        format!("{text}  (from /proc)")
    } else {
        text
    };
    // A traced change of the address space says which code made it.
    let text = match e.body.call_stack() {
        Some(stack) => format!("{text}  ← {}", call_site_name(app.view(), stack)),
        None => text,
    };
    // Traced events know which thread made the change.
    let tid = if e.tid != 0 { format!("{:>7} ", e.tid) } else { "        ".to_string() };
    Line::from(vec![
        t,
        Span::styled(tid, dim()),
        Span::styled(format!("{tag} "), Style::new().fg(color)),
        Span::raw(text),
    ])
}

pub(super) fn draw_events(f: &mut Frame, area: Rect, app: &mut App) {
    let height = area.height.saturating_sub(2) as usize;
    app.grid.rows_visible = height.max(1) as u64;
    if app.findings.is_some() {
        draw_findings(f, area, app);
        return;
    }
    if app.biography.is_some() {
        draw_biography(f, area, app);
        return;
    }
    if app.core.is_some() {
        let why = [
            "A core file shows a single moment, so there are no events and no history.",
            "You can still press p to find pointers to the memory under the cursor, and R to find blocks that \
             nothing points to. This tab then shows what memlive found.",
        ];
        return draw_nothing(f, area, "events", &why);
    }
    let log = app.view().event_log();
    let shown = app.events_shown();
    let (own, all) = address_digits(app.view());
    let narrow = area.width < MIN_WIDTH_FOR_INSPECTOR;
    let places = Places { digits: if narrow { own } else { all }, narrow };
    // The first page is a full one.
    let scroll = app.events.scroll.min(shown.len().saturating_sub(height));
    let end = shown.len() - scroll;
    let start = end.saturating_sub(height);
    let mut lines: Vec<Line> = shown[start..end].iter().map(|e| event_line(app, e, places)).collect();
    let follow = if scroll == 0 { "following" } else { "scrolled (End: follow again)" };
    let source = if app.view().is_traced() {
        "traced with eBPF: shows every change, and which thread and code made it"
    } else if app.view().calls_traced() {
        "the program's own calls come from the agent, those of the C library from /proc"
    } else {
        "read from /proc: very short changes can be missed"
    };
    let title = if app.events.filter.is_empty() {
        format!(" events · {} · {follow} · {source} · f: filter ", log.len())
    } else {
        // The log keeps no allocator calls: the recording has them, and B reads
        // them for a range.
        let range = app.events.filter.range_with(app.cursor_cell());
        let hint = if range.is_some() { " · B: full history, with allocations" } else { "" };
        format!(
            " events · {} of {} · {} · {follow}{hint} · f: filter · Esc: clear ",
            shown.len(),
            log.len(),
            filter_label(app)
        )
    };
    if shown.is_empty() && !app.events.filter.is_empty() {
        lines.extend(message(area, "No event matches the filter."));
        lines.extend(message(
            area,
            "This list only holds changes to mappings and threads. Press B to see the allocations in a range too.",
        ));
    }
    draw_lines(f, area, title, lines);
    // So that the next key goes on from what is shown.
    app.events.scroll = scroll;
}

/// The Events tab's filter in words, with the range it stands for.
pub(super) fn filter_label(app: &App) -> String {
    let f = &app.events.filter;
    match f.range_with(app.cursor_cell()) {
        Some((s, e)) if f.range == crate::eventfilter::Range::Cell => {
            let rest = f.text.split_whitespace().filter(|w| !matches!(*w, "cell" | "here")).collect::<Vec<_>>();
            let rest = if rest.is_empty() { String::new() } else { format!(" {}", rest.join(" ")) };
            format!("cell {s:#x}+{}{rest}", format_size_short(e - s))
        }
        _ => f.text.clone(),
    }
}
