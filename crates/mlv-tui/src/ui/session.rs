//! What Help says of the session besides how its data is collected: what is
//! wrong, what the program's calls of malloc came to, and what memlive itself
//! costs.

use std::sync::atomic::Ordering;

use mlv_core::Gap;
use mlv_core::heap::Omitted;
use mlv_core::ledger::{Heal, LayerState};
use mlv_core::units::{counted, format_size_short};
use ratatui::style::{Color, Style};
use ratatui::text::Line;

use crate::app::App;
use crate::heapview::{is_traced, sees_calls, settled_error_count};
use crate::ui::corefile::parts;

/// How many places where a recording is damaged are listed one by one.
const LISTED_GAPS: usize = 8;

/// Makes a line of Help from a name and what there is to say. Without a name, it
/// belongs to the line above.
type Field<'a> = &'a dyn Fn(&str, String) -> Line<'static>;

/// The session's lines. `collected` are those that say how its data is
/// collected. What is wrong comes before them: the header's ⚠ leads here.
pub(super) fn lines(app: &App, field: Field, collected: Vec<Line<'static>>) -> Vec<Line<'static>> {
    let mut lines = what_is_wrong(app, field);
    lines.extend(collected);
    if let Some(calls) = calls(app) {
        lines.push(field("malloc calls", calls));
    }
    lines.push(field("heap walk", walk(app)));
    let (name, cost) = own_cost(app);
    lines.push(field(name, cost));
    if let Some((name, kept)) = kept(app) {
        lines.push(field(name, kept));
    }
    lines
}

/// The messages, the layers of the model that a loss or a failure touched, and
/// the losses.
fn what_is_wrong(app: &App, field: Field) -> Vec<Line<'static>> {
    let ledger = app.session_ledger();
    let rel = |ts: u64| format!("+{:.1}s", app.timeline.rel(ts));
    let (red, yellow) = (Style::new().fg(Color::Red), Style::new().fg(Color::Yellow));
    let mut messages: Vec<(String, Style)> = Vec::new();
    for n in ledger.notes() {
        let times = if n.count > 1 { format!(" (×{}, last at {})", n.count, rel(n.last_ns)) } else { String::new() };
        let what = format!("{} {}: {}{times}", rel(n.first_ns), n.kind.source(), n.text);
        messages.push((what, Style::new()));
    }
    let (more, last) = ledger.more();
    if more > 0 {
        messages.push((format!("and {more} more (the last one at {})", rel(last)), Style::new()));
    }

    let mut affected: Vec<(String, Style)> = Vec::new();
    if let Some(gap) = ledger.in_gap() {
        affected.push((format!("INCOMPLETE since {}: events are missing", rel(gap.from_ns)), red));
    }
    for (layer, st) in ledger.layers() {
        let state = state_of(st, &rel, || ledger.lost_since(layer).to_string());
        affected.push((format!("{}: {state}", layer.name()), if st.is_marked() { red } else { Style::new() }));
    }

    let mut losses: Vec<(String, Style)> = Vec::new();
    for (loss, t) in ledger.losses() {
        let when = match t.first_ns == t.last_ns {
            true => format!("at {}", rel(t.first_ns)),
            false => format!("{} to {}, {}", rel(t.first_ns), rel(t.last_ns), counted(t.reports, "report")),
        };
        // One that belongs to a layer makes the layer wrong.
        let style = if loss.layer().is_some() { red } else { yellow };
        losses.push((format!("{} ({when})", loss.told(t.count)), style));
    }
    let (listed, rest) = ledger.gaps().split_at(ledger.gaps().len().min(LISTED_GAPS));
    for gap in listed {
        let again = match gap.right_ns {
            Some(at) => format!("memlive knows the state again from {} on", rel(at)),
            None => "memlive does not know the state until the next snapshot".to_string(),
        };
        let missing = Gap::count_of(gap.events);
        let when = format!("{} to {}; {again}", rel(gap.from_ns), rel(gap.until_ns));
        losses.push((format!("{missing} missing, because the recording is damaged there ({when})"), red));
    }
    if let Some(last) = rest.last() {
        let events = Gap::count_of(rest.iter().fold(0, |n, gap| n.saturating_add(gap.events)));
        let places = counted(rest.len() as u64, "more place");
        losses.push((format!("{events} missing in {places}, the last one at {}", rel(last.from_ns)), red));
    }

    let none = || vec![("none".to_string(), Style::new())];
    let messages = if messages.is_empty() { none() } else { messages };
    let losses = if losses.is_empty() { none() } else { losses };
    let mut lines = Vec::new();
    for (name, all) in [("messages", messages), ("affected", affected), ("losses", losses)] {
        for (i, (what, style)) in all.into_iter().enumerate() {
            let mut line = field(if i == 0 { name } else { "" }, what);
            if let Some(what) = line.spans.last_mut() {
                what.style = what.style.patch(style);
            }
            lines.push(line);
        }
    }
    lines
}

/// Whether a layer of the model is right, and what became of what it lost.
fn state_of(st: &LayerState, rel: &dyn Fn(u64) -> String, lost: impl Fn() -> String) -> String {
    match (st.stopped, st.degraded_since, st.healed) {
        (Some((at, by)), _, _) => format!("stopped at {} ({} failed)", rel(at), by.describe()),
        (None, Some(since), _) => format!("DEGRADED since {}, {} lost", rel(since), lost()),
        (None, None, Some((at, how))) => {
            let how = match how {
                Heal::Synced => "a comparison with /proc",
                Heal::Walked => "a complete heap walk",
            };
            format!("recovered at {} through {how}", rel(at))
        }
        (None, None, None) => "complete".to_string(),
    }
}

/// How often the program called malloc and free until the moment shown, and what
/// was wrong with the calls; `None` if memlive has seen none.
fn calls(app: &App) -> Option<String> {
    let heap = app.view().heap();
    if !sees_calls(app.view()) {
        return None;
    }
    let mut calls = vec![counted(heap.total().allocs, "allocation"), counted(heap.total().frees, "free")];
    // Traced from the start, a free of an unknown block is a wrong one. Attached,
    // the block can be from before tracing, or its allocation was lost.
    calls.push(if heap.checks_frees() || heap.error_count() > 0 {
        format!("{} (E)", counted(settled_error_count(heap, app.errors_now()), "bad free"))
    } else {
        match heap.frees_of_unknown {
            1 => "1 free of an unknown block".to_string(),
            n => format!("{n} frees of unknown blocks"),
        }
    });
    calls.push(counted(heap.inferred_frees, "missed free"));
    let until = match app.following() {
        true => String::new(),
        false => format!(" until +{:.1}s", app.timeline.rel(app.view().last_ts_ns())),
    };
    Some(format!("{}{until}", calls.join(" · ")))
}

/// What the latest heap walk found, or what it means that there was none.
pub(super) fn walk(app: &App) -> String {
    let heap = app.view().heap();
    let Some(w) = heap.last_walk else {
        if let Some(Omitted::AllBut(_)) = heap.omitted() {
            return "none. The recording leaves blocks out, so it has no heap walks".into();
        }
        return match (heap.traced_from_start(), is_traced(app.view())) {
            (true, _) => "none. None is needed, because memlive traced the program from its start".into(),
            (false, true) => "none yet, so memlive does not know the blocks from before tracing started".into(),
            (false, false) => "none yet".into(),
        };
    };
    if app.core.is_some() {
        let unread = match w.skipped {
            0 => String::new(),
            n => format!("; memlive could not read {} (see the messages)", parts(n)),
        };
        return format!("malloc's records list {}, {} of them in use{unread}", counted(w.chunks, "chunk"), w.in_use);
    }
    let blocks = |n: u64| counted(n, "block");
    let mut found = format!(
        "at +{:.1}s: {}, {} from before tracing, {} already free. The program was stopped for {:.1} ms",
        app.timeline.rel(w.ts_ns),
        counted(w.chunks, "chunk"),
        blocks(w.found),
        blocks(w.stale),
        w.stopped_ns as f64 / 1e6,
    );
    if w.retries > 0 {
        found.push_str(&format!(", and memlive tried {} more times", w.retries));
    }
    if w.skipped > 0 {
        let left_out = counted(w.skipped.into(), "part");
        found.push_str(&format!(". The walk left out {left_out} of the heap (see the messages)"));
    }
    if w.unguarded > 0 {
        found.push_str(&format!(
            ". memlive does not know the state of {}, because the program freed too many blocks during the walk",
            blocks(w.unguarded)
        ));
    }
    found
}

/// What watching costs the machine: memlive's own CPU time and memory. Under
/// `memlive view`, the viewer's.
pub(super) fn own_cost(app: &App) -> (&'static str, String) {
    let f = &app.footprint;
    let cost = match (f.cpu_text(), f.rss_text()) {
        (Some(cpu), Some(rss)) => format!("CPU {cpu} of a core · RSS {rss}"),
        _ => "CPU time and memory are measured once a second".into(),
    };
    match app.served {
        true => ("memlive view", format!("{cost} · without the cost of memlive serve, which collects the data")),
        false => ("memlive itself", cost),
    }
}

/// The rewind buffer or the recording: how large it is, how large it may get, and
/// where it is.
fn kept(app: &App) -> Option<(&'static str, String)> {
    let Some(r) = &app.recording else {
        let none = !app.replay && app.core.is_none();
        return none.then(|| ("rewind buffer", "none, so memlive cannot go back in time (--no-dvr)".to_string()));
    };
    let bytes = format_size_short(r.stats.bytes.load(Ordering::Relaxed));
    let place = if r.in_ram { "in RAM" } else { "on disk" };
    Some(match r.limit {
        Some(limit) => {
            let dir = r.path.parent().map(|dir| dir.display().to_string()).unwrap_or_default();
            let most = format!("{} ({})", format_size_short(limit.bytes), limit.by.describe());
            ("rewind buffer", format!("{bytes} of at most {most}, {place} ({dir})"))
        }
        None => ("recording", format!("{bytes}, {place} ({})", r.path.display())),
    })
}
