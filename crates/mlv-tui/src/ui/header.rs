//! The header: the program and how memlive came to it, the state of
//! time, the layers a loss or a failure marked, the cost of tracing, and
//! the messages not read yet.

use mlv_core::Gap;
use mlv_core::units::{counted, format_size, format_size_short};
use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use crate::app::{App, stop_name};
use crate::heapview::{is_traced, sees_calls};
use crate::history::Mode;
use crate::spots::Spot;
use crate::ui::fit::{Part, drop_to_fit, numbers_whole};
use crate::ui::help::MESSAGES;
use crate::ui::{dim, format_count, time_state};

pub(super) fn exit_text(app: &App) -> Option<String> {
    app.view().exited().map(|exit| app.describe_end(&exit))
}

pub(super) fn draw_header(f: &mut Frame, area: Rect, app: &App) {
    let [line1, line2] = Layout::vertical([Constraint::Length(1), Constraint::Length(1)]).areas(area);
    let t = &app.target;
    let what = if t.cmdline.is_empty() { t.name.clone() } else { t.cmdline.clone() };
    let mode = match t.parent {
        _ if app.core.is_some() => "core file".into(),
        Some(parent) => format!("child of {parent}"),
        None if t.launched => "run".into(),
        None => "attach".into(),
    };
    // Each part has its rank, as in the second line: a narrow terminal leaves
    // out the highest first.
    let mut left: Vec<Part> = vec![(0, vec![" memlive".bold()])];
    // A recording that lost its beginning says neither of these two.
    let known = t.pid != 0;
    if known {
        left.push((2, vec![Span::styled(format!(" · pid {}", t.pid), dim())]));
    }
    if known || app.core.is_some() {
        left.push((1, vec![Span::styled(format!(" · {mode}"), dim())]));
    }
    let at_command = left.len();
    left.push((0, vec![Span::styled(" · ", dim()), Span::raw(what)]));
    // The program it runs now, if it executed another since it started.
    if let Some((_, name)) = app.view().execs().last() {
        left.push((0, vec![Span::styled("  ⇒ ", dim()), Span::raw(name.to_string()).bold()]));
    }
    let ended = app.core.as_ref().map(|c| match &c.signal {
        Some(signal) => Span::styled(format!("■ {signal} "), Style::new().fg(Color::Red).bold()),
        None => Span::styled("■ NO SIGNAL ", Style::new().fg(Color::DarkGray).bold()),
    });
    // How the program ended, where the view stands at its end. While another
    // process runs on, a view of the past says how far behind that it is.
    let exit = exit_text(app).filter(|_| app.following() || !app.is_live());
    let in_time = || Span::styled(format!("{} ", time_state(app)), Style::new().fg(Color::Yellow).bold());
    let state = match (&app.mode, &exit) {
        _ if ended.is_some() => ended.unwrap_or_default(),
        (_, Some(text)) => Span::styled(format!("■ {text} "), Style::new().fg(Color::Red).bold()),
        (Mode::Live, None) if app.stream_ended => {
            Span::styled("■ NO MORE DATA ", Style::new().fg(Color::DarkGray).bold())
        }
        (Mode::Live, None) => match app.late() {
            Some(seconds) => Span::styled(format!("● LIVE, {seconds}s late "), Style::new().fg(Color::Yellow).bold()),
            None => Span::styled("● LIVE ", Style::new().fg(Color::Green).bold()),
        },
        (Mode::Frozen(_), None) => Span::styled("❚❚ PAUSED ", Style::new().fg(Color::Yellow).bold()),
        (Mode::History { .. }, None) => in_time(),
    };
    // Once the user quit, until the collectors have stopped and the
    // recording is closed.
    let state =
        if app.stopping { Span::styled("◌ stopping… ", Style::new().fg(Color::Yellow).bold()) } else { state };
    // The cell's size, with the name of the stop it is ("page"), whether
    // the overview chose it, and where zooming in lands unless on the
    // cell's first data (`z`).
    let (b, fits, landing) = match app.ram_view.as_ref().filter(|view| view.cell_bytes() > 0) {
        Some(view) => (view.cell_bytes(), view.fits(), None),
        None => (app.grid.bytes_per_cell, app.grid.shows_all(), app.grid.landing.note()),
    };
    let notes: Vec<&str> = stop_name(b).into_iter().chain(fits.then_some("fit")).chain(landing).collect();
    let notes = if notes.is_empty() { String::new() } else { format!(" ({})", notes.join(", ")) };
    let zoom = format!("cell {}{notes} ", format_size(b));
    let mut right = Line::from(vec![Span::raw("  "), state, Span::styled(zoom, dim())]);
    let columns = |parts: &[Part]| parts.iter().flat_map(|(_, spans)| spans).map(Span::width).sum::<usize>();
    // At the end of a recording, that it is one too, where there is room.
    if app.replay && exit.is_some() {
        let replay = in_time();
        if columns(&left) + right.width() + replay.width() <= line1.width as usize {
            right.spans.insert(1, replay);
        }
    }
    let right_width = (right.width() as u16).min(line1.width);
    let [left_area, right_area] =
        Layout::horizontal([Constraint::Min(0), Constraint::Length(right_width)]).areas(line1);
    let room = left_area.width as usize;
    if columns(&left) > room {
        // The directories of the program could take all the columns there are
        // for it.
        let command = &mut left[at_command].1[1].content;
        let program = command.split(' ').next().unwrap_or_default();
        // A core file keeps 80 bytes of the command. A path that fills them
        // has lost the program's name, which the file holds apart as well.
        let cut = app.core.is_some() && program.len() == command.len() && program.len() >= 79;
        if cut && !t.name.is_empty() {
            *command = t.name.clone().into();
        } else if let Some(slash) = program.rfind('/').filter(|slash| slash + 1 < program.len()) {
            *command = command[slash + 1..].to_string().into();
        }
        // The name takes the place of other parts. What follows it may end at
        // the edge.
        let named = Span::raw(command.split(' ').next().unwrap_or_default()).width();
        let after = columns(&left[at_command..]) - Span::raw(" · ").width() - named;
        drop_to_fit(&mut left, room + after, columns);
    }
    let left = Line::from(left.into_iter().flat_map(|(_, spans)| spans).collect::<Vec<_>>());
    f.render_widget(Paragraph::new(numbers_whole(left, room)), left_area);
    f.render_widget(Paragraph::new(right).alignment(Alignment::Right), right_area);

    let (left, right) = second_line(app, line2.width);
    let right_width = (right.width() as u16).min(line2.width);
    let [left_area, right_area] =
        Layout::horizontal([Constraint::Min(0), Constraint::Length(right_width)]).areas(line2);
    f.render_widget(Paragraph::new(left), left_area);
    f.render_widget(Paragraph::new(right).alignment(Alignment::Right), right_area);
    // It comes first.
    let badge = unread_badge(app).iter().map(Span::width).sum::<usize>();
    app.note(Rect { width: badge as u16, ..left_area }.intersection(left_area), Spot::InHelp(MESSAGES));
}

/// The header's second line, in order of importance: what is wrong (the
/// messages not read, the layers a loss or a failure marked), the heap, the
/// cost of tracing and the drift, then the process's memory, and on the
/// right memlive's own footprint. Parts are left out, least useful first,
/// until the line fits `width`. How memlive collects, which does not change
/// from frame to frame, is in Help. Returns the line's left part and its
/// right one.
fn second_line(app: &App, width: u16) -> (Line<'static>, Line<'static>) {
    let c = app.view().counters();
    let sz = |b: u64| format_size_short(b);
    // (rank, spans): rank 0 is never left out, and a higher rank goes
    // first. The parts are shown in the order they are pushed.
    let mut parts: Vec<(u8, Vec<Span<'static>>)> = Vec::new();
    let mut part = |rank: u8, spans: Vec<Span<'static>>| parts.push((rank, spans));
    // A loss makes its layer possibly wrong until it heals, and a collector
    // that failed stops the layers only it fed: say so where it is seen,
    // layer by layer.
    part(0, unread_badge(app));
    part(0, marked_layers(app));
    // Nothing that follows is so any more.
    if app.end_shown().is_some() {
        part(0, vec![Span::raw("  at the end:")]);
    }
    // While allocations are traced: the live heap, the calls a second, and
    // what tracing them costs the program. After a heap walk alone, the heap
    // as it was then.
    if is_traced(app.view()) {
        let heap = app.view().heap();
        let t = heap.total();
        let walk = heap.last_walk.filter(|_| app.core.is_none() && !sees_calls(app.view()));
        let then = walk.map_or(String::new(), |walk| format!(" at +{:.1}s", app.timeline.rel(walk.ts_ns)));
        part(
            1,
            vec![
                Span::styled("  heap ", dim()),
                Span::raw(sz(t.live_bytes)),
                Span::styled(format!(" in {}{then}", counted(t.live_count, "block")), dim()),
            ],
        );
        if app.following() && app.heap_rate > 0.0 {
            let rate = format_count(app.heap_rate);
            let calls = if rate == "1" { "call" } else { "calls" };
            part(6, vec![Span::styled(format!(" · {rate} {calls}/s"), dim())]);
        }
        part(2, vec![Span::styled(cost_text(app), dim())]);
    }
    // While tracing, bytes that comparing with /proc found wrong.
    if app.view().is_traced() && app.view().syncs() > 0 {
        let drift = app.view().drift_bytes();
        let style = if drift == 0 { dim() } else { Style::new().fg(Color::Yellow) };
        part(3, vec![Span::styled(format!("  drift {}", sz(drift)), style)]);
    }
    // A core file says nothing of memory in RAM, but holds part of it.
    if let Some(core) = &app.core {
        let held = core.mappings.iter().map(|m| m.held).sum();
        part(4, vec![Span::styled("  in the core file ", dim()), Span::raw(sz(held))]);
    } else {
        part(4, vec![Span::styled("  RSS ", dim()), Span::raw(sz(c.rss))]);
        part(
            12,
            vec![Span::styled(
                format!(" (anon {} file {} shmem {})", sz(c.rss_anon), sz(c.rss_file), sz(c.rss_shmem)),
                dim(),
            )],
        );
        part(10, vec![Span::styled("  peak ", dim()), Span::raw(sz(c.rss_peak))]);
        part(11, vec![Span::styled("  swap ", dim()), Span::raw(sz(c.swap))]);
    }
    // A core file that can leave mappings out does not tell how much there was.
    let size = if app.mapped() == "listed" { "  listed " } else { "  VSZ " };
    part(9, vec![Span::styled(size, dim()), Span::raw(sz(app.view().mapped_bytes()))]);
    part(8, vec![Span::styled("  mappings ", dim()), Span::raw(app.view().vma_count().to_string())]);
    part(7, vec![Span::styled("  threads ", dim()), Span::raw(app.view().threads().len().to_string())]);
    // Child processes, once there are any: all those started so far, since
    // an exit is seen only by a child's own session.
    let children = app.view().children().count();
    if children > 0 {
        part(13, vec![Span::styled(format!("  child processes {children}"), dim())]);
    }
    part(14, vec![Span::styled(format!("  color: {}", app.color_mode.label()), dim())]);
    // memlive's own footprint goes on the right, after the process's RSS in
    // importance: what watching costs the machine.
    let own = footprint(app);
    if !own.is_empty() {
        part(OWN_RANK, own);
    }
    drop_to_fit(&mut parts, width as usize, |parts| {
        // At least two spaces between the left part and the right one.
        let gap = if parts.iter().any(|(r, _)| *r == OWN_RANK) { 2 } else { 0 };
        gap + parts.iter().flat_map(|(_, spans)| spans).map(|s| s.width()).sum::<usize>()
    });
    let right = parts.iter().position(|(r, _)| *r == OWN_RANK).map(|i| parts.remove(i).1).unwrap_or_default();
    let mut spans: Vec<Span<'static>> = parts.into_iter().flat_map(|(_, s)| s).collect();
    // One space before the first part, where the others have two.
    if let Some(first) = spans.first_mut()
        && let Some(rest) = first.content.strip_prefix("  ")
    {
        first.content = format!(" {rest}").into();
    }
    (Line::from(spans), Line::from(right))
}

/// The rank of memlive's own footprint on the second line (see
/// [`second_line`]): after the process's RSS, before its rate of calls.
const OWN_RANK: u8 = 5;

/// "memlive CPU 1.2% · RSS 52.1M": the CPU all of memlive's threads take,
/// as a share of one core, and its resident memory; the viewer's when the
/// collectors run in `memlive serve`. Nothing until measured.
fn footprint(app: &App) -> Vec<Span<'static>> {
    let f = &app.footprint;
    let (Some(cpu), Some(rss)) = (f.cpu_text(), f.rss_text()) else { return Vec::new() };
    let who = if app.served { "viewer" } else { "memlive" };
    vec![
        Span::styled(format!("{who} CPU "), dim()),
        Span::raw(cpu),
        Span::styled(" · RSS ", dim()),
        Span::raw(rss),
        Span::raw(" "),
    ]
}

/// "⚠ N": the session's messages not read yet, which Help has in its first part.
fn unread_badge(app: &App) -> Vec<Span<'static>> {
    match app.unread() {
        0 => Vec::new(),
        n => vec![Span::styled(format!(" ⚠ {n} "), Style::new().fg(Color::Black).bg(Color::Yellow).bold())],
    }
}

/// The header's badges for the layers of the model shown that a loss made
/// possibly wrong ("DEGRADED heap: 1204 records lost · W heals"), for
/// those a collector's failure stopped, or the collector when it stopped
/// none ("FAILED heap (the agent) · the heap walker"), and for all of it while
/// the replay does not know what events missing from the recording did
/// ("INCOMPLETE: 4096 events missing"). Empty when all is whole.
fn marked_layers(app: &App) -> Vec<Span<'static>> {
    let ledger = app.view().ledger();
    let badge = Style::new().fg(Color::Black).bg(Color::Red).bold();
    let mut degraded = Vec::new();
    let mut failed = Vec::new();
    for (layer, st) in ledger.marked() {
        if let Some((_, by)) = st.stopped {
            failed.push(format!("{} ({})", layer.name(), by.describe()));
        } else if st.degraded_since.is_some() {
            let heals = match layer {
                mlv_core::Layer::Heap if app.walker.is_some() && app.following() => " · W: repair",
                _ => "",
            };
            degraded.push(format!("{}: {} lost{heals}", layer.name(), ledger.lost_since(layer)));
        }
    }
    // A collector that failed with no layer of its own to stop (the heap
    // walker, or polling while eBPF traces) is named too.
    for c in ledger.failed() {
        if !ledger.layers().any(|(_, st)| st.stopped.is_some_and(|(_, by)| by == c)) {
            failed.push(c.describe().to_string());
        }
    }
    let mut spans = Vec::new();
    if let Some(gap) = ledger.in_gap() {
        spans.push(Span::styled(format!(" INCOMPLETE: {} missing ", Gap::count_of(gap.events)), badge));
    }
    if !failed.is_empty() {
        spans.push(Span::styled(format!(" FAILED {} ", failed.join(" · ")), badge));
    }
    if !degraded.is_empty() {
        spans.push(Span::styled(format!(" DEGRADED {} ", degraded.join(" · ")), badge));
    }
    spans
}

/// How many calls the agent has to have measured, one in 64, before the header
/// says what one costs. Now and then one costs a hundred times as much as the
/// others: with fewer measured, the mean hangs on whether one of those is among
/// them. That of 300 is within about a fifth of what all the calls so far have
/// cost, in most programs; that of 100 is not.
const ENOUGH_MEASURED: u64 = 300;

/// What tracing allocations costs the program: as measured by the agent,
/// time per call, the share of a core that adds up to, and the time threads
/// waited for memlive to make room in their rings; with eBPF, the cost of
/// the uprobes as measured on this machine when tracing started, times the
/// calls. The time per call is shown once the agent has measured enough of
/// them; the time waited is counted, and shown from the start.
fn cost_text(app: &App) -> String {
    let Some(c) = app.view().tracer_cost() else { return String::new() };
    let pct = |cores: f64| {
        let p = cores * 100.0;
        if p < 10.0 { format!("{p:.1}%") } else { format!("{p:.0}%") }
    };
    if c.estimated {
        if c.calls_per_s < 1.0 {
            return String::new();
        }
        return format!(" · uprobes ≈ {:.1} µs/call = {} of a core", c.ns_per_call / 1e3, pct(c.cores));
    }
    let waited = c.blocked_cores >= 0.001;
    if c.measured < ENOUGH_MEASURED {
        return match waited {
            true => format!(" · tracing: {} of a core waiting for memlive", pct(c.blocked_cores)),
            false => String::new(),
        };
    }
    if c.calls_per_s < 1.0 {
        return format!(" · tracing {:.0} ns/call", c.ns_per_call);
    }
    let mut text = format!(" · tracing {:.0} ns/call = {} of a core", c.ns_per_call, pct(c.cores - c.blocked_cores));
    if waited {
        text.push_str(&format!(" + {} waiting for memlive", pct(c.blocked_cores)));
    }
    text
}
