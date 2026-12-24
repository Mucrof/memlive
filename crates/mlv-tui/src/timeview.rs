//! The timeline: the panel under every tab, and the full screen `t` opens,
//! which zooms into time and has a cursor of its own.
//!
//! Both draw the timeline's buckets ([`Timeline`]): for RSS and the live
//! heap the highest value in each column, so that no peak is lost however
//! far out the view is, and for events their rate.

use mlv_core::units::format_size_short;
use ratatui::Frame;
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Block;

use crate::app::App;
use crate::history::{Extremes, Timeline};
use crate::palette::to_color;
use crate::ripple::Ripple;
use crate::spots::Spot;
use crate::ui::fit::{Part, first_parts, fitted};
use crate::ui::{CURSOR_RGB, clip, clock, dim, faint, format_count, how_it_ended, note_keys, put, time_state};

/// The narrowest window the full-screen timeline zooms in to.
pub const MIN_SPAN_NS: u64 = 100_000_000;

/// Columns left of the full-screen timeline's curves, for their scale.
pub const GUTTER: u16 = 8;

/// Columns left of the panel's rows, for the curves' names.
const NAME_W: u16 = 5;

/// The longest name of a mark drawn.
const LABEL_MAX: usize = 24;

/// How often at most the full-screen timeline is drawn again while its
/// window follows the present: a frame's time.
const FOLLOW_MIN: std::time::Duration = std::time::Duration::from_millis(33);

const LEVELS: [&str; 9] = [" ", "▁", "▂", "▃", "▄", "▅", "▆", "▇", "█"];

/// Which part of the session the full-screen timeline shows, and where its
/// cursor stands.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TimeView {
    /// How much time the window spans; None: the whole session.
    pub span: Option<u64>,
    /// Where the window ends; None: at the present, which it follows.
    pub end: Option<u64>,
    /// Where the cursor stands; None: at the playhead, which it follows.
    pub cursor: Option<u64>,
    /// Curves drawn from the lowest value in view rather than from zero.
    pub fitted: bool,
    /// Columns the curves took when last drawn: what the cursor moves by.
    pub columns: u16,
}

impl TimeView {
    /// The window shown, `[from, to)`, of a session from `start` to
    /// `present`.
    pub fn window(&self, start: u64, present: u64) -> (u64, u64) {
        let total = present.saturating_sub(start).max(1);
        let span = self.span.unwrap_or(total).clamp(1, total);
        let end = self.end.unwrap_or(present).clamp(start + span, present.max(start + span));
        (end - span, end)
    }

    /// Where the cursor stands: at the playhead while it follows it.
    pub fn cursor_at(&self, playhead: u64, start: u64, present: u64) -> u64 {
        self.cursor.unwrap_or(playhead).clamp(start, present.max(start))
    }

    /// Puts the cursor at `t`, and moves the window as little as it takes
    /// to show it.
    pub fn set_cursor(&mut self, t: u64, start: u64, present: u64) {
        let t = t.clamp(start, present.max(start));
        self.cursor = Some(t);
        let (from, to) = self.window(start, present);
        if t < from {
            self.end = Some(t + (to - from));
        } else if t >= to {
            self.end = Some(t + 1);
        }
        if self.end.is_some_and(|e| e >= present) {
            self.end = None;
        }
    }

    /// Moves the cursor by `columns` columns.
    pub fn move_cursor(&mut self, columns: i64, playhead: u64, start: u64, present: u64) {
        let (from, to) = self.window(start, present);
        let width = if self.columns == 0 { 100 } else { self.columns as u64 };
        let step = ((to - from) / width).max(1);
        let at = self.cursor_at(playhead, start, present);
        let t = if columns < 0 {
            at.saturating_sub(step * columns.unsigned_abs())
        } else {
            at.saturating_add(step * columns as u64)
        };
        self.set_cursor(t, start, present);
    }

    /// Halves (or doubles) the time shown, keeping the cursor where it is
    /// on the screen.
    pub fn zoom(&mut self, zoom_in: bool, playhead: u64, start: u64, present: u64) {
        let (from, to) = self.window(start, present);
        let span = to - from;
        let total = present.saturating_sub(start).max(1);
        let new = if zoom_in { (span / 2).max(MIN_SPAN_NS) } else { span.saturating_mul(2) };
        if new >= total {
            (self.span, self.end) = (None, None);
            return;
        }
        // Paused, the window follows the present and can leave the cursor
        // (on the playhead) behind: the zoom then holds the window's edge
        // nearest to it.
        let cursor = self.cursor_at(playhead, start, present).clamp(from, to);
        let left = ((cursor - from) as u128 * new as u128 / span.max(1) as u128) as u64;
        let new_from = cursor.saturating_sub(left).max(start);
        self.span = Some(new);
        self.end = (new_from + new < present).then_some(new_from + new);
    }

    /// The whole session again.
    pub fn fit(&mut self) {
        (self.span, self.end) = (None, None);
    }
}

/// `n` columns over `[from, from + span)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Columns {
    from: u64,
    span: u64,
    n: u16,
}

impl Columns {
    fn new(from: u64, to: u64, n: u16) -> Columns {
        Columns { from, span: to.saturating_sub(from).max(1), n: n.max(1) }
    }

    fn to(&self) -> u64 {
        self.from + self.span
    }

    /// The column of `t`; times outside the window go to its edges.
    pub(crate) fn x_of(&self, t: u64) -> u16 {
        let x = t.saturating_sub(self.from) as u128 * self.n as u128 / self.span as u128;
        x.min(self.n as u128 - 1) as u16
    }

    /// The first moment of column `x`, or of the last one for those after it.
    pub(crate) fn time_of(&self, x: u16) -> u64 {
        self.from + (self.last().min(x) as u128 * self.span as u128).div_ceil(self.n as u128) as u64
    }

    pub(crate) fn last(&self) -> u16 {
        self.n - 1
    }

    pub(crate) fn shows(&self, t: u64) -> bool {
        t >= self.from && t <= self.to()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unit {
    Bytes,
    PerSecond,
}

/// One curve: per column its lowest and highest value (for rates, the
/// rate over the column twice).
struct Curve {
    name: &'static str,
    /// What it measures, for the full screen.
    about: &'static str,
    color: Color,
    unit: Unit,
    cols: Vec<Option<(f64, f64)>>,
}

impl Curve {
    fn peak(&self) -> f64 {
        self.cols.iter().flatten().map(|c| c.1).fold(0.0, f64::max)
    }

    fn lowest(&self) -> f64 {
        self.cols.iter().flatten().map(|c| c.0).fold(f64::INFINITY, f64::min).min(self.peak())
    }

    fn format(&self, v: f64) -> String {
        match self.unit {
            Unit::Bytes => format_size_short(v.round() as u64),
            Unit::PerSecond => format_count(v),
        }
    }

    /// A value of the scale, in the gutter's six characters: "1003.1K"
    /// loses its decimal.
    fn short(&self, v: f64) -> String {
        let text = self.format(v);
        let fits = |t: &str| t.chars().count() <= GUTTER as usize - 2;
        match text.split_once('.') {
            Some((whole, rest)) if !fits(&text) => {
                format!("{whole}{}", rest.trim_start_matches(|c: char| c.is_ascii_digit()))
            }
            _ => text,
        }
    }
}

/// The curves of the timeline over `cols`: RSS, the heap when it was
/// traced, and the rate of events. Nothing is drawn in the columns after
/// `until`, the session's own present: a process that ended before the
/// others sharing its clock has no values there.
fn curves(tl: &Timeline, cols: Columns, until: u64) -> Vec<Curve> {
    // The first column that starts after `until`.
    let after = (0..cols.n as u64)
        .find(|&c| cols.from as u128 + cols.span as u128 * c as u128 / cols.n as u128 > until as u128)
        .map_or(cols.n as usize, |c| c as usize);
    let spans = |series: &[Extremes]| -> Vec<Option<(f64, f64)>> {
        let mut v: Vec<Option<(f64, f64)>> = tl
            .extremes(series, cols.from, cols.to(), cols.n as usize)
            .into_iter()
            .map(|e| e.map(|e| (e.min as f64, e.max as f64)))
            .collect();
        v[after..].fill(None);
        v
    };
    let mut curves = vec![Curve {
        name: "RSS",
        about: "memory in RAM",
        color: Color::Cyan,
        unit: Unit::Bytes,
        cols: spans(&tl.rss),
    }];
    if tl.heap_traced() {
        curves.push(Curve {
            name: "heap",
            about: "bytes in live blocks",
            color: Color::Green,
            unit: Unit::Bytes,
            cols: spans(&tl.heap),
        });
    }
    let rates = tl.event_rates(cols.from, cols.to(), cols.n as usize);
    curves.push(Curve {
        name: "ev/s",
        about: "all events per second",
        color: Color::Magenta,
        unit: Unit::PerSecond,
        cols: rates.into_iter().enumerate().map(|(c, r)| (c < after).then_some((r, r))).collect(),
    });
    curves
}

/// Whether the recording being written or read holds memory contents, which
/// the panel's title must say.
fn contents_note(app: &App) -> String {
    let held = match (&app.recording, &app.player) {
        (Some(r), _) => r.stats.captures.load(std::sync::atomic::Ordering::Relaxed) as usize,
        (None, Some(p)) if app.replay => p.contents_held().0,
        _ => 0,
    };
    match held {
        0 => String::new(),
        1 => " · has saved memory contents (1 mark)".to_string(),
        n => format!(" · has saved memory contents ({n} marks)"),
    }
}

/// The recording being written or read, and its size, for that title. The
/// name of one that the user asked for goes after "REC".
fn recording_size(app: &App) -> String {
    let tl = &app.timeline;
    match &app.recording {
        Some(r) => {
            let bytes = r.stats.bytes.load(std::sync::atomic::Ordering::Relaxed);
            let name = r.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let what = if r.kept { format!(" {name}") } else { " · rewind buffer".to_string() };
            // A held timeline holds still: the size would keep growing.
            if app.timeline_held() {
                return format!("{what}, still recording");
            }
            // Once the buffer reached its size limit, it keeps the latest
            // part: say how far back it goes.
            let from = r.stats.kept_from_ns.load(std::sync::atomic::Ordering::Relaxed);
            let back = if from == 0 { String::new() } else { format!(" from +{:.1}s", tl.rel(from)) };
            // Where the buffer takes room: memory, as memlive does, or disk.
            let place = match (r.kept, r.in_ram) {
                (true, _) => "",
                (false, true) => " in RAM",
                (false, false) => " on disk",
            };
            format!("{what} {}{place}{back}", format_size_short(bytes))
        }
        None if app.replay => {
            app.player.as_ref().map(|p| format!(" · event {}/{}", p.position(), p.total_events())).unwrap_or_default()
        }
        None => " · no recording (rewind off)".to_string(),
    }
}

fn playhead_style(app: &App) -> Style {
    Style::new().fg(to_color(CURSOR_RGB, app.truecolor)).bold()
}

/// Where `^` and `$` go in a live session. In another, `$` goes to the end.
const LIVE_END: &str = "start, live";

/// The keys that move in time, for the panel's title, most useful first.
const TIME_KEYS: [(&str, &str); 10] = [
    ("t", "full screen"),
    ("space", "pause"),
    (", .", "step"),
    ("< >", "1 s"),
    ("^ $", LIVE_END),
    ("m", "mark"),
    ("'", "next mark"),
    ("( )", "speed"),
    ("w", "watch a cell"),
    ("T", "hold"),
];

/// The timeline panel under every tab: the whole session, a row per curve
/// with its name, and a row of marks with the playhead.
pub fn draw_panel(f: &mut Frame, area: Rect, app: &App) {
    let tl = &app.timeline;
    // The session's length follows the present unless the timeline holds
    // still.
    let session = match tl.first() {
        Some(first) => clock(app, first, app.timeline_end(), app.time_moves() && !app.timeline_held()),
        None => "0.0s".to_string(),
    };
    let part = |rank: u8, text: String| (rank, vec![Span::raw(text)]);
    let asked_for = app.recording.as_ref().is_some_and(|r| r.kept);
    let mut parts = vec![
        part(0, format!(" timeline · {}", time_state(app))),
        part(1, how_it_ended(app)),
        part(3, format!(" · session {session}")),
        // Nothing else on screen says that it records.
        part(1, if asked_for { " · REC" } else { "" }.to_string()),
        part(4, recording_size(app)),
        part(1, contents_note(app)),
    ];
    if let Some(w) = &app.watch {
        // What the watch counts stays longer than where it looks.
        let watch =
            [(2, " · watching".to_string()), (5, format!(" {:#x}", w.addr)), (2, format!(" ({} changes)", w.hits))];
        parts.extend(watch.map(|(rank, text)| part(rank, text)));
    }
    // Inside the corners.
    let room = (area.width as usize).saturating_sub(2);
    let mut title = format!("{} ", fitted(parts, room.saturating_sub(1)));
    // The keys that move in time, named, as many as fit on the border. Ripples on
    // the map use two of them for their steps.
    let by_ripples = app.ripple_shown().is_some_and(Ripple::has_steps);
    let taken = |keys: &str| by_ripples && matches!(keys, "space" | ", .");
    for (keys, what) in TIME_KEYS.into_iter().filter(|(keys, _)| !taken(keys)) {
        let what = if what == LIVE_END && !app.is_live() { "start, end" } else { what };
        let more = format!("· {keys} {what} ");
        if title.chars().count() + more.chars().count() > room {
            break;
        }
        note_keys(app, Rect { height: 1, ..area }, title.chars().count() as u16 + 3, keys, what);
        title.push_str(&more);
    }
    let Some(start) = tl.first() else {
        f.render_widget(Block::bordered().title(title).border_style(faint()), area);
        return;
    };
    let present = app.timeline_end().max(start);
    let width = area.width.saturating_sub(2 + NAME_W);
    // The present falls in the last column.
    let cols = Columns::new(start, present + 1, width);
    let mut curves = curves(tl, cols, app.present());
    curves.truncate((area.height.saturating_sub(3) as usize).max(1));
    let legend = panel_legend(&curves, tl, cols, room);
    let block = Block::bordered().title(title).title_bottom(legend).border_style(faint());
    let inner = block.inner(area);
    f.render_widget(block, area);
    if width < 2 || inner.height < 2 {
        return;
    }
    let buf = f.buffer_mut();
    let x0 = inner.x + NAME_W;
    let playhead = cols.x_of(app.playhead().clamp(start, present));
    for (row, c) in curves.iter().enumerate() {
        let y = inner.y + row as u16;
        buf.set_string(inner.x, y, c.name, Style::new().fg(c.color));
        let peak = c.peak().max(1e-9);
        for (x, v) in c.cols.iter().enumerate() {
            let Some((_, high)) = v else { continue };
            let level = if *high <= 0.0 { 0 } else { ((high / peak * 8.0).ceil() as usize).clamp(1, 8) };
            // What was recorded after the moment shown is dimmed.
            let style = if x as u16 <= playhead { Style::new().fg(c.color) } else { faint() };
            put(buf, x0 + x as u16, y, LEVELS[level], style);
        }
    }
    let marks_y = inner.y + inner.height - 1;
    app.note(Rect { x: x0, width, ..inner }, Spot::Time(cols));
    draw_moments(buf, x0, marks_y, cols, app);
    // Drawn last, so that nothing covers it.
    put(buf, x0 + playhead, marks_y, "▲", playhead_style(app));
}

/// Whether the program's marks in `cols` are too many to draw: more than
/// one every four columns. They are then only counted, and zooming in
/// (the full-screen timeline) draws them once they are apart.
fn crowded(tl: &Timeline, cols: Columns) -> bool {
    let program = tl.marks.iter().filter(|m| !m.own && cols.shows(m.t)).count();
    program * 4 > cols.n as usize
}

/// The panel's bottom line, in `width` columns: what the top of each row
/// stands for, and how many marks there are, also those too close together
/// to draw apart, or under the playhead, as the end is until the view goes back.
fn panel_legend(curves: &[Curve], tl: &Timeline, cols: Columns, width: usize) -> Line<'static> {
    let mut parts: Vec<Part> = Vec::new();
    for (i, c) in curves.iter().enumerate() {
        let before = if i == 0 { Span::styled(" peak ", dim()) } else { Span::styled(" · ", faint()) };
        let name = Span::styled(format!("{} ", c.name), Style::new().fg(c.color));
        parts.push((i as u8, vec![before, name, Span::styled(c.format(c.peak()), dim())]));
    }
    for (rank, kind, n) in [
        (3, Moment::Own, tl.own_marks()),
        (4, Moment::Program, tl.marks.len() - tl.own_marks()),
        (5, Moment::Exec, tl.execs.len()),
        (6, Moment::End, usize::from(tl.ended.is_some())),
    ] {
        if n > 0 {
            let (glyph, style) = kind.glyph();
            let hidden = if kind == Moment::Program && crowded(tl, cols) { ", too close to show here (t)" } else { "" };
            let count = Span::styled(format!(" {}{hidden}", kind.count(n)), dim());
            parts.push((rank, vec![Span::styled(" · ", faint()), Span::styled(glyph, style), count]));
        }
    }
    let mut line = fitted(parts, width.saturating_sub(1));
    line.push_span(Span::raw(" "));
    line
}

/// What a moment on the timeline is, in the order they are named.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Moment {
    End,
    Exec,
    Own,
    Program,
}

impl Moment {
    fn glyph(self) -> (&'static str, Style) {
        match self {
            // As the header has it.
            Moment::End => ("■", Style::new().fg(Color::Red).bold()),
            // An exec starts a new epoch: the program before it is gone.
            Moment::Exec => ("▼", Style::new().fg(Color::White).bold()),
            Moment::Own => ("◆", Style::new().fg(Color::Yellow)),
            Moment::Program => ("╷", Style::new().fg(Color::Yellow)),
        }
    }

    fn count(self, n: usize) -> String {
        let s = if n == 1 { "" } else { "s" };
        match self {
            Moment::End => "the end".to_string(),
            Moment::Exec => format!("{n} exec{s}"),
            Moment::Own => format!("{n} mark{s} (m)"),
            Moment::Program => format!("{n} mark{s} by the program"),
        }
    }
}

/// Draws the marks, the execs and the end of `cols` on row `y` from column
/// `x0`: each one's glyph at its column, and its name after it where the name
/// fits before the next thing drawn. The end, execs and the user's marks are
/// named first, and their names may cover the program's marks, which can come
/// many a second: those are ticks, so that a crowd of them stays quiet,
/// named only where there is room. A click on either finds the moment.
fn draw_moments(buf: &mut Buffer, x0: u16, y: u16, cols: Columns, app: &App) {
    let tl = &app.timeline;
    let crowd = crowded(tl, cols);
    let ended = tl.ended.map(|(t, info)| (t, app.describe_end(&info)));
    let mut points: Vec<(u16, Moment, &str, u64)> = tl
        .marks
        .iter()
        .filter(|m| cols.shows(m.t) && (m.own || !crowd))
        .map(|m| (cols.x_of(m.t), if m.own { Moment::Own } else { Moment::Program }, &*m.label, m.t))
        .chain(
            (tl.execs.iter().filter(|(t, _)| cols.shows(*t)))
                .map(|(t, name)| (cols.x_of(*t), Moment::Exec, &**name, *t)),
        )
        .chain(
            (ended.iter().filter(|(t, _)| cols.shows(*t)))
                .map(|(t, how)| (cols.x_of(*t), Moment::End, how.as_str(), *t)),
        )
        .collect();
    // One glyph a column: the one named first.
    points.sort_by_key(|p| (p.0, p.1));
    points.dedup_by_key(|p| p.0);
    let w = cols.n as usize;
    // What stops a name: for the program's marks, any glyph; for the
    // others, only theirs. Names stop every name after them.
    let (mut taken, mut blocked, mut covered) = (vec![false; w], vec![false; w], vec![false; w]);
    for &(x, kind, ..) in &points {
        taken[x as usize] = true;
        blocked[x as usize] = kind != Moment::Program;
    }
    let mut order: Vec<usize> = (0..points.len()).collect();
    order.sort_by_key(|&i| (points[i].1, points[i].0));
    for i in order {
        let (x, kind, label, t) = points[i];
        let x = x as usize;
        if covered[x] {
            continue;
        }
        let stops = if kind == Moment::Program { &taken } else { &blocked };
        // Free columns after the glyph: one stays blank after it, and one
        // before whatever comes next.
        let free = stops[x + 1..].iter().take_while(|t| !**t).count();
        let room = free.saturating_sub(if x + 1 + free < w { 2 } else { 1 }).min(LABEL_MAX);
        // A name is written whole, or cut but still readable: never a
        // stub such as "phase…" repeated along the row.
        let whole = label.chars().count() <= room;
        if whole || (kind != Moment::Program && room >= 8) {
            let text = clip(label, room);
            let n = text.chars().count();
            buf.set_string(x0 + x as u16 + 2, y, text, kind.glyph().1.not_bold());
            app.note(Rect { x: x0 + x as u16, y, width: 2 + n as u16, height: 1 }, Spot::Mark(t));
            // With a blank after it, where a tick of the program's may
            // stand: a name glued to a tick reads as one word.
            for c in x + 1..(x + 3 + n).min(w) {
                (taken[c], blocked[c], covered[c]) = (true, true, true);
            }
        }
    }
    for (x, kind, _, t) in points.into_iter().filter(|p| !covered[p.0 as usize]) {
        let (glyph, style) = kind.glyph();
        put(buf, x0 + x, y, glyph, style);
        app.note(Rect { x: x0 + x, y, width: 1, height: 1 }, Spot::Mark(t));
    }
}

/// Time ticks of `cols`, at least `gap` columns apart: a round step from
/// the start of the session, and where each tick falls.
fn ticks(cols: Columns, start: u64, gap: u16) -> (u64, Vec<(u16, u64)>) {
    const MS: u64 = 1_000_000;
    const STEPS: [u64; 27] = [
        1, 2, 5, 10, 20, 50, 100, 200, 500, 1_000, 2_000, 5_000, 10_000, 15_000, 30_000, 60_000, 120_000, 300_000,
        600_000, 900_000, 1_800_000, 3_600_000, 7_200_000, 14_400_000, 21_600_000, 43_200_000, 86_400_000,
    ];
    let step = STEPS
        .iter()
        .map(|s| s * MS)
        .find(|&s| s as u128 * cols.n as u128 / cols.span as u128 >= gap as u128)
        .unwrap_or(STEPS[STEPS.len() - 1] * MS);
    let first = cols.from.saturating_sub(start).div_ceil(step) * step + start;
    let ticks = (0..).map(|k| first + k * step).take_while(|&t| t < cols.to()).map(|t| (cols.x_of(t), t)).collect();
    (step, ticks)
}

/// A moment of the session as its distance from the start, with as many
/// decimals as `step` needs: "+12s", "+12.5s", "+1m30s".
fn at(rel_ns: u64, step: u64) -> String {
    let secs = rel_ns as f64 / 1e9;
    if step >= 60_000_000_000 {
        let m = rel_ns / 60_000_000_000;
        return if m >= 60 { format!("+{}h{:02}m", m / 60, m % 60) } else { format!("+{m}m") };
    }
    if step >= 1_000_000_000 && rel_ns >= 60_000_000_000 {
        let s = rel_ns / 1_000_000_000;
        return format!("+{}m{:02}s", s / 60, s % 60);
    }
    let decimals = match step {
        s if s >= 1_000_000_000 => 0,
        s if s >= 100_000_000 => 1,
        s if s >= 10_000_000 => 2,
        _ => 3,
    };
    format!("+{secs:.decimals$}s")
}

/// A length of time: "47.0s", "350 ms".
fn length(ns: u64) -> String {
    match ns {
        n if n >= 100_000_000_000 => format!("{:.0}s", n as f64 / 1e9),
        n if n >= 1_000_000_000 => format!("{:.1}s", n as f64 / 1e9),
        n if n >= 1_000_000 => format!("{:.0} ms", n as f64 / 1e6),
        n => format!("{:.0} µs", n as f64 / 1e3),
    }
}

/// The full-screen timeline (`t`): the window of time the view chose, a
/// band per curve with its scale, the marks, a time axis, and a cursor
/// whose moment Enter shows.
pub fn draw_full(f: &mut Frame, area: Rect, app: &App) {
    let tl = &app.timeline;
    let view = app.time_view.clone().unwrap_or_default();
    let Some(start) = tl.first() else {
        f.render_widget(Block::bordered().title(" timeline · nothing recorded yet ").border_style(faint()), area);
        return;
    };
    let present = app.timeline_end().max(start + 1);
    let (from, to) = view.window(start, present);
    let width = area.width.saturating_sub(2 + GUTTER);
    let cols = Columns::new(from, to, width);
    let (step, ticks) = ticks(cols, start, 12);
    let detail = if tl.bucket_ns > cols.span / cols.n as u64 {
        format!(" · 1 column = {}, data every {}", length(cols.span / cols.n as u64), length(tl.bucket_ns))
    } else {
        format!(" · 1 column = {}", length(cols.span / cols.n as u64))
    };
    // Following the present, the window moves with it: drawn again once it
    // has moved by a column, at most a frame's time apart and at least a
    // second; the session's length then as a clock shows it.
    let moving = app.time_moves() && !app.timeline_held();
    let following = moving && view.end.is_none();
    if following {
        let column = (cols.span / cols.n.max(1) as u64).clamp(FOLLOW_MIN.as_nanos() as u64, 1_000_000_000);
        app.redraw_by(std::time::Instant::now() + std::time::Duration::from_nanos(column));
    }
    let of = if moving { clock(app, start, present, true) } else { length(present - start) };
    let title = format!(
        " timeline · {}{} · {} to {} of {of}{detail}{} ",
        time_state(app),
        how_it_ended(app),
        at(from.saturating_sub(start), step / 10),
        at(to.saturating_sub(start), step / 10),
        if view.fitted { " · scaled to fit the view (a)" } else { "" },
    );
    let title = first_parts(&title, area.width.saturating_sub(2) as usize).to_string();
    let block = Block::bordered().title(title).border_style(faint());
    let inner = block.inner(area);
    f.render_widget(block, area);
    let curves = curves(tl, cols, app.present());
    // A line for the cursor, the marks, the axis and its labels; each
    // curve a band of a title and at least two rows.
    let bands = inner.height.saturating_sub(4);
    let per = bands / curves.len() as u16;
    if width < 20 || per < 3 {
        let text = Line::styled(" The screen is too small for this timeline. Press t to close it.", dim());
        f.render_widget(text, inner);
        return;
    }
    let playhead_t = app.playhead().clamp(start, present);
    let cursor_t = view.cursor_at(playhead_t, start, present);
    let (cursor, playhead) = (cols.shows(cursor_t).then(|| cols.x_of(cursor_t)), cols.x_of(playhead_t));
    let x0 = inner.x + GUTTER;
    let buf = f.buffer_mut();
    // The cursor's line: where it is, and the nearest mark.
    let bold = Style::new().fg(Color::White).bold();
    let moment = Span::styled(at(cursor_t.saturating_sub(start), step / 100), bold);
    let what = if view.cursor.is_none() {
        " (at the moment shown; h l: move)".to_string()
    } else {
        let shown = at(playhead_t.saturating_sub(start), step / 100);
        format!(" · the other tabs show {shown} · Enter: go to the cursor")
    };
    let mut line: Vec<Part> =
        vec![(0, vec![Span::styled(" cursor ", dim()), moment]), (2, vec![Span::styled(what, dim())])];
    let nearest = tl.marks.iter().map(|m| (m.t, &*m.label)).min_by_key(|(t, _)| t.abs_diff(cursor_t));
    if let Some((t, label)) = nearest {
        let mark = vec![
            Span::styled(" · nearest mark ", dim()),
            Span::styled(clip(label, LABEL_MAX), Style::new().fg(Color::Yellow)),
            Span::styled(format!(" at {}", at(t.saturating_sub(start), step / 100)), dim()),
        ];
        line.push((1, mark));
    }
    buf.set_line(inner.x, inner.y, &fitted(line, inner.width as usize), inner.width);
    for (i, c) in curves.iter().enumerate() {
        let top = inner.y + 1 + i as u16 * per;
        let rows = per - 1;
        let (low, high) = if view.fitted { (c.lowest(), c.peak()) } else { (0.0, c.peak()) };
        // The band's title: what it measures, at the cursor, and its peak,
        // which the scale gives too.
        let value = match cursor.map(|x| c.cols[x as usize]) {
            Some(Some((lo, hi))) if c.format(lo) != c.format(hi) => format!("{} to {}", c.format(lo), c.format(hi)),
            Some(Some((_, hi))) => c.format(hi),
            Some(None) if tl.within(cursor_t) < cursor_t => "the program had ended".to_string(),
            Some(None) => "nothing yet".to_string(),
            None => "out of view".to_string(),
        };
        let title = vec![
            (0, vec![Span::styled(format!(" {} ", c.name), Style::new().fg(c.color).bold())]),
            (1, vec![Span::styled(format!("{} · ", c.about), dim())]),
            (0, vec![Span::styled(value, Style::new().fg(Color::White)), Span::styled(" at the cursor", dim())]),
            (2, vec![Span::styled(format!(" · peak in view {}", c.format(high)), dim())]),
        ];
        buf.set_line(inner.x, top, &fitted(title, inner.width as usize), inner.width);
        // The scale, on the left.
        let mut label = |y: u16, v: f64| {
            let text = format!("{:>w$} ┤", c.short(v), w = GUTTER as usize - 2);
            buf.set_string(inner.x, y, text, dim());
        };
        label(top + 1, high);
        label(top + rows, low);
        if rows >= 6 {
            // The middle of the row half way down.
            let r = rows - 1 - rows / 2;
            label(top + 1 + rows / 2, low + (high - low) * (r as f64 + 0.5) / rows as f64);
        }
        let range = (high - low).max(1e-9);
        for (x, v) in c.cols.iter().enumerate() {
            let x16 = x as u16;
            let eighths = v.map_or(0, |(_, hi)| {
                if hi <= low && low == 0.0 {
                    0
                } else {
                    (((hi - low) / range * (rows * 8) as f64).round() as u16).clamp(1, rows * 8)
                }
            });
            let fill = if Some(x16) == cursor {
                Style::new().fg(Color::White).bold()
            } else if x16 <= playhead {
                Style::new().fg(c.color)
            } else {
                faint()
            };
            for r in 0..rows {
                let y = top + rows - r;
                let level = eighths.saturating_sub(r * 8).min(8) as usize;
                if level > 0 {
                    put(buf, x0 + x16, y, LEVELS[level], fill);
                } else if Some(x16) == cursor {
                    put(buf, x0 + x16, y, "│", Style::new().fg(Color::White));
                } else if x16 == playhead && cols.shows(playhead_t) {
                    put(buf, x0 + x16, y, "│", playhead_style(app).not_bold());
                }
            }
        }
    }
    let marks_y = inner.y + 1 + per * curves.len() as u16;
    buf.set_string(inner.x, marks_y, format!("{:>w$}  ", "marks", w = GUTTER as usize - 2), dim());
    if crowded(tl, cols) {
        let n = tl.marks.iter().filter(|m| !m.own && cols.shows(m.t)).count();
        let text = format!("{n} marks by the program, too close to show (+: zoom in)");
        buf.set_string(x0, marks_y, clip(&text, cols.n as usize), dim());
    }
    // The axis: a tick and a label at each round moment.
    let (axis_y, labels_y) = (marks_y + 1, marks_y + 2);
    app.note(Rect { x: x0, y: inner.y + 1, width: cols.n, height: labels_y - inner.y }, Spot::Time(cols));
    draw_moments(buf, x0, marks_y, cols, app);
    for x in 0..cols.n {
        put(buf, x0 + x, axis_y, "─", faint());
    }
    let mut free_from = 0u16;
    for (x, t) in &ticks {
        put(buf, x0 + x, axis_y, "┬", faint());
        let text = at(t.saturating_sub(start), step);
        if *x >= free_from && x + text.chars().count() as u16 <= cols.n {
            buf.set_string(x0 + x, labels_y, &text, dim());
            free_from = x + text.chars().count() as u16 + 2;
        }
    }
    if let Some(x) = cursor {
        put(buf, x0 + x, axis_y, "▲", Style::new().fg(Color::White).bold());
    }
    // The playhead is always visible: at the edge the window hides it
    // beyond, with where it is.
    if cols.shows(playhead_t) {
        put(buf, x0 + playhead, axis_y, "▲", playhead_style(app));
    } else {
        let text = format!("view at {}", at(playhead_t.saturating_sub(start), step / 10));
        let n = text.chars().count() as u16;
        if playhead_t < cols.from {
            put(buf, x0, axis_y, "◀", playhead_style(app));
            buf.set_string(x0, labels_y, format!("{text:<w$}", w = n as usize + 1), playhead_style(app).not_bold());
        } else {
            put(buf, x0 + cols.n - 1, axis_y, "▶", playhead_style(app));
            let x = (x0 + cols.n).saturating_sub(n + 1);
            buf.set_string(x, labels_y, format!(" {text}"), playhead_style(app).not_bold());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: u64 = 1_000_000_000;

    #[test]
    fn zooming_keeps_the_cursor_where_it_is_on_screen() {
        let mut v = TimeView { cursor: Some(30 * S), ..TimeView::default() };
        // A session from 0 to 100 s: the cursor at 30% of the screen.
        v.zoom(true, 0, 0, 100 * S);
        assert_eq!(v.window(0, 100 * S), (15 * S, 65 * S));
        v.zoom(true, 0, 0, 100 * S);
        assert_eq!(v.window(0, 100 * S), (225 * S / 10, 475 * S / 10));
        v.zoom(false, 0, 0, 100 * S);
        assert_eq!(v.window(0, 100 * S), (15 * S, 65 * S));
        v.zoom(false, 0, 0, 100 * S);
        assert_eq!((v.span, v.end), (None, None), "the whole session again");
        for _ in 0..20 {
            v.zoom(true, 0, 0, 100 * S);
        }
        assert_eq!(v.span, Some(MIN_SPAN_NS));
    }

    #[test]
    fn zooming_with_the_playhead_left_behind_holds_the_window_edge() {
        // Paused at 29 s while the window follows the present: the cursor
        // (on the playhead) is left of a window 56..58 s of a 58 s session.
        let mut v = TimeView { span: Some(2 * S), ..TimeView::default() };
        assert_eq!(v.window(0, 58 * S), (56 * S, 58 * S));
        v.zoom(true, 29 * S, 0, 58 * S);
        assert_eq!(v.window(0, 58 * S), (56 * S, 57 * S), "zoomed at the window's left edge, not at the start");
        v.zoom(false, 29 * S, 0, 58 * S);
        assert_eq!(v.window(0, 58 * S), (56 * S, 58 * S));
    }

    #[test]
    fn a_window_at_the_present_follows_it() {
        let mut v = TimeView::default();
        // The cursor follows the playhead, at the present.
        v.zoom(true, 100 * S, 0, 100 * S);
        assert_eq!(v.end, None);
        assert_eq!(v.window(0, 200 * S), (150 * S, 200 * S), "the present moved on, and the window with it");
    }

    #[test]
    fn the_cursor_drags_the_window_along() {
        let mut v = TimeView { span: Some(10 * S), columns: 100, ..TimeView::default() };
        assert_eq!(v.window(0, 100 * S), (90 * S, 100 * S));
        v.set_cursor(50 * S, 0, 100 * S);
        assert_eq!(v.window(0, 100 * S), (50 * S, 60 * S), "the window moved back to the cursor");
        v.move_cursor(-1, 0, 0, 100 * S);
        assert_eq!(v.cursor, Some(50 * S - 100_000_000), "a column is a hundredth of 10 s");
        assert_eq!(v.window(0, 100 * S).0, 50 * S - 100_000_000);
        v.set_cursor(99 * S, 0, 100 * S);
        assert_eq!(v.window(0, 100 * S), (89 * S + 1, 99 * S + 1), "the window moved on to the cursor");
        v.set_cursor(100 * S, 0, 100 * S);
        assert_eq!(v.end, None, "back at the present, the window follows it again");
        v.set_cursor(500 * S, 0, 100 * S);
        assert_eq!(v.cursor, Some(100 * S), "never past the present");
    }

    #[test]
    fn a_scale_fits_its_gutter() {
        let c = Curve { name: "heap", about: "", color: Color::Green, unit: Unit::Bytes, cols: Vec::new() };
        assert_eq!(c.short(1003.1 * 1024.0), "1003K");
        assert_eq!(c.short(15.1 * 1024.0 * 1024.0), "15.1M");
        let r = Curve { unit: Unit::PerSecond, ..c };
        assert_eq!(r.short(118_700.0), "118.7k");
    }

    /// What a click on a column finds is drawn there again.
    #[test]
    fn a_columns_first_moment_is_in_it() {
        for (from, span, n) in [(0, 10 * S, 73), (7, 1_000_003, 113), (5 * S, 200, 200), (0, 86_400 * S, 238)] {
            let cols = Columns::new(from, from + span, n);
            for x in 0..n {
                let t = cols.time_of(x);
                assert!(cols.x_of(t) == x && (t == from || cols.x_of(t - 1) == x - 1), "{cols:?}: {x}");
            }
            assert_eq!(cols.time_of(n), cols.time_of(n - 1));
        }
    }

    #[test]
    fn ticks_fall_on_round_moments_far_enough_apart() {
        let cols = Columns::new(10 * S + S / 2, 20 * S, 100);
        let (step, ticks) = ticks(cols, 0, 12);
        assert_eq!(step, 2 * S, "a second is 10.5 columns, two are 21");
        assert_eq!(ticks.iter().map(|t| t.1 / S).collect::<Vec<_>>(), [12, 14, 16, 18]);
        assert_eq!(at(12 * S, step), "+12s");
        assert_eq!(at(12 * S + S / 4, 10_000_000), "+12.25s");
        assert_eq!(at(95 * S, S), "+1m35s");
        assert_eq!(at(3 * 3600 * S, 600 * S), "+3h00m");
    }
}
