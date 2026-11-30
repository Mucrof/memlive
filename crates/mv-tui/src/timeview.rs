//! The timeline: the panel under every tab.
//!
//! It draws the timeline's buckets ([`Timeline`]): for RSS and the live
//! heap the highest value in each column, so that no peak is lost however
//! long the session, and for events their rate.

use mv_core::units::format_size_short;
use ratatui::Frame;
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Block;

use crate::app::App;
use crate::history::{Extremes, Timeline};
use crate::palette::to_color;
use crate::ui::{CURSOR_RGB, clip, dim, faint, format_count, put, time_state};

/// Columns left of the panel's rows, for the curves' names.
const NAME_W: u16 = 5;

/// The longest name of a mark drawn.
const LABEL_MAX: usize = 24;

const LEVELS: [&str; 9] = [" ", "▁", "▂", "▃", "▄", "▅", "▆", "▇", "█"];

/// `n` columns over `[from, from + span)`.
#[derive(Clone, Copy, Debug)]
struct Columns {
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
    fn x_of(&self, t: u64) -> u16 {
        let x = t.saturating_sub(self.from) as u128 * self.n as u128 / self.span as u128;
        x.min(self.n as u128 - 1) as u16
    }

    fn shows(&self, t: u64) -> bool {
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
    color: Color,
    unit: Unit,
    cols: Vec<Option<(f64, f64)>>,
}

impl Curve {
    fn peak(&self) -> f64 {
        self.cols.iter().flatten().map(|c| c.1).fold(0.0, f64::max)
    }

    fn format(&self, v: f64) -> String {
        match self.unit {
            Unit::Bytes => format_size_short(v.round() as u64),
            Unit::PerSecond => format_count(v),
        }
    }
}

/// The curves of the timeline over `cols`: RSS, the heap when it was
/// traced, and the rate of events.
fn curves(tl: &Timeline, cols: Columns) -> Vec<Curve> {
    let spans = |series: &[Extremes]| -> Vec<Option<(f64, f64)>> {
        tl.extremes(series, cols.from, cols.to(), cols.n as usize)
            .into_iter()
            .map(|e| e.map(|e| (e.min as f64, e.max as f64)))
            .collect()
    };
    let mut curves = vec![Curve { name: "RSS", color: Color::Cyan, unit: Unit::Bytes, cols: spans(&tl.rss) }];
    if tl.heap_traced() {
        curves.push(Curve { name: "heap", color: Color::Green, unit: Unit::Bytes, cols: spans(&tl.heap) });
    }
    let rates = tl.event_rates(cols.from, cols.to(), cols.n as usize);
    curves.push(Curve {
        name: "ev/s",
        color: Color::Magenta,
        unit: Unit::PerSecond,
        cols: rates.into_iter().map(|r| Some((r, r))).collect(),
    });
    curves
}

/// The recording being written or read, for the panel's title.
fn recording_note(app: &App) -> String {
    let tl = &app.timeline;
    match &app.recording {
        Some(r) => {
            let bytes = r.stats.bytes.load(std::sync::atomic::Ordering::Relaxed);
            let name = r.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let what = if r.kept { format!("REC {name}") } else { "rewind buffer".to_string() };
            // Once the buffer reached its size limit, it keeps the latest
            // part: say how far back it goes.
            let from = r.stats.kept_from_ns.load(std::sync::atomic::Ordering::Relaxed);
            let back = if from == 0 { String::new() } else { format!(" from +{:.1}s", tl.rel(from)) };
            format!(" · {what} {}{back}", format_size_short(bytes))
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

/// The timeline panel under every tab: the whole session, a row per curve
/// with its name, and a row of marks with the playhead.
pub fn draw_panel(f: &mut Frame, area: Rect, app: &App) {
    let tl = &app.timeline;
    let watch =
        app.watch.as_ref().map(|w| format!(" · watching {:#x} ({} changes)", w.addr, w.hits)).unwrap_or_default();
    let title = format!(
        " timeline · {} · session {:.1}s{}{watch} · space ,. <> () ^$ m ' w ",
        time_state(app),
        tl.rel(app.present()),
        recording_note(app),
    );
    let Some(start) = tl.start else {
        f.render_widget(Block::bordered().title(title).border_style(faint()), area);
        return;
    };
    let present = app.present().max(start);
    let width = area.width.saturating_sub(2 + NAME_W);
    // The present falls in the last column.
    let cols = Columns::new(start, present + 1, width);
    let mut curves = curves(tl, cols);
    curves.truncate((area.height.saturating_sub(3) as usize).max(1));
    let block = Block::bordered().title(title).title_bottom(panel_legend(&curves, tl)).border_style(faint());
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
    draw_moments(buf, x0, marks_y, cols, tl);
    // Drawn last, so that nothing covers it.
    put(buf, x0 + playhead, marks_y, "▲", playhead_style(app));
}

/// The panel's bottom line: what the top of each row stands for, and how
/// many marks there are, also those too close together to draw apart.
fn panel_legend(curves: &[Curve], tl: &Timeline) -> Line<'static> {
    let mut spans = vec![Span::styled(" peak ", dim())];
    for (i, c) in curves.iter().enumerate() {
        if i > 0 {
            spans.push(Span::styled(" · ", faint()));
        }
        spans.push(Span::styled(format!("{} ", c.name), Style::new().fg(c.color)));
        spans.push(Span::styled(c.format(c.peak()), dim()));
    }
    for (kind, n) in [
        (Moment::Own, tl.own_marks()),
        (Moment::Program, tl.marks.len() - tl.own_marks()),
        (Moment::Exec, tl.execs.len()),
    ] {
        if n > 0 {
            let (glyph, style) = kind.glyph();
            spans.push(Span::styled(" · ", faint()));
            spans.push(Span::styled(glyph, style));
            spans.push(Span::styled(format!(" {}", kind.count(n)), dim()));
        }
    }
    spans.push(Span::raw(" "));
    Line::from(spans)
}

/// What a moment on the timeline is, in the order they are named.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Moment {
    Exec,
    Own,
    Program,
}

impl Moment {
    fn glyph(self) -> (&'static str, Style) {
        match self {
            // An exec starts a new epoch: the program before it is gone.
            Moment::Exec => ("▼", Style::new().fg(Color::White).bold()),
            Moment::Own => ("◆", Style::new().fg(Color::Yellow)),
            Moment::Program => ("╷", Style::new().fg(Color::Yellow)),
        }
    }

    fn count(self, n: usize) -> String {
        let s = if n == 1 { "" } else { "s" };
        match self {
            Moment::Exec => format!("{n} exec{s}"),
            Moment::Own => format!("{n} mark{s} (m)"),
            Moment::Program => format!("{n} mark{s} by the program"),
        }
    }
}

/// Draws the marks and execs of `cols` on row `y` from column `x0`: each
/// one's glyph at its column, and its name after it where the name fits
/// before the next thing drawn. Execs and the user's marks are named
/// first, and their names may cover the program's marks, which can come
/// many a second: those are ticks, so that a crowd of them stays quiet,
/// named only where there is room.
fn draw_moments(buf: &mut Buffer, x0: u16, y: u16, cols: Columns, tl: &Timeline) {
    let mut points: Vec<(u16, Moment, &str)> = tl
        .marks
        .iter()
        .filter(|m| cols.shows(m.t))
        .map(|m| (cols.x_of(m.t), if m.own { Moment::Own } else { Moment::Program }, &*m.label))
        .chain(tl.execs.iter().filter(|(t, _)| cols.shows(*t)).map(|(t, name)| (cols.x_of(*t), Moment::Exec, &**name)))
        .collect();
    // One glyph a column: the one named first.
    points.sort_by_key(|p| (p.0, p.1));
    points.dedup_by_key(|p| p.0);
    let w = cols.n as usize;
    // What stops a name: for the program's marks, any glyph; for the
    // others, only theirs. Names stop every name after them.
    let (mut taken, mut blocked, mut covered) = (vec![false; w], vec![false; w], vec![false; w]);
    for &(x, kind, _) in &points {
        taken[x as usize] = true;
        blocked[x as usize] = kind != Moment::Program;
    }
    let mut order: Vec<usize> = (0..points.len()).collect();
    order.sort_by_key(|&i| (points[i].1, points[i].0));
    for i in order {
        let (x, kind, label) = points[i];
        let x = x as usize;
        if covered[x] {
            continue;
        }
        let stops = if kind == Moment::Program { &taken } else { &blocked };
        // Free columns after the glyph: one stays blank after it, and one
        // before whatever comes next.
        let free = stops[x + 1..].iter().take_while(|t| !**t).count();
        let room = free.saturating_sub(if x + 1 + free < w { 2 } else { 1 });
        if room >= label.chars().count().min(3) && room > 0 {
            let text = clip(label, room.min(LABEL_MAX));
            let n = text.chars().count();
            buf.set_string(x0 + x as u16 + 2, y, text, kind.glyph().1.not_bold());
            // With a blank after it, where a tick of the program's may
            // stand: a name glued to a tick reads as one word.
            for c in x + 1..(x + 3 + n).min(w) {
                (taken[c], blocked[c], covered[c]) = (true, true, true);
            }
        }
    }
    for (x, kind, _) in points.into_iter().filter(|p| !covered[p.0 as usize]) {
        let (glyph, style) = kind.glyph();
        put(buf, x0 + x, y, glyph, style);
    }
}
