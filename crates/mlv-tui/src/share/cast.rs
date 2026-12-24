//! A replay as a cast: the frames the interface draws while a recording
//! plays, in the format asciinema plays and `agg` makes a GIF of
//! (asciicast, version 2).
//!
//! The interface itself draws them, off the screen, a tenth of a second of
//! the cast apart, and only what one frame changes of the one before is
//! written. The recording plays at its own pace up to a minute, and faster
//! when it is longer, so that a cast takes a minute at most.
//!
//! # What a terminal acts on
//!
//! A cast is replayed into the terminal of whoever plays it. Beside
//! characters to show, it holds:
//!
//! - the colors and weights of text (`CSI … m`);
//! - positions of the cursor (`CSI … H`, `CSI … C`);
//! - the screen cleared and the cursor hidden at the start, and shown again
//!   at the end.
//!
//! No control character of a cell gets into it, whatever the program names
//! itself.

use std::fmt::Write as _;
use std::io::Write;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use mlv_core::text::is_unsafe;
use ratatui::buffer::{Buffer, Cell};
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier};
use ratatui::text::Span;

use crate::app::{App, Tab};
use crate::history::{Mode, Moment};
use crate::share::screen::off_screen;
use crate::share::theme::{self, BACKGROUND, FOREGROUND, hex};
use crate::ui;

/// Time between two frames, in seconds of the cast.
const STEP: f64 = 0.1;

/// How long a cast takes at most, unless its speed is chosen: in seconds.
pub const LONGEST: f64 = 60.0;

/// The size of the terminal drawn unless another is asked for.
pub const DEFAULT_SIZE: (u16, u16) = (120, 44);

/// The smallest and the largest terminal drawn: the interface needs the
/// one, and no one's terminal shows more than the other.
pub const SIZES: ((u16, u16), (u16, u16)) = ((40, 12), (500, 200));

/// What a cast shows of a recording, and how.
#[derive(Clone, Copy, Debug)]
pub struct CastOptions {
    /// Columns and rows of the terminal drawn.
    pub size: (u16, u16),
    /// From which moment to which, on the recording's clock.
    pub from_ns: u64,
    pub to_ns: u64,
    /// How many times faster than it was recorded; without it, as fast as
    /// [`speed_for`] says.
    pub speed: Option<f64>,
}

/// What was written.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CastSummary {
    /// How long it plays, in seconds.
    pub seconds: f64,
    pub speed: f64,
}

/// The speed at which `seconds` of a recording take a minute at most: their
/// own, or faster in whole tenths.
pub fn speed_for(seconds: f64) -> f64 {
    if seconds <= LONGEST { 1.0 } else { (seconds / LONGEST * 10.0).ceil() / 10.0 }
}

/// Plays the recording `app` replays and writes its frames to `out`. `app`
/// is drawn as it is: its tab, its color mode. `recorded_at` is when what it
/// shows first was recorded, in seconds since 1970. An error if what is
/// played cannot all be read.
pub fn write(app: &mut App, options: &CastOptions, recorded_at: u64, out: &mut dyn Write) -> Result<CastSummary> {
    let (width, height) = options.size;
    let seconds = options.to_ns.saturating_sub(options.from_ns) as f64 / 1e9;
    let speed = options.speed.unwrap_or_else(|| speed_for(seconds));
    if !(speed.is_finite() && speed > 0.0) {
        bail!("a cast cannot play {speed} times as fast");
    }
    let length = seconds / speed;
    // The curves need the samples of the whole recording, which a replay
    // reads beside the interface.
    app.finish_samples();
    app.truecolor = true;
    app.start_size();
    // A replay opens on the map, at the recording's end, and that settles how
    // much memory a cell stands for: the header of every other tab goes on
    // saying so.
    let tab = std::mem::replace(&mut app.tab, Tab::Map);
    off_screen(options.size, |f| ui::draw(f, app));
    app.tab = tab;
    // The legend goes on listing for a while what it did: not the end's
    // colors at the start.
    app.legend.take();
    app.follow_moment(Moment::At(options.from_ns));
    let playing = || Mode::History { playing: true, speed };
    app.mode = playing();
    // Snapshots hold no events to play: their moments are gone to.
    let snapshots = app.player.as_ref().is_some_and(|p| p.snapshots_only());
    writeln!(out, "{}", header(app, options, recorded_at))?;
    let mut encoder = Encoder::new(width, height);
    let begun = Instant::now();
    let frames = (length / STEP).ceil() as u64;
    for i in 0..=frames {
        let at = (i as f64 * STEP).min(length);
        if i == frames {
            // The end exactly, which the sum of the steps may just miss.
            app.follow_moment(Moment::At(options.to_ns));
        } else if i > 0 && snapshots {
            app.follow_moment(Moment::At(options.from_ns + (at * speed * 1e9) as u64));
            app.mode = playing();
        } else if i > 0 {
            app.tick(Duration::from_secs_f64(STEP));
        }
        app.read_whole()?;
        // Nobody pressed a key: the keys' hints show, not what a key did.
        app.clear_status();
        // The last frame stays on the screen. It is drawn as of a second
        // later, when the interface has brought up to date what it counts
        // anew only now and then.
        let later = if i == frames { 1.0 } else { 0.0 };
        app.shown_at = Some(begun + Duration::from_secs_f64(at + later));
        let cells = off_screen(options.size, |f| ui::draw(f, app));
        let mut changes = if i == 0 { "\x1b[?25l\x1b[0m\x1b[2J".to_string() } else { String::new() };
        encoder.frame(cells, &mut changes);
        if i == frames {
            // What plays it goes on below: a shell's prompt, in a terminal.
            let _ = write!(changes, "\x1b[0m\x1b[{height};1H\x1b[?25h");
        }
        if !changes.is_empty() {
            writeln!(out, "[{at:.3}, \"o\", {}]", json(&changes))?;
        }
    }
    Ok(CastSummary { seconds: length, speed })
}

/// The first line of a cast: the terminal's size and colors, and what it
/// shows.
fn header(app: &App, options: &CastOptions, recorded_at: u64) -> String {
    let (width, height) = options.size;
    let title = format!("memlive: {}", app.target.titled());
    let palette: Vec<String> = theme::NAMED.iter().map(|&(_, color)| hex(color)).collect();
    format!(
        "{{\"version\": 2, \"width\": {width}, \"height\": {height}, \"timestamp\": {recorded_at}, \"title\": {}, \
         \"env\": {{\"TERM\": \"xterm-256color\"}}, \"theme\": {{\"fg\": \"{}\", \"bg\": \"{}\", \"palette\": \"{}\"}}}}",
        json(&mlv_core::text::printable(&title)),
        hex(FOREGROUND),
        hex(BACKGROUND),
        palette.join(":")
    )
}

/// `text` as a JSON string, with its quotes.
fn json(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 16);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if is_unsafe(c) => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// What of a cell's modifier a terminal is told.
const TOLD: [(Modifier, &str); 7] = [
    (Modifier::BOLD, "1"),
    (Modifier::DIM, "2"),
    (Modifier::ITALIC, "3"),
    (Modifier::UNDERLINED, "4"),
    (Modifier::REVERSED, "7"),
    (Modifier::HIDDEN, "8"),
    (Modifier::CROSSED_OUT, "9"),
];

/// Writes what one frame changes of the one before as what a terminal
/// takes. It keeps what the terminal shows, where its cursor is, and how it
/// writes.
struct Encoder {
    shown: Buffer,
    /// The cursor, where it is certain.
    cursor: Option<(u16, u16)>,
    ink: Color,
    behind: Color,
    modifier: Modifier,
}

impl Encoder {
    /// For a terminal just cleared.
    fn new(width: u16, height: u16) -> Encoder {
        Encoder {
            shown: Buffer::empty(Rect::new(0, 0, width, height)),
            cursor: None,
            ink: Color::Reset,
            behind: Color::Reset,
            modifier: Modifier::empty(),
        }
    }

    /// Writes to `out` what makes the terminal show `next`.
    fn frame(&mut self, next: Buffer, out: &mut String) {
        let shown = std::mem::take(&mut self.shown);
        for (x, y, cell) in shown.diff_iter(&next) {
            self.go_to(x, y, out);
            self.style(cell, out);
            // Cleaned as the frame was, which drew it: nothing else keeps a
            // control character out of the terminal.
            let symbol = cell.symbol();
            let at = out.len();
            out.extend(symbol.chars().filter(|&c| !is_unsafe(c)));
            if out.len() == at {
                out.push(' ');
            }
            let after = x + if symbol.is_ascii() { 1 } else { Span::raw(symbol).width().clamp(1, 2) as u16 };
            // At the end of the row a terminal waits with its cursor, each
            // in its own way.
            self.cursor = (certain(symbol) && after < next.area.width).then_some((after, y));
        }
        self.shown = next;
    }

    /// Moves the cursor to a cell.
    fn go_to(&mut self, x: u16, y: u16, out: &mut String) {
        let _ = match self.cursor {
            Some((at, row)) if (at, row) == (x, y) => Ok(()),
            Some((at, row)) if row == y && at + 1 == x => write!(out, "\x1b[C"),
            Some((at, row)) if row == y && at < x => write!(out, "\x1b[{}C", x - at),
            _ => write!(out, "\x1b[{};{}H", y + 1, x + 1),
        };
    }

    /// Has the terminal write as `cell` is drawn.
    fn style(&mut self, cell: &Cell, out: &mut String) {
        let told = TOLD.iter().fold(Modifier::empty(), |all, (m, _)| all | *m);
        let modifier = cell.modifier & told;
        let mut codes: Vec<String> = Vec::new();
        if !modifier.contains(self.modifier) {
            // One code ends several of them, so all start again.
            codes.push("0".into());
            (self.ink, self.behind, self.modifier) = (Color::Reset, Color::Reset, Modifier::empty());
        }
        for (m, code) in TOLD {
            if modifier.contains(m) && !self.modifier.contains(m) {
                codes.push(code.into());
            }
        }
        self.modifier = modifier;
        // A space shows no ink unless a line runs through it or its colors are
        // exchanged.
        let inked = cell.symbol() != " " || !modifier.is_empty();
        if inked && cell.fg != self.ink {
            self.ink = cell.fg;
            codes.push(color_code(cell.fg, false));
        }
        if cell.bg != self.behind {
            self.behind = cell.bg;
            codes.push(color_code(cell.bg, true));
        }
        if !codes.is_empty() {
            let _ = write!(out, "\x1b[{}m", codes.join(";"));
        }
    }
}

/// The code that has a terminal write in `color`, or on it (`behind`).
fn color_code(color: Color, behind: bool) -> String {
    let base = if behind { 40 } else { 30 };
    match (color, theme::number(color)) {
        (_, Some(n @ 0..=7)) => (base + n as u32).to_string(),
        // The bright eight.
        (_, Some(n)) => (base + 60 + n as u32 - 8).to_string(),
        (Color::Indexed(n), _) => format!("{};5;{n}", base + 8),
        (Color::Rgb(r, g, b), _) => format!("{};2;{r};{g};{b}", base + 8),
        _ => (base + 9).to_string(),
    }
}

/// Whether every terminal moves its cursor by one column for `symbol`:
/// ASCII, and the lines, blocks and dots the map and the curves are made of.
/// For any other character terminals disagree, and the cursor is placed
/// anew after it.
fn certain(symbol: &str) -> bool {
    let mut chars = symbol.chars();
    let one = |c: char| matches!(c, ' '..='~' | '\u{2500}'..='\u{259f}' | '\u{2800}'..='\u{28ff}');
    chars.next().is_some_and(one) && chars.next().is_none()
}

#[cfg(test)]
mod tests {
    use ratatui::style::Style;

    use super::*;

    fn frame(lines: &[&str], style: Style) -> Buffer {
        let mut b = Buffer::empty(Rect::new(0, 0, 12, 3));
        for (y, line) in lines.iter().enumerate() {
            b.set_string(0, y as u16, line, style);
        }
        b
    }

    /// Only what changed is written, at its place and in its color, and the
    /// next text of the same color needs no more said.
    #[test]
    fn a_frame_is_what_it_changes_of_the_one_before() {
        let mut encoder = Encoder::new(12, 3);
        let mut out = String::new();
        encoder.frame(frame(&["ab cd"], Style::new().fg(Color::Rgb(1, 2, 3))), &mut out);
        assert_eq!(out, "\x1b[1;1H\x1b[38;2;1;2;3mab cd");
        out.clear();
        encoder.frame(frame(&["aX cY"], Style::new().fg(Color::Rgb(1, 2, 3))), &mut out);
        assert_eq!(out, "\x1b[1;2HX\x1b[2CY");
        out.clear();
        encoder.frame(frame(&["aX cY"], Style::new().fg(Color::Rgb(1, 2, 3))), &mut out);
        assert_eq!(out, "", "nothing changed");
    }

    /// No code ends bold alone in every terminal: all ends, and the color is
    /// said again.
    #[test]
    fn a_weight_ends_with_everything() {
        let mut encoder = Encoder::new(12, 3);
        let mut out = String::new();
        encoder.frame(frame(&["Z"], Style::new().fg(Color::Red).bold()), &mut out);
        encoder.frame(frame(&["z"], Style::new().fg(Color::Red)), &mut out);
        assert_eq!(out, "\x1b[1;1H\x1b[1;31mZ\x1b[1;1H\x1b[0;31mz");
    }

    /// After a character whose width terminals disagree about, the cursor is
    /// placed anew; not after the map's bars.
    #[test]
    fn the_cursor_is_placed_where_its_column_is_uncertain() {
        let write = |line: &str| {
            let mut out = String::new();
            Encoder::new(12, 3).frame(frame(&[line], Style::new()), &mut out);
            out
        };
        assert_eq!(write("▄▄x"), "\x1b[1;1H▄▄x");
        assert_eq!(write("→x"), "\x1b[1;1H→\x1b[1;2Hx");
        assert_eq!(write("名x"), "\x1b[1;1H名\x1b[1;3Hx");
    }

    /// Nothing a program names itself gets to the terminal as more than
    /// text, though a frame was not cleaned.
    #[test]
    fn a_control_character_of_a_cell_is_left_out() {
        let mut b = Buffer::empty(Rect::new(0, 0, 4, 1));
        b[(0, 0)].set_symbol("\u{1b}]0;x\u{7}");
        b[(1, 0)].set_symbol("\u{202e}");
        let mut out = String::new();
        Encoder::new(4, 1).frame(b, &mut out);
        assert!(!out.contains("\u{1b}]") && !out.contains('\u{7}') && !out.contains('\u{202e}'), "{out:?}");
    }

    #[test]
    fn a_long_recording_takes_a_minute_at_most() {
        assert_eq!(speed_for(3.0), 1.0);
        assert_eq!(speed_for(60.0), 1.0);
        assert_eq!(speed_for(61.0), 1.1);
        assert_eq!(speed_for(3600.0), 60.0);
        assert!(86_399.7 / speed_for(86_399.7) <= LONGEST);
    }

    #[test]
    fn text_in_json_is_quoted() {
        assert_eq!(json("a\"b\\c\u{1b}[0m▄\n"), "\"a\\\"b\\\\c\\u001b[0m▄\\u000a\"");
    }
}
