//! The tour's part of the screen: its own rows under the session, which draws
//! in what is left, so that a hint never covers what it speaks of.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Paragraph, Wrap};

use crate::sessions::Processes;
use crate::tour::{BACK, NEXT, Scenario, Tour, has_ended};

/// A hint's lines, under the title.
const LINES: u16 = 2;

/// The narrowest screen a hint is written for.
const NARROWEST: u16 = 80;

/// Columns left free at each side of a hint.
const MARGIN: u16 = 1;

/// Whether a hint fits its lines on the narrowest screen it is written for.
pub fn fits(hint: &str) -> bool {
    lines(hint, NARROWEST) <= LINES
}

/// The lines that `hint` takes on a screen `width` columns wide.
fn lines(hint: &str, width: u16) -> u16 {
    text(hint).line_count(width.saturating_sub(2 * MARGIN)).try_into().unwrap_or(u16::MAX)
}

/// Whether a scenario's title leaves the tour's own keys their place beside it,
/// on that screen.
pub fn title_fits(scenario: &Scenario) -> bool {
    title(scenario, scenario.steps.len()).width() + own_keys(true, true).width() <= NARROWEST.into()
}

/// The scenario's title, and which of its steps is shown: `step`, from 1.
fn title(scenario: &Scenario, step: usize) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!(" {}", scenario.title), Style::new().fg(Color::White).bold()),
        Span::raw(format!(" · {step} of {}  ", scenario.steps.len())),
    ])
}

/// The tour's own keys: back, where there is a hint before, and on, unless
/// there is nothing to do but wait.
fn own_keys(back: bool, on: bool) -> Line<'static> {
    let key = |key: char, what: &'static str| [Span::styled(key.to_string(), key_style()), Span::raw(what)];
    let mut line = Line::default();
    if back {
        line.spans.extend(key(BACK, " back  "));
    }
    match on {
        true => line.spans.extend(key(NEXT, " go on ")),
        false => line.spans.push(Span::raw("wait… ")),
    }
    line
}

fn text(hint: &str) -> Paragraph<'static> {
    Paragraph::new(line(hint)).wrap(Wrap { trim: true })
}

const GROUND: Color = Color::Indexed(236);

/// A key stands on a ground of its own: several are punctuation, which would be
/// read as the sentence's.
fn key_style() -> Style {
    Style::new().fg(Color::Black).bg(Color::Indexed(222)).bold()
}

/// A hint with its keys marked.
fn line(hint: &str) -> Line<'static> {
    let parts = hint.split('`').enumerate();
    Line::from_iter(parts.map(|(i, part)| match i % 2 {
        0 => Span::raw(part.to_string()),
        _ => Span::styled(part.to_string(), key_style()),
    }))
}

impl Tour {
    /// Draws the hint at the bottom of the screen, and returns what it leaves.
    /// On a screen narrower than hints are written for, one may take more lines.
    /// A very low screen it leaves to the session for the most part.
    pub(crate) fn draw_below(&self, f: &mut Frame, procs: &Processes) -> Rect {
        let lines = lines(&self.says(procs), f.area().width).max(LINES);
        let rows = lines.saturating_add(1).min(f.area().height / 3);
        let [rest, area] = Layout::vertical([Constraint::Min(0), Constraint::Length(rows)]).areas(f.area());
        if !area.is_empty() {
            self.draw(f, area, procs);
        }
        rest
    }

    fn draw(&self, f: &mut Frame, area: Rect, procs: &Processes) {
        let ground = Style::new().fg(Color::Indexed(253)).bg(GROUND);
        f.render_widget(Block::new().style(ground), area);
        let top = Rect { height: 1, ..area };
        f.render_widget(Paragraph::new(title(self.scenario, self.at + 1)), top);
        // What is typed into a prompt is text, these keys too.
        if procs.list[procs.active].app.prompt.is_none() {
            let waiting = self.at == self.reached && (self.acting || self.waits) && !has_ended(procs);
            f.render_widget(Paragraph::new(own_keys(self.at > 0, !waiting).right_aligned()), top);
        }
        let below = Rect {
            x: area.x + MARGIN,
            y: area.y + 1,
            width: area.width.saturating_sub(2 * MARGIN),
            height: area.height - 1,
        };
        f.render_widget(text(&self.says(procs)), below);
    }
}
