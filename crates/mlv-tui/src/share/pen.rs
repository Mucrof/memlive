//! What a terminal is told for it to write as a cell is drawn: the color of
//! the text, the color behind it and its weight (`CSI … m`), each only where
//! it changes, and then the cell's characters. No other code comes from here,
//! and no control character of a cell gets through, whatever the program
//! names itself.

use std::fmt::Write as _;

use mlv_core::text::is_unsafe;
use ratatui::buffer::Cell;
use ratatui::style::{Color, Modifier};

use crate::share::theme;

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

/// How a terminal writes at the moment. The default is how it writes after a
/// reset.
#[derive(Default, PartialEq, Eq)]
pub(super) struct Pen {
    ink: Color,
    behind: Color,
    modifier: Modifier,
}

impl Pen {
    /// Writes `cell` to `out`, after what has the terminal write as the cell is
    /// drawn.
    pub(super) fn write(&mut self, cell: &Cell, out: &mut String) {
        self.style(cell, out);
        // Cleaned as the frame was, which drew it: nothing else keeps a
        // control character out of the terminal.
        let at = out.len();
        out.extend(cell.symbol().chars().filter(|&c| !is_unsafe(c)));
        if out.len() == at {
            out.push(' ');
        }
    }

    fn style(&mut self, cell: &Cell, out: &mut String) {
        let told = TOLD.iter().fold(Modifier::empty(), |all, (m, _)| all | *m);
        let modifier = cell.modifier & told;
        let mut codes: Vec<String> = Vec::new();
        if !modifier.contains(self.modifier) {
            // One code ends several of them, so all start again.
            codes.push("0".into());
            *self = Pen::default();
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

    /// Has the terminal write what comes after as it did before.
    pub(super) fn put_down(&mut self, out: &mut String) {
        if *self != Pen::default() {
            out.push_str("\x1b[0m");
            *self = Pen::default();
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
