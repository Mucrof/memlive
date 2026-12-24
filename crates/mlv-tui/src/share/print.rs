//! What the interface draws as lines of text, for a shell: `memlive show`
//! prints them and ends.
//!
//! # What a terminal acts on
//!
//! Beside characters to show and the ends of lines, the lines hold the
//! colors and weights of text (`CSI … m`), or without color nothing at all.
//! They never move the cursor, so they stand in a shell between two prompts,
//! in a pager and in a file as they do in a terminal. No control character of
//! a cell gets into them, whatever the program names itself.

use mlv_core::text::is_unsafe;
use ratatui::buffer::{Buffer, Cell};
use ratatui::style::{Color, Modifier};

pub use crate::share::pen::Colors;
use crate::share::pen::Pen;
use crate::share::screen::columns;

/// The rows of `cells` as lines, each up to its last cell that shows
/// something, in `colors` or as characters alone.
///
/// Each line ends as it began, in the terminal's own colors: a reader may
/// drop the lines after it, or put its own between two.
pub fn lines(cells: &Buffer, colors: Option<Colors>) -> String {
    let area = cells.area;
    let mut out = String::new();
    let mut pen = Pen::default();
    for y in area.top()..area.bottom() {
        let last = (area.left()..area.right()).rev().find(|&x| shows(&cells[(x, y)], colors.is_some()));
        let end = last.map_or(area.left(), |x| x + 1);
        let mut x = area.left();
        while x < end {
            let cell = &cells[(x, y)];
            if let Some(colors) = colors {
                pen.write(cell, colors, &mut out);
            } else {
                let at = out.len();
                out.extend(cell.symbol().chars().filter(|&c| !is_unsafe(c)));
                if out.len() == at {
                    out.push(' ');
                }
            }
            x += columns(cell);
        }
        pen.put_down(&mut out);
        out.push('\n');
    }
    out
}

/// Whether anything of `cell` is seen: its character, or in color what is
/// behind it or runs through it.
fn shows(cell: &Cell, color: bool) -> bool {
    let through = Modifier::UNDERLINED | Modifier::REVERSED | Modifier::CROSSED_OUT;
    cell.symbol().chars().any(|c| c != ' ' && !is_unsafe(c))
        || color && (cell.bg != Color::Reset || cell.modifier.intersects(through))
}

#[cfg(test)]
mod tests {
    use ratatui::layout::Rect;
    use ratatui::style::Style;

    use super::*;

    const RED: Style = Style::new().fg(Color::Rgb(200, 0, 1));

    fn cells(width: u16, rows: &[&[(&str, Style)]]) -> Buffer {
        let mut b = Buffer::empty(Rect::new(0, 0, width, rows.len() as u16));
        for (y, row) in rows.iter().enumerate() {
            let mut x = 0;
            for (text, style) in *row {
                (x, _) = b.set_stringn(x, y as u16, text, usize::MAX, *style);
            }
        }
        b
    }

    /// A color is said where it changes, and none goes on into the next line.
    #[test]
    fn each_line_ends_in_the_terminal_s_own_colors() {
        let plain = Style::new();
        let drawn = cells(8, &[&[("ab", RED), (" c", RED), ("d", plain)], &[("e", RED)], &[], &[("f", plain)]]);
        let own = "\x1b[38;2;200;0;1mab c\x1b[39md\n\x1b[38;2;200;0;1me\x1b[0m\n\nf\n";
        assert_eq!(lines(&drawn, Some(Colors::Own)), own);
        assert_eq!(lines(&drawn, None), "ab cd\ne\n\nf\n");
    }

    /// For what knows no other, one of the sixteen comes first, and the color itself
    /// has the last word.
    #[test]
    fn a_basic_color_comes_before_the_color_itself() {
        let behind = Style::new().fg(Color::Indexed(75)).bg(Color::Rgb(0, 90, 160));
        let named = Style::new().fg(Color::LightGreen);
        let drawn = cells(3, &[&[("a", RED), ("b", behind), ("c", named)]]);
        let after_basic = "\x1b[31;38;2;200;0;1ma\x1b[94;38;5;75;44;48;2;0;90;160mb\x1b[92;49mc\x1b[0m\n";
        assert_eq!(lines(&drawn, Some(Colors::AfterBasic)), after_basic);
    }

    /// What is behind a space is seen in color, and only there. A character two
    /// columns wide takes no space after it, at the end of a line either.
    #[test]
    fn a_line_ends_with_the_last_cell_that_shows_something() {
        let behind = Style::new().bg(Color::Rgb(1, 2, 3));
        let drawn = cells(6, &[&[("x ", Style::new()), (" ", behind)], &[("名a名", Style::new())]]);
        assert_eq!(lines(&drawn, Some(Colors::Own)), "x \x1b[48;2;1;2;3m \x1b[0m\n名a名\n");
        assert_eq!(lines(&drawn, None), "x\n名a名\n");
    }

    /// Whatever a cell holds, a terminal finds nothing to act on but the colors.
    #[test]
    fn a_control_character_of_a_cell_is_left_out() {
        let mut drawn = cells(4, &[&[("abcd", RED)]]);
        for (x, hostile) in ["\u{1b}", "\u{202e}", "\n"].into_iter().enumerate() {
            drawn[(x as u16, 0)].set_symbol(hostile);
        }
        assert_eq!(lines(&drawn, Some(Colors::Own)), "\x1b[38;2;200;0;1m   d\x1b[0m\n");
        assert_eq!(lines(&drawn, None), "   d\n");
    }
}
