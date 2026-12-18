//! The colors of a terminal, for the files that show a screen.
//!
//! The interface leaves some colors to the terminal: the default text and
//! background, and the sixteen a program asks for by name. A file has no
//! terminal to ask, so these are fixed, for a picture and a cast alike:
//! xterm's sixteen on a dark gray.

use ratatui::style::Color;

/// A color as red, green and blue.
pub type Rgb = (u8, u8, u8);

/// The terminal's background.
pub const BACKGROUND: Rgb = (24, 24, 28);

/// The terminal's text, where nothing colors it.
pub const FOREGROUND: Rgb = (204, 204, 204);

/// The sixteen colors with names, in the order of their numbers, and how
/// they are drawn.
pub const NAMED: [(Color, Rgb); 16] = [
    (Color::Black, (0, 0, 0)),
    (Color::Red, (205, 0, 0)),
    (Color::Green, (0, 205, 0)),
    (Color::Yellow, (205, 205, 0)),
    (Color::Blue, (0, 0, 238)),
    (Color::Magenta, (205, 0, 205)),
    (Color::Cyan, (0, 205, 205)),
    (Color::Gray, (229, 229, 229)),
    (Color::DarkGray, (127, 127, 127)),
    (Color::LightRed, (255, 0, 0)),
    (Color::LightGreen, (0, 255, 0)),
    (Color::LightYellow, (255, 255, 0)),
    (Color::LightBlue, (92, 92, 255)),
    (Color::LightMagenta, (255, 0, 255)),
    (Color::LightCyan, (0, 255, 255)),
    (Color::White, (255, 255, 255)),
];

/// `color` as it is drawn; `None` for the terminal's default, which depends
/// on what it is the color of.
pub fn rgb(color: Color) -> Option<Rgb> {
    let n = match color {
        Color::Rgb(r, g, b) => return Some((r, g, b)),
        Color::Indexed(n) => n,
        color => number(color)?,
    };
    Some(match n {
        0..=15 => NAMED[n as usize].1,
        // A cube of six levels for each of red, green and blue.
        16..=231 => {
            let level = |v: u8| if v == 0 { 0 } else { 55 + 40 * v };
            let n = n - 16;
            (level(n / 36), level(n / 6 % 6), level(n % 6))
        }
        232..=255 => {
            let v = 8 + 10 * (n - 232);
            (v, v, v)
        }
    })
}

/// The number of a color with a name, 0 to 15.
pub fn number(color: Color) -> Option<u8> {
    NAMED.iter().position(|(named, _)| *named == color).map(|n| n as u8)
}

/// `a` with `share` (0 to 1) of `b` mixed in.
pub fn mix(a: Rgb, b: Rgb, share: f64) -> Rgb {
    let part = |a: u8, b: u8| (a as f64 + (b as f64 - a as f64) * share).round() as u8;
    (part(a.0, b.0), part(a.1, b.1), part(a.2, b.2))
}

/// `color` as HTML, SVG and casts write it: `#18181c`.
pub fn hex((r, g, b): Rgb) -> String {
    format!("#{r:02x}{g:02x}{b:02x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_numbered_colors_are_the_terminals() {
        assert_eq!(rgb(Color::Reset), None);
        assert_eq!(rgb(Color::White), Some((255, 255, 255)));
        assert_eq!(rgb(Color::Indexed(1)), rgb(Color::Red));
        assert_eq!(rgb(Color::Indexed(16)), Some((0, 0, 0)));
        assert_eq!(rgb(Color::Indexed(209)), Some((255, 135, 95)), "the trend's orange");
        assert_eq!(rgb(Color::Indexed(231)), Some((255, 255, 255)));
        assert_eq!(rgb(Color::Indexed(244)), Some((128, 128, 128)), "the gray of what is dimmed");
        assert_eq!(rgb(Color::Indexed(255)), Some((238, 238, 238)));
        assert_eq!(rgb(Color::Rgb(1, 2, 3)), Some((1, 2, 3)));
        assert_eq!(hex((24, 24, 28)), "#18181c");
        assert_eq!(mix((0, 0, 0), (200, 100, 50), 0.5), (100, 50, 25));
    }
}
