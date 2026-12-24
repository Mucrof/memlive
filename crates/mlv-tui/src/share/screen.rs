//! A screen of the interface as a picture: an SVG that any browser opens,
//! or a page that holds the same picture and its text.
//!
//! # Shapes and text
//!
//! What memlive draws leans on the terminal's cells: the bars of the map, the
//! dots of the curves and the borders join across them. A browser takes its
//! fonts where it finds them, and takes a character that one of them lacks
//! from another, of another width. So the picture depends on no font for
//! its layout:
//!
//! - Blocks, borders, braille and the usual marks (`■`, `▶`) are drawn as
//!   shapes, in whole units of a cell of 8 by 16.
//! - ASCII is written a run of words at a time, at the cell it starts in and
//!   told how wide it is, so that it ends at its last cell in any font.
//! - Any other character is an element of its own, in the middle of its
//!   cell.
//!
//! Shapes of one color are one path, and shapes that touch in a row are one
//! shape, which keeps a screen full of colored cells to some ten
//! kilobytes.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use ratatui::backend::TestBackend;
use ratatui::buffer::{Buffer, Cell};
use ratatui::style::Modifier;
use ratatui::text::Span;
use ratatui::{Frame, Terminal};

use crate::graphics::without_images;
use crate::share::theme::{BACKGROUND, FOREGROUND, Rgb, hex, mix, rgb};
use crate::share::{escaped, page_head};

/// A cell's size, in the picture's units: eighths of both are whole.
const CELL: (u32, u32) = (8, 16);

/// How far below the top of its cell text stands.
const BASELINE: u32 = 12;

/// Around the cells, on each side.
const MARGIN: u32 = 12;

/// The fonts asked for: what each system has for its terminals, then
/// whatever the browser uses for code.
const FONTS: &str = "ui-monospace, SFMono-Regular, Menlo, Consolas, 'DejaVu Sans Mono', 'Liberation Mono', monospace";

/// How much darker than its color dimmed text is.
const DIMMED: f64 = 0.4;

/// A screen, to save as a picture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Screen {
    /// The cells as the interface drew them.
    pub cells: Buffer,
    /// Of which program and moment it is, for the file's title.
    pub title: String,
}

impl Screen {
    /// The screen as an SVG file.
    pub fn svg(&self) -> String {
        let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
        self.write_svg(&mut out);
        out
    }

    /// The screen as a page: the picture, and below it the same text to
    /// copy from or to have read aloud.
    pub fn html(&self) -> String {
        let styles = "\
body { margin: 0; padding: 16px; background: #18181c; color: #cccccc; font: 15px/1.5 system-ui, sans-serif; }
svg { display: block; max-width: 100%; height: auto; }
details { margin: 16px 12px; }
summary { cursor: pointer; }
pre { font: 13px/1.25 ui-monospace, Menlo, Consolas, 'DejaVu Sans Mono', monospace; overflow-x: auto; }
";
        let mut out = page_head(&self.title, styles);
        self.write_svg(&mut out);
        out.push_str("<details>\n<summary>The same screen as text</summary>\n<pre>\n");
        out.push_str(&self.text().lines().map(escaped).collect::<Vec<_>>().join("\n"));
        out.push_str("\n</pre>\n</details>\n</body>\n</html>\n");
        out
    }

    /// The characters of the screen, a line for each row, without the
    /// spaces at their ends.
    pub fn text(&self) -> String {
        let mut out = String::new();
        for y in self.cells.area.top()..self.cells.area.bottom() {
            let mut line = String::new();
            let mut x = self.cells.area.left();
            while x < self.cells.area.right() {
                let cell = &self.cells[(x, y)];
                line.push_str(cell.symbol());
                x += columns(cell);
            }
            out.push_str(line.trim_end());
            out.push('\n');
        }
        out
    }

    /// The `<svg>` element, for a file of its own or for a page.
    fn write_svg(&self, out: &mut String) {
        let area = self.cells.area;
        let (width, height) = (area.width as u32 * CELL.0 + 2 * MARGIN, area.height as u32 * CELL.1 + 2 * MARGIN);
        let mut picture = Picture::default();
        for y in 0..area.height {
            picture.row(&self.cells, y);
        }
        let _ = write!(
            out,
            "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{width}\" height=\"{height}\" \
             viewBox=\"0 0 {width} {height}\">\n<title>{}</title>\n\
             <rect width=\"{width}\" height=\"{height}\" rx=\"6\" fill=\"{}\"/>\n",
            escaped(&self.title),
            hex(BACKGROUND)
        );
        picture.write(out);
        out.push_str("</svg>\n");
    }
}

/// What `draw` draws on a terminal of `size`, columns and rows, drawn off
/// the screen: characters only, without the images a terminal may show.
pub fn off_screen(size: (u16, u16), draw: impl FnOnce(&mut Frame)) -> Buffer {
    let Ok(mut terminal) = Terminal::new(TestBackend::new(size.0, size.1));
    let Ok(drawn) = without_images(|| terminal.draw(draw));
    drawn.buffer.clone()
}

/// How many columns the terminal gives a cell's symbol.
pub(super) fn columns(cell: &Cell) -> u16 {
    let symbol = cell.symbol();
    if symbol.len() == 1 { 1 } else { Span::raw(symbol).width().clamp(1, 2) as u16 }
}

/// What tells one piece of text from another: elements that share it are
/// written together.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Ink {
    color: Rgb,
    bold: bool,
    italic: bool,
}

/// How a cell is drawn, with the terminal's defaults and its reversal of
/// colors worked out.
struct Look {
    ink: Ink,
    /// The color behind it; `None` for the terminal's background.
    behind: Option<Rgb>,
    underlined: bool,
    crossed_out: bool,
}

impl Look {
    fn of(cell: &Cell) -> Look {
        let (mut color, mut behind) = (rgb(cell.fg).unwrap_or(FOREGROUND), rgb(cell.bg));
        let has = |m: Modifier| cell.modifier.contains(m);
        if has(Modifier::REVERSED) {
            (color, behind) = (behind.unwrap_or(BACKGROUND), Some(color));
        }
        if has(Modifier::DIM) {
            color = mix(color, behind.unwrap_or(BACKGROUND), DIMMED);
        }
        Look {
            ink: Ink { color, bold: has(Modifier::BOLD), italic: has(Modifier::ITALIC) },
            behind,
            underlined: has(Modifier::UNDERLINED),
            crossed_out: has(Modifier::CROSSED_OUT),
        }
    }
}

/// The picture's elements, by what they share: what lies behind the cells,
/// the shapes over it, then the text.
#[derive(Default)]
struct Picture {
    behind: Shapes,
    shapes: Shapes,
    texts: BTreeMap<Ink, String>,
}

impl Picture {
    /// Adds row `row` of the cells.
    fn row(&mut self, cells: &Buffer, row: u16) {
        let (left, width) = (cells.area.left(), cells.area.width);
        let mut run = Run::default();
        let mut column = 0;
        while column < width {
            let cell = &cells[(left + column, cells.area.top() + row)];
            let columns = columns(cell).min(width - column);
            let look = Look::of(cell);
            let (x, y) = (MARGIN + column as u32 * CELL.0, MARGIN + row as u32 * CELL.1);
            let wide = columns as u32 * CELL.0;
            if let Some(color) = look.behind {
                self.behind.rect(color, x, y, wide, CELL.1);
            }
            if look.underlined {
                self.shapes.rect(look.ink.color, x, y + BASELINE + 2, wide, 1);
            }
            if look.crossed_out {
                self.shapes.rect(look.ink.color, x, y + CELL.1 / 2, wide, 1);
            }
            let symbol = cell.symbol();
            match symbol.as_bytes() {
                [b' '..=b'~'] => self.ascii(&mut run, symbol, (x, y), look.ink),
                _ => {
                    self.end(&mut run);
                    if !self.shape(symbol, (x, y), &look) {
                        self.glyph(symbol, (x + wide / 2, y), look.ink);
                    }
                }
            }
            column += columns;
        }
        self.end(&mut run);
    }

    /// Adds an ASCII character at `(x, y)` to the run of words, which ends
    /// where its ink changes and where two spaces follow each other: a
    /// browser makes one of them.
    fn ascii(&mut self, run: &mut Run, symbol: &str, at: (u32, u32), ink: Ink) {
        let blank = symbol == " ";
        if blank && (run.text.is_empty() || run.text.ends_with(' ')) {
            return self.end(run);
        }
        // A space shows none: it keeps the run whatever its own.
        if !blank && run.ink != Some(ink) {
            self.end(run);
        }
        if run.text.is_empty() {
            *run = Run { text: String::new(), at, ink: Some(ink) };
        }
        run.text.push_str(symbol);
    }

    /// Writes the run of words, and starts another.
    fn end(&mut self, run: &mut Run) {
        let run = std::mem::take(run);
        let text = run.text.trim_end();
        let Some(ink) = run.ink.filter(|_| !text.is_empty()) else { return };
        let (x, y) = run.at;
        let out = self.texts.entry(ink).or_default();
        let _ = write!(out, "<text x=\"{x}\" y=\"{}\"", y + BASELINE);
        if text.len() > 1 {
            let _ = write!(out, " textLength=\"{}\"", text.len() as u32 * CELL.0);
        }
        let _ = writeln!(out, ">{}</text>", escaped(text));
    }

    /// Writes a character that is no ASCII, centered at `middle`.
    fn glyph(&mut self, symbol: &str, (middle, y): (u32, u32), ink: Ink) {
        if symbol.trim().is_empty() {
            return;
        }
        // The variation selector asks for the plain character where a
        // browser would draw an emoji.
        let plain = if symbol == "⚠" { "\u{fe0e}" } else { "" };
        let out = self.texts.entry(ink).or_default();
        let _ = writeln!(
            out,
            "<text x=\"{middle}\" y=\"{}\" text-anchor=\"middle\">{}{plain}</text>",
            y + BASELINE,
            escaped(symbol)
        );
    }

    /// Draws `symbol` at `(x, y)` as a shape; false if it is to be written.
    fn shape(&mut self, symbol: &str, (x, y): (u32, u32), look: &Look) -> bool {
        let mut chars = symbol.chars();
        let (Some(c), None) = (chars.next(), chars.next()) else { return false };
        let (w, h) = CELL;
        let s = &mut self.shapes;
        let ink = look.ink.color;
        match c {
            // Half blocks and the eighths of a block, from below and from
            // the left.
            '▀' => s.rect(ink, x, y, w, h / 2),
            '▁'..='█' => {
                let high = (c as u32 - '▀' as u32) * h / 8;
                s.rect(ink, x, y + h - high, w, high);
            }
            '▉'..='▏' => s.rect(ink, x, y, w - (c as u32 - '█' as u32) * w / 8, h),
            '▐' => s.rect(ink, x + w / 2, y, w / 2, h),
            '▔' => s.rect(ink, x, y, w, h / 8),
            '▕' => s.rect(ink, x + w - w / 8, y, w / 8, h),
            // Shades let a part of what lies behind through.
            '░'..='▓' => {
                let share = (c as u32 - '░' as u32 + 1) as f64 / 4.0;
                s.rect(mix(look.behind.unwrap_or(BACKGROUND), ink, share), x, y, w, h);
            }
            '▖'..='▟' => {
                // The quarters each fills: upper left 1, upper right 2,
                // lower left 4, lower right 8.
                const FILLED: [u8; 10] = [4, 8, 1, 13, 9, 7, 11, 2, 6, 14];
                let filled = FILLED[(c as u32 - '▖' as u32) as usize];
                for (i, (dx, dy)) in [(0, 0), (w / 2, 0), (0, h / 2), (w / 2, h / 2)].into_iter().enumerate() {
                    if filled & (1 << i) != 0 {
                        s.rect(ink, x + dx, y + dy, w / 2, h / 2);
                    }
                }
            }
            '\u{2800}'..='\u{28ff}' => {
                // Which dot each bit of the character stands for, as
                // (column, row).
                const DOTS: [(u32, u32); 8] = [(0, 0), (0, 1), (0, 2), (1, 0), (1, 1), (1, 2), (0, 3), (1, 3)];
                let bits = c as u32 - 0x2800;
                for (i, (column, row)) in DOTS.into_iter().enumerate() {
                    if bits & (1 << i) != 0 {
                        s.lone_rect(ink, x + 1 + column * 4, y + 1 + row * 4, 2, 2);
                    }
                }
            }
            '┄' => [0, 3, 6].into_iter().for_each(|dx| s.rect(ink, x + dx, y + h / 2, if dx < 6 { 2 } else { 1 }, 1)),
            '╱' => s.path(ink, format_args!("M{} {y}h1l-7 16h-1z", x + 7)),
            '╲' => s.path(ink, format_args!("M{x} {y}h1l7 16h-1z")),
            '■' => s.rect(ink, x + 1, y + 5, 6, 6),
            '❚' => s.rect(ink, x + 2, y + 2, 4, 12),
            '●' => s.path(ink, format_args!("M{} {}a3 3 0 1 0 6 0a3 3 0 1 0-6 0z", x + 1, y + 8)),
            // The hole goes round the other way.
            '○' => s.path(
                ink,
                format_args!(
                    "M{} {}a3 3 0 1 0 6 0a3 3 0 1 0-6 0zM{} {}a2 2 0 1 1 4 0a2 2 0 1 1-4 0z",
                    x + 1,
                    y + 8,
                    x + 2,
                    y + 8
                ),
            ),
            '◆' => s.path(ink, format_args!("M{} {}l4 4-4 4-4-4z", x + 4, y + 4)),
            '▲' => s.path(ink, format_args!("M{} {}l4 8h-8z", x + 4, y + 4)),
            '▼' => s.path(ink, format_args!("M{x} {}h8l-4 8z", y + 4)),
            '▶' => s.path(ink, format_args!("M{} {}l7 4-7 4z", x + 1, y + 4)),
            '◀' => s.path(ink, format_args!("M{} {}l-7 4 7 4z", x + 7, y + 4)),
            '▸' => s.path(ink, format_args!("M{} {}l5 4-5 4z", x + 2, y + 4)),
            '▾' => s.path(ink, format_args!("M{x} {}h8l-4 5z", y + 6)),
            '◂' => s.path(ink, format_args!("M{} {}l-5 4 5 4z", x + 6, y + 4)),
            c => {
                let Some(arms) = arms(c) else { return false };
                s.arms(ink, arms, x, y);
            }
        }
        true
    }

    fn write(self, out: &mut String) {
        self.behind.write(out);
        self.shapes.write(out);
        let _ = writeln!(out, "<g font-family=\"{FONTS}\" font-size=\"13.3\">");
        for (ink, elements) in self.texts {
            let _ = write!(out, "<g fill=\"{}\"", hex(ink.color));
            if ink.bold {
                out.push_str(" font-weight=\"bold\"");
            }
            if ink.italic {
                out.push_str(" font-style=\"italic\"");
            }
            let _ = writeln!(out, ">\n{elements}</g>");
        }
        out.push_str("</g>\n");
    }
}

/// Words of one ink in a row, as far as they have been read.
#[derive(Default)]
struct Run {
    text: String,
    /// The corner of the cell it starts in.
    at: (u32, u32),
    ink: Option<Ink>,
}

/// Shapes by their color.
#[derive(Default)]
struct Shapes(BTreeMap<Rgb, Layer>);

/// The shapes of one color, as path data.
#[derive(Default)]
struct Layer {
    rects: String,
    /// Those with slanted or round sides.
    others: String,
    /// The latest rectangle (x, y, width, height), which the next may
    /// extend.
    open: Option<(u32, u32, u32, u32)>,
}

impl Layer {
    fn close(&mut self) {
        if let Some((x, y, w, h)) = self.open.take() {
            let _ = write!(self.rects, "M{x} {y}h{w}v{h}h-{w}z");
        }
    }
}

impl Shapes {
    /// A rectangle. One that starts where the latest of its color ends, as
    /// high and at the same height, extends it.
    fn rect(&mut self, color: Rgb, x: u32, y: u32, w: u32, h: u32) {
        let layer = self.0.entry(color).or_default();
        if let Some((from, at, wide, high)) = &mut layer.open
            && (*at, *high) == (y, h)
            && (*from..=*from + *wide).contains(&x)
        {
            *wide = (*wide).max(x + w - *from);
            return;
        }
        layer.close();
        layer.open = Some((x, y, w, h));
    }

    /// A rectangle that no other extends.
    fn lone_rect(&mut self, color: Rgb, x: u32, y: u32, w: u32, h: u32) {
        let _ = write!(self.0.entry(color).or_default().rects, "M{x} {y}h{w}v{h}h-{w}z");
    }

    /// Any other shape, as path data.
    fn path(&mut self, color: Rgb, data: std::fmt::Arguments) {
        let _ = self.0.entry(color).or_default().others.write_fmt(data);
    }

    /// Lines from the middle of the cell at `(x, y)` to its sides, as thick as
    /// `arms` says. Those along the row go on in the next cell.
    fn arms(&mut self, color: Rgb, [left, up, right, down]: [u32; 4], x: u32, y: u32) {
        let (w, h) = CELL;
        let (middle, center) = (x + w / 2, y + h / 2);
        // Each line starts beyond the middle, so that a corner is full.
        let across = left.max(right);
        let along = up.max(down);
        if left > 0 {
            self.rect(color, x, center - left / 2, w / 2 + 1, left);
        }
        if right > 0 {
            let from = middle - along / 2;
            self.rect(color, from, center - right / 2, x + w - from, right);
        }
        if up > 0 {
            self.lone_rect(color, middle - up / 2, y, up, h / 2 + 1);
        }
        if down > 0 {
            let from = center - across / 2;
            self.lone_rect(color, middle - down / 2, from, down, y + h - from);
        }
    }

    fn write(self, out: &mut String) {
        for (color, mut layer) in self.0 {
            layer.close();
            let fill = hex(color);
            if !layer.rects.is_empty() {
                // Edges on whole pixels: neighbours would show a seam.
                let _ = writeln!(out, "<path fill=\"{fill}\" shape-rendering=\"crispEdges\" d=\"{}\"/>", layer.rects);
            }
            if !layer.others.is_empty() {
                let _ = writeln!(out, "<path fill=\"{fill}\" d=\"{}\"/>", layer.others);
            }
        }
    }
}

/// How thick the lines of a box-drawing character are, from the middle of
/// its cell to the left, up, right and down; `None` for another
/// character.
fn arms(c: char) -> Option<[u32; 4]> {
    Some(match c {
        '─' => [1, 0, 1, 0],
        '━' => [2, 0, 2, 0],
        '│' => [0, 1, 0, 1],
        '┃' => [0, 2, 0, 2],
        '┌' | '╭' => [0, 0, 1, 1],
        '┐' | '╮' => [1, 0, 0, 1],
        '└' | '╰' => [0, 1, 1, 0],
        '┘' | '╯' => [1, 1, 0, 0],
        '├' => [0, 1, 1, 1],
        '┤' => [1, 1, 0, 1],
        '┬' => [1, 0, 1, 1],
        '┴' => [1, 1, 1, 0],
        '┼' => [1, 1, 1, 1],
        '╴' => [1, 0, 0, 0],
        '╵' => [0, 1, 0, 0],
        '╶' => [0, 0, 1, 0],
        '╷' => [0, 0, 0, 1],
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use ratatui::layout::Rect;
    use ratatui::style::{Color, Style};

    use super::*;

    fn screen(lines: &[(&str, Style)]) -> Screen {
        let width = lines.iter().map(|(l, _)| Span::raw(*l).width()).max().unwrap_or(0) as u16;
        let mut cells = Buffer::empty(Rect::new(0, 0, width, lines.len() as u16));
        for (y, (line, style)) in lines.iter().enumerate() {
            cells.set_string(0, y as u16, line, *style);
        }
        Screen { cells, title: "memlive: a \"program\" <b>".into() }
    }

    /// A rectangle as path data: its corner, its width and its height.
    fn rect(x: u32, y: u32, w: u32, h: u32) -> String {
        format!("M{x} {y}h{w}v{h}h-{w}z")
    }

    /// The rectangles of one color.
    fn rects(color: &str, data: &str) -> String {
        format!("<path fill=\"{color}\" shape-rendering=\"crispEdges\" d=\"{data}\"/>")
    }

    /// Words are written at the cell they start in and told their width, so
    /// that they end at theirs whatever font draws them; two spaces, which a
    /// browser makes one, part them.
    #[test]
    fn text_is_placed_by_cells() {
        let svg = screen(&[("ab cd   e", Style::new())]).svg();
        assert!(svg.contains("<text x=\"12\" y=\"24\" textLength=\"40\">ab cd</text>"), "{svg}");
        assert!(svg.contains("<text x=\"76\" y=\"24\">e</text>"), "{svg}");
        assert!(svg.contains("<title>memlive: a &quot;program&quot; &lt;b&gt;</title>"), "{svg}");
    }

    /// The map's bars are shapes of their height, one for cells of one
    /// color side by side, over what lies behind them.
    #[test]
    fn bars_are_shapes_that_join() {
        let style = Style::new().fg(Color::Rgb(1, 2, 3)).bg(Color::Rgb(4, 5, 6));
        let svg = screen(&[("▄▄▄", style)]).svg();
        assert!(svg.contains(&rects("#040506", &rect(12, 12, 24, 16))), "{svg}");
        assert!(svg.contains(&rects("#010203", &rect(12, 20, 24, 8))), "{svg}");
        assert!(!svg.contains("<text"), "{svg}");
    }

    /// Reversed colors are exchanged, those the terminal chooses too.
    #[test]
    fn reversed_text_is_dark_on_light() {
        let svg = screen(&[("x", Style::new().reversed())]).svg();
        assert!(svg.contains(&rects("#cccccc", &rect(12, 12, 8, 16))), "{svg}");
        assert!(svg.contains("<g fill=\"#18181c\">\n<text x=\"12\" y=\"24\">x</text>"), "{svg}");
    }

    /// Every border joins the next cell's: the lines of a corner reach its
    /// sides, and their parts along the row are one.
    #[test]
    fn borders_join() {
        let svg = screen(&[("┌─┐", Style::new())]).svg();
        assert!(svg.contains(&rect(16, 20, 17, 1)), "from the middle of the first cell to that of the last: {svg}");
        assert!(svg.contains(&rect(16, 20, 1, 8)) && svg.contains(&rect(32, 20, 1, 8)), "{svg}");
    }

    /// A character of two columns takes both, and what follows keeps its
    /// place.
    #[test]
    fn wide_characters_take_two_cells() {
        let s = screen(&[("名x", Style::new().bg(Color::Red))]);
        let svg = s.svg();
        assert!(svg.contains("<text x=\"20\" y=\"24\" text-anchor=\"middle\">名</text>"), "{svg}");
        assert!(svg.contains("<text x=\"28\" y=\"24\">x</text>"), "{svg}");
        assert!(svg.contains(&rect(12, 12, 24, 16)), "{svg}");
        assert_eq!(s.text(), "名x\n");
    }

    /// The page holds the text of the screen too, and nothing of either is
    /// markup.
    #[test]
    fn a_page_holds_the_picture_and_its_text() {
        let html = screen(&[("<i>&", Style::new()), ("end", Style::new())]).html();
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains("<pre>\n&lt;i&gt;&amp;\nend\n</pre>"), "{html}");
        assert!(html.contains("default-src 'none'"), "{html}");
        assert!(!html.contains("<i>") && !html.contains("<script"), "{html}");
    }
}
