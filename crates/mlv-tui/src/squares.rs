//! The squares that stand for memory: how large they are on the screen, and how
//! each is drawn.
//!
//! How much memory a square stands for is the granularity (`+`, `-`). Its size on
//! the screen (`*`, `_`) is for the eyes: larger squares are easier to see, and
//! fewer of them fit.
//!
//! A character is about twice as high as it is wide, so a square takes twice as
//! many columns as rows. From one size to the next both double, so that a row of
//! squares takes the same columns at each.
//!
//! # The larger ones
//!
//! A square of four columns or more has a body and a gap, by which squares of one
//! color can be counted. The gap is the last column and the upper half of the
//! first row, which are as wide as each other: the body is a square too, whose
//! edges are straight at every height of its bar. A thinner gap would need a
//! character that leaves out a sliver at its top and one at its side, and there is
//! none.
//!
//! In the gap run the outlines of mappings. The frame of the cursor takes the gap
//! and as much of the body, whose bar stays to be seen inside.

use ratatui::buffer::Buffer;
use ratatui::style::{Color, Style};

use crate::paint::FillLevel;
use crate::ui::put;

/// The fewest squares in a row, and rows of them, that a size larger than the
/// normal one is used with: fewer show nothing of how memory is laid out.
const FEWEST: (u16, u16) = (8, 2);

/// Says how large the cells are at the start, for who needs them larger each time:
/// how many times as wide and high as normal ones.
const VARIABLE: &str = "MEMLIVE_CELL_SCALE";

/// The mark of a square that held the contents `/` looked for.
pub const HIT: &str = "•";

/// The ghost of freed memory where nothing lives now (`F`): the two sides of a
/// square.
pub const GHOST: (&str, &str) = ("▏", "▕");

/// How large a square is on the screen, the smallest first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SquareSize {
    /// One column by half a row (`D`), which has room for a color alone.
    Dense,
    /// Two columns by one row.
    #[default]
    Normal,
    /// Four columns by two rows.
    Double,
    /// Eight columns by four rows.
    Fourfold,
    /// Sixteen columns by eight rows.
    Eightfold,
}

impl SquareSize {
    pub const ALL: [SquareSize; 5] =
        [SquareSize::Dense, SquareSize::Normal, SquareSize::Double, SquareSize::Fourfold, SquareSize::Eightfold];

    /// The columns of the screen that a square takes.
    pub fn columns(self) -> u16 {
        1 << self as u16
    }

    /// The rows of the screen that a row of squares takes. Two rows of dense ones
    /// share one.
    pub fn rows(self) -> u16 {
        (self.columns() / 2).max(1)
    }

    pub fn is_dense(self) -> bool {
        self == SquareSize::Dense
    }

    /// Whether a square has a body and a gap around it.
    pub fn is_large(self) -> bool {
        self > SquareSize::Normal
    }

    pub fn larger(self) -> Option<SquareSize> {
        SquareSize::ALL.get(self as usize + 1).copied()
    }

    pub fn smaller(self) -> Option<SquareSize> {
        SquareSize::ALL.get((self as usize).checked_sub(1)?).copied()
    }

    /// The next size, if there is one that fits in `room`, the columns and rows of the
    /// screen, and what to tell the user of the key for it (`*` or `_`).
    pub(crate) fn next(self, larger: bool, room: Option<(u16, u16)>) -> (Option<SquareSize>, String) {
        let Some(next) = (if larger { self.larger() } else { self.smaller() }) else {
            let said = match larger {
                true => "the cells can't get any larger (_: smaller)",
                false => "the cells can't get any smaller (*: larger)",
            };
            return (None, said.into());
        };
        if room.is_some_and(|(columns, rows)| !next.fits(columns, rows)) {
            let said = "this terminal is too small for larger cells: 2 rows of 8 must fit (_: smaller)";
            return (None, said.into());
        }
        let said = match next {
            SquareSize::Dense => "dense mode: cells half as large, which only show colors (*: larger)".into(),
            SquareSize::Normal => "the cells have their normal size (*: larger, _: smaller)".into(),
            _ => {
                let times = next.columns() / SquareSize::Normal.columns();
                format!("the cells are now {times} times as wide and high as normal (*: larger, _: smaller)")
            }
        };
        (Some(next), said)
    }

    /// Whether enough squares of this size fit in `columns` and `rows` of the
    /// screen. The two smallest are used wherever there is room for any.
    pub fn fits(self, columns: u16, rows: u16) -> bool {
        !self.is_large() || (columns / self.columns() >= FEWEST.0 && rows / self.rows() >= FEWEST.1)
    }

    /// This size, or the largest below it that fits in `columns` and `rows`.
    pub fn at_most(self, columns: u16, rows: u16) -> SquareSize {
        let mut size = self;
        while !size.fits(columns, rows) {
            size = size.smaller().unwrap_or_default();
        }
        size
    }

    /// The size that memlive starts with: what `MEMLIVE_CELL_SCALE` asks for, or
    /// the normal one. An error, as a sentence, if that names no size.
    pub(crate) fn at_start() -> Result<SquareSize, String> {
        let asked = crate::elevated::variable(VARIABLE);
        asked.map_or(Ok(SquareSize::Normal), |times| SquareSize::from_scale(&times.to_string_lossy()))
    }

    /// The size that is `times` as wide and as high as the normal one.
    fn from_scale(times: &str) -> Result<SquareSize, String> {
        match times.trim() {
            "" | "1" => Ok(SquareSize::Normal),
            "2" => Ok(SquareSize::Double),
            "4" => Ok(SquareSize::Fourfold),
            "8" => Ok(SquareSize::Eightfold),
            _ => Err(format!("{VARIABLE} must be 1, 2, 4 or 8, not \"{times}\", so the cells have their normal size")),
        }
    }

    /// The row of a square, from its first one down, that is in the middle of its
    /// body: where its marks and its row's address go.
    pub fn middle(self) -> u16 {
        self.rows() / 2
    }

    /// The column and row of a square that its mark stands in.
    pub fn mark(self) -> (u16, u16) {
        if self.is_large() { ((self.columns() - 1) / 2, self.middle()) } else { (0, 0) }
    }
}

/// What a square shows.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Face {
    /// Nothing is there.
    Nothing(Color),
    /// A bar that takes `share` of the square from below: from 0, drawn as a dot,
    /// to 1, all of it.
    Bar { color: Color, share: f64 },
    /// The same bar on another color, which fills the rest of the square.
    Over { color: Color, share: f64, rest: Color },
    /// `╱╱`: memory in use, of which is not known what it holds.
    Hatched(Color),
    /// `??`: nothing is known of it yet.
    Unknown(Color),
    /// `▸◂`: a thread's stack pointer is in it.
    Pointer(Color),
    /// Only its outline: something was here a moment ago.
    Ghost(Color),
    /// A frame, as the cursor's, around the color of what is there, if anything
    /// is, and the share of the square that it fills, and around the color of the
    /// rest, if that has one.
    Framed { frame: Frame, inside: Option<(Color, f64)>, rest: Option<Color> },
}

/// A frame that singles out one square.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame {
    pub color: Color,
    /// Its two sides where a square has room for nothing else, as `[]`, and their
    /// color on that of the frame.
    pub sides: (&'static str, &'static str),
    pub ink: Color,
}

/// Where another mapping begins next to a square: its outline is drawn there.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Edges {
    pub top: bool,
    pub right: bool,
    /// Whether an outline goes through the corner at the top right, which four
    /// squares meet in.
    pub corner: bool,
}

/// One square.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Square {
    pub face: Face,
    /// It gets the mark [`HIT`].
    pub hit: bool,
    pub edges: Edges,
    /// The color of the outlines between larger squares. Between those of the
    /// normal size, an outline is a sliver of the terminal's background.
    pub outline: Color,
}

impl Square {
    /// A square that shows `face` and nothing else.
    pub fn of(face: Face) -> Square {
        Square { face, hit: false, edges: Edges::default(), outline: Color::Reset }
    }

    /// Draws it with its first column and row at `(x, y)`. Dense squares share
    /// their characters: they are not drawn here.
    pub fn draw(&self, buf: &mut Buffer, (x, y): (u16, u16), size: SquareSize) {
        if size.is_large() {
            Large { buf, x, y, size }.draw(self);
        } else {
            self.draw_normal(buf, x, y);
        }
    }

    /// In two characters.
    fn draw_normal(&self, buf: &mut Buffer, x: u16, y: u16) {
        let white = Style::new().fg(Color::White);
        let ink = |color| Style::new().fg(color);
        let first = |mark: &'static str| if self.hit { HIT } else { mark };
        let (a, b) = match self.face {
            Face::Framed { frame, .. } => {
                let style = Style::new().fg(frame.ink).bg(frame.color).bold();
                ((frame.sides.0, style), (frame.sides.1, style))
            }
            Face::Nothing(color) => (("·", ink(color)), ("·", ink(color))),
            Face::Pointer(color) => {
                let style = white.bg(color).bold();
                ((first("▸"), style), ("◂", style))
            }
            Face::Ghost(color) => ((first(GHOST.0), ink(color)), (GHOST.1, ink(color))),
            Face::Over { color, share, rest } => {
                let level = FillLevel::of(share);
                // An empty bar is a dot, for which the rest leaves no room.
                let (glyph, style) = match level {
                    FillLevel::Empty => (FillLevel::Full.glyph(), ink(rest)),
                    _ => (level.glyph(), ink(color).bg(rest)),
                };
                let mark = (HIT, white.bg(if level == FillLevel::Full { color } else { rest }));
                (if self.hit { mark } else { (glyph, style) }, (glyph, style))
            }
            Face::Bar { color, .. } | Face::Hatched(color) | Face::Unknown(color) => {
                let glyph = self.face.glyph();
                let full = glyph == FillLevel::Full.glyph();
                let (a, b) = if full { self.edges.sliver() } else { (glyph, glyph) };
                // The mark stands on the square's color where that fills the
                // character.
                let mark = (HIT, white.bg(if full { color } else { Color::Reset }));
                (if self.hit { mark } else { (a, ink(color)) }, (b, ink(color)))
            }
        };
        put(buf, x, y, a.0, a.1);
        put(buf, x + 1, y, b.0, b.1);
    }
}

impl Face {
    /// The character that a square of the normal size is made of: its bar, or what
    /// stands for one.
    pub fn glyph(self) -> &'static str {
        match self {
            Face::Nothing(_) => "·",
            Face::Hatched(_) => "╱",
            Face::Unknown(_) => "?",
            Face::Bar { share, .. } | Face::Over { share, .. } => FillLevel::of(share).glyph(),
            Face::Pointer(_) | Face::Ghost(_) | Face::Framed { .. } => FillLevel::Full.glyph(),
        }
    }

    /// The color of what the square shows. Inside a frame there may be none.
    pub fn color(self) -> Option<Color> {
        match self {
            Face::Framed { inside, .. } => inside.map(|(color, _)| color),
            Face::Nothing(color)
            | Face::Bar { color, .. }
            | Face::Over { color, .. }
            | Face::Hatched(color)
            | Face::Unknown(color)
            | Face::Pointer(color)
            | Face::Ghost(color) => Some(color),
        }
    }

    /// The same with a frame around it. Its marks are left out, for which a frame
    /// has no room.
    pub fn framed(self, frame: Frame) -> Face {
        let inside = match self {
            Face::Nothing(_) => None,
            Face::Bar { color, share } | Face::Over { color, share, .. } => Some((color, share)),
            _ => self.color().map(|color| (color, 1.0)),
        };
        let rest = if let Face::Over { rest, .. } = self { Some(rest) } else { None };
        Face::Framed { frame, inside, rest }
    }

    /// The same in another color, as while a cell flashes.
    pub fn in_color(self, color: Color) -> Face {
        match self {
            Face::Nothing(_) => Face::Nothing(color),
            Face::Bar { share, .. } => Face::Bar { color, share },
            Face::Over { share, rest, .. } => Face::Over { color, share, rest },
            Face::Hatched(_) => Face::Hatched(color),
            Face::Unknown(_) => Face::Unknown(color),
            Face::Pointer(_) => Face::Pointer(color),
            Face::Ghost(_) => Face::Ghost(color),
            Face::Framed { frame, inside, rest } => {
                Face::Framed { frame, inside: inside.map(|(_, share)| (color, share)), rest }
            }
        }
    }
}

impl Edges {
    /// The two characters of a full square of the normal size, with an outline
    /// along its top edge and its right edge. The outline is the sliver of the
    /// character left empty, so it shows the terminal's background: a thin dark
    /// line, about two pixels in common fonts, exactly on the boundary between two
    /// mappings. "▇" leaves the top eighth of a character empty and "▊" the right
    /// quarter; characters are about twice as tall as wide, so both lines come out
    /// equally thin. A character cannot leave both slivers empty, so a square with
    /// both edges keeps the vertical line in its second character.
    fn sliver(self) -> (&'static str, &'static str) {
        match (self.right, self.top) {
            (false, false) => ("█", "█"),
            (false, true) => ("▇", "▇"),
            (true, false) => ("█", "▊"),
            (true, true) => ("▇", "▊"),
        }
    }
}

/// The eighths of a character, from below.
const EIGHTHS: [&str; 9] = [" ", "▁", "▂", "▃", "▄", "▅", "▆", "▇", "█"];

/// One of the larger squares, at its place on the screen.
struct Large<'b> {
    buf: &'b mut Buffer,
    x: u16,
    y: u16,
    size: SquareSize,
}

impl Large<'_> {
    fn draw(&mut self, square: &Square) {
        // A frame takes the gap, and the outlines in it.
        if let Face::Framed { frame, inside, rest } = square.face {
            return self.frame(frame.color, inside, rest);
        }
        self.outline(square.edges, square.outline);
        match square.face {
            Face::Over { color, share, rest } => {
                self.bar(rest, 1.0, None, square);
                if share > 0.0 {
                    self.bar(color, share, Some(rest), square);
                }
            }
            Face::Bar { color, share } if share > 0.0 => self.bar(color, share, None, square),
            Face::Bar { color, .. } | Face::Nothing(color) => self.mark("·", 0, color),
            Face::Hatched(color) => self.hatch(color),
            // Two of them side by side are off the middle by half a column.
            Face::Unknown(color) => (0..2).for_each(|column| self.mark("?", column, color)),
            Face::Pointer(color) => {
                self.bar(color, 1.0, None, square);
                self.mark("▸", -1, Color::White);
                self.mark("◂", 1, Color::White);
            }
            Face::Ghost(color) => self.ghost(color),
            Face::Framed { .. } => {}
        }
        if square.hit {
            self.mark(HIT, 0, Color::White);
        }
    }

    /// The columns and rows of the body, its half row at the top included.
    fn body(&self) -> (u16, u16) {
        (self.size.columns() - 1, self.size.rows())
    }

    fn put(&mut self, column: u16, row: u16, symbol: &str, style: Style) {
        put(self.buf, self.x + column, self.y + row, symbol, style);
    }

    /// The bar, in steps of an eighth of a row, over what fills the square `behind`
    /// it. One that is not full never looks so, nor empty.
    fn bar(&mut self, color: Color, share: f64, behind: Option<Color>, square: &Square) {
        let (columns, rows) = self.body();
        let full = rows * 8 - 4;
        let eighths = if share >= 1.0 { full } else { ((share * f64::from(full)) as u16).clamp(1, full - 1) };
        for row in 0..rows {
            let above = (rows - 1 - row) * 8;
            let mut part = eighths.saturating_sub(above).min(8);
            let mut style = Style::new().fg(color);
            match (row, part) {
                // Above the body is half a row of the gap. Between two colors there and
                // in the body, no character has room for the end of a bar.
                (0, 0..4) if square.edges.top || behind.is_some() => part = 0,
                // The outline takes the half above the body.
                (0, _) if square.edges.top => style = style.bg(square.outline),
                (0, _) => {}
                _ => style = behind.map_or(style, |behind| style.bg(behind)),
            }
            if part > 0 {
                (0..columns).for_each(|column| self.put(column, row, EIGHTHS[part as usize], style));
            }
        }
    }

    /// The hatching, in all rows but the one that the gap takes half of.
    fn hatch(&mut self, color: Color) {
        let (columns, rows) = self.body();
        for row in 1..rows {
            (0..columns).for_each(|column| self.put(column, row, "╱", Style::new().fg(color)));
        }
    }

    /// The outline of the body, inside it.
    fn ghost(&mut self, color: Color) {
        let (right, bottom) = (self.body().0 - 1, self.body().1 - 1);
        for row in 0..=bottom {
            for column in 0..=right {
                let symbol = match (column, row) {
                    (0, 0) => "┌",
                    (c, 0) if c == right => "┐",
                    (0, r) if r == bottom => "└",
                    (c, r) if c == right && r == bottom => "┘",
                    (_, r) if r == 0 || r == bottom => "─",
                    (c, _) if c == 0 || c == right => "│",
                    _ => continue,
                };
                self.put(column, row, symbol, Style::new().fg(color));
            }
        }
    }

    /// The outlines of mappings, in the gap. The half row above the body belongs
    /// to a character that shows the body too: [`Large::bar`] draws the outline
    /// behind it.
    fn outline(&mut self, edges: Edges, color: Color) {
        let (ink, behind) = (Style::new().fg(color), Style::new().bg(color));
        let (gap, rows) = self.body();
        if edges.top {
            (0..gap).for_each(|column| self.put(column, 0, "▀", ink));
        }
        match (edges.corner, edges.right) {
            (true, true) => self.put(gap, 0, " ", behind),
            (true, false) => self.put(gap, 0, "▀", ink),
            (false, true) => self.put(gap, 0, "▄", ink),
            (false, false) => {}
        }
        if edges.right {
            (1..rows).for_each(|row| self.put(gap, row, " ", behind));
        }
    }

    /// A frame as wide as the gap, around the color of the bar and as much of it as
    /// is there. The frame has characters in common with the bar, whose steps are
    /// half a row therefore. As without a frame, one that is not full never looks
    /// so, nor empty.
    fn frame(&mut self, color: Color, inside: Option<(Color, f64)>, rest: Option<Color>) {
        let (last, bottom) = (self.size.columns() - 1, self.size.rows() - 1);
        let halves = 2 * bottom;
        let (ink, filled) = match inside {
            Some((ink, share)) if share >= 1.0 => (ink, halves),
            Some((ink, share)) if share > 0.0 => (ink, ((share * f64::from(halves)) as u16).clamp(1, halves - 1)),
            _ => (Color::Reset, 0),
        };
        let rest = rest.unwrap_or(Color::Reset);
        for row in 0..=bottom {
            // The halves of the bar below this row's upper half, which is the
            // frame's in the first row, as the lower half is in the last.
            let below = 2 * (bottom - row);
            let behind = |filled: bool| Style::new().fg(color).bg(if filled { ink } else { rest });
            let (symbol, style) = match row {
                0 => ("▀", behind(filled == halves)),
                r if r == bottom => ("▄", behind(filled > 0)),
                _ if filled > below => ("█", Style::new().fg(ink)),
                _ if filled == below => ("▄", Style::new().fg(ink).bg(rest)),
                _ => (" ", Style::new().bg(rest)),
            };
            for column in 0..=last {
                let side = column == 0 || column == last;
                let (symbol, style) = if side { (" ", Style::new().bg(color)) } else { (symbol, style) };
                self.put(column, row, symbol, style);
            }
        }
        // In the smallest frame, both rows are the frame's.
        if let Some((ink, _)) = inside.filter(|_| filled == 0 && bottom > 1) {
            self.mark("·", 0, ink);
        }
    }

    /// A character in the middle of the body, or `columns` beside it, on the color
    /// that fills its place, if one does.
    fn mark(&mut self, symbol: &str, columns: i16, color: Color) {
        let (column, row) = self.size.mark();
        let at = (self.x + column.saturating_add_signed(columns), self.y + row);
        let Some(cell) = self.buf.cell(at) else { return };
        let behind = if cell.symbol() == FillLevel::Full.glyph() { cell.fg } else { cell.bg };
        put(self.buf, at.0, at.1, symbol, Style::new().fg(color).bg(behind));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::layout::Rect;

    const INK: Color = Color::Rgb(10, 200, 30);
    const LARGE: [SquareSize; 3] = [SquareSize::Double, SquareSize::Fourfold, SquareSize::Eightfold];

    /// `square` alone on the screen, with a column and a row to spare.
    fn drawn(square: Square, size: SquareSize) -> Buffer {
        let mut buf = Buffer::empty(Rect::new(0, 0, size.columns() + 1, size.rows() + 1));
        square.draw(&mut buf, (0, 0), size);
        buf
    }

    fn row(buf: &Buffer, y: u16) -> String {
        (0..buf.area.width).map(|x| buf[(x, y)].symbol()).collect()
    }

    fn bar(share: f64) -> Square {
        Square::of(Face::Bar { color: INK, share })
    }

    #[test]
    fn a_row_of_squares_takes_the_same_columns_at_every_size() {
        let sizes = SquareSize::ALL.map(|s| (s.columns(), s.rows()));
        assert_eq!(sizes, [(1, 1), (2, 1), (4, 2), (8, 4), (16, 8)]);
        assert_eq!(SquareSize::Dense.smaller(), None);
        assert_eq!(SquareSize::Eightfold.larger(), None);
        for pair in SquareSize::ALL.windows(2) {
            assert_eq!((pair[0].larger(), pair[1].smaller()), (Some(pair[1]), Some(pair[0])));
        }
    }

    #[test]
    fn a_size_needs_room_for_two_rows_of_eight() {
        use SquareSize::*;
        for (columns, rows, largest) in [
            (64, 11, Fourfold),
            (64, 7, Double),
            (63, 11, Double),
            (128, 16, Eightfold),
            (31, 40, Normal),
            (2, 1, Normal),
        ] {
            assert_eq!(Eightfold.at_most(columns, rows), largest, "{columns}x{rows}");
        }
        assert_eq!(Double.at_most(128, 40), Double, "no larger than asked for");
        assert_eq!(Dense.at_most(1, 1), Dense);
    }

    #[test]
    fn a_scale_names_a_size() {
        let named = ["1", "2", " 4 ", "8"].map(SquareSize::from_scale);
        assert_eq!(
            named,
            [SquareSize::Normal, SquareSize::Double, SquareSize::Fourfold, SquareSize::Eightfold].map(Ok)
        );
        assert_eq!(SquareSize::from_scale(""), Ok(SquareSize::Normal), "an empty variable is as good as none");
        assert!(["3", "16", "2x", "big"].iter().all(|text| SquareSize::from_scale(text).is_err()));
        assert_eq!(
            SquareSize::from_scale("3").unwrap_err(),
            "MEMLIVE_CELL_SCALE must be 1, 2, 4 or 8, not \"3\", so the cells have their normal size"
        );
    }

    /// The body has the same height in all of its columns, whatever the bar
    /// shows, and the gap beside it stays empty. As many heights as rows have
    /// eighths can be told apart.
    #[test]
    fn a_large_square_has_straight_edges_at_every_height() {
        for size in LARGE {
            let (body, rows) = (size.columns() as usize - 1, size.rows());
            let mut heights = Vec::new();
            for i in 1..=1000 {
                let buf = drawn(bar(f64::from(i) / 1000.0), size);
                let mut height = 0;
                for y in 0..rows {
                    let row: Vec<char> = row(&buf, y).chars().collect();
                    assert!(row[..body].iter().all(|c| *c == row[0]), "{size:?} {i}: {row:?}");
                    assert_eq!(row[body..], [' ', ' '], "{size:?} {i}");
                    height += EIGHTHS.iter().position(|e| e.starts_with(row[0])).expect("a part of a bar");
                }
                assert_eq!(row(&buf, rows).trim(), "", "it stays in its place");
                heights.push(height);
            }
            let full = rows as usize * 8 - 4;
            assert!(heights.is_sorted() && heights[0] == 1, "{size:?}");
            assert_eq!((heights[998], heights[999]), (full - 1, full), "only a whole share looks whole");
            heights.dedup();
            assert_eq!(heights.len(), full, "{size:?}");
        }
    }

    /// What the cell under the cursor shows stays to be seen inside its frame, its
    /// color and how high its bar is. The frame takes the square's place and no
    /// more.
    #[test]
    fn a_frame_leaves_the_bar_inside() {
        let frame = Frame { color: Color::Red, sides: ("[", "]"), ink: Color::White };
        // The half rows of a column that are in the bar's color, from the top.
        let halves = |buf: &Buffer, x: u16, rows: u16| -> Vec<bool> {
            let of = |y: u16| match (buf[(x, y)].symbol(), buf[(x, y)].fg, buf[(x, y)].bg) {
                ("█", fg, _) => [fg == INK; 2],
                ("▄", fg, bg) => [bg == INK, fg == INK],
                ("▀", fg, bg) => [fg == INK, bg == INK],
                _ => [false; 2],
            };
            (0..rows).flat_map(of).collect()
        };
        for size in LARGE {
            let (last, bottom) = (size.columns() - 1, size.rows() - 1);
            let inside = usize::from(2 * bottom);
            let half = inside / 2;
            for (face, filled) in [
                (bar(1.0).face, inside),
                (bar(0.999).face, inside - 1),
                (bar(0.5).face, half),
                (bar(0.001).face, 1),
                (bar(0.0).face, 0),
                (Face::Nothing(INK), 0),
                (Face::Hatched(INK), inside),
            ] {
                let buf = drawn(Square::of(face.framed(frame)), size);
                for y in 0..=bottom {
                    assert_eq!((buf[(0, y)].bg, buf[(last, y)].bg), (Color::Red, Color::Red));
                }
                for x in 1..last {
                    let halves = halves(&buf, x, size.rows());
                    let from = halves.len() - 1 - filled;
                    let drawn: Vec<usize> = (0..halves.len()).filter(|&i| halves[i]).collect();
                    assert_eq!(drawn, (from..from + filled).collect::<Vec<_>>(), "{size:?} {face:?}");
                }
                let edge = |y: u16| (buf[(1, y)].symbol().to_string(), buf[(1, y)].fg);
                assert_eq!((edge(0), edge(bottom)), (("▀".into(), Color::Red), ("▄".into(), Color::Red)));
                assert_eq!(buf[(last + 1, 0)].bg, Color::Reset);
            }
        }
        let buf = drawn(Square::of(bar(1.0).face.framed(frame)), SquareSize::Normal);
        assert_eq!(row(&buf, 0), "[] ");
    }

    /// A bar that stands on the color of the rest is as high as it is alone, and the
    /// rest fills the square's body above it, within the cursor's frame too.
    #[test]
    fn a_bar_stands_on_the_color_of_the_rest() {
        let rest = Color::Rgb(70, 70, 88);
        let over = |share| Face::Over { color: INK, share, rest };
        // The eighths of a row that are in the bar's color, and in the rest's.
        let eighths = |buf: &Buffer, x: u16, rows: u16| {
            let mut sums = (0, 0);
            for y in 0..rows {
                let cell = &buf[(x, y)];
                let part = EIGHTHS.iter().position(|e| *e == cell.symbol()).expect("a part of a bar");
                for (color, part) in [(cell.fg, part), (cell.bg, 8 - part)] {
                    sums.0 += if color == INK { part } else { 0 };
                    sums.1 += if color == rest { part } else { 0 };
                }
            }
            sums
        };
        for size in LARGE {
            let full = usize::from(size.rows()) * 8 - 4;
            for (share, least, most) in [(1.0, full, full), (0.999, full - 4, full - 1), (0.0, 0, 0), (0.001, 1, 1)] {
                let buf = drawn(Square::of(over(share)), size);
                for x in 0..size.columns() - 1 {
                    let (bar, others) = eighths(&buf, x, size.rows());
                    assert!((least..=most).contains(&bar), "{size:?} {share}: {bar}");
                    assert_eq!(bar + others, full, "{size:?} {share}");
                }
                assert!((0..size.rows()).all(|y| buf[(size.columns() - 1, y)].bg == Color::Reset), "the gap");
            }
            let buf = drawn(Square { hit: true, ..Square::of(over(0.001)) }, size);
            assert_eq!((buf[size.mark()].symbol(), buf[size.mark()].bg), (HIT, rest));
            let frame = Frame { color: Color::Red, sides: ("[", "]"), ink: Color::White };
            let buf = drawn(Square::of(over(0.001).framed(frame)), size);
            let (top, bottom) = (&buf[(1, 0)], &buf[(1, size.rows() - 1)]);
            assert_eq!((top.symbol(), top.fg, top.bg), ("▀", Color::Red, rest));
            assert_eq!((bottom.symbol(), bottom.fg, bottom.bg), ("▄", Color::Red, INK));
            assert!((1..size.rows() - 1).all(|y| buf[(1, y)].bg == rest), "{size:?}");
        }
        let buf = drawn(Square::of(over(0.5)), SquareSize::Normal);
        assert_eq!((row(&buf, 0).as_str(), buf[(1, 0)].fg, buf[(1, 0)].bg), ("▄▄ ", INK, rest));
        let buf = drawn(Square { hit: true, ..Square::of(over(0.0)) }, SquareSize::Normal);
        assert_eq!((row(&buf, 0).as_str(), buf[(0, 0)].bg, buf[(1, 0)].fg), ("•█ ", rest, rest));
    }

    /// An outline goes all along its edge, whatever the square shows, and only
    /// there.
    #[test]
    fn outlines_run_in_the_gap() {
        let edges = |top, right, corner| Edges { top, right, corner };
        let line = Color::Rgb(90, 90, 100);
        for size in LARGE {
            let (gap, rows) = (size.columns() - 1, size.rows());
            for face in [bar(1.0).face, bar(0.9).face, bar(0.1).face, Face::Hatched(INK), Face::Unknown(INK)] {
                let square = |edges| Square { edges, outline: line, ..Square::of(face) };
                let upper = |buf: &Buffer, x: u16| {
                    let cell = &buf[(x, 0)];
                    match cell.symbol() {
                        "▀" => cell.fg == line,
                        "▄" | " " => cell.bg == line,
                        _ => false,
                    }
                };
                let top = drawn(square(edges(true, false, true)), size);
                assert!((0..=gap).all(|x| upper(&top, x)), "{size:?} {face:?}: {:?}", row(&top, 0));
                assert!((1..rows).all(|y| top[(gap, y)].bg == Color::Reset), "{size:?} {face:?}");
                let right = drawn(square(edges(false, true, false)), size);
                assert!((1..rows).all(|y| right[(gap, y)].bg == line), "{size:?} {face:?}");
                assert_eq!((right[(gap, 0)].symbol(), right[(gap, 0)].fg), ("▄", line), "below the corner alone");
                assert!((0..gap).all(|x| !upper(&right, x)), "{size:?} {face:?}");
                let none = drawn(square(Edges::default()), size);
                assert!(none.content.iter().all(|c| c.fg != line && c.bg != line), "{size:?} {face:?}");
            }
        }
    }

    /// A mark stands in the middle, on the square's color where that is behind
    /// it.
    #[test]
    fn marks_stand_on_the_color_behind_them() {
        for size in LARGE {
            let at = (size.columns() / 2 - 1, size.middle());
            for (share, behind) in [(1.0, INK), (0.1, Color::Reset)] {
                let buf = drawn(Square { hit: true, ..bar(share) }, size);
                assert_eq!((buf[at].symbol(), buf[at].bg), (HIT, behind), "{size:?} {share}");
            }
            let buf = drawn(Square { hit: true, ..Square::of(Face::Pointer(INK)) }, size);
            let marks: String = row(&buf, at.1).chars().filter(|c| !matches!(c, '█' | ' ')).collect();
            assert_eq!(marks, "▸•◂", "{size:?}");
        }
    }
}
