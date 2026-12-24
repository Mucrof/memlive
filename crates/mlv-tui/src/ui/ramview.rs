//! Draws the RAM of the computer (see [`crate::ramview`]): the squares, what the
//! one under the cursor holds, and the legend, with how much of all the RAM each
//! color stands for.
//!
//! The ground of a square is a muted shade for what the most of its page frames
//! are used for that are nobody's who is looked at. On it stands a bar in a color
//! of the map's, as high as the share of those who are: the memory of the
//! watched program, or that of the programs of the computer (see [`Subject`]).
//! [`crate::squares`] draws the squares.

use std::time::{Duration, Instant};

use mlv_core::computer::{Picture, Tally, Use, kind_of_owner};
use mlv_core::pages::PAGE_SIZE;
use mlv_core::units::{counted, format_size, format_size_short};
use mlv_core::vma::VmaKind;
use ratatui::Frame;
use ratatui::buffer::Buffer;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Paragraph};

use crate::paint::FillLevel;
use crate::palette::{Hue, InRam, PageState, kind_rgb, to_color};
use crate::ramview::{Hits, Line as Row, RamView, Square, Uses, columns_of, grouped, is_owned};
use crate::squares::{self, Face, HIT, SquareSize};
use crate::ui::fit::{Part, first_parts, indented, joined};
use crate::ui::strip::strip_rows;
use crate::ui::{
    CURSOR_RGB, FAINT, INSPECTOR_WIDTH, MIN_WIDTH_FOR_INSPECTOR, addr_text, clip, dim, faint, message, put,
};

type Rgb = (u8, u8, u8);

/// How often the RAM is drawn again: the reader goes on reading.
pub(crate) const REDRAW: Duration = Duration::from_millis(250);

/// How soon it is drawn again as long as the reader has not begun.
pub(crate) const REDRAW_SOON: Duration = Duration::from_millis(30);

/// The sign of a square with RAM that is broken.
const BROKEN: &str = "×";

/// Whose memory the picture tells apart by numbers.
pub(crate) trait Subject {
    /// The color of the memory with the number `owner`, and its name.
    fn rgb(&self, owner: u8) -> Rgb;
    fn name(&self, owner: u8) -> String;
    /// What all of the numbers stand for together.
    fn all(&self) -> String;
    /// What frames with this use are shown as.
    fn seen(&self, what: Use) -> Use {
        what
    }
    /// What the legend under the squares begins with, and how many lines it has for the
    /// numbers, if they need them.
    fn lead(&self) -> String {
        self.all()
    }
    fn legend_lines(&self) -> u16 {
        1
    }
    /// The place of the memory with the number `owner` in the legend.
    fn place(&self, owner: u8) -> usize {
        owner.into()
    }
    /// What the frames from `first` to before `end` hold of it, the most first:
    /// the bytes, and what they are.
    fn within(&self, picture: &Picture, first: u64, end: u64) -> Vec<(u64, String)>;
    /// More about the cursor's square, in sentences.
    fn notes(&self, view: &RamView, picture: &Picture) -> Vec<String>;
}

/// The color of the watched program's memory with the number `owner`: that of its
/// kind on the map.
pub(crate) fn rgb_of_kind(owner: u8) -> Rgb {
    kind_rgb(kind_of_owner(owner))
}

/// What a use is called after an amount of it, and in the legend.
pub(crate) fn name_of(what: Use) -> &'static str {
    match what {
        Use::NotRead => "not read yet",
        Use::NoRam => "no RAM",
        Use::Free => "free",
        Use::Files => "files",
        Use::Programs | Use::Owned(_) => "other programs",
        Use::Unattributed => "programs, not known which yet",
        Use::Unseen => "programs, not known which",
        Use::Several => "shared by several programs",
        Use::Kernel | Use::Zeros => "the kernel",
        Use::HugePool => "set aside for huge pages",
        Use::Offline => "taken out of use",
        Use::Broken => "broken",
        Use::Other => "other",
    }
}

/// What a single page frame is used for, in a sentence.
fn sentence(what: Use) -> &'static str {
    match what {
        Use::NotRead => "memlive has not read yet what it is used for",
        Use::NoRam => "there is no RAM at this address",
        Use::Free => "it is free",
        Use::Files => "it holds a part of a file, which the kernel keeps at hand",
        Use::Programs | Use::Owned(_) => "it holds a page of another program",
        Use::Unattributed => "it holds a page of a program, and memlive does not know yet of which one",
        Use::Unseen => "it holds a page of a program, and memlive does not know of which one",
        Use::Several => "it holds a page that several programs share",
        Use::Kernel => "the kernel uses it for itself",
        Use::Zeros => "it is the kernel's page of zeros, which stands for all pages that were never written to",
        Use::HugePool => "it is set aside for huge pages, and no program uses it",
        Use::Offline => "the kernel has taken it out of use, or given it back to the host of this virtual machine",
        Use::Broken => "it is broken, and the kernel has put it out of use",
        Use::Other => "the kernel does not say what it is used for",
    }
}

/// The color of the frames that are nobody's who is looked at, if they have one.
fn ground(what: Use) -> Option<Rgb> {
    Some(match what {
        Use::NotRead | Use::NoRam | Use::Offline => return None,
        Use::Broken => (255, 255, 255),
        Use::Free => Hue::NoBlock.rgb(),
        Use::Files => PageState::Absent.rgb(),
        Use::Programs | Use::HugePool | Use::Owned(_) => Hue::SoloOther.rgb(),
        Use::Several => InRam::None.apply(kind_rgb(VmaKind::Shared)),
        Use::Kernel | Use::Zeros => InRam::None.apply(kind_rgb(VmaKind::Kernel)),
        Use::Other | Use::Unattributed | Use::Unseen => Hue::UnknownHeap.rgb(),
    })
}

/// Draws squares with the colors of `subject`.
struct Brush<'a> {
    subject: &'a dyn Subject,
    truecolor: bool,
}

impl Brush<'_> {
    /// The uses that are told apart, with their frames.
    fn uses(&self, tally: &Tally) -> Uses {
        grouped(tally, |what| self.subject.seen(what))
    }

    fn square(&self, tally: &Tally) -> Option<Square> {
        Square::of(&self.uses(tally))
    }

    fn color(&self, rgb: Rgb) -> Color {
        to_color(rgb, self.truecolor)
    }

    /// What a square shows of the frames that are nobody's who is looked at.
    fn rest(&self, what: Use) -> Face {
        let color = ground(what).map_or(dim().fg.unwrap_or_default(), |rgb| self.color(rgb));
        match what {
            Use::NotRead => Face::Unknown(color),
            Use::NoRam => Face::Nothing(FAINT),
            Use::Offline | Use::Broken => Face::Nothing(color),
            Use::HugePool | Use::Unattributed | Use::Unseen => Face::Hatched(color),
            _ => Face::Bar { color, share: 1.0 },
        }
    }

    /// Draws `square` at `at`, `size` large, with its marks. Where there is no RAM,
    /// `square` is `None`.
    fn draw(&self, buf: &mut Buffer, at: (u16, u16), size: SquareSize, square: Option<Square>, marks: Marks) {
        let Some(square) = square else {
            let face = self.rest(Use::NoRam);
            let face = if marks.cursor { face.framed(self.cursor()) } else { face };
            return squares::Square::of(face).draw(buf, at, size);
        };
        let what = square.rest.unwrap_or(Use::Free);
        let rest = self.rest(what);
        let bar = square.owned.map(|(owner, share)| (self.color(self.subject.rgb(owner)), share));
        let ground = if let Face::Bar { color, .. } = rest { Some(color) } else { None };
        if marks.cursor {
            let face = Face::Framed { frame: self.cursor(), inside: bar, rest: ground };
            return squares::Square::of(face).draw(buf, at, size);
        }
        let hit = square.broken || marks.asked;
        let draw = |buf: &mut Buffer, face| squares::Square { hit, ..squares::Square::of(face) }.draw(buf, at, size);
        match (bar, ground) {
            (None, _) => draw(buf, rest),
            (Some((color, share)), Some(rest)) => draw(buf, Face::Over { color, share, rest }),
            // What cannot be the ground of a bar stays to be seen beside it, or above.
            (Some((color, share)), None) => {
                draw(buf, rest);
                match size.is_large() {
                    true => draw(buf, Face::Bar { color, share }),
                    false if hit => {}
                    false => put(buf, at.0, at.1, FillLevel::of(share).glyph(), Style::new().fg(color)),
                }
            }
        }
        if square.broken {
            let (column, row) = size.mark();
            // All of it: nothing else is to be seen there.
            let columns = if what == Use::Broken && !size.is_large() { 2 } else { 1 };
            for column in column..column + columns {
                if let Some(cell) = buf.cell_mut((at.0 + column, at.1 + row)) {
                    cell.set_symbol(BROKEN).set_fg(Color::White);
                }
            }
        }
    }

    /// The frame of the cursor's square.
    fn cursor(&self) -> squares::Frame {
        squares::Frame { color: self.color(CURSOR_RGB), sides: ("[", "]"), ink: Color::White }
    }

    /// A square in a line of text.
    fn in_a_line(&self, square: Option<Square>, asked: bool) -> Vec<Span<'static>> {
        let mut buf = Buffer::empty(Rect::new(0, 0, 2, 1));
        self.draw(&mut buf, (0, 0), SquareSize::Normal, square, Marks { cursor: false, asked });
        buf.content.iter().map(|cell| Span::styled(cell.symbol().to_string(), cell.style())).collect()
    }

    /// What stands for a use in the legend: a square that is full of it.
    fn sign(&self, what: Use) -> Vec<Span<'static>> {
        let square = match what {
            Use::Owned(owner) => Square { owned: Some((owner, 1.0)), rest: None, broken: false },
            _ => Square { owned: None, rest: Some(what), broken: what == Use::Broken },
        };
        self.in_a_line(Some(square), false)
    }
}

/// What a square is marked with.
#[derive(Clone, Copy)]
struct Marks {
    /// The cursor is on it.
    cursor: bool,
    /// It has a page that is looked for.
    asked: bool,
}

/// An entry of the legend: how it looks, what it is, and how much of it there is
/// in all of the RAM. One that `stays` is never left out for want of room.
struct Entry {
    sign: Vec<Span<'static>>,
    name: String,
    bytes: u64,
    stays: bool,
}

/// The memory of the subject in all of the RAM, in the order that it wants, and
/// everything else in one that is always the same: so the legend holds still.
fn legend(brush: &Brush, view: &RamView, picture: &Picture) -> [Vec<Entry>; 2] {
    let mut uses = brush.uses(&picture.total());
    uses.sort_by_key(|&(what, _)| match what {
        Use::Owned(owner) => (0, brush.subject.place(owner), what),
        _ => (1, 0, what),
    });
    let (mut own, mut rest) = (Vec::new(), Vec::new());
    for (what, frames) in uses {
        let (sign, bytes) = (brush.sign(what), frames * PAGE_SIZE);
        match what {
            Use::Owned(owner) => own.push(Entry { sign, name: brush.subject.name(owner), bytes, stays: false }),
            _ => rest.push(Entry { sign, name: name_of(what).into(), bytes, stays: what == Use::Broken }),
        }
    }
    if let Some(asked) = view.asked.filter(|_| picture.looked().is_some()) {
        let bytes = asked.pages(picture).count() as u64 * PAGE_SIZE;
        let sign = vec![Span::styled(format!("{HIT} "), Style::new().fg(Color::White))];
        own.push(Entry { sign, name: format!("of {}", asked.name), bytes, stays: true });
    }
    [own, rest]
}

impl Entry {
    /// In a line with others.
    fn text(&self) -> Vec<Span<'static>> {
        let mut text = vec![Span::raw(" ")];
        text.extend(self.sign.iter().cloned());
        text.push(Span::styled(format!(" {} ", self.name), dim()));
        text.push(Span::raw(format!("{} ", format_size_short(self.bytes))));
        text
    }

    /// In a line of its own of `width` columns, at whose end the amount is.
    fn line(&self, width: usize) -> Line<'static> {
        let amount = format_size_short(self.bytes);
        let room = width.saturating_sub(4 + amount.chars().count());
        let name = clip(&self.name, room);
        let gap = " ".repeat(room - name.chars().count() + 1);
        let mut line = Line::from(self.sign.clone());
        line.push_span(Span::styled(format!(" {name}{gap}"), dim()));
        line.push_span(Span::raw(amount));
        line
    }
}

/// Leaves out the smallest of `entries` that may be. False if none may.
fn leave_out_smallest(entries: &mut Vec<Entry>) -> bool {
    let smallest = (0..entries.len()).filter(|&i| !entries[i].stays).min_by_key(|&i| entries[i].bytes);
    smallest.map(|i| entries.remove(i)).is_some()
}

/// The entries after `lead`, in `rows` lines of `width` columns. Where that is too
/// little room for them all, it says how many there are more, and which key shows
/// them.
fn legend_rows(lead: &str, mut entries: Vec<Entry>, width: usize, rows: usize) -> Vec<Line<'static>> {
    let all = entries.len();
    loop {
        let mut texts: Vec<Vec<Span>> = entries.iter().map(Entry::text).collect();
        if entries.len() < all {
            texts.push(vec![Span::styled(format!(" +{} (e) ", all - entries.len()), dim())]);
        }
        let mut lines = vec![Line::raw(lead.to_string())];
        for text in texts {
            let (last, needed) = (lines.len() - 1, text.iter().map(Span::width).sum::<usize>());
            match lines[last].width() {
                taken if taken > 0 && taken + needed > width => lines.push(Line::from(text)),
                _ => lines[last].spans.extend(text),
            }
        }
        if lines.len() <= rows || !leave_out_smallest(&mut entries) {
            return lines;
        }
    }
}

/// The entries one under the other after `title`, in `rows` lines of `width` columns,
/// with the amounts in a column.
fn legend_column(title: &str, mut entries: Vec<Entry>, width: usize, rows: usize) -> Vec<Line<'static>> {
    let all = entries.len();
    while 1 + entries.len() + usize::from(entries.len() < all) > rows && leave_out_smallest(&mut entries) {}
    let mut lines = vec![heading(title, width)];
    lines.extend(entries.iter().map(|entry| entry.line(width)));
    if entries.len() < all {
        lines.push(Line::styled(clip(&format!("… and {} more colors", all - entries.len()), width), dim()));
    }
    lines
}

fn heading(text: &str, width: usize) -> Line<'static> {
    Line::styled(clip(text, width), Style::new().fg(Color::White).bold())
}

/// What the picture is of and how old it is, for the border.
fn title(view: &RamView, picture: &Picture, now: Instant) -> String {
    let what = if picture.is_virtual { "this virtual machine" } else { "this computer" };
    let state = match age(picture, view.shown(), now) {
        Some(age) => format!("at most {} old", age_text(age)),
        None => match picture.share_read() {
            read if read < 1.0 => format!("{:.0}% read so far", (read * 100.0).floor()),
            _ => "not all read yet".into(),
        },
    };
    let all = format_size(picture.ram().frames() * PAGE_SIZE);
    // The header says how much a square is, too: it is what a narrow border leaves out.
    format!(" RAM of {what} · {all} · {state} · {} per cell ", format_size(view.cell_bytes()))
}

/// How long ago the oldest part of the frames from `first` to before `end` was read.
fn age(picture: &Picture, (first, end): (u64, u64), now: Instant) -> Option<Duration> {
    let oldest = picture.oldest(first, end)?.min(picture.looked()?);
    Some(now.saturating_duration_since(oldest))
}

/// What the amounts of the legend are of. A part of the RAM on the screen is read more
/// often than the rest.
fn legend_heading(view: &RamView, picture: &Picture, now: Instant) -> String {
    let age = age(picture, (0, u64::MAX), now).filter(|_| !view.fits());
    let age = age.map_or(String::new(), |age| format!(", at most {} old", age_text(age)));
    format!("in all of the RAM{age}")
}

fn age_text(age: Duration) -> String {
    match age.as_secs_f64().ceil() as u64 {
        s if s < 120 => format!("{} s", s.max(1)),
        s => format!("{} min", s.div_ceil(60)),
    }
}

/// The rows from which on the panel has the legend under its text.
const ROWS_WITH_LEGEND: u16 = 34;

/// The parts of the view: the squares in their border, and beside them the panel
/// or under them the strip.
struct Panels {
    squares: Rect,
    side: Option<Rect>,
    strip: Option<Rect>,
    /// The rows of the legend under the squares, inside their border. None if it is in
    /// the panel.
    legend: u16,
}

impl Panels {
    /// In `area`, with a gutter of `gutter` columns and a legend of `rows` lines under
    /// the squares, if it goes there.
    fn of(area: Rect, gutter: u16, rows: u16) -> Panels {
        let legend = |squares: Rect| squares.height.saturating_sub(6).min(rows);
        if area.width < MIN_WIDTH_FOR_INSPECTOR {
            let strip = strip_rows(area.height);
            let [squares, under] = Layout::vertical([Constraint::Min(0), Constraint::Length(strip)]).areas(area);
            return Panels { squares, side: None, strip: Some(under), legend: legend(squares) };
        }
        let around = 2 + gutter;
        let width = around + columns_of(area.width.saturating_sub(INSPECTOR_WIDTH + around));
        let [squares, side] = Layout::horizontal([Constraint::Length(width), Constraint::Min(0)]).areas(area);
        let legend = if area.height < ROWS_WITH_LEGEND { legend(squares) } else { 0 };
        Panels { squares, side: Some(side), strip: None, legend }
    }
}

/// The hex digits that all physical addresses of `picture` have.
fn digits(picture: &Picture) -> usize {
    let last = picture.ram().spans().last().map_or(1, |span| span.end * PAGE_SIZE - 1);
    (last.ilog2() / 4 + 1) as usize
}

/// Draws `picture` in `area` as `view` shows it.
pub(crate) fn draw(
    f: &mut Frame,
    area: Rect,
    view: &mut RamView,
    picture: &Picture,
    subject: &dyn Subject,
    truecolor: bool,
    now: Instant,
) {
    let brush = Brush { subject, truecolor };
    let digits = digits(picture);
    let gutter = digits as u16 + 1;
    let panels = Panels::of(area, gutter, subject.legend_lines() + 1);
    let inner = Block::bordered().inner(panels.squares);
    // The first row is the ruler.
    view.lay_out(picture.ram(), inner.width.saturating_sub(gutter), inner.height.saturating_sub(1 + panels.legend));
    view.mark(picture);

    let [own, rest] = legend(&brush, view, picture);
    let of_all = legend_heading(view, picture, now);
    if view.is_open {
        // There is nothing to click on.
        view.hits = Hits::default();
        return draw_open(f, area, view, picture, &brush, (of_all, own.into_iter().chain(rest).collect()));
    }

    let title = title(view, picture, now);
    let title = first_parts(&title, inner.width as usize).to_string();
    let mut block = Block::bordered().title(title).border_style(faint());
    let mut beside = Vec::new();
    if panels.legend > 0 {
        // The last line of the legend is in the border, as the map's is.
        let (width, rows) = (inner.width as usize, panels.legend as usize);
        let lead = match subject.lead() {
            lead if lead.is_empty() => lead,
            lead => format!(" {}", clip(&lead, width / 4)),
        };
        let mut lines = legend_rows(&lead, own, width, usize::from(subject.legend_lines()).min(rows));
        lines.truncate(rows);
        let left = rows - lines.len();
        let mut rest = legend_rows("", rest, width, left + 1);
        if rest.len() > left {
            block = block.title_bottom(rest.split_off(left).swap_remove(0));
        }
        lines.extend(rest);
        let area = Rect { y: inner.bottom() - panels.legend, height: panels.legend, ..inner };
        f.render_widget(Paragraph::new(lines), area);
    } else {
        beside.extend(own.into_iter().chain(rest));
    }
    f.render_widget(block, panels.squares);
    let squares = Rect { height: inner.height.saturating_sub(panels.legend), ..inner };
    if !squares.is_empty() {
        draw_squares(f.buffer_mut(), squares, view, picture, &brush, digits);
    }
    if let Some(side) = panels.side {
        draw_side(f, side, view, picture, &brush, (of_all, beside));
    }
    if let Some(strip) = panels.strip {
        draw_strip(f, strip, view, picture, &brush);
    }
}

fn draw_squares(buf: &mut Buffer, inner: Rect, view: &mut RamView, picture: &Picture, brush: &Brush, digits: usize) {
    let size = view.size();
    let (width, left) = (size.columns(), inner.x + digits as u16 + 1);
    let (columns, cell) = (view.rows().columns, view.rows().cell);
    // Every few columns, how far from the start of the row they are.
    for column in (0..columns).step_by((16 / width).max(1) as usize) {
        let x = left + column as u16 * width;
        if x < inner.right() {
            let offset =
                format!("+{}", if column == 0 { "0".into() } else { format_size_short(column * cell * PAGE_SIZE) });
            buf.set_stringn(x, inner.y, offset, (inner.right() - x) as usize, faint());
        }
    }
    view.hits = Hits { x: left, y: inner.y + 1, right: inner.right(), bottom: inner.bottom() };
    let cursor = view.cursor().0;
    let rows: Vec<(u16, Row)> = view.on_screen().collect();
    for (y, row) in rows.into_iter().map(|(y, row)| (inner.y + 1 + y, row)).filter(|(y, _)| *y < inner.bottom()) {
        match row {
            Row::NoRam(first, end) => {
                let text = format!(" {} of addresses without RAM ", format_size((end - first) * PAGE_SIZE));
                let room = inner.width.saturating_sub(1) as usize;
                let side = room.saturating_sub(text.chars().count()) / 2;
                let dashes = |n: usize| "┄".repeat(n);
                let after = room.saturating_sub(side + text.chars().count());
                let text = format!("{}{text}{}", dashes(side), dashes(after));
                buf.set_stringn(inner.x + 1, y, text, room, faint());
            }
            Row::Row(first) => {
                let on_it = (first..first + columns * cell).contains(&cursor);
                let style = if on_it { Style::new().fg(Color::White).bold() } else { dim() };
                buf.set_string(inner.x, y + size.middle(), addr_text(first * PAGE_SIZE, digits), style);
                for column in 0..columns {
                    let (at, first) = ((left + column as u16 * width, y), first + column * cell);
                    if at.0 + width > inner.right() {
                        break;
                    }
                    let marks = Marks { cursor: first == cursor, asked: view.is_marked(first) };
                    brush.draw(buf, at, size, brush.square(view.tally(picture, first)), marks);
                }
            }
        }
    }
}

/// How much of `tally` each use has that is nobody's who is looked at, the most
/// first. But broken RAM comes before all: it is little, and the last to leave out.
fn others(tally: &Tally) -> Vec<(u64, String)> {
    let mut uses = grouped(tally, |what| what);
    uses.retain(|(what, _)| !is_owned(*what));
    uses.sort_by_key(|(what, _)| *what != Use::Broken);
    uses.into_iter().map(|(what, frames)| (frames * PAGE_SIZE, name_of(what).into())).collect()
}

/// What a square of one page frame is used for, if it is nobody's who is looked
/// at.
fn single(tally: &Tally) -> Option<Use> {
    tally.iter().map(|(what, _)| what).next().filter(|what| !matches!(what, Use::Owned(_)))
}

/// The panel beside the squares: what the cursor's square holds, and under it the
/// legend, if that is here.
fn draw_side(
    f: &mut Frame,
    area: Rect,
    view: &mut RamView,
    picture: &Picture,
    brush: &Brush,
    (title, legend): (String, Vec<Entry>),
) {
    let block = Block::bordered().title(" inspect ").border_style(faint());
    let inner = block.inner(area);
    f.render_widget(block, area);
    let rows = if legend.is_empty() { 0 } else { legend.len() as u16 + 1 };
    let areas = Layout::vertical([Constraint::Min(4), Constraint::Length(rows)]).spacing(1);
    let [top, bottom] = areas.areas(inner);
    f.render_widget(Paragraph::new(inspector(view, picture, brush, top)), top);
    if rows > 0 {
        let lines = legend_column(&title, legend, bottom.width.into(), bottom.height.into());
        f.render_widget(Paragraph::new(lines), bottom);
    }
}

/// The panel in the place of the squares, with the legend beside the text.
fn draw_open(
    f: &mut Frame,
    area: Rect,
    view: &mut RamView,
    picture: &Picture,
    brush: &Brush,
    (title, legend): (String, Vec<Entry>),
) {
    let block = Block::bordered().title(" inspect ").border_style(faint());
    let inner = block.inner(area);
    f.render_widget(block, area);
    let [left, right] = Layout::horizontal([Constraint::Fill(1); 2]).spacing(2).areas(inner);
    f.render_widget(Paragraph::new(inspector(view, picture, brush, left)), left);
    let lines = legend_column(&title, legend, right.width.into(), right.height.into());
    f.render_widget(Paragraph::new(lines), right);
}

/// What the cursor's square holds, in the lines that fit in `area`.
fn inspector(view: &mut RamView, picture: &Picture, brush: &Brush, area: Rect) -> Vec<Line<'static>> {
    let width = area.width as usize;
    let (first, end) = view.cursor();
    let tally = view.tally(picture, first).clone();
    let kv = |key: &str, value: Vec<Span<'static>>| {
        let mut spans = vec![Span::styled(format!("{key:<8}"), dim())];
        spans.extend(value);
        Line::from(spans)
    };
    let (start, len) = (first * PAGE_SIZE, (end - first) * PAGE_SIZE);
    let mut top = vec![
        kv("cursor", vec![Span::raw(format!("{start:#x}")).bold()]),
        kv("cell", vec![Span::raw(format!("{} of RAM at {start:#x}", format_size(len)))]),
    ];
    let mut looks = brush.in_a_line(brush.square(&tally), view.is_marked(first));
    let (mut parts, mut rest) = (brush.subject.within(picture, first, end), others(&tally));
    let mut between = Vec::new();
    if end - first == 1 {
        let what = single(&tally).map(|what| sentence(what).to_string());
        let what = what.or_else(|| parts.first().map(|(_, what)| what.clone()));
        looks.push(Span::raw(format!(" {}", what.unwrap_or_default())));
        top.push(kv("looks", looks));
        (parts, rest) = Default::default();
    } else {
        top.extend([kv("looks", looks), Line::raw("")]);
        let owned = tally.sum(|what| matches!(what, Use::Owned(_))) * PAGE_SIZE;
        if owned > 0 {
            top.push(heading(&format!("{}: {}", brush.subject.all(), format_size_short(owned)), width));
        }
        if owned > 0 && !rest.is_empty() {
            let all: u64 = rest.iter().map(|(bytes, _)| bytes).sum();
            between.extend([Line::raw(""), heading(&format!("the rest: {}", format_size_short(all)), width)]);
        }
    }
    let notes = brush.subject.notes(view, picture).into_iter().flat_map(|note| [Line::raw(""), Line::raw(note)]);
    let notes: Vec<Line> = notes.collect();
    let mut lists = [Amounts::of(parts), Amounts::of(rest)];
    loop {
        let [parts, rest] = lists.each_ref().map(|list| list.lines(width));
        let lines = [top.clone(), parts, between.clone(), rest, notes.clone()].concat();
        let lines = indented(lines, area.width);
        if lines.len() <= area.height as usize || !Amounts::shorten(&mut lists) {
            return lines;
        }
    }
}

/// Amounts of memory, the largest first, which can take less room.
struct Amounts {
    list: Vec<(u64, String)>,
    /// How many there are of the smallest, which are counted together, and their sum.
    others: (u64, u64),
    /// Each has one line, however long its name is.
    is_clipped: bool,
}

impl Amounts {
    fn of(list: Vec<(u64, String)>) -> Amounts {
        Amounts { list, others: (0, 0), is_clipped: false }
    }

    fn lines(&self, width: usize) -> Vec<Line<'static>> {
        let line = |bytes: u64, what: String| {
            Line::from(vec![Span::raw(format!("{:>7} ", format_size_short(bytes))), Span::styled(what, dim())])
        };
        let named = self.list.iter().map(|(bytes, what)| {
            line(*bytes, if self.is_clipped { clip(what, width.saturating_sub(8)) } else { what.clone() })
        });
        let others = (self.others.0 > 0).then(|| line(self.others.1, counted(self.others.0, "other")));
        named.chain(others).collect()
    }

    /// Makes one of `lists` shorter, of which each still names the largest. False if none
    /// can be.
    fn shorten(lists: &mut [Amounts; 2]) -> bool {
        if !lists[0].is_clipped {
            lists.iter_mut().for_each(|list| list.is_clipped = true);
            return true;
        }
        // The first two that are counted together free one line.
        let count = |list: &Amounts| if list.others.0 == 0 { 2 } else { 1 };
        let can = lists.iter_mut().filter(|list| list.list.len() > count(list));
        let Some(longest) = can.max_by_key(|list| list.list.len()) else { return false };
        for (bytes, _) in longest.list.split_off(longest.list.len() - count(longest)) {
            longest.others = (longest.others.0 + 1, longest.others.1 + bytes);
        }
        true
    }
}

/// The two lines under the squares, where there is no room for the panel.
fn draw_strip(f: &mut Frame, area: Rect, view: &mut RamView, picture: &Picture, brush: &Brush) {
    let (first, end) = view.cursor();
    let tally = view.tally(picture, first).clone();
    let mut looks = brush.in_a_line(brush.square(&tally), view.is_marked(first));
    let address = Span::raw(format!("{:#x} ", first * PAGE_SIZE)).bold();
    looks.insert(0, address);
    let plain = |rank: usize, text: String| (rank.min(200) as u8, vec![Span::raw(text)]);
    let amount = |bytes: u64, what: &str| format!("{} {what}", format_size_short(bytes));
    let of_subject = brush.subject.within(picture, first, end);
    let mut place: Vec<Part> = vec![(0, looks)];
    let mut more: Vec<Part> = Vec::new();
    if let Some(what) = single(&tally).filter(|_| end - first == 1) {
        place.push(plain(1, sentence(what).into()));
    } else if end - first == 1 {
        place.extend(of_subject.first().map(|(_, what)| plain(1, what.clone())));
    } else {
        let owned = tally.sum(|what| matches!(what, Use::Owned(_))) * PAGE_SIZE;
        if owned > 0 {
            place.push(plain(1, amount(owned, &brush.subject.all())));
        }
        let rest = others(&tally).into_iter().enumerate();
        place.extend(rest.map(|(i, (bytes, what))| plain(2 + i, amount(bytes, &what))));
        let of_subject = of_subject.iter().enumerate();
        more.extend(of_subject.map(|(i, (bytes, what))| plain(1 + i, amount(*bytes, what))));
    }
    let notes = brush.subject.notes(view, picture).into_iter().enumerate();
    more.extend(notes.map(|(i, note)| plain(100 + i, note)));
    let width = area.width as usize;
    let lines = [place, more].into_iter().filter_map(|parts| joined(" ", parts, width));
    f.render_widget(Paragraph::new(lines.collect::<Vec<_>>()), area);
}

/// Says in the place of the squares why there are none: what the reader was
/// `refused`, or that it is about to begin.
pub(crate) fn draw_instead(f: &mut Frame, area: Rect, refused: Option<&str>) {
    let lines = message(area, refused.unwrap_or("memlive is about to read what the RAM is used for…"));
    f.render_widget(
        Paragraph::new(lines).block(Block::bordered().title(" RAM of this computer ").border_style(faint())),
        area,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Where there is little room, the names are cut first. Then the smallest amounts
    /// are counted together, those of the longer list first, and each list still names
    /// its largest.
    #[test]
    fn a_short_panel_names_the_largest() {
        let list = |mib: &[u64]| Amounts::of(mib.iter().map(|n| (n << 20, format!("a name of {n} words"))).collect());
        let mut lists = [list(&[9, 5, 2, 1]), list(&[700, 40, 3])];
        let text = |lists: &[Amounts; 2]| {
            lists.each_ref().map(|list| list.lines(20).iter().map(Line::to_string).collect::<Vec<_>>())
        };
        assert_eq!(text(&lists)[1][0], "   700M a name of 700 words");
        let steps: [[&[&str]; 2]; 4] = [
            [
                &["     9M a name of 9…", "     5M a name of 5…", "     2M a name of 2…", "     1M a name of 1…"],
                &["   700M a name of 7…", "    40M a name of 4…", "     3M a name of 3…"],
            ],
            [
                &["     9M a name of 9…", "     5M a name of 5…", "     3M 2 others"],
                &["   700M a name of 7…", "    40M a name of 4…", "     3M a name of 3…"],
            ],
            [
                &["     9M a name of 9…", "     5M a name of 5…", "     3M 2 others"],
                &["   700M a name of 7…", "    43M 2 others"],
            ],
            [&["     9M a name of 9…", "     8M 3 others"], &["   700M a name of 7…", "    43M 2 others"]],
        ];
        for step in steps {
            assert!(Amounts::shorten(&mut lists));
            assert_eq!(text(&lists), step);
        }
        assert!(!Amounts::shorten(&mut lists));
    }
}
