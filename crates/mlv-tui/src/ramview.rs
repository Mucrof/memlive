//! The RAM of the whole computer as colored squares: which part of it the view
//! shows, how large a square is, and where its cursor stands. What is drawn comes
//! from [`Picture`], which a reader of its own fills while the view is open.
//!
//! The squares lie as on the map: a row begins at a multiple of its size, and
//! rows at whose addresses there is no RAM are folded into one line. The
//! addresses are those of the RAM, which no program sees.
//!
//! They are as large on the screen as the map's (`*`, `_`), but never dense: a
//! square of a single color has no bar, and one page of the program would look
//! like a square full of them. At first a square stands for so much that all of
//! the RAM fits on the screen with squares of the normal size. Of larger ones
//! there is a part to be seen.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Instant;

use mlv_core::Model;
use mlv_core::computer::{Memory, Page, Picture, Ram, Span, Tally, Use, memory_of};
use mlv_core::layout::cells_per_row_for;
use mlv_core::pages::PAGE_SIZE;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::app::{BIG_STEP, zoomed_in, zoomed_out};
use crate::squares::SquareSize;

/// What is on one line of the view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Line {
    /// The squares of a row, the first of which begins at this frame.
    Row(u64),
    /// Rows without any RAM, from this frame to the one after the last.
    NoRam(u64, u64),
}

/// Rows that follow each other: the number of the first, counted from address 0,
/// how many there are, and how many rows with RAM come before them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Run {
    row: u64,
    rows: u64,
    before: u64,
}

/// How the RAM is divided into squares and rows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rows {
    /// The page frames of a square, a power of two.
    pub cell: u64,
    /// The squares of a row, a power of two.
    pub columns: u64,
    runs: Vec<Run>,
}

impl Rows {
    fn new(spans: &[Span], cell: u64, columns: u64) -> Rows {
        let mut runs: Vec<Run> = Vec::new();
        for span in spans {
            let (row, end) = (span.first / (cell * columns), span.end.div_ceil(cell * columns));
            match runs.last_mut() {
                Some(last) if row <= last.row + last.rows => last.rows = last.rows.max(end - last.row),
                last => {
                    let before = last.map_or(0, |last| last.before + last.rows);
                    runs.push(Run { row, rows: end - row, before });
                }
            }
        }
        Rows { cell, columns, runs }
    }

    /// With the fewest frames in a square that show everything on `room` rows of the
    /// screen, of which a row of squares takes `height`, and a fold one.
    fn fitting(spans: &[Span], columns: u64, height: u64, room: u64) -> Rows {
        let mut cell = 1;
        loop {
            let rows = Rows::new(spans, cell, columns);
            // From some size on, all of it is in one row.
            if rows.lines() + rows.rows() * (height - 1) <= room.max(height) || cell >= 1 << 50 {
                return rows;
            }
            cell *= 2;
        }
    }

    /// The rows of squares, without the folds.
    fn rows(&self) -> u64 {
        self.runs.last().map_or(0, |run| run.before + run.rows)
    }

    /// How many lines there are, with those of the folds.
    pub fn lines(&self) -> u64 {
        self.rows() + (self.runs.len() as u64).saturating_sub(1)
    }

    /// The first frame of the row with RAM that is number `row` of them.
    fn row(&self, row: u64) -> u64 {
        let run = self.runs[self.runs.partition_point(|run| run.before <= row).saturating_sub(1)];
        (run.row + row - run.before) * self.cell * self.columns
    }

    /// What is on line `line`.
    pub fn line(&self, line: u64) -> Option<Line> {
        // A fold comes after each run but the last.
        let at = |i: usize| self.runs[i].before + i as u64;
        let i = (0..self.runs.len()).rev().find(|&i| at(i) <= line)?;
        let run = self.runs[i];
        let row = |row: u64| row * self.cell * self.columns;
        match line - at(i) {
            n if n < run.rows => Some(Line::Row(row(run.row + n))),
            n if n == run.rows => self.runs.get(i + 1).map(|next| Line::NoRam(row(run.row + run.rows), row(next.row))),
            _ => None,
        }
    }

    /// The number of the row that frame `frame` lies in, or of the next one if
    /// that has no RAM, and its line.
    fn row_of(&self, frame: u64) -> (u64, u64) {
        let row = frame / (self.cell * self.columns);
        let i = self.runs.partition_point(|run| run.row + run.rows <= row).min(self.runs.len().saturating_sub(1));
        let Some(run) = self.runs.get(i) else { return (0, 0) };
        let number = run.before + row.clamp(run.row, run.row + run.rows - 1) - run.row;
        (number, number + i as u64)
    }
}

/// Where the squares were drawn last, for the mouse.
#[derive(Clone, Copy, Debug, Default)]
pub struct Hits {
    /// The first column and row of the first square, and what comes after the
    /// last ones.
    pub x: u16,
    pub y: u16,
    pub right: u16,
    pub bottom: u16,
}

/// The view of the computer's RAM.
#[derive(Clone, Debug)]
pub struct RamView {
    /// The page frames of a square; `None` for the fewest that show all of the
    /// RAM.
    cell: Option<u64>,
    /// A frame in the cursor's square.
    cursor: u64,
    /// The first line on the screen.
    top: u64,
    spans: Vec<Span>,
    rows: Rows,
    /// The columns of the screen that a row of squares takes, a power of two, and
    /// how many rows of the screen there are for squares.
    room: (u16, u16),
    /// How large the user wants the squares, and how large they are: as large as
    /// there is room for.
    pub wanted: SquareSize,
    size: SquareSize,
    pub hits: Hits,
    /// The inspector is open in the place of the squares, with the whole legend.
    pub is_open: bool,
    /// The column and row of the pointer at the wheel's last zoom, and the square
    /// that the cursor was on after it.
    wheel_at: Option<(u16, u16, u64)>,
    /// The counts of the squares on the screen, each with the change of the
    /// picture that it was counted at.
    tallies: HashMap<u64, (u64, Tally)>,
    /// What the view was opened for: its pages are marked.
    pub asked: Option<Asked>,
    /// The cursor went to the first of these pages, or where the user put it.
    placed: bool,
    /// The squares that have one of them, with the look at the program's pages that
    /// found them and the size of the squares then.
    marked: (Option<Instant>, u64, HashSet<u64>),
    /// The program's memory, as of this state of its mappings.
    memory: RefCell<Option<(u64, Arc<[Memory]>)>>,
}

/// Memory of the program that the view is opened for, in whole pages, and what it is
/// called.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Asked {
    start: u64,
    end: u64,
    pub name: &'static str,
}

impl Asked {
    /// Of the addresses from `start` to before `end`: a block may lie in the middle of
    /// a page.
    pub fn new(start: u64, end: u64, name: &'static str) -> Asked {
        let end = end.checked_next_multiple_of(PAGE_SIZE).unwrap_or(u64::MAX);
        Asked { start: start / PAGE_SIZE * PAGE_SIZE, end, name }
    }

    pub fn has(&self, page: &Page) -> bool {
        (self.start..self.end).contains(&page.addr)
    }

    /// Its pages that are in RAM, in the order of their addresses.
    pub fn pages(self, picture: &Picture) -> impl Iterator<Item = Page> + '_ {
        picture.pages().within(self.start, self.end)
    }
}

/// What became of a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Taken {
    /// It is none of the view's.
    No,
    Yes,
    /// It did what it does, about which there is something to say.
    Saying(&'static str),
}

impl RamView {
    pub fn new(asked: Option<Asked>) -> RamView {
        RamView {
            cell: None,
            cursor: 0,
            top: 0,
            spans: Vec::new(),
            rows: Rows::default(),
            room: (SquareSize::Normal.columns(), 1),
            wanted: SquareSize::Normal,
            size: SquareSize::Normal,
            hits: Hits::default(),
            is_open: false,
            wheel_at: None,
            tallies: HashMap::new(),
            asked,
            placed: false,
            marked: Default::default(),
            memory: RefCell::default(),
        }
    }

    /// The memory of the program that `model` holds, for the reader to look for its
    /// pages.
    pub fn memory_of(&self, model: &Model) -> Arc<[Memory]> {
        let mut known = self.memory.borrow_mut();
        let state = model.vmas_generation();
        match &*known {
            Some((of, memory)) if *of == state => memory.clone(),
            _ => known.insert((state, memory_of(model))).1.clone(),
        }
    }

    /// Makes room for squares on `columns` columns and `rows` rows of the screen:
    /// `ram` is all that there is to show. The cursor stays at the same height.
    pub fn lay_out(&mut self, ram: &Ram, columns: u16, rows: u16) {
        let above = self.above_cursor();
        self.spans = ram.spans().to_vec();
        self.room = (columns_of(columns), rows.max(1));
        self.fill_room(above);
        // The counts of squares that are not on the screen any more.
        let (first, end) = self.shown();
        self.tallies.retain(|square, _| (first..end).contains(square));
    }

    /// Makes the squares as large as the user wants them, or as there is room for. The
    /// cursor stays at the same height on the screen.
    pub fn resize(&mut self, wanted: SquareSize) {
        self.wanted = wanted;
        self.fill_room(self.above_cursor());
    }

    /// Divides the RAM into squares and rows, with `above` rows of the screen above the
    /// cursor's line.
    fn fill_room(&mut self, above: u16) {
        self.size = self.wanted.max(SquareSize::Normal).at_most(self.room.0, self.room.1);
        self.divide();
        self.cursor = self.held(self.cursor);
        self.put_cursor_below(above);
    }

    /// The fewest frames in a square with which squares of `size` show all of the RAM.
    fn frames_to_fit(&self, size: SquareSize) -> u64 {
        let columns = self.room.0 / size.columns();
        Rows::fitting(&self.spans, columns.into(), size.rows().into(), self.room.1.into()).cell
    }

    fn divide(&mut self) {
        let cell = self.cell.unwrap_or_else(|| self.frames_to_fit(SquareSize::Normal));
        if cell != self.rows.cell {
            self.tallies.clear();
        }
        self.rows = Rows::new(&self.spans, cell, (self.room.0 / self.size.columns()).into());
    }

    /// How large the squares are on the screen.
    pub fn size(&self) -> SquareSize {
        self.size
    }

    /// The next size of the squares, and what to tell the user. `None` if there is
    /// none that fits.
    pub fn next_size(&self, larger: bool) -> (Option<SquareSize>, String) {
        match self.size.next(larger, Some(self.room)) {
            (Some(SquareSize::Dense), _) => (None, "the cells can't get any smaller here (*: larger)".into()),
            next => next,
        }
    }

    pub fn rows(&self) -> &Rows {
        &self.rows
    }

    /// The nearest frame to `frame` in a row with RAM.
    fn held(&self, frame: u64) -> u64 {
        let (row, _) = self.rows.row_of(frame);
        let (first, len) = (self.rows.row_or_zero(row), self.rows.cell * self.rows.columns);
        frame.clamp(first, first + len.saturating_sub(1))
    }

    /// The rows of the screen that a line takes: a fold has one, however large the
    /// squares are.
    fn height(&self, line: Line) -> u16 {
        if matches!(line, Line::Row(_)) { self.size.rows() } else { 1 }
    }

    /// The first of the lines that fit in `rows` rows of the screen above line
    /// `line`, or that line itself.
    fn first_above(&self, line: u64, mut rows: u16) -> u64 {
        let mut first = line;
        while let Some(above) = first.checked_sub(1).and_then(|line| self.rows.line(line)) {
            let Some(left) = rows.checked_sub(self.height(above)) else { break };
            (first, rows) = (first - 1, left);
        }
        first
    }

    /// Scrolls as little as it takes to show the cursor's line, and no further than
    /// to the last one.
    fn scroll(&mut self) {
        let rows = self.room.1.saturating_sub(self.size.rows());
        let (_, line) = self.rows.row_of(self.cursor);
        let last = self.rows.lines().saturating_sub(1);
        self.top = self.top.clamp(self.first_above(line, rows), line).min(self.first_above(last, rows));
    }

    /// The rows of the screen above the cursor's line.
    fn above_cursor(&self) -> u16 {
        if self.rows.cell == 0 {
            return 0;
        }
        let (_, line) = self.rows.row_of(self.cursor);
        (self.top..line).filter_map(|line| self.rows.line(line)).map(|line| self.height(line)).sum()
    }

    /// Scrolls so that there are `rows` rows of the screen above the cursor's line, as
    /// far as there are lines for them.
    fn put_cursor_below(&mut self, rows: u16) {
        self.top = self.first_above(self.rows.row_of(self.cursor).1, rows);
        self.scroll();
    }

    /// The bytes of a square.
    pub fn cell_bytes(&self) -> u64 {
        self.rows.cell * PAGE_SIZE
    }

    /// The first frame of the square that has `frame`.
    pub fn square_of(&self, frame: u64) -> u64 {
        frame - frame % self.rows.cell.max(1)
    }

    /// The frames of the cursor's square, from the first to the one after the
    /// last.
    pub fn cursor(&self) -> (u64, u64) {
        let first = self.square_of(self.cursor);
        (first, first + self.rows.cell)
    }

    /// The lines on the screen, from the first one down, each with the row that it
    /// begins on, counted from the first one's.
    pub fn on_screen(&self) -> impl Iterator<Item = (u16, Line)> + '_ {
        let mut next = 0;
        (self.top..).map_while(move |line| {
            let line = self.rows.line(line)?;
            let y = next;
            next += self.height(line);
            (next <= self.room.1).then_some((y, line))
        })
    }

    /// The frames on the screen, from the first to the one after the last.
    pub fn shown(&self) -> (u64, u64) {
        let len = self.rows.cell * self.rows.columns;
        let ends = self.on_screen().map(|(_, line)| match line {
            Line::Row(first) => (first, first + len),
            Line::NoRam(first, end) => (first, end),
        });
        ends.fold((u64::MAX, 0), |(first, end), (f, e)| (first.min(f), end.max(e)))
    }

    /// Puts the cursor on frame `frame`.
    pub fn go_to(&mut self, frame: u64) {
        self.cursor = self.held(frame);
        self.scroll();
    }

    /// Moves the cursor by so many squares and rows. Past the end of a row it goes
    /// on in the next.
    pub fn move_by(&mut self, squares: i64, rows: i64) {
        let Rows { cell, columns, .. } = self.rows;
        let all = self.rows.rows();
        if all == 0 {
            return;
        }
        let (row, _) = self.rows.row_of(self.cursor);
        let column = self.cursor / cell % columns;
        let row = row.saturating_add_signed(rows).min(all - 1);
        let square = (row * columns + column).saturating_add_signed(squares).min(all * columns - 1);
        self.cursor = self.rows.row(square / columns) + square % columns * cell;
        self.scroll();
    }

    /// To the first row, or the last.
    pub fn go_to_end(&mut self, last: bool) {
        self.move_by(0, if last { i64::MAX } else { i64::MIN });
        let column = self.cursor / self.rows.cell.max(1) % self.rows.columns.max(1);
        self.move_by(-(column as i64), 0);
    }

    /// The rows of squares that PgUp and PgDn go by.
    pub fn page(&self) -> i64 {
        i64::from(self.room.1 / self.size.rows()).saturating_sub(1).max(1)
    }

    /// Has a square stand for less, and puts the cursor on frame `to`, which its
    /// square has. False if a square is one frame already.
    pub fn zoom_in(&mut self, to: u64) -> bool {
        let cell = (zoomed_in(self.cell_bytes()) / PAGE_SIZE).max(1);
        if self.rows.cell <= 1 {
            return false;
        }
        self.cursor = to;
        self.set_cell(Some(cell));
        true
    }

    /// Has a square stand for more. False if all of the RAM is on the screen.
    pub fn zoom_out(&mut self) -> bool {
        if self.rows.cell == 0 || self.fits() {
            return false;
        }
        let cell = (zoomed_out(self.cell_bytes()) / PAGE_SIZE).min(self.frames_to_fit(self.size));
        self.cursor = self.cursor().0;
        self.set_cell(Some(cell).filter(|&cell| cell != self.frames_to_fit(SquareSize::Normal)));
        true
    }

    /// Has a square stand for as little as shows all of the RAM, with squares of the
    /// normal size.
    pub fn fit(&mut self) {
        self.set_cell(None);
    }

    /// Whether all of the RAM is on the screen.
    pub fn fits(&self) -> bool {
        self.rows.cell >= self.frames_to_fit(self.size)
    }

    /// The cursor stays at the same height on the screen.
    fn set_cell(&mut self, cell: Option<u64>) {
        let above = self.above_cursor();
        self.cell = cell;
        self.divide();
        self.put_cursor_below(above);
    }

    /// The keys that move the cursor, zoom and open the inspector, as on the map: `+`
    /// puts the cursor on the frame of its square that `landing` gives.
    pub fn handle_key(&mut self, key: &KeyEvent, landing: impl FnOnce(&RamView) -> u64) -> Taken {
        let step = if key.modifiers.contains(KeyModifiers::SHIFT) { BIG_STEP } else { 1 };
        let (before, mut taken) = (self.cursor, Taken::Yes);
        match key.code {
            KeyCode::Left | KeyCode::Char('h') => self.move_by(-step, 0),
            KeyCode::Right | KeyCode::Char('l') => self.move_by(step, 0),
            KeyCode::Up | KeyCode::Char('k') => self.move_by(0, -step),
            KeyCode::Down | KeyCode::Char('j') => self.move_by(0, step),
            KeyCode::Char('H') => self.move_by(-BIG_STEP, 0),
            KeyCode::Char('L') => self.move_by(BIG_STEP, 0),
            KeyCode::Char('K') => self.move_by(0, -BIG_STEP),
            KeyCode::Char('J') => self.move_by(0, BIG_STEP),
            KeyCode::PageUp => self.move_by(0, -self.page()),
            KeyCode::PageDown => self.move_by(0, self.page()),
            KeyCode::Home => self.go_to_end(false),
            KeyCode::End => self.go_to_end(true),
            KeyCode::Char('+' | '=') => _ = self.zoom_in(landing(self)),
            KeyCode::Char('-') => _ = self.zoom_out(),
            KeyCode::Char('e') => self.is_open = !self.is_open,
            KeyCode::Esc if self.is_open => self.is_open = false,
            KeyCode::Char('0') => {
                self.fit();
                if self.size.is_large() {
                    taken = Taken::Saying("with cells of the normal size (_), all of the RAM fits on the screen");
                }
            }
            _ => taken = Taken::No,
        }
        self.placed |= self.cursor != before;
        taken
    }

    /// A click puts the cursor on the square under the pointer. False if there is
    /// none.
    pub fn click(&mut self, x: u16, y: u16) -> bool {
        let Some(square) = self.square_at(x, y) else { return false };
        self.go_to(square);
        self.placed = true;
        true
    }

    /// The wheel zooms at the square under the pointer: in (`up`) as `+` does, or out.
    /// While the pointer stays where it is, it goes on at the square where that began,
    /// as on the map. False if there is no square.
    pub fn wheel(&mut self, x: u16, y: u16, up: bool, landing: impl FnOnce(&RamView) -> u64) -> bool {
        if self.wheel_at != Some((x, y, self.cursor().0)) && !self.click(x, y) {
            return false;
        }
        _ = if up { self.zoom_in(landing(self)) } else { self.zoom_out() };
        self.wheel_at = Some((x, y, self.cursor().0));
        true
    }

    /// The square drawn at a place of the screen, by its first frame.
    pub fn square_at(&self, x: u16, y: u16) -> Option<u64> {
        let hits = self.hits;
        if !(hits.x..hits.right).contains(&x) || !(hits.y..hits.bottom).contains(&y) {
            return None;
        }
        let (column, row) = (u64::from((x - hits.x) / self.size.columns()), y - hits.y);
        match self.on_screen().find(|&(y, line)| (y..y + self.height(line)).contains(&row))? {
            (_, Line::Row(first)) if column < self.rows.columns => Some(first + column * self.rows.cell),
            _ => None,
        }
    }

    /// What the frames of the square that begins at `first` are used for. It is
    /// counted again only where the picture changed since.
    pub fn tally(&mut self, picture: &Picture, first: u64) -> &Tally {
        let end = first + self.rows.cell;
        let (counted, tally) = self.tallies.entry(first).or_insert((u64::MAX, Tally::default()));
        if *counted == u64::MAX || picture.changed(first, end, *counted) {
            (*counted, *tally) = (picture.changes(), picture.tally(first, end));
        }
        tally
    }

    /// Marks the squares that have a page of what the view was opened for. Once, it
    /// also puts the cursor on the first of these pages, or if none is in RAM, on the
    /// first of the program.
    pub fn mark(&mut self, picture: &Picture) {
        let looked = picture.looked();
        if looked.is_none() || (self.marked.0, self.marked.1) == (looked, self.rows.cell) {
            return;
        }
        let asked = self.asked;
        let frame = |page: Page| picture.ram().frame_at(page.index);
        let asked = || asked.into_iter().flat_map(|asked| asked.pages(picture)).map(frame);
        // The first looks find nothing while memlive does not know the program's
        // mappings yet.
        if !self.placed
            && let Some(first) = asked().next().or_else(|| picture.pages().iter().next().map(frame))
        {
            self.placed = true;
            self.go_to(first);
        }
        self.marked = (looked, self.rows.cell, asked().map(|frame| self.square_of(frame)).collect());
    }

    pub fn is_marked(&self, square: u64) -> bool {
        self.marked.2.contains(&square)
    }
}

/// The columns that a row of squares takes of `columns`: a power of two, at every size
/// of the squares.
pub fn columns_of(columns: u16) -> u16 {
    (cells_per_row_for(columns.into()) as u16).max(SquareSize::Normal.columns())
}

impl Rows {
    /// [`Rows::row`], or 0 where there is no RAM at all.
    fn row_or_zero(&self, row: u64) -> u64 {
        if self.runs.is_empty() { 0 } else { self.row(row) }
    }
}

/// What a square is drawn as.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Square {
    /// The owner that has the most of its frames, and the share of them all that
    /// owners have.
    pub owned: Option<(u8, f64)>,
    /// What the most of the other frames are used for.
    pub rest: Option<Use>,
    /// Some of its RAM is broken.
    pub broken: bool,
}

impl Square {
    /// Of frames that have these uses. `None` where there is no RAM.
    pub fn of(uses: &Uses) -> Option<Square> {
        let all: u64 = uses.iter().map(|(_, frames)| frames).sum();
        if all == 0 {
            return None;
        }
        let most = |owned| uses.iter().map(|(what, _)| *what).find(|what| is_owned(*what) == owned);
        let owned: u64 = uses.iter().filter(|(what, _)| is_owned(*what)).map(|(_, frames)| frames).sum();
        let owned = match most(true) {
            Some(Use::Owned(owner)) => Some((owner, owned as f64 / all as f64)),
            _ => None,
        };
        let broken = uses.iter().any(|(what, _)| *what == Use::Broken);
        Some(Square { owned, rest: most(false), broken })
    }
}

pub(crate) fn is_owned(what: Use) -> bool {
    matches!(what, Use::Owned(_))
}

/// Uses with their frames, the largest first.
pub type Uses = Vec<(Use, u64)>;

/// The uses of `tally` that are told apart on the screen: the page of zeros counts to
/// the kernel, and `seen` says what else is shown as something other than it is.
pub fn grouped(tally: &Tally, seen: impl Fn(Use) -> Use) -> Uses {
    let mut uses = Uses::new();
    for (what, frames) in tally.iter().filter(|(what, _)| *what != Use::NoRam) {
        let what = if what == Use::Zeros { Use::Kernel } else { seen(what) };
        match uses.iter_mut().find(|(of, _)| *of == what) {
            Some((_, sum)) => *sum += frames,
            None => uses.push((what, frames)),
        }
    }
    uses.sort_by_key(|&(what, frames)| (std::cmp::Reverse(frames), what));
    uses
}

#[cfg(test)]
mod tests {
    use mlv_core::computer::{BLOCK, Pages};

    use super::*;

    const GIB: u64 = 1 << 30;

    /// A computer of 12 GiB, with the hole below 4 GiB that devices have.
    fn ram() -> Ram {
        Ram::new(&[(0x1000, 3 * GIB), (4 * GIB, 13 * GIB)])
    }

    /// The view on a terminal of 80 columns and 24 rows.
    fn view() -> RamView {
        let mut view = RamView::new(None);
        view.lay_out(&ram(), 68, 13);
        view
    }

    fn lines(view: &RamView) -> Vec<Line> {
        view.on_screen().map(|(_, line)| line).collect()
    }

    #[test]
    fn at_first_the_squares_show_all_of_the_ram() {
        let mut view = view();
        assert_eq!((view.cell_bytes(), view.rows().columns), (32 << 20, 32));
        let row = GIB / PAGE_SIZE;
        let shown = lines(&view);
        assert_eq!(shown.len(), 13);
        assert_eq!(
            shown[..5],
            [Line::Row(0), Line::Row(row), Line::Row(2 * row), Line::NoRam(3 * row, 4 * row), Line::Row(4 * row)]
        );
        assert_eq!(shown[12], Line::Row(12 * row));
        assert_eq!(view.shown(), (0, 13 * row));
        // On a larger terminal they stand for less.
        view.lay_out(&ram(), 68, 33);
        assert_eq!((view.cell_bytes(), view.rows().lines()), (16 << 20, 25));
        // Without room, there is still a row.
        view.lay_out(&ram(), 1, 0);
        assert_eq!((lines(&view).len(), view.rows().columns), (1, 1));
    }

    /// Larger squares stand for as much as before, and so a part of them is on the
    /// screen, which follows the cursor. A fold keeps its one row.
    #[test]
    fn the_view_of_larger_squares_scrolls_with_the_cursor() {
        let mut view = view();
        view.move_by(0, 3);
        view.wanted = SquareSize::Fourfold;
        view.lay_out(&ram(), 68, 13);
        assert_eq!((view.size(), view.cell_bytes(), view.rows().columns), (SquareSize::Fourfold, 32 << 20, 8));
        assert!(!view.fits());
        let row = GIB / 4 / PAGE_SIZE;
        // The cursor was in the fifth row of the screen, right under the fold. Above it there
        // is room for that alone.
        let fold = Line::NoRam(12 * row, 16 * row);
        let shown: Vec<(u16, Line)> = view.on_screen().collect();
        assert_eq!(shown, [(0, fold), (1, Line::Row(16 * row)), (5, Line::Row(17 * row)), (9, Line::Row(18 * row))]);
        view.move_by(0, 2);
        assert_eq!(lines(&view)[0], fold, "it is on the screen already");
        view.move_by(0, 1);
        assert_eq!(lines(&view), [17, 18, 19].map(|n| Line::Row(n * row)), "no further than it has to");
        view.go_to_end(true);
        assert_eq!(lines(&view), [49, 50, 51].map(|n| Line::Row(n * row)));
        view.go_to_end(false);
        assert_eq!(lines(&view), [0, 1, 2].map(|n| Line::Row(n * row)));
        // Zoomed out as far as it goes, all of the RAM is there.
        while view.zoom_out() {}
        assert!(view.fits());
        assert_eq!((view.cell_bytes(), lines(&view).len()), (GIB, 2));
        view.fit();
        assert_eq!(view.cell_bytes(), 32 << 20, "as with squares of the normal size");
        // Those that find no room are smaller.
        view.lay_out(&ram(), 68, 7);
        assert_eq!(view.size(), SquareSize::Double);
        // From dense squares it goes to the normal ones, which are the smallest here.
        view.wanted = SquareSize::Dense;
        view.lay_out(&ram(), 68, 13);
        assert_eq!((view.size(), view.next_size(false).0), (SquareSize::Normal, None));
        assert_eq!(view.next_size(true).0, Some(SquareSize::Double));
    }

    #[test]
    fn the_cursor_goes_over_the_addresses_without_ram() {
        let mut view = view();
        let at = |view: &RamView| (view.cursor().0 * PAGE_SIZE / GIB, (view.cursor().0 * PAGE_SIZE % GIB) >> 25);
        view.move_by(5, 2);
        assert_eq!(at(&view), (2, 5));
        view.move_by(0, 1);
        assert_eq!(at(&view), (4, 5), "over the fold");
        view.move_by(-6, 0);
        assert_eq!(at(&view), (2, 31), "to the end of the row before");
        view.move_by(1, 0);
        assert_eq!(at(&view), (4, 0));
        view.move_by(0, 100);
        assert_eq!(at(&view), (12, 0));
        view.move_by(100, 0);
        assert_eq!(at(&view), (12, 31), "no further than to the last square");
        view.go_to_end(false);
        assert_eq!(at(&view), (0, 0));
        view.move_by(-1, -1);
        assert_eq!(at(&view), (0, 0));
        view.go_to_end(true);
        assert_eq!(at(&view), (12, 0));
        // A frame at whose address there is no RAM: the nearest row.
        view.go_to(7 * GIB / 2 / PAGE_SIZE);
        assert_eq!(at(&view).0, 4);
    }

    /// Zooming goes down to one page frame, and out again to all of the RAM.
    #[test]
    fn a_zoom_keeps_the_place_and_its_height_on_the_screen() {
        let mut view = view();
        let frame = 9 * GIB / PAGE_SIZE + 12_345;
        view.go_to(frame);
        assert!(!view.zoom_out(), "it shows everything already");
        let height = |view: &RamView| lines(view).iter().position(|line| *line == Line::Row(row_of(view))).unwrap();
        fn row_of(view: &RamView) -> u64 {
            let row = view.rows().cell * view.rows().columns;
            view.cursor().0 / row * row
        }
        let before = height(&view);
        while view.zoom_in(frame) {
            let (first, end) = view.cursor();
            assert!((first..end).contains(&frame), "{first} {end}");
            assert_eq!(height(&view), before);
        }
        assert_eq!((view.cell_bytes(), view.cursor()), (PAGE_SIZE, (frame, frame + 1)));
        assert!(!view.fits());
        while view.zoom_out() {}
        assert!(view.fits());
        assert_eq!(view.cell_bytes(), 32 << 20);
        view.zoom_in(frame);
        view.fit();
        assert!(view.fits() && view.shown().0 == 0);
    }

    #[test]
    fn a_square_is_found_under_the_pointer() {
        let mut view = view();
        view.wanted = SquareSize::Double;
        view.lay_out(&ram(), 68, 23);
        view.hits = Hits { x: 10, y: 5, right: 78, bottom: 28 };
        let (cell, row) = (view.rows().cell, view.rows().cell * view.rows().columns);
        assert_eq!((cell * PAGE_SIZE, row * PAGE_SIZE), (32 << 20, GIB / 2));
        assert_eq!(view.square_at(9, 5), None);
        assert_eq!(view.square_at(10, 5), Some(0));
        assert_eq!(view.square_at(13, 6), Some(0), "its last character");
        assert_eq!(view.square_at(14, 7), Some(row + cell));
        assert_eq!(view.square_at(14, 16), Some(5 * row + cell));
        assert_eq!(view.square_at(14, 17), None, "no RAM");
        assert_eq!(view.square_at(14, 18), Some(8 * row + cell), "a fold has one row");
        assert_eq!(view.square_at(74, 5), None, "beside the last");
    }

    fn uses(parts: &[(usize, Use)]) -> [Use; BLOCK] {
        let mut uses = [Use::Free; BLOCK];
        let mut at = 0;
        for &(frames, what) in parts {
            uses[at..at + frames].fill(what);
            at += frames;
        }
        uses
    }

    fn square(parts: &[(usize, Use)]) -> Option<Square> {
        let mut picture = Picture::new(Ram::new(&[(0, 2 << 20)]));
        picture.read(0, &uses(parts), Instant::now());
        for (index, what) in uses(parts).into_iter().enumerate().filter(|(_, what)| is_owned(*what)) {
            picture.find(index);
            picture.own(index, what);
        }
        Square::of(&grouped(&picture.tally(0, BLOCK as u64), |what| what))
    }

    #[test]
    fn a_square_shows_the_program_over_what_the_rest_is_used_for() {
        let files = square(&[(300, Use::Files)]).unwrap();
        assert_eq!(files, Square { owned: None, rest: Some(Use::Files), broken: false });
        let mixed = [(100, Use::Owned(3)), (28, Use::Owned(4)), (200, Use::Kernel), (1, Use::Broken)];
        let expected = Square { owned: Some((3, 0.25)), rest: Some(Use::Kernel), broken: true };
        assert_eq!(square(&mixed), Some(expected), "the bar is for all of the program's pages there");
        // The page of zeros and the kernel are one.
        let zeros = [(200, Use::Files), (150, Use::Kernel), (100, Use::Zeros), (62, Use::Other)];
        assert_eq!(square(&zeros).unwrap().rest, Some(Use::Kernel));
        assert_eq!(
            square(&[(512, Use::Owned(0))]).unwrap(),
            Square { owned: Some((0, 1.0)), rest: None, broken: false }
        );
        assert_eq!(Square::of(&Uses::new()), None, "no RAM");
    }

    /// A block in the middle of a page is looked for by its page, and the view opens
    /// there.
    #[test]
    fn the_page_of_a_small_block_is_marked() {
        let ram = Ram::new(&[(0, 64 << 20)]);
        let mut picture = Picture::new(ram.clone());
        let mut pages = Pages::default();
        for (addr, index) in [(0x10000, 700), (0x11000, 9000), (0x12000, 40)] {
            pages.push(Page { addr, index, shared: false });
        }
        picture.end_look(Arc::new(pages), Instant::now(), false);
        let mut empty = Picture::new(ram.clone());
        empty.end_look(Arc::default(), Instant::now(), false);
        for (start, end, squares) in [(0x11234, 0x11250, vec![8704]), (0x11ff0, 0x12010, vec![0, 8704])] {
            let mut view = RamView::new(Some(Asked::new(start, end, "the block")));
            view.lay_out(&ram, 16, 4);
            view.mark(&empty);
            assert_eq!(view.cursor().0, 0, "nothing was found yet");
            view.mark(&picture);
            assert_eq!(view.cursor().0, 8704, "the view opens at the block's first page");
            let marked: Vec<u64> =
                (0..32).map(|square| square * 512).filter(|&square| view.is_marked(square)).collect();
            assert_eq!(marked, squares);
        }
        // The user was faster: the cursor stays there.
        let mut view = RamView::new(None);
        view.lay_out(&ram, 16, 4);
        view.handle_key(&KeyEvent::from(KeyCode::Right), |_| 0);
        view.mark(&picture);
        assert_eq!(view.cursor().0, 512);
    }

    /// The squares on the screen are counted again only where something changed.
    #[test]
    fn a_count_follows_the_picture() {
        let ram = Ram::new(&[(0, 64 << 20)]);
        let mut picture = Picture::new(ram.clone());
        let mut view = RamView::new(None);
        view.lay_out(&ram, 16, 4);
        assert_eq!(view.cell_bytes(), 2 << 20);
        assert_eq!(view.tally(&picture, 512).sum(|what| what == Use::NotRead), 512);
        picture.read(1, &uses(&[]), Instant::now());
        assert_eq!(view.tally(&picture, 512).sum(|what| what == Use::Free), 512);
        assert_eq!(view.tally(&picture, 0).sum(|what| what == Use::Free), 0);
        // Another size: the square has other frames.
        view.zoom_in(512);
        view.lay_out(&ram, 16, 4);
        assert_eq!(view.tally(&picture, 512).ram(), view.rows().cell);
    }
}
