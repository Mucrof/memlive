//! The map's other view (`U`): the memory in RAM alone, put together by what it is
//! used for, without the stretches between ([`mlv_core::packed`]). Its cells look as
//! those of the map do, and the keys do with them what they do there. Here is where
//! they are, how much one stands for, and how the cursor gets from one to the next.

use std::rc::Rc;
use std::time::{Duration, Instant};

use mlv_core::Vma;
use mlv_core::layout::{Layout, MAX_BYTES_PER_CELL, MIN_BYTES_PER_CELL};
use mlv_core::packed::{LeftOut, Packed, Piece, Resident};

use crate::app::App;
use crate::app::grid::{FIT_MIN_BYTES_PER_CELL, FitKey, LandedOn, Landing, Place, lines_fitting};
use crate::footprint;
use crate::steady::Steady;

/// Finding out what is in RAM takes at most this part of the time: a program that has
/// many gigabytes there and maps memory all the time is looked at less often.
const PART_OF_TIME: u32 = 20;

/// What takes no more work is done for every frame that shows something new.
const SHORT: Duration = Duration::from_millis(1);

/// What the view is made of, kept from one frame to the next.
#[derive(Debug, Default)]
pub(super) struct PackedMemo {
    memory: Resident,
    /// The state of the model that `memory` is of, when it was found out, and how long
    /// this thread worked on that.
    found: Option<((u64, u64), Instant, Duration)>,
    /// Whether the heap of each thread is a group.
    apart: bool,
    /// The same as a size, 1 if they are one group: it holds still like one.
    together: Steady<FitKey>,
    /// The size of cell at which all of `memory` fits, and the one drawn, which does not
    /// follow what is there for a moment only.
    fit: Option<((FitKey, bool), u64)>,
    drawn: Steady<(FitKey, bool)>,
    /// The arrangement last made, for `memory` as it is.
    layout: Option<(Arranged, Rc<Layout>)>,
}

/// What an arrangement was made with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Arranged {
    bytes_per_cell: u64,
    columns: u64,
    apart: bool,
}

impl PackedMemo {
    /// What is held of sizes is for a moment that is not shown any more.
    pub(super) fn fit_anew(&mut self) {
        self.drawn.forget();
        self.together.forget();
    }

    /// The same, for a program that begins.
    pub(super) fn begin(&mut self) {
        (self.drawn, self.together) = Default::default();
    }

    /// Finds out again what is in RAM, if the model shown changed. What is known from
    /// before is shown a moment longer if it was found out just now; that moment's end
    /// is returned.
    fn renew(&mut self, app: &App) -> Option<Instant> {
        let state = (app.view().generation(), app.view().last_ts_ns());
        let now = Instant::now();
        if let Some((known, at, took)) = self.found {
            let due = at + PART_OF_TIME * took;
            if known == state {
                return None;
            }
            if app.following() && took > SHORT && now < due {
                return Some(due);
            }
        }
        let worked = footprint::thread_time();
        let memory = match &app.core {
            Some(core) => Resident::of_known(app.view(), &core.known),
            None => Resident::of(app.view()),
        };
        // Most events change nothing that is in RAM.
        if memory != self.memory {
            self.memory = memory;
            (self.fit, self.layout) = (None, None);
        }
        self.found = Some((state, now, footprint::thread_time().saturating_sub(worked)));
        None
    }
}

/// The finest size of cell from `least` at which the lines that `wanted` names, from
/// the first to the last, fit on a screen like `screen`.
fn finest(
    memory: &Resident,
    screen: FitKey,
    apart: bool,
    least: u64,
    wanted: impl Fn(&Packed) -> Option<(u64, u64)>,
) -> u64 {
    let mut bytes = least;
    while bytes < MAX_BYTES_PER_CELL {
        let layout = Layout::of_packed(Packed::new(memory, bytes, screen.template.columns, apart));
        let lines = layout.packed().and_then(&wanted);
        let fits =
            |(first, last): (u64, u64)| first + lines_fitting(&layout, first, screen.term_rows, screen.size) > last;
        if lines.is_none_or(fits) {
            break;
        }
        bytes *= 2;
    }
    bytes
}

impl App {
    /// `U`: shows the memory in RAM alone, or the whole address space again. The cursor
    /// keeps its address. Where nothing of its cell is in RAM at that address, it goes
    /// to the first part of the cell that is, and back when nobody moved it since.
    /// Returns the sentence that says so.
    pub(super) fn toggle_packed(&mut self) -> String {
        let before = self.grid.cursor;
        let came_from = self.grid.came_from.filter(|&(_, here)| before == Some(self.geometry().cell_base(here)));
        let cell = self.cursor_cell();
        let aim = self.grid.aim.filter(|aim| cell.is_some_and(|(start, end)| (start..end).contains(aim)));
        let grid = &mut self.grid;
        grid.packed = !grid.packed;
        let width = grid.widths[usize::from(grid.packed)];
        grid.columns = (width / grid.squares().columns()).max(1).into();
        let here = Place {
            bytes_per_cell: grid.bytes_per_cell,
            fit: grid.fit,
            top_addr: grid.top_addr,
            history: std::mem::take(&mut grid.history),
        };
        let there = std::mem::replace(&mut grid.other, here);
        (grid.bytes_per_cell, grid.fit) = (there.bytes_per_cell, there.fit);
        (grid.top_addr, grid.history) = (there.top_addr, there.history);
        self.fit_anew();
        if !self.grid.packed {
            self.grid.cursor = came_from.map(|(there, _)| there).or(aim).or(before);
            return format!("the map shows the whole address space again (U: {})", self.packed_name());
        }
        self.prepare_packed();
        let mut text = match self.core {
            None => "the map shows only the memory that is in RAM (U: the whole address space)",
            Some(_) => "the map shows only what the core file knows (U: the whole address space)",
        }
        .to_string();
        if let Some((start, end)) = cell {
            let at = came_from.map(|(there, _)| there).or(aim).unwrap_or(start);
            let at = self.landing_in_ram(at, start, end).map_or(at, |(at, _)| at);
            (self.grid.cursor, self.grid.came_from) = (Some(at), Some((start, at)));
            if self.shows_no_cell_at(at) && !self.nothing_packed() {
                text = format!("{at:#x} is {}, so this view has no cell for it (U: go back)", self.left_out());
            }
        }
        text
    }

    /// Finds out what is in RAM, how much of it a cell stands for, and whether each
    /// thread's heap is a group: only if there are few enough for the rest to have
    /// room.
    pub(super) fn prepare_packed(&mut self) {
        let before = self.grid.bytes_per_cell;
        let mut memo = self.packed.take();
        if let Some(due) = memo.renew(self) {
            self.redraw_by(due);
        }
        let screen = self.fit_key();
        let many = 3 * memo.memory.groups() as u64 > 2 * screen.term_rows;
        memo.apart = self.held_size(&mut memo.together, screen, many.into()) == 0;
        if self.grid.fit {
            let key = (screen, memo.apart);
            let wanted = match memo.fit {
                Some((k, bytes)) if k == key => bytes,
                _ => {
                    let cells = screen.template.columns * screen.term_rows * if screen.size.is_dense() { 2 } else { 1 };
                    let least = memo.memory.total().div_ceil(cells).next_power_of_two().max(FIT_MIN_BYTES_PER_CELL);
                    finest(&memo.memory, screen, memo.apart, least, |packed| {
                        Some((0, packed.total_lines().checked_sub(1)?))
                    })
                }
            };
            memo.fit = Some((key, wanted));
            self.grid.bytes_per_cell = self.held_size(&mut memo.drawn, key, wanted);
        }
        self.packed.replace(memo);
        if let Some(cursor) = self.grid.cursor.filter(|_| self.grid.bytes_per_cell < before) {
            // Of the larger cell that the cursor was on, only a part is in RAM, and not
            // always the one where it begins.
            let start = cursor - cursor % before;
            let end = start.saturating_add(before);
            let at = self.grid.aim.filter(|aim| (start..end).contains(aim)).unwrap_or(cursor);
            self.grid.cursor = Some(self.landing_in_ram(at, start, end).map_or(at, |(at, _)| at));
        }
    }

    /// The layout of the memory in RAM, at the current granularity.
    pub(super) fn packed_layout(&self) -> Rc<Layout> {
        let mut memo = self.packed.borrow_mut();
        let geom = self.geometry();
        let with = Arranged { bytes_per_cell: geom.bytes_per_cell, columns: geom.columns, apart: memo.apart };
        if let Some((made, layout)) = &memo.layout
            && *made == with
        {
            return layout.clone();
        }
        let packed = Packed::new(&memo.memory, with.bytes_per_cell, with.columns, with.apart);
        let layout = Rc::new(Layout::of_packed(packed));
        memo.layout = Some((with, layout.clone()));
        layout
    }

    /// How much the view shows, and what it leaves out.
    pub(crate) fn packed_sums(&self) -> (u64, LeftOut) {
        let memo = self.packed.borrow();
        (memo.memory.total(), memo.memory.left_out())
    }

    fn nothing_packed(&self) -> bool {
        self.packed_sums().0 == 0
    }

    /// Whether the view shown has no cell for `addr`, which is not in RAM.
    pub(crate) fn shows_no_cell_at(&self, addr: u64) -> bool {
        self.grid.packed && self.layout().line_of_addr(addr).is_none()
    }

    /// The ranges of addresses that are on the screen, in their order: one on the map,
    /// and in this view the cells of each line.
    pub(crate) fn on_screen(&self) -> Vec<(u64, u64)> {
        let layout = self.layout();
        let Some(packed) = layout.packed() else { return Vec::from_iter(self.shown.get()) };
        let range = |piece: Piece| (piece.start, piece.start + piece.cells * packed.bytes_per_cell());
        let mut ranges = Vec::from_iter(self.lines_shown().flat_map(|line| packed.pieces(line)).map(range));
        ranges.sort_unstable();
        ranges
    }

    /// Whether this view is shown, with all cells that it has for `[start, end)` on the
    /// screen.
    pub(crate) fn shows_all_in_ram(&self, start: u64, end: u64) -> bool {
        let layout = self.layout();
        let (Some(packed), shown) = (layout.packed(), self.lines_shown()) else { return false };
        packed.lines_of(start, end).is_none_or(|(first, last)| shown.contains(&first) && shown.contains(&last))
    }

    /// What the view shows, in short.
    pub(crate) fn packed_name(&self) -> &'static str {
        if self.core.is_some() { "only what the core file knows" } else { "only what is in RAM" }
    }

    /// What is true of the memory that the view leaves out.
    pub(crate) fn left_out(&self) -> &'static str {
        if self.core.is_some() { "not in the core file" } else { "not in RAM" }
    }

    /// All that the view shows, for a sentence.
    pub(super) fn packed_whole(&self) -> &'static str {
        if self.core.is_some() { "all the memory whose contents are known" } else { "all the memory in RAM" }
    }

    /// `all`, or as much of it as the view shows, for a sentence.
    pub(super) fn shown_of(&self, all: &str) -> String {
        match (self.grid.packed, &self.core) {
            (false, _) => all.to_string(),
            (true, None) => format!("what is in RAM of {all}"),
            (true, Some(_)) => format!("what the core file knows of {all}"),
        }
    }

    /// The lowest address of what is in RAM.
    pub(super) fn first_in_ram(&self) -> Option<u64> {
        self.packed.borrow().memory.bounds(0, u64::MAX).map(|(first, _)| first)
    }

    /// Where the cursor goes when it was to be at `at` in `[start, end)`, and that is
    /// not in RAM: to the next memory of it that is, or else the first.
    pub(super) fn landing_in_ram(&self, at: u64, start: u64, end: u64) -> Option<(u64, LandedOn)> {
        let memo = self.packed.borrow();
        let next = memo.memory.bounds(at, end).or_else(|| memo.memory.bounds(start, end));
        next.map(|(first, _)| first).filter(|&first| first != at).map(|first| (first, LandedOn::InRam))
    }

    /// Moves the cursor by `dx` cells and `dy` lines. Up and down, it keeps to its
    /// column as well as the cells of a line allow, and is back in it on the next line
    /// that has a cell there. From memory that is not in RAM, any step goes to the cell
    /// nearest to it.
    pub(super) fn move_among_packed(&mut self, packed: &Packed, dx: i64, dy: i64) {
        let Some(cursor) = self.grid.cursor else { return };
        let Some((mut line, mut column)) = packed.nearest(cursor) else { return };
        let (dx, dy) = if packed.position(cursor).is_some() { (dx, dy) } else { (0, 0) };
        let mut lane = None;
        if dy != 0 {
            let kept = self.grid.lane.filter(|&(at, _)| at == cursor).map_or(column, |(_, column)| column);
            line = line.saturating_add_signed(dy).min(packed.total_lines() - 1);
            column = packed.column_near(line, kept).unwrap_or(column);
            lane = Some(kept);
        }
        for _ in 0..dx.unsigned_abs() {
            let Some(next) = packed.beside(line, column, dx > 0) else { break };
            (line, column) = next;
        }
        let Some(at) = packed.cell(line, column) else { return };
        (self.grid.cursor, self.grid.lane) = (Some(at), lane.map(|lane| (at, lane)));
    }

    /// `[` and `]` in this view: the previous or next mapping that has memory in RAM,
    /// outside the cursor's cell `[start, end)`.
    pub(super) fn jump_vma_in_ram(&mut self, (start, end): (u64, u64), forward: bool) {
        let target = {
            let memo = self.packed.borrow();
            let view = self.view();
            let in_ram = |v: &Vma| memo.memory.bounds(v.start, v.end).map(|(first, _)| first);
            let next = |v: &&Vma| if forward { view.next_vma(v.start) } else { view.prev_vma(v.start) };
            let from = if forward { view.next_vma(end - 1) } else { view.prev_vma(start) };
            std::iter::successors(from, next).filter_map(in_ram).find(|&at| forward || at < start)
        };
        match (target, forward) {
            (Some(at), _) => self.jump_to(at),
            (None, true) => self.set_status("this is the last mapping with a cell in this view"),
            (None, false) => self.set_status("this is the first mapping with a cell in this view"),
        }
    }

    /// The size of cell at which what is in RAM of `[start, end)` fits on the screen.
    pub(super) fn size_fitting(&self, start: u64, end: u64) -> Option<u64> {
        let memo = self.packed.borrow();
        memo.memory.bounds(start, end)?;
        let size = self.grid.squares();
        let screen = FitKey { template: self.geometry_with(size), size, ..self.fit_key() };
        Some(finest(&memo.memory, screen, memo.apart, MIN_BYTES_PER_CELL, |packed| packed.lines_of(start, end)))
    }

    /// `Z` in this view: what is in RAM of `[start, end)` fills the screen, with the
    /// cursor at `cursor`, or at the next memory there that is in RAM. Returns whether
    /// there is any.
    pub(super) fn fit_in_ram(&mut self, start: u64, end: u64, cursor: u64) -> bool {
        let Some(bytes) = self.size_fitting(start, end) else {
            self.set_status(format!("this memory is {}, so this view has no cell for it", self.left_out()));
            return false;
        };
        self.grid.cursor = Some(self.landing_in_ram(cursor, start, end).map_or(cursor, |(at, _)| at));
        self.set_bytes_per_cell(bytes, true, Landing::Address);
        let layout = self.layout();
        if let Some((line, _)) = layout.packed().and_then(|packed| packed.lines_of(start, end)) {
            self.place_top(&layout, line);
        }
        self.scroll_to_cursor(&layout);
        true
    }
}
