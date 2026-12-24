//! The mouse. A click goes to what is drawn under the pointer: the parts of the
//! screen note where they take clicks (see [`crate::spots`]), and the map where
//! its cells are ([`GridHits`]). A double click does what Enter does there.
//!
//! [`GridHits`]: crate::app::GridHits

use std::time::{Duration, Instant};

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};

use crate::app::{App, HEX_ROW_BYTES, Tab};
use crate::heapview::SitesLine;
use crate::lists::List;
use crate::spots::Spot;
use crate::timeview::Columns;
use crate::ui::address_at;

/// The longest time between the two presses of a double click, as long as most
/// desktops have it.
const DOUBLE_CLICK: Duration = Duration::from_millis(400);

/// What the mouse did last, which says what it does next.
#[derive(Debug, Default)]
pub(super) struct Pointer {
    /// What a press of the left button went to, while it is held.
    held: Option<Held>,
    /// The column of the timeline that a drag came to, until the moment there
    /// is shown (see [`App::catch_up`]).
    dragged_to: Option<(Columns, u16)>,
    presses: Presses,
    /// The list in which the last press selected a row.
    selected_in: Option<List>,
    /// The pointer's column and row at the wheel's last zoom of the map, and
    /// the cursor that zoom left. The next turn there zooms at the cursor
    /// again, unless something else moved it.
    wheel_at: Option<(u16, u16, u64)>,
}

/// What a drag goes on from.
#[derive(Clone, Copy, Debug)]
enum Held {
    /// A cell of the map: a drag selects.
    Cell(u64),
    /// The timeline: a drag takes the playhead along, or the cursor of the
    /// full-screen one.
    Time,
}

/// When and where the left button was pressed last, while the next press there
/// can be the second one of a double click.
#[derive(Debug, Default)]
pub(crate) struct Presses(Option<(Instant, (u16, u16))>);

impl Presses {
    /// The pointer is at `(x, y)`. Where it left the place of the last press, the
    /// next one begins anew; a hand hardly holds it on one column.
    pub(crate) fn pointer_at(&mut self, x: u16, y: u16) {
        self.0 = self.0.filter(|&(_, (column, row))| row == y && column.abs_diff(x) <= 1);
    }

    /// The button is pressed at `(x, y)`: true for the second press of a double
    /// click.
    pub(crate) fn press(&mut self, x: u16, y: u16, now: Instant) -> bool {
        self.pointer_at(x, y);
        let again = self.0.take().is_some_and(|(at, _)| now.saturating_duration_since(at) <= DOUBLE_CLICK);
        if !again {
            self.0 = Some((now, (x, y)));
        }
        again
    }
}

impl App {
    /// The mouse: a click does what its place on the screen is for, a double
    /// click what Enter does there. On the map, a click moves the cursor, onto
    /// a fold too, a drag selects a range as `v` does, and the wheel zooms in or
    /// out at the cell under the pointer. Elsewhere the wheel scrolls the rows
    /// of a list, or a text as `k` and `j` do, and zooms in time in the
    /// full-screen timeline; with Shift or Alt, it goes by a page, on the map
    /// too, and there through time. Returns whether anything changed.
    pub fn handle_mouse(&mut self, ev: MouseEvent) -> bool {
        self.handle_mouse_at(ev, Instant::now())
    }

    /// As [`App::handle_mouse`], for what happened at `now`.
    pub fn handle_mouse_at(&mut self, ev: MouseEvent, now: Instant) -> bool {
        let (x, y) = (ev.column, ev.row);
        self.pointer.presses.pointer_at(x, y);
        // Many terminals keep the mouse for themselves while Shift is held.
        let by_a_page = ev.modifiers.intersects(KeyModifiers::SHIFT | KeyModifiers::ALT);
        if !matches!(ev.kind, MouseEventKind::Drag(_) | MouseEventKind::Up(_) | MouseEventKind::Moved) {
            self.catch_up();
        }
        // What was found so far can be scrolled and chosen from while one types.
        if self.is_typing_in_help()
            && matches!(ev.kind, MouseEventKind::Down(_) | MouseEventKind::ScrollUp | MouseEventKind::ScrollDown)
        {
            self.end_typing_in_help();
        }
        let acted = match ev.kind {
            MouseEventKind::Moved => {
                // A pointer moved to another cell points anew.
                if self.pointer.wheel_at.is_some_and(|(column, row, _)| (column, row) != (x, y)) {
                    self.pointer.wheel_at = None;
                }
                false
            }
            MouseEventKind::Up(_) => {
                self.pointer.held = None;
                false
            }
            // Until it is answered, a question takes no other input.
            _ if self.prompt.is_some() => match (ev.kind, self.spots.get_mut().at(x, y)) {
                (MouseEventKind::Down(MouseButton::Left), Some((_, Spot::Answer(key)))) => {
                    self.press_key(key);
                    true
                }
                _ => false,
            },
            MouseEventKind::Down(MouseButton::Left) => self.press(x, y, now),
            MouseEventKind::Drag(MouseButton::Left) => self.drag(x, y),
            MouseEventKind::ScrollUp => self.wheel(x, y, true, by_a_page),
            MouseEventKind::ScrollDown => self.wheel(x, y, false, by_a_page),
            _ => false,
        };
        if acted {
            self.touch_contents();
            self.sync_focus(true);
        }
        acted
    }

    /// The left button was pressed.
    fn press(&mut self, x: u16, y: u16, now: Instant) -> bool {
        let again = self.pointer.presses.press(x, y, now);
        let selected_in = self.pointer.selected_in.take();
        let spot = self.spots.borrow().at(x, y);
        match spot {
            // Another row can have come here since the first click.
            Some((_, Spot::Row(list, _))) if again && selected_in == Some(list) => {
                self.press_key(KeyCode::Enter);
                true
            }
            Some((area, spot)) => self.click(spot, (x - area.x, y - area.y), again),
            None => self.click_map(x, y, again),
        }
    }

    /// A click on `spot`, so many `columns` and `rows` into it, or the second one
    /// of a double click (`again`).
    fn click(&mut self, spot: Spot, (columns, rows): (u16, u16), again: bool) -> bool {
        match spot {
            // The titles may have moved as the first click showed its tab.
            Spot::Tab(_) if again => return false,
            Spot::Tab(tab) => self.press_key(KeyCode::Char(tab.digit())),
            Spot::Row(list, row) => {
                self.select_row(list, row);
                self.pointer.selected_in = Some(list);
                if again {
                    self.press_key(KeyCode::Enter);
                }
            }
            // The first click did all there is to do, and can have changed
            // what stands where.
            Spot::Order(_) | Spot::Paths(_) | Spot::Solo(_) if again => return false,
            Spot::Paths(row) => {
                self.select_row(List::Sites, row);
                let open = self.sites.open.clone();
                let is_open =
                    matches!(self.selected_site(), Some(SitesLine::Site(site)) if open.as_ref() == Some(&site.name));
                self.press_key(KeyCode::Char(if is_open { 'h' } else { 'l' }));
            }
            Spot::Byte(first) => {
                self.hex_jump(first.saturating_add(rows as u64 * HEX_ROW_BYTES), false);
                if again {
                    self.press_key(KeyCode::Enter);
                }
            }
            Spot::Solo(solo) => self.set_solo(Some(solo).filter(|solo| self.solo.as_ref() != Some(solo))),
            Spot::Minimap(per_row, per_column) => {
                let at = rows as u64 * per_row + columns as u64 * per_column;
                let Some(addr) = address_at(self.view(), at) else { return false };
                self.stepping(|app| app.jump_to(addr));
            }
            Spot::Order(order) => self.sort_by(order),
            // A click that only meant to bring the terminal to the front must
            // not end the session.
            Spot::Key(KeyCode::Char('q')) => self.set_status("to quit, press q on the keyboard"),
            Spot::Key(key) => self.press_key(key),
            Spot::Again => self.handle_key(KeyEvent::new(KeyCode::Char('r'), KeyModifiers::CONTROL)),
            Spot::Time(timeline) => {
                self.pointer.held = Some(Held::Time);
                let moved = self.point_at_time(timeline, columns);
                if again && self.time_view.is_some() {
                    self.press_key(KeyCode::Enter);
                }
                return moved || again;
            }
            Spot::Mark(t) => {
                self.pointer.held = Some(Held::Time);
                self.point_at_mark(t);
                if again && self.time_view.is_some() {
                    self.press_key(KeyCode::Enter);
                }
            }
            Spot::Help(line) => {
                self.select_in_help(line);
                if again {
                    self.press_key(KeyCode::Enter);
                }
            }
            Spot::InHelp(name) => self.stepping(|app| app.open_help_on(name)),
            Spot::Message => self.clear_status(),
            Spot::Cover | Spot::Answer(_) => return false,
        }
        true
    }

    fn press_key(&mut self, code: KeyCode) {
        self.handle_key(KeyEvent::from(code));
    }

    /// Where the map itself is shown, rather than another tab or something over
    /// it.
    fn on_map(&self) -> bool {
        let covered = self.hex.is_some() || self.time_view.is_some() || self.ram_view.is_some();
        self.tab == Tab::Map && !covered && !self.inspector.open
    }

    /// The map's cell or fold drawn at `(x, y)`.
    fn pointed(&self, x: u16, y: u16) -> Option<u64> {
        if self.on_map() { self.cell_at(x, y).or_else(|| self.fold_at(x, y)) } else { None }
    }

    fn click_map(&mut self, x: u16, y: u16, again: bool) -> bool {
        if self.ram_view.is_some() {
            return self.click_ram(x, y, again);
        }
        let Some(addr) = self.pointed(x, y) else { return false };
        (self.selection, self.grid.cursor, self.grid.aim) = (None, Some(addr), None);
        if again {
            self.press_key(KeyCode::Enter);
        } else {
            self.pointer.held = Some(Held::Cell(addr));
        }
        true
    }

    /// The pointer moved with the left button held.
    fn drag(&mut self, x: u16, y: u16) -> bool {
        let from = match self.pointer.held {
            Some(Held::Cell(from)) => from,
            // Wherever the pointer is by now, its column counts.
            Some(Held::Time) => {
                let Some((area, timeline)) = self.spots.get_mut().timeline() else { return false };
                let column = x.saturating_sub(area.x).min(timeline.last());
                if self.time_view.is_some() {
                    return self.point_at_time(timeline, column);
                }
                self.pointer.dragged_to = Some((timeline, column));
                return false;
            }
            None => return false,
        };
        let cell = if self.on_map() { self.cell_at(x, y) } else { None };
        let Some(addr) = cell else { return false };
        if addr != from && self.selection.is_none() {
            self.selection = Some(from);
            self.set_status("selected (Z: fit to screen, B: history, p: pointers into it, Esc: end)");
        }
        self.grid.cursor = Some(addr);
        true
    }

    /// Shows the moment that a drag along the timeline has come to, if it is
    /// not shown yet, and returns whether anything changed. The loop asks for it
    /// before each frame, and a key counts from there: every moment on the way
    /// would be looked up in the recording, which can take longer than the
    /// pointer takes to go on.
    pub fn catch_up(&mut self) -> bool {
        let Some((timeline, column)) = self.pointer.dragged_to.take() else { return false };
        let moved = self.point_at_time(timeline, column);
        if moved {
            self.touch_contents();
            self.sync_focus(true);
        }
        moved
    }

    /// The wheel was turned, away from the user if `up`.
    fn wheel(&mut self, x: u16, y: u16, up: bool, by_a_page: bool) -> bool {
        if self.on_map() && !by_a_page {
            return self.zoom_at(x, y, up);
        }
        if self.ram_view.is_some() && by_a_page {
            self.press_key(if up { KeyCode::PageUp } else { KeyCode::PageDown });
            return true;
        }
        if self.ram_view.is_some() {
            return self.wheel_ram(x, y, up);
        }
        if self.time_view.is_some() && by_a_page {
            // Through time, where the wheel alone zooms.
            self.press_key(KeyCode::Char(if up { 'H' } else { 'L' }));
        } else if self.time_view.is_some() {
            // At the moment under the pointer, as the map at the cell there.
            let spot = self.spots.get_mut().at(x, y);
            if let Some((area, Spot::Time(timeline))) = spot {
                self.point_at_time(timeline, x - area.x);
            }
            self.press_key(KeyCode::Char(if up { '+' } else { '-' }));
        } else if self.tab == Tab::Help {
            self.scroll_help(up, by_a_page);
        } else if let Some(list) = self.list_at(x, y) {
            let rows = if by_a_page { self.lists.get_mut().room(list) as isize } else { 1 };
            self.scroll_list(list, if up { -rows } else { rows });
        } else {
            self.press_key(match (up, by_a_page) {
                (true, true) => KeyCode::PageUp,
                (false, true) => KeyCode::PageDown,
                (true, false) => KeyCode::Char('k'),
                (false, false) => KeyCode::Char('j'),
            });
        }
        true
    }

    /// Zooms the map in (`up`) or out at the cell under the pointer.
    ///
    /// While the pointer stays still, the wheel keeps zooming at the cell it
    /// zoomed at first, as Enter and `-` keep zooming at the cursor. A zoom
    /// moves that cell to another column, since every row starts at a
    /// multiple of its size. Without the hold, each turn would zoom at
    /// whatever cell then lay under the pointer, and the view would drift
    /// away from the place pointed at. Zooming in, the cursor lands inside
    /// the cell where `z` says, as with `+`.
    fn zoom_at(&mut self, x: u16, y: u16, up: bool) -> bool {
        let held = self.grid.cursor.is_some_and(|c| self.pointer.wheel_at == Some((x, y, c)));
        if !held {
            // An address `g` went to in this cell stays the aim. Zooming out,
            // the aim is the cell's start, so that zooming back in returns to
            // this cell, not to where `z` would land in the larger cell that
            // holds it. Zooming in, no other aim: the cursor lands where `z`
            // says, as with `+`.
            let Some(addr) = self.pointed(x, y) else { return false };
            let end = addr.saturating_add(self.grid.bytes_per_cell);
            let aim = self.grid.aim.filter(|a| (addr..end).contains(a));
            self.grid.cursor = Some(addr);
            self.grid.aim = if up { aim } else { aim.or(Some(addr)) };
        }
        if up {
            self.zoom_in()
        } else {
            self.zoom_out()
        }
        self.pointer.wheel_at = self.grid.cursor.map(|c| (x, y, c));
        true
    }

    /// The list under the pointer, which the keys that choose a row then move in,
    /// or else the one they do already.
    fn list_at(&mut self, x: u16, y: u16) -> Option<List> {
        let list = self.list();
        match self.spots.get_mut().at(x, y) {
            Some((_, Spot::Row(under, _))) if list.is_some_and(|list| list != under) => {
                self.select_row(under, if under == List::Threads { self.threads.selected } else { 0 });
                Some(under)
            }
            _ => list,
        }
    }

    /// Selects `row` of `list`. Of a thread's call stack in a core file's
    /// session, that takes the cursor into the stack, and a thread takes it out.
    fn select_row(&mut self, list: List, row: usize) {
        match list {
            List::Stack => self.threads.in_stack = Some(row),
            List::Threads => {
                self.threads.in_stack = None;
                self.choose_row(list, row);
            }
            _ => self.choose_row(list, row),
        }
    }
}
