//! Where the lists of the tabs stand: which of its rows each one shows.
//!
//! A list scrolls only as far as it takes to show the selected row, so its
//! rows hold still while the selection moves among them. The wheel scrolls the
//! rows themselves, and the selected one goes along where it would leave the
//! screen.

/// A list of a tab, one of whose rows is selected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum List {
    Mappings,
    Sites,
    Threads,
    /// The call stack of a thread, in a core file's session.
    Stack,
    /// What a pointer scan found.
    Findings,
    Biography,
    /// The arenas of the Heap tab.
    Arenas,
}

const LISTS: usize = List::Arenas as usize + 1;

/// The rows a list showed when it was last drawn.
#[derive(Clone, Copy, Debug, Default)]
struct Shown {
    first: usize,
    /// How many there is room for.
    room: usize,
    /// How many the list has.
    len: usize,
}

impl Shown {
    /// The first row with no room left empty below the last one, unless the
    /// list is shorter than the room.
    fn last_first(&self) -> usize {
        self.len.saturating_sub(self.room)
    }
}

/// Where every list stands.
#[derive(Debug, Default)]
pub(crate) struct Lists([Shown; LISTS]);

impl Lists {
    /// The first row that `list` shows of its `len`, in room for `room` of
    /// them: the one it showed before, unless `selected` would then be out of
    /// sight.
    pub(crate) fn first_row(&mut self, list: List, selected: usize, room: usize, len: usize) -> usize {
        let shown = &mut self.0[list as usize];
        (shown.room, shown.len) = (room.max(1), len);
        let lowest = (selected + 1).saturating_sub(shown.room);
        shown.first = shown.first.max(lowest).min(selected).min(shown.last_first());
        shown.first
    }

    /// How many rows of `list` there was room for.
    pub(crate) fn room(&self, list: List) -> usize {
        self.0[list as usize].room
    }

    /// Scrolls `list` by `rows`, and returns the row then selected, of which
    /// `selected` was. Where the list does not scroll any further, the
    /// selection goes on to its end.
    pub(crate) fn scroll(&mut self, list: List, selected: usize, rows: isize) -> usize {
        let shown = &mut self.0[list as usize];
        let last = shown.len.saturating_sub(1);
        let first = shown.first.saturating_add_signed(rows).min(shown.last_first());
        if first == shown.first {
            return selected.min(last).saturating_add_signed(rows).min(last);
        }
        shown.first = first;
        selected.clamp(first, (first + shown.room - 1).min(last))
    }
}

/// What the selected row of a list stands for. The rows of a running program's
/// lists move: the list is sorted anew, and rows come and go. The selection goes
/// along with its mapping, site or thread, so that a key acts on the one that
/// was on the screen as it was pressed.
#[derive(Clone, Debug)]
pub struct Chosen<T> {
    /// The row last drawn as the selected one, or chosen since, and what it
    /// stands for, where that was on the screen.
    row: usize,
    thing: Option<T>,
    /// The row where the selection stays, whatever comes there, where nobody
    /// chose it for what it is: a list begins at its top, and the wheel takes
    /// the selection along.
    home: Option<usize>,
    /// What the selection goes to once the list has it, unless the user chooses something
    /// else before.
    awaited: Option<T>,
    /// What the rows on the screen stand for, and the first of them.
    drawn: Vec<T>,
    first: usize,
}

impl<T> Default for Chosen<T> {
    fn default() -> Chosen<T> {
        Chosen { row: 0, thing: None, home: Some(0), awaited: None, drawn: Vec::new(), first: 0 }
    }
}

impl<T: Clone + PartialEq> Chosen<T> {
    /// At the top of a list, until that has `thing`.
    pub(crate) fn awaiting(thing: Option<T>) -> Chosen<T> {
        Chosen { awaited: thing, ..Chosen::default() }
    }

    /// What such a list waits for in another session, of which `selected` was the row
    /// here: what the user chose, or what this one still waits for.
    pub(crate) fn kept(&self, selected: usize) -> Option<&T> {
        let chosen = self.thing(selected).filter(|_| self.home.is_none());
        self.awaited.as_ref().filter(|_| self.row == selected).or(chosen)
    }

    /// What the row `selected` stands for: `None` where that was not on the
    /// screen, and is what the row is now.
    pub(crate) fn thing(&self, selected: usize) -> Option<&T> {
        self.thing.as_ref().filter(|_| self.row == selected)
    }

    /// The user chose `row` of the list on the screen: for what it stands for,
    /// or, of the first row, to be at the top of the list.
    pub(crate) fn choose(&mut self, row: usize) {
        self.go(row, (row == 0).then_some(0));
    }

    /// The wheel moved the selection to `row` of the list on the screen.
    pub(crate) fn scrolled_to(&mut self, row: usize) {
        self.go(row, Some(row));
    }

    fn go(&mut self, row: usize, home: Option<usize>) {
        self.thing = row.checked_sub(self.first).and_then(|i| self.drawn.get(i)).cloned();
        (self.row, self.home, self.awaited) = (row, home, None);
    }

    /// The user chose `thing`, which is in `row`.
    pub(crate) fn hold(&mut self, row: usize, thing: T) {
        (self.row, self.thing, self.home, self.awaited) = (row, Some(thing), None, None);
    }

    fn home_of(&self, selected: usize) -> Option<usize> {
        if self.row == selected { self.home } else { (selected == 0).then_some(0) }
    }

    /// The row to draw as the selected one, of which `selected` was: where `find`
    /// says that its thing is now, or the same row where that is gone.
    pub(crate) fn row_now(&self, selected: usize, find: impl FnOnce(&T) -> Option<usize>) -> usize {
        let stays = self.home_of(selected);
        let chosen = self.thing(selected).filter(|_| stays.is_none());
        let goes_to = self.awaited.as_ref().filter(|_| self.row == selected).or(chosen);
        goes_to.and_then(find).or(stays).unwrap_or(selected)
    }

    /// The list was drawn with `row` as the selected one, of which `selected` was.
    /// Its rows on the screen, from `first` on, stand for `drawn`.
    pub(crate) fn note(&mut self, selected: usize, row: usize, first: usize, drawn: Vec<T>) {
        let home = self.home_of(selected);
        let awaited = self.awaited.take().filter(|_| self.row == selected);
        (self.drawn, self.first) = (drawn, first);
        self.go(row, home);
        match awaited {
            Some(thing) if self.thing.as_ref() == Some(&thing) => self.home = None,
            awaited => self.awaited = awaited,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: List = List::Sites;

    /// Ten rows in room for four.
    fn first(lists: &mut Lists, selected: usize) -> usize {
        lists.first_row(LIST, selected, 4, 10)
    }

    #[test]
    fn rows_hold_still_while_the_selection_moves_among_them() {
        let mut lists = Lists::default();
        assert_eq!([0, 3, 4, 9].map(|row| first(&mut lists, row)), [0, 0, 1, 6], "down, the selected row last");
        assert_eq!([8, 6, 5, 0].map(|row| first(&mut lists, row)), [6, 6, 5, 0], "up, the selected row first");
        first(&mut lists, 9);
        assert_eq!(lists.first_row(LIST, 4, 4, 5), 1, "a list that got shorter leaves no room empty");
        assert_eq!(lists.first_row(LIST, 4, 8, 5), 0, "nor does one with more room");
        assert_eq!(lists.first_row(LIST, 0, 0, 0), 0);
        assert_eq!(lists.first_row(List::Threads, 2, 4, 10), 0, "each list stands by itself");
    }

    /// A list in room for three rows, as a tab draws one.
    #[derive(Default)]
    struct Drawn {
        lists: Lists,
        chosen: Chosen<char>,
        selected: usize,
    }

    impl Drawn {
        /// Draws the rows `list`, and returns which is selected and what it
        /// stands for.
        fn draw(&mut self, list: &str) -> (usize, char) {
            let rows: Vec<char> = list.chars().collect();
            let row = self.chosen.row_now(self.selected, |thing| rows.iter().position(|c| c == thing));
            let row = row.min(rows.len() - 1);
            let first = self.lists.first_row(LIST, row, 3, rows.len());
            self.chosen.note(self.selected, row, first, rows.iter().skip(first).take(3).copied().collect());
            self.selected = row;
            (row, rows[row])
        }

        fn choose(&mut self, row: usize) {
            self.selected = row;
            self.chosen.choose(row);
        }
    }

    #[test]
    fn the_selection_goes_along_with_what_its_row_stands_for() {
        let mut list = Drawn::default();
        list.draw("abcde");
        list.choose(1);
        assert_eq!(list.chosen.thing(1), Some(&'b'), "chosen as it is on the screen");
        assert_eq!(list.draw("acbde"), (2, 'b'));
        assert_eq!(list.draw("acdeb"), (4, 'b'), "the list scrolls along");
        assert_eq!(list.draw("acde"), (3, 'e'), "gone: the row that is there now");
        assert_eq!(list.draw("eacd"), (0, 'e'));
        assert_eq!(list.draw("acde"), (3, 'e'), "it was chosen, although it is in the first row");
        // A row that was not on the screen is what it is when drawn.
        list.choose(0);
        assert_eq!(list.chosen.thing(0), None);
        assert_eq!(list.draw("cadeb"), (0, 'c'));
    }

    #[test]
    fn a_selection_that_nobody_chose_stays_in_its_row() {
        let mut list = Drawn::default();
        assert_eq!(list.draw("abcde"), (0, 'a'));
        assert_eq!(list.chosen.thing(0), Some(&'a'), "a key acts on what is on the screen");
        assert_eq!(list.draw("bacde"), (0, 'b'));
        // The wheel takes it along.
        list.selected = list.lists.scroll(LIST, list.selected, 1);
        list.chosen.scrolled_to(list.selected);
        assert_eq!((list.selected, list.chosen.thing(1)), (1, Some(&'a')));
        assert_eq!(list.draw("bdcae"), (1, 'd'));
        // Sorted anew, a list starts at its top.
        (list.chosen, list.selected) = (Chosen::default(), 0);
        assert_eq!(list.draw("edcba"), (0, 'e'));
        assert_eq!(list.draw("dcbae"), (0, 'd'));
    }

    /// What was selected in one session is selected in the next one as soon as its list
    /// has it, unless the user has chosen something else by then.
    #[test]
    fn a_selection_waits_for_what_it_stood_for() {
        let next = |list: &Drawn| {
            let chosen = Chosen::awaiting(list.chosen.kept(list.selected).copied());
            Drawn { chosen, ..Drawn::default() }
        };
        let mut last = Drawn::default();
        last.draw("abcde");
        assert_eq!(last.chosen.kept(0), None, "nobody chose the first row");
        last.choose(3);
        last.draw("abcde");
        let mut list = next(&last);
        assert_eq!([list.draw("ab"), list.draw("ba")], [(0, 'a'), (0, 'b')], "at the top until then");
        assert_eq!([list.draw("badc"), list.draw("bacd")], [(2, 'd'), (3, 'd')], "and along with it after");
        let mut shorter = next(&last);
        shorter.draw("ab");
        assert_eq!(next(&shorter).draw("abcd"), (3, 'd'), "a session that ended before it came hands it on");
        shorter.choose(1);
        assert_eq!(shorter.draw("abcd"), (1, 'b'));
        assert_eq!(next(&shorter).draw("abcd"), (1, 'b'));
    }

    #[test]
    fn the_wheel_scrolls_the_rows_and_then_goes_to_the_end() {
        let mut lists = Lists::default();
        first(&mut lists, 0);
        assert_eq!(lists.scroll(LIST, 0, 1), 1, "the row that left at the top gives the selection to the next");
        assert_eq!(first(&mut lists, 1), 1);
        assert_eq!(lists.scroll(LIST, 4, -1), 3, "and back, so does the one that left at the bottom");
        assert_eq!(first(&mut lists, 3), 0);
        assert_eq!(lists.scroll(LIST, 3, 4), 4, "a page");
        assert_eq!((lists.scroll(LIST, 4, 4), first(&mut lists, 6)), (6, 6), "the last page");
        assert_eq!((lists.scroll(LIST, 6, 1), first(&mut lists, 7)), (7, 6), "which the selection crosses");
        assert_eq!(lists.scroll(LIST, 7, 4), 9);
        assert_eq!(lists.scroll(LIST, 9, -20), 3);
        assert_eq!(lists.scroll(LIST, 3, -1), 2);
        assert_eq!(Lists::default().scroll(LIST, 0, 1), 0, "a list not drawn yet");
    }
}
