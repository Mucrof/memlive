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
    /// The Malloc tab's arenas.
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
