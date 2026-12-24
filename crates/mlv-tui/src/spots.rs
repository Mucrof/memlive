//! Where the screen takes clicks. Whatever a click does something with notes
//! its place as it is drawn, so that a click goes to what is seen under the
//! pointer: no second account of the screen has to agree with the one drawn.

use ratatui::crossterm::event::KeyCode;
use ratatui::layout::{Position, Rect};

use crate::app::{Order, Tab};
use crate::heapview::Solo;
use crate::help::Nth;
use crate::lists::List;
use crate::timeview::Columns;

/// What a click finds at its place.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Spot {
    /// A tab's title.
    Tab(Tab),
    /// A row of a list, by its place in the whole list.
    Row(List, usize),
    /// The mark by a site, in its row, that says whether its call paths are
    /// shown.
    Paths(usize),
    /// The title of a column that the list can be sorted by.
    Order(Order),
    /// A key where the screen says what it does.
    Key(KeyCode),
    /// The same of `Ctrl+R`, which starts the program again.
    Again,
    /// The columns of a timeline.
    Time(Columns),
    /// A mark or an exec on it, with its name, by the time it was at.
    Mark(u64),
    /// A byte of the hex view, down all its lines: the address in the first.
    Byte(u64),
    /// A site or a thread in the legend.
    Solo(Solo),
    /// The minimap: how many bytes of the mappings, laid end to end, a row of
    /// it stands for, and a column.
    Minimap(u64, u64),
    /// A key that answers the question on the status line.
    Answer(KeyCode),
    /// A line of the help.
    Help(Nth),
    /// What the help says about this session under a name has more to say.
    InHelp(&'static str),
    /// A message, which can lie over the rows above the status line.
    Message,
    /// Something without a use for clicks, over what has one.
    Cover,
}

/// The places noted as the screen was drawn last.
#[derive(Debug, Default)]
pub(crate) struct Spots(Vec<(Rect, Spot)>);

impl Spots {
    /// Forgets them: the screen is drawn anew, or what it shows changed since.
    pub(crate) fn clear(&mut self) {
        self.0.clear();
    }

    pub(crate) fn note(&mut self, area: Rect, spot: Spot) {
        if !area.is_empty() {
            self.0.push((area, spot));
        }
    }

    /// What is seen at column `x` of row `y`, with the area it takes: what was
    /// drawn there last.
    pub(crate) fn at(&self, x: u16, y: u16) -> Option<(Rect, Spot)> {
        self.0.iter().rev().find(|(area, _)| area.contains(Position { x, y })).cloned()
    }

    /// Where the timeline is, and its columns.
    pub(crate) fn timeline(&self) -> Option<(Rect, Columns)> {
        self.0
            .iter()
            .find_map(|(area, spot)| if let Spot::Time(columns) = spot { Some((*area, *columns)) } else { None })
    }
}
