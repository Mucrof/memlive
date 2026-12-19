//! Where the screen takes clicks. Whatever a click does something with notes
//! its place as it is drawn, so that a click goes to what is seen under the
//! pointer: no second account of the screen has to agree with the one drawn.

use ratatui::layout::{Position, Rect};

use crate::app::Tab;
use crate::lists::List;

/// What a click finds at its place.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Spot {
    /// A tab's title.
    Tab(Tab),
    /// A row of a list, by its place in the whole list.
    Row(List, usize),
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
        self.0.iter().rev().find(|(area, _)| area.contains(Position { x, y })).copied()
    }
}
