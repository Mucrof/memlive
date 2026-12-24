//! The colors of the map's cells while ripples spread over it (see
//! [`crate::ripple`]). A cell that they reached keeps the color that the color mode
//! gives to what was reached there, as bright as the step that reached it. All other
//! cells step back, as they do in solo mode.

use mlv_core::cells::CellSummary;

use crate::paint::Painter;
use crate::palette::{ColorMode, Hue, kind_from_key};
use crate::ripple::{Ripple, can_be_lit};

impl Painter<'_> {
    /// The hue of the cell at `addr`, which `ripple` reached. The modes that tell
    /// blocks apart go by the blocks reached there, whatever else the cell holds.
    pub(super) fn lit_hue(&mut self, ripple: &Ripple, addr: u64, cell: &CellSummary, class: u64) -> Hue {
        let end = addr.saturating_add(self.bytes_per_cell);
        let blocks = ripple.spread().into_iter().flat_map(|spread| spread.allocations_in(addr, end));
        let hue = match self.app.color_mode {
            ColorMode::Site | ColorMode::Thread => self.holders.count_of(blocks).top.map(|top| self.holder_hue(top)),
            // By the one with the most bytes there, and of equals by the first.
            ColorMode::Age | ColorMode::Size => {
                let largest = blocks.reduce(|a, b| if b.1 > a.1 { b } else { a });
                largest.map(|(al, _)| self.block_hue(&al))
            }
            ColorMode::Arena => cell.heap_like.then(|| self.arena_hue(cell)),
            _ => Some(self.hue_of(addr, cell, class).0),
        };
        // What it started from can be no block, and nobody may know a block any more
        // that was freed since: such a cell shows what kind of memory it is.
        hue.filter(can_be_lit).unwrap_or_else(|| Hue::Kind(self.kind_shown(kind_from_key(class), cell)))
    }
}

/// The hue of a cell that no ripple reached.
pub(super) fn unlit_hue(cell: &CellSummary) -> Hue {
    if cell.heap.allocated > 0 {
        Hue::SoloOther
    } else if cell.unknown {
        Hue::UnknownHeap
    } else {
        Hue::NoBlock
    }
}
