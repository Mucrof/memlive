//! What keeps the program's memory alive, as the latest leak scan found it: the
//! list that `R` opens (see `ui::keepers`), what the keys do there, and the way
//! from a variable to a block.
//!
//! The list has the blocks that leaked as one of its rows, where their bytes
//! put them. A program whose memory grows either lost it or still holds it, and
//! the first rows tell which. Enter on that row lists the blocks (see
//! `ui::findings`), and Esc leads back.

use std::sync::Arc;

use mlv_core::heap::Allocation;
use mlv_core::leaks::keepers::{Keeper, Keepers, Kept};
use mlv_core::pointers::Reachability;

use crate::app::copy::Offer;
use crate::app::{App, FindingsKind, FindingsState, FindingsView, Found, Tab};
use crate::heapview::Solo;
use crate::lists::List;
use crate::palette::ColorMode;
use crate::ui::{keepers, thread_label};

/// A row of the list.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum KeptRow<'a> {
    Keeper(&'a Kept),
    /// The blocks that nothing points to.
    Leaked,
}

/// Where the blocks that leaked stand in the list, if any did.
fn leaked_row(keepers: &Keepers) -> Option<usize> {
    let more = |kept: &Kept| kept.all.bytes >= keepers.leaked.bytes;
    (keepers.leaked.blocks > 0).then(|| keepers.kept.partition_point(more))
}

/// The number of rows of the list.
pub(super) fn rows(keepers: &Keepers) -> usize {
    keepers.kept.len() + usize::from(keepers.leaked.blocks > 0)
}

/// Row `i` of the list.
pub(crate) fn row(keepers: &Keepers, i: usize) -> Option<KeptRow<'_>> {
    let leaked = leaked_row(keepers);
    if leaked == Some(i) {
        return Some(KeptRow::Leaked);
    }
    let before = usize::from(leaked.is_some_and(|leaked| leaked < i));
    keepers.kept.get(i - before).map(KeptRow::Keeper)
}

impl KeptRow<'_> {
    /// The memory that the row stands for: a variable, or the first pointer of
    /// another keeper. The blocks that leaked and registers have none.
    pub(crate) fn place(&self) -> Option<(u64, u64)> {
        match self {
            KeptRow::Keeper(Kept { keeper: Keeper::Variable { start, end, .. }, .. }) => Some((*start, *end)),
            KeptRow::Keeper(kept) => kept.at.map(|at| (at, at + 8)),
            KeptRow::Leaked => None,
        }
    }

    /// The name of the variable, if the row stands for one.
    pub(super) fn variable(&self) -> Option<&str> {
        match self {
            KeptRow::Keeper(Kept { keeper: Keeper::Variable { name, .. }, .. }) => Some(name),
            _ => None,
        }
    }

    /// What there is to copy: where it is, and a variable's name.
    pub(super) fn offers(&self) -> Vec<Offer> {
        match (self.place(), self.variable()) {
            (Some((start, end)), Some(name)) => {
                vec![Offer::address(start), Offer::range(start, end), Offer::new('n', "name", name)]
            }
            (Some((start, _)), None) => vec![Offer::address(start)],
            (None, _) => Vec::new(),
        }
    }
}

impl FindingsView {
    /// What a leak scan found, while the list of what keeps the memory is shown.
    pub(crate) fn kept(&self) -> Option<&Reachability> {
        match &self.state {
            FindingsState::Done(Found::Leaks(r)) if self.what == FindingsKind::Keepers => Some(r),
            _ => None,
        }
    }

    /// The selected row of that list.
    pub(crate) fn kept_row(&self) -> Option<KeptRow<'_>> {
        row(&self.kept()?.keepers, self.selected)
    }
}

impl App {
    /// Enter in the list of what keeps the memory: the blocks that leaked, the
    /// variable on the map, or the thread whose registers hold the pointer. True
    /// if that is all there is to do; otherwise the row stands for an address to
    /// show.
    pub(super) fn open_kept(&mut self) -> bool {
        let Some(view) = self.findings.as_mut() else { return true };
        match view.kept_row() {
            Some(KeptRow::Leaked) => (view.what, view.selected) = (FindingsKind::Leaks, 0),
            Some(KeptRow::Keeper(Kept { keeper: Keeper::Registers { tid }, .. })) => {
                let tid = *tid;
                self.go_to_thread(tid);
            }
            Some(KeptRow::Keeper(Kept { keeper: Keeper::NotLookedFor, .. })) => {
                self.set_status("memlive did not look for the pointers to these blocks, so there is no place to go to");
            }
            _ => return false,
        }
        true
    }

    /// What the latest leak scan found, if it saw the block at `addr` that was
    /// allocated at `born_ns`: since then, that one can have been freed, and another
    /// one be there.
    pub(crate) fn scan_of(&self, addr: u64, born_ns: u64) -> Option<&KeptThen> {
        let same = |(start, al): (u64, &Allocation)| start == addr && al.born_ns == born_ns;
        self.kept.as_ref().filter(|scan| born_ns <= scan.at_ns && self.live().heap().at(addr).is_some_and(same))
    }

    /// `s` in the list of what keeps the memory: the map, with only the blocks in
    /// color that the selected row stands for.
    pub(super) fn solo_kept(&mut self) {
        let selected = self.findings.as_ref().and_then(|view| Some((view.kept()?, view.kept_row()?)));
        let Some((r, row)) = selected else { return };
        let (name, all, of) = match row {
            KeptRow::Keeper(kept) => {
                let place = r.keepers.kept.iter().position(|k| std::ptr::eq(k, kept)).unwrap_or(0);
                (keepers::name(self, &kept.keeper), kept.all, r.keepers.kept_by(place))
            }
            KeptRow::Leaked => ("nothing".into(), r.keepers.leaked, r.keepers.leaked_blocks()),
        };
        if (of.len() as u64) < all.blocks {
            return self.set_status("the heap has too many blocks for memlive to note what keeps each of them");
        }
        let (at_ns, mut blocks, mut next) = (r.at_ns, Vec::with_capacity(of.len()), of.into_iter().peekable());
        self.live().heap().for_each_part(0, u64::MAX, |addr, al, _| {
            while next.next_if(|&kept| kept < addr).is_some() {}
            if next.peek() == Some(&addr) && al.born_ns <= at_ns {
                blocks.push((addr, al.born_ns));
            }
        });
        let Some(&(first, _)) = blocks.first() else {
            return self.set_status("the program has freed all of these blocks since the scan");
        };
        // Neither the colors of mappings nor those of a baseline are of single blocks,
        // and a core file does not say who allocated one.
        if !self.color_mode.is_heap() || self.color_mode == ColorMode::Diff {
            self.color_mode = if self.core.is_some() { ColorMode::Size } else { ColorMode::Site };
        }
        self.set_solo(Some(Solo::Kept(Arc::new(KeptBlocks { name, blocks }))));
        self.jump_to(first);
    }

    fn go_to_thread(&mut self, tid: u32) {
        let row = match &self.core {
            Some(core) => core.threads.iter().position(|t| t.tid == tid),
            None => self.view().threads().keys().position(|&t| t == tid),
        };
        let thread = thread_label(self, tid);
        match row {
            Some(row) => {
                self.tab = Tab::Threads;
                self.choose_row(List::Threads, row);
                self.threads.in_stack = None;
                self.say_with_way_back(format!("a register of thread {thread} has the pointer"), "");
            }
            None => self.set_status(format!("thread {thread} has ended since the scan")),
        }
    }

    /// Closes the list that the Events tab shows instead of the events: that of the
    /// blocks that leaked shows what keeps the others again.
    pub(super) fn close_list(&mut self) {
        let back = match &mut self.findings {
            Some(view) if view.what == FindingsKind::Leaks => {
                view.what = FindingsKind::Keepers;
                view.selected = view.kept().and_then(|r| leaked_row(&r.keepers)).unwrap_or(0);
                view.kept().is_some()
            }
            _ => false,
        };
        if !back {
            (self.findings, self.biography) = (None, None);
        }
    }
}

/// The blocks that one keeper keeps alive, for the map to show them alone.
#[derive(Debug, PartialEq, Eq)]
pub struct KeptBlocks {
    /// What the keeper is called.
    pub name: String,
    /// Where each block is and when it was allocated, in address order. Those that
    /// the program freed since the scan are left out.
    blocks: Vec<(u64, u64)>,
}

impl KeptBlocks {
    /// Whether the block at `addr`, allocated at `born_ns`, is one of them. So many
    /// were `passed` at the last call: as a rule the next block asked about is one
    /// of the next in the list.
    pub(crate) fn has(&self, addr: u64, born_ns: u64, passed: &mut usize) -> bool {
        if passed.checked_sub(1).is_some_and(|last| self.blocks[last].0 >= addr) {
            *passed = 0;
        }
        let rest = &self.blocks[*passed..];
        let near = rest.iter().take(8).position(|b| b.0 >= addr);
        *passed += near.unwrap_or_else(|| rest.partition_point(|b| b.0 < addr));
        self.blocks.get(*passed) == Some(&(addr, born_ns))
    }
}

/// What the latest leak scan found, for the views beside its list.
#[derive(Clone, Debug)]
pub struct KeptThen {
    /// When the program stood still for it, by its own clock.
    pub at_ns: u64,
    pub keepers: Arc<Keepers>,
}
