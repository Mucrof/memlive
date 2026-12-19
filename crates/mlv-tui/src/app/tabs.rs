//! The tabs' own state, and what their tables list: the mappings in their
//! order, the events and the biography the Events tab shows, the Sites
//! tab's lines. The map's state, which other tabs use too (the grid, the
//! hex view, the picked block, solo, the diff's baseline, search and
//! selection), is in `App` itself.

use std::cell::RefCell;
use std::time::Instant;

use mlv_core::{Event, Vma};

use crate::app::{App, BiographyState, BiographyView, Tab};
use crate::eventfilter::EventFilter;
use crate::heapview::{self, SiteSort, SitesLine};
use crate::lists::List;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortKey {
    Address,
    Size,
    Rss,
    Swap,
    /// How much of it a core file holds.
    InCore,
}

impl SortKey {
    /// The order after this one, of a live program's mappings or of a core
    /// file's (`core`).
    pub(super) fn next(self, core: bool) -> SortKey {
        match self {
            SortKey::Address => SortKey::Size,
            SortKey::Size if core => SortKey::InCore,
            SortKey::Size => SortKey::Rss,
            SortKey::Rss => SortKey::Swap,
            SortKey::Swap | SortKey::InCore => SortKey::Address,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            SortKey::Address => "address",
            SortKey::Size => "size",
            SortKey::Rss => "RSS",
            SortKey::Swap => "swap",
            SortKey::InCore => "bytes in the core file",
        }
    }
}

/// An order of a tab's list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Order {
    Mappings(SortKey),
    Sites(SiteSort),
}

/// The Mappings tab's state.
pub struct MappingsTab {
    pub selected: usize,
    pub sort: SortKey,
}

/// The arenas per thread, when they were found, and in which state of the
/// model shown: its count of events and the moment of its last.
pub type FoundArenas = (Instant, heapview::ThreadArenas, (u64, u64));

/// The Threads tab's state.
pub struct ThreadsTab {
    pub selected: usize,
    /// The row of the selected thread's call stack the cursor is at, while it
    /// is in there (`l`), in a core file's session.
    pub in_stack: Option<usize>,
    /// The registers stand in the stack's place, where there is no room for
    /// both (`r`).
    pub registers: bool,
    /// The arenas last found: they are found again at most twice a second,
    /// once the model shown changed.
    pub arenas: RefCell<Option<FoundArenas>>,
}

/// The Sites tab's state.
pub struct SitesTab {
    pub selected: usize,
    pub sort: SiteSort,
    /// The site opened into its call paths (`l`), by name.
    pub open: Option<String>,
}

/// The Malloc tab's state.
pub struct MallocTab {
    /// The arena whose bins the tab shows.
    pub selected: usize,
}

/// The Events tab's state.
pub struct EventsTab {
    /// Lines scrolled up from the newest event; 0 follows new events.
    pub scroll: usize,
    /// What the tab keeps of its list (`f` there).
    pub filter: EventFilter,
}

/// The whole inspector (`e` on the map): everything there is to say of the
/// cursor's cell, over the map and the timeline.
#[derive(Debug, Default)]
pub struct InspectorView {
    pub open: bool,
    /// The first row shown.
    pub scroll: u16,
    /// The rows on screen, set by the renderer.
    pub rows: u16,
    /// The address it describes, as last drawn: another one starts at its
    /// top.
    pub about: Option<u64>,
}

/// The Help tab's state.
pub struct HelpTab {
    /// The first line shown.
    pub scroll: u16,
    /// The tab Help was opened from: `?` and Esc on Help go back to it.
    pub from: Tab,
}

impl App {
    /// The list in which the keys that choose a row do so, if the tab shown has
    /// one.
    pub(super) fn list(&self) -> Option<List> {
        let biography = || matches!(&self.biography, Some(BiographyView { state: BiographyState::Done(_), .. }));
        match self.tab {
            Tab::Mappings => Some(List::Mappings),
            Tab::Sites => Some(List::Sites),
            Tab::Threads if self.core.is_some() && self.threads.in_stack.is_some() => Some(List::Stack),
            Tab::Threads => Some(List::Threads),
            Tab::Events if self.findings.is_some() => Some(List::Findings),
            Tab::Events if biography() => Some(List::Biography),
            Tab::Malloc => Some(List::Arenas),
            Tab::Map | Tab::Events | Tab::Stats | Tab::Help => None,
        }
    }

    /// Sorts a tab's list by `order`, from its first row on.
    pub(super) fn sort_by(&mut self, order: Order) {
        match order {
            Order::Mappings(by) => {
                (self.mappings.sort, self.mappings.selected) = (by, 0);
                self.set_status(format!("sorted by {}", by.label()));
            }
            Order::Sites(by) => {
                (self.sites.sort, self.sites.selected) = (by, 0);
                self.set_status(format!("sites sorted by {}", by.label()));
            }
        }
    }

    /// The selected row of `list`, while there is one.
    pub(super) fn selected_row(&mut self, list: List) -> Option<&mut usize> {
        match list {
            List::Mappings => Some(&mut self.mappings.selected),
            List::Sites => Some(&mut self.sites.selected),
            List::Threads => Some(&mut self.threads.selected),
            List::Stack => self.threads.in_stack.as_mut(),
            List::Findings => self.findings.as_mut().map(|view| &mut view.selected),
            List::Biography => self.biography.as_mut().map(|view| &mut view.selected),
            List::Arenas => Some(&mut self.malloc.selected),
        }
    }

    /// Scrolls `list` by `rows`.
    pub(super) fn scroll_list(&mut self, list: List, rows: isize) {
        let Some(selected) = self.selected_row(list).map(|row| *row) else { return };
        let to = self.lists.get_mut().scroll(list, selected, rows);
        if let Some(row) = self.selected_row(list) {
            *row = to;
        }
    }

    /// Mappings in the table's current sort order.
    pub fn sorted_mappings(&self) -> Vec<&Vma> {
        let mut v: Vec<&Vma> = self.view().vmas().collect();
        let usage = |x: &Vma, f: fn(&mlv_core::VmaUsage) -> u64| self.view().usage(x).map(f).unwrap_or(0);
        match self.mappings.sort {
            SortKey::Address => {}
            SortKey::Size => v.sort_by_key(|x| std::cmp::Reverse(x.len())),
            SortKey::Rss => v.sort_by_key(|x| std::cmp::Reverse(usage(x, |u| u.rss))),
            SortKey::Swap => v.sort_by_key(|x| std::cmp::Reverse(usage(x, |u| u.swap))),
            SortKey::InCore => {
                let held = |x: &Vma| self.core.as_ref().and_then(|c| c.mapping(x.start)).map_or(0, |m| m.held);
                v.sort_by_key(|x| std::cmp::Reverse(held(x)));
            }
        }
        v
    }

    /// The events of the log the Events tab lists, through its filter.
    pub fn events_shown(&self) -> Vec<&Event> {
        let cell = self.cursor_cell();
        self.view().event_log().iter().filter(|e| self.events.filter.matches(e, cell)).collect()
    }

    /// The events of the open biography the Events tab lists, through its
    /// filter, as indices into the biography's events.
    pub fn biography_shown(&self) -> Vec<usize> {
        let Some(BiographyView { state: BiographyState::Done(b), .. }) = &self.biography else { return Vec::new() };
        let cell = self.cursor_cell();
        (0..b.events.len()).filter(|&i| self.events.filter.matches(&b.events[i].1, cell)).collect()
    }

    /// The lines of the Sites tab as they are drawn.
    pub fn sites_lines(&self) -> Vec<SitesLine> {
        self.sites_lines_open(self.sites.open.as_deref())
    }

    /// The lines of the Sites tab with the site `open` open, each site with
    /// its trend at the playhead.
    pub(super) fn sites_lines_open(&self, open: Option<&str>) -> Vec<SitesLine> {
        let trends = self.timeline.site_trends(self.playhead());
        heapview::sites_lines_with(self.view().heap(), self.diff.as_ref(), self.sites.sort, open, Some(&trends))
    }
}
