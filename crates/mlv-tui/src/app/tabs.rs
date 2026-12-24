//! The tabs' own state, and what their tables list: the mappings in their
//! order, the events and the biography the Events tab shows, the Sites
//! tab's lines. The map's state, which other tabs use too (the grid, the
//! hex view, the picked block, solo, the diff's baseline, search and
//! selection), is in `App` itself.

use std::cell::RefCell;
use std::time::{Duration, Instant};

use mlv_core::arena::ArenaId;
use mlv_core::model::ThreadInfo;
use mlv_core::{Event, Vma};

use crate::app::{App, BiographyState, BiographyView, Tab};
use crate::arenas::Kept;
use crate::eventfilter::EventFilter;
use crate::heapview::{self, SiteSort, SitesLine};
use crate::lists::{Chosen, List};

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

/// Said where the row that a key acts on stands for nothing any more.
pub(super) const GONE: &str = "what was selected is gone by now. Select another row";

/// An order of a tab's list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Order {
    Mappings(SortKey),
    Sites(SiteSort),
}

/// The Mappings tab's state.
pub struct MappingsTab {
    pub selected: usize,
    /// The start of the mapping selected.
    pub(crate) chosen: Chosen<u64>,
    pub sort: SortKey,
}

/// The arenas per thread, when they were found, and in which state of the
/// model shown: its count of events and the moment of its last.
pub type FoundArenas = (Instant, heapview::ThreadArenas, (u64, u64));

/// The Threads tab's state.
pub struct ThreadsTab {
    pub selected: usize,
    /// The id of the thread selected.
    pub(crate) chosen: Chosen<u32>,
    /// The row of the selected thread's call stack the cursor is at, while it
    /// is in there (`l`), in a core file's session.
    pub in_stack: Option<usize>,
    /// The registers stand in the stack's place, where there is no room for
    /// both (`r`).
    pub registers: bool,
    /// The arenas last found (see [`App::thread_arenas`]).
    pub arenas: RefCell<Option<FoundArenas>>,
}

/// What a line of the Sites tab stands for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SitesThing {
    /// A site, by its name.
    Site(String),
    /// A call path of a site, by the site's name, the functions that called it,
    /// and whether there were more of them.
    Path(String, Vec<String>, bool),
}

impl SitesThing {
    pub(crate) fn of(line: &SitesLine) -> SitesThing {
        match line {
            SitesLine::Site(row) => SitesThing::Site(row.name.clone()),
            SitesLine::Path { site, path, .. } => SitesThing::Path(site.clone(), path.callers.clone(), path.cut),
        }
    }

    pub(crate) fn is(&self, line: &SitesLine) -> bool {
        match (self, line) {
            (SitesThing::Site(name), SitesLine::Site(row)) => *name == row.name,
            (SitesThing::Path(name, callers, cut), SitesLine::Path { site, path, .. }) => {
                name == site && *callers == path.callers && *cut == path.cut
            }
            _ => false,
        }
    }
}

/// The Sites tab's state.
pub struct SitesTab {
    pub selected: usize,
    /// The site or call path selected.
    pub(crate) chosen: Chosen<SitesThing>,
    pub sort: SiteSort,
    /// The site opened into its call paths (`l`), by name.
    pub open: Option<String>,
}

/// The Heap tab's state.
pub struct HeapTab {
    /// The arena whose free chunks the tab shows.
    pub selected: usize,
    /// Which one that is.
    pub(crate) chosen: Chosen<ArenaId>,
    /// The arenas as they were counted last (see [`App::arenas`]).
    pub(crate) arenas: RefCell<Option<Kept>>,
}

/// The Events tab's state.
#[derive(Clone)]
pub struct EventsTab {
    /// Lines scrolled up from the newest event; 0 follows new events.
    pub scroll: usize,
    /// What the tab keeps of its list (`f` there).
    pub filter: EventFilter,
}

/// The whole inspector (`e` on the map): everything there is to say of the
/// cursor's cell, over the map and the timeline.
#[derive(Clone, Copy, Debug, Default)]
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
            Tab::Heap => Some(List::Arenas),
            Tab::Map | Tab::Events | Tab::Help => None,
        }
    }

    /// Sorts a tab's list by `order`, from its first row on.
    pub(super) fn sort_by(&mut self, order: Order) {
        match order {
            Order::Mappings(by) => {
                self.mappings = MappingsTab { selected: 0, chosen: Chosen::default(), sort: by };
                self.set_status(format!("sorted by {}", by.label()));
            }
            Order::Sites(by) => {
                (self.sites.sort, self.sites.selected, self.sites.chosen) = (by, 0, Chosen::default());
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
            List::Arenas => Some(&mut self.heap.selected),
        }
    }

    /// Selects `row` of `list`, as it is on the screen.
    pub(super) fn choose_row(&mut self, list: List, row: usize) {
        if let Some(selected) = self.selected_row(list) {
            *selected = row;
        }
        match list {
            List::Mappings => self.mappings.chosen.choose(row),
            List::Sites => self.sites.chosen.choose(row),
            List::Threads => self.threads.chosen.choose(row),
            List::Arenas => self.heap.chosen.choose(row),
            // Their rows stay where they are.
            List::Stack | List::Findings | List::Biography => {}
        }
    }

    /// Scrolls `list` by `rows`.
    pub(super) fn scroll_list(&mut self, list: List, rows: isize) {
        let Some(selected) = self.selected_row(list).map(|row| *row) else { return };
        let to = self.lists.get_mut().scroll(list, selected, rows);
        if to == selected {
            return;
        }
        if let Some(row) = self.selected_row(list) {
            *row = to;
        }
        match list {
            List::Mappings => self.mappings.chosen.scrolled_to(to),
            List::Sites => self.sites.chosen.scrolled_to(to),
            List::Threads => self.threads.chosen.scrolled_to(to),
            List::Arenas => self.heap.chosen.scrolled_to(to),
            List::Stack | List::Findings | List::Biography => {}
        }
    }

    /// Which arena holds the most of each thread's live bytes. Finding them walks
    /// over every block. So once found, they are found again after `every` at the
    /// earliest, and only if the model shown changed: its count of events, or the
    /// moment of its last.
    pub(crate) fn thread_arenas(&self, every: Duration) -> heapview::ThreadArenas {
        let view = self.view();
        let mut cache = self.threads.arenas.borrow_mut();
        let state = (view.generation(), view.last_ts_ns());
        let now = self.now();
        if cache.as_ref().is_none_or(|(at, _, of)| *of != state && now.saturating_duration_since(*at) >= every) {
            *cache = Some((now, heapview::thread_arenas(view), state));
        }
        if let Some((at, _, of)) = cache.as_ref()
            && *of != state
        {
            self.redraw_by(*at + every);
        }
        cache.as_ref().map(|(_, arenas, _)| arenas.clone()).unwrap_or_default()
    }

    /// The mapping selected in the Mappings tab, wherever it is in the list by
    /// now; `None` once nothing is mapped there.
    pub(crate) fn selected_mapping(&self) -> Option<&Vma> {
        match self.mappings.chosen.thing(self.mappings.selected) {
            Some(&start) => self.view().vma_at(start),
            None => self.sorted_mappings().get(self.mappings.selected).copied(),
        }
    }

    /// The line selected in the Sites tab, wherever it is in the list by now;
    /// `None` once it is gone.
    pub(crate) fn selected_site(&self) -> Option<SitesLine> {
        let mut lines = self.sites_lines();
        let at = match self.sites.chosen.thing(self.sites.selected) {
            Some(thing) => lines.iter().position(|line| thing.is(line))?,
            None => self.sites.selected.min(lines.len().checked_sub(1)?),
        };
        Some(lines.swap_remove(at))
    }

    /// The thread selected in the Threads tab, wherever it is in the list by now;
    /// `None` once it has ended.
    pub(crate) fn selected_thread(&self) -> Option<&ThreadInfo> {
        let threads = self.view().threads();
        match (&self.core, self.threads.chosen.thing(self.threads.selected)) {
            // Listed with the one that crashed first.
            (Some(core), _) => threads.get(&core.threads.get(self.threads.selected)?.tid),
            (None, Some(tid)) => threads.get(tid),
            (None, None) => threads.values().nth(self.threads.selected),
        }
    }

    /// Whether the row chosen in the tab shown stood for something that is gone.
    pub(super) fn row_is_gone(&self) -> bool {
        let nothing = match self.tab {
            Tab::Mappings => self.selected_mapping().is_none(),
            Tab::Sites => self.selected_site().is_none(),
            Tab::Threads => self.selected_thread().is_none(),
            _ => false,
        };
        nothing && self.why_nothing() == GONE
    }

    /// Why no row is selected in the list of the tab shown.
    pub(super) fn why_nothing(&self) -> &'static str {
        let chosen = match self.tab {
            Tab::Mappings => self.mappings.chosen.thing(self.mappings.selected).is_some(),
            Tab::Sites => self.sites.chosen.thing(self.sites.selected).is_some(),
            Tab::Threads => self.threads.chosen.thing(self.threads.selected).is_some(),
            Tab::Heap => self.heap.chosen.thing(self.heap.selected).is_some(),
            Tab::Map | Tab::Events | Tab::Help => false,
        };
        if chosen { GONE } else { "this list is empty" }
    }

    /// Mappings in the table's current sort order.
    pub fn sorted_mappings(&self) -> Vec<&Vma> {
        let mut v: Vec<&Vma> = self.view().vmas().collect();
        let usage = |x: &Vma, f: fn(&mlv_core::VmaUsage) -> u64| self.view().usage(x).map(f).unwrap_or(0);
        // Each mapping is looked up once, not for each comparison: there can be a great many.
        match self.mappings.sort {
            SortKey::Address => {}
            SortKey::Size => v.sort_by_key(|x| std::cmp::Reverse(x.len())),
            SortKey::Rss => v.sort_by_cached_key(|x| std::cmp::Reverse(usage(x, |u| u.rss))),
            SortKey::Swap => v.sort_by_cached_key(|x| std::cmp::Reverse(usage(x, |u| u.swap))),
            SortKey::InCore => {
                let held = |x: &Vma| self.core.as_ref().and_then(|c| c.mapping(x.start)).map_or(0, |m| m.held);
                v.sort_by_cached_key(|x| std::cmp::Reverse(held(x)));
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

    /// The lines of the Sites tab as they are drawn, each site with its trend at
    /// the playhead. None of a program whose allocations are not traced: the heap
    /// has the sites of the one before.
    pub fn sites_lines(&self) -> Vec<SitesLine> {
        if heapview::untraced_program(self.view()).is_some() {
            return Vec::new();
        }
        let trends = self.timeline.site_trends(self.playhead());
        let open = self.sites.open.as_deref();
        heapview::sites_lines_with(self.view().heap(), self.diff.as_ref(), self.sites.sort, open, Some(&trends))
    }

    /// Selects the line of the site `name`, or the first one where it has none.
    pub(crate) fn select_site(&mut self, name: &str) {
        let at = self.sites_lines().iter().position(|l| matches!(l, SitesLine::Site(row) if row.name == name));
        self.sites.selected = at.unwrap_or(0);
        self.sites.chosen = Chosen::default();
        if let Some(at) = at {
            self.sites.chosen.hold(at, SitesThing::Site(name.to_string()));
        }
    }
}
