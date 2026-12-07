//! What the tables of the tabs list: the mappings in their order, the
//! events and the biography the Events tab shows, the Sites tab's lines.

use mlv_core::{Event, Vma};

use crate::app::{App, BiographyState, BiographyView};
use crate::heapview::{self, SitesLine};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortKey {
    Address,
    Size,
    Rss,
    Swap,
}

impl SortKey {
    pub(super) fn next(self) -> SortKey {
        match self {
            SortKey::Address => SortKey::Size,
            SortKey::Size => SortKey::Rss,
            SortKey::Rss => SortKey::Swap,
            SortKey::Swap => SortKey::Address,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            SortKey::Address => "address",
            SortKey::Size => "size",
            SortKey::Rss => "RSS",
            SortKey::Swap => "swap",
        }
    }
}

impl App {
    /// Mappings in the table's current sort order.
    pub fn sorted_mappings(&self) -> Vec<&Vma> {
        let mut v: Vec<&Vma> = self.view().vmas().collect();
        let usage = |x: &Vma, f: fn(&mlv_core::VmaUsage) -> u64| self.view().usage(x).map(f).unwrap_or(0);
        match self.mappings_sort {
            SortKey::Address => {}
            SortKey::Size => v.sort_by_key(|x| std::cmp::Reverse(x.len())),
            SortKey::Rss => v.sort_by_key(|x| std::cmp::Reverse(usage(x, |u| u.rss))),
            SortKey::Swap => v.sort_by_key(|x| std::cmp::Reverse(usage(x, |u| u.swap))),
        }
        v
    }

    /// The events of the log the Events tab lists, through its filter.
    pub fn events_shown(&self) -> Vec<&Event> {
        let cell = self.cursor_cell();
        self.view().event_log().iter().filter(|e| self.events_filter.matches(e, cell)).collect()
    }

    /// The events of the open biography the Events tab lists, through its
    /// filter, as indices into the biography's events.
    pub fn biography_shown(&self) -> Vec<usize> {
        let Some(BiographyView { state: BiographyState::Done(b), .. }) = &self.biography else { return Vec::new() };
        let cell = self.cursor_cell();
        (0..b.events.len()).filter(|&i| self.events_filter.matches(&b.events[i].1, cell)).collect()
    }

    /// The lines of the Sites tab as they are drawn.
    pub fn sites_lines(&self) -> Vec<SitesLine> {
        self.sites_lines_open(self.sites_open.as_deref())
    }

    /// The lines of the Sites tab with the site `open` open, each site with
    /// its trend at the playhead.
    pub(super) fn sites_lines_open(&self, open: Option<&str>) -> Vec<SitesLine> {
        let trends = self.timeline.site_trends(self.playhead());
        heapview::sites_lines_with(self.view().heap(), self.diff.as_ref(), self.sites_sort, open, Some(&trends))
    }
}
