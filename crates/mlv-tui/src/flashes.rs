//! Flashes and ghosts: what changed in the second before the moment shown.
//!
//! While `F` is on, the map draws a cell brighter for a moment when a block
//! is allocated or freed in it, or the address space changes there
//! (mapped, unmapped, moved, protected, pages given back), and the
//! brightness fades back to the cell's own color over a second. Where a
//! block was freed or memory unmapped and nothing lives now, the cell shows
//! the ghost of what was there for that second: its outline, `▏▕`. This is
//! a visual channel of its own, so it is off by default and the map's
//! settled colors stay as they are.
//!
//! Changes are kept by their start address, the latest one of each, in
//! two generations of about a second each, so that forgetting old ones
//! costs nothing per change. Each generation sorts them by the length of
//! the range they cover, in powers of two, so that the changes reaching
//! into a row of the map are found by looking back from the row's start
//! at most twice the length of the longest change of each class.
//!
//! A busy program changes millions of ranges a second: a row that looked
//! at each change under it would make a frame of a large heap cost tens of
//! milliseconds. So each generation also keeps, for every group of 64
//! pages, the latest change shorter than a group that touches it, and for
//! each of its pages the latest change shorter than a page. A row of cells
//! of a page or more takes those, one per group or page under it, and
//! looks at the longer changes alone one by one: there are few of those
//! under a row, as each covers a page or a group at least.

use std::collections::BTreeMap;

use mlv_core::layout::Geometry;
use mlv_core::pages::PAGE_SIZE;
use mlv_core::{Body, Event, Model};

/// Pages in a group whose latest change a generation keeps, and the bytes
/// they cover.
const GROUP_PAGES: u64 = 64;
const GROUP_BYTES: u64 = GROUP_PAGES * PAGE_SIZE;

/// The length classes shorter than a page, and than a group of pages: a
/// change of class `c` covers `[2^c, 2^(c+1))` bytes.
const PAGE_CLASSES: usize = PAGE_SIZE.trailing_zeros() as usize;
const GROUP_CLASSES: usize = GROUP_BYTES.trailing_zeros() as usize;

/// How long a flash takes to fade, and a ghost to go.
pub const FADE_NS: u64 = 1_000_000_000;

/// What happened to a range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// Allocated or mapped, or changed in place: permissions, pages given
    /// back to the system, a mapping grown where it was.
    Made,
    /// Freed or unmapped: where nothing lives now, a ghost.
    Freed,
}

/// The latest change of a range, or of a cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Recent {
    pub ts: u64,
    pub change: Change,
}

impl Recent {
    /// How bright the change still is at `now`: 1 when it happened, falling
    /// to 0 a second later.
    pub fn strength(self, now: u64) -> f64 {
        let age = now.saturating_sub(self.ts);
        if self.ts > now || age >= FADE_NS { 0.0 } else { 1.0 - age as f64 / FADE_NS as f64 }
    }
}

#[derive(Clone, Copy, Debug)]
struct Entry {
    end: u64,
    recent: Recent,
}

/// A change as a cell sees it: its time, and what decides between changes
/// of the same moment. A row takes, for each cell, the change that comes
/// last in this order: by time, then by generation, length class and
/// start. A change looked at alone and the latest of a page or group that
/// stands for it compare alike.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Order {
    ts: u64,
    generation: u8,
    class: u8,
    start: u64,
}

/// The latest change that touches a page or a group of pages, among the
/// changes of a generation shorter than it.
#[derive(Clone, Copy, Debug)]
struct Latest {
    ts: u64,
    start: u64,
    class: u8,
    change: Change,
}

impl Latest {
    fn order(&self, generation: u8) -> Order {
        Order { ts: self.ts, generation, class: self.class, start: self.start }
    }

    /// Puts `self` in place of `kept` if it comes after it in a cell's
    /// order.
    fn keep(self, kept: &mut Latest) {
        if self.order(0) >= kept.order(0) {
            *kept = self;
        }
    }
}

/// The latest changes that touch a group of pages.
#[derive(Debug)]
struct GroupLatest {
    /// The latest of those shorter than a group.
    latest: Latest,
    /// The latest of those shorter than a page, for each page they touch,
    /// by its place in the group, in order.
    pages: Vec<(u8, Latest)>,
}

/// The changes of about a second, by length class and start address.
#[derive(Debug, Default)]
struct Generation {
    since: u64,
    /// Class `c` holds the changes of `[2^c, 2^(c+1))` bytes.
    classes: Vec<BTreeMap<u64, Entry>>,
    len: usize,
    /// The latest changes that touch each group of pages, by group number.
    groups: BTreeMap<u64, GroupLatest>,
    /// The time of the latest change.
    newest: u64,
}

impl Generation {
    fn insert(&mut self, start: u64, entry: Entry) {
        let class = (63 - (entry.end - start).max(1).leading_zeros()) as usize;
        if self.classes.len() <= class {
            self.classes.resize_with(class + 1, BTreeMap::new);
        }
        if self.classes[class].insert(start, entry).is_none() {
            self.len += 1;
        }
        self.newest = self.newest.max(entry.recent.ts);
        if class >= GROUP_CLASSES {
            return;
        }
        let latest = Latest { ts: entry.recent.ts, start, class: class as u8, change: entry.recent.change };
        let (first_page, last_page) = (start / PAGE_SIZE, (entry.end - 1) / PAGE_SIZE);
        for group in start / GROUP_BYTES..=(entry.end - 1) / GROUP_BYTES {
            let g = self.groups.entry(group).or_insert(GroupLatest { latest, pages: Vec::new() });
            latest.keep(&mut g.latest);
            if class >= PAGE_CLASSES {
                continue;
            }
            let pages = group * GROUP_PAGES..(group + 1) * GROUP_PAGES;
            for page in first_page.max(pages.start)..=last_page.min(pages.end - 1) {
                let slot = (page % GROUP_PAGES) as u8;
                match g.pages.binary_search_by_key(&slot, |(s, _)| *s) {
                    Ok(i) => latest.keep(&mut g.pages[i].1),
                    Err(i) => g.pages.insert(i, (slot, latest)),
                }
            }
        }
    }
}

/// Recent changes of one process, fed with the events applied to the model
/// shown.
#[derive(Debug, Default)]
pub struct Flashes {
    new: Generation,
    old: Generation,
}

impl Flashes {
    /// Forgets every change: the moment shown jumped.
    pub fn clear(&mut self) {
        *self = Flashes::default();
    }

    /// Number of ranges remembered.
    pub fn len(&self) -> usize {
        self.new.len + self.old.len
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Notes a change of `[start, end)` at `ts`.
    pub fn note(&mut self, start: u64, end: u64, ts: u64, change: Change) {
        if end <= start {
            return;
        }
        if ts >= self.new.since.saturating_add(FADE_NS) {
            self.old = std::mem::take(&mut self.new);
            self.new.since = ts;
        }
        self.new.insert(start, Entry { end, recent: Recent { ts, change } });
    }

    /// Notes what `e` changes. `model` is the one it is about to be applied
    /// to, which knows the size of a block freed without one.
    pub fn observe(&mut self, model: &Model, e: &Event) {
        let ts = e.ts_ns;
        let block_end = |addr: u64| match model.heap().at(addr) {
            Some((start, a)) if start == addr => addr.saturating_add(a.size.max(1)),
            _ => addr.saturating_add(1),
        };
        match &e.body {
            // A call that failed: it changes no memory.
            Body::Alloc { addr: 0, .. } => {}
            Body::Alloc { addr, size, .. } | Body::PoolAlloc { addr, size, .. } => {
                self.note(*addr, addr.saturating_add((*size).max(1)), ts, Change::Made)
            }
            Body::Free { addr, size, .. } => {
                let end = size.map_or_else(|| block_end(*addr), |s| addr.saturating_add(s.max(1)));
                self.note(*addr, end, ts, Change::Freed)
            }
            Body::PoolFree { pool, addr } => {
                let end = model
                    .heap()
                    .pool_blocks_in(*addr, addr + 1)
                    .find(|(a, b)| a == addr && b.pool == *pool)
                    .map_or(addr + 1, |(a, b)| a.saturating_add(b.size.max(1)));
                self.note(*addr, end, ts, Change::Freed)
            }
            Body::Realloc { old, new, size, .. } => {
                if *old != 0 && old != new {
                    self.note(*old, block_end(*old), ts, Change::Freed);
                }
                if *new != 0 {
                    self.note(*new, new.saturating_add((*size).max(1)), ts, Change::Made);
                }
            }
            Body::Map { vma, .. } => self.note(vma.start, vma.end, ts, Change::Made),
            Body::Unmap { start, len, .. } => self.note(*start, start.saturating_add(*len), ts, Change::Freed),
            Body::Remap { old_start, old_len, new_start, new_len, .. } => {
                if old_start != new_start {
                    self.note(*old_start, old_start.saturating_add(*old_len), ts, Change::Freed);
                }
                self.note(*new_start, new_start.saturating_add(*new_len), ts, Change::Made);
            }
            Body::Protect { start, len, .. } | Body::Discard { start, len, .. } => {
                self.note(*start, start.saturating_add(*len), ts, Change::Made)
            }
            _ => {}
        }
    }

    /// The latest change of each cell of the row at `base`, by its index in
    /// the row in address order (as `summarize_row` gives cells), among the
    /// changes of the second before `now`.
    ///
    /// In cells of a group of pages or more, each group's latest change
    /// shorter than a group stands for all of those, and in cells of a page
    /// or more each page's latest change shorter than a page: rows start at
    /// a multiple of their length, so each page or group lies in one cell.
    /// A generation with a change after `now`, which the moment shown does
    /// not see yet, has every change looked at instead.
    pub fn row(&self, base: u64, geom: Geometry, now: u64, out: &mut Vec<Option<Recent>>) {
        let cells = geom.cells_per_row() as usize;
        let mut best: Vec<Option<(Order, Change)>> = vec![None; cells];
        let end = base.saturating_add(geom.row_bytes());
        let since = now.saturating_sub(FADE_NS);
        let cell = geom.bytes_per_cell;
        let mut offer = |slots: std::ops::RangeInclusive<usize>, order: Order, change: Change| {
            for slot in &mut best[*slots.start()..=(*slots.end()).min(cells - 1)] {
                if slot.is_none_or(|(o, _)| o <= order) {
                    *slot = Some((order, change));
                }
            }
        };
        for (g, generation) in [&self.old, &self.new].into_iter().enumerate() {
            // The changes shorter than a group, or than a page, by the
            // latest of each group or page: the classes left to look at.
            let shorter = match () {
                _ if generation.newest > now || cell < PAGE_SIZE => 0,
                _ if cell >= GROUP_BYTES => GROUP_CLASSES,
                _ => PAGE_CLASSES,
            };
            let mut take = |at: u64, latest: &Latest| {
                if latest.ts >= since {
                    let slot = ((at - base) / cell) as usize;
                    offer(slot..=slot, latest.order(g as u8), latest.change);
                }
            };
            let groups = (shorter > 0).then(|| generation.groups.range(base / GROUP_BYTES..end.div_ceil(GROUP_BYTES)));
            for (&group, gl) in groups.into_iter().flatten() {
                if shorter == GROUP_CLASSES {
                    take(group * GROUP_BYTES, &gl.latest);
                    continue;
                }
                for (slot, latest) in &gl.pages {
                    let at = group * GROUP_BYTES + u64::from(*slot) * PAGE_SIZE;
                    if (base..end).contains(&at) {
                        take(at, latest);
                    }
                }
            }
            for (class, changes) in generation.classes.iter().enumerate().skip(shorter) {
                if changes.is_empty() {
                    continue;
                }
                let reach = 1u64.checked_shl(class as u32 + 1).unwrap_or(u64::MAX);
                for (&start, entry) in changes.range(base.saturating_sub(reach)..end) {
                    let r = entry.recent;
                    if entry.end <= base || r.ts > now || r.ts < since {
                        continue;
                    }
                    let first = ((start.max(base) - base) / cell) as usize;
                    let last = ((entry.end.min(end) - 1 - base) / cell) as usize;
                    let order = Order { ts: r.ts, generation: g as u8, class: class as u8, start };
                    offer(first..=last, order, r.change);
                }
            }
        }
        out.clear();
        out.extend(best.into_iter().map(|b| b.map(|(o, change)| Recent { ts: o.ts, change })));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mlv_core::Source;

    const S: u64 = FADE_NS;

    fn ev(ts: u64, body: Body) -> Event {
        Event { ts_ns: ts, tid: 1, src: Source::Agent, body }
    }

    #[test]
    fn a_change_fades_over_a_second() {
        let r = Recent { ts: 10 * S, change: Change::Made };
        assert_eq!(r.strength(10 * S), 1.0);
        assert!((r.strength(10 * S + S / 4) - 0.75).abs() < 1e-9);
        assert_eq!(r.strength(11 * S), 0.0);
        assert_eq!(r.strength(9 * S), 0.0, "not yet at an earlier moment");
    }

    #[test]
    fn a_row_gets_the_latest_change_of_each_cell() {
        let geom = Geometry::new(16, 8);
        let mut f = Flashes::default();
        let base = 0x1000;
        f.note(base + 4, base + 36, S, Change::Made); // cells 0, 1, 2
        f.note(base + 32, base + 48, S + 5, Change::Freed); // cell 2, later
        let mut out = Vec::new();
        f.row(base, geom, S + 10, &mut out);
        let kinds: Vec<_> = out.iter().map(|r| r.map(|r| r.change)).collect();
        assert_eq!(kinds, [Some(Change::Made), Some(Change::Made), Some(Change::Freed), None, None, None, None, None]);
        // A second later, all of it has faded.
        f.row(base, geom, 2 * S + 10, &mut out);
        assert!(out.iter().all(Option::is_none));
    }

    /// An allocation that failed has the address 0, and often a huge size.
    #[test]
    fn an_allocation_that_failed_marks_nothing() {
        let mut f = Flashes::default();
        f.observe(&Model::default(), &ev(S, Body::Alloc { addr: 0, size: 1 << 47, stack: 0 }));
        let mut out = Vec::new();
        f.row(0x40_0000, Geometry::new(4096, 4), S + 10, &mut out);
        assert!(out.iter().all(Option::is_none));
    }

    #[test]
    fn a_long_change_from_before_the_row_reaches_into_it() {
        let geom = Geometry::new(4096, 4);
        let mut f = Flashes::default();
        // An unmap of 1 MiB that ends in the second cell of the row.
        let base = 0x10_0000 + 0x10_0000;
        f.note(0x10_0000 + 0x1000, base + 0x1800, S, Change::Freed);
        let mut out = Vec::new();
        f.row(base, geom, S, &mut out);
        assert_eq!(out.iter().filter(|r| r.is_some()).count(), 2);
    }

    /// Random changes over 16 MiB, from a byte to 4 MiB long, over two
    /// generations, some of them at the same moment as the one before:
    /// each row, at every cell size, must show what looking at every change
    /// under it shows, where the latest of each page and group stands for
    /// those shorter than it in cells of a page or more.
    #[test]
    fn rows_show_the_latest_change_of_each_cell_at_every_size() {
        let mut rng = 0x2545_f491_4f6c_dd1du64;
        let mut next = |n: u64| {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng % n
        };
        let (base, span) = (0x7f00_0000_0000u64, 16u64 << 20);
        let mut f = Flashes::default();
        // Every change noted, with its generation: 1 while new, 0 once old.
        let mut noted: Vec<(u64, u64, Order, Change)> = Vec::new();
        let mut starts = std::collections::HashSet::new();
        let (mut ts, mut start) = (10 * S, base);
        for _ in 0..6_000 {
            // Most changes come later than the one before, some a little
            // earlier, as from another thread's ring, and some at the same
            // moment close to it, as a realloc frees and allocates.
            let t = match next(10) {
                0 => ts,
                1 => ts - next(S / 100),
                _ => ts + next(S / 2_000),
            };
            ts = ts.max(t);
            start = if t == ts && next(2) == 0 { start + next(4096) } else { base + next(span) };
            let len = match next(100) {
                0 => 1 + next(4 << 20),
                1..=4 => 1 + next(512 << 10),
                5..=24 => 1 + next(8 << 10),
                _ => 1 + next(256),
            };
            // One change per start, as one per start is kept.
            if !starts.insert(start) {
                continue;
            }
            let change = if next(2) == 0 { Change::Made } else { Change::Freed };
            let since = f.new.since;
            f.note(start, start + len, t, change);
            if f.new.since != since {
                noted.retain(|n| n.2.generation == 1);
                noted.iter_mut().for_each(|n| n.2.generation = 0);
            }
            let class = (63 - len.leading_zeros()) as u8;
            noted.push((start, start + len, Order { ts: t, generation: 1, class, start }, change));
        }
        assert!(f.old.len > 0 && f.new.len > 0, "two generations");
        let mut out = Vec::new();
        // The moment of the last change, and one before some of them, when
        // every change is looked at.
        for now in [ts, ts - S / 4] {
            let since = now.saturating_sub(FADE_NS);
            let shown: Vec<_> = noted.iter().filter(|(_, _, o, _)| o.ts >= since && o.ts <= now).collect();
            for cell in [16, 1 << 10, PAGE_SIZE, 64 << 10, GROUP_BYTES, 2 << 20] {
                let geom = Geometry::new(cell, 64);
                let rows = span.div_ceil(geom.row_bytes());
                // Every row of cells of a page or more, 300 of the smaller.
                let picked: Vec<u64> =
                    if cell >= PAGE_SIZE { (0..rows).collect() } else { (0..300).map(|_| next(rows)).collect() };
                for row in picked {
                    let row_base = base / geom.row_bytes() * geom.row_bytes() + row * geom.row_bytes();
                    let row_end = row_base + geom.row_bytes();
                    let under: Vec<_> = shown.iter().filter(|(s, e, _, _)| *s < row_end && *e > row_base).collect();
                    f.row(row_base, geom, now, &mut out);
                    for (i, got) in out.iter().enumerate() {
                        let (cs, ce) = (row_base + i as u64 * cell, row_base + (i as u64 + 1) * cell);
                        let want = under
                            .iter()
                            .filter(|(s, e, _, _)| *s < ce && *e > cs)
                            .max_by_key(|(_, _, o, _)| *o)
                            .map(|(_, _, o, change)| Recent { ts: o.ts, change: *change });
                        assert_eq!(*got, want, "cell {i} of the row at {row_base:#x}, {cell} B a cell");
                    }
                }
            }
        }
    }

    #[test]
    fn old_changes_are_forgotten_two_generations_later() {
        let mut f = Flashes::default();
        f.note(0x1000, 0x1010, S, Change::Made);
        f.note(0x2000, 0x2010, 2 * S, Change::Made);
        assert_eq!(f.len(), 2);
        f.note(0x3000, 0x3010, 3 * S, Change::Made);
        assert_eq!(f.len(), 2, "the first one went with its generation");
    }

    #[test]
    fn a_free_without_a_size_covers_the_whole_block() {
        let mut model = Model::default();
        model.apply(ev(S, Body::HeapTraced { from_start: true }));
        model.apply(ev(S, Body::Alloc { addr: 0x5000, size: 100, stack: 0 }));
        let mut f = Flashes::default();
        let free = ev(2 * S, Body::Free { addr: 0x5000, size: None, stack: mlv_core::heap::NO_STACK });
        f.observe(&model, &free);
        let mut out = Vec::new();
        f.row(0x5000, Geometry::new(16, 16), 2 * S, &mut out);
        assert_eq!(out.iter().filter(|r| r.is_some_and(|r| r.change == Change::Freed)).count(), 7);
    }
}
