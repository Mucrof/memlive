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

use std::collections::BTreeMap;

use mlv_core::layout::Geometry;
use mlv_core::{Body, Event, Model};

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

/// The changes of about a second, by length class and start address.
#[derive(Debug, Default)]
struct Generation {
    since: u64,
    /// Class `c` holds the changes of `[2^c, 2^(c+1))` bytes.
    classes: Vec<BTreeMap<u64, Entry>>,
    len: usize,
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
            Body::Alloc { addr, size, .. } | Body::PoolAlloc { addr, size, .. } => {
                self.note(*addr, addr.saturating_add((*size).max(1)), ts, Change::Made)
            }
            Body::Free { addr, size, .. } => {
                let end = size.map_or_else(|| block_end(*addr), |s| addr.saturating_add(s.max(1)));
                self.note(*addr, end, ts, Change::Freed)
            }
            Body::PoolFree { addr, .. } => {
                let end = model
                    .heap()
                    .pool_blocks_in(*addr, addr + 1)
                    .find(|(a, _)| a == addr)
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
    pub fn row(&self, base: u64, geom: Geometry, now: u64, out: &mut Vec<Option<Recent>>) {
        let cells = geom.cells_per_row() as usize;
        out.clear();
        out.resize(cells, None);
        let end = base.saturating_add(geom.row_bytes());
        let since = now.saturating_sub(FADE_NS);
        for generation in [&self.old, &self.new] {
            for (class, changes) in generation.classes.iter().enumerate() {
                if changes.is_empty() {
                    continue;
                }
                let reach = 1u64.checked_shl(class as u32 + 1).unwrap_or(u64::MAX);
                for (&start, entry) in changes.range(base.saturating_sub(reach)..end) {
                    let r = entry.recent;
                    if entry.end <= base || r.ts > now || r.ts < since {
                        continue;
                    }
                    let first = ((start.max(base) - base) / geom.bytes_per_cell) as usize;
                    let last = ((entry.end.min(end) - 1 - base) / geom.bytes_per_cell) as usize;
                    for slot in &mut out[first..=last.min(cells - 1)] {
                        if slot.is_none_or(|s| s.ts <= r.ts) {
                            *slot = Some(r);
                        }
                    }
                }
            }
        }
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
