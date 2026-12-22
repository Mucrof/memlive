//! The biography of an address range: every recorded event that changed it, in
//! time order. Who mapped the memory and who unmapped it, who allocated a block
//! there, from where and on which thread, who freed it, and who was given the
//! same addresses next; what a heap walk found there. It answers questions
//! about use after free and stale pointers, where the present state no longer
//! tells.
//!
//! The recording is the only place that holds this: the model keeps the
//! present, and its event log keeps no allocations. Decoding every event
//! chunk costs about a tenth of a second per million events (3.3 million in
//! 0.32 to 0.41 s), so the interface does it in a thread of its own and
//! stays usable meanwhile; and a recording says what each chunk touched
//! ([`Touches`]), so that only those that can hold events of the range are
//! decoded.

use anyhow::Result;
use mlv_core::{Body, Event};
use serde::{Deserialize, Serialize};

use crate::file::{ChunkKind, Reader};

/// At most this many events are kept, the latest ones; how many there
/// were in all is counted.
pub const MAX_EVENTS: usize = 20_000;

#[derive(Clone, Debug, Default)]
pub struct Biography {
    pub start: u64,
    pub end: u64,
    /// `(position in the recording, event)`, in recording order.
    pub events: Vec<(u64, Event)>,
    /// How many events touched the range, including those not kept.
    pub total: u64,
    /// The recording was read up to here (a live one grows meanwhile).
    pub scanned_to_ns: u64,
    /// Chunks not decoded, since they could not hold an event of the range.
    pub skipped_chunks: u64,
}

/// Whether `e` changed something in `[start, end)`. Residency scans and
/// counters do not count: they observe, and there are many. An event may name
/// any address, one that no program can have included.
pub fn touches(e: &Event, start: u64, end: u64) -> bool {
    let of = |s: u64, len: u64| (s, s.saturating_add(len));
    let hit = |(s, e): (u64, u64)| s < end && e.max(s.saturating_add(1)) > start;
    match &e.body {
        Body::Map { .. } | Body::Unmap { .. } | Body::Protect { .. } | Body::Remap { .. } | Body::Discard { .. } => {
            e.body.ranges().into_iter().any(hit)
        }
        Body::ThreadStack { start: s, end: e, .. } => hit((*s, *e)),
        Body::Alloc { addr, size, .. } | Body::PoolAlloc { addr, size, .. } => *addr != 0 && hit(of(*addr, *size)),
        Body::PoolFree { addr, .. } => hit(of(*addr, 1)),
        Body::Free { addr, size, .. } => *addr != 0 && hit(of(*addr, size.unwrap_or(1))),
        // The old block's size is not in the event: its first byte stands
        // for it.
        Body::Realloc { old, new, size, .. } => (*old != 0 && hit(of(*old, 1))) || (*new != 0 && hit(of(*new, *size))),
        Body::HeapWalk(w) => {
            let first = w.chunks.partition_point(|c| c.addr.saturating_add(c.size) <= start);
            w.chunks.get(first).is_some_and(|c| c.addr < end)
        }
        // Those missing may have changed anything.
        Body::Gap { .. } => true,
        _ => false,
    }
}

/// The address ranges `e` changed, as [`touches`] counts them.
pub fn touched_ranges(e: &Event, mut f: impl FnMut(u64, u64)) {
    match &e.body {
        Body::Map { .. } | Body::Unmap { .. } | Body::Protect { .. } | Body::Remap { .. } | Body::Discard { .. } => {
            for (s, end) in e.body.ranges() {
                f(s, end.max(s.saturating_add(1)));
            }
        }
        Body::ThreadStack { start, end, .. } => f(*start, (*end).max(start.saturating_add(1))),
        Body::Alloc { addr, size, .. } | Body::PoolAlloc { addr, size, .. } if *addr != 0 => {
            f(*addr, addr.saturating_add((*size).max(1)))
        }
        Body::PoolFree { addr, .. } => f(*addr, addr.saturating_add(1)),
        Body::Free { addr, size, .. } if *addr != 0 => f(*addr, addr.saturating_add(size.unwrap_or(1).max(1))),
        Body::Realloc { old, new, size, .. } => {
            if *old != 0 {
                f(*old, old.saturating_add(1));
            }
            if *new != 0 {
                f(*new, new.saturating_add((*size).max(1)));
            }
        }
        Body::HeapWalk(w) => {
            if let (Some(first), Some(last)) = (w.chunks.first(), w.chunks.last()) {
                f(first.addr, last.addr.saturating_add(last.size).max(first.addr.saturating_add(1)));
            }
        }
        Body::Gap { .. } => f(0, u64::MAX),
        _ => {}
    }
}

/// What the events of one chunk changed, so that a biography decodes only
/// the chunks that can hold events of its range: a filter of the 64 KiB
/// granules they changed (2048 bits, two hashes, so it can answer yes wrongly
/// but never no), and the ranges that changed more than sixteen granules at
/// once (mappings, heap walks), at most eight, the closest merged.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Touches {
    bits: Vec<u64>,
    wide: Vec<(u64, u64)>,
}

const TOUCH_WORDS: usize = 32;
const GRANULE_SHIFT: u32 = 16;
const WIDE_GRANULES: u64 = 16;
const MAX_WIDE: usize = 8;

impl Default for Touches {
    fn default() -> Touches {
        Touches { bits: vec![0; TOUCH_WORDS], wide: Vec::new() }
    }
}

impl Touches {
    /// What `events` changed.
    pub fn of(events: &[Event]) -> Touches {
        let mut t = Touches::default();
        for e in events {
            t.observe(e);
        }
        t
    }

    /// Adds what `e` changed.
    pub fn observe(&mut self, e: &Event) {
        touched_ranges(e, |s, end| self.add(s, end));
    }

    fn slots(g: u64) -> [usize; 2] {
        let h1 = g.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> (64 - 11);
        let h2 = g.wrapping_mul(0xC2B2_AE3D_27D4_EB4F) >> (64 - 11);
        [h1 as usize, h2 as usize]
    }

    fn add(&mut self, start: u64, end: u64) {
        let (g0, g1) = (start >> GRANULE_SHIFT, (end - 1) >> GRANULE_SHIFT);
        if g1 - g0 >= WIDE_GRANULES {
            self.wide.push((start, end));
            if self.wide.len() > MAX_WIDE {
                // Merge the two ranges closest to each other.
                self.wide.sort_unstable();
                let i = (1..self.wide.len())
                    .min_by_key(|&i| self.wide[i].0.saturating_sub(self.wide[i - 1].1))
                    .expect("more than one");
                let (s, e) = self.wide.remove(i);
                let prev = &mut self.wide[i - 1];
                *prev = (prev.0.min(s), prev.1.max(e));
            }
            return;
        }
        for g in g0..=g1 {
            for slot in Touches::slots(g) {
                self.bits[slot / 64] |= 1 << (slot % 64);
            }
        }
    }

    /// Whether these touches are of the shape [`Touches::of`] gives them,
    /// as those read from a recording must be: a filter of its full length,
    /// which [`Touches::may_touch`] indexes, and no more wide ranges than
    /// are kept.
    pub(crate) fn is_whole(&self) -> bool {
        self.bits.len() == TOUCH_WORDS && self.wide.len() <= MAX_WIDE
    }

    /// Whether the chunk can hold an event that changed `[start, end)`.
    pub fn may_touch(&self, start: u64, end: u64) -> bool {
        if start >= end || self.wide.iter().any(|&(s, e)| s < end && e > start) {
            return start < end;
        }
        let (g0, g1) = (start >> GRANULE_SHIFT, (end - 1) >> GRANULE_SHIFT);
        if g1 - g0 >= 64 {
            return true;
        }
        (g0..=g1).any(|g| Touches::slots(g).iter().all(|&slot| self.bits[slot / 64] & (1 << (slot % 64)) != 0))
    }
}

/// Reads the whole recording and collects the biography of `[start, end)`,
/// reporting progress (0 to 1) after each chunk; `progress` returning false
/// stops the scan early with what was found so far.
pub fn scan(reader: &mut Reader, start: u64, end: u64, mut progress: impl FnMut(f64) -> bool) -> Result<Biography> {
    let chunks: Vec<_> = reader.chunks().into_iter().filter(|c| c.kind == ChunkKind::Events).collect();
    let filters = reader.touches();
    let mut bio = Biography { start, end, ..Biography::default() };
    let mut kept = std::collections::VecDeque::new();
    for (i, meta) in chunks.iter().enumerate() {
        // A chunk that cannot hold an event of the range is not decoded.
        if filters.get(&meta.offset).is_some_and(|t| !t.may_touch(start, end)) {
            bio.scanned_to_ns = bio.scanned_to_ns.max(meta.t_last);
            bio.skipped_chunks += 1;
            continue;
        }
        let events = match reader.read_events(meta) {
            Ok(events) => events,
            // Given back by a live recording since the list was taken.
            Err(_) if !reader.chunks().iter().any(|c| c.offset == meta.offset) => Vec::new(),
            Err(e) => return Err(e),
        };
        for (k, e) in events.into_iter().enumerate() {
            if touches(&e, start, end) {
                bio.total += 1;
                if kept.len() == MAX_EVENTS {
                    kept.pop_front();
                }
                kept.push_back((meta.first_index + k as u64, e));
            }
        }
        bio.scanned_to_ns = bio.scanned_to_ns.max(meta.t_last);
        if !progress((i + 1) as f64 / chunks.len() as f64) {
            break;
        }
    }
    bio.events = kept.into();
    Ok(bio)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mlv_core::Source;

    #[test]
    fn events_touch_what_they_change() {
        let at = |body| Event::new(1, Source::Agent, body);
        assert!(touches(&at(Body::Alloc { addr: 0x1000, size: 0x20, stack: 1 }), 0x1010, 0x1011));
        assert!(!touches(&at(Body::Alloc { addr: 0x1000, size: 0x20, stack: 1 }), 0x1020, 0x1030));
        assert!(touches(&at(Body::Free { addr: 0x1000, size: None, stack: mlv_core::heap::NO_STACK }), 0x1000, 0x1001));
        let realloc = at(Body::Realloc { old: 0x1000, new: 0x9000, size: 0x40, begin_ns: 0, stack: 1 });
        assert!(touches(&realloc, 0x9030, 0x9031) && touches(&realloc, 0x1000, 0x1010));
        assert!(!touches(&realloc, 0x2000, 0x8000), "not what lies between the two blocks");
        assert!(!touches(&at(Body::Mark { label: "m".into() }), 0, u64::MAX));
        // No program can have this block, but an event can name it.
        let last = at(Body::Alloc { addr: u64::MAX - 0xf, size: 0x40, stack: 1 });
        assert!(touches(&last, u64::MAX - 8, u64::MAX) && !touches(&last, 0, 0x1000));
    }
}
