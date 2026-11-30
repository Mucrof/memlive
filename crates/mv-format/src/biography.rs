//! The biography of an address range: every recorded event that changed it, in
//! time order. Who mapped the memory and who unmapped it, who allocated a block
//! there, from where and on which thread, who freed it, and who was given the
//! same addresses next; what a heap walk found there. It answers questions
//! about use after free and stale pointers, where the present state no longer
//! tells.
//!
//! The recording is the only place that holds this: the model keeps the
//! present, and its event log keeps no allocations. Every event chunk is
//! decoded once: about a tenth of a second per million events here (3.3
//! million in 0.32 to 0.41 s), so the interface does it in a thread of its
//! own and stays usable meanwhile.

use anyhow::Result;
use mv_core::{Body, Event};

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
}

/// Whether `e` changed something in `[start, end)`. Residency scans and
/// counters do not count: they observe, and there are many.
pub fn touches(e: &Event, start: u64, end: u64) -> bool {
    let hit = |s: u64, e: u64| s < end && e.max(s + 1) > start;
    match &e.body {
        Body::Map { .. } | Body::Unmap { .. } | Body::Protect { .. } | Body::Remap { .. } | Body::Discard { .. } => {
            e.body.ranges().into_iter().any(|(s, e)| hit(s, e))
        }
        Body::ThreadStack { start: s, end: e, .. } => hit(*s, *e),
        Body::Alloc { addr, size, .. } | Body::PoolAlloc { addr, size, .. } => *addr != 0 && hit(*addr, addr + size),
        Body::PoolFree { addr, .. } => hit(*addr, addr + 1),
        Body::Free { addr, size } => *addr != 0 && hit(*addr, addr + size.unwrap_or(1)),
        // The old block's size is not in the event: its first byte stands
        // for it.
        Body::Realloc { old, new, size, .. } => {
            (*old != 0 && hit(*old, old + 1)) || (*new != 0 && hit(*new, new + size))
        }
        Body::HeapWalk(w) => {
            let first = w.chunks.partition_point(|c| c.addr + c.size <= start);
            w.chunks.get(first).is_some_and(|c| c.addr < end)
        }
        _ => false,
    }
}

/// Reads the whole recording and collects the biography of `[start, end)`,
/// reporting progress (0 to 1) after each chunk; `progress` returning false
/// stops the scan early with what was found so far.
pub fn scan(reader: &mut Reader, start: u64, end: u64, mut progress: impl FnMut(f64) -> bool) -> Result<Biography> {
    let chunks: Vec<_> = reader.chunks().into_iter().filter(|c| c.kind == ChunkKind::Events).collect();
    let mut bio = Biography { start, end, ..Biography::default() };
    let mut kept = std::collections::VecDeque::new();
    for (i, meta) in chunks.iter().enumerate() {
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
    use mv_core::Source;

    #[test]
    fn events_touch_what_they_change() {
        let at = |body| Event::new(1, Source::Agent, body);
        assert!(touches(&at(Body::Alloc { addr: 0x1000, size: 0x20, stack: 1 }), 0x1010, 0x1011));
        assert!(!touches(&at(Body::Alloc { addr: 0x1000, size: 0x20, stack: 1 }), 0x1020, 0x1030));
        assert!(touches(&at(Body::Free { addr: 0x1000, size: None }), 0x1000, 0x1001));
        let realloc = at(Body::Realloc { old: 0x1000, new: 0x9000, size: 0x40, begin_ns: 0, stack: 1 });
        assert!(touches(&realloc, 0x9030, 0x9031) && touches(&realloc, 0x1000, 0x1010));
        assert!(!touches(&realloc, 0x2000, 0x8000), "not what lies between the two blocks");
        assert!(!touches(&at(Body::Mark { label: "m".into() }), 0, u64::MAX));
    }
}
