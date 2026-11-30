//! Putting events from several collectors into one timestamp order
//! ("Sequencer").
//!
//! Each collector delivers its events in batches and with some delay: eBPF
//! records wait in a ring buffer until the reader wakes up, a `/proc`
//! snapshot is stamped when it starts and delivered when it has been parsed,
//! a page scan when it has finished. The sequencer holds every event for a
//! short window after its timestamp and releases events in timestamp order
//! once nothing earlier can still arrive, which is the case for all but
//! exceptionally late ones. On equal timestamps, removals go first, as the
//! effect-timestamp rule prescribes.
//!
//! An event that arrives after later events have already been released (a
//! straggler) is released immediately with its true timestamp. It is not
//! re-stamped: the model needs the true time to apply it without undoing
//! newer changes (guarded apply, see `Model::apply`). Stragglers are
//! counted, so that a window that is too short shows up.

use std::cmp::Reverse;
use std::collections::BinaryHeap;

use crate::event::Event;

/// Default holding time. A `/proc/<pid>/maps` snapshot of a process with
/// 20 000 mappings takes about 20 ms to read and parse, and eBPF records are
/// collected every few milliseconds, so this covers both with a wide margin
/// while staying below what a person notices.
pub const DEFAULT_WINDOW_NS: u64 = 60_000_000;

/// Heap entry: ordered by time, then removals first, then arrival.
struct Held {
    key: (u64, bool, u64),
    event: Event,
}

impl PartialEq for Held {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key
    }
}
impl Eq for Held {}
impl PartialOrd for Held {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Held {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.key.cmp(&other.key)
    }
}

pub struct Sequencer {
    window_ns: u64,
    held: BinaryHeap<Reverse<Held>>,
    arrivals: u64,
    /// Timestamp of the latest released event.
    released_up_to: u64,
    stragglers: u64,
}

impl Sequencer {
    pub fn new(window_ns: u64) -> Sequencer {
        Sequencer { window_ns, held: BinaryHeap::new(), arrivals: 0, released_up_to: 0, stragglers: 0 }
    }

    /// Takes an event. A straggler is returned at once; anything else is
    /// held until [`Sequencer::release`] lets it go.
    pub fn push(&mut self, event: Event) -> Option<Event> {
        if event.ts_ns < self.released_up_to {
            self.stragglers += 1;
            return Some(event);
        }
        self.arrivals += 1;
        let key = (event.ts_ns, !event.body.is_removal(), self.arrivals);
        self.held.push(Reverse(Held { key, event }));
        None
    }

    /// Releases, in order, every event stamped at least one window before
    /// `now_ns`.
    pub fn release(&mut self, now_ns: u64, out: &mut Vec<Event>) {
        let limit = now_ns.saturating_sub(self.window_ns);
        while self.held.peek().is_some_and(|Reverse(h)| h.key.0 <= limit) {
            self.pop_into(out);
        }
    }

    /// Releases everything (the collectors have stopped).
    pub fn flush(&mut self, out: &mut Vec<Event>) {
        while !self.held.is_empty() {
            self.pop_into(out);
        }
    }

    fn pop_into(&mut self, out: &mut Vec<Event>) {
        let Some(Reverse(h)) = self.held.pop() else { return };
        self.released_up_to = self.released_up_to.max(h.event.ts_ns);
        out.push(h.event);
    }

    pub fn held(&self) -> usize {
        self.held.len()
    }

    /// Events that arrived after later ones had already been released.
    pub fn stragglers(&self) -> u64 {
        self.stragglers
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Body, Source};

    fn mark(ts: u64) -> Event {
        Event::new(ts, Source::ProcPoll, Body::Mark { label: ts.to_string().into() })
    }

    fn times(v: &[Event]) -> Vec<u64> {
        v.iter().map(|e| e.ts_ns).collect()
    }

    #[test]
    fn events_come_out_in_time_order_after_the_window() {
        let mut s = Sequencer::new(100);
        for t in [500, 300, 400, 350] {
            assert!(s.push(mark(t)).is_none());
        }
        let mut out = Vec::new();
        s.release(420, &mut out);
        assert_eq!(times(&out), vec![300], "only what is a window old");
        s.release(600, &mut out);
        assert_eq!(times(&out), vec![300, 350, 400, 500]);
    }

    #[test]
    fn removals_go_first_on_equal_time_and_stragglers_pass_through() {
        let mut s = Sequencer::new(10);
        s.push(Event::new(50, Source::Ebpf, Body::ThreadStart { tid: 1, name: "a".into() }));
        s.push(Event::new(50, Source::Ebpf, Body::Unmap { start: 0, len: 4096 }));
        let mut out = Vec::new();
        s.release(100, &mut out);
        assert!(matches!(out[0].body, Body::Unmap { .. }));
        // Something stamped 20 arrives now, after 50 went out.
        let late = s.push(mark(20)).expect("released at once");
        assert_eq!(late.ts_ns, 20);
        assert_eq!(s.stragglers(), 1);
        s.push(mark(200));
        s.flush(&mut out);
        assert_eq!(s.held(), 0);
        assert_eq!(out.last().unwrap().ts_ns, 200);
    }
}
