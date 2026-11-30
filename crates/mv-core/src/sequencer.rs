//! Putting events from several collectors into one timestamp order
//! ("Sequencer").
//!
//! Each collector delivers its events in batches and with some delay: eBPF
//! records wait in a ring buffer until the reader wakes up, a `/proc`
//! snapshot is stamped when it starts and delivered when it has been parsed,
//! a page scan when it has finished. The sequencer holds every event for a
//! short window after it arrives and releases events in timestamp order
//! once nothing earlier can still arrive, which is the case for all but
//! exceptionally late ones. On equal timestamps, removals go first, as the
//! effect-timestamp rule prescribes.
//!
//! The window counts from an event's arrival, not from its timestamp. The
//! two are close while the pipeline keeps up. When whoever consumes the
//! events falls behind, everything arrives late, and a window counted from
//! the timestamps would let each event go the moment it arrives: an event
//! of one thread delivered a moment after a newer one of another thread
//! could no longer overtake it.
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
    /// When it may go: a window after it arrived, or after its timestamp
    /// if that is later.
    due_ns: u64,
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

    /// Takes an event that arrives at `now_ns`. A straggler is returned at
    /// once; anything else is held until [`Sequencer::release`] lets it go.
    pub fn push(&mut self, event: Event, now_ns: u64) -> Option<Event> {
        if event.ts_ns < self.released_up_to {
            self.stragglers += 1;
            return Some(event);
        }
        self.arrivals += 1;
        let key = (event.ts_ns, !event.body.is_removal(), self.arrivals);
        let due_ns = now_ns.max(event.ts_ns).saturating_add(self.window_ns);
        self.held.push(Reverse(Held { key, due_ns, event }));
        None
    }

    /// Releases, in order, every event that has been held for its window by
    /// `now_ns`, up to the first that has not.
    pub fn release(&mut self, now_ns: u64, out: &mut Vec<Event>) {
        while self.held.peek().is_some_and(|Reverse(h)| h.due_ns <= now_ns) {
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
            assert!(s.push(mark(t), t).is_none());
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
        s.push(Event::new(50, Source::Ebpf, Body::ThreadStart { tid: 1, name: "a".into() }), 50);
        s.push(Event::new(50, Source::Ebpf, Body::Unmap { start: 0, len: 4096 }), 50);
        let mut out = Vec::new();
        s.release(100, &mut out);
        assert!(matches!(out[0].body, Body::Unmap { .. }));
        // Something stamped 20 arrives now, after 50 went out.
        let late = s.push(mark(20), 100).expect("released at once");
        assert_eq!(late.ts_ns, 20);
        assert_eq!(s.stragglers(), 1);
        s.push(mark(200), 200);
        s.flush(&mut out);
        assert_eq!(s.held(), 0);
        assert_eq!(out.last().unwrap().ts_ns, 200);
    }

    /// The consumer fell behind: events arrive long after their time. One
    /// that arrives a moment after a newer one still goes first.
    #[test]
    fn events_that_arrive_late_are_still_put_in_order() {
        let mut s = Sequencer::new(60);
        let mut out = Vec::new();
        assert!(s.push(mark(100), 1000).is_none());
        s.release(1000, &mut out);
        assert!(out.is_empty(), "held for a window after it arrived");
        assert!(s.push(mark(90), 1030).is_none(), "not a straggler");
        s.release(1070, &mut out);
        assert!(out.is_empty(), "the older one is not due yet, and goes first");
        s.release(1090, &mut out);
        assert_eq!(times(&out), vec![90, 100]);
        assert_eq!(s.stragglers(), 0);
    }
}
