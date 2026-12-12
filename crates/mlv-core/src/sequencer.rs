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
//! newer changes (guarded apply, see `Model::apply`). The stragglers of one
//! batch go out in time order, not in the collector's order (see
//! [`Sequencer::push_batch`]). Stragglers are counted.

use std::cmp::Reverse;
use std::collections::binary_heap::PeekMut;
use std::collections::{BinaryHeap, VecDeque};

use crate::event::Event;

/// Default holding time. A `/proc/<pid>/maps` snapshot of a process with
/// 20 000 mappings takes about 20 ms to read and parse, and eBPF records are
/// collected every few milliseconds, so this covers both with a wide margin
/// while staying below what a person notices.
pub const DEFAULT_WINDOW_NS: u64 = 60_000_000;

/// The holding time to use: [`DEFAULT_WINDOW_NS`], or MEMLIVE_REORDER_MS
/// milliseconds. A machine that stalls threads for longer than the window
/// (an emulated one stalls its processors for up to about 160 ms) delivers some
/// events after later ones were released: the model then counts frees of blocks
/// it never saw allocated. Holding events longer puts them in order again, at
/// the cost of showing them later.
pub fn window_ns() -> u64 {
    std::env::var("MEMLIVE_REORDER_MS")
        .ok()
        .and_then(|ms| ms.trim().parse::<u64>().ok())
        .filter(|&ms| ms > 0)
        .map_or(DEFAULT_WINDOW_NS, |ms| ms.saturating_mul(1_000_000))
}

/// Release order: by time, then removals first, then arrival.
type Key = (u64, bool, u64);

/// An event's place in the release order but for its arrival.
fn order(event: &Event) -> (u64, bool) {
    (event.ts_ns, !event.body.is_removal())
}

struct Held {
    key: Key,
    /// When it may go: a window after it arrived, or after its timestamp
    /// if that is later.
    due_ns: u64,
    event: Event,
}

/// Most events an emptied run keeps room for (about 1.5 MiB of them).
const KEEP_RUN_ROOM: usize = 1 << 14;

/// Events are held in runs, each sorted by key, and released by merging
/// the runs. Each collector delivers its events almost in order, so
/// consecutive arrivals nearly always extend the latest run, and a few
/// dozen runs hold what a window of millions of events per second brings:
/// merging them costs a heap of a few dozen run heads per event, where a
/// heap of every event held (over a hundred thousand) cost a quarter of a
/// microsecond.
pub struct Sequencer {
    window_ns: u64,
    /// The runs, by index; empty ones are reused.
    runs: Vec<VecDeque<Held>>,
    free_runs: Vec<usize>,
    /// The key of each non-empty run's first event, with the run.
    heads: BinaryHeap<Reverse<(Key, usize)>>,
    /// The run the latest arrival went to: the next one extends it if it
    /// sorts after it.
    open: Option<usize>,
    held: usize,
    arrivals: u64,
    /// Timestamp of the latest released event.
    released_up_to: u64,
    /// Whether an event that is not a removal was released at
    /// `released_up_to`: a removal at that time, which should have gone
    /// first, arrives too late.
    released_other_at_last: bool,
    stragglers: u64,
}

impl Sequencer {
    pub fn new(window_ns: u64) -> Sequencer {
        Sequencer {
            window_ns,
            runs: Vec::new(),
            free_runs: Vec::new(),
            heads: BinaryHeap::new(),
            open: None,
            held: 0,
            arrivals: 0,
            released_up_to: 0,
            released_other_at_last: false,
            stragglers: 0,
        }
    }

    /// Takes an event that arrives at `now_ns`. A straggler is returned at
    /// once; anything else is held until [`Sequencer::release`] lets it go.
    pub fn push(&mut self, event: Event, now_ns: u64) -> Option<Event> {
        let late_removal = event.ts_ns == self.released_up_to && self.released_other_at_last && event.body.is_removal();
        if event.ts_ns < self.released_up_to || late_removal {
            self.stragglers += 1;
            return Some(event);
        }
        self.arrivals += 1;
        let (ts, not_removal) = order(&event);
        let key = (ts, not_removal, self.arrivals);
        let due_ns = now_ns.max(event.ts_ns).saturating_add(self.window_ns);
        let held = Held { key, due_ns, event };
        self.held += 1;
        if let Some(r) = self.open
            && self.runs[r].back().is_some_and(|last| last.key < key)
        {
            self.runs[r].push_back(held);
            return None;
        }
        let r = match self.free_runs.pop() {
            Some(r) => r,
            None => {
                self.runs.push(VecDeque::new());
                self.runs.len() - 1
            }
        };
        self.runs[r].push_back(held);
        self.heads.push(Reverse((key, r)));
        self.open = Some(r);
        None
    }

    /// Takes a batch of events that arrive together at `now_ns`, as a
    /// collector delivers them: what is not late is held as by
    /// [`Sequencer::push`], and the stragglers are appended to `late` in
    /// the order they would have gone in, by time with removals first.
    ///
    /// A batch is in the collector's order, which is not time order: the
    /// preload agent's reader takes one thread's ring after another. Within
    /// the window that does not matter. But a collector that fell behind by
    /// more than the window while another kept time (the reader held off
    /// its processor while the /proc poller went on) delivers a batch that
    /// is all stragglers, and in the batch's order one thread's free of a
    /// block could come before another thread's allocation of it.
    pub fn push_batch(&mut self, events: impl IntoIterator<Item = Event>, now_ns: u64, late: &mut Vec<Event>) {
        let start = late.len();
        late.extend(events.into_iter().filter_map(|e| self.push(e, now_ns)));
        // Stable: on equal keys, the order of arrival.
        late[start..].sort_by_key(order);
    }

    /// Releases, in order, every event that has been held for its window by
    /// `now_ns`, up to the first that has not.
    pub fn release(&mut self, now_ns: u64, out: &mut Vec<Event>) {
        self.release_at_most(now_ns, out, usize::MAX);
    }

    /// As [`Sequencer::release`], until `out` holds `max` events.
    pub fn release_at_most(&mut self, now_ns: u64, out: &mut Vec<Event>, max: usize) {
        while out.len() < max
            && let Some(&Reverse((_, r))) = self.heads.peek()
        {
            if self.runs[r].front().is_none_or(|h| h.due_ns > now_ns) {
                return;
            }
            self.pop_into(out);
        }
    }

    /// Releases everything (the collectors have stopped).
    pub fn flush(&mut self, out: &mut Vec<Event>) {
        while !self.heads.is_empty() {
            self.pop_into(out);
        }
    }

    /// Releases the first event of the run with the first key.
    fn pop_into(&mut self, out: &mut Vec<Event>) {
        // The run's next key replaces its head in place: one sift down,
        // where popping and pushing took two (and nothing at all moves
        // while one run holds the earliest events, the usual case).
        let Some(mut top) = self.heads.peek_mut() else { return };
        let r = top.0.1;
        let Some(h) = self.runs[r].pop_front() else {
            PeekMut::pop(top);
            return;
        };
        self.held -= 1;
        match self.runs[r].front() {
            Some(next) => top.0 = (next.key, r),
            None => {
                PeekMut::pop(top);
                // An emptied run is used again, and would keep the room of
                // the most it ever held: a burst fills one run with most of
                // a window (hundreds of thousands of events, 96 bytes
                // each), which then stayed allocated for good.
                if self.runs[r].capacity() > KEEP_RUN_ROOM {
                    self.runs[r] = VecDeque::new();
                }
                self.free_runs.push(r);
                if self.open == Some(r) {
                    self.open = None;
                }
            }
        }
        if h.event.ts_ns > self.released_up_to {
            (self.released_up_to, self.released_other_at_last) = (h.event.ts_ns, false);
        }
        if h.event.ts_ns == self.released_up_to && !h.event.body.is_removal() {
            self.released_other_at_last = true;
        }
        out.push(h.event);
    }

    pub fn held(&self) -> usize {
        self.held
    }

    /// When the next event in order may be released: the end of its
    /// window. Nothing is released before then, whatever else is held.
    pub fn next_due(&self) -> Option<u64> {
        let &Reverse((_, r)) = self.heads.peek()?;
        self.runs[r].front().map(|h| h.due_ns)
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

    /// A collector that fell behind while another kept time delivers a
    /// batch whose events are stragglers, in its own order (one thread's
    /// ring after another's): they go out in time order, removals first.
    #[test]
    fn the_stragglers_of_a_batch_go_out_in_time_order() {
        let mut s = Sequencer::new(10);
        let mut out = Vec::new();
        assert!(s.push(mark(500), 500).is_none());
        s.release(1000, &mut out);
        assert_eq!(times(&out), vec![500]);
        // Two rings, each in order; the second ring's records are older than
        // the first ring's last one, and one is not late at all.
        let ring_a = [mark(100), mark(300), mark(400)];
        let ring_b = [Event::new(300, Source::Agent, Body::unmap(0, 4096)), mark(200), mark(600)];
        let mut late = vec![mark(1)];
        s.push_batch(ring_a.into_iter().chain(ring_b), 1000, &mut late);
        assert_eq!(times(&late), vec![1, 100, 200, 300, 300, 400], "after what `late` held");
        assert!(late[3].body.is_removal(), "a removal goes first at equal times");
        assert_eq!(s.stragglers(), 5);
        assert_eq!(s.held(), 1, "600 was not late: held for its window");
    }

    #[test]
    fn a_removal_at_the_time_of_a_released_creation_is_a_straggler() {
        let mut s = Sequencer::new(10);
        let mut out = Vec::new();
        assert!(s.push(mark(100), 0).is_none());
        s.release(1000, &mut out);
        let removal = Event::new(100, Source::Ebpf, Body::unmap(0x1000, 0x1000));
        assert!(s.push(removal, 1000).is_some(), "it should have gone before the mark");
        assert_eq!(s.stragglers(), 1);
        // Another event at that time that is not a removal is in order.
        assert!(s.push(mark(100), 1000).is_none());
    }

    #[test]
    fn removals_go_first_on_equal_time_and_stragglers_pass_through() {
        let mut s = Sequencer::new(10);
        s.push(Event::new(50, Source::Ebpf, Body::ThreadStart { tid: 1, name: "a".into() }), 50);
        s.push(Event::new(50, Source::Ebpf, Body::unmap(0, 4096)), 50);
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

    /// A release stops once `out` holds the count asked, and the next goes
    /// on from there, in order.
    #[test]
    fn a_release_stops_at_the_count_asked() {
        let mut s = Sequencer::new(10);
        for t in [5, 3, 9, 1, 7, 2, 8, 0, 6, 4] {
            assert!(s.push(mark(t), t).is_none());
        }
        let mut out = Vec::new();
        s.release_at_most(1_000, &mut out, 3);
        assert_eq!(times(&out), vec![0, 1, 2]);
        s.release_at_most(1_000, &mut out, 3);
        assert_eq!(out.len(), 3, "nothing more once `out` holds the count");
        s.release_at_most(1_000, &mut out, 7);
        s.release(1_000, &mut out);
        assert_eq!(times(&out), (0..10).collect::<Vec<_>>());
        assert_eq!(s.held(), 0);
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

    /// Batches from several collectors, each in order or nearly, arriving
    /// interleaved and released now and then: what comes out is what a
    /// sort of everything by time, removals first, then arrival, gives,
    /// as long as nothing is a straggler.
    #[test]
    fn merged_runs_release_what_a_sort_would() {
        let mut rng = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = |n: u64| {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng % n
        };
        let window = 1_000;
        let mut s = Sequencer::new(window);
        let mut sent: Vec<(u64, bool, u64, u64)> = Vec::new();
        let mut out = Vec::new();
        let mut clocks = [0u64; 4];
        for step in 0..20_000u64 {
            let now = step * 10;
            // One collector's batch: its own clock, now and then a step back.
            let c = next(4) as usize;
            for _ in 0..next(8) {
                clocks[c] += next(20);
                let back = if next(10) == 0 { next(30) } else { 0 };
                let ts = (now.saturating_sub(200) + clocks[c] % 200).saturating_sub(back).max(s.released_up_to + 1);
                let e = if next(3) == 0 {
                    Event::new(ts, Source::Ebpf, Body::unmap(step, 1))
                } else {
                    Event::new(ts, Source::Ebpf, Body::Mark { label: step.to_string().into() })
                };
                let removal = e.body.is_removal();
                assert!(s.push(e, now).is_none());
                sent.push((ts, !removal, s.arrivals, now));
            }
            if next(5) == 0 {
                s.release(now, &mut out);
            }
        }
        s.flush(&mut out);
        assert_eq!(s.stragglers(), 0);
        assert_eq!(s.held(), 0);
        sent.sort_by_key(|&(ts, not_removal, arrival, _)| (ts, not_removal, arrival));
        let got: Vec<u64> = out.iter().map(|e| e.ts_ns).collect();
        let want: Vec<u64> = sent.iter().map(|&(ts, ..)| ts).collect();
        assert_eq!(got, want);
        let got_removals: Vec<bool> = out.iter().map(|e| e.body.is_removal()).collect();
        let want_removals: Vec<bool> = sent.iter().map(|&(_, not_removal, ..)| !not_removal).collect();
        assert_eq!(got_removals, want_removals);
    }
}
