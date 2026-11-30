//! Time: the timeline, looking at the past, and watching a cell.
//!
//! A live session normally shows the model as it is now. With a recording
//! running (by default a temporary one, "live DVR"), the user can stop
//! following the present and look at any earlier moment, while collection and
//! recording continue underneath. A replayed recording is the same thing
//! without a present to return to.

use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::Sender;

use mv_core::{Body, Event, Model};
use mv_format::{Player, RecordingStats};

/// What the interface shows.
#[derive(Debug)]
pub enum Mode {
    /// The present, updated as events arrive.
    Live,
    /// A copy of the present taken when the user paused, in sessions without
    /// a recording (there is no past to move through).
    Frozen(Box<Model>),
    /// A moment of the recording, reconstructed by the player.
    History { playing: bool, speed: f64 },
}

/// The recording being written, for the timeline title.
#[derive(Clone, Debug)]
pub struct RecordingInfo {
    pub path: PathBuf,
    pub stats: Arc<RecordingStats>,
    /// False for the temporary recording behind live rewind, which is
    /// deleted when mviewer exits.
    pub kept: bool,
}

/// What the timeline draws: RSS, the live heap and the rate of events
/// over time, the marks, and the programs the target executed; and, for
/// the Threads tab, how many allocations and frees each thread made.
#[derive(Debug)]
pub struct Timeline {
    /// `(time, RSS)` samples from the counters events.
    pub samples: Vec<(u64, u64)>,
    /// `(time, live heap bytes)`, sampled every [`SAMPLE_NS`] of recorded
    /// time while allocations are traced.
    pub heap: Vec<(u64, u64)>,
    /// Events in each [`Timeline::bucket_ns`] of recorded time since
    /// `start`.
    pub events: Vec<u32>,
    pub bucket_ns: u64,
    /// The bucket the latest event went to, `[start, end)` and its index,
    /// so that the next one in it costs a comparison rather than a
    /// division.
    bucket: (u64, u64, usize),
    /// Per thread, its allocations and frees over time.
    pub threads: HashMap<u32, ThreadSeries>,
    /// Recorded time of the next sample of the model.
    pub next_sample_ns: u64,
    pub marks: Vec<(u64, Arc<str>)>,
    /// Each exec of a new program: an epoch, with the program's name.
    pub execs: Vec<(u64, Arc<str>)>,
    pub start: Option<u64>,
    pub end: u64,
}

impl Default for Timeline {
    fn default() -> Timeline {
        Timeline {
            samples: Vec::new(),
            heap: Vec::new(),
            events: Vec::new(),
            bucket_ns: FIRST_BUCKET_NS,
            bucket: (0, 0, 0),
            threads: HashMap::new(),
            next_sample_ns: 0,
            marks: Vec::new(),
            execs: Vec::new(),
            start: None,
            end: 0,
        }
    }
}

/// Keep the sample list bounded; halving it keeps the shape of the curve.
const MAX_SAMPLES: usize = 8192;

/// How often the model is sampled for the heap curve and the threads'
/// rates, in recorded time.
pub const SAMPLE_NS: u64 = 250_000_000;

/// The events are counted in buckets of this much recorded time at first;
/// the buckets double once [`MAX_SAMPLES`] of them span the session.
const FIRST_BUCKET_NS: u64 = 100_000_000;

/// What the model said at a moment, for the curves and the rates.
#[derive(Clone, Debug, Default)]
pub struct Sample {
    pub ts_ns: u64,
    /// Live bytes of the traced heap, when allocations are traced.
    pub heap: Option<u64>,
    pub threads: Vec<ThreadSample>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadSample {
    pub tid: u32,
    /// Allocations it made and frees it did, since tracing started.
    pub allocs: u64,
    pub frees: u64,
}

impl Sample {
    /// The model as it is at `ts_ns`.
    pub fn of(model: &Model, ts_ns: u64) -> Sample {
        let heap = model.heap();
        if heap.since_ns.is_none() {
            return Sample { ts_ns, heap: None, threads: Vec::new() };
        }
        let threads = heap
            .threads()
            .iter()
            .map(|(&tid, t)| ThreadSample { tid, allocs: t.tally.allocs, frees: t.frees_done })
            .collect();
        Sample { ts_ns, heap: Some(heap.total().live_bytes), threads }
    }
}

/// A thread's allocations and frees over time, as running totals at the
/// moments they changed.
#[derive(Clone, Debug, Default)]
pub struct ThreadSeries {
    /// `(time, allocations, frees)`.
    pub points: Vec<(u64, u64, u64)>,
}

impl ThreadSeries {
    /// The running totals at `t`: those of the latest point not after it.
    fn at(&self, t: u64) -> Option<(u64, u64, u64)> {
        let i = self.points.partition_point(|p| p.0 <= t);
        i.checked_sub(1).map(|i| self.points[i])
    }

    /// Allocations and frees a second over `(t - span, t]`, from the
    /// points nearest each end.
    pub fn rates(&self, t: u64, span: u64) -> (f64, f64) {
        let (Some(now), before) = (self.at(t), self.at(t.saturating_sub(span))) else { return (0.0, 0.0) };
        let before = before.unwrap_or((t.saturating_sub(span), 0, 0));
        let secs = span as f64 / 1e9;
        (now.1.saturating_sub(before.1) as f64 / secs, now.2.saturating_sub(before.2) as f64 / secs)
    }
}

impl Timeline {
    pub fn observe(&mut self, e: &Event) {
        let start = *self.start.get_or_insert(e.ts_ns);
        self.end = self.end.max(e.ts_ns);
        let (from, to, index) = self.bucket;
        if e.ts_ns >= from && e.ts_ns < to {
            self.events[index] = self.events[index].saturating_add(1);
        } else {
            self.count_event(start, e.ts_ns);
        }
        match &e.body {
            Body::Counters(c) => {
                self.samples.push((e.ts_ns, c.rss));
                if self.samples.len() > MAX_SAMPLES {
                    self.samples = self.samples.iter().step_by(2).copied().collect();
                }
            }
            Body::Mark { label } => self.marks.push((e.ts_ns, label.clone())),
            // Reported by eBPF and again by /proc (see `Model::execs`).
            Body::Exec { name }
                if !self.execs.last().is_some_and(|(t, n)| n == name && e.ts_ns.abs_diff(*t) < 2_000_000_000) =>
            {
                self.execs.push((e.ts_ns, name.clone()))
            }
            _ => {}
        }
    }

    /// Counts an event at `ts` outside the latest event's bucket.
    fn count_event(&mut self, start: u64, ts: u64) {
        let mut bucket = (ts.saturating_sub(start) / self.bucket_ns) as usize;
        while bucket >= MAX_SAMPLES {
            // Twice as long buckets, half as many.
            self.events = self.events.chunks(2).map(|c| c.iter().sum()).collect();
            self.bucket_ns *= 2;
            bucket = (ts.saturating_sub(start) / self.bucket_ns) as usize;
        }
        if bucket >= self.events.len() {
            self.events.resize(bucket + 1, 0);
        }
        self.events[bucket] = self.events[bucket].saturating_add(1);
        let from = start + bucket as u64 * self.bucket_ns;
        self.bucket = (from, from + self.bucket_ns, bucket);
    }

    /// Takes in a sample of the model.
    pub fn add(&mut self, sample: Sample) {
        let ts = sample.ts_ns;
        self.next_sample_ns = ts + SAMPLE_NS;
        if let Some(bytes) = sample.heap {
            self.heap.push((ts, bytes));
            if self.heap.len() > MAX_SAMPLES {
                self.heap = self.heap.iter().step_by(2).copied().collect();
            }
        }
        for t in sample.threads {
            let series = self.threads.entry(t.tid).or_default();
            if series.points.last().is_some_and(|p| (p.1, p.2) == (t.allocs, t.frees)) {
                continue;
            }
            series.points.push((ts, t.allocs, t.frees));
            if series.points.len() > MAX_SAMPLES {
                // Running totals: dropping every other point only makes the
                // rates coarser. The latest stays.
                let last = *series.points.last().expect("not empty");
                series.points = series.points.iter().step_by(2).copied().collect();
                if series.points.last() != Some(&last) {
                    series.points.push(last);
                }
            }
        }
    }

    /// Events a second in each of `n` equal parts of `[from, to)`, from the
    /// counts per bucket; a bucket that spans several parts is shared among
    /// them by how much of it each covers.
    pub fn event_rates(&self, from: u64, to: u64, n: usize) -> Vec<f64> {
        let Some(start) = self.start else { return vec![0.0; n] };
        let (span, bw) = (to.saturating_sub(from).max(1) as u128, self.bucket_ns as u128);
        (0..n as u128)
            .map(|c| {
                let c0 = (from as u128 + span * c / n as u128).max(start as u128);
                let c1 = from as u128 + span * (c + 1) / n as u128;
                if c1 <= c0 {
                    return 0.0;
                }
                let first = (c0 - start as u128) / bw;
                let last = ((c1 - start as u128).div_ceil(bw)).min(self.events.len() as u128);
                let events: f64 = (first..last)
                    .map(|b| {
                        let (b0, b1) = (start as u128 + b * bw, start as u128 + (b + 1) * bw);
                        let overlap = b1.min(c1).saturating_sub(b0.max(c0));
                        self.events[b as usize] as f64 * overlap as f64 / bw as f64
                    })
                    .sum();
                events / ((c1 - c0) as f64 / 1e9)
            })
            .collect()
    }

    /// Seconds from the start of the session to `t`.
    pub fn rel(&self, t: u64) -> f64 {
        t.saturating_sub(self.start.unwrap_or(t)) as f64 / 1e9
    }

    /// First mark or exec after `t`, wrapping around to the first, with
    /// what it is ("mark 2", "exec ls").
    pub fn next_mark(&self, t: u64) -> Option<(u64, String)> {
        let mut all: Vec<(u64, String)> = self.marks.iter().map(|(t, l)| (*t, l.to_string())).collect();
        all.extend(self.execs.iter().map(|(t, n)| (*t, format!("exec {n}"))));
        all.sort();
        all.iter().find(|(m, _)| *m > t).or_else(|| all.first()).cloned()
    }
}

/// Replays a recording in a thread of its own and sends a [`Sample`] of
/// its model every [`SAMPLE_NS`] of recorded time, for the curves of a
/// replay, whose timeline is otherwise read without a model. Stops when the
/// receiver is gone.
pub fn sample_recording(mut player: Player, to: Sender<Sample>) {
    let Some((first, last)) = player.time_range() else { return };
    if player.seek_index(0).is_err() {
        return;
    }
    let mut t = first;
    loop {
        if player.advance_to(t, |_, _| false).is_err() || to.send(Sample::of(player.model(), t)).is_err() || t >= last {
            return;
        }
        t = (t + SAMPLE_NS).min(last);
    }
}

/// A cell whose changes stop playback ("a data breakpoint in time") or are
/// announced in live mode.
#[derive(Clone, Debug)]
pub struct Watch {
    pub addr: u64,
    pub len: u64,
    pub signature: u64,
    /// Times the cell changed while being watched.
    pub hits: u32,
}

impl Watch {
    pub fn new(model: &Model, addr: u64, len: u64) -> Watch {
        Watch { addr, len, signature: cell_signature(model, addr, len), hits: 0 }
    }

    /// Whether `event` touches the watched range.
    pub fn touches(&self, event: &Event) -> bool {
        event.body.ranges().iter().any(|&(s, e)| s < self.addr + self.len && e > self.addr)
    }

    /// Re-reads the cell after `event`; returns true if it changed.
    pub fn check(&mut self, model: &Model, event: &Event) -> bool {
        if !self.touches(event) {
            return false;
        }
        let sig = cell_signature(model, self.addr, self.len);
        if sig == self.signature {
            return false;
        }
        self.signature = sig;
        self.hits += 1;
        true
    }
}

/// Everything visible about a cell, condensed into a number: which
/// mappings cover it, with which permissions, the state of its pages, and
/// while allocations are traced, its blocks. Every allocation or free in
/// the cell changes the bytes it has allocated or known to be free.
pub fn cell_signature(model: &Model, addr: u64, len: u64) -> u64 {
    let mut h = DefaultHasher::new();
    for v in model.overlapping(addr, addr + len) {
        (v.start, v.end, v.perms, v.name.as_deref()).hash(&mut h);
    }
    let c = model.residency().counts(addr, addr + len);
    (c.known, c.present, c.swapped, c.zero, c.huge, c.file).hash(&mut h);
    if model.heap().since_ns.is_some() {
        let s = model.heap().summary(addr, addr + len);
        (s.allocated, s.count, s.known_free).hash(&mut h);
    }
    h.finish()
}

/// One-line description of an event, for status messages.
pub fn describe(e: &Event) -> String {
    match &e.body {
        Body::Map(v) => format!("mapped {:#x}-{:#x} {} {}", v.start, v.end, v.perms, v.display_name()),
        Body::Unmap { start, len } => format!("unmapped {:#x}-{:#x}", start, start + len),
        Body::PageRuns { .. } => "page residency changed".to_string(),
        Body::Mark { label } => format!("mark {label}"),
        Body::Fork { child, name } => format!("started child process {child} ({name})"),
        Body::Exec { name } => format!("executed {name}"),
        Body::Alloc { addr, size, .. } => format!("thread {} allocated {size} bytes at {addr:#x}", e.tid),
        Body::Free { addr, .. } => format!("thread {} freed the block at {addr:#x}", e.tid),
        Body::Realloc { old, new, size, .. } => {
            format!("thread {} reallocated {old:#x} to {size} bytes at {new:#x}", e.tid)
        }
        other => format!("{other:?}").chars().take(60).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mv_core::vma::classify;
    use mv_core::{Perms, Source, Vma};

    #[test]
    fn events_are_counted_per_bucket_and_spread_over_the_columns_drawn() {
        let mut tl = Timeline::default();
        let ev = |ts| Event { ts_ns: ts, tid: 1, src: Source::Agent, body: Body::Free { addr: 0x10, size: None } };
        // 10 events in the first 100 ms, 30 in the next.
        (0..10).for_each(|i| tl.observe(&ev(i * 1_000_000)));
        (0..30).for_each(|i| tl.observe(&ev(100_000_000 + i * 1_000_000)));
        assert_eq!(tl.events, [10, 30]);
        let rates = tl.event_rates(0, 200_000_000, 4);
        assert_eq!(rates, [100.0, 100.0, 300.0, 300.0], "per second, a bucket shared by two columns");
        assert_eq!(tl.event_rates(0, 200_000_000, 1), [200.0]);
        // A session longer than the buckets can count doubles them.
        tl.observe(&ev(FIRST_BUCKET_NS * MAX_SAMPLES as u64));
        assert_eq!(tl.bucket_ns, 2 * FIRST_BUCKET_NS);
        assert_eq!(tl.events[0], 40);
    }

    #[test]
    fn a_threads_rates_come_from_its_running_totals() {
        let mut tl = Timeline::default();
        let s = |ts: u64, allocs, frees| Sample {
            ts_ns: ts * 250_000_000,
            heap: Some(0),
            threads: vec![ThreadSample { tid: 3, allocs, frees }],
        };
        for (ts, allocs, frees) in [(0, 0, 0), (1, 100, 10), (2, 200, 20), (3, 200, 20), (4, 400, 40), (5, 400, 40)] {
            tl.add(s(ts, allocs, frees));
        }
        let series = &tl.threads[&3];
        assert_eq!(series.points.len(), 4, "unchanged totals are not kept");
        // From 250 ms to 1.25 s: 300 allocations, 30 frees.
        assert_eq!(series.rates(1_250_000_000, 1_000_000_000), (300.0, 30.0));
        assert_eq!(series.rates(5_000_000_000, 1_000_000_000), (0.0, 0.0), "idle since");
        assert_eq!(tl.heap.len(), 6);
    }

    #[test]
    fn a_watched_cell_changes_when_a_block_is_allocated_or_freed_in_it() {
        let mut model = Model::default();
        let perms = Perms::parse("rw-p").unwrap();
        let vma = Vma {
            start: 0x10000,
            end: 0x20000,
            perms,
            offset: 0,
            dev: (0, 0),
            inode: 0,
            name: None,
            kind: classify(perms, 0, None),
        };
        let ev = |ts, body| Event { ts_ns: ts, tid: 7, src: Source::Agent, body };
        model.apply(ev(1, Body::Map(vma)));
        model.apply(ev(2, Body::HeapTraced { from_start: true }));
        let mut watch = Watch::new(&model, 0x10000, 0x1000);
        for (ts, body) in
            [(3, Body::Alloc { addr: 0x10100, size: 64, stack: 0 }), (4, Body::Free { addr: 0x10100, size: None })]
        {
            let e = ev(ts, body);
            model.apply(e.clone());
            assert!(watch.check(&model, &e), "{} changes the cell", describe(&e));
        }
        assert_eq!(watch.hits, 2);
        // A block elsewhere does not.
        let e = ev(5, Body::Alloc { addr: 0x18000, size: 64, stack: 0 });
        model.apply(e.clone());
        assert!(!watch.check(&model, &e));
    }
}
