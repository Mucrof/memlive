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
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::Sender;

use mlv_core::heap::FastMap;
use mlv_core::site::SiteRule;
use mlv_core::stacks::SiteId;
use mlv_core::{Body, Event, ExitInfo, Model, Source};
use mlv_format::{Player, RecordingStats};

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

/// What a process shows, for those sharing its clock to show the same: the
/// process shown sets it, the others follow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Moment {
    /// The present.
    Live,
    /// The present when the user paused, in sessions without a recording.
    Paused,
    /// A moment of the recordings.
    At(u64),
}

/// The recording being written, for the timeline title and Help.
#[derive(Clone, Debug)]
pub struct RecordingInfo {
    pub path: PathBuf,
    pub stats: Arc<RecordingStats>,
    /// False for the temporary recording behind live rewind, which is
    /// deleted when memlive exits.
    pub kept: bool,
    /// The most the rewind buffer may hold, and what set it: once full, it
    /// keeps its latest part. None for a recording that is kept.
    pub limit: Option<BufferLimit>,
    /// The file system it is written to keeps its files in RAM (tmpfs),
    /// where it takes memory as memlive does.
    pub in_ram: bool,
}

/// The most a rewind buffer may hold, and what set it, for Help.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BufferLimit {
    pub bytes: u64,
    pub by: LimitBy,
}

/// What set a rewind buffer's limit: the bound it met first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitBy {
    /// `--rewind-limit`.
    Asked,
    /// The most a buffer takes by default.
    Default,
    /// Half the free space where it is kept. `shared`: the buffers of the
    /// session's other processes share that half with it (with `-f`, and
    /// under `view`), and it took its share.
    Room { shared: bool },
    /// An eighth of the memory available when it started, where it is kept
    /// in RAM; `shared` as for `Room`.
    Memory { shared: bool },
}

impl LimitBy {
    /// Why the limit is what it is, in a few words.
    pub fn describe(self) -> &'static str {
        match self {
            LimitBy::Asked => "set by --rewind-limit",
            LimitBy::Default => "the default limit",
            LimitBy::Room { shared: false } => "half of the free space there",
            LimitBy::Room { shared: true } => "its share of half of the free space there",
            LimitBy::Memory { shared: false } => "an eighth of the available memory",
            LimitBy::Memory { shared: true } => "its share of an eighth of the available memory",
        }
    }
}

/// What the timeline draws: RSS, the live heap and the rate of events
/// over time, the marks, the programs the target executed, and its end; and,
/// for the Threads tab, how many allocations and frees each thread made.
///
/// It ends where the target ends. memlive's own events go on after that, such
/// as what tracing cost: they are no time of the target's, and none of its
/// curves has them.
///
/// Time is cut into buckets of [`Timeline::bucket_ns`] from `start`: per
/// bucket, the number of events and the lowest, highest and latest RSS and
/// live heap. When [`MAX_BUCKETS`] of them no longer span the session they
/// double in length, merged two by two, so that however long the session,
/// no peak is lost: only when it happened gets coarser.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct Timeline {
    /// Events in each bucket.
    pub events: Vec<u32>,
    /// RSS in each bucket, from the counters events.
    pub rss: Vec<Extremes>,
    /// Live bytes of the traced heap in each bucket, after each event.
    pub heap: Vec<Extremes>,
    pub bucket_ns: u64,
    /// The bucket the latest event went to, `[start, end)` and its index,
    /// so that the next one in it costs a comparison rather than a
    /// division.
    bucket: (u64, u64, usize),
    /// Per thread, its allocations and frees over time.
    pub threads: HashMap<u32, ThreadSeries>,
    /// Per site, by name, its live bytes over time.
    pub sites: HashMap<String, SiteSeries>,
    /// Recorded time of the next sample of the model.
    pub next_sample_ns: u64,
    pub marks: Vec<Mark>,
    /// Each exec of a new program: an epoch, with the program's name.
    pub execs: Vec<(u64, Arc<str>)>,
    /// When the target ended, and how. A recording's summary leaves it out: the
    /// model at the recording's end has it (see [`Model::end`]).
    #[serde(skip)]
    pub ended: Option<(u64, ExitInfo)>,
    /// The first event, or the moment a forked child's session started
    /// from its parent's model.
    pub start: Option<u64>,
    pub end: u64,
    /// Where time is counted from when several processes share one clock: the
    /// start of the first of them. A child that started later then draws its
    /// timeline over the same span, and "+12.5s" is the same moment in every
    /// process.
    pub origin: Option<u64>,
}

impl Default for Timeline {
    fn default() -> Timeline {
        Timeline {
            events: Vec::new(),
            rss: Vec::new(),
            heap: Vec::new(),
            bucket_ns: FIRST_BUCKET_NS,
            bucket: (0, 0, 0),
            threads: HashMap::new(),
            sites: HashMap::new(),
            next_sample_ns: 0,
            marks: Vec::new(),
            execs: Vec::new(),
            ended: None,
            start: None,
            end: 0,
            origin: None,
        }
    }
}

/// A moment the user (`m`) or the program (`MLV_MARK`, include/memlive.h)
/// named.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Mark {
    pub t: u64,
    pub label: Arc<str>,
    /// Set by the user rather than by the program. A program can mark many
    /// moments a second; the user's few marks are named first.
    pub own: bool,
    /// Set while looking at the past, and kept for this session only: no
    /// event records it, so a recording's summary leaves it out.
    #[serde(skip)]
    pub session: bool,
}

/// The lowest, highest and latest value a quantity took in a bucket of
/// time; an empty bucket has `min > max`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Extremes {
    pub min: u64,
    pub max: u64,
    pub last: u64,
}

impl Extremes {
    pub const EMPTY: Extremes = Extremes { min: u64::MAX, max: 0, last: 0 };

    pub fn point(v: u64) -> Extremes {
        Extremes { min: v, max: v, last: v }
    }

    pub fn is_empty(&self) -> bool {
        self.min > self.max
    }

    /// Takes in a later value.
    #[inline]
    pub fn add(&mut self, v: u64) {
        self.min = self.min.min(v);
        self.max = self.max.max(v);
        self.last = v;
    }

    /// Takes in what a later bucket saw.
    pub fn merge(&mut self, later: &Extremes) {
        if !later.is_empty() {
            self.min = self.min.min(later.min);
            self.max = self.max.max(later.max);
            self.last = later.last;
        }
    }
}

/// Keep the thread series bounded; halving them keeps their running totals.
const MAX_SAMPLES: usize = 8192;

/// Buckets of the timeline before they double: at the first length, 164
/// seconds; an hour takes buckets of 320 ms. Each costs 52 bytes.
pub const MAX_BUCKETS: usize = 16384;

/// How often the model is sampled for the threads' rates, in recorded time.
pub const SAMPLE_NS: u64 = 250_000_000;

/// The length of the timeline's buckets at first: what the full-screen
/// timeline can zoom in to.
pub const FIRST_BUCKET_NS: u64 = 10_000_000;

/// What the model said at a moment, for the threads' rates; and, from a
/// replay, what the heap did since the previous sample (a live session
/// takes the heap in at each event instead).
#[derive(Clone, Debug, Default)]
pub struct Sample {
    pub ts_ns: u64,
    /// The traced heap's live bytes, per [`FIRST_BUCKET_NS`] of time that
    /// changed it, from its start.
    pub heap: Vec<(u64, Extremes)>,
    pub threads: Vec<ThreadSample>,
    /// Live bytes per site, by the Sites tab's names. A site with no live
    /// bytes is left out, and so is a stack until it is named.
    pub sites: Vec<(String, u64)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadSample {
    pub tid: u32,
    /// Allocations it made and frees it did, since tracing started.
    pub allocs: u64,
    pub frees: u64,
}

impl Sample {
    /// The threads of the model as it is at `ts_ns`, and its sites' live
    /// bytes.
    pub fn of(model: &Model, ts_ns: u64) -> Sample {
        let heap = model.heap();
        if heap.since_ns.is_none() {
            return Sample { ts_ns, ..Sample::default() };
        }
        let threads = heap
            .threads()
            .iter()
            .map(|(&tid, t)| ThreadSample { tid, allocs: t.tally.allocs, frees: t.frees_done })
            .collect();
        // A program can have hundreds of thousands of stacks, and a sample
        // comes every 250 ms. So stacks with nothing live are passed over,
        // and the rest add up by their site's place in the heap's table of
        // names, which the stacks through a site share and no other name
        // has: each site's name is copied once a sample.
        let mut by_site: FastMap<SiteId, u64> = FastMap::default();
        let mut sites: HashMap<String, u64> = HashMap::new();
        for (&stack, t) in heap.sites() {
            if t.live_bytes == 0 {
                continue;
            }
            let st = heap.stack(stack);
            // A placeholder name would leave a series of its own behind.
            if st.is_some_and(|st| !st.frames.is_empty() && !st.is_named()) {
                continue;
            }
            match st.and_then(|st| st.site_id()) {
                Some(site) => *by_site.entry(site).or_default() += t.live_bytes,
                None => *sites.entry(crate::heapview::site_name(heap, stack)).or_default() += t.live_bytes,
            }
        }
        let names = heap.stack_names();
        for (site, live) in by_site {
            if let Some(name) = names.site_name(site) {
                *sites.entry(name.to_string()).or_default() += live;
            }
        }
        for (pool, t) in heap.pools() {
            sites.insert(format!("pool: {pool}"), t.live_bytes);
        }
        Sample { ts_ns, heap: Vec::new(), threads, sites: sites.into_iter().collect() }
    }
}

/// A site's live bytes over time, at the moments they changed.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct SiteSeries {
    /// `(time, live bytes)`.
    pub points: Vec<(u64, u64)>,
}

/// How a site's live bytes went over its history up to a moment.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Trend {
    /// It keeps growing, the sign of a leak: no point lies below the highest
    /// before it by more than a 64th of that, and the last is higher than any
    /// in the first half of the history. What a program loads as it starts,
    /// and keeps, has stopped growing by then.
    pub only_grows: bool,
    /// Bytes a second in the second half of the history.
    pub rate: f64,
    /// How long that history is.
    pub span_ns: u64,
}

/// The least history a trend is told from.
pub const TREND_MIN_NS: u64 = 10_000_000_000;

/// The least history from which memlive says how fast a site grows. In its first
/// seconds every program grows, much faster than it does later.
pub const SPEED_MIN_NS: u64 = 60_000_000_000;

impl Trend {
    /// The bytes that it grows by in a minute, if it keeps growing and has a history
    /// long enough to say how fast.
    pub fn per_minute(&self) -> Option<u64> {
        let bytes = (self.rate * 60.0).round() as u64;
        (self.only_grows && self.span_ns >= SPEED_MIN_NS && bytes > 0).then_some(bytes)
    }
}

impl SiteSeries {
    /// Adds `live` at `ts`, if it differs from the latest point. Past
    /// [`MAX_SITE_SAMPLES`] points, every other one is dropped, the latest
    /// kept.
    fn record(&mut self, ts: u64, live: u64) {
        if self.points.last().is_some_and(|p| p.1 == live) {
            return;
        }
        self.points.push((ts, live));
        if self.points.len() > MAX_SITE_SAMPLES {
            let last = *self.points.last().expect("not empty");
            self.points = self.points.iter().step_by(2).copied().collect();
            if self.points.last() != Some(&last) {
                self.points.push(last);
            }
        }
    }

    /// The live bytes at `t`: those of the latest point not after it.
    pub fn at(&self, t: u64) -> Option<u64> {
        let i = self.points.partition_point(|p| p.0 <= t);
        i.checked_sub(1).map(|i| self.points[i].1)
    }

    /// Its trend over the points up to `t`, if they span at least
    /// [`TREND_MIN_NS`].
    pub fn trend(&self, t: u64) -> Option<Trend> {
        let upto = &self.points[..self.points.partition_point(|p| p.0 <= t)];
        let (&(t0, _), &(last_at, last)) = (upto.first()?, upto.last()?);
        let span = t.saturating_sub(t0);
        if span < TREND_MIN_NS {
            return None;
        }
        let middle = t0 + span / 2;
        let (mut high, mut high_by_middle, mut dips) = (0u64, 0, false);
        for &(at, v) in upto {
            dips |= v < high - high / 64;
            high = high.max(v);
            if at <= middle {
                high_by_middle = high;
            }
        }
        // The middle of a history with few points lies between two of them.
        let at = upto.partition_point(|p| p.0 <= middle);
        let (before, after) = (upto[at - 1], upto.get(at).copied().unwrap_or((t, upto[at - 1].1)));
        let part = (middle - before.0) as f64 / (after.0 - before.0).max(1) as f64;
        let then = before.1 as f64 + (after.1 as f64 - before.1 as f64) * part;
        // A site often grows in steps. The time since the last step says nothing until the
        // next one is due, which is taken to be as long after the last as that one came
        // after the step before it. Otherwise the figure would sink between any two steps.
        let between = upto.iter().rev().nth(1).map_or(0, |before| last_at - before.0);
        let until = t - (t - last_at).min(between);
        let rate = (last as f64 - then) / (until.saturating_sub(middle).max(1) as f64 / 1e9);
        Some(Trend { only_grows: !dips && last > high_by_middle, rate, span_ns: span })
    }
}

impl Timeline {
    /// The trend of every site with enough history at `t`, by name.
    pub fn site_trends(&self, t: u64) -> HashMap<String, Trend> {
        self.sites.iter().filter_map(|(name, series)| Some((name.clone(), series.trend(t)?))).collect()
    }

    /// The sites that still grew at the end, by name, with the bytes that each grew by
    /// in a minute, the fastest first (see [`Trend::per_minute`]).
    pub fn growing_at_end(&self) -> Vec<(&str, u64)> {
        let speed = |series: &SiteSeries| series.trend(self.end)?.per_minute();
        let mut growing: Vec<(&str, u64)> =
            self.sites.iter().filter_map(|(name, series)| Some((name.as_str(), speed(series)?))).collect();
        growing.sort_unstable_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        growing
    }

    /// The timeline that the finished recording at `path` keeps, if it keeps one
    /// whose sites were named as this process names them.
    pub fn of_recording(path: &Path) -> Option<Timeline> {
        let mut reader = mlv_format::Reader::open(path).ok()?;
        timeline_from_summary(&reader.summary()?, reader.budget(), &SiteRule::default())
    }
}

/// Points a site's series keeps before it keeps every other one.
const MAX_SITE_SAMPLES: usize = 2048;

/// A thread's allocations and frees over time, as running totals at the
/// moments they changed.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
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
        let t = self.within(e.ts_ns);
        if let Body::Mark { label } = &e.body {
            self.marks.push(Mark { t, label: label.clone(), own: e.src == Source::Launcher, session: false });
        }
        if t < e.ts_ns {
            return;
        }
        self.start.get_or_insert(t);
        self.end = self.end.max(t);
        let b = self.bucket_of(t);
        self.events[b] = self.events[b].saturating_add(1);
        match &e.body {
            Body::Counters(c) => self.rss[b].add(c.rss),
            // Reported by eBPF and again by /proc (see `Model::execs`).
            Body::Exec { name }
                if !self.execs.last().is_some_and(|(t, n)| n == name && e.ts_ns.abs_diff(*t) < 2_000_000_000) =>
            {
                self.execs.push((e.ts_ns, name.clone()))
            }
            Body::Exit(info) => self.end_at(t, *info),
            _ => {}
        }
    }

    /// The target ended at `t`, as `info` says: the timeline ends there, and with
    /// it whatever was known of a time after.
    pub fn end_at(&mut self, t: u64, info: ExitInfo) {
        self.ended = Some((t, info));
        self.end = t;
        self.start = self.start.map(|start| start.min(t));
        self.marks.iter_mut().for_each(|m| m.t = m.t.min(t));
        // What the threads did and the sites held by then is still to be taken.
        self.next_sample_ns = self.next_sample_ns.min(t);
    }

    /// `t`, or the target's end if that came before.
    pub fn within(&self, t: u64) -> u64 {
        self.ended.map_or(t, |(end, _)| t.min(end))
    }

    /// The bucket `ts` falls in, made to exist.
    #[inline]
    fn bucket_of(&mut self, ts: u64) -> usize {
        let (from, to, index) = self.bucket;
        if ts >= from && ts < to { index } else { self.find_bucket(ts) }
    }

    /// The bucket of `ts` outside the latest event's: the buckets double
    /// until the session fits in [`MAX_BUCKETS`] of them.
    #[cold]
    fn find_bucket(&mut self, ts: u64) -> usize {
        let start = *self.start.get_or_insert(ts);
        let mut b = (ts.saturating_sub(start) / self.bucket_ns) as usize;
        while b >= MAX_BUCKETS {
            self.events = self.events.chunks(2).map(|c| c.iter().fold(0u32, |a, &n| a.saturating_add(n))).collect();
            let halve = |v: &[Extremes]| -> Vec<Extremes> {
                v.chunks(2)
                    .map(|c| {
                        let mut e = c[0];
                        c[1..].iter().for_each(|l| e.merge(l));
                        e
                    })
                    .collect()
            };
            (self.rss, self.heap) = (halve(&self.rss), halve(&self.heap));
            self.bucket_ns *= 2;
            b = (ts.saturating_sub(start) / self.bucket_ns) as usize;
        }
        if b >= self.events.len() {
            self.events.resize(b + 1, 0);
            self.rss.resize(b + 1, Extremes::EMPTY);
            self.heap.resize(b + 1, Extremes::EMPTY);
        }
        let from = start + b as u64 * self.bucket_ns;
        self.bucket = (from, from.saturating_add(self.bucket_ns), b);
        b
    }

    /// Takes in the live bytes of the traced heap at `ts`.
    #[inline]
    pub fn heap_at(&mut self, ts: u64, bytes: u64) {
        let b = self.bucket_of(ts);
        self.heap[b].add(bytes);
    }

    /// Takes in the live bytes of `model`'s heap, if it is traced, after an
    /// event was applied. They are those of the latest event: one that comes
    /// late, such as the names of a stack that took a while to find, is applied
    /// to a heap that has grown since.
    #[inline]
    pub fn heap_of(&mut self, model: &Model) {
        let heap = model.heap();
        if heap.since_ns.is_some() {
            self.heap_at(self.within(model.last_ts_ns()), heap.total().live_bytes);
        }
    }

    /// Takes in what the heap did during a span of time starting at `ts`,
    /// no longer than the first buckets (a replay's sampler, which reads
    /// the heap at each event in a thread of its own).
    pub fn heap_span(&mut self, ts: u64, span: &Extremes) {
        let b = self.bucket_of(ts);
        self.heap[b].merge(span);
    }

    /// Takes in a RSS read at `ts` (a recording of snapshots has no
    /// counters events).
    pub fn rss_at(&mut self, ts: u64, rss: u64) {
        let b = self.bucket_of(ts);
        self.rss[b].add(rss);
    }

    /// Whether the heap was traced at some point: its curve is drawn.
    pub fn heap_traced(&self) -> bool {
        self.heap.iter().any(|e| !e.is_empty())
    }

    /// Whether a timeline read from a recording's summary holds together
    /// as one built from events does: buckets of at least
    /// [`FIRST_BUCKET_NS`], which the curves divide time by, and as many in
    /// each series, at most [`MAX_BUCKETS`].
    fn holds_together(&self) -> bool {
        let n = self.events.len();
        self.bucket_ns >= FIRST_BUCKET_NS && n <= MAX_BUCKETS && self.rss.len() == n && self.heap.len() == n
    }

    /// Takes in a sample of the model.
    pub fn add(&mut self, sample: Sample) {
        self.next_sample_ns = sample.ts_ns.saturating_add(SAMPLE_NS);
        // One taken after the target ended has what it came to.
        let ts = self.within(sample.ts_ns);
        for (t, span) in sample.heap.iter().filter(|(t, _)| *t <= ts) {
            self.heap_span(*t, span);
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
        // A sample leaves out the sites with nothing live, whose series
        // drop to nothing.
        let mut sites: HashMap<String, u64> = sample.sites.into_iter().collect();
        for (name, series) in &mut self.sites {
            series.record(ts, sites.remove(name).unwrap_or(0));
        }
        for (name, live) in sites {
            self.sites.entry(name).or_default().record(ts, live);
        }
    }

    /// For each of `n` equal parts of `[from, to)`, the lowest, highest and
    /// latest value of `series` (the timeline's `rss` or `heap`) during it:
    /// what the buckets it overlaps saw, and the value it began with,
    /// carried on from the buckets before. None before anything is known.
    pub fn extremes(&self, series: &[Extremes], from: u64, to: u64, n: usize) -> Vec<Option<Extremes>> {
        let Some(start) = self.start else { return vec![None; n] };
        let (span, bw, start) = (to.saturating_sub(from).max(1) as u128, self.bucket_ns as u128, start as u128);
        let mut carried: Option<u64> = None;
        // The first bucket not yet folded into `carried`.
        let mut next = 0;
        (0..n as u128)
            .map(|c| {
                let c0 = from as u128 + span * c / n as u128;
                let c1 = (from as u128 + span * (c + 1) / n as u128).max(c0 + 1);
                if c1 <= start {
                    return None;
                }
                let first = ((c0.saturating_sub(start) / bw) as usize).min(series.len());
                let last = (((c1 - start).div_ceil(bw)) as usize).min(series.len());
                while next < first {
                    if !series[next].is_empty() {
                        carried = Some(series[next].last);
                    }
                    next += 1;
                }
                let mut e = carried.map_or(Extremes::EMPTY, Extremes::point);
                series[first..last].iter().for_each(|b| e.merge(b));
                (!e.is_empty()).then_some(e)
            })
            .collect()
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
                let shares = (first..last).map(|b| {
                    let (b0, b1) = (start as u128 + b * bw, start as u128 + (b + 1) * bw);
                    let overlap = b1.min(c1).saturating_sub(b0.max(c0));
                    self.events[b as usize] as f64 * overlap as f64 / bw as f64
                });
                // Not `sum`, which gives -0 for no bucket at all.
                let events = shares.fold(0.0, |sum, share| sum + share);
                events / ((c1 - c0) as f64 / 1e9)
            })
            .collect()
    }

    /// Where the timeline begins: the start of the session, or the earlier
    /// moment the processes sharing its clock count from.
    pub fn first(&self) -> Option<u64> {
        match (self.origin, self.start) {
            (Some(o), Some(s)) => Some(o.min(s)),
            (o, s) => o.or(s),
        }
    }

    /// Seconds from where the timeline begins to `t`.
    pub fn rel(&self, t: u64) -> f64 {
        t.saturating_sub(self.first().unwrap_or(t)) as f64 / 1e9
    }

    /// The marks, the execs and the target's end in time order, with what each
    /// is ("mark 2", "exec ls", "the program exited with code 0").
    fn named_moments(&self) -> Vec<(u64, String)> {
        let mut all: Vec<(u64, String)> = self.marks.iter().map(|m| (m.t, m.label.to_string())).collect();
        all.extend(self.execs.iter().map(|(t, n)| (*t, format!("exec {n}"))));
        all.extend(self.ended.map(|(t, info)| (t, format!("the program {}", info.sentence()))));
        all.sort();
        all
    }

    /// First mark, exec or end after `t`, wrapping around to the first, with
    /// what it is.
    pub fn next_mark(&self, t: u64) -> Option<(u64, String)> {
        let all = self.named_moments();
        all.iter().find(|(m, _)| *m > t).or_else(|| all.first()).cloned()
    }

    /// Latest mark, exec or end before `t`, wrapping around to the last.
    pub fn previous_mark(&self, t: u64) -> Option<(u64, String)> {
        let all = self.named_moments();
        all.iter().rev().find(|(m, _)| *m < t).or_else(|| all.last()).cloned()
    }

    /// The marks the user set, for numbering the next one.
    pub fn own_marks(&self) -> usize {
        self.marks.iter().filter(|m| m.own).count()
    }
}

/// Replays a recording in a thread of its own and sends a [`Sample`] of
/// its model every [`SAMPLE_NS`] of recorded time in which something
/// happened, for the curves of a replay, whose timeline is otherwise read
/// without a model: with the heap's extremes per [`FIRST_BUCKET_NS`] from
/// `start` (the timeline's), read after every event, so that the replay's heap
/// curve is as exact as a live one. Stops when the receiver is gone.
pub fn sample_recording(mut player: Player, start: u64, to: Sender<Sample>) {
    let Some((first, last)) = player.time_range() else { return };
    // A sample leaves out the stacks without names: they get them from the end,
    // if it can be read.
    let _ = player.go_to_named_end();
    if player.seek_index(0).is_err() {
        return;
    }
    let mut t = first;
    let mut spans: Vec<(u64, Extremes)> = Vec::new();
    loop {
        let advanced = player.advance_to(t, |m, _| {
            if m.heap().since_ns.is_some() {
                // As `Timeline::heap_of` takes it in.
                let at = start + m.last_ts_ns().saturating_sub(start) / FIRST_BUCKET_NS * FIRST_BUCKET_NS;
                let bytes = m.heap().total().live_bytes;
                match spans.last_mut() {
                    Some((s, span)) if *s == at => span.add(bytes),
                    _ => spans.push((at, Extremes::point(bytes))),
                }
            }
            false
        });
        if advanced.is_err() {
            return;
        }
        let mut sample = Sample::of(player.model(), t);
        sample.heap = std::mem::take(&mut spans);
        if to.send(sample).is_err() || t >= last {
            return;
        }
        let Ok(next) = player.next_step(t, SAMPLE_NS, last) else { return };
        t = next;
    }
}

/// The timeline of a recording, kept by the recorder while it records and
/// stored at its end, so that a replay starts from it instead of decoding every
/// event twice: once for the timeline, once more, applied to a model, for the
/// heap curve and the threads' rates. It observes the events as the live
/// interface does (see `App::ingest`), after the recorder applied each to its
/// model.
pub struct TimelineSummary {
    timeline: Timeline,
    /// The site rule of the model observed, which named the site series:
    /// the first model's, or the one handed over with the timeline.
    rule: Option<SiteRule>,
}

/// The version of a stored summary: one of another version is not used
/// (the replay then reads every event, as without one).
///
/// - 2: the site series.
/// - 3: the prefixes the site rule added (`--site-skip`), which named the
///   site series, before the timeline.
/// - 4: the rule itself, which gives a stack another site than before where it
///   knows more functions of libraries, or fewer; and the series of the blocks
///   without a call stack under the name that the screen has for them, "(no call
///   stack)".
const SUMMARY_VERSION: u32 = 4;

/// A summary as stored: the prefixes the site rule added, then the
/// timeline.
#[derive(serde::Serialize)]
struct Stored<'a> {
    site_skip: &'a [Arc<str>],
    timeline: &'a Timeline,
}

/// A summary as read back (see [`Stored`]).
#[derive(serde::Deserialize)]
struct StoredOwned {
    site_skip: Vec<String>,
    timeline: Timeline,
}

impl mlv_format::Summarizer for TimelineSummary {
    fn observe(&mut self, model: &Model, e: &Event) {
        if self.rule.is_none() {
            self.rule = Some(model.site_rule().clone());
        }
        self.timeline.observe(e);
        self.timeline.heap_of(model);
        if e.ts_ns >= self.timeline.next_sample_ns {
            self.timeline.add(Sample::of(model, e.ts_ns));
        }
    }

    fn finish(&mut self) -> Vec<u8> {
        let mut out = SUMMARY_VERSION.to_le_bytes().to_vec();
        let site_skip = self.rule.as_ref().map_or(&[][..], SiteRule::added);
        match postcard::to_extend(&Stored { site_skip, timeline: &self.timeline }, out) {
            Ok(bytes) => {
                out = bytes;
                out
            }
            Err(_) => Vec::new(),
        }
    }
}

/// A summarizer of the timeline, for a recording that is kept.
pub fn summarizer() -> Box<dyn mlv_format::Summarizer> {
    Box::new(TimelineSummary { timeline: Timeline::default(), rule: None })
}

/// A summarizer that goes on from `timeline`: an interface's, handed over
/// with its model, whose site rule is `rule`, to the recorder when the
/// session ends, after exactly the events recorded so far.
pub fn summarizer_from(timeline: Timeline, rule: SiteRule) -> Box<dyn mlv_format::Summarizer> {
    Box::new(TimelineSummary { timeline, rule: Some(rule) })
}

/// The timeline a recording's summary holds, if it is of this version, its
/// site series were named by `rule`'s prefixes, in any order, and it holds
/// together (see `Timeline::holds_together`). Reading it may take
/// `budget` bytes, its own included (see `Reader::budget`). A replay given
/// other prefixes than the recording reads every event, as without a
/// summary: the series it would show are named by its own rule.
pub fn timeline_from_summary(raw: &[u8], budget: u64, rule: &SiteRule) -> Option<Timeline> {
    let (version, rest) = raw.split_first_chunk::<4>()?;
    if u32::from_le_bytes(*version) != SUMMARY_VERSION {
        return None;
    }
    let stored: StoredOwned = mlv_format::codec::decode(rest, budget.saturating_sub(raw.len() as u64)).ok()?;
    let mut stored_skip: Vec<&str> = stored.site_skip.iter().map(String::as_str).collect();
    let mut skip: Vec<&str> = rule.added().iter().map(|p| &**p).collect();
    stored_skip.sort_unstable();
    skip.sort_unstable();
    let mut timeline = stored.timeline;
    // The bucket of the latest event is found again, not taken from the file.
    timeline.bucket = (0, 0, 0);
    (stored_skip == skip && timeline.holds_together()).then_some(timeline)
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
    /// When it last changed: in live mode the map flashes it for a second.
    pub changed_ns: Option<u64>,
}

impl Watch {
    pub fn new(model: &Model, addr: u64, len: u64) -> Watch {
        Watch { addr, len, signature: cell_signature(model, addr, len), hits: 0, changed_ns: None }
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
        self.changed_ns = Some(event.ts_ns);
        true
    }
}

/// Everything visible about a cell, condensed into a number: which
/// mappings cover it, with which permissions, the state of its pages, and
/// while allocations are traced, its blocks. Every allocation or free in
/// the cell changes the bytes it has allocated or known to be free.
pub fn cell_signature(model: &Model, addr: u64, len: u64) -> u64 {
    let mut h = DefaultHasher::new();
    // The last cell of the address space ends at 2^64: as far as an
    // address goes, at u64::MAX.
    let end = addr.saturating_add(len);
    for v in model.overlapping(addr, end) {
        (v.start, v.end, v.perms, v.name.as_deref()).hash(&mut h);
    }
    let c = model.residency().counts(addr, end);
    (c.known, c.present, c.swapped, c.guard, c.zero, c.huge, c.file).hash(&mut h);
    if model.heap().since_ns.is_some() {
        let s = model.heap().summary(addr, end);
        (s.allocated, s.count, s.known_free).hash(&mut h);
    }
    h.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use mlv_core::vma::classify;
    use mlv_core::{Perms, Source, Vma};

    const MS: u64 = 1_000_000;

    fn free(ts: u64) -> Event {
        Event {
            ts_ns: ts,
            tid: 1,
            src: Source::Agent,
            body: Body::Free { addr: 0x10, size: None, stack: mlv_core::heap::NO_STACK },
        }
    }

    #[test]
    fn events_are_counted_per_bucket_and_spread_over_the_columns_drawn() {
        let mut tl = Timeline::default();
        let b = FIRST_BUCKET_NS;
        // 10 events in the first bucket, 30 in the next.
        (0..10).for_each(|i| tl.observe(&free(i * b / 10)));
        (0..30).for_each(|i| tl.observe(&free(b + i * b / 30)));
        assert_eq!(tl.events, [10, 30]);
        let per_second = |n: f64| n * 1e9 / b as f64;
        let rates = tl.event_rates(0, 2 * b, 4);
        assert_eq!(rates, [10.0, 10.0, 30.0, 30.0].map(per_second), "per second, a bucket shared by two columns");
        assert_eq!(tl.event_rates(0, 2 * b, 1), [per_second(20.0)]);
        // Past the last bucket there are none: 0, and not -0, which would
        // show its sign.
        let after = tl.event_rates(4 * b, 6 * b, 1)[0];
        assert!(after == 0.0 && after.is_sign_positive(), "{after}");
        // A session longer than the buckets can count doubles them.
        tl.observe(&free(FIRST_BUCKET_NS * MAX_BUCKETS as u64));
        assert_eq!(tl.bucket_ns, 2 * FIRST_BUCKET_NS);
        assert_eq!(tl.events[0], 40);
    }

    /// The times of a damaged recording may end where numbers do.
    #[test]
    fn no_sample_is_due_after_the_last_moment_there_is() {
        let mut tl = Timeline::default();
        tl.add(Sample::of(&Model::default(), u64::MAX));
        assert_eq!(tl.next_sample_ns, u64::MAX);
    }

    /// What memlive tells after the program's end takes no part in its timeline:
    /// no bucket, no later mark, and no time in which a site that grew until the
    /// end would seem to have stopped growing.
    #[test]
    fn nothing_after_the_programs_end_moves_the_timeline() {
        const S: u64 = 1000 * MS;
        let mut tl = Timeline::default();
        let sample = |s: u64, live| Sample { ts_ns: s * S, sites: vec![("load".into(), live)], ..Sample::default() };
        for s in 0..=20 {
            tl.observe(&free(s * S));
            tl.add(sample(s, s.min(19)));
        }
        let end = 20 * S + 5 * MS;
        let exit = ExitInfo::from_wait_status(11);
        tl.observe(&Event::new(end, Source::ProcPoll, Body::Exit(exit)));
        assert!(tl.next_sample_ns <= end, "what it came to is sampled at the end");
        let (buckets, trend) = (tl.events.len(), tl.site_trends(tl.end)["load"]);
        assert!(trend.only_grows);
        for s in 21..200 {
            tl.observe(&Event::new(s * S, Source::Agent, Body::Lost { loss: mlv_core::Loss::AgentRing, count: 1 }));
            tl.add(sample(s, 19));
        }
        tl.observe(&Event::new(200 * S, Source::Launcher, Body::Mark { label: "mark 1".into() }));
        assert_eq!((tl.end, tl.events.len(), tl.within(200 * S)), (end, buckets, end));
        assert_eq!(tl.site_trends(tl.end)["load"], trend);
        // The end is reached as a mark is, from both sides.
        assert_eq!(tl.next_mark(0), Some((end, "mark 1".to_string())));
        tl.marks.clear();
        let how = "the program was killed by SIGSEGV (11)".to_string();
        assert_eq!((tl.next_mark(0), tl.previous_mark(u64::MAX)), (Some((end, how.clone())), Some((end, how))));
    }

    #[test]
    fn the_extremes_of_each_column_survive_the_doubling_of_the_buckets() {
        let mut tl = Timeline::default();
        tl.observe(&free(0));
        // The heap climbs to a spike of 900 for one millisecond in the
        // third bucket, then settles at 100.
        for (ts, bytes) in [(0, 10), (12 * MS, 50), (25 * MS, 900), (26 * MS, 100)] {
            tl.heap_at(ts, bytes);
        }
        let cols = tl.extremes(&tl.heap, 0, 40 * MS, 4);
        let max: Vec<u64> = cols.iter().map(|c| c.unwrap().max).collect();
        assert_eq!(max, [10, 50, 900, 100], "the spike stays in its column");
        assert_eq!(cols[3].unwrap(), Extremes::point(100), "carried on from the bucket before");
        assert_eq!(cols[1].unwrap().min, 10, "a column begins with the value before it");
        // Doubling the buckets merges them two by two: the spike remains.
        tl.observe(&free(FIRST_BUCKET_NS * MAX_BUCKETS as u64));
        let whole = tl.extremes(&tl.heap, 0, 40 * MS, 1)[0].unwrap();
        assert_eq!((whole.min, whole.max, whole.last), (10, 900, 100));
        assert_eq!(tl.extremes(&tl.heap, 0, 40 * MS, 2)[1].unwrap().max, 900);
    }

    #[test]
    fn nothing_is_drawn_before_a_quantity_is_first_known() {
        let mut tl = Timeline::default();
        tl.observe(&free(0));
        tl.heap_at(30 * MS, 7);
        let cols = tl.extremes(&tl.heap, 0, 40 * MS, 4);
        assert_eq!(cols.iter().map(|c| c.map(|e| e.max)).collect::<Vec<_>>(), [None, None, None, Some(7)]);
        assert!(tl.heap_traced());
        assert!(!Timeline::default().heap_traced());
    }

    #[test]
    fn the_users_marks_are_told_apart_from_the_programs() {
        let mut tl = Timeline::default();
        let mark = |ts, src, label: &str| Event { ts_ns: ts, tid: 1, src, body: Body::Mark { label: label.into() } };
        tl.observe(&mark(MS, Source::Agent, "frame 1"));
        tl.observe(&mark(2 * MS, Source::Launcher, "mark 1"));
        tl.observe(&mark(3 * MS, Source::Ebpf, "frame 2"));
        assert_eq!(tl.marks.iter().map(|m| m.own).collect::<Vec<_>>(), [false, true, false]);
        assert_eq!(tl.own_marks(), 1);
        assert_eq!(tl.next_mark(2 * MS), Some((3 * MS, "frame 2".to_string())));
        assert_eq!(tl.previous_mark(2 * MS), Some((MS, "frame 1".to_string())));
        assert_eq!(tl.previous_mark(MS), Some((3 * MS, "frame 2".to_string())), "wraps around");
    }

    /// A summary keeps the prefixes of the site rule that named its site
    /// series: a replay given the same ones, in any order, starts from it,
    /// and one given others reads every event.
    #[test]
    fn a_summary_serves_only_a_replay_with_its_site_rule() {
        let summary_under = |rule: SiteRule| {
            let mut model = Model::default();
            model.set_site_rule(rule);
            let mut summary = summarizer();
            for e in [
                Event::new(MS, Source::Agent, Body::Stack { id: 1, frames: vec![0x10, 0x20], cut: false }),
                Event::new(MS, Source::Agent, Body::StackNames { id: 1, names: vec!["xmalloc".into(), "load".into()] }),
                Event::new(MS, Source::Agent, Body::HeapTraced { from_start: true }),
                Event::new(2 * MS, Source::Agent, Body::Alloc { addr: 0x1000, size: 64, stack: 1 }),
                // The next sample of the model, with the block live.
                Event::new(2 * MS + SAMPLE_NS, Source::Agent, Body::Mark { label: "later".into() }),
            ] {
                model.apply(e.clone());
                summary.observe(&model, &e);
            }
            summary.finish()
        };
        let skipping = SiteRule::skipping(["xmalloc", "g_malloc"]);
        let raw = summary_under(skipping.clone());
        let timeline =
            timeline_from_summary(&raw, u64::MAX, &SiteRule::skipping(["g_malloc", "xmalloc"])).expect("the summary");
        assert_eq!(timeline.sites.keys().collect::<Vec<_>>(), ["load"]);
        assert!(timeline_from_summary(&raw, u64::MAX, &SiteRule::builtin()).is_none());
        assert!(timeline_from_summary(&raw, u64::MAX, &SiteRule::skipping(["xmalloc"])).is_none());
        let raw = summary_under(SiteRule::builtin());
        assert!(timeline_from_summary(&raw, u64::MAX, &skipping).is_none());
        let timeline = timeline_from_summary(&raw, u64::MAX, &SiteRule::builtin()).expect("the summary");
        assert_eq!(timeline.sites.keys().collect::<Vec<_>>(), ["xmalloc"]);
    }

    /// The form in which a summary is stored, as text. If this fails, a type
    /// stored in it has changed: raise `SUMMARY_VERSION`, or a replay reads the
    /// summaries written before as something else, and write the new form down.
    #[test]
    fn the_form_of_a_summary_is_the_one_of_its_version() {
        let one = Extremes::point(1);
        let timeline = Timeline {
            events: vec![1],
            rss: vec![one],
            heap: vec![one],
            threads: [(1, ThreadSeries { points: vec![(1, 2, 3)] })].into(),
            sites: [("site".into(), SiteSeries { points: vec![(1, 2)] })].into(),
            marks: vec![Mark { t: 1, label: "mark".into(), own: true, session: false }],
            execs: vec![(1, "program".into())],
            start: Some(1),
            origin: Some(1),
            ..Timeline::default()
        };
        let raw = postcard::to_stdvec(&Stored { site_skip: &["skipped".into()], timeline: &timeline }).unwrap();
        let form = mlv_testkit::form::Form::default();
        let _: StoredOwned = form.read("summary", &mut postcard::Deserializer::from_bytes(&raw)).unwrap();
        assert_eq!(form.unseen(), [""; 0]);
        let of_version_4 = "\
summary: StoredOwned

struct Extremes
  min: u64
  max: u64
  last: u64

struct Mark
  t: u64
  label: string
  own: bool

struct SiteSeries
  points: [(u64, u64)]

struct StoredOwned
  site_skip: [string]
  timeline: Timeline

struct ThreadSeries
  points: [(u64, u64, u64)]

struct Timeline
  events: [u32]
  rss: [Extremes]
  heap: [Extremes]
  bucket_ns: u64
  bucket: (u64, u64, u64)
  threads: {u32 => ThreadSeries}
  sites: {string => SiteSeries}
  next_sample_ns: u64
  marks: [Mark]
  execs: [(u64, string)]
  start: option u64
  end: u64
  origin: option u64
";
        assert_eq!((SUMMARY_VERSION, form.text().as_str()), (4, of_version_4));
    }

    /// The names that a stored summary has for sites, by which a replay finds
    /// their curves. If this fails, a site has another name than in the
    /// summaries written before, and a replay of those shows no curve for it:
    /// raise `SUMMARY_VERSION`, and write the new names down.
    #[test]
    fn the_names_of_sites_are_those_of_a_summary_s_version() {
        use mlv_core::walk::{Chunk, ChunkState, HeapWalk};
        let mut model = Model::default();
        model.set_site_rule(SiteRule::builtin());
        let mut apply = |body| model.apply(Event::new(MS, Source::Agent, body));
        apply(Body::HeapTraced { from_start: false });
        // Blocks from before, and glibc's own.
        let chunk = |addr, size, state| Chunk { addr, size, state };
        let caches = ChunkState::TcacheStruct { tid: 7 };
        apply(Body::HeapWalk(Arc::new(HeapWalk {
            regions: vec![(0x1000, 0x1300)],
            chunks: vec![chunk(0x1000, 0x290, caches), chunk(0x1290, 0x70, ChunkState::InUse)],
            ..HeapWalk::default()
        })));
        apply(Body::Alloc { addr: 0x2000, size: 64, stack: 0 });
        let stacks: [&[&str]; 5] = [
            &["malloc", "make_node(int)", "main"],
            &[
                "operator new(unsigned long)",
                "std::vector<int, std::allocator<int> >::reserve(unsigned long)",
                "Arena::grow()",
            ],
            &["__rust_alloc", "alloc::raw_vec::RawVec<T,A>::grow_one", "demo::load::{{closure}}"],
            &["calloc", "0x7f0000001234", "main"],
            &["malloc", "operator new(unsigned long)"],
        ];
        for (id, names) in (1u32..).zip(stacks) {
            let at = 0x10_0000 * u64::from(id);
            apply(Body::Stack { id, frames: (0..names.len() as u64).map(|i| at + i).collect(), cut: false });
            apply(Body::StackNames { id, names: names.iter().map(|&n| n.into()).collect() });
            apply(Body::Alloc { addr: at, size: 64, stack: id });
        }
        apply(Body::PoolAlloc { pool: "frames".into(), addr: 0x9100, size: 64, stack: 1 });
        let mut names: Vec<String> = Sample::of(&model, MS).sites.into_iter().map(|(name, _)| name).collect();
        names.sort();
        let of_version_4 = [
            "(allocated before tracing)",
            "(glibc's per-thread caches)",
            "(no call stack)",
            "0x7f0000001234",
            "Arena::grow()",
            "demo::load::{{closure}}",
            "make_node(int)",
            "operator new(unsigned long)",
            "pool: frames",
        ];
        assert_eq!((SUMMARY_VERSION, names), (4, of_version_4.map(String::from).to_vec()));
    }

    /// A summary is used only if it decodes within what reading it may
    /// take and holds together: a replay otherwise reads every event, as
    /// without one.
    #[test]
    fn a_summary_is_used_only_if_it_holds_together() {
        let stored = |timeline: &Timeline| {
            let mut raw = SUMMARY_VERSION.to_le_bytes().to_vec();
            raw.extend(postcard::to_stdvec(&Stored { site_skip: &[], timeline }).unwrap());
            raw
        };
        let mut tl = Timeline::default();
        tl.observe(&Event::new(MS, Source::Launcher, Body::Mark { label: "m".into() }));
        let (rule, raw) = (SiteRule::builtin(), stored(&tl));
        let read = timeline_from_summary(&raw, u64::MAX, &rule).expect("the summary");
        assert_eq!((read.events, read.bucket), (vec![1], (0, 0, 0)));
        assert!(timeline_from_summary(&raw, raw.len() as u64 + 16, &rule).is_none(), "over its budget");
        tl.bucket_ns = 0;
        assert!(timeline_from_summary(&stored(&tl), u64::MAX, &rule).is_none());
        tl.bucket_ns = FIRST_BUCKET_NS;
        tl.rss.clear();
        assert!(timeline_from_summary(&stored(&tl), u64::MAX, &rule).is_none());
    }

    /// A sample counts a site's live bytes over all its stacks, under its
    /// name however many strings hold it. A site with nothing live has no
    /// point, and a series whose site empties drops to nothing.
    #[test]
    fn a_sites_series_follows_its_live_bytes_down_to_nothing() {
        let mut model = Model::default();
        let mut events = vec![Event::new(MS, Source::Agent, Body::HeapTraced { from_start: true })];
        for (id, name) in [(1, "load"), (2, "load"), (3, "parse")] {
            events.push(Event::new(MS, Source::Agent, Body::Stack { id, frames: vec![0x10 * id as u64], cut: false }));
            // Each name its own string, as names read from a recording are.
            events.push(Event::new(MS, Source::Agent, Body::StackNames { id, names: vec![name.into()] }));
        }
        let alloc = |addr, size, stack| Body::Alloc { addr, size, stack };
        let free = |addr, stack| Body::Free { addr, size: None, stack };
        events.extend([
            Event::new(2 * MS, Source::Agent, alloc(0x1000, 64, 1)),
            Event::new(2 * MS, Source::Agent, alloc(0x2000, 32, 2)),
            Event::new(2 * MS, Source::Agent, alloc(0x3000, 16, 3)),
            Event::new(3 * MS, Source::Agent, free(0x3000, 3)),
        ]);
        for e in events {
            model.apply(e);
        }
        let mut tl = Timeline::default();
        tl.add(Sample::of(&model, SAMPLE_NS));
        assert_eq!(tl.sites.keys().collect::<Vec<_>>(), ["load"], "a site with nothing live has no series");
        assert_eq!(tl.sites["load"].points, [(SAMPLE_NS, 96)]);
        model.apply(Event::new(SAMPLE_NS + MS, Source::Agent, free(0x1000, 1)));
        model.apply(Event::new(SAMPLE_NS + MS, Source::Agent, free(0x2000, 2)));
        tl.add(Sample::of(&model, 2 * SAMPLE_NS));
        assert_eq!(tl.sites["load"].points, [(SAMPLE_NS, 96), (2 * SAMPLE_NS, 0)]);
    }

    fn series(points: &[(u64, u64)]) -> SiteSeries {
        SiteSeries { points: points.iter().map(|&(t, v)| (t * 1_000_000_000, v)).collect() }
    }

    /// How fast a site grows is said from a minute of its history on, by the later half of
    /// it: what it took as it started does not count. One that does not keep growing
    /// has no speed.
    #[test]
    fn how_fast_a_site_grows_is_known_after_a_minute() {
        let seconds = |s: u64| s * 1_000_000_000;
        // It takes a megabyte at once, then 100 bytes a second.
        let points: Vec<(u64, u64)> = (1..=90).map(|t| (t, if t < 3 { 0 } else { 1_000_000 + 100 * t })).collect();
        let leak = series(&points);
        let speed = |s: &SiteSeries, t| s.trend(seconds(t)).unwrap().per_minute();
        assert_eq!((speed(&leak, 59), speed(&leak, 61), speed(&leak, 90)), (None, Some(6000), Some(6000)));
        // One block every 10 seconds, asked for between two of them.
        let steps = series(&(0..=6).map(|n| (10 * n, 1000 * (n + 1))).collect::<Vec<_>>());
        assert_eq!([60, 61, 65, 69, 70].map(|t| speed(&steps, t)), [Some(6000); 5]);
        // The next block did not come: the longer that lasts, the slower the site grows.
        let late = [75, 85, 100].map(|t| speed(&steps, t).expect("a speed"));
        assert!(late.is_sorted_by(|a, b| a > b) && late[2] < 3000, "{late:?}");
        assert_eq!(speed(&steps, 125), None, "it has stopped");
        let cache = series(&[(1, 5_000), (40, 90_000), (50, 1_000), (61, 95_000)]);
        assert_eq!(speed(&cache, 61), None, "it goes up and down");
        let mut tl = Timeline { end: seconds(90), ..Timeline::default() };
        let slower = series(&points.iter().map(|&(t, v)| (t, v / 2)).collect::<Vec<_>>());
        tl.sites = HashMap::from([("slower".into(), slower), ("leak".into(), leak), ("cache".into(), cache)]);
        assert_eq!(tl.growing_at_end(), [("leak", 6000), ("slower", 3000)]);
    }

    /// What a program loads as it starts and keeps is no leak, however large it
    /// is and however many samples it took: it has stopped growing. One that
    /// leaks on after that is known by the leak's rate alone.
    #[test]
    fn a_site_that_grew_once_and_stopped_does_not_keep_growing() {
        let seconds = |s: u64| s * 1_000_000_000;
        let catalog = series(&[(1, 3000), (2, 6000), (3, 9400)]);
        for later in [11, 60, 600] {
            let t = catalog.trend(seconds(later)).unwrap();
            assert_eq!((t.only_grows, t.rate), (false, 0.0), "after {later} s");
        }
        // Its size goes up and down a little, and it is no higher than before.
        let wavers = series(&[(0, 6400), (4, 6350), (8, 6390), (12, 6400)]);
        assert!(!wavers.trend(seconds(12)).unwrap().only_grows);
        let leaks_too = series(&[(1, 9400), (11, 9420), (21, 9440), (31, 9460), (41, 9480)]);
        let t = leaks_too.trend(seconds(41)).unwrap();
        assert_eq!((t.only_grows, t.rate), (true, 2.0));
    }

    #[test]
    fn a_site_that_only_grows_is_told_from_one_that_also_shrinks() {
        let s = series;
        let leak = s(&[(0, 100), (4, 200), (8, 300), (12, 400)]);
        let t = leak.trend(12_000_000_000).unwrap();
        assert!(t.only_grows);
        assert_eq!(t.rate, 25.0, "300 bytes in 12 s");
        assert_eq!(leak.trend(8_000_000_000), None, "8 s of history is too little");
        assert_eq!(leak.at(5_000_000_000), Some(200));
        // A small dip (a temporary block) does not hide the pattern.
        let jitter = s(&[(0, 6400), (4, 6350), (8, 7000), (12, 8000)]);
        assert!(jitter.trend(12_000_000_000).unwrap().only_grows);
        // A real drop does.
        let cache = s(&[(0, 100), (4, 400), (8, 200), (12, 500)]);
        assert!(!cache.trend(12_000_000_000).unwrap().only_grows);
    }

    #[test]
    fn a_threads_rates_come_from_its_running_totals() {
        let mut tl = Timeline::default();
        let s = |ts: u64, allocs, frees| Sample {
            ts_ns: ts * 250_000_000,
            heap: vec![(ts * 250_000_000, Extremes::point(ts))],
            threads: vec![ThreadSample { tid: 3, allocs, frees }],
            sites: Vec::new(),
        };
        for (ts, allocs, frees) in [(0, 0, 0), (1, 100, 10), (2, 200, 20), (3, 200, 20), (4, 400, 40), (5, 400, 40)] {
            tl.add(s(ts, allocs, frees));
        }
        let series = &tl.threads[&3];
        assert_eq!(series.points.len(), 4, "unchanged totals are not kept");
        // From 250 ms to 1.25 s: 300 allocations, 30 frees.
        assert_eq!(series.rates(1_250_000_000, 1_000_000_000), (300.0, 30.0));
        assert_eq!(series.rates(5_000_000_000, 1_000_000_000), (0.0, 0.0), "idle since");
        assert_eq!(tl.heap.iter().filter(|e| !e.is_empty()).count(), 6, "a replay's heap comes with its samples");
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
        model.apply(ev(1, Body::map(vma)));
        model.apply(ev(2, Body::HeapTraced { from_start: true }));
        let mut watch = Watch::new(&model, 0x10000, 0x1000);
        for (ts, body) in [
            (3, Body::Alloc { addr: 0x10100, size: 64, stack: 0 }),
            (4, Body::Free { addr: 0x10100, size: None, stack: mlv_core::heap::NO_STACK }),
        ] {
            let e = ev(ts, body);
            model.apply(e.clone());
            assert!(watch.check(&model, &e), "{:?} changes the cell", e.body);
        }
        assert_eq!(watch.hits, 2);
        // A block elsewhere does not.
        let e = ev(5, Body::Alloc { addr: 0x18000, size: 64, stack: 0 });
        model.apply(e.clone());
        assert!(!watch.check(&model, &e));
    }
}
