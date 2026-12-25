//! The in-memory model of one target process, built only by applying events.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::children::{ChildProcess, Children};
use crate::contents::Capture;
use crate::event::{AccessRound, Body, Counters, Event, ExitInfo, Source, VmaUsage};
use crate::heap::{Heap, StackId};
use crate::leaks::ExitScan;
use crate::ledger::{Collector, Gap, Layer, Ledger, WITHOUT_NEW};
use crate::pages::{PageRun, Residency};
use crate::site::SiteRule;
use crate::stacks::{SourceRef, StackTable};
use crate::vma::{Perms, Vma, VmaKind, classify};

/// How many structural events (maps, unmaps, thread changes) the model keeps
/// for the Events tab. Older entries are dropped; recording is the durable
/// history.
pub const EVENT_LOG_CAPACITY: usize = 10_000;

/// How many log entries a serialized model (a keyframe) keeps.
pub const KEYFRAME_LOG: usize = 500;

/// How long the model remembers a removal, to recognise a creation that
/// arrives after it although it happened before it (see [`Model::apply`]).
/// Events later than this are not expected: the sequencer holds events for
/// a fraction of a second, and only something stalled for seconds arrives
/// later than that.
pub const TOMBSTONE_HORIZON_NS: u64 = 10_000_000_000;
const MAX_TOMBSTONES: usize = 4096;

/// How far apart two reports of the same exec can be: eBPF's, stamped when
/// it happens, and the /proc poller's, stamped at the snapshot that first
/// shows the new program, a poll interval or so later.
const EXEC_REPORTS_NS: u64 = 2_000_000_000;

/// The messages about blocks that lie where no program can have memory (see
/// [`crate::pages::USER_END`]), which the heap does not take. They name no
/// address: a program that returns many such keeps one message, with its count.
const IMPOSSIBLE_BLOCK: &str = "an allocation returned an address that no program can have. memlive ignores this \
                                block, and from now on it does not check for bad frees";
const IMPOSSIBLE_POOL_BLOCK: &str =
    "the program reported a pool block at an address that no program can have. memlive ignores this block";
const IMPOSSIBLE_CHUNKS: &str =
    "the heap walk lists blocks at addresses that no program can have. memlive ignores them";

/// The collector that a message about an event of `src` names.
fn collector_of(src: Source) -> Collector {
    match src {
        Source::Agent => Collector::Agent,
        Source::Ebpf => Collector::Ebpf,
        Source::Walker => Collector::Walker,
        Source::ProcPoll => Collector::Poller,
        Source::PageScan => Collector::Pages,
        Source::Reconcile => Collector::Sequencer,
        Source::Launcher => Collector::Setup,
    }
}

mod trimmed_log {
    use std::collections::VecDeque;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::KEYFRAME_LOG;
    use crate::event::Event;

    pub fn serialize<S: Serializer>(log: &VecDeque<Event>, s: S) -> Result<S::Ok, S::Error> {
        let skip = log.len().saturating_sub(KEYFRAME_LOG);
        let tail: Vec<&Event> = log.iter().skip(skip).collect();
        tail.serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<VecDeque<Event>, D::Error> {
        Ok(Vec::<Event>::deserialize(d)?.into())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadInfo {
    pub tid: u32,
    pub name: Arc<str>,
    pub first_seen_ns: u64,
    /// The thread's stack, `[start, end)`, when its creation was traced.
    pub stack: Option<(u64, u64)>,
    /// Latest sampled user-space stack pointer.
    pub sp: Option<u64>,
    /// Lowest stack pointer sampled so far: the stack grows down, so this is
    /// the deepest the thread has been seen to use its stack.
    pub sp_lowest: Option<u64>,
}

impl ThreadInfo {
    fn new(tid: u32, name: Arc<str>, ts_ns: u64) -> ThreadInfo {
        ThreadInfo { tid, name, first_seen_ns: ts_ns, stack: None, sp: None, sp_lowest: None }
    }
}

/// A thread stack, known from the `clone3` call that created the thread.
/// glibc keeps the stacks of exited threads in a cache and gives them to new
/// threads, so a stack outlives its thread: the record stays, with no owner,
/// until the memory is unmapped or another thread receives it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadStack {
    pub start: u64,
    pub end: u64,
    /// The thread pointer. glibc puts the thread descriptor and the static
    /// TLS block between the stack and the end of the mapping.
    pub tls: u64,
    /// The thread using it, or `None` for a cached stack.
    pub owner: Option<u32>,
    /// The thread that used it last.
    pub last_owner: u32,
    /// False when the thread existed before tracing started: its stack is
    /// then taken to be the mapping its stack pointer was seen in, which
    /// also holds the guard page and the thread descriptor.
    pub exact: bool,
}

/// The traced system call that made `[start, end)` of the address space: which
/// call, the thread that made it, when it returned, and its call stack. It
/// belongs to the memory, not to a mapping: it stays as the kernel splits and
/// merges mappings or changes their permissions, and goes when the memory is
/// unmapped or replaced.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Origin {
    pub start: u64,
    pub end: u64,
    pub call: MapCall,
    /// [`crate::heap::NO_STACK`] if the stack was not captured.
    pub stack: StackId,
    pub tid: u32,
    pub ts_ns: u64,
}

/// The system call an [`Origin`] records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MapCall {
    Mmap,
    /// `mremap`, which moved or grew a mapping: the memory it moved or added.
    Mremap,
    /// `brk`, which grew the program break: the `[heap]` it added.
    Brk,
}

impl MapCall {
    pub fn name(self) -> &'static str {
        match self {
            MapCall::Mmap => "mmap",
            MapCall::Mremap => "mremap",
            MapCall::Brk => "brk",
        }
    }
}

/// A removal the model applied: `[start, end)` was released at `ts_ns`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Tombstone {
    start: u64,
    end: u64,
    ts_ns: u64,
}

/// A mapping that a creation replaced, as it was then: `vma` was created at
/// `born_ns` and replaced at `ts_ns`. Kept for a while, because the creation
/// may be the reuse of memory that an mremap released when it was entered
/// and that its record, stamped when it returned, has not moved yet (see
/// [`Model::remap`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Displaced {
    vma: Vma,
    born_ns: u64,
    ts_ns: u64,
}

/// The model serializes completely, so that recordings can store it as a
/// keyframe and replay can start from there instead of from the beginning.
/// Only the event log is shortened, to its last [`KEYFRAME_LOG`] entries,
/// because a keyframe is written every few seconds.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Model {
    #[serde(deserialize_with = "crate::stored::told")]
    vmas: BTreeMap<u64, Vma>,
    /// Increases whenever `vmas` changes (see [`Model::vmas_generation`]).
    /// Not stored: only the reconciler reads it, live.
    #[serde(skip)]
    vmas_generation: u64,
    usage: HashMap<u64, VmaUsage>,
    /// When each mapping (keyed by start) first appeared. A residency scan
    /// that started earlier must not be applied to it, and a removal that
    /// happened earlier must not remove it.
    born: HashMap<u64, u64>,
    /// Recent removals, oldest first, for guarded apply.
    tombstones: VecDeque<Tombstone>,
    /// The latest time among `tombstones`. In timestamp order a creation is
    /// never older than it, and the tombstones need not be searched.
    newest_removal_ns: u64,
    /// Mappings that creations replaced lately, oldest first.
    displaced: VecDeque<Displaced>,
    /// Thread stacks by start address. They may overlap (a guess made
    /// before tracing and an exact record, see [`Model::infer_stack`]).
    stacks: BTreeMap<u64, ThreadStack>,
    /// At least the length of the longest of `stacks`, so that the stacks
    /// overlapping a range are found without going through all of them:
    /// every map and unmap asks, and a program can have thousands of
    /// threads. Not stored; worked out again when first needed.
    #[serde(skip)]
    longest_stack: Option<u64>,
    /// Where the memory comes from, where a tracer saw the call that made
    /// it, by start address (see [`Origin`]). The ranges never overlap.
    origins: BTreeMap<u64, Origin>,
    /// What collection lost, which collectors failed and what they said.
    ledger: Ledger,
    /// Whether any event came from eBPF, which makes the address space
    /// event-driven rather than polled.
    traced: bool,
    /// Whether the poller took over from eBPF: it alone finds out what changes.
    /// Not stored: only the reconciler reads it, live.
    #[serde(skip)]
    polled_alone: bool,
    /// Whether the preload agent reported the program's own calls that
    /// change the address space: the C library's internal ones are still only
    /// seen in /proc, so this is not `traced`.
    calls_traced: bool,
    /// Comparisons with /proc snapshots so far, and what they found wrong.
    syncs: u64,
    drift_bytes: u64,
    /// Only the address space is wanted (see [`Model::address_space_only`]).
    lean: bool,
    /// The allocator layer.
    heap: Heap,
    residency: Residency,
    /// Time of the most recent residency scan.
    last_scan_ns: Option<u64>,
    threads: BTreeMap<u32, ThreadInfo>,
    /// The target's child processes.
    children: Children,
    /// The programs the target executed, with when, oldest first.
    execs: Vec<(u64, Arc<str>)>,
    /// The descriptions of the memory contents captured so far, with when,
    /// oldest first: which ranges a recording holds the bytes of, and of which
    /// moments.
    captures: Vec<(u64, Arc<Capture>)>,
    counters: Counters,
    mapped_bytes: u64,
    exited: Option<ExitInfo>,
    /// The leak scan at the program's exit, as far as it got.
    exit_scan: Option<Arc<ExitScan>>,
    #[serde(with = "trimmed_log")]
    log: VecDeque<Event>,
    last_ts_ns: u64,
    generation: u64,
    applied: u64,
    /// The two latest reports of what tracing allocations costs the
    /// program, oldest first.
    cost: [Option<CostSample>; 2],
}

/// One report of the tracer's cost counters (see [`Body::TracerCost`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CostSample {
    pub ts_ns: u64,
    pub calls: u64,
    pub sampled: u64,
    pub sampled_ns: u64,
    pub blocked_ns: u64,
    /// Estimated from what a probed call costs on this machine (eBPF
    /// uprobes), rather than measured on the calls themselves (the agent).
    pub estimated: bool,
}

/// What tracing allocations costs the program, between two reports.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TracerCost {
    pub calls_per_s: f64,
    /// Mean time the tracer adds to one allocator call.
    pub ns_per_call: f64,
    /// How many calls were measured for that mean.
    pub measured: u64,
    /// Time added per second of wall-clock time, in cores (0.1 = a tenth
    /// of one core's time), waiting for room in full rings included.
    pub cores: f64,
    /// Of that, the share spent waiting for room.
    pub blocked_cores: f64,
    /// Estimated from a calibration of uprobes, not measured on each call.
    pub estimated: bool,
}

impl Model {
    /// A model that follows only which mappings exist: it keeps no page
    /// residency and no event log, which makes applying an event about
    /// twice as fast. The reconciler uses one.
    pub fn address_space_only() -> Model {
        Model { lean: true, ..Model::default() }
    }

    /// A copy of this model's address space alone, as the reconciler keeps
    /// one (see [`Model::address_space_only`]): for the reconciler of a
    /// forked child, whose model starts as a copy of its parent's.
    pub fn address_space(&self) -> Model {
        Model {
            vmas: self.vmas.clone(),
            born: self.born.clone(),
            tombstones: self.tombstones.clone(),
            newest_removal_ns: self.newest_removal_ns,
            displaced: self.displaced.clone(),
            stacks: self.stacks.clone(),
            longest_stack: self.longest_stack,
            traced: self.traced,
            polled_alone: self.polled_alone,
            calls_traced: self.calls_traced,
            syncs: self.syncs,
            mapped_bytes: self.mapped_bytes,
            threads: self.threads.clone(),
            last_ts_ns: self.last_ts_ns,
            lean: true,
            ..Model::default()
        }
    }

    /// The model of `child`, a process this one forked at `ts_ns` from
    /// thread `forking_tid`. A forked child starts with a copy of its parent's
    /// memory: the same mappings, pages and heap blocks, each with the stack
    /// that allocated it, and the call that made each mapping. Only the forking
    /// thread goes on in the child, as its main thread, whose id is the child's
    /// pid; the stacks of the parent's other threads stay mapped there, owned
    /// by no thread, as glibc keeps them. The main thread has the forking
    /// thread's name, or where that thread is unknown, the child's as its fork
    /// reported it. The rest is the child's own and starts empty: its event
    /// log, its children, its exit, its comparisons with /proc and its tracer's
    /// cost reports. No event counts as applied yet, since a recording of the
    /// child numbers its events from here.
    pub fn inherit(&self, child: u32, forking_tid: u32, ts_ns: u64) -> Model {
        let mut m = self.clone();
        let forking = m.threads.remove(&forking_tid);
        m.threads.clear();
        let reported = self.children.latest().rfind(|c| c.pid == child).map(|c| c.name.clone());
        let name = forking.as_ref().map(|t| t.name.clone()).or(reported).unwrap_or_else(|| "?".into());
        let mut main = ThreadInfo::new(child, name, ts_ns);
        if let Some(t) = forking {
            (main.stack, main.sp, main.sp_lowest) = (t.stack, t.sp, t.sp_lowest);
        }
        m.threads.insert(child, main);
        for st in m.stacks.values_mut() {
            match st.owner {
                Some(tid) if tid == forking_tid => (st.owner, st.last_owner) = (Some(child), child),
                Some(_) => st.owner = None,
                None => {}
            }
        }
        m.children = Children::default();
        m.ledger = self.ledger.inherit();
        // The child's recording holds no contents of its parent's.
        m.captures.clear();
        m.exited = None;
        m.exit_scan = None;
        // The kernel starts a child's peak at the fork.
        m.counters.rss_peak = 0;
        // The fork can become known late.
        if self.last_ts_ns > ts_ns {
            m.heap.undo_since(ts_ns);
        }
        m.heap.fork(ts_ns);
        m.log.clear();
        m.cost = [None, None];
        (m.syncs, m.drift_bytes) = (0, 0);
        m.applied = 0;
        m.last_ts_ns = m.last_ts_ns.max(ts_ns);
        m
    }

    /// Counts no event as applied from here on, keeping the state: a
    /// recording that starts from this model numbers its events from here,
    /// as one of a forked child does (see [`Model::inherit`]). A viewer that
    /// connects to `memlive serve` after collection began starts so.
    pub fn restart_count(&mut self) {
        self.applied = 0;
    }

    /// Counts `applied` events as applied, and takes in the `gaps` of a
    /// damaged recording before this snapshot of it. The snapshot was made
    /// with the events missing there: it is right, but does not know that the
    /// recording lacks them.
    pub fn read_after(&mut self, gaps: impl IntoIterator<Item = Gap>, applied: u64) {
        self.applied = applied;
        for gap in gaps {
            self.ledger.missing(gap);
            // Where the event that stands for them would be in the log, if
            // the log goes back that far.
            let at = self.log.partition_point(|e| e.ts_ns <= gap.from_ns);
            if at > 0 {
                self.log.insert(at, gap.event());
            }
        }
    }

    /// Applies one event.
    ///
    /// Events arrive in timestamp order, except for the rare one that was
    /// delivered too late to be sorted in. Applying such an event naively
    /// could undo something newer: a late `munmap` would delete the mapping
    /// another thread created at the same address after it. So every
    /// mapping remembers when it was created, and every removal is
    /// remembered for a while ("guarded apply"):
    ///
    /// - a removal stamped `R` removes only what was created at or before
    ///   `R`;
    /// - a creation stamped `C` does not replace what was created after `C`,
    ///   and does not fill a range that was released after `C`, because the
    ///   creation is then already undone.
    ///
    /// In timestamp order these rules never change anything, so replaying a
    /// recording gives exactly the state that was shown live.
    pub fn apply(&mut self, event: Event) {
        self.apply_ref(&event);
    }

    /// Applies one event, as [`Model::apply`], without taking it: only the
    /// few kept in the event log are copied, so that the interface and the
    /// recorder, which keep the event for other uses too, do not copy the
    /// millions of allocations and frees a second.
    pub fn apply_ref(&mut self, event: &Event) {
        let ts = event.ts_ns;
        self.last_ts_ns = self.last_ts_ns.max(ts);
        self.generation += 1;
        self.applied += 1;
        if event.src == Source::Ebpf {
            self.traced = true;
        }
        if event.src == Source::Agent && event.body.changes_vmas() {
            self.calls_traced = true;
        }
        // What the event log keeps of the event, when not the event itself.
        let mut logged = None;
        let keep_in_log = match &event.body {
            Body::Map { vma, stack } => {
                // A traced mmap creates new memory even where something was
                // mapped (MAP_FIXED); a snapshot describes memory that exists.
                let traced = matches!(event.src, Source::Ebpf | Source::Agent);
                let call = if vma.name.as_deref() == Some("[heap]") { MapCall::Brk } else { MapCall::Mmap };
                let made =
                    traced.then_some(Origin { start: 0, end: 0, call, stack: *stack, tid: event.tid, ts_ns: ts });
                self.map(Vma::clone(vma), ts, !traced, made);
                if traced && !self.lean {
                    self.heap.mark_fresh(vma.start, vma.end);
                }
                true
            }
            Body::Unmap { start, len, .. } => {
                self.unmap(*start, start.saturating_add(*len), ts);
                true
            }
            Body::Protect { start, len, perms, .. } => {
                self.protect(*start, start.saturating_add(*len), *perms, ts);
                true
            }
            Body::Remap { old_start, old_len, new_start, new_len, begin_ns, stack } => {
                let made = Origin { start: 0, end: 0, call: MapCall::Mremap, stack: *stack, tid: event.tid, ts_ns: ts };
                self.remap(*old_start, *old_len, *new_start, *new_len, *begin_ns, ts, made);
                true
            }
            Body::Discard { start, len, .. } => {
                let end = start.saturating_add(*len);
                for (s, e) in self.pieces_born_by(*start, end, ts) {
                    self.residency.apply_scan(s, e, &[]);
                }
                true
            }
            Body::PageRuns { start, end, runs } => {
                self.apply_scan(ts, *start, *end, runs);
                false
            }
            Body::Sharing { start, end, runs } => {
                for (s, e) in self.pieces_born_by(*start, *end, ts) {
                    let first = runs.partition_point(|r| r.1 <= s);
                    let last = first + runs[first..].partition_point(|r| r.0 < e);
                    self.residency.apply_sharing(s, e, &runs[first..last]);
                }
                false
            }
            Body::Accesses(round) => {
                let AccessRound { start, end, tracked, accessed } = &**round;
                // Runs are sorted and disjoint: give each mapping its own.
                let within = |runs: &'_ [(u64, u64)], s: u64, e: u64| {
                    let first = runs.partition_point(|r| r.1 <= s);
                    let last = first + runs[first..].partition_point(|r| r.0 < e);
                    first..last
                };
                for (s, e) in self.pieces_born_by(*start, *end, ts) {
                    let (t, a) = (within(tracked, s, e), within(accessed, s, e));
                    self.residency.apply_accesses(s, e, &tracked[t], &accessed[a], ts);
                }
                false
            }
            Body::Usage(sample) => {
                self.usage = sample.iter().map(|u| (u.start, *u)).collect();
                false
            }
            Body::Counters(c) => {
                // The kernel's own peak can fall: it is noted as memory is given
                // back, from counters that lag behind.
                let told = if self.is_before_the_last_exec(ts) { 0 } else { c.rss_peak };
                self.counters = Counters { rss_peak: told.max(self.counters.rss_peak), ..**c };
                false
            }
            Body::Rss { file, anon, swap, shmem } => {
                let late = self.is_before_the_last_exec(ts);
                let c = &mut self.counters;
                (c.rss_file, c.rss_anon, c.swap, c.rss_shmem) = (*file, *anon, *swap, *shmem);
                c.rss = file + anon + shmem;
                if !late {
                    c.rss_peak = c.rss_peak.max(c.rss);
                }
                false
            }
            Body::ThreadStart { tid, name } => {
                // Several sources report the same thread (eBPF or the preload
                // agent when it starts, the task list when it is next
                // polled): keep what is known about it. A later report is no
                // new thread; under another name, the thread was renamed in
                // between, which the log says.
                match self.threads.get_mut(tid) {
                    Some(t) if t.name != *name => {
                        t.name = name.clone();
                        let body = Body::ThreadRename { tid: *tid, name: name.clone() };
                        logged = Some(Event { body, ..event.clone() });
                        true
                    }
                    Some(_) => false,
                    None => {
                        self.threads.insert(*tid, ThreadInfo::new(*tid, name.clone(), ts));
                        true
                    }
                }
            }
            Body::ThreadExit { tid } => {
                if self.threads.remove(tid).is_some() {
                    for st in self.stacks.values_mut().filter(|st| st.owner == Some(*tid)) {
                        st.owner = None;
                    }
                }
                self.heap.thread_ended(*tid);
                self.heap.forget_ended_threads(|tid| self.threads.contains_key(&tid));
                true
            }
            Body::ThreadRename { tid, name } => {
                if let Some(t) = self.threads.get_mut(tid) {
                    t.name = name.clone();
                }
                true
            }
            Body::ThreadStack { tid, start, end, tls } => {
                self.thread_stack(*tid, *start, *end, *tls, ts);
                true
            }
            Body::StackPointer { tid, sp } => {
                let Some(t) = self.threads.get_mut(tid) else { return };
                t.sp = Some(*sp);
                t.sp_lowest = Some(t.sp_lowest.map_or(*sp, |l| l.min(*sp)));
                if t.stack.is_none() {
                    self.infer_stack(*tid, *sp);
                }
                false
            }
            Body::Lost { loss, count } => {
                self.ledger.lost(ts, *loss, *count);
                // Blocks or frees the heap did not see make its checks of
                // frees unreliable.
                if *count > 0 && loss.layer() == Some(Layer::Heap) {
                    self.heap.stop_checks();
                }
                true
            }
            Body::Warning { from, text } => {
                self.ledger.warning(ts, *from, text.clone());
                self.leave_out_new();
                true
            }
            Body::Fault { from, stops, text } => {
                self.ledger.fault(ts, *from, *stops, text.clone());
                true
            }
            Body::Collection { method } => {
                self.ledger.collection(ts, method.clone());
                self.polled_alone = event.src == Source::ProcPoll;
                true
            }
            Body::VmaSync(snapshot) => {
                // Normally converted by the reconciler before it gets here;
                // a model fed directly by a poller converts it itself.
                let r = crate::reconcile::reconcile(self, &snapshot.vmas, &[], &[]);
                let started_ns = snapshot.started_ns;
                let synced = Body::Synced { drift_bytes: r.drift_bytes, started_ns };
                for body in r.bodies.into_iter().chain([synced]) {
                    self.apply(crate::reconcile::correction(body, started_ns, ts));
                }
                false
            }
            Body::Synced { drift_bytes, started_ns } => {
                self.syncs += 1;
                self.drift_bytes += drift_bytes;
                self.ledger.synced(ts, *started_ns);
                self.heap.compared(*started_ns, ts);
                false
            }
            Body::HeapTraced { from_start } => {
                if *from_start {
                    self.heap.restart(ts);
                } else {
                    self.heap.start_late(ts);
                }
                self.leave_out_new();
                true
            }
            Body::SmallBlocksLeftOut { min_size } => {
                self.heap.leave_out_smaller(*min_size);
                true
            }
            Body::TracerCost { calls, sampled, sampled_ns, blocked_ns } => {
                let now = CostSample {
                    ts_ns: ts,
                    calls: *calls,
                    sampled: *sampled,
                    sampled_ns: *sampled_ns,
                    blocked_ns: *blocked_ns,
                    estimated: event.src == Source::Ebpf,
                };
                // Counters restart with a new tracer (after a rewind, say):
                // a sample that goes backwards starts over.
                self.cost = match self.cost {
                    [_, Some(last)] if last.calls <= now.calls && last.ts_ns < ts => [Some(last), Some(now)],
                    _ => [None, Some(now)],
                };
                false
            }
            Body::Alloc { addr, size, stack } => {
                if !self.lean && !self.heap.alloc(*addr, *size, event.tid, *stack, ts) {
                    self.impossible_block(event);
                }
                false
            }
            Body::Free { addr, size, stack } => {
                if !self.lean {
                    self.heap.free_with(*addr, *size, event.tid, ts, *stack, false);
                }
                false
            }
            Body::Realloc { old, new, size, begin_ns, stack } => {
                if !self.lean {
                    // The old block is released when the call is entered,
                    // the new one exists when it returns.
                    self.heap.free_with(*old, None, event.tid, *begin_ns, *stack, true);
                    if !self.heap.alloc(*new, *size, event.tid, *stack, ts) {
                        self.impossible_block(event);
                    }
                }
                false
            }
            Body::Stack { id, frames, cut } => {
                self.heap.add_stack(*id, frames.clone(), *cut);
                false
            }
            Body::StackNames { id, names } => {
                self.heap.name_stack(*id, names);
                false
            }
            // The walk of a large heap comes a while after its moment.
            Body::HeapWalk(_) if self.is_before_the_last_exec(ts) => false,
            Body::HeapWalk(walk) => {
                if !self.lean && self.heap.apply_walk(walk, ts) > 0 {
                    self.ledger.warning(ts, Collector::Walker, IMPOSSIBLE_CHUNKS.into());
                }
                if walk.complete() {
                    self.ledger.walked(ts);
                }
                // What it left out, and why, is a message of the walker's.
                for text in walk.left_out() {
                    self.ledger.warning(ts, Collector::Walker, text.into());
                }
                false
            }
            Body::PoolAlloc { pool, addr, size, stack } => {
                if !self.lean {
                    if !self.heap.pool_alloc(pool.clone(), *addr, *size, event.tid, *stack, ts) {
                        self.ledger.warning(ts, collector_of(event.src), IMPOSSIBLE_POOL_BLOCK.into());
                    } else if self.gone_since(*addr, addr.saturating_add((*size).max(1)), ts) {
                        // The program frees no block of a pool in memory that it
                        // unmaps: one told late, after that, went with its memory.
                        self.heap.pool_free(pool, *addr, ts);
                    }
                }
                false
            }
            Body::PoolFree { pool, addr } => {
                if !self.lean {
                    self.heap.pool_free(pool, *addr, ts);
                }
                false
            }
            Body::Exit(info) => {
                self.exited = Some(*info);
                true
            }
            Body::Mark { .. } => true,
            Body::Contents(capture) => {
                // Only the description: the bytes are the hex view's, and
                // the log keeps thousands of events.
                let described =
                    if capture.bytes.is_empty() { capture.clone() } else { Arc::new(capture.description()) };
                if !self.lean {
                    let at = self.captures.partition_point(|(t, _)| *t <= ts);
                    self.captures.insert(at, (ts, described.clone()));
                }
                logged = Some(Event { body: Body::Contents(described), ..event.clone() });
                true
            }
            Body::ExitScan(scan) => {
                // Without the copy: the log keeps thousands of events, and
                // whoever looks through the copy takes it from the event.
                let kept = if scan.image().is_none() { scan.clone() } else { Arc::new(scan.without_image()) };
                logged = Some(Event { body: Body::ExitScan(kept.clone()), ..event.clone() });
                self.exit_scan = Some(kept);
                true
            }
            Body::Exec { name } => {
                // eBPF reports an exec when it happens, and the next /proc
                // snapshot sees the new program too: keep the first report.
                let seen = self.execs.last().is_some_and(|(t, n)| n == name && ts.abs_diff(*t) < EXEC_REPORTS_NS);
                if !seen {
                    self.execs.push((ts, name.clone()));
                    // The peak was another program's.
                    self.counters.rss_peak = 0;
                }
                !seen
            }
            Body::Gap { until_ns, events } => {
                self.ledger.missing(Gap { from_ns: ts, until_ns: *until_ns, events: *events, right_ns: None });
                // Of a block whose allocation is missing, a free is no
                // wrong one.
                self.heap.stop_checks();
                true
            }
            Body::Fork { child, name } => {
                // eBPF reports a fork when it happens, and the next /proc
                // snapshot finds the same child: keep the first report.
                !self.lean && self.children.add(ChildProcess { pid: *child, name: name.clone(), seen_ns: ts })
            }
        };
        if keep_in_log && !self.lean {
            if self.log.len() == EVENT_LOG_CAPACITY {
                self.log.pop_front();
            }
            self.log.push_back(logged.unwrap_or_else(|| event.clone()));
        }
    }

    /// `event` reports a block that the heap did not take, because no program
    /// can have memory there. When it is freed, that is a free of a block the
    /// heap does not know, and no wrong one.
    fn impossible_block(&mut self, event: &Event) {
        self.ledger.warning(event.ts_ns, collector_of(event.src), IMPOSSIBLE_BLOCK.into());
        self.heap.stop_checks();
    }

    /// Whether what was read at `ts`, and comes only now, was read before the
    /// last exec: it is of the program before.
    fn is_before_the_last_exec(&self, ts: u64) -> bool {
        self.execs.last().is_some_and(|(exec, _)| ts < *exec)
    }

    /// When the mapping starting at `start` was created, or when a snapshot of
    /// /proc was taken that lists it: then it can be older. 0 if there is no
    /// mapping that starts there.
    pub fn born_ns(&self, start: u64) -> u64 {
        self.born_at(start)
    }

    fn born_at(&self, start: u64) -> u64 {
        self.born.get(&start).copied().unwrap_or(0)
    }

    /// The parts of `[start, end)` covered by mappings created at or before
    /// `ts`: what a removal stamped `ts` may remove.
    fn pieces_born_by(&self, start: u64, end: u64, ts: u64) -> Vec<(u64, u64)> {
        self.overlapping(start, end)
            .filter(|v| self.born_at(v.start) <= ts)
            .map(|v| (v.start.max(start), v.end.min(end)))
            .collect()
    }

    /// The parts of `[start, end)` a creation stamped `ts` may take: not
    /// covered by a newer mapping, and not released after `ts`.
    fn free_for_creation(&self, start: u64, end: u64, ts: u64) -> Vec<(u64, u64)> {
        let mut blocked: Vec<(u64, u64)> = self
            .overlapping(start, end)
            .filter(|v| self.born_at(v.start) > ts)
            .map(|v| (v.start, v.end))
            .chain(
                self.tombstones
                    .iter()
                    .take(if self.newest_removal_ns > ts { usize::MAX } else { 0 })
                    .filter(|t| t.ts_ns > ts)
                    .map(|t| (t.start, t.end)),
            )
            .filter(|&(s, e)| s < end && e > start)
            .collect();
        blocked.sort_unstable();
        let mut free = Vec::new();
        let mut pos = start;
        for (s, e) in blocked {
            if s > pos {
                free.push((pos, s.min(end)));
            }
            pos = pos.max(e);
            if pos >= end {
                break;
            }
        }
        if pos < end {
            free.push((pos, end));
        }
        free
    }

    fn remember_removal(&mut self, start: u64, end: u64, ts_ns: u64) {
        let horizon = self.last_ts_ns.saturating_sub(TOMBSTONE_HORIZON_NS);
        while self.tombstones.front().is_some_and(|t| t.ts_ns < horizon) || self.tombstones.len() >= MAX_TOMBSTONES {
            self.tombstones.pop_front();
        }
        self.tombstones.push_back(Tombstone { start, end, ts_ns });
        self.newest_removal_ns = self.newest_removal_ns.max(ts_ns);
    }

    /// Remembers the mappings in `[start, end)`, which a creation at `ts`
    /// is about to replace.
    fn remember_displaced(&mut self, start: u64, end: u64, ts: u64) {
        let old: Vec<Displaced> = self
            .overlapping(start, end)
            .filter_map(|v| {
                v.clipped(start, end).map(|vma| Displaced { vma, born_ns: self.born_at(v.start), ts_ns: ts })
            })
            .collect();
        if old.is_empty() {
            return;
        }
        let horizon = self.last_ts_ns.saturating_sub(TOMBSTONE_HORIZON_NS);
        while self.displaced.front().is_some_and(|d| d.ts_ns < horizon) || self.displaced.len() >= MAX_TOMBSTONES {
            self.displaced.pop_front();
        }
        self.displaced.extend(old);
    }

    /// The program unmapped `[start, end)` at `ts`, or mapped something over
    /// it: the blocks it had made there are gone, also where the model has
    /// another mapping by now, or none. /proc may have shown the change before
    /// the call was told, and says nothing of blocks made as it was read.
    fn forget_blocks(&mut self, start: u64, end: u64, ts: u64) {
        if !self.lean {
            self.heap.forget_blocks(start, end, ts);
        }
    }

    /// Whether some of `[start, end)` was unmapped, or mapped over, after `ts`:
    /// what the program made there at `ts`, and is told only now, is gone.
    fn gone_since(&self, start: u64, end: u64, ts: u64) -> bool {
        // An event that comes in order is the latest.
        let hit = |s: u64, e: u64, at: u64| at >= ts && s < end && start < e;
        ts < self.last_ts_ns
            && (self.tombstones.iter().any(|t| hit(t.start, t.end, t.ts_ns))
                || self.displaced.iter().any(|d| hit(d.vma.start, d.vma.end, d.ts_ns)))
    }

    /// The mapping that held `addr` at `ts`, if a creation later than `ts`
    /// replaced it: the latest such.
    fn displaced_at(&self, addr: u64, ts: u64) -> Option<Vma> {
        self.displaced
            .iter()
            .rev()
            .find(|d| d.vma.contains(addr) && d.born_ns <= ts && ts <= d.ts_ns)
            .map(|d| d.vma.clone())
    }

    /// A mapping appeared at `ts` (guarded, see [`Model::apply`]). With
    /// `describes_existing`, it is a /proc snapshot's report of memory that
    /// exists, which the model may already have (see [`Model::describe`]);
    /// otherwise it is new memory, replacing whatever was mapped there, as
    /// an mmap with `MAP_FIXED` does, and `made` says by which call, if a
    /// tracer saw it (its range is filled in here).
    fn map(&mut self, vma: Vma, ts: u64, describes_existing: bool, made: Option<Origin>) {
        if vma.is_empty() {
            return;
        }
        if !describes_existing {
            self.forget_blocks(vma.start, vma.end, ts);
        }
        for (s, e) in self.free_for_creation(vma.start, vma.end, ts) {
            let Some(piece) = vma.clipped(s, e) else { continue };
            if describes_existing {
                self.describe(piece, ts);
                continue;
            }
            self.remember_displaced(s, e, ts);
            self.remove_range(s, e, ts);
            self.mapped_bytes += piece.len();
            self.born.insert(piece.start, ts);
            if let Some(o) = made.filter(|_| !self.lean) {
                self.origins.insert(piece.start, Origin { start: piece.start, end: piece.end, ..o });
            }
            self.vmas.insert(piece.start, piece);
            self.vmas_generation += 1;
        }
        self.label_stacks(vma.start, vma.end);
    }

    /// A /proc snapshot taken at `ts` lists `piece`, where the model has
    /// nothing newer. Whatever the model has there is the same memory
    /// described differently: the kernel merged or split mappings, mprotect
    /// changed their permissions (a glibc arena grows by making more of its
    /// reserved space read-write), or the file now has a name (eBPF sees a
    /// file mapped through a descriptor that the program may close before
    /// it can be looked up). Where the model has nothing, the memory was
    /// mapped since the last snapshot, or before the first one. Either way
    /// the pages did not move, and neither did the blocks the allocator
    /// handed out in them, which the allocation events track on their own:
    /// before the first snapshot, every block lies in memory the model has
    /// not seen mapped yet. Only where the snapshot shows other memory (a
    /// file where there was private anonymous memory, another file, or
    /// another part of the file, see [`Vma::may_be_same_memory`]) are the
    /// pages known there no longer these.
    fn describe(&mut self, piece: Vma, ts: u64) {
        self.split_at(piece.start);
        self.split_at(piece.end);
        let old: Vec<Vma> = self.overlapping(piece.start, piece.end).cloned().collect();
        // A label given by tracing (stack, allocator) is not in /proc.
        let mut label = None;
        for v in old {
            if v.may_be_same_memory(&piece) {
                label = label.or(Some(v.kind).filter(|k| k.is_label()));
            } else if !self.lean {
                self.residency.clear(v.start, v.end);
                self.forget_origins(v.start.max(piece.start), v.end.min(piece.end));
            }
            self.vmas.remove(&v.start);
            self.born.remove(&v.start);
            self.usage.remove(&v.start);
            self.mapped_bytes -= v.len();
        }
        let kind = match label {
            Some(k) if piece.kind == VmaKind::Anon => k,
            _ => piece.kind,
        };
        self.mapped_bytes += piece.len();
        // The report proves the mapping existed at `ts`, so a removal
        // stamped earlier that arrives later must leave it alone.
        self.born.insert(piece.start, ts);
        self.vmas.insert(piece.start, Vma { kind, ..piece });
        self.vmas_generation += 1;
    }

    /// `[start, end)` was unmapped at `ts` (guarded).
    fn unmap(&mut self, start: u64, end: u64, ts: u64) {
        if start >= end {
            return;
        }
        self.forget_blocks(start, end, ts);
        for (s, e) in self.pieces_born_by(start, end, ts) {
            self.remove_range(s, e, ts);
        }
        self.remember_removal(start, end, ts);
        // Stacks whose memory is gone are no longer stacks.
        for k in self.stacks_overlapping(start, end) {
            self.stacks.remove(&k);
        }
    }

    fn protect(&mut self, start: u64, end: u64, perms: Perms, ts: u64) {
        for (s, e) in self.pieces_born_by(start, end, ts) {
            let Some(v) = self.vma_at(s).cloned() else { continue };
            let born = self.born_at(v.start);
            let Some(mut piece) = v.clipped(s, e) else { continue };
            piece.perms = Perms { shared: v.perms.shared, ..perms };
            piece.kind = classify(piece.perms, piece.inode, piece.name.as_deref());
            if v.kind.is_label() && piece.kind == VmaKind::Anon {
                piece.kind = v.kind;
            }
            // Splitting keeps the residency of the pages: they did not move.
            self.split_at(s);
            self.split_at(e);
            if let Some(slot) = self.vmas.get_mut(&s) {
                *slot = piece;
                self.vmas_generation += 1;
            }
            self.born.insert(s, born);
        }
    }

    /// Splits the mapping containing `addr` in two at `addr`, keeping its
    /// pages, birth time and attributes.
    fn split_at(&mut self, addr: u64) {
        let Some(v) = self.vma_at(addr).cloned() else { return };
        if v.start == addr {
            return;
        }
        let born = self.born_at(v.start);
        let (Some(low), Some(high)) = (v.clipped(v.start, addr), v.clipped(addr, v.end)) else { return };
        self.usage.remove(&v.start);
        self.vmas.insert(low.start, low);
        self.born.insert(high.start, born);
        self.vmas.insert(high.start, high);
        self.vmas_generation += 1;
    }

    /// `mremap`, entered at `begin` and returned at `ts`. The old range was
    /// released at `begin`, so another thread may have been given it and be
    /// reported first, its mapping replacing the old one in the model: the
    /// mapping that moves is then the one that mapping displaced.
    #[allow(clippy::too_many_arguments, reason = "the fields of one event")]
    fn remap(&mut self, old_start: u64, old_len: u64, new_start: u64, new_len: u64, begin: u64, ts: u64, made: Origin) {
        let old_end = old_start.saturating_add(old_len);
        let new_end = new_start.saturating_add(new_len);
        let template = self
            .vma_at(old_start)
            .filter(|v| self.born_at(v.start) <= begin)
            .cloned()
            .or_else(|| self.displaced_at(old_start, begin));
        if new_start == old_start {
            // Resized in place: the pages that stay keep their state.
            if new_end < old_end {
                self.unmap(new_end, old_end, begin);
            } else if let Some(t) = template
                && let Some(grown) = (Vma { start: old_end, end: new_end, ..t.clone() }).into_nonempty()
            {
                let offset = t.offset.wrapping_add(old_end - t.start);
                self.map(Vma { offset, ..grown }, ts, false, Some(made));
            }
            return;
        }
        // Moved. The pages moved with it, but which ones were resident is
        // not carried over: the next scan finds out.
        self.unmap(old_start, old_end, begin);
        if let Some(t) = template {
            let offset = t.offset.wrapping_add(old_start - t.start);
            self.map(Vma { start: new_start, end: new_end, offset, ..t }, ts, false, Some(made));
        }
    }

    fn thread_stack(&mut self, tid: u32, start: u64, end: u64, tls: u64, ts: u64) {
        // `clone` gives only the top of the stack: the stack is then the
        // mapping that contains it.
        let start = if start == 0 { self.vma_at(end.saturating_sub(1)).map_or(end, |v| v.start) } else { start };
        if start >= end {
            return;
        }
        // A new thread receiving a cached stack replaces the old record.
        for k in self.stacks_overlapping(start, end) {
            self.stacks.remove(&k);
        }
        self.insert_stack(ThreadStack { start, end, tls, owner: Some(tid), last_owner: tid, exact: true });
        let t = self.threads.entry(tid).or_insert_with(|| ThreadInfo::new(tid, "?".into(), ts));
        t.stack = Some((start, end));
        self.label_stacks(start, end);
    }

    /// A thread created before tracing started: no `clone3` told where its
    /// stack is, but its stack pointer is in it.
    ///
    /// The stack is the mapping the stack pointer is in, with one
    /// complication: glibc 2.42 and later mark guard pages with
    /// `MADV_GUARD_INSTALL` instead of a separate mapping, so the kernel
    /// merges thread stacks that lie next to each other into one mapping.
    /// glibc maps them one below the other, all of the default size (8 MiB
    /// plus a 4 KiB guard page, from the default stack limit), so a mapping
    /// that is an exact multiple of that is cut into equal slices from the
    /// top, and the thread gets the slice its stack pointer is in.
    fn infer_stack(&mut self, tid: u32, sp: u64) {
        const GLIBC_DEFAULT_STACK: u64 = (8 << 20) + 4096;
        let Some(v) = self.vma_at(sp) else { return };
        if v.name.is_some() || v.is_file_backed() {
            // The main thread's [stack], or not a thread stack at all.
            return;
        }
        let (mut start, mut end) = (v.start, v.end);
        if v.len() > GLIBC_DEFAULT_STACK && v.len() % GLIBC_DEFAULT_STACK == 0 {
            let k = (v.end - 1 - sp) / GLIBC_DEFAULT_STACK;
            end = v.end - k * GLIBC_DEFAULT_STACK;
            start = end - GLIBC_DEFAULT_STACK;
        }
        // A stack known exactly from clone3 is never replaced by a guess.
        if self.stack_at(sp).is_some_and(|st| st.exact) {
            return;
        }
        for k in self.stacks_overlapping(start, end) {
            if !self.stacks[&k].exact {
                self.stacks.remove(&k);
            }
        }
        self.insert_stack(ThreadStack { start, end, tls: 0, owner: Some(tid), last_owner: tid, exact: false });
        if let Some(t) = self.threads.get_mut(&tid) {
            t.stack = Some((start, end));
        }
        self.label_stacks(start, end);
    }

    /// The start addresses of the thread stacks overlapping `[start, end)`.
    fn stacks_overlapping(&mut self, start: u64, end: u64) -> Vec<u64> {
        if self.stacks.is_empty() || start >= end {
            return Vec::new();
        }
        let stacks = &self.stacks;
        let longest =
            *self.longest_stack.get_or_insert_with(|| stacks.values().map(|st| st.end - st.start).max().unwrap_or(0));
        self.stacks
            .range(start.saturating_sub(longest)..end)
            .filter(|(_, st)| st.end > start)
            .map(|(&k, _)| k)
            .collect()
    }

    fn insert_stack(&mut self, st: ThreadStack) {
        if let Some(longest) = &mut self.longest_stack {
            *longest = (*longest).max(st.end - st.start);
        }
        self.stacks.insert(st.start, st);
    }

    /// Marks anonymous mappings that hold a thread stack as stacks.
    fn label_stacks(&mut self, start: u64, end: u64) {
        let stacks: Vec<(u64, u64)> = self
            .stacks_overlapping(start, end)
            .into_iter()
            .map(|k| (self.stacks[&k].start, self.stacks[&k].end))
            .collect();
        for (s, e) in stacks {
            let keys: Vec<u64> = self.overlapping(s, e).map(|v| v.start).collect();
            for k in keys {
                if let Some(v) = self.vmas.get_mut(&k)
                    && v.kind == VmaKind::Anon
                {
                    v.kind = VmaKind::Stack;
                    self.vmas_generation += 1;
                }
            }
        }
    }

    /// Applies a residency scan of `[start, end)` taken at `ts_ns`, but only
    /// to mappings that already existed when the scan started. A mapping
    /// created later may reuse the addresses of one that was scanned, and
    /// must not inherit its pages.
    fn apply_scan(&mut self, ts_ns: u64, start: u64, end: u64, runs: &[PageRun]) {
        self.last_scan_ns = Some(self.last_scan_ns.map_or(ts_ns, |t| t.max(ts_ns)));
        let pieces: Vec<(u64, u64)> = self
            .overlapping(start, end)
            .filter(|v| self.born.get(&v.start).is_none_or(|&b| b <= ts_ns))
            .map(|v| (v.start.max(start), v.end.min(end)))
            .collect();
        for (s, e) in pieces {
            // Runs are sorted and disjoint: find the ones inside this piece.
            let first = runs.partition_point(|r| r.end <= s);
            let last = first + runs[first..].partition_point(|r| r.start < e);
            self.residency.apply_scan(s, e, &runs[first..last]);
            // Write heat: pages written since the soft-dirty bits were last
            // cleared (scans report them only while heat is collected).
            for r in runs[first..last].iter().filter(|r| r.flags.has(crate::pages::PageFlags::SOFT_DIRTY)) {
                self.residency.mark_written(r.start.max(s), r.end.min(e), ts_ns);
            }
        }
    }

    /// Unmaps `[start, end)` unconditionally at `ts`, splitting mappings
    /// that straddle the boundaries.
    fn remove_range(&mut self, start: u64, end: u64, ts: u64) {
        if start >= end {
            return;
        }
        let keys: Vec<u64> = self.overlapping(start, end).map(|v| v.start).collect();
        for key in keys {
            let Some(v) = self.vmas.remove(&key) else { continue };
            self.vmas_generation += 1;
            self.usage.remove(&key);
            let born = self.born.remove(&key).unwrap_or(0);
            self.mapped_bytes -= v.len();
            for piece in [v.clipped(v.start, start), v.clipped(end, v.end)].into_iter().flatten() {
                self.mapped_bytes += piece.len();
                self.born.insert(piece.start, born);
                self.vmas.insert(piece.start, piece);
            }
        }
        if !self.lean {
            self.residency.clear(start, end);
            self.heap.forget_range(start, end, ts);
            self.forget_origins(start, end);
        }
    }

    /// Forgets where the memory of `[start, end)` came from, keeping the
    /// parts of origins that reach outside it.
    fn forget_origins(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        let keys: Vec<u64> = self.origins_in(start, end).map(|o| o.start).collect();
        for key in keys {
            let Some(o) = self.origins.remove(&key) else { continue };
            if o.start < start {
                self.origins.insert(o.start, Origin { end: start, ..o });
            }
            if o.end > end {
                self.origins.insert(end, Origin { start: end, ..o });
            }
        }
    }

    /// The traced call that made the memory at `addr`, if a tracer saw it.
    pub fn origin_at(&self, addr: u64) -> Option<&Origin> {
        self.origins.range(..=addr).next_back().map(|(_, o)| o).filter(|o| o.end > addr)
    }

    /// The name of the call that made the memory of `o`. A System V segment
    /// comes as memory mapped, as `shmat` maps it, and the mapping there is
    /// named after the segment (see [`Vma::attached_at`]).
    pub fn call_name(&self, o: &Origin) -> &'static str {
        match o.call {
            MapCall::Mmap if self.vma_at(o.start).is_some_and(|v| v.attached_at().is_some()) => "shmat",
            call => call.name(),
        }
    }

    /// The origins of the memory in `[start, end)`, in address order (see
    /// [`Origin`]).
    pub fn origins_in(&self, start: u64, end: u64) -> impl Iterator<Item = &Origin> {
        let before = self.origins.range(..start).next_back().map(|(_, o)| o).filter(|o| o.end > start);
        before.into_iter().chain(self.origins.range(start..end.max(start)).map(|(_, o)| o))
    }

    /// The function of `stack` that made a change of the address space on
    /// its own account, among the functions of its frames' sources
    /// innermost first (those inlined at a frame's address before the
    /// frame's own, see [`crate::stacks::FrameName`]): the first that is
    /// neither in a library (the system call's wrapper, the allocator's own
    /// mappings, a thread's stack made by `pthread_create`, a library mapped by
    /// `dlopen`; see [`crate::site::is_library_file`]) nor another that is no
    /// site (by the site rule, see [`Model::set_site_rule`]). `None` while the
    /// frames have no names yet, or when every frame is a library's: the dynamic
    /// loader mapping the program's libraries as it starts.
    ///
    /// In a stack of Python it is the site: the memory is for its functions, also where all
    /// are a library's.
    pub fn call_site(&self, stack: StackId) -> Option<SourceRef<'_>> {
        let st = self.heap.stack(stack)?;
        if st.is_of_python() {
            return st.site_line();
        }
        st.own_lines().find(|l| {
            let pc = st.frames.get(l.frame).copied().unwrap_or_default();
            let mapped = self.vma_at(pc.saturating_sub(1)).and_then(|v| v.name.as_deref());
            !mapped.is_some_and(crate::site::is_library_file) && !crate::heap::is_mapping_call(l.function)
        })
    }

    /// Names the call stacks as `later` does, the stacks of a later moment of
    /// the same session: the symbolizer names a stack some milliseconds after
    /// its first block, or once a file's debug information was fetched. The
    /// model is otherwise as it was, and counts no event.
    pub fn name_stacks_from(&mut self, later: &StackTable) {
        self.heap.name_stacks_from(later, None);
    }

    /// [`Model::name_stacks_from`] for stack `id` alone.
    pub fn name_stack_from(&mut self, id: StackId, later: &StackTable) {
        self.heap.name_stacks_from(later, Some(id));
    }

    /// The rule that tells an allocation's site in its call stack, and the
    /// code that made a mapping in its own (see [`crate::site`]).
    pub fn site_rule(&self) -> &SiteRule {
        self.heap.site_rule()
    }

    /// Tells sites by `rule`, from now on and again for the stacks named
    /// already. A model starts with the process's rule, made or read.
    pub fn set_site_rule(&mut self, rule: SiteRule) {
        self.heap.set_site_rule(rule);
    }

    /// All mappings in address order.
    pub fn vmas(&self) -> impl DoubleEndedIterator<Item = &Vma> {
        self.vmas.values()
    }

    pub fn vma_count(&self) -> usize {
        self.vmas.len()
    }

    /// Mappings that intersect `[start, end)`, in address order.
    pub fn overlapping(&self, start: u64, end: u64) -> impl Iterator<Item = &Vma> {
        // Mappings never overlap each other, so at most one mapping that
        // starts before `start` can reach into the range: the last one.
        let before = self.vmas.range(..start).next_back().map(|(_, v)| v).filter(|v| v.end > start);
        let inside = self.vmas.range(start..end.max(start)).map(|(_, v)| v);
        before.into_iter().chain(inside)
    }

    pub fn vma_at(&self, addr: u64) -> Option<&Vma> {
        self.vmas.range(..=addr).next_back().map(|(_, v)| v).filter(|v| v.contains(addr))
    }

    /// First mapping that starts strictly after `addr`.
    pub fn next_vma(&self, addr: u64) -> Option<&Vma> {
        self.vmas.range(addr.saturating_add(1)..).next().map(|(_, v)| v)
    }

    /// Last mapping that starts strictly before `addr`.
    pub fn prev_vma(&self, addr: u64) -> Option<&Vma> {
        self.vmas.range(..addr).next_back().map(|(_, v)| v)
    }

    pub fn first_vma(&self) -> Option<&Vma> {
        self.vmas.values().next()
    }

    /// Usage numbers of `vma`, if the latest smaps sample covered exactly this
    /// mapping. (After a split the numbers would no longer be accurate.)
    pub fn usage(&self, vma: &Vma) -> Option<&VmaUsage> {
        self.usage.get(&vma.start).filter(|u| u.end == vma.end)
    }

    pub fn has_usage(&self) -> bool {
        !self.usage.is_empty()
    }

    /// Page residency of the whole address space.
    pub fn residency(&self) -> &Residency {
        &self.residency
    }

    /// The heap lacks what C++'s `new` allocates if the tracer said so of the program that
    /// runs now (see [`WITHOUT_NEW`]). A model read from outside has only that message.
    pub fn leave_out_new(&mut self) {
        let said = self.ledger.warned(Collector::Ebpf, WITHOUT_NEW).map(|note| note.last_ns);
        if said.zip(self.heap.since_ns).is_some_and(|(said, since)| said >= since) {
            self.heap.leave_out_new();
        }
    }

    /// [`Residency::keep_guards_apart`], for a model read from outside.
    pub fn keep_guards_apart(&mut self) {
        self.residency.keep_guards_apart();
    }

    /// Time of the most recent residency scan, if any has arrived.
    pub fn last_scan_ns(&self) -> Option<u64> {
        self.last_scan_ns
    }

    pub fn threads(&self) -> &BTreeMap<u32, ThreadInfo> {
        &self.threads
    }

    /// The thread stack containing `addr`, if it is one.
    pub fn stack_at(&self, addr: u64) -> Option<&ThreadStack> {
        self.stacks.range(..=addr).next_back().map(|(_, st)| st).filter(|st| addr < st.end)
    }

    /// The thread stack that lies in the mapping containing `addr`, also for
    /// an address in the thread descriptor above the stack itself.
    pub fn stack_in_mapping_of(&self, addr: u64) -> Option<&ThreadStack> {
        let v = self.vma_at(addr)?;
        self.stacks.range(v.start..v.end).next().map(|(_, st)| st)
    }

    pub fn stacks(&self) -> impl Iterator<Item = &ThreadStack> {
        self.stacks.values()
    }

    /// The allocator layer: blocks, stacks, sites, per-thread figures.
    pub fn heap(&self) -> &Heap {
        &self.heap
    }

    /// This is the model of a filtered recording, which only keeps the blocks that
    /// `kept` says in words. The events and the snapshots do not tell it.
    pub fn keep_only(&mut self, kept: Arc<str>) {
        self.heap.keep_only(kept);
    }

    /// The tracer's cost over the last reporting interval, once two
    /// reports have arrived.
    pub fn tracer_cost(&self) -> Option<TracerCost> {
        let [Some(a), Some(b)] = self.cost else { return None };
        let secs = (b.ts_ns - a.ts_ns) as f64 / 1e9;
        let calls = (b.calls - a.calls) as f64;
        // The mean of all measurements so far: the recent interval may hold
        // only a few.
        let ns_per_call = if b.sampled > 0 { b.sampled_ns as f64 / b.sampled as f64 } else { 0.0 };
        let blocked = b.blocked_ns.saturating_sub(a.blocked_ns) as f64 / 1e9 / secs;
        Some(TracerCost {
            calls_per_s: calls / secs,
            ns_per_call,
            measured: b.sampled,
            cores: calls * ns_per_call / 1e9 / secs + blocked,
            blocked_cores: blocked,
            estimated: b.estimated,
        })
    }

    /// Losses so far that made a layer of the model wrong, in their units
    /// (see [`Ledger::layer_losses`]).
    pub fn lost_events(&self) -> u64 {
        self.ledger.layer_losses()
    }

    /// What collection lost, which collectors failed and what they said.
    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    /// Whether the address space is followed through eBPF events.
    pub fn is_traced(&self) -> bool {
        self.traced
    }

    /// Whether a comparison with /proc that finds a change says that eBPF missed it.
    pub fn can_drift(&self) -> bool {
        self.traced && !self.polled_alone && self.syncs > 0
    }

    /// Whether the program's own calls that change the address space are
    /// reported by the preload agent, without eBPF.
    pub fn calls_traced(&self) -> bool {
        self.calls_traced
    }

    /// How many times the model was compared with a /proc snapshot.
    pub fn syncs(&self) -> u64 {
        self.syncs
    }

    /// Bytes found wrong by those comparisons while tracing (see
    /// [`Body::Synced`]).
    pub fn drift_bytes(&self) -> u64 {
        self.drift_bytes
    }

    pub fn counters(&self) -> &Counters {
        &self.counters
    }

    /// Sum of all mapping sizes (what `ps` calls VSZ).
    pub fn mapped_bytes(&self) -> u64 {
        self.mapped_bytes
    }

    /// `Some` once the target is gone.
    pub fn exited(&self) -> Option<ExitInfo> {
        self.exited
    }

    /// When the target ended, and how, once it has. What comes after is memlive's
    /// own: what tracing cost, or the names of the last call stacks.
    pub fn end(&self) -> Option<(u64, ExitInfo)> {
        let info = self.exited?;
        let told = self.log.iter().rev().find(|e| matches!(e.body, Body::Exit(_)));
        Some((told.map_or(self.last_ts_ns, |e| e.ts_ns), info))
    }

    /// The leak scan at the program's exit, as far as it got: `None` until
    /// the program exits, or for one that ended in a way memlive does not
    /// hold it at.
    pub fn exit_scan(&self) -> Option<&Arc<ExitScan>> {
        self.exit_scan.as_ref()
    }

    /// The programs the target executed while it was watched, with when,
    /// oldest first: each starts a new epoch.
    pub fn execs(&self) -> &[(u64, Arc<str>)] {
        &self.execs
    }

    /// The program that the process runs, and since when, if memlive does not
    /// trace its allocations: one that it executed, and that the agent is not in.
    /// The figures of the heap are then those of the program before. With eBPF,
    /// tracing starts anew at the very time of an exec, and a message tells soon after
    /// if the program is one that memlive cannot trace, such as a 32-bit one.
    pub fn untraced_program(&self) -> Option<&(u64, Arc<str>)> {
        let since = self.heap.since_ns?;
        if let Some(traced_anew) = self.execs.iter().find(|(at, _)| *at == since) {
            let said = self.ledger.said_untraced().is_some_and(|(at, _)| at >= since);
            return (said && self.heap.total().allocs == 0).then_some(traced_anew);
        }
        self.execs.last().filter(|(at, _)| *at > since && !self.vmas().any(Vma::is_the_agents))
    }

    /// Whether memlive has seen the calls of malloc of the program that the process
    /// runs. Without them, the blocks are those of the latest heap walk.
    pub fn sees_calls(&self) -> bool {
        self.heap.since_ns.is_some() && self.untraced_program().is_none() && self.heap.is_traced()
    }

    /// The descriptions of the memory contents captured up to this
    /// moment, with when, oldest first. They hold no bytes: a recording's
    /// player reads those (`Player::capture`).
    pub fn captures(&self) -> &[(u64, Arc<Capture>)] {
        &self.captures
    }

    /// The latest capture whose range covers `addr`.
    pub fn capture_covering(&self, addr: u64) -> Option<&(u64, Arc<Capture>)> {
        self.captures.iter().rev().find(|(_, c)| c.covers(addr))
    }

    /// The target's child processes reported so far.
    pub fn children(&self) -> &Children {
        &self.children
    }

    pub fn event_log(&self) -> &VecDeque<Event> {
        &self.log
    }

    /// Whether a model read from outside (a keyframe of a recording, or the
    /// model a collector sends a viewer) holds together as applying events
    /// keeps it: the mappings by their start, not empty, apart, and summed
    /// as [`Model::mapped_bytes`]; the thread stacks and the calls that
    /// made memory by their start, not empty, the latter apart; the threads
    /// by their id; no removal newer than the newest one noted; and the
    /// heap, the pages' residency, the ledger and the captures each as
    /// their own checks want them. Its derived parts are made again when it
    /// is read. A model that fails is damaged or made by hand: replaying
    /// from it would show what no program did, or panic on a part shorter
    /// than its lookups expect.
    pub fn check(&self) -> Result<(), String> {
        let mut end_before: Option<u64> = None;
        let mut mapped = 0u64;
        for (&k, v) in &self.vmas {
            if k != v.start || v.start >= v.end || end_before.is_some_and(|e| e > v.start) {
                return Err(format!("the mapping {:#x}-{:#x} is empty, misplaced or overlaps another", v.start, v.end));
            }
            end_before = Some(v.end);
            mapped = mapped.saturating_add(v.len());
        }
        if mapped != self.mapped_bytes {
            return Err(format!("the mappings hold {mapped} bytes, but {} are counted", self.mapped_bytes));
        }
        if let Some((_, st)) = self.stacks.iter().find(|&(&k, st)| k != st.start || st.start >= st.end) {
            return Err(format!("the thread stack {:#x}-{:#x} is empty or misplaced", st.start, st.end));
        }
        let mut end_before: Option<u64> = None;
        for (&k, o) in &self.origins {
            if k != o.start || o.start >= o.end || end_before.is_some_and(|e| e > o.start) {
                return Err(format!("the call that made {:#x}-{:#x} is misplaced or overlaps another", o.start, o.end));
            }
            end_before = Some(o.end);
        }
        if let Some((&k, t)) = self.threads.iter().find(|&(&k, t)| k != t.tid) {
            return Err(format!("thread {} is kept as thread {k}", t.tid));
        }
        // Removals newer than the newest noted would be passed over (see
        // `Model::free_for_creation`).
        if let Some(t) = self.tombstones.iter().find(|t| t.ts_ns > self.newest_removal_ns) {
            return Err(format!("a removal at {} is newer than the newest noted, {}", t.ts_ns, self.newest_removal_ns));
        }
        self.heap.check()?;
        self.residency.check()?;
        self.ledger.check()?;
        for (_, capture) in &self.captures {
            capture.check()?;
        }
        Ok(())
    }

    pub fn last_ts_ns(&self) -> u64 {
        self.last_ts_ns
    }

    /// Increases on every applied event; the UI redraws when it changes.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Increases whenever the table of mappings changes, and only then: a
    /// reconciler that compared a /proc snapshot with the table and found
    /// nothing to correct finds nothing in the same snapshot again while
    /// this stays put. Not kept in a recording's keyframes.
    pub fn vmas_generation(&self) -> u64 {
        self.vmas_generation
    }

    /// Number of events applied so far. A recording's position is the number
    /// of events applied, so this is how replay knows where a model stands.
    pub fn events_applied(&self) -> u64 {
        self.applied
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Source, VmaSnapshot};
    use crate::heap::NO_STACK;
    use crate::vma::{Perms, VmaKind};
    use crate::walk::{Chunk, ChunkState, HeapWalk, WalkedCache};

    fn file_vma(start: u64, end: u64, offset: u64) -> Vma {
        Vma {
            start,
            end,
            perms: Perms::parse("r--p").unwrap(),
            offset,
            dev: (8, 1),
            inode: 77,
            name: Some("/lib/x.so".into()),
            kind: VmaKind::ReadOnly,
        }
    }

    fn ev(body: Body) -> Event {
        Event::new(10, Source::ProcPoll, body)
    }

    #[test]
    fn keeps_what_was_captured_without_the_bytes() {
        use crate::contents::{Capture, PageCopy};
        let mut m = Model::default();
        let capture = |label: &str, start: u64| {
            let mut c = Capture::new(start, start + 0x2000, label.into());
            c.push_copied(start, &[7u8; 0x1000]);
            c.push_missing(start + 0x1000, start + 0x2000, PageCopy::NotInRam);
            Arc::new(c)
        };
        m.apply(Event::new(30, Source::Launcher, Body::Contents(capture("mark 2", 0x10000))));
        // Delivered late, it still goes before the later one.
        m.apply(Event::new(20, Source::Launcher, Body::Contents(capture("mark 1", 0x11000))));
        let kept: Vec<_> = m.captures().iter().map(|(t, c)| (*t, c.label.to_string(), c.bytes.len())).collect();
        assert_eq!(kept, [(20, "mark 1".to_string(), 0), (30, "mark 2".to_string(), 0)]);
        assert_eq!(m.captures()[1].1.copied(), 0x1000, "the description says what was copied");
        assert_eq!(m.capture_covering(0x11800).map(|(t, _)| *t), Some(30), "the latest one covering it");
        assert_eq!(m.capture_covering(0x12800).map(|(t, _)| *t), Some(20));
        assert!(m.capture_covering(0x13000).is_none());
        // The log keeps descriptions too (keyframes are tested in
        // mlv-format, which has the encoding).
        assert_eq!(m.event_log().len(), 2);
        assert!(m.event_log().iter().all(|e| matches!(&e.body, Body::Contents(c) if c.bytes.is_empty())));
        // A forked child's recording holds none of its parent's contents.
        assert!(m.inherit(99, 1, 40).captures().is_empty());
    }

    #[test]
    fn unmap_splits_straddling_mappings() {
        let mut m = Model::default();
        m.apply(ev(Body::map(file_vma(0x1000, 0x9000, 0))));
        m.apply(ev(Body::unmap(0x3000, 0x2000)));
        let got: Vec<_> = m.vmas().map(|v| (v.start, v.end, v.offset)).collect();
        assert_eq!(got, vec![(0x1000, 0x3000, 0), (0x5000, 0x9000, 0x4000)]);
        assert_eq!(m.mapped_bytes(), 0x6000);
    }

    #[test]
    fn map_replaces_overlap_like_map_fixed() {
        let mut m = Model::default();
        m.apply(ev(Body::map(file_vma(0x1000, 0x9000, 0))));
        let mut anon = file_vma(0x2000, 0x4000, 0);
        anon.inode = 0;
        anon.name = None;
        anon.kind = VmaKind::Anon;
        m.apply(ev(Body::map(anon)));
        let got: Vec<_> = m.vmas().map(|v| (v.start, v.end, v.kind)).collect();
        assert_eq!(
            got,
            vec![
                (0x1000, 0x2000, VmaKind::ReadOnly),
                (0x2000, 0x4000, VmaKind::Anon),
                (0x4000, 0x9000, VmaKind::ReadOnly),
            ]
        );
        assert_eq!(m.mapped_bytes(), 0x8000);
    }

    #[test]
    fn lookups_respect_boundaries() {
        let mut m = Model::default();
        m.apply(ev(Body::map(file_vma(0x1000, 0x2000, 0))));
        m.apply(ev(Body::map(file_vma(0x5000, 0x6000, 0))));
        assert_eq!(m.vma_at(0x1fff).map(|v| v.start), Some(0x1000));
        assert!(m.vma_at(0x2000).is_none());
        assert_eq!(m.next_vma(0x1000).map(|v| v.start), Some(0x5000));
        assert_eq!(m.prev_vma(0x5000).map(|v| v.start), Some(0x1000));
        let hits: Vec<_> = m.overlapping(0x1800, 0x5001).map(|v| v.start).collect();
        assert_eq!(hits, vec![0x1000, 0x5000]);
        assert_eq!(m.overlapping(0x2000, 0x5000).count(), 0);
    }

    #[test]
    fn usage_is_dropped_when_mapping_changes() {
        let mut m = Model::default();
        m.apply(ev(Body::map(file_vma(0x1000, 0x3000, 0))));
        m.apply(ev(Body::Usage(vec![VmaUsage { start: 0x1000, end: 0x3000, rss: 4096, ..Default::default() }])));
        assert_eq!(m.usage(m.vma_at(0x1000).unwrap()).map(|u| u.rss), Some(4096));
        m.apply(ev(Body::unmap(0x2000, 0x1000)));
        assert!(m.usage(m.vma_at(0x1000).unwrap()).is_none());
    }

    #[test]
    fn scans_apply_only_to_mappings_older_than_the_scan() {
        use crate::pages::{PageFlags, PageRun};
        let mut m = Model::default();
        m.apply(Event::new(10, Source::ProcPoll, Body::map(file_vma(0x1000, 0x3000, 0))));
        m.apply(Event::new(30, Source::ProcPoll, Body::map(file_vma(0x5000, 0x6000, 0))));
        let runs = vec![PageRun { start: 0x1000, end: 0x6000, flags: PageFlags(PageFlags::PRESENT) }];
        // Taken at t=20: the second mapping did not exist yet.
        m.apply(Event::new(20, Source::ProcPoll, Body::PageRuns { start: 0, end: 0x10000, runs }));
        assert_eq!(m.residency().counts(0x1000, 0x3000).present, 2);
        assert_eq!(m.residency().page(0x5000), None);
        // Unmapping forgets the pages.
        m.apply(ev(Body::unmap(0x1000, 0x1000)));
        assert_eq!(m.residency().page(0x1000), None);
        assert!(m.residency().page(0x2000).is_some());
    }

    #[test]
    fn threads_and_exit_are_tracked() {
        let mut m = Model::default();
        m.apply(ev(Body::ThreadStart { tid: 5, name: "a".into() }));
        m.apply(ev(Body::ThreadRename { tid: 5, name: "b".into() }));
        assert_eq!(&*m.threads()[&5].name, "b");
        m.apply(ev(Body::ThreadExit { tid: 5 }));
        assert!(m.threads().is_empty());
        assert_eq!(m.end(), None);
        let exit = ExitInfo::from_wait_status(3 << 8);
        m.apply(Event::new(12, Source::ProcPoll, Body::Exit(exit)));
        assert_eq!(m.exited().and_then(|e| e.code), Some(3));
        assert_eq!(m.event_log().len(), 4);
        // What memlive tells of its own does not move the end.
        m.apply(Event::new(14, Source::Launcher, Body::Mark { label: "mark 1".into() }));
        assert_eq!((m.end(), m.last_ts_ns()), (Some((12, exit)), 14));
    }

    /// glibc frees a thread's cache as the thread ends, and no traced call tells. The
    /// cache is no block any more then, and no free of it was missed, whether the
    /// thread's end is told first, a new block in its place, or a second walk.
    #[test]
    fn a_threads_cache_goes_with_the_thread() {
        let walk = |ts, state: fn(u32) -> ChunkState| {
            let at = |tid: u32| 0x1000 * u64::from(tid);
            let chunk = |tid| Chunk { addr: at(tid), size: 0x300, state: state(tid) };
            let cache = |tid| WalkedCache { tid, addr: at(tid) + 0x10, bins: Vec::new() };
            let regions = [3, 4, 5, 6].map(|tid| (at(tid), at(tid) + 0x300)).into();
            let (chunks, caches) = ([3, 4, 5, 6].map(chunk).into(), [3, 4, 5, 6].map(cache).into());
            let walk = HeapWalk { regions, chunks, caches, ..HeapWalk::default() };
            Event::new(ts, Source::Agent, Body::HeapWalk(Arc::new(walk)))
        };
        let mut m = Model::default();
        m.apply(walk(10, |tid| ChunkState::TcacheStruct { tid }));
        assert_eq!(m.heap().total().live_count, 4);
        m.apply(Event::new(20, Source::Agent, Body::ThreadExit { tid: 3 }));
        assert!(m.heap().at(0x3010).is_none());
        assert_eq!(m.heap().known_free_in(0x3000, 0x4000), 0x2f8);
        // The end of thread 4 is told late.
        m.apply(Event::new(30, Source::Agent, Body::Alloc { addr: 0x4010, size: 0x20, stack: 7 }));
        m.apply(Event::new(31, Source::Agent, Body::ThreadExit { tid: 4 }));
        assert_eq!(m.heap().at(0x4010).map(|(_, al)| al.stack), Some(7));
        assert_eq!(m.heap().total().live_count, 3);
        m.apply(walk(40, |tid| if tid == 6 { ChunkState::TcacheStruct { tid } } else { ChunkState::Binned }));
        assert_eq!(m.heap().total().live_count, 1, "the cache of thread 6");
        assert_eq!(m.heap().inferred_frees, 1, "the free of the block at 0x4010");
    }

    #[test]
    fn a_thread_reported_twice_is_one_thread_renamed_in_between() {
        let mut m = Model::default();
        // The preload agent reports the thread as it starts, under the name
        // it inherits; the task list later, under the name it took.
        m.apply(at(5, Body::ThreadStart { tid: 9, name: "server".into() }));
        m.apply(at(9, Body::ThreadStart { tid: 9, name: "worker-0".into() }));
        m.apply(at(12, Body::ThreadStart { tid: 9, name: "worker-0".into() }));
        assert_eq!(&*m.threads()[&9].name, "worker-0");
        let log: Vec<&Body> = m.event_log().iter().map(|e| &e.body).collect();
        assert_eq!(
            log,
            [
                &Body::ThreadStart { tid: 9, name: "server".into() },
                &Body::ThreadRename { tid: 9, name: "worker-0".into() }
            ]
        );
    }

    /// A child followed from its fork has collectors of its own but for the
    /// eBPF and agent readers: its parent's other failures and messages are
    /// not its own, and its first collection method is no change; what its
    /// copy of the parent's heap lost stays, rather than the parent's whole
    /// ledger.
    #[test]
    fn a_forked_child_keeps_what_its_copy_lost_but_not_its_parents_collectors() {
        use crate::ledger::{Layers, Loss, NoteKind};
        let mut parent = Model::default();
        let method = "agent (malloc, mmap) + /proc, read 10 times per second";
        parent.apply(Event::new(10, Source::Launcher, Body::Collection { method: method.into() }));
        let pages = Body::Fault { from: Collector::Pages, stops: Layers::of(&[Layer::Pages]), text: "panicked".into() };
        parent.apply(Event::new(20, Source::PageScan, pages));
        parent.apply(Event::new(25, Source::Agent, Body::Lost { loss: Loss::AgentRing, count: 7 }));
        parent.apply(Event::new(26, Source::Agent, Body::Lost { loss: Loss::AgentUnknown, count: 2 }));
        let agent = Body::Fault { from: Collector::Agent, stops: Layers::of(&[Layer::Threads]), text: "gone".into() };
        parent.apply(Event::new(30, Source::Agent, agent));
        let mut child = parent.inherit(77, 0, 100);
        // What the collectors send first for a child fed from the fork.
        let fed = "agent from the fork + /proc, read 10 times per second";
        child.apply(Event::new(110, Source::Launcher, Body::Collection { method: fed.into() }));
        let l = child.ledger();
        let kinds: Vec<NoteKind> = l.notes().iter().map(|n| n.kind).collect();
        assert_eq!(kinds, [NoteKind::Fault(Collector::Agent)], "{l:?}");
        assert_eq!(l.failed(), [Collector::Agent]);
        assert!(l.layer(Layer::Pages).is_none(), "{l:?}");
        assert_eq!(l.layer(Layer::Threads).and_then(|st| st.stopped), Some((30, Collector::Agent)));
        assert_eq!(l.method().map(|(_, m)| m.to_string()).as_deref(), Some(fed));
        assert_eq!((l.count(Loss::AgentRing), l.count(Loss::AgentUnknown)), (7, 0));
        let heap = l.layer(Layer::Heap).expect("the heap's state");
        assert_eq!((heap.degraded_since, heap.lost), (Some(25), 7));
    }

    /// A child that memlive learns of late has none of the blocks that its parent has
    /// allocated meanwhile.
    #[test]
    fn a_child_known_late_has_the_heap_of_the_fork() {
        let mut parent = Model::default();
        for (ts, addr) in [(10, 0x1000), (30, 0x2000)] {
            parent.apply(at(ts, Body::Alloc { addr, size: 100, stack: NO_STACK }));
        }
        let child = parent.inherit(77, 0, 20);
        assert_eq!(child.heap().allocations().map(|(a, _)| a).collect::<Vec<_>>(), [0x1000]);
        assert_eq!((child.heap().total().live_bytes, parent.heap().total().live_bytes), (100, 200));
    }

    /// After missing events, a free of a block not known is no wrong free: its
    /// allocation may be among them. A snapshot made with those events knows
    /// better, and is told what the recording lacks, in its ledger and at its
    /// place in the log.
    #[test]
    fn missing_events_put_the_model_in_doubt_until_a_snapshot() {
        let free = |ts| at(ts, Body::Free { addr: 0x50, size: None, stack: NO_STACK });
        let gap = Gap { from_ns: 20, until_ns: 30, events: 7, right_ns: None };
        let mut m = Model::default();
        m.apply(at(5, Body::HeapTraced { from_start: true }));
        m.apply(free(10));
        assert_eq!(m.heap().error_count(), 1, "nothing was allocated there");
        m.apply(gap.event());
        m.apply(free(31));
        assert_eq!(m.heap().error_count(), 1);
        assert_eq!(m.ledger().in_gap(), Some(&gap));
        assert!(matches!(m.event_log().back().unwrap().body, Body::Gap { until_ns: 30, events: 7 }));
        let mut snapshot = Model::default();
        for ts in [10, 25, 40] {
            snapshot.apply(at(ts, Body::Mark { label: "m".into() }));
        }
        let right = Gap { right_ns: Some(40), ..gap };
        snapshot.read_after([right], 2);
        assert_eq!((snapshot.events_applied(), snapshot.last_ts_ns()), (2, 40));
        assert_eq!((snapshot.ledger().gaps(), snapshot.ledger().in_gap()), (&[right][..], None));
        let log: Vec<u64> = snapshot.event_log().iter().map(|e| e.ts_ns).collect();
        assert_eq!(log, [10, 20, 25, 40]);
        // One whose log does not go back that far says it in the ledger alone.
        snapshot.read_after([Gap { from_ns: 9, ..right }], 3);
        assert_eq!((snapshot.event_log().len(), snapshot.ledger().gaps().len()), (4, 2));
    }

    #[test]
    fn a_child_reported_twice_is_listed_once() {
        let mut m = Model::default();
        // eBPF sees the fork, then a /proc snapshot finds the child again.
        m.apply(at(5, Body::Fork { child: 77, name: "server".into() }));
        m.apply(Event::new(9, Source::ProcPoll, Body::Fork { child: 77, name: "worker".into() }));
        m.apply(Event::new(9, Source::ProcPoll, Body::Fork { child: 78, name: "ls".into() }));
        let got: Vec<_> = m.children().latest().map(|c| (c.pid, &*c.name, c.seen_ns)).collect();
        assert_eq!(got, vec![(77, "server", 5), (78, "ls", 9)]);
        assert_eq!(m.event_log().len(), 2, "the repeated report is not logged");
    }

    /// A program can start hundreds of thousands of threads one after another.
    /// The figures of those that ended go, but where a block is left that the
    /// thread allocated.
    #[test]
    fn the_figures_of_ended_threads_do_not_pile_up() {
        let mut m = Model::default();
        for tid in 1..=20_000 {
            let (ts, addr) = (100 * tid as u64, 0x10000 + 64 * tid as u64);
            let mut by = |after, body| m.apply(Event { tid, ..at(ts + after, body) });
            by(0, Body::ThreadStart { tid, name: "worker".into() });
            by(1, Body::Alloc { addr, size: 32, stack: NO_STACK });
            if tid % 5000 != 0 {
                by(2, Body::Free { addr, size: None, stack: NO_STACK });
            }
            if tid != 7 {
                by(3, Body::ThreadExit { tid });
            }
        }
        let figures = m.heap().threads();
        assert!(figures.len() < 5000, "the figures of {} threads", figures.len());
        // Thread 7 still runs, and every 5000th left a block.
        assert_eq!((figures[&7].tally.allocs, figures[&7].frees_done), (1, 1));
        assert!((1..=4).all(|n| figures[&(5000 * n)].tally.live_bytes == 32));
        assert_eq!((m.heap().total().allocs, m.heap().total().live_count), (20_000, 4));
    }

    fn anon(start: u64, end: u64, perms: &str) -> Vma {
        let perms = Perms::parse(perms).unwrap();
        Vma { start, end, perms, offset: 0, dev: (0, 0), inode: 0, name: None, kind: classify(perms, 0, None) }
    }

    fn at(ts: u64, body: Body) -> Event {
        Event::new(ts, Source::Ebpf, body)
    }

    fn ranges(m: &Model) -> Vec<(u64, u64, String)> {
        m.vmas().map(|v| (v.start, v.end, v.perms.to_string())).collect()
    }

    #[test]
    fn the_mappings_generation_moves_with_the_table_alone() {
        use crate::pages::PageFlags;
        let mut m = Model::default();
        let mut last = m.vmas_generation();
        let mut moved = |m: &Model| std::mem::replace(&mut last, m.vmas_generation()) != m.vmas_generation();
        m.apply(at(10, Body::map(anon(0x1000, 0x9000, "rw-p"))));
        assert!(moved(&m), "a mapping made");
        let runs = vec![PageRun { start: 0x1000, end: 0x3000, flags: PageFlags(PageFlags::PRESENT) }];
        m.apply(at(11, Body::PageRuns { start: 0x1000, end: 0x9000, runs }));
        m.apply(at(12, Body::Rss { file: 0, anon: 8192, swap: 0, shmem: 0 }));
        m.apply(at(13, Body::Synced { drift_bytes: 0, started_ns: 12 }));
        assert!(!moved(&m), "pages, counters and a comparison change no mapping");
        m.apply(at(14, Body::Protect { start: 0x3000, len: 0x1000, perms: Perms::parse("r--p").unwrap(), stack: 0 }));
        assert!(moved(&m), "permissions changed");
        m.apply(at(15, Body::unmap(0x8000, 0x1000)));
        assert!(moved(&m), "a mapping cut short");
        m.apply(at(16, Body::unmap(0x20000, 0x1000)));
        assert!(!moved(&m), "nothing was mapped there");
    }

    #[test]
    fn a_late_unmap_does_not_remove_a_newer_mapping() {
        // Thread 1 unmaps A at t=20; thread 2 then maps B at the same place
        // at t=30, but thread 1's event is delivered last.
        let mut m = Model::default();
        m.apply(at(10, Body::map(anon(0x1000, 0x5000, "rw-p"))));
        m.apply(at(30, Body::map(anon(0x1000, 0x5000, "r--p"))));
        m.apply(at(20, Body::unmap(0x1000, 0x4000)));
        assert_eq!(ranges(&m), vec![(0x1000, 0x5000, "r--p".into())]);
    }

    #[test]
    fn a_late_creation_does_not_resurrect_a_released_range() {
        // Mapped at 10, unmapped at 20; the map is delivered after the unmap.
        let mut m = Model::default();
        m.apply(at(20, Body::unmap(0x1000, 0x4000)));
        m.apply(at(10, Body::map(anon(0x1000, 0x5000, "rw-p"))));
        assert!(ranges(&m).is_empty());
        // Partly released: only the rest appears.
        m.apply(at(30, Body::unmap(0x8000, 0x1000)));
        m.apply(at(25, Body::map(anon(0x6000, 0xa000, "rw-p"))));
        assert_eq!(ranges(&m), vec![(0x6000, 0x8000, "rw-p".into()), (0x9000, 0xa000, "rw-p".into())]);
    }

    /// Ordering robustness: the same history delivered in order and shuffled
    /// within a window converges to the same state.
    #[test]
    fn shuffled_delivery_converges_to_the_in_order_state() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut rnd = move |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        for round in 0..1000 {
            let mut events = Vec::new();
            for i in 0..60u64 {
                let ts = 100 + i * 10;
                let start = 0x10_0000 + rnd(16) * 0x1000;
                let len = (1 + rnd(6)) * 0x1000;
                let body = if rnd(3) == 0 {
                    Body::unmap(start, len)
                } else {
                    Body::map(anon(start, start + len, if rnd(2) == 0 { "rw-p" } else { "r--p" }))
                };
                events.push(at(ts, body));
            }
            let mut in_order = Model::default();
            events.iter().cloned().for_each(|e| in_order.apply(e));
            // Swap events within a window of five, and deliver a few very late.
            let mut shuffled = events.clone();
            for i in 0..shuffled.len() {
                let j = (i + rnd(5) as usize).min(shuffled.len() - 1);
                shuffled.swap(i, j);
            }
            for _ in 0..3 {
                let i = rnd(shuffled.len() as u64) as usize;
                let late = shuffled.remove(i);
                shuffled.push(late);
            }
            let mut model = Model::default();
            shuffled.into_iter().for_each(|e| model.apply(e));
            assert_eq!(ranges(&model), ranges(&in_order), "round {round}");
            assert_eq!(model.mapped_bytes(), in_order.mapped_bytes());
        }
    }

    /// A pool's blocks go with the memory that they were cut from, in whatever
    /// order that is told: the block after the call that took its memory, or
    /// that call after /proc showed what it had done. Blocks made since stay.
    #[test]
    fn a_pools_blocks_go_with_their_memory_in_any_order() {
        let of = |ts, src, body| Event::new(ts, src, body);
        let anon = |start, end| Vma { name: None, inode: 0, dev: (0, 0), ..file_vma(start, end, 0) };
        let block = |ts, addr| {
            of(ts, Source::Agent, Body::PoolAlloc { pool: "chunks".into(), addr, size: 64, stack: NO_STACK })
        };
        let gone = |ts| of(ts, Source::Reconcile, Body::unmap(0x1000, 0x2000));
        let moved = Body::Remap {
            old_start: 0x1000,
            old_len: 0x2000,
            new_start: 0x8000,
            new_len: 0x2000,
            begin_ns: 40,
            stack: NO_STACK,
        };
        for (what, took) in [
            ("unmapped", of(40, Source::Ebpf, Body::unmap(0x1000, 0x2000))),
            ("mapped over", of(45, Source::Ebpf, Body::map(anon(0x1000, 0x3000)))),
            ("moved", of(45, Source::Ebpf, moved)),
        ] {
            let live = |events: &[&Event]| {
                let mut m = Model::default();
                events.iter().for_each(|&e| m.apply(e.clone()));
                let blocks: Vec<u64> = m.heap().pool_blocks_in(0, u64::MAX).map(|(a, _)| a).collect();
                assert_eq!(m.heap().pools()["chunks"].live_count, blocks.len() as u64, "{what}");
                blocks
            };
            let (mapped, took) = (&of(10, Source::Ebpf, Body::map(anon(0x1000, 0x3000))), &took);
            let (one, two) = (&block(30, 0x1100), &block(31, 0x1200));
            assert_eq!(live(&[mapped, one, two, took]), [0; 0], "{what}, in order");
            assert_eq!(live(&[mapped, took, one, two]), [0; 0], "{what}, blocks late");
            // /proc described the mapping anew after the blocks were made.
            let seen = of(35, Source::Reconcile, Body::map(anon(0x1000, 0x3000)));
            assert_eq!(live(&[mapped, &seen, took, one, two]), [0; 0], "{what}, seen first");
            // Read from 20 to 42, /proc has the mapping no more.
            assert_eq!(live(&[mapped, one, &gone(20), two, took]), [0; 0], "{what}, told after /proc");
            assert_eq!(live(&[mapped, took, &block(50, 0x1100)]), [0x1100], "{what}, a newer block");
        }
    }

    #[test]
    fn protect_splits_and_keeps_pages() {
        use crate::pages::{PageFlags, PageRun};
        let mut m = Model::default();
        m.apply(at(10, Body::map(anon(0x1000, 0x9000, "rw-p"))));
        let runs = vec![PageRun { start: 0x1000, end: 0x9000, flags: PageFlags(PageFlags::PRESENT) }];
        m.apply(at(11, Body::PageRuns { start: 0x1000, end: 0x9000, runs }));
        m.apply(at(
            12,
            Body::Protect {
                start: 0x3000,
                len: 0x2000,
                perms: Perms::parse("---p").unwrap(),
                stack: crate::heap::NO_STACK,
            },
        ));
        assert_eq!(
            ranges(&m),
            vec![(0x1000, 0x3000, "rw-p".into()), (0x3000, 0x5000, "---p".into()), (0x5000, 0x9000, "rw-p".into())]
        );
        assert_eq!(m.vma_at(0x3000).unwrap().kind, VmaKind::Guard);
        assert_eq!(m.residency().counts(0x1000, 0x9000).present, 8, "protecting moves no pages");
        assert_eq!(m.mapped_bytes(), 0x8000);
    }

    #[test]
    fn remap_moves_grows_and_shrinks() {
        let mut m = Model::default();
        m.apply(at(10, Body::map(anon(0x1000, 0x3000, "rw-p"))));
        // Grown in place.
        let grow = Body::Remap {
            old_start: 0x1000,
            old_len: 0x2000,
            new_start: 0x1000,
            new_len: 0x4000,
            begin_ns: 19,
            stack: NO_STACK,
        };
        m.apply(at(20, grow));
        assert_eq!(m.mapped_bytes(), 0x4000);
        assert_eq!(m.overlapping(0x1000, 0x5000).map(|v| v.end).max(), Some(0x5000));
        // Moved elsewhere.
        let mv = Body::Remap {
            old_start: 0x1000,
            old_len: 0x4000,
            new_start: 0x20000,
            new_len: 0x4000,
            begin_ns: 29,
            stack: NO_STACK,
        };
        m.apply(at(30, mv));
        assert_eq!(ranges(&m), vec![(0x20000, 0x24000, "rw-p".into())]);
        // Shrunk in place.
        let shrink = Body::Remap {
            old_start: 0x20000,
            old_len: 0x4000,
            new_start: 0x20000,
            new_len: 0x1000,
            begin_ns: 39,
            stack: NO_STACK,
        };
        m.apply(at(40, shrink));
        assert_eq!(ranges(&m), vec![(0x20000, 0x21000, "rw-p".into())]);
    }

    /// Thread 1's mremap moves a mapping: entered at 10, it releases the
    /// old range, and it returns at 40. Thread 2 is given the old range at
    /// 20, in a mapping that starts below it, and is reported first. The
    /// move still happens, with the permissions the old mapping had.
    #[test]
    fn an_mremap_reported_after_the_reuse_of_its_old_range_still_moves() {
        let mut m = Model::default();
        m.apply(at(5, Body::map(anon(0x20000, 0x21000, "---p"))));
        m.apply(at(20, Body::map(anon(0x1f000, 0x22000, "r--p"))));
        let mv = Body::Remap {
            old_start: 0x20000,
            old_len: 0x1000,
            new_start: 0x50000,
            new_len: 0x2000,
            begin_ns: 10,
            stack: NO_STACK,
        };
        m.apply(at(40, mv));
        assert_eq!(ranges(&m), vec![(0x1f000, 0x22000, "r--p".into()), (0x50000, 0x52000, "---p".into())]);
    }

    /// The kernel's peak of resident memory can say less than before: the
    /// highest it told stays, until an exec or a fork starts another.
    #[test]
    fn the_peak_of_resident_memory_does_not_fall() {
        let read = |rss, rss_peak| Body::Counters(Box::new(Counters { rss, rss_peak, ..Counters::default() }));
        let mut m = Model::default();
        m.apply(at(1, read(90, 100)));
        m.apply(at(2, read(80, 95)));
        assert_eq!((m.counters().rss, m.counters().rss_peak), (80, 100));
        m.apply(at(3, Body::Rss { file: 0, anon: 120, swap: 0, shmem: 0 }));
        m.apply(at(4, read(70, 110)));
        assert_eq!(m.counters().rss_peak, 120, "what was told as it happened counts too");
        let mut child = m.inherit(8, 7, 5);
        child.apply(at(6, read(60, 65)));
        assert_eq!(child.counters().rss_peak, 65);
        m.apply(at(8, Body::Exec { name: "next".into() }));
        m.apply(at(7, read(70, 110)));
        m.apply(at(7, Body::Rss { file: 0, anon: 130, swap: 0, shmem: 0 }));
        m.apply(at(9, read(10, 12)));
        assert_eq!(m.counters().rss_peak, 12, "what was read before the exec is of another program");
    }

    /// Where the tracer says that it leaves out what C++'s `new` allocates, no memory is known
    /// to be free, and a free of an unknown block is no wrong one. That holds for one program:
    /// the next is traced whole, unless it is said of that one too, at its very start.
    #[test]
    fn blocks_from_new_are_left_out_if_the_tracer_says_so() {
        let says = |ts| Event::warning(ts, Collector::Ebpf, format!("{WITHOUT_NEW}. The reason"));
        let starts = |ts| at(ts, Body::HeapTraced { from_start: true });
        let free = |ts| at(ts, Body::Free { addr: 0x1000, size: None, stack: crate::heap::NO_STACK });
        let mut m = Model::default();
        for e in [starts(1), says(1), free(2)] {
            m.apply(e);
        }
        let heap = m.heap();
        assert_eq!((heap.omitted(), heap.every_block_known()), (Some(crate::heap::Omitted::FromNew), false));
        assert_eq!((heap.error_count(), heap.frees_of_unknown, heap.checks_frees()), (0, 1, false));
        for e in [starts(5), free(6)] {
            m.apply(e);
        }
        assert_eq!((m.heap().omitted(), m.heap().error_count()), (None, 1));
        for e in [says(9), starts(9), free(10)] {
            m.apply(e);
        }
        assert_eq!((m.heap().omitted(), m.heap().error_count()), (Some(crate::heap::Omitted::FromNew), 0));
    }

    /// An exec is an epoch; reported by eBPF and again by the next /proc
    /// snapshot, it is one.
    #[test]
    fn an_exec_reported_twice_is_one_epoch() {
        let mut m = Model::default();
        m.apply(at(1_000_000_000, Body::Exec { name: "sh".into() }));
        m.apply(Event::new(1_080_000_000, Source::ProcPoll, Body::Exec { name: "sh".into() }));
        m.apply(at(5_000_000_000, Body::Exec { name: "heap-workers".into() }));
        let names: Vec<(u64, &str)> = m.execs().iter().map(|(t, n)| (*t, n.as_ref())).collect();
        assert_eq!(names, vec![(1_000_000_000, "sh"), (5_000_000_000, "heap-workers")]);
    }

    #[test]
    fn thread_stacks_follow_their_owners_through_the_cache() {
        let mut m = Model::default();
        m.apply(at(10, Body::map(anon(0x10000, 0x20000, "rw-p"))));
        m.apply(at(11, Body::ThreadStart { tid: 7, name: "worker".into() }));
        m.apply(at(12, Body::ThreadStack { tid: 7, start: 0x11000, end: 0x1f000, tls: 0x1f800 }));
        assert_eq!(m.vma_at(0x10000).unwrap().kind, VmaKind::Stack);
        assert_eq!(m.stack_at(0x12000).and_then(|s| s.owner), Some(7));
        assert_eq!(m.stack_in_mapping_of(0x1f900).map(|s| s.last_owner), Some(7), "the descriptor above the stack");
        m.apply(at(13, Body::StackPointer { tid: 7, sp: 0x1e000 }));
        m.apply(at(14, Body::StackPointer { tid: 7, sp: 0x1d000 }));
        m.apply(at(15, Body::StackPointer { tid: 7, sp: 0x1e800 }));
        assert_eq!(m.threads()[&7].sp_lowest, Some(0x1d000));
        // The thread exits: glibc keeps the stack for the next thread.
        m.apply(at(20, Body::ThreadExit { tid: 7 }));
        assert_eq!(m.stack_at(0x12000).map(|s| (s.owner, s.last_owner)), Some((None, 7)));
        m.apply(at(30, Body::ThreadStart { tid: 9, name: "worker".into() }));
        m.apply(at(31, Body::ThreadStack { tid: 9, start: 0x11000, end: 0x1f000, tls: 0x1f800 }));
        assert_eq!(m.stack_at(0x12000).and_then(|s| s.owner), Some(9));
        // A /proc snapshot naming nothing new keeps the label.
        m.apply(at(35, Body::map(anon(0x10000, 0x20000, "rw-p"))));
        assert_eq!(m.vma_at(0x10000).unwrap().kind, VmaKind::Stack);
        // Unmapped: no longer a stack.
        m.apply(at(40, Body::unmap(0x10000, 0x10000)));
        assert!(m.stack_at(0x12000).is_none());
    }

    #[test]
    fn a_realloc_by_mremap_frees_its_block_once() {
        // glibc grows a block mapped on its own with mremap, reported when
        // it returns, inside the realloc, reported later.
        let mut m = Model::default();
        m.apply(at(10, Body::map(anon(0x6000_0000, 0x6003_2000, "rw-p"))));
        m.apply(Event { tid: 1, ..at(11, Body::Alloc { addr: 0x6000_0010, size: 200 << 10, stack: 3 }) });
        let remap = Body::Remap {
            old_start: 0x6000_0000,
            old_len: 0x32000,
            new_start: 0x7000_0000,
            new_len: 0x40000,
            begin_ns: 20,
            stack: NO_STACK,
        };
        m.apply(Event { tid: 1, ..at(21, remap) });
        let realloc = Body::Realloc { old: 0x6000_0010, new: 0x7000_0010, size: 250 << 10, begin_ns: 19, stack: 3 };
        m.apply(Event { tid: 1, ..at(22, realloc) });
        let h = m.heap();
        assert_eq!(h.frees_of_unknown, 0, "the free was paired with the block the mremap took");
        assert_eq!(h.threads()[&1].frees_done, 1);
        assert_eq!((h.total().frees, h.len()), (1, 1));
        assert_eq!(h.at(0x7000_0010).map(|(_, b)| b.size), Some(250 << 10));
    }

    #[test]
    fn a_forked_child_starts_with_its_parents_memory_and_one_thread() {
        let mut m = Model::default();
        m.apply(at(10, Body::map(anon(0x10000, 0x20000, "rw-p"))));
        m.apply(at(10, Body::map(anon(0x40000, 0x80000, "rw-p"))));
        m.apply(at(11, Body::ThreadStart { tid: 5, name: "server".into() }));
        m.apply(at(11, Body::ThreadStart { tid: 7, name: "worker".into() }));
        m.apply(at(12, Body::ThreadStack { tid: 7, start: 0x11000, end: 0x1f000, tls: 0x1f800 }));
        m.apply(Event { tid: 7, ..at(13, Body::Stack { id: 3, frames: vec![0x401000], cut: false }) });
        m.apply(Event { tid: 7, ..at(13, Body::Alloc { addr: 0x40010, size: 100, stack: 3 }) });
        m.apply(at(14, Body::Fork { child: 90, name: "server".into() }));
        m.apply(at(15, Body::Synced { drift_bytes: 0, started_ns: 15 }));
        // The worker forks: in the child it is the main thread, pid 91.
        let c = m.inherit(91, 7, 16);
        assert_eq!(c.vmas().count(), 2);
        assert_eq!(c.heap().at(0x40010).map(|(a, b)| (a, b.size, b.stack)), Some((0x40010, 100, 3)), "blocks, sites");
        assert_eq!(c.threads().keys().copied().collect::<Vec<_>>(), vec![91]);
        assert_eq!(&*c.threads()[&91].name, "worker");
        assert_eq!(c.stack_at(0x12000).and_then(|s| s.owner), Some(91), "the forking thread's stack");
        assert!(c.children().count() == 0 && c.event_log().is_empty());
        assert_eq!((c.syncs(), c.events_applied(), c.last_ts_ns()), (0, 0, 16));
        // The parent's other threads do not exist in the child: their
        // stacks are mapped there, owned by nobody.
        let d = m.inherit(92, 5, 16);
        assert_eq!(d.stack_at(0x12000).map(|s| (s.owner, s.last_owner)), Some((None, 7)));
        assert_eq!(m.threads().len(), 2, "the parent is unchanged");
    }

    #[test]
    fn merged_stacks_of_threads_from_before_tracing_are_cut_into_slices() {
        let unit = (8 << 20) + 4096;
        let mut m = Model::default();
        // Three stacks next to each other, merged into one mapping.
        m.apply(at(10, Body::map(anon(0x7000_0000_0000, 0x7000_0000_0000 + 3 * unit, "rw-p"))));
        for (tid, k) in [(1u32, 0u64), (2, 1), (3, 2)] {
            m.apply(at(11, Body::ThreadStart { tid, name: "t".into() }));
            let top = 0x7000_0000_0000 + 3 * unit - k * unit;
            m.apply(at(12, Body::StackPointer { tid, sp: top - 0x2000 }));
            assert_eq!(m.threads()[&tid].stack, Some((top - unit, top)), "thread {tid}");
        }
        assert_eq!(m.stacks().count(), 3);
    }

    #[test]
    fn a_refreshed_mapping_keeps_its_pages() {
        use crate::pages::{PageFlags, PageRun};
        let mut m = Model::default();
        m.apply(at(10, Body::map(file_vma(0x1000, 0x3000, 0))));
        let runs = vec![PageRun { start: 0x1000, end: 0x3000, flags: PageFlags(PageFlags::PRESENT) }];
        m.apply(at(11, Body::PageRuns { start: 0x1000, end: 0x3000, runs }));
        let mut named = file_vma(0x1000, 0x3000, 0);
        named.name = Some("/lib/y.so".into());
        m.apply(Event::new(12, Source::ProcPoll, Body::map(named)));
        assert_eq!(m.vma_at(0x1000).unwrap().display_name(), "/lib/y.so");
        assert_eq!(m.residency().counts(0x1000, 0x3000).present, 2);
    }

    fn sync(ts: u64, vmas: Vec<Vma>) -> Event {
        let snapshot = VmaSnapshot { vmas, started_ns: ts - 1, calls: Vec::new() };
        Event::new(ts, Source::ProcPoll, Body::VmaSync(Box::new(snapshot)))
    }

    fn alloc(ts: u64, addr: u64, size: u64) -> Event {
        Event { ts_ns: ts, tid: 7, src: Source::Agent, body: Body::Alloc { addr, size, stack: 1 } }
    }

    fn free(ts: u64, addr: u64) -> Event {
        Event {
            ts_ns: ts,
            tid: 7,
            src: Source::Agent,
            body: Body::Free { addr, size: None, stack: crate::heap::NO_STACK },
        }
    }

    #[test]
    fn snapshots_of_a_growing_arena_keep_its_blocks_and_pages() {
        use crate::pages::{PageFlags, PageRun};
        // Without eBPF, mappings are known only from /proc snapshots, and
        // allocations from the preload agent.
        let (a, reserve) = (0x7f00_0000_0000u64, 0x10_0000u64);
        let mut m = Model::default();
        m.apply(Event::new(1, Source::Agent, Body::HeapTraced { from_start: true }));
        // Blocks allocated before the first snapshot lie in memory the
        // model has not seen mapped yet.
        m.apply(alloc(5, a + 0x100, 0x80));
        m.apply(sync(10, vec![anon(a, a + 0x2000, "rw-p"), anon(a + 0x2000, a + reserve, "---p")]));
        let runs = vec![PageRun { start: a, end: a + 0x2000, flags: PageFlags(PageFlags::PRESENT) }];
        m.apply(Event::new(11, Source::PageScan, Body::PageRuns { start: a, end: a + 0x2000, runs }));
        // glibc grows the arena with mprotect and allocates in the new part
        // before the next snapshot shows it.
        m.apply(alloc(12, a + 0x1000, 0x1800));
        m.apply(alloc(13, a + 0x2800, 0x100));
        m.apply(sync(20, vec![anon(a, a + 0x4000, "rw-p"), anon(a + 0x4000, a + reserve, "---p")]));
        assert_eq!(ranges(&m), vec![(a, a + 0x4000, "rw-p".into()), (a + 0x4000, a + reserve, "---p".into())]);
        assert_eq!(m.heap().len(), 3, "the snapshots described memory that holds blocks");
        assert_eq!(m.residency().counts(a, a + 0x2000).present, 2, "no page moved");
        assert_eq!(m.mapped_bytes(), reserve);
        for (ts, addr) in [(30, a + 0x100), (31, a + 0x1000), (32, a + 0x2800)] {
            m.apply(free(ts, addr));
        }
        assert_eq!((m.heap().len(), m.heap().frees_of_unknown), (0, 0));
    }

    #[test]
    fn a_snapshot_showing_other_memory_forgets_the_pages_known_there() {
        use crate::pages::{PageFlags, PageRun};
        let mut m = Model::default();
        m.apply(sync(10, vec![file_vma(0x1000, 0x3000, 0), anon(0x5000, 0x7000, "rw-p")]));
        for (start, end) in [(0x1000, 0x3000), (0x5000, 0x7000)] {
            let runs = vec![PageRun { start, end, flags: PageFlags(PageFlags::PRESENT) }];
            m.apply(Event::new(11, Source::PageScan, Body::PageRuns { start, end, runs }));
        }
        // Between two snapshots, the file was unmapped and another one
        // mapped at the same place, and the anonymous memory was replaced
        // by a file.
        let mut other = file_vma(0x1000, 0x3000, 0);
        other.inode = 78;
        let mut file_now = file_vma(0x5000, 0x7000, 0x5000);
        file_now.inode = 79;
        m.apply(sync(20, vec![other, file_now]));
        assert_eq!(m.residency().counts(0x1000, 0x3000).present, 0);
        assert_eq!(m.residency().counts(0x5000, 0x7000).present, 0);
        // The same file bytes, only reprotected: the pages stay.
        let runs = vec![PageRun { start: 0x1000, end: 0x3000, flags: PageFlags(PageFlags::PRESENT) }];
        m.apply(Event::new(21, Source::PageScan, Body::PageRuns { start: 0x1000, end: 0x3000, runs }));
        let mut reprotected = file_vma(0x1000, 0x3000, 0);
        (reprotected.inode, reprotected.perms) = (78, Perms::parse("rw-p").unwrap());
        m.apply(sync(30, vec![reprotected]));
        assert_eq!(m.residency().counts(0x1000, 0x3000).present, 2);
    }

    #[test]
    fn pages_found_written_are_stamped_and_forgotten_when_unmapped() {
        use crate::pages::{PageFlags, PageRun};
        let mut m = Model::default();
        m.apply(at(10, Body::map(anon(0x1000, 0x9000, "rw-p"))));
        let present = PageFlags(PageFlags::PRESENT);
        let dirty = PageFlags(PageFlags::PRESENT | PageFlags::SOFT_DIRTY);
        let scan = |ts, runs: Vec<PageRun>| {
            Event::new(ts, Source::PageScan, Body::PageRuns { start: 0x1000, end: 0x9000, runs })
        };
        m.apply(scan(
            20,
            vec![
                PageRun { start: 0x1000, end: 0x3000, flags: dirty },
                PageRun { start: 0x3000, end: 0x9000, flags: present },
            ],
        ));
        // A later scan without the page written keeps the earlier stamp.
        m.apply(scan(
            30,
            vec![
                PageRun { start: 0x1000, end: 0x2000, flags: dirty },
                PageRun { start: 0x2000, end: 0x9000, flags: present },
            ],
        ));
        let r = m.residency();
        assert_eq!((r.last_written(0x1000, 0x2000), r.last_written(0x2000, 0x3000)), (Some(30), Some(20)));
        assert_eq!(r.last_written(0x3000, 0x9000), None, "never written while heat was collected");
        assert_eq!(r.last_written(0x1000, 0x9000), Some(30), "a cell: its latest write");
        m.apply(at(40, Body::unmap(0x1000, 0x1000)));
        assert_eq!(m.residency().last_written(0x1000, 0x2000), None);
    }

    #[test]
    fn rounds_of_access_heat_stamp_pages_and_say_what_they_could_track() {
        let mut m = Model::default();
        m.apply(at(10, Body::map(anon(0x1000, 0x9000, "rw-p"))));
        let round = |ts, tracked: Vec<(u64, u64)>, accessed: Vec<(u64, u64)>| {
            let round = AccessRound { start: 0x1000, end: 0x9000, tracked, accessed };
            Event::new(ts, Source::PageScan, Body::Accesses(Box::new(round)))
        };
        m.apply(round(20, vec![(0x1000, 0x5000)], vec![(0x2000, 0x3000)]));
        m.apply(round(30, vec![(0x1000, 0x3000), (0x6000, 0x7000)], vec![(0x1000, 0x2000)]));
        let r = m.residency();
        assert_eq!((r.last_accessed(0x1000, 0x2000), r.last_accessed(0x2000, 0x3000)), (Some(30), Some(20)));
        assert_eq!(r.last_accessed(0x3000, 0x9000), None);
        // The latest round says which pages it could tell about; what the
        // first said of 0x3000..0x5000 no longer holds.
        assert_eq!(r.access_tracked(0x1000, 0x9000), 0x3000);
        assert_eq!(r.access_tracked(0x3000, 0x6000), 0);
        m.apply(at(40, Body::unmap(0x1000, 0x2000)));
        let r = m.residency();
        assert_eq!((r.last_accessed(0x1000, 0x3000), r.access_tracked(0x1000, 0x3000)), (None, 0));
        // A mapping made after a round started does not take its findings.
        m.apply(at(50, Body::map(anon(0x1000, 0x3000, "rw-p"))));
        m.apply(round(45, vec![(0x1000, 0x3000)], vec![(0x1000, 0x3000)]));
        assert_eq!(m.residency().last_accessed(0x1000, 0x3000), None);
    }

    #[test]
    fn sharing_scans_say_which_pages_share_their_frames() {
        use crate::pages::Sharers;
        let mut m = Model::default();
        m.apply(at(10, Body::map(anon(0x1000, 0x9000, "rw-p"))));
        let scan = |ts, runs: Vec<(u64, u64, u8)>| {
            Event::new(ts, Source::PageScan, Body::Sharing { start: 0x1000, end: 0x9000, runs })
        };
        // Just after a fork: every page shared with the child.
        m.apply(scan(20, vec![(0x1000, 0x9000, 2)]));
        assert_eq!(m.residency().sharing(0x1000, 0x9000).with_one, 8);
        // The parent wrote two pages: they are its own now. One page left
        // RAM, and one is shared, how widely is unknown.
        m.apply(scan(
            30,
            vec![(0x1000, 0x3000, Sharers::PRIVATE), (0x3000, 0x8000, 2), (0x8000, 0x9000, Sharers::SHARED)],
        ));
        let c = m.residency().sharing(0x1000, 0x9000);
        assert_eq!((c.private, c.with_one, c.with_more, c.shared), (2, 5, 0, 1));
        assert_eq!(m.residency().sharing(0x1000, 0x2000).private, 1);
        m.apply(at(40, Body::unmap(0x1000, 0x8000)));
        assert_eq!(m.residency().sharing(0x1000, 0x9000).total(), 0);
    }

    #[test]
    fn rss_and_discards_update_counters_and_pages() {
        use crate::pages::{PageFlags, PageRun};
        let mut m = Model::default();
        m.apply(at(10, Body::map(anon(0x1000, 0x5000, "rw-p"))));
        let runs = vec![PageRun { start: 0x1000, end: 0x5000, flags: PageFlags(PageFlags::PRESENT) }];
        m.apply(at(11, Body::PageRuns { start: 0x1000, end: 0x5000, runs }));
        m.apply(at(12, Body::discard(0x2000, 0x2000)));
        assert_eq!(m.residency().counts(0x1000, 0x5000).present, 2);
        m.apply(at(13, Body::Rss { file: 3 << 20, anon: 5 << 20, swap: 0, shmem: 1 << 20 }));
        assert_eq!(m.counters().rss, 9 << 20);
        assert!(m.is_traced());
    }

    /// An event of thread 7, traced with stack `stack`.
    fn call(ts: u64, stack: StackId, body: Body) -> Event {
        let body = match body {
            Body::Map { vma, .. } => Body::Map { vma, stack },
            Body::Remap { old_start, old_len, new_start, new_len, begin_ns, .. } => {
                Body::Remap { old_start, old_len, new_start, new_len, begin_ns, stack }
            }
            other => other,
        };
        Event { ts_ns: ts, tid: 7, src: Source::Agent, body }
    }

    fn origins(m: &Model) -> Vec<(u64, u64, MapCall, StackId)> {
        m.origins_in(0, u64::MAX).map(|o| (o.start, o.end, o.call, o.stack)).collect()
    }

    #[test]
    fn traced_mappings_remember_the_call_that_made_them() {
        let mut m = Model::default();
        m.apply(call(10, 3, Body::map(anon(0x1000, 0x9000, "rw-p"))));
        let o = *m.origin_at(0x4000).unwrap();
        assert_eq!((o.call, o.stack, o.tid, o.ts_ns), (MapCall::Mmap, 3, 7, 10));
        // A change of permissions splits the mapping, not its origin.
        m.apply(at(12, Body::Protect { start: 0x3000, len: 0x2000, perms: Perms::parse("r--p").unwrap(), stack: 4 }));
        assert_eq!(m.vma_count(), 3);
        assert_eq!(origins(&m), vec![(0x1000, 0x9000, MapCall::Mmap, 3)]);
        // Unmapping the middle cuts it in two.
        m.apply(at(14, Body::unmap(0x4000, 0x1000)));
        assert_eq!(origins(&m), vec![(0x1000, 0x4000, MapCall::Mmap, 3), (0x5000, 0x9000, MapCall::Mmap, 3)]);
        assert!(m.origin_at(0x4000).is_none());
        // A mapping only /proc saw has none.
        m.apply(ev(Body::map(anon(0x20000, 0x21000, "rw-p"))));
        assert!(m.origin_at(0x20000).is_none());
        // Moved by mremap: the memory at the new place comes from that call.
        let mv = Body::Remap {
            old_start: 0x5000,
            old_len: 0x4000,
            new_start: 0x30000,
            new_len: 0x5000,
            begin_ns: 19,
            stack: NO_STACK,
        };
        m.apply(call(20, 5, mv));
        assert!(m.origin_at(0x5000).is_none());
        assert_eq!(m.origin_at(0x34000).map(|o| (o.call, o.stack)), Some((MapCall::Mremap, 5)));
        // The program break grows by brk.
        let mut heap = anon(0x50000, 0x52000, "rw-p");
        heap.name = Some("[heap]".into());
        m.apply(call(30, 6, Body::map(heap)));
        assert_eq!(m.origin_at(0x51000).map(|o| o.call), Some(MapCall::Brk));
        // A System V segment, which shmat maps: named after it.
        let mut segment = anon(0x60000, 0x64000, "rw-s");
        (segment.name, segment.inode) = (Some("/SYSV00000000 (deleted)".into()), 9);
        m.apply(call(35, 7, Body::map(segment)));
        let name = |m: &Model, addr| m.origin_at(addr).map(|o| m.call_name(o));
        assert_eq!(
            [name(&m, 0x62000), name(&m, 0x51000), name(&m, 0x1000)],
            [Some("shmat"), Some("brk"), Some("mmap")]
        );
        // A new program: nothing of the old one is left.
        m.apply(at(40, Body::unmap(0, u64::MAX)));
        assert!(origins(&m).is_empty());
    }

    #[test]
    fn a_snapshot_keeps_origins_unless_it_shows_other_memory() {
        let mut m = Model::default();
        // Two traced mmaps side by side, which the kernel merges into one
        // mapping: the next /proc snapshot lists it whole.
        m.apply(call(10, 1, Body::map(anon(0x1000, 0x3000, "rw-p"))));
        m.apply(call(11, 2, Body::map(anon(0x3000, 0x5000, "rw-p"))));
        m.apply(Event::new(15, Source::ProcPoll, Body::map(anon(0x1000, 0x5000, "rw-p"))));
        assert_eq!(m.vma_count(), 1);
        assert_eq!(origins(&m), vec![(0x1000, 0x3000, MapCall::Mmap, 1), (0x3000, 0x5000, MapCall::Mmap, 2)]);
        // Where it shows a file instead, the memory is not the traced one.
        let mut file = file_vma(0x3000, 0x5000, 0);
        file.perms = Perms::parse("rw-p").unwrap();
        m.apply(Event::new(20, Source::ProcPoll, Body::map(file)));
        assert_eq!(origins(&m), vec![(0x1000, 0x3000, MapCall::Mmap, 1)]);
    }

    #[test]
    fn the_call_site_is_the_first_frame_outside_the_c_library() {
        let mut m = Model::default();
        let mut libc = file_vma(0x7000, 0x8000, 0);
        libc.name = Some("/usr/lib/x86_64-linux-gnu/libc.so.6".into());
        m.apply(ev(Body::map(libc)));
        let mut prog = file_vma(0x9000, 0xa000, 0);
        prog.name = Some("/usr/bin/prog".into());
        m.apply(ev(Body::map(prog)));
        let mut agent = file_vma(0xb000, 0xc000, 0);
        agent.name = Some("/memfd:libmlv_agent.so (deleted)".into());
        m.apply(ev(Body::map(agent)));
        let named = |m: &mut Model, id: StackId, frames: Vec<u64>, names: &[&str]| {
            m.apply(ev(Body::Stack { id, frames, cut: false }));
            m.apply(ev(Body::StackNames { id, names: names.iter().map(|&n| n.into()).collect() }));
        };
        let call_site = |m: &Model, id: StackId| m.call_site(id).map(|l| l.frame);
        // mmap's wrapper, the allocator's unnamed insides, malloc, then the
        // program: the program's function made the mapping.
        named(&mut m, 1, vec![0x7010, 0x7020, 0x7030, 0x9010, 0x9020], &["mmap", "0x7020", "malloc", "grab", "main"]);
        assert_eq!(call_site(&m, 1), Some(3));
        // The agent's stacks start in the caller.
        named(&mut m, 2, vec![0x9030, 0x9020], &["map_region", "main"]);
        assert_eq!(call_site(&m, 2), Some(0));
        // Only the loader and the C library: no site in the program.
        named(&mut m, 3, vec![0x7010, 0x7040], &["mmap", "0x7040"]);
        assert_eq!(call_site(&m, 3), None);
        // Names not known yet.
        m.apply(ev(Body::Stack { id: 4, frames: vec![0x9030], cut: false }));
        assert_eq!(call_site(&m, 4), None);
        // A thread's stack, mapped by the C library's pthread_create, which
        // the program called through memlive's agent.
        let frames = vec![0x7010, 0x7050, 0xb010, 0x9040];
        named(&mut m, 5, frames, &["mmap", "0x7050", "pthread_create", "start_workers"]);
        assert_eq!(call_site(&m, 5), Some(3));
        // The program's own wrapper that maps for its callers, which the
        // site rule names.
        named(&mut m, 6, vec![0x7010, 0x9050, 0x9060], &["mmap", "xmap", "load_tiles"]);
        assert_eq!(call_site(&m, 6), Some(1));
        m.set_site_rule(crate::site::SiteRule::skipping(["xmap"]));
        assert_eq!(call_site(&m, 6), Some(2));
        // A helper of the program inlined where the wrapper was called: the
        // helper made the mapping.
        m.set_site_rule(crate::site::SiteRule::builtin());
        m.apply(ev(Body::Stack { id: 7, frames: vec![0x7010, 0x9070], cut: false }));
        let line =
            |function: &str, line| crate::SourceLine { function: function.into(), file: Some("tiles.c".into()), line };
        let inlined = crate::FrameName::new(vec![line("map_region", 12), line("load_tiles", 40)]).unwrap();
        m.apply(ev(Body::StackNames { id: 7, names: vec!["mmap".into(), inlined] }));
        let site = m.call_site(7).unwrap();
        assert_eq!((&**site.function, site.line, site.inlined, site.frame), ("map_region", 12, true, 1));
    }

    /// A block that no program can have is told once, however many there are,
    /// and its free is no wrong one. The model that a recording keeps holds
    /// none.
    #[test]
    fn blocks_that_no_program_can_have_are_told_and_left_out() {
        let mut m = Model::default();
        let ev = |ts_ns, src, body| Event { ts_ns, tid: 7, src, body };
        m.apply(ev(1, Source::Agent, Body::HeapTraced { from_start: true }));
        m.apply(ev(2, Source::Agent, Body::Alloc { addr: 0x20_0000, size: 100_000, stack: NO_STACK }));
        let wild = u64::MAX - 0xfff;
        for i in 0..3 {
            let ts = 10 * (i + 1);
            m.apply(ev(ts, Source::Agent, Body::Alloc { addr: wild, size: 77 + i, stack: NO_STACK }));
            m.apply(ev(ts + 1, Source::Agent, Body::Free { addr: wild, size: None, stack: NO_STACK }));
        }
        let grown = Body::Realloc { old: 0x20_0000, new: wild, size: 8, begin_ns: 40, stack: NO_STACK };
        m.apply(ev(41, Source::Agent, grown));
        m.apply(ev(50, Source::Ebpf, Body::PoolAlloc { pool: "p".into(), addr: 8, size: u64::MAX, stack: NO_STACK }));
        let told: Vec<_> = m.ledger().notes().iter().map(|n| (n.kind.source(), &*n.text, n.count)).collect();
        assert_eq!(told, [("the agent", IMPOSSIBLE_BLOCK, 4), ("eBPF", IMPOSSIBLE_POOL_BLOCK, 1)]);
        let heap = m.heap();
        assert_eq!((heap.len(), heap.total().frees, heap.error_count(), heap.checks_frees()), (0, 1, 0, false));
        m.check().unwrap();
    }

    /// A model read from outside must hold together: what applying events
    /// made does; mappings that overlap, mapped bytes that are not theirs,
    /// a thread kept under another id, or a removal newer than the newest
    /// noted, do not.
    #[test]
    fn a_model_read_from_outside_must_hold_together() {
        let mut m = Model::default();
        m.apply(at(1, Body::map(anon(0x1000, 0x5000, "rw-p"))));
        m.apply(at(2, Body::map(anon(0x8000, 0x9000, "r--p"))));
        m.apply(at(3, Body::unmap(0x2000, 0x1000)));
        m.apply(at(4, Body::ThreadStart { tid: 7, name: "worker".into() }));
        m.check().unwrap();
        let broken = |change: &dyn Fn(&mut Model)| {
            let mut b = m.clone();
            change(&mut b);
            b.check().unwrap_err()
        };
        assert!(broken(&|b| b.mapped_bytes += 1).contains("are counted"));
        let overlap = |b: &mut Model| {
            let v = anon(0x4000, 0x8800, "rw-p");
            b.mapped_bytes += v.len();
            b.vmas.insert(v.start, v);
        };
        assert!(broken(&overlap).contains("overlaps another"));
        let moved = |b: &mut Model| {
            let t = b.threads.remove(&7).unwrap();
            b.threads.insert(8, t);
        };
        assert!(broken(&moved).contains("thread 7 is kept as thread 8"));
        assert!(broken(&|b| b.newest_removal_ns = 0).contains("newer than the newest noted"));
    }
}
