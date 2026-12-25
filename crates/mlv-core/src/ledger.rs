//! What collection lost, which collectors failed, and what they said.
//!
//! Every loss, every collector's failure and every warning is an event
//! with its source and its time ([`Body::Lost`], [`Body::Fault`],
//! [`Body::Warning`], and [`Body::Collection`] for the collection method in
//! force). The model applies them to its [`Ledger`], which keyframes carry,
//! so that a replay shows at every moment what the live session showed then.
//! Events that a damaged recording lacks are a [`Gap`], an event too
//! ([`Body::Gap`]).
//!
//! The ledger also says which layer of the model each loss made wrong, and
//! when that layer healed: the address space and the threads at a comparison
//! with /proc begun after their last loss, the heap at a complete heap walk
//! after its last loss. A layer whose only collector failed stays marked until
//! the end.
//!
//! [`Body::Lost`]: crate::Body::Lost
//! [`Body::Fault`]: crate::Body::Fault
//! [`Body::Warning`]: crate::Body::Warning
//! [`Body::Collection`]: crate::Body::Collection
//! [`Body::Gap`]: crate::Body::Gap

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::event::{Body, Event, Source};
use crate::stored;

/// The parts of the model a loss can make wrong, or a failure stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Layer {
    /// The mappings of the address space.
    Mappings,
    /// The threads.
    Threads,
    /// The allocator layer: blocks, frees and pools.
    Heap,
    /// Which pages are in RAM (residency).
    Pages,
    /// Access heat.
    Access,
    /// Copy-on-write sharing.
    Sharing,
    /// The names of the code on call stacks.
    Names,
    /// Memory contents captured at marks.
    Contents,
}

impl Layer {
    pub const ALL: [Layer; 8] = [
        Layer::Mappings,
        Layer::Threads,
        Layer::Heap,
        Layer::Pages,
        Layer::Access,
        Layer::Sharing,
        Layer::Names,
        Layer::Contents,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Layer::Mappings => "mappings",
            Layer::Threads => "threads",
            Layer::Heap => "heap",
            Layer::Pages => "pages",
            Layer::Access => "access",
            Layer::Sharing => "sharing",
            Layer::Names => "names",
            Layer::Contents => "contents",
        }
    }

    fn bit(self) -> u16 {
        1 << self as u16
    }
}

/// A set of layers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Layers(u16);

impl Layers {
    pub const NONE: Layers = Layers(0);

    pub fn of(layers: &[Layer]) -> Layers {
        Layers(layers.iter().fold(0, |bits, l| bits | l.bit()))
    }

    pub fn with(self, layer: Layer) -> Layers {
        Layers(self.0 | layer.bit())
    }

    pub fn contains(self, layer: Layer) -> bool {
        self.0 & layer.bit() != 0
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn iter(self) -> impl Iterator<Item = Layer> {
        Layer::ALL.into_iter().filter(move |l| self.contains(*l))
    }
}

/// What collects: where a message or a failure comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Collector {
    /// memlive setting collection up: what it could not start, and why.
    Setup,
    /// Polling /proc: mappings, threads, memory counters, the exit.
    Poller,
    /// The page scanner: which pages are in RAM.
    Pages,
    /// Access heat.
    Access,
    /// Copy-on-write sharing.
    Sharing,
    /// The eBPF programs and their reader.
    Ebpf,
    /// The preload agent and its reader.
    Agent,
    /// The names of the code on call stacks.
    Symbols,
    /// The heap walker.
    Walker,
    /// Copies of memory contents at marks.
    Capture,
    /// The sequencer, which puts events in order.
    Sequencer,
    /// The recorder.
    Recorder,
    /// The interface.
    Interface,
}

impl Collector {
    pub const ALL: [Collector; 13] = [
        Collector::Setup,
        Collector::Poller,
        Collector::Pages,
        Collector::Access,
        Collector::Sharing,
        Collector::Ebpf,
        Collector::Agent,
        Collector::Symbols,
        Collector::Walker,
        Collector::Capture,
        Collector::Sequencer,
        Collector::Recorder,
        Collector::Interface,
    ];

    /// Its name in one word, as `MEMLIVE_PANIC` takes it.
    pub fn name(self) -> &'static str {
        match self {
            Collector::Setup => "setup",
            Collector::Poller => "poller",
            Collector::Pages => "pages",
            Collector::Access => "access",
            Collector::Sharing => "sharing",
            Collector::Ebpf => "ebpf",
            Collector::Agent => "agent",
            Collector::Symbols => "symbols",
            Collector::Walker => "walker",
            Collector::Capture => "capture",
            Collector::Sequencer => "sequencer",
            Collector::Recorder => "recorder",
            Collector::Interface => "interface",
        }
    }

    /// What it is, in a few words.
    pub fn describe(self) -> &'static str {
        match self {
            Collector::Setup => "setting up",
            Collector::Poller => "reading /proc",
            Collector::Pages => "the page scanner",
            Collector::Access => "the access scanner",
            Collector::Sharing => "the sharing scanner",
            Collector::Ebpf => "eBPF",
            Collector::Agent => "the agent",
            Collector::Symbols => "the symbol reader",
            Collector::Walker => "the heap walker",
            Collector::Capture => "saving contents",
            Collector::Sequencer => "the sequencer",
            Collector::Recorder => "the recorder",
            Collector::Interface => "the interface",
        }
    }

    /// The source its events carry.
    pub fn source(self) -> Source {
        match self {
            Collector::Poller => Source::ProcPoll,
            Collector::Pages | Collector::Access | Collector::Sharing => Source::PageScan,
            Collector::Ebpf => Source::Ebpf,
            Collector::Agent => Source::Agent,
            Collector::Walker | Collector::Capture => Source::Walker,
            Collector::Sequencer => Source::Reconcile,
            Collector::Setup | Collector::Symbols | Collector::Recorder | Collector::Interface => Source::Launcher,
        }
    }

    /// The collector named `name` (see [`Collector::name`]).
    pub fn named(name: &str) -> Option<Collector> {
        Collector::ALL.into_iter().find(|c| c.name() == name.trim())
    }
}

/// A kind of loss, each counted on its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Loss {
    /// The eBPF ring buffer was full: records of this layer did not fit.
    EbpfRing(Layer),
    /// An eBPF program lost a call's state between its entry and its return,
    /// or had no room to watch a process that shares the target's memory. A
    /// state is lost when its map is full at the call's entry, or when the
    /// kernel skipped the program's run at the entry or at the return (it
    /// runs no tracepoint program on a processor while another BPF program
    /// or a map lookup by system call holds it); for the heap also when an
    /// exception raised inside an allocation call gave its state up, and the
    /// call returned all the same. Heap calls count once per call
    /// of the program: the calls the allocator makes inside one count with
    /// it, and none counts when a call it tail-called kept its state and
    /// reported the block.
    EbpfState(Layer),
    /// A call in flight when tracing started on the running program: its
    /// return came without the state of its entry. The snapshot or heap
    /// walk taken at the attach may not hold what it did. One that changes
    /// the address space is told all the same, as long as the kernel side can
    /// read the arguments it was entered with.
    EbpfInFlight(Layer),
    /// State mode: the table of live blocks was full.
    EbpfLive,
    /// Calls of threads the eBPF programs had no room to mark (`ENTERED`
    /// full): their losses may be counted as calls in flight at the attach,
    /// or the other way round.
    EbpfUnmarked,
    /// The agent's rings were full under `--on-full drop`: records dropped.
    AgentRing,
    /// Agent records found damaged: a record that did not add up, or a head or
    /// tail no writer leaves, made the reader skip what the ring held, counted
    /// as one record.
    AgentDamaged,
    /// Agent records of a ring two writers wrote (`RING_BROKEN`): a process
    /// forked without the fork handlers wrote into its parent's ring, which is
    /// read no more; its records are counted.
    AgentBroken,
    /// Records of a process the agent's reader did not know.
    AgentUnknown,
    /// Frees dropped because they repeat the same thread's previous free,
    /// with no allocation between, of that thread or of any thread that was
    /// given the block (eBPF only: the agent reports each call once): a
    /// double free in a row, which allocators stop the program for, looks
    /// so, and so does the free of a block whose allocation did not fit in
    /// the eBPF ring.
    RepeatedFree,
    /// Frees that came twice under uprobes, and were taken once: glibc's
    /// `free` starts over in each thread's first free of a small block, once it
    /// has set up the thread's cache. Expected, so it is no message and no
    /// loss; counted, because an older glibc does not do so, and a double free
    /// there would look the same.
    FirstFreeTwice,
    /// Children of the target not followed.
    ChildNotFollowed,
    /// Records of a process the agent's records named as the program's
    /// child, which the kernel did not confirm as one: the reader does not
    /// follow it, and drops its records, the one that named it first. Last, so
    /// that the kinds before it keep their numbers in recordings of format 24.
    AgentRefused,
    /// Allocator calls the agent had recorded that memlive never read, and
    /// drops not reported yet, when the agent stopped by itself, memlive's
    /// heartbeat having stood still for 5 s: its rings went back to the system,
    /// and allocations are no longer traced.
    AgentStopped,
    /// The program's allocator entry points (GOT slots) sealed read-only
    /// with `mseal`, which the agent loaded into it could not take: calls
    /// through them are not traced. Counted as they appear.
    AgentSealed,
    /// Records of threads' details did not fit in the eBPF ring buffer: a
    /// new name, a stack pointer, the stack a clone gave a thread. The
    /// next comparison with /proc or the next record corrects them, and
    /// the threads heal at a comparison (see [`Ledger::synced`]), which
    /// they do not after a thread's start, end or exec lost
    /// (`EbpfRing(Layer::Threads)`). Appended, so that the kinds before
    /// it keep their numbers in recordings of format 24.
    EbpfThreadDetails,
}

impl Loss {
    /// The layer of the model it makes wrong, if any.
    pub fn layer(self) -> Option<Layer> {
        match self {
            Loss::EbpfRing(l) | Loss::EbpfState(l) | Loss::EbpfInFlight(l) => Some(l),
            Loss::EbpfThreadDetails => Some(Layer::Threads),
            Loss::EbpfLive
            | Loss::AgentRing
            | Loss::AgentDamaged
            | Loss::AgentBroken
            | Loss::AgentStopped
            | Loss::AgentSealed => Some(Layer::Heap),
            Loss::EbpfUnmarked
            | Loss::AgentUnknown
            | Loss::AgentRefused
            | Loss::RepeatedFree
            | Loss::FirstFreeTwice
            | Loss::ChildNotFollowed => None,
        }
    }

    /// What its count counts, in the plural.
    pub fn unit(self) -> &'static str {
        match self {
            Loss::EbpfRing(_)
            | Loss::EbpfThreadDetails
            | Loss::AgentRing
            | Loss::AgentDamaged
            | Loss::AgentBroken
            | Loss::AgentUnknown
            | Loss::AgentRefused
            | Loss::AgentStopped => "records",
            Loss::AgentSealed => "slots",
            Loss::EbpfState(_) | Loss::EbpfInFlight(_) | Loss::EbpfUnmarked => "calls",
            Loss::EbpfLive => "blocks",
            Loss::RepeatedFree | Loss::FirstFreeTwice => "frees",
            Loss::ChildNotFollowed => "children",
        }
    }

    /// What happened to `n` of them: "1 child process was not followed, …".
    pub fn told(self, n: u64) -> String {
        let text = self.describe();
        if n != 1 {
            return format!("{n} {text}");
        }
        // Only the first noun, which says what was lost, and its verb.
        let noun = ["records", "calls", "blocks", "frees", "processes", "functions"]
            .into_iter()
            .filter_map(|noun| Some((text.find(noun)?, noun)))
            .min()
            .map_or("", |(_, noun)| noun);
        let one = noun.strip_suffix("es").filter(|_| noun == "processes").or(noun.strip_suffix('s')).unwrap_or(noun);
        let text = text.replacen(noun, one, 1);
        match text.contains(" were ") {
            true => format!("1 {}", text.replacen(" were ", " was ", 1)),
            false => format!("1 {}", text.replacen(" are ", " is ", 1)),
        }
    }

    /// What happened, in a sentence that begins after its count.
    pub fn describe(self) -> String {
        let calls = |l: Layer| match l {
            Layer::Mappings => "mapping calls",
            Layer::Heap => "allocator calls",
            Layer::Threads => "thread calls",
            _ => "calls",
        };
        match self {
            Loss::EbpfRing(Layer::Mappings) => "records about mappings did not fit in the eBPF ring buffer".into(),
            Loss::EbpfRing(Layer::Heap) => "records about the heap did not fit in the eBPF ring buffer".into(),
            Loss::EbpfRing(Layer::Threads) => "records about threads did not fit in the eBPF ring buffer".into(),
            Loss::EbpfRing(l) => format!("records about {} did not fit in the eBPF ring buffer", l.name()),
            Loss::EbpfThreadDetails => {
                "records about thread names or stacks did not fit in the eBPF ring buffer (the next comparison with \
                 /proc corrects this)"
                    .into()
            }
            Loss::EbpfState(l) => {
                format!(
                    "{} got lost, because the eBPF state map was full or the kernel did not run the eBPF program",
                    calls(l)
                )
            }
            Loss::EbpfInFlight(l) => {
                format!("{} had already started when tracing began, so memlive only saw the end", calls(l))
            }
            Loss::EbpfLive => "blocks were not stored, because the eBPF table of live blocks was full".into(),
            Loss::EbpfUnmarked => {
                "calls came from threads that the eBPF programs had no room for, so memlive cannot tell lost calls \
                 from calls that had already started"
                    .into()
            }
            Loss::AgentRing => {
                "allocator calls were dropped, because the agent's ring buffer was full (--on-full drop, or memlive \
                 did not read it for over a second)"
                    .into()
            }
            Loss::AgentDamaged => {
                "agent records were damaged, because the program wrote over the agent's ring buffers".into()
            }
            Loss::AgentBroken => {
                "agent records were dropped, because a forked process wrote into the ring buffers of its parent (its \
                 fork did not run the fork handlers)"
                    .into()
            }
            Loss::AgentUnknown => "agent records came from a process that memlive does not know".into(),
            Loss::AgentRefused => {
                "agent records came from processes that memlive does not follow, because the kernel did not confirm \
                 that they are children of the program"
                    .into()
            }
            Loss::RepeatedFree => {
                "frees were dropped, because the same thread had just freed the same address (a real double free, or \
                 the allocation in between got lost)"
                    .into()
            }
            Loss::FirstFreeTwice => {
                "frees came twice, because glibc's free calls itself once in each thread, to set up the thread's \
                 cache (a real double free would look the same)"
                    .into()
            }
            Loss::ChildNotFollowed => {
                "child processes were not followed, for one of these reasons: there was no room, a child ended before \
                 memlive could look at it, or memlive may not look at it"
                    .into()
            }
            Loss::AgentStopped => {
                "allocator calls were never read: the agent stopped, because memlive had not read anything for 5 s, \
                 and allocations are no longer traced"
                    .into()
            }
            Loss::AgentSealed => {
                "allocator functions are sealed (mseal), so the agent cannot trace the calls through them".into()
            }
        }
    }

    /// Whether something is missing for it. A free that came twice, as every
    /// session traced with uprobes has, was taken once.
    pub fn is_missing(self) -> bool {
        self != Loss::FirstFreeTwice
    }

    /// Whether its first loss is a message. A free that came twice tells nothing
    /// new. The agent's stop and its sealed slots come with a warning of the
    /// agent's that says more.
    pub fn noted(self) -> bool {
        !matches!(self, Loss::FirstFreeTwice | Loss::AgentStopped | Loss::AgentSealed)
    }
}

/// `n` of `unit`, a unit of [`Loss::unit`]: in the singular for one.
fn counted(n: u64, unit: &str) -> String {
    match (n, unit) {
        (1, "children") => "1 child".into(),
        (1, unit) => format!("1 {}", unit.strip_suffix('s').unwrap_or(unit)),
        (n, unit) => format!("{n} {unit}"),
    }
}

/// How much of one kind was lost, and when.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tally {
    pub count: u64,
    /// The events that reported it.
    pub reports: u64,
    pub first_ns: u64,
    pub last_ns: u64,
}

/// How a layer healed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Heal {
    /// A comparison with /proc made the model agree with it.
    Synced,
    /// A complete heap walk corrected every block.
    Walked,
}

/// The state of one layer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerState {
    /// Degraded since this time: its first loss since it was last whole.
    pub degraded_since: Option<u64>,
    /// Lost since then, in the units of the kinds that made it wrong.
    pub lost: u64,
    /// The time of its latest loss.
    pub last_loss_ns: u64,
    /// When it last healed, and how.
    pub healed: Option<(u64, Heal)>,
    /// The failure of the collector that fed it: when, and which.
    pub stopped: Option<(u64, Collector)>,
}

impl LayerState {
    /// Whether it may be wrong now: degraded, or stopped.
    pub fn is_marked(&self) -> bool {
        self.degraded_since.is_some() || self.stopped.is_some()
    }
}

/// Events a recording lacks, because it is damaged: those after `from_ns`
/// and up to `until_ns`.
///
/// The model that the events after them are applied to does not know what they
/// did: a block freed among them looks live, memory mapped among them is not
/// there. A snapshot made with them, the next one the recording holds, is
/// right again.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gap {
    /// The last moment known before them.
    pub from_ns: u64,
    /// The first moment known after them.
    pub until_ns: u64,
    /// How many they are, as the numbers of the events around them say; 0 if
    /// it was snapshots that were lost, in a recording of nothing else.
    pub events: u64,
    /// The moment of the snapshot that set the model right.
    pub right_ns: Option<u64>,
}

impl Gap {
    /// The event that stands for those missing.
    pub fn event(&self) -> Event {
        let body = Body::Gap { until_ns: self.until_ns, events: self.events };
        Event::new(self.from_ns, Collector::Recorder.source(), body)
    }

    /// `events` of a gap, in words: "1 event", "4096 events", or "snapshots"
    /// for 0.
    pub fn count_of(events: u64) -> String {
        if events == 0 { "snapshots".into() } else { counted(events, "events") }
    }

    /// What is missing, and what that makes of the model.
    pub fn describe(&self) -> String {
        let what = Gap::count_of(self.events);
        let span = self.until_ns.saturating_sub(self.from_ns) as f64 / 1e9;
        let are = if self.events == 1 { "is" } else { "are" };
        let missing = format!("{what} {are} missing in the next {span:.3} s, because the recording is damaged here");
        match self.events {
            0 => missing,
            _ => {
                format!(
                    "{missing}. Until the next snapshot, memlive does not know what happened in them, so \
                         freed blocks can still look live"
                )
            }
        }
    }
}

/// What a message is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NoteKind {
    Warning(Collector),
    Fault(Collector),
    /// The first loss of a kind.
    Loss(Loss),
    /// The collection method changed.
    Collection,
    /// Events are missing from the recording.
    Gap,
}

impl NoteKind {
    /// Where it comes from, in a few words.
    pub fn source(self) -> &'static str {
        match self {
            NoteKind::Warning(c) | NoteKind::Fault(c) => c.describe(),
            NoteKind::Loss(
                Loss::AgentRing
                | Loss::AgentDamaged
                | Loss::AgentBroken
                | Loss::AgentUnknown
                | Loss::AgentRefused
                | Loss::AgentStopped
                | Loss::AgentSealed,
            ) => "the agent",
            NoteKind::Loss(Loss::ChildNotFollowed) => "the interface",
            NoteKind::Loss(_) => "eBPF",
            NoteKind::Collection => "memlive",
            NoteKind::Gap => "the recording",
        }
    }
}

/// Begins a message that the allocations of the program are not traced, with the
/// reason after a colon, or ends one, with the reason before it (see
/// [`Ledger::why_untraced`]).
pub const UNTRACED: &str = "allocations are not traced";

/// Begins the tracer's message that it leaves out what C++'s `new` allocates (see
/// [`Omitted::FromNew`](crate::heap::Omitted::FromNew)).
pub const WITHOUT_NEW: &str = "memlive does not trace the memory that the program allocates with `new`";

/// The poller's message that a program had child processes which it never
/// saw: they came and went between two of its looks at /proc.
pub const UNSEEN_CHILDREN: &str = "the program started other processes, which ended before memlive saw them";

/// The same where the kernel lists no child processes at all: it was built without
/// CONFIG_PROC_CHILDREN.
pub const UNLISTED_CHILDREN: &str =
    "the program started other processes. memlive cannot say which, because this kernel does not list them";

/// Part of the poller's message that a program ended with another name than
/// the poller last saw: executing a program gives the process its name.
pub const UNSEEN_EXEC: &str = "it had probably executed another program";

/// Part of the agent's message that the program had stored pointers to malloc and
/// the like itself.
pub const STORED_POINTERS: &str = "The agent does not see calls made through such pointers";

/// A message, kept once however often it came.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Note {
    pub kind: NoteKind,
    pub text: Arc<str>,
    pub first_ns: u64,
    pub last_ns: u64,
    /// How many times it came.
    pub count: u64,
}

/// The most distinct messages a ledger keeps; those beyond are counted.
pub const MAX_NOTES: usize = 256;

/// The most gaps a ledger keeps: those beyond count with the last.
pub const MAX_GAPS: usize = 256;

/// Losses, failures and messages so far (see the module's documentation).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ledger {
    /// Each kind of loss seen, in the order of its first loss.
    losses: Vec<(Loss, Tally)>,
    /// Each layer that lost something or was stopped, in the order of the
    /// first time.
    layers: Vec<(Layer, LayerState)>,
    /// Distinct messages, oldest first.
    notes: Vec<Note>,
    /// Messages beyond [`MAX_NOTES`], counted but not kept, and the time of
    /// the latest.
    more: u64,
    more_last_ns: u64,
    /// The collection method in force, and since when.
    method: Option<(u64, Arc<str>)>,
    /// Where events are missing, oldest first.
    #[serde(deserialize_with = "stored::since::<33, _, _>")]
    gaps: Vec<Gap>,
}

impl Ledger {
    /// `count` of `loss` at `ts_ns`.
    pub fn lost(&mut self, ts_ns: u64, loss: Loss, count: u64) {
        if count == 0 {
            return;
        }
        match self.losses.iter_mut().find(|(l, _)| *l == loss) {
            // Saturating: the agent's counts come from memory the program
            // can write over, and must not wrap.
            Some((_, t)) => {
                t.count = t.count.saturating_add(count);
                t.reports = t.reports.saturating_add(1);
                t.first_ns = t.first_ns.min(ts_ns);
                t.last_ns = t.last_ns.max(ts_ns);
            }
            None => {
                self.losses.push((loss, Tally { count, reports: 1, first_ns: ts_ns, last_ns: ts_ns }));
                if loss.noted() {
                    self.note(ts_ns, NoteKind::Loss(loss), loss.describe().into());
                }
            }
        }
        if let Some(layer) = loss.layer() {
            let st = self.layer_mut(layer);
            if st.degraded_since.is_none() {
                st.degraded_since = Some(ts_ns);
                st.lost = 0;
            }
            st.lost = st.lost.saturating_add(count);
            st.last_loss_ns = st.last_loss_ns.max(ts_ns);
        }
    }

    /// A collector's message.
    pub fn warning(&mut self, ts_ns: u64, from: Collector, text: Arc<str>) {
        self.note(ts_ns, NoteKind::Warning(from), text);
    }

    /// A collector failed; `stops` are the layers only it fed.
    pub fn fault(&mut self, ts_ns: u64, from: Collector, stops: Layers, text: Arc<str>) {
        self.note(ts_ns, NoteKind::Fault(from), text);
        for layer in stops.iter() {
            let st = self.layer_mut(layer);
            if st.stopped.is_none() {
                st.stopped = Some((ts_ns, from));
            }
        }
    }

    /// The ledger of a child followed from its fork, which starts from a
    /// copy of its parent's model. The layers that copy holds, the mappings and
    /// the heap, stay as wrong as they were, with the kinds of loss that made
    /// them so. Of the parent's collectors, only the eBPF and agent readers are
    /// the child's too: their failures stay, with the layers they stopped.
    /// Nothing else of the parent's collectors does: no other message or
    /// failure, and no collection method, so that the child's first one is no
    /// change.
    pub fn inherit(&self) -> Ledger {
        let shared = |c: Collector| matches!(c, Collector::Ebpf | Collector::Agent);
        let copied = |layer: Layer| matches!(layer, Layer::Mappings | Layer::Heap);
        let wrong = |layer: Layer| self.layer(layer).is_some_and(|st| st.degraded_since.is_some());
        let layers = self.layers.iter().filter_map(|&(layer, st)| {
            let stopped = st.stopped.filter(|&(_, by)| shared(by));
            let st = if copied(layer) && wrong(layer) {
                LayerState { stopped, healed: None, ..st }
            } else {
                LayerState { stopped, ..LayerState::default() }
            };
            st.is_marked().then_some((layer, st))
        });
        Ledger {
            losses: self
                .losses
                .iter()
                .filter(|(loss, _)| loss.layer().is_some_and(|l| copied(l) && wrong(l)))
                .copied()
                .collect(),
            layers: layers.collect(),
            notes: self.notes.iter().filter(|n| matches!(n.kind, NoteKind::Fault(c) if shared(c))).cloned().collect(),
            ..Ledger::default()
        }
    }

    /// Changes are collected by `method` from `ts_ns` on. Only a change is
    /// a message: the first method is the session's.
    pub fn collection(&mut self, ts_ns: u64, method: Arc<str>) {
        if self.method.as_ref().is_some_and(|(_, m)| *m == method) {
            return;
        }
        if self.method.is_some() {
            self.note(ts_ns, NoteKind::Collection, format!("data now comes from: {method}").into());
        }
        self.method = Some((ts_ns, method));
    }

    /// A comparison with /proc begun at `started_ns` made the model agree with
    /// it, at `ts_ns`: the mappings heal if their last loss came before the
    /// comparison began, and so do the threads, unless a record of a thread's
    /// start or end, or of an exec, did not fit the eBPF ring since they
    /// degraded. The poller lists threads in the same pass as the mappings, but
    /// tells only what changed since its own last list: a thread that started
    /// and ended between two, whose end was such a record, stays in the model,
    /// and no comparison finds it. A record of a thread's details lost
    /// ([`Loss::EbpfThreadDetails`]) does not keep them degraded: the
    /// comparison corrects a name, and the next record a stack pointer.
    pub fn synced(&mut self, ts_ns: u64, started_ns: u64) {
        self.heal(Layer::Mappings, started_ns, ts_ns, Heal::Synced);
        let since = self.layer(Layer::Threads).and_then(|st| st.degraded_since);
        let unseen_end = since.is_some_and(|since| {
            self.losses.iter().any(|(loss, t)| *loss == Loss::EbpfRing(Layer::Threads) && t.last_ns >= since)
        });
        if !unseen_end {
            self.heal(Layer::Threads, started_ns, ts_ns, Heal::Synced);
        }
    }

    /// A complete heap walk of the moment `ts_ns` corrected every block: the
    /// heap heals if its last loss came before.
    pub fn walked(&mut self, ts_ns: u64) {
        self.heal(Layer::Heap, ts_ns, ts_ns, Heal::Walked);
    }

    /// Events are missing: see [`Gap`].
    pub fn missing(&mut self, gap: Gap) {
        let notes = self.notes.len();
        self.note(gap.from_ns, NoteKind::Gap, gap.describe().into());
        // A snapshot made after the gap is told of it last, but its messages
        // are in the order of their times.
        if self.notes.len() > notes
            && let Some(note) = self.notes.pop()
        {
            let at = self.notes.partition_point(|n| n.first_ns <= note.first_ns);
            self.notes.insert(at, note);
        }
        let full = self.gaps.len() >= MAX_GAPS;
        match self.gaps.last_mut().filter(|_| full) {
            Some(last) => {
                last.until_ns = last.until_ns.max(gap.until_ns);
                last.events = last.events.saturating_add(gap.events);
                last.right_ns = gap.right_ns;
            }
            None => self.gaps.push(gap),
        }
    }

    /// Where events are missing, oldest first.
    pub fn gaps(&self) -> &[Gap] {
        &self.gaps
    }

    /// The latest gap, if the model still does not know what the events
    /// missing there did: no snapshot made with them came since.
    pub fn in_gap(&self) -> Option<&Gap> {
        self.gaps.last().filter(|g| g.right_ns.is_none())
    }

    fn heal(&mut self, layer: Layer, from_ns: u64, ts_ns: u64, how: Heal) {
        if let Some((_, st)) = self.layers.iter_mut().find(|(l, _)| *l == layer)
            && st.degraded_since.is_some()
            && from_ns > st.last_loss_ns
        {
            st.degraded_since = None;
            st.lost = 0;
            st.healed = Some((ts_ns, how));
        }
    }

    fn layer_mut(&mut self, layer: Layer) -> &mut LayerState {
        let i = match self.layers.iter().position(|(l, _)| *l == layer) {
            Some(i) => i,
            None => {
                self.layers.push((layer, LayerState::default()));
                self.layers.len() - 1
            }
        };
        &mut self.layers[i].1
    }

    fn note(&mut self, ts_ns: u64, kind: NoteKind, text: Arc<str>) {
        if let Some(n) = self.notes.iter_mut().find(|n| n.kind == kind && n.text == text) {
            n.count += 1;
            n.first_ns = n.first_ns.min(ts_ns);
            n.last_ns = n.last_ns.max(ts_ns);
            return;
        }
        if self.notes.len() >= MAX_NOTES {
            self.more += 1;
            self.more_last_ns = self.more_last_ns.max(ts_ns);
            return;
        }
        self.notes.push(Note { kind, text, first_ns: ts_ns, last_ns: ts_ns, count: 1 });
    }

    /// Whether a ledger read from outside (a keyframe) holds what its
    /// methods keep: each kind of loss and each layer once, and at most
    /// [`MAX_NOTES`] messages. Each loss, warning and failure looks through
    /// those lists.
    pub fn check(&self) -> Result<(), String> {
        let mut seen = std::collections::HashSet::new();
        if let Some((loss, _)) = self.losses.iter().find(|(loss, _)| !seen.insert(*loss)) {
            return Err(format!("the ledger counts the loss {loss:?} twice"));
        }
        let mut seen = std::collections::HashSet::new();
        if let Some((layer, _)) = self.layers.iter().find(|(layer, _)| !seen.insert(*layer)) {
            return Err(format!("the ledger holds the layer {layer:?} twice"));
        }
        if self.notes.len() > MAX_NOTES {
            return Err(format!("the ledger keeps {} messages, more than {MAX_NOTES}", self.notes.len()));
        }
        if self.gaps.len() > MAX_GAPS {
            return Err(format!("the ledger keeps {} gaps, more than {MAX_GAPS}", self.gaps.len()));
        }
        Ok(())
    }

    /// Each kind of loss seen, in the order of its first loss.
    pub fn losses(&self) -> &[(Loss, Tally)] {
        &self.losses
    }

    /// Those of them for which something is missing, in words.
    pub fn told(&self) -> impl Iterator<Item = String> + '_ {
        self.losses.iter().filter(|(l, _)| l.is_missing()).map(|(l, t)| l.told(t.count))
    }

    /// How much of `loss` was lost.
    pub fn count(&self, loss: Loss) -> u64 {
        self.losses.iter().find(|(l, _)| *l == loss).map_or(0, |(_, t)| t.count)
    }

    /// Losses that made a layer of the model wrong, in their units.
    pub fn layer_losses(&self) -> u64 {
        self.losses.iter().filter(|(l, _)| l.layer().is_some()).fold(0, |n, (_, t)| n.saturating_add(t.count))
    }

    /// Each layer that lost something or was stopped.
    pub fn layers(&self) -> impl Iterator<Item = (Layer, &LayerState)> {
        self.layers.iter().map(|(l, st)| (*l, st))
    }

    pub fn layer(&self, layer: Layer) -> Option<&LayerState> {
        self.layers.iter().find(|(l, _)| *l == layer).map(|(_, st)| st)
    }

    /// The layers that may be wrong now: degraded, or stopped.
    pub fn marked(&self) -> impl Iterator<Item = (Layer, &LayerState)> {
        self.layers().filter(|(_, st)| st.is_marked())
    }

    /// What `layer` lost since it was degraded, in the units of the kinds
    /// of loss that degraded it: "1204 records", or "7 records and 3
    /// blocks", which are not added up. Only the units ("records and blocks")
    /// when a kind of several lost some before the layer last healed, since the
    /// ledger counts each kind from its first.
    pub fn lost_since(&self, layer: Layer) -> String {
        let Some(st) = self.layer(layer) else { return String::new() };
        let since = st.degraded_since.unwrap_or(0);
        let kinds: Vec<&(Loss, Tally)> =
            self.losses.iter().filter(|(loss, t)| loss.layer() == Some(layer) && t.last_ns >= since).collect();
        let mut units: Vec<(&str, u64)> = Vec::new();
        for (loss, t) in &kinds {
            match units.iter_mut().find(|(unit, _)| *unit == loss.unit()) {
                Some((_, n)) => *n = n.saturating_add(t.count),
                None => units.push((loss.unit(), t.count)),
            }
        }
        let parts: Vec<String> = match &units[..] {
            [] => return st.lost.to_string(),
            [(unit, _)] => return counted(st.lost, unit),
            _ if kinds.iter().all(|(_, t)| t.first_ns >= since) => {
                units.iter().map(|(unit, n)| counted(*n, unit)).collect()
            }
            _ => units.iter().map(|(unit, _)| unit.to_string()).collect(),
        };
        let (last, rest) = parts.split_last().expect("two units or more");
        format!("{} and {last}", rest.join(", "))
    }

    /// Distinct messages, oldest first.
    pub fn notes(&self) -> &[Note] {
        &self.notes
    }

    /// The latest warning of `from` that holds `part`.
    pub fn warned(&self, from: Collector, part: &str) -> Option<&Note> {
        let of = |n: &&Note| n.kind == NoteKind::Warning(from) && n.text.contains(part);
        self.notes.iter().filter(of).max_by_key(|n| n.last_ns)
    }

    /// Why the allocations of the program are not traced, as the latest message
    /// about that says (see [`UNTRACED`]).
    pub fn why_untraced(&self) -> Option<&str> {
        self.said_untraced().map(|(_, why)| why)
    }

    /// When a message last said that they are not, and why.
    pub fn said_untraced(&self) -> Option<(u64, &str)> {
        fn why(text: &str) -> Option<&str> {
            match text.strip_prefix(UNTRACED) {
                Some(rest) => rest.strip_prefix(": "),
                None => text.strip_suffix(UNTRACED)?.strip_suffix(", so "),
            }
        }
        let said = self.notes.iter().filter_map(|n| Some((n.last_ns, why(&n.text)?)));
        said.max_by_key(|(at, _)| *at)
    }

    /// The collectors that failed, in the order they failed.
    pub fn failed(&self) -> Vec<Collector> {
        let mut out = Vec::new();
        for n in &self.notes {
            if let NoteKind::Fault(c) = n.kind
                && !out.contains(&c)
            {
                out.push(c);
            }
        }
        out
    }

    /// Messages beyond those kept, and the time of the latest.
    pub fn more(&self) -> (u64, u64) {
        (self.more, self.more_last_ns)
    }

    /// Every message so far, repeats and those not kept included.
    pub fn message_count(&self) -> u64 {
        self.notes.iter().map(|n| n.count).sum::<u64>() + self.more
    }

    /// The collection method in force, and since when.
    pub fn method(&self) -> Option<(u64, &str)> {
        self.method.as_ref().map(|(t, m)| (*t, &**m))
    }

    /// Whether the small objects of a Python program are among what was traced (see
    /// [`crate::python::ALL_OBJECTS`]).
    pub fn has_python_objects(&self) -> bool {
        self.method().is_some_and(|(_, method)| method.contains(crate::python::ALL_OBJECTS))
    }

    /// Nothing lost, failed or said.
    pub fn is_empty(&self) -> bool {
        self.losses.is_empty() && self.layers.is_empty() && self.notes.is_empty() && self.more == 0
    }

    /// The losses in a line, for reports ("3 records of the heap did not
    /// fit…; …"), empty without any.
    pub fn summary(&self) -> String {
        self.told().collect::<Vec<_>>().join("; ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_kind_counts_on_its_own_and_only_kinds_with_a_layer_degrade_it() {
        let mut l = Ledger::default();
        l.lost(10, Loss::EbpfRing(Layer::Heap), 3);
        l.lost(20, Loss::EbpfRing(Layer::Heap), 2);
        l.lost(30, Loss::EbpfState(Layer::Mappings), 1);
        l.lost(40, Loss::RepeatedFree, 4);
        l.lost(45, Loss::FirstFreeTwice, 2);
        l.lost(50, Loss::AgentUnknown, 0);
        assert_eq!(l.count(Loss::EbpfRing(Layer::Heap)), 5);
        assert_eq!(l.losses()[0].1, Tally { count: 5, reports: 2, first_ns: 10, last_ns: 20 });
        assert_eq!((l.count(Loss::RepeatedFree), l.count(Loss::AgentUnknown)), (4, 0));
        assert_eq!(l.layer_losses(), 6);
        let marked: Vec<(Layer, u64)> = l.marked().map(|(layer, st)| (layer, st.lost)).collect();
        assert_eq!(marked, [(Layer::Heap, 5), (Layer::Mappings, 1)]);
        // The first loss of each kind is a message, once; a free that glibc
        // made come twice is none, and nothing is missing for it.
        assert_eq!(l.count(Loss::FirstFreeTwice), 2);
        assert!(l.told().count() == 3 && !l.summary().contains("twice"), "{}", l.summary());
        assert_eq!(l.notes().len(), 3);
        assert_eq!(l.message_count(), 3);
    }

    #[test]
    fn the_reason_why_nothing_is_traced_is_found_among_the_messages() {
        let mut l = Ledger::default();
        l.warning(5, Collector::Agent, "allocations are not traced below 64 bytes".into());
        assert_eq!(l.why_untraced(), None);
        l.warning(10, Collector::Setup, "no agent (the program is stopped), so allocations are not traced".into());
        l.warning(20, Collector::Setup, "eBPF is not available".into());
        assert_eq!(l.why_untraced(), Some("no agent (the program is stopped)"));
        l.warning(30, Collector::Ebpf, "allocations are not traced: no tracefs".into());
        assert_eq!(l.why_untraced(), Some("no tracefs"), "the latest");
    }

    #[test]
    fn layers_heal_only_after_their_last_loss() {
        let mut l = Ledger::default();
        l.lost(100, Loss::EbpfState(Layer::Mappings), 1);
        l.lost(100, Loss::EbpfInFlight(Layer::Threads), 1);
        l.lost(100, Loss::AgentRing, 7);
        // A comparison begun before the loss heals nothing.
        l.synced(150, 100);
        assert!(l.layer(Layer::Mappings).unwrap().is_marked());
        l.synced(250, 101);
        let st = *l.layer(Layer::Mappings).unwrap();
        assert_eq!((st.degraded_since, st.lost, st.healed), (None, 0, Some((250, Heal::Synced))));
        assert!(!l.layer(Layer::Threads).unwrap().is_marked());
        // The heap heals at a walk after its last loss only.
        assert!(l.layer(Layer::Heap).unwrap().is_marked());
        l.walked(100);
        assert!(l.layer(Layer::Heap).unwrap().is_marked());
        l.walked(101);
        assert_eq!(l.layer(Layer::Heap).unwrap().healed, Some((101, Heal::Walked)));
        // A loss after healing degrades it again, counting from there.
        l.lost(300, Loss::AgentRing, 2);
        let st = *l.layer(Layer::Heap).unwrap();
        assert_eq!((st.degraded_since, st.lost), (Some(300), 2));
        assert_eq!(l.count(Loss::AgentRing), 9);
    }

    /// A thread's end lost in the eBPF ring is not found by a comparison with
    /// /proc: the poller tells only what changed since its own last list, and a
    /// thread that came and went between two stays in the model. The threads
    /// stay degraded; the mappings heal.
    #[test]
    fn threads_whose_records_did_not_fit_do_not_heal_at_a_sync() {
        let mut l = Ledger::default();
        l.lost(100, Loss::EbpfRing(Layer::Threads), 1);
        l.lost(100, Loss::EbpfRing(Layer::Mappings), 1);
        l.synced(250, 101);
        assert!(l.layer(Layer::Threads).unwrap().is_marked());
        assert!(!l.layer(Layer::Mappings).unwrap().is_marked());
        // Their details lost as well, or alone, change nothing to that.
        l.lost(260, Loss::EbpfThreadDetails, 1);
        l.synced(300, 270);
        assert!(l.layer(Layer::Threads).unwrap().is_marked());
        let mut l = Ledger::default();
        l.lost(100, Loss::EbpfThreadDetails, 4);
        l.synced(250, 101);
        assert!(!l.layer(Layer::Threads).unwrap().is_marked());
    }

    /// What a layer lost is said in the units of the kinds that degraded it,
    /// never added up across units.
    #[test]
    fn what_a_layer_lost_is_said_in_each_unit() {
        let mut l = Ledger::default();
        l.lost(10, Loss::AgentRing, 7);
        l.lost(20, Loss::AgentDamaged, 2);
        assert_eq!(l.lost_since(Layer::Heap), "9 records");
        l.lost(30, Loss::EbpfLive, 3);
        l.lost(31, Loss::AgentSealed, 1);
        assert_eq!(l.lost_since(Layer::Heap), "9 records, 3 blocks and 1 slot");
        // Healed, then degraded again by one kind: its count since.
        l.walked(40);
        l.lost(50, Loss::AgentRing, 4);
        assert_eq!(l.lost_since(Layer::Heap), "4 records");
        // And by a second unit: what each kind lost before it healed is in
        // its count, so only the units are said.
        l.lost(60, Loss::EbpfLive, 5);
        assert_eq!(l.lost_since(Layer::Heap), "records and blocks");
        assert_eq!(l.lost_since(Layer::Threads), "");
    }

    /// The agent's counts come from memory the program can write over: what it
    /// reports stops at the largest count rather than wrapping round to a small
    /// one.
    #[test]
    fn counts_saturate() {
        let mut l = Ledger::default();
        l.lost(1, Loss::AgentRing, u64::MAX);
        l.lost(2, Loss::AgentRing, 5);
        assert_eq!(l.count(Loss::AgentRing), u64::MAX);
        assert_eq!(l.layer(Layer::Heap).map(|st| st.lost), Some(u64::MAX));
        l.lost(3, Loss::EbpfLive, 5);
        assert_eq!(l.layer_losses(), u64::MAX);
    }

    #[test]
    fn a_fault_stops_its_layers_for_good() {
        let mut l = Ledger::default();
        l.fault(5, Collector::Agent, Layers::of(&[Layer::Heap]), "the agent's reader panicked".into());
        l.walked(10);
        let st = *l.layer(Layer::Heap).unwrap();
        assert_eq!(st.stopped, Some((5, Collector::Agent)));
        assert!(st.is_marked());
        assert!(matches!(l.notes(), [Note { kind: NoteKind::Fault(Collector::Agent), .. }]));
    }

    #[test]
    fn messages_collapse_and_are_capped_with_a_count() {
        let mut l = Ledger::default();
        for t in 0..3 {
            l.warning(t, Collector::Poller, "the same".into());
        }
        assert_eq!(l.notes().len(), 1);
        let n = &l.notes()[0];
        assert_eq!((n.count, n.first_ns, n.last_ns), (3, 0, 2));
        for i in 0..MAX_NOTES + 10 {
            l.warning(100 + i as u64, Collector::Walker, format!("message {i}").into());
        }
        assert_eq!(l.notes().len(), MAX_NOTES);
        assert_eq!(l.more(), (11, 100 + MAX_NOTES as u64 + 9));
        assert_eq!(l.message_count(), 3 + MAX_NOTES as u64 + 10);
    }

    #[test]
    fn only_a_change_of_method_is_a_message() {
        let mut l = Ledger::default();
        l.collection(1, "eBPF + malloc + /proc each 1s".into());
        l.collection(2, "eBPF + malloc + /proc each 1s".into());
        assert!(l.notes().is_empty());
        l.collection(3, "/proc, read 10 times per second".into());
        assert_eq!(l.method(), Some((3, "/proc, read 10 times per second")));
        assert_eq!(&*l.notes()[0].text, "data now comes from: /proc, read 10 times per second");
    }

    #[test]
    fn every_collector_is_found_by_its_name() {
        for c in Collector::ALL {
            assert_eq!(Collector::named(c.name()), Some(c));
        }
        assert_eq!(Collector::named("nothing"), None);
    }

    /// A gap leaves the model in doubt until a snapshot sets it right, and is
    /// a message of the recording's. Beyond those kept, gaps count with the
    /// last.
    #[test]
    fn gaps_are_kept_and_told_up_to_a_bound() {
        let gap = |i: u64, right_ns| Gap { from_ns: 10 * i, until_ns: 10 * i + 5, events: i, right_ns };
        let mut l = Ledger::default();
        l.missing(gap(1, Some(16)));
        assert_eq!(l.in_gap(), None);
        l.missing(gap(2, None));
        assert_eq!(l.in_gap(), Some(&gap(2, None)));
        let said: Vec<(&str, &str)> = l.notes().iter().map(|n| (n.kind.source(), &*n.text)).collect();
        assert!(said[0].1.starts_with("1 event is missing in the next 0.000 s, because the recording"), "{said:?}");
        assert!(said[1].0 == "the recording" && said[1].1.starts_with("2 events are missing"), "{said:?}");
        let mut snapshot = Ledger::default();
        snapshot.warning(5, Collector::Poller, "before".into());
        snapshot.warning(100, Collector::Poller, "after".into());
        snapshot.missing(gap(1, Some(100)));
        assert_eq!(snapshot.notes().iter().map(|n| n.first_ns).collect::<Vec<_>>(), [5, 10, 100]);
        for i in 3..1000 {
            l.missing(gap(i, None));
        }
        assert_eq!(l.gaps().len(), MAX_GAPS);
        assert_eq!(l.gaps().iter().map(|g| g.events).sum::<u64>(), (1..1000).sum());
        assert_eq!(l.gaps().last().map(|g| (g.from_ns, g.until_ns)), Some((10 * MAX_GAPS as u64, 9995)));
        l.check().unwrap();
    }

    /// A ledger read from outside must hold together: each kind of loss
    /// and each layer once, and no more messages and gaps than it keeps.
    #[test]
    fn a_ledger_read_from_outside_must_hold_together() {
        let mut l = Ledger::default();
        l.lost(10, Loss::EbpfRing(Layer::Heap), 3);
        l.lost(20, Loss::RepeatedFree, 1);
        l.warning(30, Collector::Poller, "a warning".into());
        l.check().unwrap();
        let mut twice = l.clone();
        twice.losses.push(twice.losses[0]);
        assert!(twice.check().unwrap_err().contains("counts the loss"));
        let mut layers = l.clone();
        layers.layers.push(layers.layers[0]);
        assert!(layers.check().unwrap_err().contains("holds the layer"));
        let mut notes = l.clone();
        let note = notes.notes[0].clone();
        notes.notes.resize(MAX_NOTES + 1, note);
        assert!(notes.check().unwrap_err().contains("messages, more than"));
        let mut gaps = l.clone();
        gaps.gaps = vec![Gap { from_ns: 1, until_ns: 2, events: 3, right_ns: None }; MAX_GAPS + 1];
        assert!(gaps.check().unwrap_err().contains("gaps, more than"));
    }
}
