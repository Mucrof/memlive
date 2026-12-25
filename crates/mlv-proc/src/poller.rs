//! The polling collector: periodic `/proc` snapshots turned into events.
//!
//! Every tick the poller reads the mapping list and the status counters,
//! and the thread list once the program has run since it was last read
//! (see `State::cpu`), diffs them against the previous tick and sends only
//! what changed. `smaps`, which is much more expensive for the kernel to
//! produce because it walks the target's page tables, is read on a slower
//! schedule.
//!
//! Reading `/proc` is not free: for a process with 20 000 mappings the kernel
//! needs about 20 ms just to format `maps`. The poller therefore limits its
//! own duty cycle (see [`MAX_DUTY_CYCLE`]) and polls less often than
//! requested when snapshots are that expensive, telling the user once.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Child;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::SyncSender;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use mlv_core::leaks::ExitScan;
use mlv_core::ledger::{UNLISTED_CHILDREN, UNSEEN_CHILDREN, UNSEEN_EXEC};
use mlv_core::{
    Body, Collector, Counters, Event, ExitInfo, Layer, Layers, Message, PendingCall, Source, Vma, VmaSnapshot, VmaUsage,
};

use crate::clock::monotonic_ns;
use crate::exit::ExitWatch;
use crate::launch::terminate;
use crate::pause::Pause;
use crate::residency::SharedMaps;
use crate::rest::Signs;
use crate::target::{self, AtStart, FileId, MapsRead, Pin};

/// Largest fraction of one CPU core the poller may keep busy. After a tick
/// that took `t`, it sleeps at least `t × (1 / MAX_DUTY_CYCLE − 1)`.
pub const MAX_DUTY_CYCLE: f64 = 0.25;

/// Consecutive throttled ticks before the user is told about it.
const THROTTLE_WARN_AFTER: u32 = 10;

/// Exponential moving average with a smoothing factor of 0.2.
fn smooth(avg: f64, sample: f64) -> f64 {
    if avg == 0.0 { sample } else { avg * 0.8 + sample * 0.2 }
}

/// Tells the system calls in progress that change a process's address space
/// (eBPF sees them, see `mlv_trace::Tracer::pending_calls`).
pub trait PendingCalls: std::fmt::Debug + Send + Sync {
    /// Those of process `pid`. A call this no longer tells has returned, and
    /// the event that tells what it did is on its way.
    fn pending(&self, pid: u32) -> Vec<PendingCall>;
}

/// Tells in which programs the agent is (see
/// `mlv_trace::agent::AgentReader::presence`).
pub trait AgentPresence: std::fmt::Debug + Send + Sync {
    /// How often it has started in a program, in any process. A program that was
    /// executed since this last grew does not have it.
    fn starts(&self) -> u32;
    /// Whether it was in process `pid` as that came to its exit. None if the
    /// agent does not tell. A process that was killed, or that called `_exit`,
    /// did not come to it.
    fn came_to_exit(&self, pid: u32) -> Option<bool>;
}

/// Reads the mappings of process `pid`, and the calls in progress that
/// `pending` tells as reading begins and once it is over.
///
/// Those calls, and the changes that events stamp meanwhile, are all that
/// the mappings read may show or not: a call that returned before was told
/// before, and one entered after has changed nothing yet. So the caller takes
/// the snapshot's `started_ns` before it calls this, and the time of its event
/// after.
pub fn read_maps_and_calls(
    pid: u32,
    pending: Option<&dyn PendingCalls>,
) -> (anyhow::Result<MapsRead>, Vec<PendingCall>) {
    let ask = || pending.map_or_else(Vec::new, |p| p.pending(pid));
    let mut calls = ask();
    let maps = target::read_maps(pid);
    for call in ask() {
        if !calls.contains(&call) {
            calls.push(call);
        }
    }
    (maps, calls)
}

#[derive(Clone, Debug)]
pub struct PollConfig {
    /// How often maps, threads and counters are sampled.
    pub interval: Duration,
    /// How often smaps is sampled; `None` disables it.
    pub smaps_interval: Option<Duration>,
    /// While the program is at rest (see `rest`), smaps is not read, but
    /// this often; `None`, it is read at every interval.
    pub whole_at_rest: Option<Duration>,
    /// Where to publish each new mapping list for the residency scanner, and
    /// where the sequencer says that a snapshot like the last is to be sent.
    pub publish_maps: Option<Arc<SharedMaps>>,
    /// Send every snapshot, also when it did not change. While eBPF traces
    /// the address space, an unchanged snapshot still checks that the
    /// events did not miss anything.
    pub always_sync: bool,
    /// Who tells the program's calls in progress, which go with each
    /// snapshot: it may show what such a call did before the event that
    /// tells the call comes.
    pub pending: Option<Arc<dyn PendingCalls>>,
    /// What to do when the collector that traces the address space fails.
    pub fallback: Option<Fallback>,
    /// How the process ends: its status, and what eBPF adds to it, read once it
    /// has ended, which the pin tells.
    pub exit: Option<Arc<ExitWatch>>,
    /// The process, pinned by whoever starts collecting from it, when
    /// memlive did not start it (see [`Pin`]); the poller pins it as it
    /// starts otherwise. Unused for a program memlive launched, whose pid
    /// no other process gets before the poller has collected its status.
    pub pin: Option<Arc<Pin>>,
    /// The name of the file of a program that memlive launched. The process has
    /// this name once it runs the program, which no tick may have seen: it can
    /// have executed another one by the first, or have ended.
    pub launched: Option<Arc<str>>,
    /// Whether to say at the end of a launched program that it had child
    /// processes, if no tick saw one. Not where tracing tells of them.
    pub unseen_children: bool,
    /// The agent traces the program's allocations from inside. A program that
    /// this one executes may not have it, which the poller then says.
    pub agent: Option<Arc<dyn AgentPresence>>,
}

/// When the collector that traces the address space fails, or while the process runs a
/// 32-bit program, of whose system calls the kernel tells that collector nothing, the
/// poller works alone: it polls at `interval`, sends only what changed, and says how
/// changes are collected now (a `Collection` event).
#[derive(Clone, Debug, Default)]
pub struct Fallback {
    /// Set by that collector's thread when it fails.
    pub failed: Arc<AtomicBool>,
    pub interval: Duration,
    /// How changes are collected once it has failed, as the header says it.
    pub method: String,
    /// The same of a 32-bit program, and while that collector works.
    pub of_32_bits: String,
    pub beside: String,
}

/// Why the poller works alone.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Alone {
    Failed,
    Of32Bits,
}

impl Default for PollConfig {
    fn default() -> Self {
        PollConfig {
            interval: Duration::from_millis(100),
            smaps_interval: Some(Duration::from_secs(2)),
            whole_at_rest: Some(crate::rest::WHOLE_EVERY),
            publish_maps: None,
            always_sync: false,
            pending: None,
            fallback: None,
            exit: None,
            pin: None,
            launched: None,
            unseen_children: false,
            agent: None,
        }
    }
}

/// Owns the polling thread. Dropping it stops the thread and, in launch
/// mode, terminates the child.
pub struct Poller {
    stop: Arc<Pause>,
    thread: Option<JoinHandle<()>>,
}

impl Poller {
    /// Starts polling `pid`. When `child` is given (launch mode), its exit
    /// status is collected and it is terminated when the poller stops.
    pub fn spawn(pid: u32, mut cfg: PollConfig, child: Option<Child>, tx: SyncSender<Message>) -> Poller {
        if child.is_some() {
            cfg.pin = None;
        } else if cfg.pin.is_none() {
            cfg.pin = Pin::new(pid).ok().map(Arc::new);
        }
        let stop = Arc::new(Pause::new());
        if let Some(maps) = &cfg.publish_maps {
            maps.polled_after(stop.clone());
        }
        let stop_flag = stop.clone();
        let thread = thread::Builder::new()
            .name("mlv-poller".into())
            .spawn(move || run(pid, cfg, child, tx, &stop_flag))
            .expect("spawning the poller thread");
        Poller { stop, thread: Some(thread) }
    }
}

impl Drop for Poller {
    fn drop(&mut self) {
        self.stop.stop();
        if let Some(t) = self.thread.take() {
            mlv_core::fault::join(t);
        }
    }
}

#[derive(Default)]
struct State {
    vmas: Vec<Vma>,
    threads: BTreeMap<u32, Arc<str>>,
    /// Where the next tick's turn of threads begins: the first thread at or
    /// after this id (see [`State::read_this_tick`]).
    turn: u32,
    /// The threads first seen at the last tick, in order, whose names this
    /// tick reads again: a thread often names itself as it starts, after the
    /// last tick may have read the name it started with.
    young: Vec<u32>,
    /// The child processes listed under each thread when its list was last
    /// read, and every child reported that has not been seen to go. A child
    /// is reported when it is first listed. A pid that leaves its thread's
    /// list, or that is gone when its thread exits, belongs to a new child if
    /// it comes back.
    children: BTreeMap<u32, Vec<u32>>,
    reported: BTreeSet<u32>,
    /// Whether any child was reported at all.
    any_child: bool,
    /// The program's processor time (see [`target::cpu_time`]) when it was
    /// last seen to have moved, taken before that tick read the threads.
    cpu: Option<u64>,
    /// Ticks that still read the threads before every one has been read
    /// since `cpu` was taken: those of the turn, [`THREADS_A_TICK`] a tick.
    /// None are read once it is 0, until the processor time moves.
    turns_left: usize,
    /// The last usage sample sent, and the program's processor time as the
    /// tick that sent it began (see [`State::usage_due`]).
    usage: Option<(Vec<VmaUsage>, Option<u64>)>,
    /// The mappings read changed since that tick began.
    remapped: bool,
    /// The program the process runs, as the last tick saw it (see `Image`).
    image: Option<Image>,
    /// Whether that is a 32-bit program.
    of_32_bits: bool,
    /// Why the poller works alone, while it does (see [`Fallback`]).
    alone: Option<Alone>,
    /// How often the agent had started in a program at the last tick, or 1: its
    /// first start is in the program that memlive launched, and the first tick
    /// can come before that.
    agent_starts: u32,
    /// A program that this one executed, in which the agent was not seen yet.
    executed: Option<Executed>,
    counters: Counters,
    last_smaps: Option<Instant>,
    /// The signs before smaps was last read, and when (see `rest`).
    smaps_read: Option<(Signs, Instant)>,
    warned: bool,
    warned_throttle: bool,
    /// Consecutive ticks on which the duty-cycle limit applied.
    throttled_ticks: u32,
    /// Moving average of how long a tick plus its pause took, in seconds.
    avg_period: f64,
    avg_busy: f64,
}

/// What changes when a process executes a program: which file it runs, and
/// where the kernel put the vdso, which address space randomization places
/// anew at every exec, also when a program executes itself again.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Image {
    exe: FileId,
    start: AtStart,
}

/// A program executed, when a tick first saw it.
struct Executed {
    name: Arc<str>,
    seen: Instant,
    /// How often the agent had started in the programs before it.
    agent_starts: u32,
}

/// How long the agent may take to start in a program: the program's libraries
/// are loaded first.
const AGENT_START: Duration = Duration::from_secs(1);

impl State {
    /// Decides whether the poller works alone from now on. The event that says so, of
    /// time `ts`, if that is new.
    fn works_alone(&mut self, cfg: &PollConfig, ts: u64) -> Option<Event> {
        let fallback = cfg.fallback.as_ref()?;
        let alone = match fallback.failed.load(Ordering::Acquire) {
            true => Some(Alone::Failed),
            false => self.of_32_bits.then_some(Alone::Of32Bits),
        };
        if alone == self.alone {
            return None;
        }
        self.alone = alone;
        let (source, method) = match alone {
            Some(Alone::Failed) => (Source::ProcPoll, &fallback.method),
            Some(Alone::Of32Bits) => (Source::ProcPoll, &fallback.of_32_bits),
            // What a snapshot corrects counts as drift again.
            None => (Source::Ebpf, &fallback.beside),
        };
        Some(Event::new(ts, source, Body::Collection { method: method.as_str().into() }))
    }

    /// Looks for the agent in the program that the process executed. What to say
    /// once it has had the time to start there and has not.
    fn missing_agent(&mut self, vmas: &[Vma]) -> Option<String> {
        self.executed.as_ref()?;
        if vmas.iter().any(Vma::is_the_agents) {
            self.executed = None;
            return None;
        }
        let executed = self.executed.take_if(|e| e.seen.elapsed() >= AGENT_START)?;
        Some(untraced(&executed.name, why_no_agent(vmas, self.of_32_bits)))
    }

    /// What to say of a program whose mappings can no longer be read, if it has
    /// another name now: it executed one that is set to run as another user, say.
    fn hidden(&self, pid: u32) -> Option<String> {
        let (now, before) = (target::read_name(pid), self.threads.get(&pid)?);
        (self.image.is_some() && !now.is_empty() && now != *before).then(|| {
            format!(
                "the program is now called {now}, and memlive may no longer look at it. What memlive shows is from \
                 before that. To see more, run memlive with sudo"
            )
        })
    }

    /// What to say of the end of program `pid`, which memlive started and which
    /// had the name `last` then: whether another program ran at its end that the
    /// agent was not in, or that no tick saw. As events of time `ts`.
    fn unseen_at_the_end(&self, pid: u32, last: &str, ts: u64, cfg: &PollConfig) -> Vec<Event> {
        let warning = |text| Event::warning(ts, Collector::Poller, text);
        // One that started in no program at all tells nothing of this one.
        let agent = cfg.agent.as_deref().filter(|agent| agent.starts() > 0);
        let came_to_exit = agent.and_then(|a| a.came_to_exit(pid));
        let had_it = |since: u32| came_to_exit == Some(true) || agent.is_some_and(|a| a.starts() != since);
        if let Some(e) = &self.executed {
            let why = why_no_agent(&self.vmas, self.of_32_bits);
            let text = (!had_it(e.agent_starts)).then(|| untraced(&e.name, why));
            return text.map(warning).into_iter().collect();
        }
        // eBPF tells of every program executed.
        if agent.is_none() && cfg.always_sync || had_it(self.agent_starts) {
            return Vec::new();
        }
        // A program that memlive starts is memlive's own until it runs.
        let ran = self.image.as_ref().is_some_and(|image| Some(image.exe) != own_exe());
        // The names of many threads are read in turns: the last one read may be
        // from before an earlier tick.
        let before = match ran {
            true => self.threads.get(&pid).filter(|_| self.threads.len() <= THREADS_A_TICK),
            false => cfg.launched.as_ref(),
        };
        let before = before.map(|name| as_the_kernel_keeps(name));
        let known = |name: &str| !name.is_empty() && !name.contains('\u{fffd}');
        let Some(before) = before.filter(|before| *before != last && known(before) && known(last)) else {
            return Vec::new();
        };
        // A program can give itself another name, too.
        let missed = match agent {
            Some(_) => format!("which the agent did not start in: the heap that memlive shows is that of {before}"),
            None => format!("which ended before memlive could look at it: what memlive shows is what {before} did"),
        };
        let mut events = vec![warning(format!(
            "when the program ended, its name was {last}, not {before}, so {UNSEEN_EXEC}, {missed}"
        ))];
        if came_to_exit == Some(false) {
            // Or the program would be said to have left out its exit handlers.
            let why = format!("the program that ended was probably {last}, which the agent did not start in");
            events.push(Event::new(ts, Source::Launcher, Body::ExitScan(Arc::new(ExitScan::nothing(why)))));
        }
        events
    }
}

/// Whether the first program that a tick sees of a launched process, `name` with
/// the mappings `vmas`, is not the launched one, but one which that executed
/// before. The agent starts in the launched one, and had started `agent_starts`
/// times before the mappings were read: it is in them, or that program is gone.
fn is_the_next_already(name: &str, vmas: &[Vma], agent_starts: u32, cfg: &PollConfig) -> bool {
    let renamed = cfg.launched.as_ref().is_some_and(|launched| as_the_kernel_keeps(launched) != name);
    renamed && agent_starts > 0 && !vmas.iter().any(Vma::is_the_agents)
}

/// The name of a process that runs the program `name`: the first 15 bytes.
fn as_the_kernel_keeps(name: &str) -> Cow<'_, str> {
    String::from_utf8_lossy(&name.as_bytes()[..name.len().min(15)])
}

/// Says that the allocations of the program `name` are not traced, and why.
fn untraced(name: &str, why: &str) -> String {
    format!("the program executed {name}. The agent did not start in it{why}, so its allocations are not traced")
}

/// Why the agent cannot be in a program with the mappings `vmas`, as far as they
/// tell it, or in one `of_32_bits`.
fn why_no_agent(vmas: &[Vma], of_32_bits: bool) -> &'static str {
    let mut files = vmas.iter().filter_map(Vma::file_name).map(str::as_bytes);
    match files.find(|file| crate::mapped::is_libc(file)) {
        _ if of_32_bits => ", because it is a 32-bit program",
        Some(libc) if crate::mapped::is_musl(libc) => ", because it uses the C library musl",
        Some(_) => "",
        None => ", because it is statically linked",
    }
}

/// The mappings of a process, all of one program.
struct Reading {
    /// When reading them began, and how often the agent had started then.
    started: u64,
    agent_starts: u32,
    /// The program, and its name. None if it is not known.
    image: Option<(Image, Arc<str>)>,
    maps: anyhow::Result<MapsRead>,
    /// See [`read_maps_and_calls`].
    calls: Vec<PendingCall>,
}

/// How often the mappings are read again of a process that executes a program
/// each time meanwhile.
const READ_AGAIN: u32 = 5;

/// Reads the mappings of process `pid`. Those read while it executes a program
/// can mix the two: taken for what the program before did to its memory, they
/// would have all its blocks freed. They are read again then, and also while the
/// kernel is still loading a program. None if the process goes on executing
/// programs.
///
/// The process runs the same program before and after, also if that is the file it
/// ran before: a shell can execute `env`, and `env` the shell again, in less time
/// than the mappings take to read.
fn read_program(pid: u32, cfg: &PollConfig, pending: Option<&dyn PendingCalls>) -> Option<Reading> {
    (0..READ_AGAIN).find_map(|_| {
        let started = monotonic_ns();
        let agent_starts = cfg.agent.as_ref().map_or(0, |agent| agent.starts());
        let before = Image::of(pid);
        let (maps, calls) = read_maps_and_calls(pid, pending);
        let name = target::read_name(pid);
        let image = if matches!(maps, Ok(MapsRead::Live(_))) { Image::of(pid) } else { None };
        let whole = image.as_ref().is_none_or(|now| before.as_ref() == Some(now) && !now.start.loading);
        let image = image.map(|image| (image, name));
        whole.then(|| Reading { started, agent_starts, image, maps, calls })
    })
}

/// memlive's own executable.
fn own_exe() -> Option<FileId> {
    static EXE: std::sync::OnceLock<Option<FileId>> = std::sync::OnceLock::new();
    *EXE.get_or_init(|| target::exe_id(std::process::id()))
}

impl Image {
    fn of(pid: u32) -> Option<Image> {
        Some(Image { exe: target::exe_id(pid)?, start: target::at_start(pid) })
    }

    /// Whether `now` is another program than `self`. Only a change of
    /// executable tells where the vdso is at the same place in every program
    /// (randomization off), or where there is none.
    fn replaced_by(&self, now: &Image) -> bool {
        self.exe != now.exe || matches!((self.start.vdso, now.start.vdso), (Some(a), Some(b)) if a != b)
    }
}

/// How a launched program ended, from `wait`, with what eBPF adds (the
/// out-of-memory killer).
fn exit_info(status: std::process::ExitStatus, exit: Option<&ExitWatch>) -> ExitInfo {
    use std::os::unix::process::ExitStatusExt;
    match exit {
        Some(w) => w.info(Some(status.into_raw())).0,
        None => ExitInfo::from_wait_status(status.into_raw()),
    }
}

/// How a launched program ended, once it has, as the event that tells it,
/// and a warning that says why how is unknown if it is: from `wait`, or,
/// when another reaped it (the kernel reaps the children of a process that
/// ignores SIGCHLD as they end) and `wait` has nothing to give, as of a
/// process memlive attached to (see [`attached_end`]). Not while the heap
/// walker holds its threads stopped (see `stop`).
fn launched_end(c: &mut Child, exit: Option<&ExitWatch>, ts: u64) -> Option<LaunchedEnd> {
    let (waited, (name, had_children)) = {
        let _lock = crate::stop::wait_lock();
        if !has_ended(c.id()) {
            return None;
        }
        // Read before `wait` lets go of the process, and of all this with it.
        let left = (target::read_name(c.id()), crate::exit::waited_for_children(c.id()));
        (c.try_wait(), left)
    };
    let (info, warning) = match waited {
        Ok(Some(status)) => (exit_info(status, exit), None),
        Err(e) if e.raw_os_error() == Some(libc::ECHILD) => attached_end(c.id(), exit),
        _ => return None,
    };
    Some(LaunchedEnd { exit: Event::new(ts, Source::Launcher, Body::Exit(info)), warning, name, had_children })
}

/// The end of a program that memlive started.
struct LaunchedEnd {
    exit: Event,
    /// Why memlive does not know how it ended, if it does not.
    warning: Option<String>,
    /// The name it had then, empty if it could not be read.
    name: Arc<str>,
    /// It had child processes, and waited for one at least.
    had_children: bool,
}

/// Whether child process `pid` has ended, which leaves its status for `wait`.
/// True as well if there is nothing to wait for.
fn has_ended(pid: u32) -> bool {
    // SAFETY: siginfo_t is plain data, for which zeroes are valid.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let how = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
    // SAFETY: a plain call that fills `info`.
    let r = unsafe { libc::waitid(libc::P_PID, pid, &mut info, how) };
    // A thread stopped by a tracer is told here too, as another code; and
    // nothing is told of a process that runs.
    r != 0 || matches!(info.si_code, libc::CLD_EXITED | libc::CLD_KILLED | libc::CLD_DUMPED)
}

/// How a process ended whose status `wait` does not give memlive (one it
/// attached to, or one it launched that another reaped), and a warning
/// that says why it is unknown if it is.
fn attached_end(pid: u32, exit: Option<&ExitWatch>) -> (ExitInfo, Option<String>) {
    let (info, why) = match exit {
        Some(w) => w.info(None),
        None => (ExitInfo::default(), None),
    };
    (info, why.map(|why| format!("process {pid} ended, but memlive does not know how: {why}")))
}

/// The end of a process memlive attached to, as a tick.
fn attached_exit(pid: u32, ts: u64, cfg: &PollConfig) -> Tick {
    let (info, warning) = attached_end(pid, cfg.exit.as_deref());
    Tick::Exited(end_events(Event::new(ts, Source::ProcPoll, Body::Exit(info)), warning))
}

/// The events that tell the end: what memlive does not know of it, kept as the
/// poller's, then the end itself.
fn end_events(exit: Event, warning: Option<String>) -> Vec<Event> {
    let mut events: Vec<Event> =
        warning.into_iter().map(|w| Event::warning(exit.ts_ns, Collector::Poller, w)).collect();
    events.push(exit);
    events
}

fn run(pid: u32, cfg: PollConfig, mut child: Option<Child>, tx: SyncSender<Message>, stop: &Pause) {
    // Its fault stops the address space and the threads only when nothing
    // traces them: not while eBPF does, whose snapshots it backs up, but once
    // eBPF failed and it took over, which only the moment of the fault tells.
    let traced = cfg.always_sync.then(|| cfg.fallback.as_ref().map(|f| f.failed.clone()));
    let report = |mut fault: Event| {
        let ebpf_traces = match &traced {
            Some(Some(failed)) => !failed.load(Ordering::Acquire),
            Some(None) => true,
            None => false,
        };
        if let Body::Fault { stops, .. } = &mut fault.body {
            *stops = if ebpf_traces { Layers::NONE } else { Layers::of(&[Layer::Mappings, Layer::Threads]) };
        }
        tx.send(Message::Events(vec![fault])).is_ok()
    };
    let pin = cfg.pin.clone();
    let pin = pin.as_deref();
    let exit = cfg.exit.clone();
    let exit = exit.as_deref();
    // What ends a pause as the program ends: its pin, or a pidfd of the
    // program memlive launched, whose exit status a tick then collects.
    let launched = child.as_ref().and_then(|c| Pin::new(c.id()).ok());
    let end = pin.or(launched.as_ref());
    let finished = mlv_core::fault::guard(Collector::Poller, Layers::NONE, monotonic_ns, report, || {
        poll(pid, cfg, &mut child, &tx, stop, end)
    });
    // After a fault, or with nobody to tell any more (the sequencer
    // failed), the program's end is still watched for, so that a session
    // that ends with the program does; a launched program goes on until
    // then, or until the session ends, as it would have with the poller.
    let finished = finished == Some(true) || watch_for_end(pid, pin, exit, &mut child, &tx, stop, end);
    // A program that ended after the last tick, as the session stopped
    // (ticks are two seconds apart when eBPF traces the program), still has
    // its end told, and recorded.
    let finished = finished
        || ended(pid, pin, exit, &mut child).is_some_and(|end| {
            let _ = tx.send(Message::Events(end));
            true
        });
    if !finished && let Some(c) = child.as_mut() {
        terminate(c);
    }
}

/// Watches for the program's end alone, without snapshots, until the
/// session stops; true when it came, told to whoever still listens. `end`
/// wakes it as the program ends (see [`sleep_unless_stopped`]).
fn watch_for_end(
    pid: u32,
    pin: Option<&Pin>,
    exit: Option<&ExitWatch>,
    child: &mut Option<Child>,
    tx: &SyncSender<Message>,
    stop: &Pause,
    end: Option<&Pin>,
) -> bool {
    let mut end = end;
    while !stop.stopped() {
        if let Some(events) = ended(pid, pin, exit, child) {
            let _ = tx.send(Message::Events(events));
            return true;
        }
        if sleep_unless_stopped(Duration::from_millis(100), stop, end) {
            end = None;
        }
    }
    false
}

/// The program's end, if it has come, as the events that tell it (see
/// [`end_events`]): the exit status of a program memlive launched,
/// collected here, or the end of one it attached to.
fn ended(pid: u32, pin: Option<&Pin>, exit: Option<&ExitWatch>, child: &mut Option<Child>) -> Option<Vec<Event>> {
    let ts = monotonic_ns();
    match child.as_mut() {
        Some(c) => launched_end(c, exit, ts).map(|end| end_events(end.exit, end.warning)),
        None => gone(pid, pin).then(|| {
            let (info, warning) = attached_end(pid, exit);
            end_events(Event::new(ts, Source::ProcPoll, Body::Exit(info)), warning)
        }),
    }
}

/// Whether a process memlive did not start has ended: its pin says so,
/// which a process that got its pid since cannot hide; unpinned, no live
/// process has its pid (see [`target::is_alive`]).
fn gone(pid: u32, pin: Option<&Pin>) -> bool {
    match pin {
        Some(pin) => pin.ended(),
        None => !target::is_alive(pid),
    }
}

/// Polls until stopped, or until the process exits (true). `end` cuts a
/// pause short as the program ends (see [`sleep_unless_stopped`]).
fn poll(
    pid: u32,
    cfg: PollConfig,
    child: &mut Option<Child>,
    tx: &SyncSender<Message>,
    stop: &Pause,
    mut end: Option<&Pin>,
) -> bool {
    let mut st = State { agent_starts: 1, ..State::default() };
    loop {
        if stop.stopped() {
            break false;
        }
        let started = Instant::now();
        match tick(pid, &cfg, child, &mut st) {
            Tick::Continue(events, warning) => {
                if let Some(w) = warning
                    && tx.send(Message::warning(monotonic_ns(), Collector::Poller, w)).is_err()
                {
                    break false;
                }
                if !events.is_empty() && tx.send(Message::Events(events)).is_err() {
                    break false;
                }
            }
            Tick::Exited(end) => {
                let _ = tx.send(Message::Events(end));
                break true;
            }
        }
        let busy = started.elapsed();
        let interval = cfg.fallback.as_ref().filter(|_| st.alone.is_some()).map_or(cfg.interval, |f| f.interval);
        let (pause, throttled) = next_pause(interval, busy);
        st.avg_busy = smooth(st.avg_busy, busy.as_secs_f64());
        st.avg_period = smooth(st.avg_period, (busy + pause).as_secs_f64());
        st.throttled_ticks = if throttled { st.throttled_ticks + 1 } else { 0 };
        // The first ticks are not representative: the first one turns the
        // whole mapping list into events and reads smaps. Warn only once the
        // limit has applied for a while, using averaged numbers.
        if st.throttled_ticks >= THROTTLE_WARN_AFTER && !st.warned_throttle {
            st.warned_throttle = true;
            let msg = format!(
                "reading /proc takes about {:.0} ms. memlive now does it only {:.1} times a second, to stay below \
                 {:.0}% of a core",
                st.avg_busy * 1000.0,
                1.0 / st.avg_period,
                MAX_DUTY_CYCLE * 100.0
            );
            if tx.send(Message::warning(monotonic_ns(), Collector::Poller, msg)).is_err() {
                break false;
            }
        }
        // The tick after the program's end tells it. Should it not, the
        // pauses after leave out the pidfd, readable for good.
        if sleep_between_ticks(least_pause(busy), pause, stop, end) {
            end = None;
        }
    }
}

/// How long to sleep after a tick that took `busy`, and whether that is
/// longer than the configured interval would ask for.
fn next_pause(interval: Duration, busy: Duration) -> (Duration, bool) {
    let wanted = interval.saturating_sub(busy);
    let minimum = least_pause(busy);
    if minimum > wanted { (minimum, true) } else { (wanted, false) }
}

/// The shortest pause after a tick that took `busy`: it keeps the poller to its share
/// of a core.
fn least_pause(busy: Duration) -> Duration {
    busy.mul_f64(1.0 / MAX_DUTY_CYCLE - 1.0)
}

/// As [`sleep_unless_stopped`]. The sequencer can end the pause too (see
/// [`SharedMaps::look_again`]), but not before `least` is over.
fn sleep_between_ticks(least: Duration, total: Duration, stop: &Pause, end: Option<&Pin>) -> bool {
    let began = Instant::now();
    let mut ended = sleep_unless_stopped(total, stop, end);
    while !ended && !stop.stopped() && began.elapsed() < least {
        ended = sleep_unless_stopped(least.saturating_sub(began.elapsed()), stop, end);
    }
    ended
}

/// Sleeps `total`, or until stopped, or until the program ends, which
/// `end` tells at once: a pidfd, the program's pin or one of the program
/// memlive launched, is readable then. A pin by start time, on a kernel
/// before 5.3, has none: it is asked every 10 ms. True if the program's
/// end cut the pause short.
fn sleep_unless_stopped(total: Duration, stop: &Pause, end: Option<&Pin>) -> bool {
    let Some(pin) = end.filter(|pin| pin.fd().is_none()) else {
        return stop.sleep(total, end.and_then(Pin::fd));
    };
    let deadline = Instant::now() + total;
    while !stop.stopped() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        if pin.wait(left.min(Duration::from_millis(10))) {
            return true;
        }
    }
    false
}

/// How many threads besides the new ones and the main thread have their
/// files read at each tick, in turn: their names, for renames, and their
/// lists of child processes. A program with more threads has each read every
/// few ticks rather than at every one. Each file takes an open, reads and a
/// close through `/proc`'s lookups, about 20 µs a thread for both: for
/// thousands of threads at every tick, tens of milliseconds.
const THREADS_A_TICK: usize = 32;

impl State {
    /// Whether this tick reads the threads, the program's processor time
    /// being `cpu` as it begins. A thread starts, exits or names itself only
    /// as the program runs, which moves its processor time: once every thread
    /// has been read since it last moved, they are read again only once it
    /// moves again.
    fn threads_due(&mut self, cpu: Option<u64>) -> bool {
        if cpu.is_none() || cpu != self.cpu {
            (self.cpu, self.turns_left) = (cpu, usize::MAX);
        }
        self.turns_left > 0
    }

    /// Whether to send `sample`, read at a tick that began when the
    /// program's processor time was `cpu`, whose mappings read changed if
    /// `remapped`. A sample like the last one sent is not sent again while
    /// the model keeps it whole: it drops a mapping's usage as the mapping
    /// changes, which only the program's own calls do, or what the mappings
    /// read show (a correction of what eBPF missed). The model takes the
    /// sample before the corrections of the same tick, which are stamped later.
    fn usage_due(&mut self, sample: &[VmaUsage], cpu: Option<u64>, remapped: bool) -> bool {
        let same = self.usage.as_ref().is_some_and(|(last, at)| last == sample && cpu.is_some() && *at == cpu);
        if same && !self.remapped {
            return false;
        }
        self.usage = Some((sample.to_vec(), cpu));
        self.remapped = remapped;
        true
    }

    /// Counts a tick that read `threads` threads: in turn, each read within
    /// the ticks it takes to go round those besides the main thread.
    fn threads_read(&mut self, threads: usize) {
        let turns = threads.saturating_sub(1).div_ceil(THREADS_A_TICK).max(1);
        self.turns_left = self.turns_left.min(turns) - 1;
    }

    /// The threads of `tids` (in order) whose files this tick reads, in
    /// order: those not known yet, those first seen at the last tick, the
    /// main thread `pid`, and the next [`THREADS_A_TICK`] of the others from
    /// [`State::turn`], going round. Then the threads known that `tids` no
    /// longer lists. One pass over both lists in order: a tick does not look
    /// each thread up.
    fn read_this_tick(&mut self, pid: u32, tids: &[u32]) -> (Vec<u32>, Vec<u32>) {
        let (mut read, mut exited, mut new) = (Vec::new(), Vec::new(), Vec::new());
        let mut known = Vec::with_capacity(self.threads.len());
        let mut old = self.threads.keys().copied().peekable();
        for &tid in tids {
            while let Some(&gone) = old.peek()
                && gone < tid
            {
                exited.push(gone);
                old.next();
            }
            if old.next_if_eq(&tid).is_none() {
                new.push(tid);
            } else if tid == pid || self.young.binary_search(&tid).is_ok() {
                read.push(tid);
            } else {
                known.push(tid);
            }
        }
        exited.extend(old);
        read.extend(&new);
        self.young = new;
        if known.len() <= THREADS_A_TICK {
            read.extend(&known);
        } else {
            let from = known.partition_point(|&t| t < self.turn);
            let turn: Vec<u32> = known.iter().cycle().skip(from).take(THREADS_A_TICK).copied().collect();
            self.turn = turn.last().map_or(0, |&t| t.wrapping_add(1));
            read.extend(turn);
        }
        read.sort_unstable();
        (read, exited)
    }
}

/// Reads the child processes listed under the threads `tids` of `pid`, and
/// reports those listed for the first time (see `State::children`).
fn read_children(pid: u32, tids: &[u32], st: &mut State, events: &mut Vec<Event>, ev: impl Fn(Body) -> Event) {
    for &tid in tids {
        let Some(now) = target::read_thread_children(pid, tid) else { continue };
        let before = st.children.remove(&tid).unwrap_or_default();
        for gone in before.iter().filter(|c| !now.contains(c)) {
            st.reported.remove(gone);
        }
        for &child in &now {
            if st.reported.insert(child) {
                st.any_child = true;
                events.push(ev(Body::Fork { child, name: target::read_name(child) }));
            }
        }
        if !now.is_empty() {
            st.children.insert(tid, now);
        }
    }
}

enum Tick {
    Continue(Vec<Event>, Option<String>),
    /// The process ended: the events that tell it (see [`end_events`]).
    Exited(Vec<Event>),
}

fn tick(pid: u32, cfg: &PollConfig, child: &mut Option<Child>, st: &mut State) -> Tick {
    let ts = monotonic_ns();
    // In launch mode the child is ours: `wait` tells how it ended, or its
    // pin once another reaped it.
    if let Some(c) = child.as_mut()
        && let Some(end) = launched_end(c, cfg.exit.as_deref(), ts)
    {
        let mut events = st.unseen_at_the_end(pid, &end.name, ts, cfg);
        if cfg.unseen_children && end.had_children && !st.any_child {
            let text = if target::lists_children() { UNSEEN_CHILDREN } else { UNLISTED_CHILDREN };
            events.push(Event::warning(ts, Collector::Poller, text));
        }
        events.extend(end_events(end.exit, end.warning));
        return Tick::Exited(events);
    }
    // A process memlive did not start that has ended: its pid may name
    // another process already, whose /proc files are not to be read as its.
    let pin = cfg.pin.as_deref().filter(|_| child.is_none());
    if pin.is_some_and(Pin::ended) {
        return attached_exit(pid, ts, cfg);
    }

    let mut events: Vec<Event> = st.works_alone(cfg, ts).into_iter().collect();
    let mut warning = None;
    let mut synced = false;
    // The program's processor time, before anything is read: a change made
    // while the files are read moves it after (see `State::threads_due`).
    let cpu = target::cpu_time(pid);
    let mut remapped = false;
    let pending = cfg.pending.as_deref().filter(|_| st.alone.is_none());
    let Some(Reading { started: ts, agent_starts, image, maps, calls }) = read_program(pid, cfg, pending) else {
        return Tick::Continue(events, None);
    };
    let ev = |body| Event::new(ts, Source::ProcPoll, body);
    match maps {
        Ok(MapsRead::Live(vmas)) => {
            // The snapshot goes out whole; the reconciler, which knows the
            // model, turns it into corrections (mlv_core::reconcile). It is
            // stamped when reading finished and says when reading started,
            // because changes in between may or may not be in it.
            // A new program: an epoch, stamped before the snapshot that shows
            // its memory.
            if let Some((now, name)) = image {
                // A program memlive launched runs memlive's own executable
                // until it executes the program: that exec is its start.
                let before = st.image.as_ref().filter(|before| Some(before.exe) != own_exe());
                let (executed, agent_starts) = match before {
                    Some(before) => (before.replaced_by(&now), st.agent_starts),
                    None => (is_the_next_already(&name, &vmas, agent_starts, cfg), agent_starts),
                };
                if executed {
                    events.push(ev(Body::Exec { name: name.clone() }));
                    if cfg.agent.is_some() {
                        st.executed = Some(Executed { name, seen: Instant::now(), agent_starts });
                    }
                }
                if st.image.as_ref() != Some(&now) {
                    st.of_32_bits = crate::mapped::runs_32_bits(pid);
                }
                st.image = Some(now);
                // Before the snapshot: what it corrects of a 32-bit program is no
                // drift.
                events.extend(st.works_alone(cfg, ts));
            }
            st.agent_starts = agent_starts.max(1);
            if let Some(missing) = st.missing_agent(&vmas) {
                events.push(Event::warning(ts, Collector::Poller, missing));
            }
            remapped = vmas != st.vmas;
            st.remapped |= remapped;
            let uncompared = cfg.publish_maps.as_ref().is_some_and(|maps| maps.uncompared());
            if cfg.always_sync && st.alone.is_none() || remapped || uncompared {
                synced = true;
                let read = monotonic_ns();
                let snapshot = VmaSnapshot { vmas: vmas.clone(), started_ns: ts, calls };
                events.push(Event::new(read, Source::ProcPoll, Body::VmaSync(Box::new(snapshot))));
            }
            st.vmas = vmas;
            st.warned = false;
        }
        Ok(MapsRead::Gone) => {
            if child.is_some() {
                // A zombie child: its exit status is collected on the next tick.
                return Tick::Continue(events, None);
            }
            if gone(pid, pin) {
                return attached_exit(pid, ts, cfg);
            }
        }
        Err(e) => {
            // Report a persistent error once, not ten times a second.
            if !st.warned {
                warning = Some(st.hidden(pid).unwrap_or_else(|| format!("{e:#}")));
                st.warned = true;
            }
            if child.is_none() && gone(pid, pin) {
                return attached_exit(pid, ts, cfg);
            }
        }
    }

    if !st.threads_due(cpu) {
        // A child can come while the program sleeps: an orphan given to it
        // as a "subreaper" (`PR_SET_CHILD_SUBREAPER`), listed under its main
        // thread.
        read_children(pid, &[pid], st, &mut events, ev);
    } else if let Ok(mut tids) = target::read_thread_ids(pid) {
        tids.sort_unstable();
        // A main thread that ended (`pthread_exit`) while others run on
        // stays listed, a zombie, until the process ends. It has ended all
        // the same: left out, its end is told once, and a poller that
        // starts after it does not list it.
        if tids.len() > 1 && target::thread_exiting(pid, pid) {
            tids.retain(|&tid| tid != pid);
        }
        st.threads_read(tids.len());
        let (read, exited) = st.read_this_tick(pid, &tids);
        for tid in exited {
            st.threads.remove(&tid);
            events.push(ev(Body::ThreadExit { tid }));
            // Its children are listed under another thread now, or gone.
            for child in st.children.remove(&tid).unwrap_or_default() {
                if !Path::new(&format!("/proc/{child}")).exists() {
                    st.reported.remove(&child);
                }
            }
        }
        // A thread's name is read when it is new, and in its turn, which
        // sees renames; the others keep the name they had. One gone since
        // it was listed is told gone at the next tick.
        for &tid in &read {
            let Some(name) = target::read_thread_name(pid, tid) else { continue };
            match st.threads.insert(tid, name.clone()) {
                None => events.push(ev(Body::ThreadStart { tid, name })),
                Some(old) if old != name => events.push(ev(Body::ThreadRename { tid, name })),
                Some(_) => {}
            }
        }
        read_children(pid, &read, st, &mut events, ev);
    }

    // None once the program lets go of its memory as it ends: the model keeps
    // the counters read last.
    let status = target::read_memory_status(pid).ok();
    if let Some(status) = &status
        && status.counters != st.counters
    {
        st.counters = status.counters;
        events.push(ev(Body::Counters(Box::new(status.counters))));
    }

    if let Some(every) = cfg.smaps_interval
        && st.last_smaps.is_none_or(|t| t.elapsed() >= every)
    {
        st.last_smaps = Some(Instant::now());
        // At rest, a read would find what the last found, but for what
        // others did meanwhile; and the model keeps that whole unless the
        // mappings changed (see `State::usage_due`).
        let signs = Signs::with(cpu, status.as_ref(), st.smaps_read.as_ref().map(|(signs, _)| signs));
        let rests = cfg.whole_at_rest.is_some_and(|whole| {
            !st.remapped
                && st.smaps_read.as_ref().is_some_and(|(last, at)| signs.still_since(last) && at.elapsed() < whole)
        });
        if !rests {
            st.smaps_read = Some((signs, Instant::now()));
            // None is read once the process has exited: the model keeps the
            // last sample, rather than take every mapping to use nothing.
            if let Ok(usage) = target::read_smaps(pid)
                && !usage.is_empty()
                && st.usage_due(&usage, cpu, remapped)
            {
                events.push(ev(Body::Usage(usage)));
            }
        }
    }
    // What was read is the pinned process's only if it had not ended when
    // reading was over: until then no other process could have its pid.
    // Nothing of it goes out otherwise, the mappings published to the
    // residency watchers included.
    if pin.is_some_and(Pin::ended) {
        return attached_exit(pid, ts, cfg);
    }
    if synced && let Some(shared) = &cfg.publish_maps {
        shared.publish(&st.vmas);
    }
    Tick::Continue(events, warning)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cheap_ticks_keep_the_configured_rate() {
        let (pause, throttled) = next_pause(Duration::from_millis(100), Duration::from_millis(2));
        assert_eq!(pause, Duration::from_millis(98));
        assert!(!throttled);
    }

    /// Woken to look again, the poller goes on at once after a cheap tick. After one that
    /// took long, it waits as long as its share of a core asks for.
    #[test]
    fn a_woken_poller_keeps_to_its_share_of_a_core() {
        let pause = Pause::new();
        for least in [Duration::ZERO, Duration::from_millis(200)] {
            pause.wake();
            let slept = Instant::now();
            assert!(!sleep_between_ticks(least, Duration::from_secs(20), &pause, None));
            assert!(slept.elapsed() >= least && slept.elapsed() < Duration::from_secs(10), "{:?}", slept.elapsed());
        }
        pause.stop();
        let slept = Instant::now();
        sleep_between_ticks(Duration::from_secs(20), Duration::from_secs(20), &pause, None);
        assert!(slept.elapsed() < Duration::from_secs(10), "stopped, it sleeps no longer");
    }

    /// Why the agent is not in a program is told by its C library, also once an
    /// upgrade has replaced that file.
    #[test]
    fn a_program_without_the_agent_is_told_by_its_c_library() {
        let why = |file: &str| {
            let line = format!("7f0000000000-7f0000001000 r-xp 00000000 08:01 7 /usr/lib/{file}\n");
            why_no_agent(&crate::parse::parse_maps(&line).unwrap(), false)
        };
        assert_eq!(why("libz.so.1"), ", because it is statically linked");
        assert_eq!(why("libc-2.31.so"), "");
        assert_eq!(why("libc-2.31.so (deleted)"), "");
        assert_eq!(why("ld-musl-x86_64.so.1 (deleted)"), ", because it uses the C library musl");
    }

    /// eBPF tells nothing of what a 32-bit program does to its address space, and all of
    /// a 64-bit one that this executes.
    #[test]
    fn the_poller_works_alone_while_ebpf_tells_nothing() {
        let (method, of_32_bits, beside) = ("failed".into(), "32 bits".into(), "eBPF".into());
        let fallback = Fallback { method, of_32_bits, beside, ..Fallback::default() };
        let failed = fallback.failed.clone();
        let cfg = PollConfig { fallback: Some(fallback), ..PollConfig::default() };
        let mut st = State::default();
        let mut says = |of_32_bits| {
            st.of_32_bits = of_32_bits;
            let said = st.works_alone(&cfg, 1)?;
            let Body::Collection { method } = said.body else { panic!("{said:?}") };
            Some((said.src, method.to_string()))
        };
        assert_eq!([says(false), says(true)], [None, Some((Source::ProcPoll, "32 bits".into()))]);
        assert_eq!([says(true), says(false)], [None, Some((Source::Ebpf, "eBPF".into()))]);
        failed.store(true, Ordering::Release);
        assert_eq!([says(false), says(true)], [Some((Source::ProcPoll, "failed".into())), None]);
    }

    /// The threads whose files a tick reads: every one at first, all being
    /// new; then the main thread and the others in turn, each within a few
    /// ticks; and a new thread at once.
    #[test]
    fn the_files_of_many_threads_are_read_in_turn() {
        let pid = 1000;
        let tids: Vec<u32> = (pid..pid + 1 + 3 * THREADS_A_TICK as u32).collect();
        let mut st = State::default();
        assert_eq!(st.read_this_tick(pid, &tids), (tids.clone(), vec![]), "every thread is new");
        st.threads = tids.iter().map(|&t| (t, Arc::from("worker"))).collect();
        assert_eq!(st.read_this_tick(pid, &tids).0, tids, "every thread again, the tick after it was new");
        let mut seen = BTreeSet::new();
        for _ in 0..3 {
            let (read, _) = st.read_this_tick(pid, &tids);
            assert!(read.contains(&pid), "the main thread at every tick");
            assert_eq!(read.len(), THREADS_A_TICK + 1, "the main thread and the turn: {read:?}");
            seen.extend(read);
        }
        assert_eq!(seen.len(), tids.len(), "every thread within three ticks");
        let more: Vec<u32> = tids.iter().copied().chain([pid + 1000]).collect();
        assert!(st.read_this_tick(pid, &more).0.contains(&(pid + 1000)), "a new thread at once");
        st.threads.insert(pid + 1000, Arc::from("worker"));
        assert!(st.read_this_tick(pid, &more).0.contains(&(pid + 1000)), "a new thread at the next tick too");
        // Those gone are told; a program of few threads has each read at
        // every tick.
        let few = &tids[..20];
        let gone: Vec<u32> = tids[20..].iter().copied().chain([pid + 1000]).collect();
        assert_eq!(st.read_this_tick(pid, few).1, gone, "the threads gone");
        st.threads = few.iter().map(|&t| (t, Arc::from("worker"))).collect();
        assert_eq!(st.read_this_tick(pid, few), (few.to_vec(), vec![]), "every thread of a few");
    }

    /// The threads are read until each has been read since the program's
    /// processor time last moved, then not until it moves again.
    #[test]
    fn the_threads_are_read_again_only_once_the_program_has_run() {
        let mut st = State::default();
        assert!(st.threads_due(Some(5)), "at first");
        st.threads_read(1);
        assert!(!st.threads_due(Some(5)), "one thread, read since the program last ran");
        assert!(st.threads_due(Some(6)), "it ran");
        st.threads_read(1);
        assert!(!st.threads_due(Some(6)));
        assert!(st.threads_due(None), "its time unknown");
        st.threads_read(1);
        assert!(st.threads_due(None), "still unknown");
        st.threads_read(1);
        // 100 threads: the main thread at each tick, the 99 others in turn.
        let turns = 99usize.div_ceil(THREADS_A_TICK);
        for tick in 0..turns {
            assert!(st.threads_due(Some(7)), "tick {tick} of the turn");
            st.threads_read(100);
        }
        assert!(!st.threads_due(Some(7)), "each thread read since the program last ran");
        // It runs in the middle of a turn: a whole turn again from then on.
        assert!(st.threads_due(Some(8)));
        st.threads_read(100);
        assert!(st.threads_due(Some(9)));
        for _ in 0..turns {
            assert!(st.threads_due(Some(9)));
            st.threads_read(100);
        }
        assert!(!st.threads_due(Some(9)));
    }

    /// A usage sample like the last one is sent again only once the model
    /// may have dropped part of it: the program ran, or the mappings read
    /// changed, also at the tick that sent the last one.
    #[test]
    fn a_usage_sample_like_the_last_is_sent_once_the_model_may_have_dropped_it() {
        let sample = |rss| vec![VmaUsage { start: 0x1000, end: 0x2000, rss, ..Default::default() }];
        let mut st = State::default();
        assert!(st.usage_due(&sample(4096), Some(5), false), "the first");
        assert!(!st.usage_due(&sample(4096), Some(5), false), "nothing changed");
        assert!(st.usage_due(&sample(8192), Some(5), false), "another sample");
        assert!(st.usage_due(&sample(8192), Some(6), false), "the program ran");
        assert!(!st.usage_due(&sample(8192), Some(6), false));
        // The mappings changed between two samples.
        st.remapped = true;
        assert!(st.usage_due(&sample(8192), Some(6), false));
        assert!(!st.usage_due(&sample(8192), Some(6), false));
        // In the tick of a sample sent: the corrections come after it.
        st.remapped = true;
        assert!(st.usage_due(&sample(8192), Some(6), true));
        assert!(st.usage_due(&sample(8192), Some(6), false), "the tick after");
        assert!(!st.usage_due(&sample(8192), Some(6), false));
        assert!(st.usage_due(&sample(8192), None, false), "its time unknown");
        assert!(st.usage_due(&sample(8192), None, false));
    }

    #[test]
    fn expensive_ticks_are_throttled_to_the_duty_cycle() {
        let (pause, throttled) = next_pause(Duration::from_millis(100), Duration::from_millis(40));
        assert_eq!(pause, Duration::from_millis(120));
        assert!(throttled);
    }
}
