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

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Child;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::SyncSender;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use mlv_core::ledger::{UNSEEN_CHILDREN, UNSEEN_EXEC};
use mlv_core::{
    Body, Collector, Counters, Event, ExitInfo, Layer, Layers, Message, PendingCall, Source, Vma, VmaSnapshot, VmaUsage,
};

use crate::clock::monotonic_ns;
use crate::exit::ExitWatch;
use crate::launch::terminate;
use crate::pause::Pause;
use crate::residency::SharedMaps;
use crate::rest::Signs;
use crate::target::{self, MapsRead, Pin};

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
    /// For a program memlive launched whose execs and child processes no
    /// tracing tells: what to say of them at its end.
    pub unseen: Option<Unseen>,
}

/// What came and went between two ticks, the poller alone telling it: as a
/// program that memlive launched ends, /proc still shows signs of it, until
/// the poller collects its status.
#[derive(Clone, Debug)]
pub struct Unseen {
    /// The name of the program's file.
    pub name: Arc<str>,
    /// Whether to tell that it had child processes: not where the agent
    /// follows them.
    pub children: bool,
}

/// When the collector that traces the address space fails, the poller takes
/// over: it polls at `interval` from then on, sends only what changed, and says
/// how changes are collected now (a `Collection` event).
#[derive(Clone, Debug)]
pub struct Fallback {
    /// Set by that collector's thread when it fails.
    pub failed: Arc<AtomicBool>,
    pub interval: Duration,
    /// How changes are collected from then on, as the header says it.
    pub method: String,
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
            unseen: None,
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

/// What changes when a process executes a program: the executable, and
/// where the kernel put the vdso, which address space randomization places
/// anew at every exec, also when a program executes itself again.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Image {
    exe: std::path::PathBuf,
    vdso: Option<u64>,
}

/// memlive's own executable.
fn own_exe() -> Option<&'static std::path::PathBuf> {
    static EXE: std::sync::OnceLock<Option<std::path::PathBuf>> = std::sync::OnceLock::new();
    EXE.get_or_init(|| std::fs::read_link("/proc/self/exe").ok()).as_ref()
}

impl Image {
    fn of(pid: u32, vmas: &[Vma]) -> Option<Image> {
        let exe = target::read_exe(pid)?;
        Some(Image { exe, vdso: vmas.iter().find(|v| v.name.as_deref() == Some("[vdso]")).map(|v| v.start) })
    }

    /// Whether `now` is another program than `self`. Without a vdso in
    /// both (randomization off, or a snapshot torn at the wrong place),
    /// only a change of executable tells.
    fn replaced_by(&self, now: &Image) -> bool {
        self.exe != now.exe || matches!((self.vdso, now.vdso), (Some(a), Some(b)) if a != b)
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
fn launched_end(c: &mut Child, exit: Option<&ExitWatch>, ts: u64) -> Option<(Event, Option<String>)> {
    let waited = {
        let _lock = crate::stop::wait_lock();
        c.try_wait()
    };
    let (info, warning) = match waited {
        Ok(Some(status)) => (exit_info(status, exit), None),
        Err(e) if e.raw_os_error() == Some(libc::ECHILD) => attached_end(c.id(), exit),
        _ => return None,
    };
    Some((Event::new(ts, Source::Launcher, Body::Exit(info)), warning))
}

/// Whether the launched program `pid` has ended and its status waits for
/// [`launched_end`] to collect it, while /proc still shows the process.
fn status_waits(pid: u32) -> bool {
    let _lock = crate::stop::wait_lock();
    // SAFETY: a siginfo_t is plain data, and all zeroes is a valid one.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let options = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
    // SAFETY: writes to `info` alone; WNOWAIT leaves the status there.
    let asked = unsafe { libc::waitid(libc::P_PID, pid, &mut info, options) };
    asked == 0 && matches!(info.si_code, libc::CLD_EXITED | libc::CLD_KILLED | libc::CLD_DUMPED)
}

/// What came and went between two ticks, as /proc still tells it of the
/// launched program `pid`, which has ended (see [`Unseen`]).
fn unseen_until_the_end(pid: u32, unseen: &Unseen, st: &State) -> Vec<String> {
    let mut said = Vec::new();
    // Until it executes the program, a launched process runs memlive's own
    // file. The names of many threads are read in turns: the last one read may
    // be from before an earlier tick.
    let ours = st.image.as_ref().is_some_and(|image| Some(&image.exe) == own_exe());
    let last = st.threads.get(&pid).filter(|_| !ours).unwrap_or(&unseen.name);
    // The kernel keeps the first 15 bytes.
    let last = String::from_utf8_lossy(&last.as_bytes()[..last.len().min(15)]);
    let name = target::read_name(pid);
    let unsure = name.is_empty() || name.contains('\u{fffd}') || last.contains('\u{fffd}');
    if name[..] != last && !unsure && st.threads.len() <= THREADS_A_TICK {
        said.push(format!("when the program ended, its name was {name}, not {last}, so {UNSEEN_EXEC}"));
    }
    if unseen.children && !st.any_child && crate::exit::waited_for_children(pid) {
        said.push(UNSEEN_CHILDREN.into());
    }
    said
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
    Tick::Exited(Event::new(ts, Source::ProcPoll, Body::Exit(info)), warning.into_iter().collect())
}

/// The events that tell the end: the warnings that say why how it ended is
/// unknown, and what the poller missed, kept as its own; then the end itself.
fn end_events(exit: Event, warnings: impl IntoIterator<Item = String>) -> Vec<Event> {
    let mut events: Vec<Event> =
        warnings.into_iter().map(|w| Event::warning(exit.ts_ns, Collector::Poller, w)).collect();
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
        Some(c) => launched_end(c, exit, ts).map(|(exit, warning)| end_events(exit, warning)),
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
    mut cfg: PollConfig,
    child: &mut Option<Child>,
    tx: &SyncSender<Message>,
    stop: &Pause,
    mut end: Option<&Pin>,
) -> bool {
    let mut st = State::default();
    loop {
        if stop.stopped() {
            break false;
        }
        if let Some(f) = cfg.fallback.take_if(|f| f.failed.load(Ordering::Acquire)) {
            cfg.interval = f.interval;
            cfg.always_sync = false;
            cfg.pending = None;
            let method = Event::new(monotonic_ns(), Source::ProcPoll, Body::Collection { method: f.method.into() });
            if tx.send(Message::Events(vec![method])).is_err() {
                break false;
            }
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
            Tick::Exited(event, warnings) => {
                let _ = tx.send(Message::Events(end_events(event, warnings)));
                break true;
            }
        }
        let busy = started.elapsed();
        let (pause, throttled) = next_pause(cfg.interval, busy);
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
        if sleep_unless_stopped(pause, stop, end) {
            end = None;
        }
    }
}

/// How long to sleep after a tick that took `busy`, and whether that is
/// longer than the configured interval would ask for.
fn next_pause(interval: Duration, busy: Duration) -> (Duration, bool) {
    let wanted = interval.saturating_sub(busy);
    let minimum = busy.mul_f64(1.0 / MAX_DUTY_CYCLE - 1.0);
    if minimum > wanted { (minimum, true) } else { (wanted, false) }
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
    /// read show (a file mapped renamed or deleted, a correction of what
    /// eBPF missed). The model takes the sample before the corrections of
    /// the same tick, which are stamped later.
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
    /// The process ended: its exit, and the warnings to give first.
    Exited(Event, Vec<String>),
}

fn tick(pid: u32, cfg: &PollConfig, child: &mut Option<Child>, st: &mut State) -> Tick {
    let ts = monotonic_ns();
    let ev = |body| Event::new(ts, Source::ProcPoll, body);

    // In launch mode the child is ours: `wait` tells how it ended, or its
    // pin once another reaped it.
    if let Some(c) = child.as_mut() {
        let unseen = cfg.unseen.as_ref().filter(|_| status_waits(pid));
        let mut said = unseen.map(|u| unseen_until_the_end(pid, u, st)).unwrap_or_default();
        if let Some((exit, warning)) = launched_end(c, cfg.exit.as_deref(), ts) {
            said.extend(warning);
            return Tick::Exited(exit, said);
        }
    }
    // A process memlive did not start that has ended: its pid may name
    // another process already, whose /proc files are not to be read as its.
    let pin = cfg.pin.as_deref().filter(|_| child.is_none());
    if pin.is_some_and(Pin::ended) {
        return attached_exit(pid, ts, cfg);
    }

    let mut events = Vec::new();
    let mut warning = None;
    let mut synced = false;
    // The program's processor time, before anything is read: a change made
    // while the files are read moves it after (see `State::threads_due`).
    let cpu = target::cpu_time(pid);
    let mut remapped = false;
    // The executable before the maps are read: if it differs after, the
    // program executed another meanwhile, and the snapshot mixes the two
    // (the old program's memory, the new one's executable). Such a
    // snapshot is not compared: the next one is whole. Compared, it
    // reported the exec twice, once for the executable and once more for
    // the new memory the next snapshot showed.
    let exe_before = target::read_exe(pid);
    let (maps, calls) = read_maps_and_calls(pid, cfg.pending.as_deref());
    match maps {
        Ok(MapsRead::Live(vmas)) => {
            // The snapshot goes out whole; the reconciler, which knows the
            // model, turns it into corrections (mlv_core::reconcile). It is
            // stamped when reading finished and says when reading started,
            // because changes in between may or may not be in it.
            // A new program: an epoch, stamped before the snapshot that shows
            // its memory.
            if let Some(now) = Image::of(pid, &vmas).filter(|now| exe_before.as_ref() == Some(&now.exe)) {
                // A program memlive launched runs memlive's own executable
                // until it executes the program: that exec is its start.
                let launch = st.image.as_ref().is_some_and(|before| Some(&before.exe) == own_exe());
                if !launch && st.image.as_ref().is_some_and(|before| before.replaced_by(&now)) {
                    let name = target::read_text(format!("/proc/{pid}/comm")).unwrap_or_default();
                    events.push(ev(Body::Exec { name: name.trim_end().into() }));
                }
                st.image = Some(now);
            }
            remapped = vmas != st.vmas;
            st.remapped |= remapped;
            let uncompared = cfg.publish_maps.as_ref().is_some_and(|maps| maps.uncompared());
            if cfg.always_sync || remapped || uncompared {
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
                warning = Some(format!("{e:#}"));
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
