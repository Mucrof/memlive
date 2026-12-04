//! The polling collector: periodic `/proc` snapshots turned into events.
//!
//! Every tick the poller reads the mapping list, the thread list and the
//! status counters, diffs them against the previous tick and sends only what
//! changed. `smaps`, which is much more expensive for the kernel to produce
//! because it walks the target's page tables, is read on a slower schedule.
//!
//! Reading `/proc` is not free: for a process with 20 000 mappings the kernel
//! needs about 20 ms just to format `maps`. The poller therefore limits its
//! own duty cycle (see [`MAX_DUTY_CYCLE`]) and polls less often than
//! requested when snapshots are that expensive, telling the user once.

use std::collections::{BTreeMap, BTreeSet};
use std::process::Child;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::SyncSender;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use mv_core::reconcile::diff_threads;
use mv_core::{Body, Collector, Counters, Event, ExitInfo, Layer, Layers, Message, Source, Vma};

use crate::clock::monotonic_ns;
use crate::exit::ExitWatch;
use crate::launch::terminate;
use crate::residency::SharedMaps;
use crate::target::{self, MapsRead};

/// Largest fraction of one CPU core the poller may keep busy. After a tick
/// that took `t`, it sleeps at least `t × (1 / MAX_DUTY_CYCLE − 1)`.
pub const MAX_DUTY_CYCLE: f64 = 0.25;

/// Consecutive throttled ticks before the user is told about it.
const THROTTLE_WARN_AFTER: u32 = 10;

/// Exponential moving average with a smoothing factor of 0.2.
fn smooth(avg: f64, sample: f64) -> f64 {
    if avg == 0.0 { sample } else { avg * 0.8 + sample * 0.2 }
}

#[derive(Clone, Debug)]
pub struct PollConfig {
    /// How often maps, threads and counters are sampled.
    pub interval: Duration,
    /// How often smaps is sampled; `None` disables it.
    pub smaps_interval: Option<Duration>,
    /// Where to publish each new mapping list for the residency scanner.
    pub publish_maps: Option<Arc<SharedMaps>>,
    /// Send every snapshot, also when it did not change. While eBPF traces
    /// the address space, an unchanged snapshot still checks that the
    /// events did not miss anything.
    pub always_sync: bool,
    /// What to do when the collector that traces the address space fails.
    pub fallback: Option<Fallback>,
    /// How the process ends: for one mviewer did not launch, its pidfd says
    /// when, and the status is read there.
    pub exit: Option<Arc<ExitWatch>>,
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
            publish_maps: None,
            always_sync: false,
            fallback: None,
            exit: None,
        }
    }
}

/// Owns the polling thread. Dropping it stops the thread and, in launch
/// mode, terminates the child.
pub struct Poller {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Poller {
    /// Starts polling `pid`. When `child` is given (launch mode), its exit
    /// status is collected and it is terminated when the poller stops.
    pub fn spawn(pid: u32, cfg: PollConfig, child: Option<Child>, tx: SyncSender<Message>) -> Poller {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = stop.clone();
        let thread = thread::Builder::new()
            .name("mv-poller".into())
            .spawn(move || run(pid, cfg, child, tx, &stop_flag))
            .expect("spawning the poller thread");
        Poller { stop, thread: Some(thread) }
    }
}

impl Drop for Poller {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            mv_core::fault::join(t);
        }
    }
}

struct State {
    vmas: Vec<Vma>,
    threads: BTreeMap<u32, Arc<str>>,
    /// The child processes listed at the last tick, all reported.
    children: BTreeSet<u32>,
    /// The program the process runs, as the last tick saw it (see `Image`).
    image: Option<Image>,
    counters: Counters,
    last_smaps: Option<Instant>,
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

/// mviewer's own executable.
fn own_exe() -> Option<&'static std::path::PathBuf> {
    static EXE: std::sync::OnceLock<Option<std::path::PathBuf>> = std::sync::OnceLock::new();
    EXE.get_or_init(|| std::fs::read_link("/proc/self/exe").ok()).as_ref()
}

impl Image {
    fn of(pid: u32, vmas: &[Vma]) -> Option<Image> {
        let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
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

/// How a process mviewer attached to ended, and a warning that says why it is
/// unknown if it is.
fn attached_end(pid: u32, exit: Option<&ExitWatch>) -> (ExitInfo, Option<String>) {
    let (info, why) = match exit {
        Some(w) => w.info(None),
        None => (ExitInfo::default(), None),
    };
    (info, why.map(|why| format!("pid {pid} ended, and how is unknown: {why}")))
}

/// The end of a process mviewer attached to, as a tick.
fn attached_exit(pid: u32, ts: u64, cfg: &PollConfig) -> Tick {
    let (info, warning) = attached_end(pid, cfg.exit.as_deref());
    Tick::Exited(Event::new(ts, Source::ProcPoll, Body::Exit(info)), warning)
}

/// The events that tell the end: the warning that says why how it ended is
/// unknown, kept as the poller's, then the end itself.
fn end_events(exit: Event, warning: Option<String>) -> Vec<Event> {
    let mut events: Vec<Event> =
        warning.map(|w| Event::warning(exit.ts_ns, Collector::Poller, w)).into_iter().collect();
    events.push(exit);
    events
}

/// Whether a process mviewer attached to still runs: its pidfd says so if
/// it has one, which knows a process whose first thread ended while others
/// go on, and a pid taken by another process since.
fn attached_alive(pid: u32, exit: Option<&ExitWatch>) -> bool {
    match exit.and_then(|w| w.ended()) {
        Some(ended) => !ended,
        None => target::is_alive(pid),
    }
}

fn run(pid: u32, cfg: PollConfig, mut child: Option<Child>, tx: SyncSender<Message>, stop: &AtomicBool) {
    // Its fault stops the address space and the threads only when nothing
    // traces them.
    let stops = if cfg.always_sync { Layers::NONE } else { Layers::of(&[Layer::Mappings, Layer::Threads]) };
    let watch = cfg.exit.clone();
    let finished = mv_core::fault::guard_sending(Collector::Poller, stops, monotonic_ns, &tx, || {
        poll(pid, cfg, &mut child, &tx, stop)
    });
    let finished = finished.unwrap_or_else(|| {
        // The program's end is still told, so that a session that ends
        // with the program does; a launched program goes on until then, or
        // until the session ends, as it would have with the poller.
        let watch = watch.as_deref();
        while !stop.load(Ordering::Relaxed) {
            let exit = match child.as_mut() {
                Some(c) => c.try_wait().ok().flatten().map(|status| (exit_info(status, watch), None)),
                None => (!attached_alive(pid, watch)).then(|| attached_end(pid, watch)),
            };
            if let Some((info, warning)) = exit {
                let end = Event::new(monotonic_ns(), Source::ProcPoll, Body::Exit(info));
                let _ = tx.send(Message::Events(end_events(end, warning)));
                return true;
            }
            thread::sleep(Duration::from_millis(100));
        }
        false
    });
    if !finished && let Some(c) = child.as_mut() {
        terminate(c);
    }
}

/// Polls until stopped, or until the process exits (true).
fn poll(pid: u32, mut cfg: PollConfig, child: &mut Option<Child>, tx: &SyncSender<Message>, stop: &AtomicBool) -> bool {
    let mut st = State {
        vmas: Vec::new(),
        threads: BTreeMap::new(),
        children: BTreeSet::new(),
        image: None,
        counters: Counters::default(),
        last_smaps: None,
        warned: false,
        warned_throttle: false,
        throttled_ticks: 0,
        avg_period: 0.0,
        avg_busy: 0.0,
    };
    loop {
        if stop.load(Ordering::Relaxed) {
            break false;
        }
        if let Some(f) = cfg.fallback.take_if(|f| f.failed.load(Ordering::Acquire)) {
            cfg.interval = f.interval;
            cfg.always_sync = false;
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
            Tick::Exited(event, warning) => {
                let _ = tx.send(Message::Events(end_events(event, warning)));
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
                "a /proc snapshot takes about {:.0} ms; polling slowed to about {:.1} Hz to stay below {:.0}% of a core",
                st.avg_busy * 1000.0,
                1.0 / st.avg_period,
                MAX_DUTY_CYCLE * 100.0
            );
            if tx.send(Message::warning(monotonic_ns(), Collector::Poller, msg)).is_err() {
                break false;
            }
        }
        sleep_unless_stopped(pause, stop, cfg.exit.as_deref());
    }
}

/// How long to sleep after a tick that took `busy`, and whether that is
/// longer than the configured interval would ask for.
fn next_pause(interval: Duration, busy: Duration) -> (Duration, bool) {
    let wanted = interval.saturating_sub(busy);
    let minimum = busy.mul_f64(1.0 / MAX_DUTY_CYCLE - 1.0);
    if minimum > wanted { (minimum, true) } else { (wanted, false) }
}

/// Sleeps `total`, or until stopped, or until the process ends, which its
/// pidfd tells at once (an attached process's).
fn sleep_unless_stopped(total: Duration, stop: &AtomicBool, exit: Option<&ExitWatch>) {
    let step = Duration::from_millis(10);
    let deadline = Instant::now() + total;
    while !stop.load(Ordering::Relaxed) {
        let now = Instant::now();
        if now >= deadline {
            return;
        }
        match exit {
            Some(w) if w.ended().is_some() => {
                if w.wait(step.min(deadline - now)) {
                    return;
                }
            }
            _ => thread::sleep(step.min(deadline - now)),
        }
    }
}

enum Tick {
    Continue(Vec<Event>, Option<String>),
    /// The process ended: its exit, and a warning to give first.
    Exited(Event, Option<String>),
}

fn tick(pid: u32, cfg: &PollConfig, child: &mut Option<Child>, st: &mut State) -> Tick {
    let ts = monotonic_ns();
    let ev = |body| Event::new(ts, Source::ProcPoll, body);

    // In launch mode the child is ours, so its exit status is available
    // (not while the heap walker holds its threads stopped, see `stop`).
    if let Some(c) = child.as_mut()
        && let Ok(Some(status)) = {
            let _lock = crate::stop::wait_lock();
            c.try_wait()
        }
    {
        return Tick::Exited(
            Event::new(ts, Source::Launcher, Body::Exit(exit_info(status, cfg.exit.as_deref()))),
            None,
        );
    }
    // An attached process that ended: its pidfd says so at once, before
    // its pid can name another process.
    if child.is_none() && cfg.exit.as_ref().and_then(|w| w.ended()) == Some(true) {
        return attached_exit(pid, ts, cfg);
    }

    let mut events = Vec::new();
    let mut warning = None;
    // The executable before the maps are read: if it differs after, the
    // program executed another meanwhile, and the snapshot mixes the two
    // (the old program's memory, the new one's executable). Such a
    // snapshot is not compared: the next one is whole. Compared, it
    // reported the exec twice, once for the executable and once more for
    // the new memory the next snapshot showed.
    let exe_before = std::fs::read_link(format!("/proc/{pid}/exe")).ok();
    match target::read_maps(pid) {
        Ok(MapsRead::Live(vmas)) => {
            // The snapshot goes out whole; the reconciler, which knows the
            // model, turns it into corrections (mv_core::reconcile). It is
            // stamped when reading finished and says when reading started,
            // because changes in between may or may not be in it.
            // A new program: an epoch, stamped before the snapshot that shows
            // its memory.
            if let Some(now) = Image::of(pid, &vmas).filter(|now| exe_before.as_ref() == Some(&now.exe)) {
                // A program mviewer launched runs mviewer's own executable
                // until it executes the program: that exec is its start.
                let launch = st.image.as_ref().is_some_and(|before| Some(&before.exe) == own_exe());
                if !launch && st.image.as_ref().is_some_and(|before| before.replaced_by(&now)) {
                    let name = target::read_text(format!("/proc/{pid}/comm")).unwrap_or_default();
                    events.push(ev(Body::Exec { name: name.trim_end().into() }));
                }
                st.image = Some(now);
            }
            if cfg.always_sync || vmas != st.vmas {
                if let Some(shared) = &cfg.publish_maps {
                    shared.publish(&vmas);
                }
                let read = monotonic_ns();
                events.push(Event::new(read, Source::ProcPoll, Body::VmaSync { vmas: vmas.clone(), started_ns: ts }));
            }
            st.vmas = vmas;
            st.warned = false;
        }
        Ok(MapsRead::Gone) => {
            if child.is_some() {
                // A zombie child: its exit status is collected on the next tick.
                return Tick::Continue(events, None);
            }
            if !attached_alive(pid, cfg.exit.as_deref()) {
                return attached_exit(pid, ts, cfg);
            }
        }
        Err(e) => {
            // Report a persistent error once, not ten times a second.
            if !st.warned {
                warning = Some(format!("{e:#}"));
                st.warned = true;
            }
            if child.is_none() && !attached_alive(pid, cfg.exit.as_deref()) {
                return attached_exit(pid, ts, cfg);
            }
        }
    }

    if let Ok(threads) = target::read_threads(pid) {
        events.extend(diff_threads(&st.threads, &threads).into_iter().map(ev));
        st.threads = threads;
        // Child processes, reported when first listed. A pid that leaves the
        // list and comes back belongs to a new child.
        let children = target::read_children(pid, st.threads.keys().copied());
        for (child, name) in &children {
            if !st.children.contains(child) {
                events.push(ev(Body::Fork { child: *child, name: name.clone() }));
            }
        }
        st.children = children.into_iter().map(|(c, _)| c).collect();
    }

    if let Ok(status) = target::read_status(pid)
        && status.counters != st.counters
    {
        st.counters = status.counters;
        events.push(ev(Body::Counters(status.counters)));
    }

    if let Some(every) = cfg.smaps_interval
        && st.last_smaps.is_none_or(|t| t.elapsed() >= every)
    {
        st.last_smaps = Some(Instant::now());
        if let Ok(usage) = target::read_smaps(pid) {
            events.push(ev(Body::Usage(usage)));
        }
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

    #[test]
    fn expensive_ticks_are_throttled_to_the_duty_cycle() {
        let (pause, throttled) = next_pause(Duration::from_millis(100), Duration::from_millis(40));
        assert_eq!(pause, Duration::from_millis(120));
        assert!(throttled);
    }
}
