//! The polling collector: periodic `/proc` snapshots turned into events.
//!
//! Every tick the poller reads the mapping list, the thread list and the
//! status counters, diffs them against the previous tick and sends only what
//! changed. `smaps`, which is much more expensive for the kernel to produce
//! because it walks the target's page tables, is read on a slower schedule.

use std::collections::BTreeMap;
use std::process::Child;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use mv_core::reconcile::{diff_threads, diff_vmas};
use mv_core::{Body, Counters, Event, ExitInfo, Source, Vma};

use crate::clock::monotonic_ns;
use crate::launch::terminate;
use crate::target::{self, MapsRead};

#[derive(Clone, Copy, Debug)]
pub struct PollConfig {
    /// How often maps, threads and counters are sampled.
    pub interval: Duration,
    /// How often smaps is sampled; `None` disables it.
    pub smaps_interval: Option<Duration>,
}

impl Default for PollConfig {
    fn default() -> Self {
        PollConfig { interval: Duration::from_millis(100), smaps_interval: Some(Duration::from_secs(2)) }
    }
}

/// What the poller sends to the UI.
#[derive(Debug)]
pub enum PollMessage {
    Events(Vec<Event>),
    /// Something went wrong but polling continues (for example, a transient
    /// permission error after the target executed a setuid program).
    Warning(String),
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
    pub fn spawn(pid: u32, cfg: PollConfig, child: Option<Child>, tx: Sender<PollMessage>) -> Poller {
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
            let _ = t.join();
        }
    }
}

struct State {
    vmas: Vec<Vma>,
    threads: BTreeMap<u32, Arc<str>>,
    counters: Counters,
    last_smaps: Option<Instant>,
    warned: bool,
}

fn exit_info(status: std::process::ExitStatus) -> ExitInfo {
    use std::os::unix::process::ExitStatusExt;
    ExitInfo { code: status.code(), signal: status.signal() }
}

fn run(pid: u32, cfg: PollConfig, mut child: Option<Child>, tx: Sender<PollMessage>, stop: &AtomicBool) {
    let mut st = State {
        vmas: Vec::new(),
        threads: BTreeMap::new(),
        counters: Counters::default(),
        last_smaps: None,
        warned: false,
    };
    let finished = loop {
        if stop.load(Ordering::Relaxed) {
            break false;
        }
        match tick(pid, &cfg, &mut child, &mut st) {
            Tick::Continue(events, warning) => {
                if let Some(w) = warning
                    && tx.send(PollMessage::Warning(w)).is_err()
                {
                    break false;
                }
                if !events.is_empty() && tx.send(PollMessage::Events(events)).is_err() {
                    break false;
                }
            }
            Tick::Exited(event) => {
                let _ = tx.send(PollMessage::Events(vec![event]));
                break true;
            }
        }
        sleep_unless_stopped(cfg.interval, stop);
    };
    if !finished && let Some(c) = child.as_mut() {
        terminate(c);
    }
}

fn sleep_unless_stopped(total: Duration, stop: &AtomicBool) {
    let step = Duration::from_millis(10);
    let deadline = Instant::now() + total;
    while !stop.load(Ordering::Relaxed) {
        let now = Instant::now();
        if now >= deadline {
            return;
        }
        thread::sleep(step.min(deadline - now));
    }
}

enum Tick {
    Continue(Vec<Event>, Option<String>),
    Exited(Event),
}

fn tick(pid: u32, cfg: &PollConfig, child: &mut Option<Child>, st: &mut State) -> Tick {
    let ts = monotonic_ns();
    let ev = |body| Event::new(ts, Source::ProcPoll, body);

    // In launch mode the child is ours, so its exit status is available.
    if let Some(c) = child.as_mut()
        && let Ok(Some(status)) = c.try_wait()
    {
        return Tick::Exited(Event::new(ts, Source::Launcher, Body::Exit(exit_info(status))));
    }

    let mut events = Vec::new();
    let mut warning = None;
    match target::read_maps(pid) {
        Ok(MapsRead::Live(vmas)) => {
            events.extend(diff_vmas(&st.vmas, &vmas).into_iter().map(ev));
            st.vmas = vmas;
            st.warned = false;
        }
        Ok(MapsRead::Gone) => {
            if child.is_some() {
                // A zombie child: its exit status is collected on the next tick.
                return Tick::Continue(events, None);
            }
            if !target::is_alive(pid) {
                return Tick::Exited(ev(Body::Exit(ExitInfo::default())));
            }
        }
        Err(e) => {
            // Report a persistent error once, not ten times a second.
            if !st.warned {
                warning = Some(format!("{e:#}"));
                st.warned = true;
            }
            if !target::is_alive(pid) && child.is_none() {
                return Tick::Exited(ev(Body::Exit(ExitInfo::default())));
            }
        }
    }

    if let Ok(threads) = target::read_threads(pid) {
        events.extend(diff_threads(&st.threads, &threads).into_iter().map(ev));
        st.threads = threads;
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
