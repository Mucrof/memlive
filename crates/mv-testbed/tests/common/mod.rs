#![allow(dead_code, reason = "each test uses a part of the pipeline")]

//! The collection pipeline mviewer runs, in-process, for the tests that
//! trace a testbed program with eBPF (they need root).

use std::sync::mpsc::Receiver;
use std::time::Duration;

use mv_core::reconcile::Reconciler;
use mv_core::sequencer::Sequencer;
use mv_core::{Body, Event, Message, Model, Source};
use mv_proc::clock::monotonic_ns;
use mv_proc::target::{MapsRead, read_maps};

pub fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

pub fn snapshot(pid: u32) -> Event {
    let started = monotonic_ns();
    let MapsRead::Live(vmas) = read_maps(pid).expect("reading maps") else { panic!("target gone") };
    Event::new(monotonic_ns(), Source::ProcPoll, Body::VmaSync { vmas, started_ns: started })
}

/// Sequencer, reconciler and model, as in mviewer.
pub struct Pipeline {
    seq: Sequencer,
    rec: Reconciler,
    pub model: Model,
    /// Every address-space change and sync that reached the model.
    pub history: Vec<Event>,
    pub events: usize,
    /// Copies the model at each fork, as the interface does for a child
    /// followed from its fork (see `Model::inherit`).
    pub snapshot_forks: bool,
    /// Those copies, by child.
    pub forks: Vec<(u32, Model)>,
}

impl Pipeline {
    pub fn new() -> Pipeline {
        Pipeline::from_model(Model::default())
    }

    /// A pipeline whose model starts as `model` (a forked child's).
    pub fn from_model(model: Model) -> Pipeline {
        Pipeline {
            seq: Sequencer::new(mv_core::sequencer::window_ns()),
            rec: Reconciler::default(),
            model,
            history: Vec::new(),
            events: 0,
            snapshot_forks: false,
            forks: Vec::new(),
        }
    }

    pub fn feed(&mut self, events: Vec<Event>, flush: bool) {
        self.events += events.len();
        let now = monotonic_ns();
        let mut released: Vec<Event> = events.into_iter().filter_map(|e| self.seq.push(e, now)).collect();
        if flush {
            self.seq.flush(&mut released);
        } else {
            self.seq.release(monotonic_ns(), &mut released);
        }
        let mut out = Vec::new();
        released.into_iter().for_each(|e| self.rec.pass(e, &mut out));
        self.history
            .extend(out.iter().filter(|e| e.body.changes_vmas() || matches!(e.body, Body::Synced { .. })).cloned());
        for e in out {
            let fork = match &e.body {
                Body::Fork { child, .. }
                    if self.snapshot_forks && !self.model.children().iter().any(|c| c.pid == *child) =>
                {
                    Some(*child)
                }
                _ => None,
            };
            let (tid, ts) = (e.tid, e.ts_ns);
            self.model.apply(e);
            if let Some(child) = fork {
                self.forks.push((child, self.model.inherit(child, tid, ts)));
            }
        }
    }

    /// Processes what arrives during `time` (stack pointer samples and
    /// memory counters keep arriving even when the target is quiet), then
    /// releases everything the sequencer holds. Panics on a tracer warning.
    pub fn settle(&mut self, rx: &Receiver<Message>, time: Duration) {
        self.pump(rx, time);
        self.feed(Vec::new(), true);
    }

    /// Processes what arrives during `time`, keeping in the sequencer what
    /// is younger than its window, as mviewer does while the target runs.
    /// Sources with several rings (the agent has one per thread) deliver
    /// events out of order across rings; only the window sorts them.
    pub fn pump(&mut self, rx: &Receiver<Message>, time: Duration) {
        let end = std::time::Instant::now() + time;
        while let Some(left) = end.checked_duration_since(std::time::Instant::now()) {
            match rx.recv_timeout(left) {
                Ok(Message::Events(batch)) => self.feed(batch, false),
                Ok(Message::Warning(w)) => panic!("tracer warning: {w}"),
                Ok(Message::KeyframeWanted(_)) => {}
                Err(_) => break,
            }
        }
        self.feed(Vec::new(), false);
    }
}

/// How long a storm of the testbed runs: `seconds`, times MV_STORM_SCALE
/// on a slow machine (the emulated arm64 one runs it about a tenth as fast,
/// and starts eBPF tracing in seconds).
#[allow(dead_code, reason = "not every test that includes this module runs a storm")]
pub fn storm_seconds(seconds: u64) -> String {
    let scale = std::env::var("MV_STORM_SCALE").ok().and_then(|s| s.parse::<u64>().ok()).unwrap_or(1).max(1);
    (seconds * scale).to_string()
}
