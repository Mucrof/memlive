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
}

impl Pipeline {
    pub fn new() -> Pipeline {
        Pipeline {
            seq: Sequencer::new(mv_core::sequencer::DEFAULT_WINDOW_NS),
            rec: Reconciler::default(),
            model: Model::default(),
            history: Vec::new(),
            events: 0,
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
        out.into_iter().for_each(|e| self.model.apply(e));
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
                Err(_) => break,
            }
        }
        self.feed(Vec::new(), false);
    }
}
