//! The interface's part in the leak scan at the program's exit: its model is
//! the one that knows the program's blocks, so it looks through the copy of
//! the program's memory (see `mlv_core::leaks`), in a thread beside it, and
//! puts what the copy held into the stream, where the recording keeps it.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::time::{Duration, Instant};

use mlv_core::heap::StackId;
use mlv_core::leaks::{Judge, Outcome};
use mlv_core::{Body, Event, Message};

use crate::app::App;
use crate::heap_end::HeapEnd;
use crate::history::Timeline;

/// The bytes and blocks that leaked, by the call stack that allocated them.
pub(crate) type LeakedStacks = HashMap<StackId, (u64, u64)>;

/// How long an interface that leaves waits for room to send what it found.
const SEND_REST: Duration = Duration::from_secs(1);

impl App {
    /// The model has come to `e`: if that is the copy made at the program's
    /// exit, a thread looks through it. What it held, once the stream brings
    /// it, is told on the status line.
    pub(super) fn exit_scanned(&mut self, e: &Event) {
        let Body::ExitScan(scan) = &e.body else { return };
        if let Outcome::Found(_) = &scan.outcome {
            self.judged = None;
            self.set_status(scan.describe());
            return;
        }
        let Some(judge) = Judge::of(self.live.heap(), e) else { return };
        let (tx, rx) = channel();
        let spawned = std::thread::Builder::new().name("mlv-leaks".into()).spawn(move || {
            let _ = tx.send(judge.run());
            crate::bell::wake();
        });
        match spawned {
            Ok(_) => self.judging = Some(rx),
            Err(e) => self.set_status(format!("memlive cannot look for leaks when the program exits: {e}")),
        }
    }

    /// Takes what the copy held, once the thread has looked through it;
    /// true if it has.
    pub(super) fn poll_judged(&mut self) -> bool {
        let Some(rx) = &self.judging else { return false };
        match rx.try_recv() {
            Ok(found) => self.take_judged(found),
            Err(TryRecvError::Empty) => return false,
            Err(TryRecvError::Disconnected) => self.judging = None,
        }
        true
    }

    /// Waits for a thread that still looks through a copy: it takes as long
    /// as reading the copy, and the session ends with what it finds.
    pub(super) fn finish_judging(&mut self) {
        if let Some(found) = self.judging.as_ref().and_then(|rx| rx.recv().ok()) {
            self.take_judged(found);
        }
        self.judging = None;
    }

    fn take_judged(&mut self, found: Event) {
        self.judging = None;
        if let Body::ExitScan(scan) = &found.body {
            self.judged = Some(scan.clone());
        }
        self.report(found.body);
    }

    /// As the session ends without handing its model over: sends what it
    /// found and has not sent yet into the stream, taking what comes on
    /// `stream` meanwhile, so that the stages before have room.
    pub(crate) fn send_rest(&mut self, stream: &Receiver<Message>) {
        let until = Instant::now() + SEND_REST;
        while !self.outbox.is_empty() && Instant::now() < until {
            stream.try_iter().for_each(|msg| self.ingest(msg));
            self.flush_outbox();
            if !self.outbox.is_empty() {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }

    /// What the program's heap held as it ended, for the report after exit:
    /// `None` while it runs, or if its allocations were not traced. `timeline` is
    /// the program's.
    pub(super) fn heap_at_end(&self, timeline: &Timeline) -> Option<HeapEnd> {
        let scan = self.judged.as_deref().or(self.live.exit_scan().map(Arc::as_ref));
        HeapEnd::once_ended(&self.live, scan, timeline)
    }

    /// What leaked by the latest leak scan the view knows of, and which that
    /// was, in a few words: the one at the program's exit, or one asked for
    /// with `R`.
    pub(crate) fn leaked_stacks(&self) -> Option<(LeakedStacks, String)> {
        if let Some(scan) = self.view().exit_scan()
            && let Outcome::Found(leaks) = &scan.outcome
        {
            let by_stack = leaks.stacks.iter().map(|(s, h)| (*s, (h.bytes, h.blocks))).collect();
            return Some((by_stack, "scan at the exit".into()));
        }
        let (ts, blocks) = self.leaks.as_ref()?;
        let by_stack = crate::heapview::leaked_by_stack(self.view().heap(), blocks);
        Some((by_stack, format!("scan at +{:.1}s", self.timeline.rel(*ts))))
    }
}
