//! The sequencer thread: collectors send into it, it sends events on in
//! timestamp order (see `mv_core::sequencer` for how and why), with /proc
//! snapshots replaced by the corrections they call for
//! (`mv_core::reconcile::Reconciler`).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use mv_core::Message;
use mv_core::reconcile::Reconciler;
use mv_core::sequencer::Sequencer;

use crate::clock::monotonic_ns;

/// How often held events are checked for release when nothing arrives.
const TICK: Duration = Duration::from_millis(10);

/// Counters the interface and `doctor` can show.
#[derive(Debug, Default)]
pub struct SequencerStats {
    pub stragglers: AtomicU64,
}

/// Runs until every sender of `input` is gone, then releases what it still
/// holds and returns.
pub fn spawn(
    input: Receiver<Message>,
    output: SyncSender<Message>,
    window_ns: u64,
) -> (JoinHandle<()>, Arc<SequencerStats>) {
    spawn_from(input, output, window_ns, Reconciler::default())
}

/// As [`spawn`], with `reconciler` (one that starts from a forked child's
/// inherited address space, see `Reconciler::with_shadow`).
pub fn spawn_from(
    input: Receiver<Message>,
    output: SyncSender<Message>,
    window_ns: u64,
    reconciler: Reconciler,
) -> (JoinHandle<()>, Arc<SequencerStats>) {
    let stats = Arc::new(SequencerStats::default());
    let shared = stats.clone();
    let handle = thread::Builder::new()
        .name("mv-sequencer".into())
        .spawn(move || run(input, output, window_ns, reconciler, &shared))
        .expect("spawning the sequencer thread");
    (handle, stats)
}

fn run(
    input: Receiver<Message>,
    output: SyncSender<Message>,
    window_ns: u64,
    mut reconciler: Reconciler,
    stats: &SequencerStats,
) {
    let mut seq = Sequencer::new(window_ns);
    let mut released = Vec::new();
    let mut out = Vec::new();
    loop {
        let done = match input.recv_timeout(TICK) {
            Ok(Message::Events(events)) => {
                // Stragglers go out right away, before anything held.
                let now = monotonic_ns();
                released.extend(events.into_iter().filter_map(|e| seq.push(e, now)));
                false
            }
            Ok(warning @ Message::Warning(_)) => {
                if output.send(warning).is_err() {
                    return;
                }
                false
            }
            Err(RecvTimeoutError::Timeout) => false,
            Err(RecvTimeoutError::Disconnected) => true,
        };
        if done {
            seq.flush(&mut released);
        } else {
            seq.release(monotonic_ns(), &mut released);
        }
        for e in released.drain(..) {
            reconciler.pass(e, &mut out);
        }
        stats.stragglers.store(seq.stragglers(), Ordering::Relaxed);
        if !out.is_empty() && output.send(Message::Events(std::mem::take(&mut out))).is_err() {
            return;
        }
        if done {
            return;
        }
    }
}
