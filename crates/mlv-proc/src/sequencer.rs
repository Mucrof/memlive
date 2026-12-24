//! The sequencer thread: collectors send into it, it sends events on in
//! timestamp order (see `mlv_core::sequencer` for how and why), with /proc
//! snapshots replaced by the corrections they call for
//! (`mlv_core::reconcile::Reconciler`). It tells the residency scanner where
//! those events make the model lose the pages scanned, and the poller when
//! they call for another snapshot (`SharedMaps`).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use mlv_core::reconcile::Reconciler;
use mlv_core::sequencer::Sequencer;
use mlv_core::{Body, Collector, Event, Layer, Layers, MAX_BATCH, Message};

use crate::clock::monotonic_ns;
use crate::residency::SharedMaps;

/// How long the sequencer waits at most while its window is full.
const TICK: Duration = Duration::from_millis(10);

/// How long to wait for input before the first event held is due, at
/// `now_ns`: until then, or for ever with nothing held. Each wake costs the
/// thread tens of microseconds on a virtual machine (see `crate::pause`):
/// waking every 10 ms to look would cost 0.3% of a core while the program
/// sleeps.
fn wait_for(next_due: Option<u64>, now_ns: u64) -> Option<Duration> {
    next_due.map(|due| Duration::from_nanos(due.saturating_sub(now_ns)))
}

/// Most events the reorder window holds. Each waits its window (60 ms)
/// after it arrives, so the window holds what arrives in that time: 300 000
/// events at the 5 million a second aimed for, about 36 MiB. A collector that
/// delivers faster in a burst (the preload agent's reader empties full rings at
/// over 10 million a second) would fill it without bound; at this many the
/// sequencer takes no more input until the oldest are due, and the collectors
/// wait, as for a full channel (precision first).
const MAX_HELD: usize = 1 << 19;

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
    spawn_from(input, output, window_ns, Reconciler::default(), Arc::default())
}

/// As [`spawn`], with `reconciler` (one that starts from a forked child's
/// inherited address space, see `Reconciler::with_shadow`), telling the
/// residency scanner and the poller through `maps` what to send again.
pub fn spawn_from(
    input: Receiver<Message>,
    output: SyncSender<Message>,
    window_ns: u64,
    reconciler: Reconciler,
    maps: Arc<SharedMaps>,
) -> (JoinHandle<()>, Arc<SequencerStats>) {
    let stats = Arc::new(SequencerStats::default());
    let shared = stats.clone();
    let handle = thread::Builder::new()
        .name("mlv-sequencer".into())
        .spawn(move || {
            // Every event goes through it: its fault stops every layer, and
            // goes straight to its output.
            let fault_out = output.clone();
            mlv_core::fault::guard_sending(
                Collector::Sequencer,
                Layers::of(&Layer::ALL),
                monotonic_ns,
                &fault_out,
                || run(input, output, window_ns, reconciler, &maps, &shared),
            );
        })
        .expect("spawning the sequencer thread");
    (handle, stats)
}

fn run(
    input: Receiver<Message>,
    output: SyncSender<Message>,
    window_ns: u64,
    mut reconciler: Reconciler,
    maps: &SharedMaps,
    stats: &SequencerStats,
) {
    let mut seq = Sequencer::new(window_ns);
    let mut released = Vec::new();
    loop {
        if seq.held() >= MAX_HELD {
            // The window is full: wait for its first event to be due, and
            // leave the input where it is.
            let wait = seq.next_due().map_or(0, |due| due.saturating_sub(monotonic_ns()));
            thread::sleep(Duration::from_nanos(wait).min(TICK));
        }
        let received = if seq.held() >= MAX_HELD {
            Err(RecvTimeoutError::Timeout)
        } else {
            match wait_for(seq.next_due(), monotonic_ns()) {
                Some(wait) => input.recv_timeout(wait),
                None => input.recv().map_err(|_| RecvTimeoutError::Disconnected),
            }
        };
        let done = match received {
            Ok(Message::Events(events)) => {
                // Stragglers go out right away, before anything held, in
                // time order rather than the collector's.
                seq.push_batch(events, monotonic_ns(), &mut released);
                false
            }
            Ok(passed @ (Message::Warning(_) | Message::KeyframeWanted(_))) => {
                if output.send(passed).is_err() {
                    return;
                }
                false
            }
            Err(RecvTimeoutError::Timeout) => false,
            Err(RecvTimeoutError::Disconnected) => true,
        };
        stats.stragglers.store(seq.stragglers(), Ordering::Relaxed);
        let now = if done { u64::MAX } else { monotonic_ns() };
        if !pass_on(&mut seq, &mut released, now, &mut reconciler, &output) || done {
            return;
        }
        // Once the events are on their way: a scan made from now on is
        // stamped later, and follows them.
        maps.rescan(&reconciler.take_rescan());
        maps.set_uncompared(reconciler.uncompared());
        if reconciler.take_look() {
            maps.look_again();
        }
    }
}

/// Sends the stragglers in `late`, then what `seq` releases by `now_ns`,
/// with the /proc snapshots among them replaced by their corrections;
/// false once the output is gone.
///
/// What a window releases at once can be hundreds of thousands of events;
/// the stages after this one hold a few messages each, and count on
/// messages of at most MAX_BATCH events to stay small. Each message is the
/// vector the sequencer releases into, made with room for as many, and
/// goes on as it is unless it holds a snapshot: an event is moved once on
/// its way out, and no message grows by doubling.
fn pass_on(
    seq: &mut Sequencer,
    late: &mut Vec<Event>,
    now_ns: u64,
    reconciler: &mut Reconciler,
    output: &SyncSender<Message>,
) -> bool {
    if !reconciled(late.drain(..), reconciler, output) {
        return false;
    }
    while seq.next_due().is_some_and(|due| due <= now_ns) {
        let mut batch = Vec::with_capacity(seq.held().min(MAX_BATCH));
        seq.release_at_most(now_ns, &mut batch, MAX_BATCH);
        if batch.iter().any(|e| matches!(e.body, Body::VmaSync(_))) {
            if !reconciled(batch.into_iter(), reconciler, output) {
                return false;
            }
            continue;
        }
        for e in &batch {
            reconciler.observe(e);
        }
        if output.send(Message::Events(batch)).is_err() {
            return false;
        }
    }
    true
}

/// Sends `events` through `reconciler`, in messages of at most MAX_BATCH
/// events; false once the output is gone.
fn reconciled(events: impl Iterator<Item = Event>, reconciler: &mut Reconciler, output: &SyncSender<Message>) -> bool {
    let mut out = Vec::new();
    for e in events {
        reconciler.pass(e, &mut out);
        if out.len() >= MAX_BATCH && output.send(Message::Events(std::mem::take(&mut out))).is_err() {
            return false;
        }
    }
    out.is_empty() || output.send(Message::Events(out)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use mlv_core::{Body, Event, Source, VmaSnapshot};

    /// The scanner is told where the events that went out made the model lose
    /// the pages scanned, whatever they came with.
    #[test]
    fn the_scanner_is_told_where_the_model_lost_the_pages() {
        let vma = |start: u64, end: u64| {
            crate::parse::parse_maps_line(&format!("{start:x}-{end:x} rw-p 00000000 00:00 0")).unwrap()
        };
        let (tx, rx) = mlv_core::pipeline();
        let (out_tx, _out_rx) = std::sync::mpsc::sync_channel(16);
        let maps = Arc::new(SharedMaps::default());
        let (handle, _) = spawn_from(rx, out_tx, 0, Reconciler::default(), maps.clone());
        let mapped = Event::new(monotonic_ns(), Source::Agent, Body::map(vma(0x1000, 0x3000)));
        let usage = Event::new(monotonic_ns(), Source::ProcPoll, Body::Usage(Vec::new()));
        tx.send(Message::Events(vec![mapped, usage])).unwrap();
        let vmas = vec![vma(0x1000, 0x3000), vma(0x8000, 0x9000)];
        let snapshot = VmaSnapshot { vmas, started_ns: monotonic_ns(), calls: Vec::new() };
        let snapshot = Body::VmaSync(Box::new(snapshot));
        tx.send(Message::Events(vec![Event::new(monotonic_ns(), Source::ProcPoll, snapshot)])).unwrap();
        drop(tx);
        handle.join().unwrap();
        assert_eq!(maps.take_rescan().iter().collect::<Vec<_>>(), [(0x1000, 0x3000), (0x8000, 0x9000)]);
    }

    /// The poller sleeps for up to two seconds. A program that executes another ends that
    /// sleep, so that the new program's mappings are read at once.
    #[test]
    fn the_poller_is_woken_when_the_program_executes_another() {
        let (tx, rx) = mlv_core::pipeline();
        let (out_tx, _out_rx) = std::sync::mpsc::sync_channel(16);
        let (maps, pause) = (Arc::new(SharedMaps::default()), Arc::new(crate::pause::Pause::new()));
        maps.polled_after(pause.clone());
        let (handle, _) = spawn_from(rx, out_tx, 0, Reconciler::default(), maps);
        let exec = Event::new(monotonic_ns(), Source::Ebpf, Body::Exec { name: "next".into() });
        let slept = std::time::Instant::now();
        tx.send(Message::Events(vec![exec])).unwrap();
        pause.sleep(Duration::from_secs(20), None);
        assert!(slept.elapsed() < Duration::from_secs(10), "nothing woke it");
        drop(tx);
        handle.join().unwrap();
    }

    /// An event alone leaves once its window is over, with nothing more
    /// arriving to wake the sequencer: it waits for that time, not for
    /// input alone.
    #[test]
    fn an_event_alone_leaves_when_its_window_is_over() {
        let (tx, rx) = mlv_core::pipeline();
        let (out_tx, out_rx) = std::sync::mpsc::sync_channel(16);
        let window = Duration::from_millis(100);
        let (handle, _) = spawn(rx, out_tx, window.as_nanos() as u64);
        let sent = std::time::Instant::now();
        tx.send(Message::Events(vec![Event::new(monotonic_ns(), Source::Agent, Body::Mark { label: "x".into() })]))
            .unwrap();
        let got = out_rx.recv_timeout(Duration::from_secs(5));
        let took = sent.elapsed();
        assert!(matches!(got, Ok(Message::Events(ref e)) if e.len() == 1), "{got:?}");
        assert!(took >= window && took < Duration::from_secs(2), "released after {took:?}");
        drop(tx);
        handle.join().unwrap();
    }

    /// Far more than a window's worth arriving at once leaves in order, in
    /// messages no larger than the pipeline's batches: the stages after the
    /// sequencer hold a few messages each and stay small only so.
    #[test]
    fn a_flood_leaves_in_order_and_in_bounded_batches() {
        let (tx, rx) = mlv_core::pipeline();
        let (out_tx, out_rx) = std::sync::mpsc::sync_channel(1 << 20);
        // A window long enough that the flood fills it: the sequencer then
        // waits for its first events to be due before taking more.
        let (handle, _) = spawn(rx, out_tx, 200_000_000);
        let total = MAX_HELD + 3 * MAX_BATCH + 17;
        let start = monotonic_ns();
        let feeder = thread::spawn(move || {
            let mut sent = 0;
            while sent < total {
                let n = MAX_BATCH.min(total - sent);
                let batch = (sent..sent + n)
                    .map(|i| Event::new(start + i as u64, Source::Agent, Body::Mark { label: "x".into() }))
                    .collect();
                tx.send(Message::Events(batch)).unwrap();
                sent += n;
            }
        });
        let (mut seen, mut last) = (0, 0);
        for msg in out_rx {
            let Message::Events(events) = msg else { continue };
            assert!(events.len() <= MAX_BATCH, "a message of {} events", events.len());
            for e in events {
                assert!(e.ts_ns >= last, "out of order");
                last = e.ts_ns;
                seen += 1;
            }
        }
        feeder.join().unwrap();
        handle.join().unwrap();
        assert_eq!(seen, total);
    }
}
