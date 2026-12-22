//! The recorder thread: a tee between the collectors and the interface.
//!
//! Collectors send their messages to the recorder instead of straight to
//! the interface. The recorder writes every event to the file and then
//! forwards the message unchanged, so recording is exactly what the viewer
//! saw ("recording is a tee of the stream"). If writing fails, for example
//! because the disk is full, the writer ends the file after its last chunk
//! written whole, and the recorder tells the user once and keeps
//! forwarding, so a broken recording never breaks the live view. It counts
//! the events it receives from then on, which the recording does not hold.

use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, SyncSender, TryRecvError, channel};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::Result;
use mlv_core::leaks::Judge;
use mlv_core::{Body, Collector, Event, Layers, Message, Model};

/// A keyframe made outside the recorder, by whoever applies the events
/// (the interface of a live session): the model encoded
/// (`codec::encode_model`), the events it covers, its time, its heap blocks
/// and the frames of its call stacks.
#[derive(Debug)]
pub struct OutsideKeyframe {
    pub raw: Vec<u8>,
    pub applied: u64,
    pub ts: u64,
    pub blocks: u64,
    pub frames: u64,
}

/// What the interface of a live session sends the recorder whose writer
/// keeps no model.
pub enum FromViewer {
    /// A keyframe it was asked for.
    Keyframe(OutsideKeyframe),
    /// The session ends, and the recording is kept: the recorder passes
    /// nothing more on and drops its end of the interface's stream, which
    /// the interface applies to its end before it hands over its model.
    Leaving,
    /// The interface's model, after exactly the events passed on to it,
    /// and a summarizer that holds its timeline: the writer goes on with
    /// them (see [`Writer::take_over`]).
    Model(Box<Model>, Box<dyn Summarizer>),
}

use crate::file::{Header, SavedCopy, SharedIndex, Stopped, Summarizer, Writer, WriterConfig};
use crate::flight::{Flight, FlightConfig, Save};

/// Size counters the interface can show while recording.
#[derive(Debug, Default)]
pub struct RecordingStats {
    /// Bytes the file holds.
    pub bytes: AtomicU64,
    pub raw_bytes: AtomicU64,
    pub events: AtomicU64,
    /// The time of the first event, from which a replay counts (0 before it).
    pub first_ns: AtomicU64,
    /// Once a size limit made the recording give back its oldest part:
    /// the time of the earliest moment it still holds (0 before that).
    pub kept_from_ns: AtomicU64,
    /// Captures of memory contents recorded, and the bytes they copied: a file
    /// that holds contents must say so.
    pub captures: AtomicU64,
    pub captured_bytes: AtomicU64,
    /// What the recorder has to tell the user once nobody watches the
    /// stream any more (the flight recorder; a hand-over that failed), oldest
    /// first: the caller takes them ([`RecordingStats::take_notes`]).
    pub notes: Mutex<Vec<String>>,
    /// Recordings the flight recorder saved.
    pub saves: AtomicU64,
    /// Saves of the flight recorder that failed.
    pub saves_failed: AtomicU64,
    /// Whether the last save failed: what the rolling file still holds is then
    /// saved nowhere else.
    pub unsaved: AtomicBool,
}

impl RecordingStats {
    fn note(&self, text: String) {
        if let Ok(mut notes) = self.notes.lock() {
            notes.push(text);
        }
    }

    /// The flight recorder's notes since the last call.
    pub fn take_notes(&self) -> Vec<String> {
        self.notes.lock().map(|mut n| std::mem::take(&mut *n)).unwrap_or_default()
    }
}

/// A request to save what the recording keeps now, from its start or its
/// earliest moment kept to its latest event, as a recording of its own at
/// `path`, which must not exist yet (see [`Writer::start_save_copy`]).
/// `reply` gets what the copy holds once it is written, or why nothing was
/// saved.
pub struct SaveRequest {
    pub path: PathBuf,
    pub reply: Sender<Result<SavedCopy>>,
}

/// How recording ended, and the model of a recorder whose caller gets no
/// more of the events than `WriterConfig::forward_exit_only` says: the
/// program's end. `None` if the recording stopped before.
type Ended = (Result<()>, Option<Model>);

pub struct Recorder {
    thread: Option<JoinHandle<Ended>>,
    index: SharedIndex,
    path: PathBuf,
    stats: Arc<RecordingStats>,
    saves: Sender<SaveRequest>,
}

impl Recorder {
    /// Creates the file and starts recording everything received on `input`,
    /// forwarding it to `output`. The thread ends, and finishes the file,
    /// when every sender of `input` is gone. With `limit`, the file keeps
    /// at most about that many bytes: once it reaches them, it gives back
    /// the space of its oldest part, a quarter of the limit at a time,
    /// and keeps the latest part (see [`Writer::forget_oldest`]); while a
    /// copy of it is written ([`Recorder::saver`]), it may first pass the
    /// limit by a quarter. Where the file system cannot give back part of a
    /// file, recording stops there instead. The user is told either way.
    /// `cfg` says how the file is created. With `initial`, the recording
    /// starts from that model instead of an empty one (see
    /// [`Writer::start_from`]).
    pub fn spawn(
        path: &Path,
        header: &Header,
        cfg: WriterConfig,
        input: Receiver<Message>,
        output: SyncSender<Message>,
        limit: Option<u64>,
        initial: Option<Model>,
    ) -> Result<Recorder> {
        Recorder::start(path, header, cfg, input, output, limit, initial, None, None)
    }

    /// As [`Recorder::spawn`], as a flight recorder: `path` keeps only the
    /// latest `flight.keep`, and the window is saved to recordings of their own
    /// when a trigger fires (see [`crate::flight`]). What it does is told in
    /// the stats' notes.
    pub fn spawn_flight(
        path: &Path,
        header: &Header,
        cfg: WriterConfig,
        input: Receiver<Message>,
        output: SyncSender<Message>,
        flight: FlightConfig,
    ) -> Result<Recorder> {
        Recorder::start(path, header, cfg, input, output, None, None, None, Some(flight))
    }

    /// As [`Recorder::spawn`], for a live session whose interface applies
    /// every event to a model of its own: the writer keeps none, asks for
    /// keyframes in the stream it passes on (`Message::KeyframeWanted`), and
    /// takes them from `keyframes`. That channel must not be bounded: the
    /// interface answers while this thread may be waiting to pass it events.
    /// When the session ends, the interface of a recording that is kept hands
    /// its model over through it ([`FromViewer::Leaving`]), and the writer
    /// applies the events after.
    pub fn spawn_live(
        path: &Path,
        header: &Header,
        cfg: WriterConfig,
        input: Receiver<Message>,
        output: SyncSender<Message>,
        limit: Option<u64>,
        keyframes: Receiver<FromViewer>,
    ) -> Result<Recorder> {
        Recorder::start(path, header, cfg, input, output, limit, None, Some(keyframes), None)
    }

    #[allow(clippy::too_many_arguments, reason = "the two constructors' arguments, passed on")]
    fn start(
        path: &Path,
        header: &Header,
        cfg: WriterConfig,
        input: Receiver<Message>,
        output: SyncSender<Message>,
        limit: Option<u64>,
        initial: Option<Model>,
        outside: Option<Receiver<FromViewer>>,
        flight: Option<FlightConfig>,
    ) -> Result<Recorder> {
        let exit_only = cfg.forward_exit_only;
        let mut writer = Writer::create(path, header, cfg)?;
        if let Some(model) = initial {
            writer.start_from(model)?;
        }
        if outside.is_some() {
            writer.keyframes_from_outside();
        }
        let index = writer.index();
        let stats = Arc::new(RecordingStats::default());
        let thread_stats = stats.clone();
        let (saves, save_requests) = channel();
        let thread = thread::Builder::new()
            .name("mlv-recorder".into())
            .spawn(move || {
                let flight = flight.map(Flight::new);
                // A panic stops the recording. Its fault goes on in the
                // stream passed on, as a collector's does, so that the
                // session's ledger keeps it, which the recording cannot;
                // that stream goes on without the recording, so that the
                // interface still shows the session. It takes the time of the
                // latest event, so that the stream stays in order. The way on
                // is held in one place, which the loop empties when the
                // interface leaves: a copy kept here would keep the interface's
                // stream open, and its hand-over waits for that stream's end.
                let output = RefCell::new(Some(output));
                let last_ts = Cell::new(0);
                let told = |mut fault: Event| match &*output.borrow() {
                    Some(out) => {
                        fault.ts_ns = last_ts.get();
                        out.send(Message::Events(vec![fault])).is_ok()
                    }
                    None => false,
                };
                let ran = mlv_core::fault::guard(
                    Collector::Recorder,
                    Layers::NONE,
                    || 0,
                    told,
                    || {
                        let streams = Streams { input: &input, output: &output, saves: &save_requests };
                        run(writer, streams, &thread_stats, limit, exit_only, outside, flight, &last_ts)
                    },
                );
                ran.unwrap_or_else(|| {
                    for m in input.iter() {
                        pass_on(&output, m);
                    }
                    let why = "the recorder failed, so the recording has no index, and its last events are missing";
                    (Err(anyhow::anyhow!(why)), None)
                })
            })
            .expect("spawning the recorder thread");
        Ok(Recorder { thread: Some(thread), index, path: path.to_path_buf(), stats, saves })
    }

    pub fn index(&self) -> SharedIndex {
        self.index.clone()
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn stats(&self) -> Arc<RecordingStats> {
        self.stats.clone()
    }

    /// Where to ask for a copy of what the recording keeps (see
    /// [`SaveRequest`]). The recorder serves a request once the batch it
    /// received before is recorded, within 100 ms when nothing arrives.
    pub fn saver(&self) -> Sender<SaveRequest> {
        self.saves.clone()
    }

    /// Waits for the recorder to finish the file (after all senders are
    /// dropped) and reports whether writing succeeded. A recording that
    /// stopped early because writing failed holds a [`Stopped`] in its
    /// error, which says what the file holds and how many events after
    /// those it does not.
    pub fn finish(self) -> Result<()> {
        self.finish_and_model().0
    }

    /// As [`Recorder::finish`], and the program's end, for a caller that
    /// keeps no model (see `WriterConfig::forward_exit_only`), unless the
    /// recording stopped before it.
    pub fn finish_and_model(mut self) -> (Result<()>, Option<Model>) {
        match self.thread.take() {
            Some(t) => t.join().unwrap_or_else(|_| (Err(anyhow::anyhow!("the recorder thread panicked")), None)),
            None => (Ok(()), None),
        }
    }
}

/// What the recorder thread reads and where it passes the stream on.
struct Streams<'a> {
    input: &'a Receiver<Message>,
    output: &'a Out,
    saves: &'a Receiver<SaveRequest>,
}

#[allow(clippy::too_many_arguments)]
fn run(
    mut writer: Writer,
    streams: Streams,
    stats: &RecordingStats,
    limit: Option<u64>,
    exit_only: bool,
    mut outside: Option<Receiver<FromViewer>>,
    mut flight: Option<Flight>,
    last_ts: &Cell<u64>,
) -> Ended {
    let Streams { input, output, saves } = streams;
    // The error that stopped the recording, which `finish` reports: the
    // file holds none of the events received after it, and ends without
    // them.
    let mut failed: Option<anyhow::Error> = None;
    // Every event received, those after the failure included.
    let mut seen = 0u64;
    let mut full = false;
    let mut said_rolling = false;
    // When the flight recorder last gave back what is older than its window,
    // and its saves being written.
    let mut window_kept = Instant::now();
    let mut saving = Saving::default();
    loop {
        let msg = match input.recv_timeout(Duration::from_millis(100)) {
            Ok(msg) => Some(msg),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => break,
        };
        if let Some(Message::Events(events)) = &msg {
            // The time of the latest event, for the recorder's own
            // warnings and its fault.
            last_ts.set(events.iter().fold(last_ts.get(), |t, e| t.max(e.ts_ns)));
            seen += events.len() as u64;
        }
        let mut result = Ok(());
        // What the interface sent: the keyframes it made, before the events
        // after them, and its leaving.
        let mut left = false;
        if let Some(from) = &outside {
            while let Ok(m) = from.try_recv() {
                match m {
                    FromViewer::Keyframe(k) if failed.is_none() && !full && result.is_ok() => {
                        result = writer.add_keyframe(k.raw, k.applied, k.ts, k.blocks, k.frames)
                    }
                    FromViewer::Leaving => {
                        left = true;
                        break;
                    }
                    FromViewer::Keyframe(_) | FromViewer::Model(..) => {}
                }
            }
            if left {
                // Everything recorded so far was passed on: the interface
                // applies it to the end of its stream, then hands over.
                output.borrow_mut().take();
                let recording = failed.is_none() && !full && result.is_ok();
                match take_over(&mut writer, from, recording) {
                    Ok(Some(why)) => stats.note(format!(
                        "the recording has no summary, so a replay has to read all of it to draw the timeline: {why}"
                    )),
                    Ok(None) => {}
                    Err(e) => result = Err(e),
                }
            }
        }
        if left {
            outside = None;
        }
        let mut msg = msg;
        // What the caller gets of the events: all of them, lent to the
        // writer (see `Writer::push_ref`), or only the program's exit and
        // what collection says (losses, warnings, failures, the collection
        // method; a heap walk that left parts out, which say why), the
        // others recorded without a copy.
        let mut kept = None;
        if exit_only && let Some(Message::Events(events)) = &mut msg {
            let said = |b: &Body| {
                matches!(
                    b,
                    Body::Exit(_)
                        | Body::Lost { .. }
                        | Body::Warning { .. }
                        | Body::Fault { .. }
                        | Body::Collection { .. }
                ) || matches!(b, Body::HeapWalk(w) if !w.complete())
            };
            let exit: Vec<Event> = events.iter().filter(|e| said(&e.body)).cloned().collect();
            kept = Some(std::mem::replace(events, exit));
        }
        if stats.first_ns.load(Ordering::Relaxed) == 0 {
            let batch = match (&kept, &msg) {
                (Some(batch), _) | (None, Some(Message::Events(batch))) => batch.first(),
                _ => None,
            };
            stats.first_ns.store(batch.map_or(0, |e| e.ts_ns), Ordering::Relaxed);
        }
        // The flight recorder sees the marks and the program's end in every
        // batch before it is recorded.
        let mut fired = Vec::new();
        if let Some(f) = flight.as_mut() {
            match (&kept, &msg) {
                (Some(batch), _) => fired = f.scan(batch),
                (None, Some(Message::Events(batch))) => fired = f.scan(batch),
                _ => {}
            }
        }
        if failed.is_none() && !full {
            match (&kept, &msg) {
                (Some(_), _) => {
                    for e in kept.take().into_iter().flatten() {
                        let copy = with_copy(&e);
                        result = writer.push(e);
                        if let Some(copy) = copy.filter(|_| result.is_ok()) {
                            result = push_found(&mut writer, &copy);
                        }
                        if result.is_err() {
                            break;
                        }
                    }
                }
                (None, Some(Message::Events(events))) => {
                    // An interface that is there looks through the copy of
                    // a leak scan itself; one that left handed its model
                    // over.
                    let alone = output.borrow().is_none() && !writer.takes_keyframes_from_outside();
                    for e in events {
                        result = writer.push_ref(e);
                        if alone
                            && result.is_ok()
                            && let Some(copy) = with_copy(e)
                        {
                            result = push_found(&mut writer, &copy);
                        }
                        if result.is_err() {
                            break;
                        }
                    }
                }
                _ => {}
            }
            if result.is_ok() {
                result = writer.tick();
            }
            // Giving back the oldest part waits for a copy that reads it
            // (see `Writer::start_save_copy`), and the stream with it. So
            // while one is written, the buffer may pass its limit by a
            // quarter, as it may while it has no keyframe to start from.
            if let Some(limit) = limit
                && writer.bytes_kept() >= if writer.copying() { limit + limit / 4 } else { limit }
                && result.is_ok()
            {
                let size = mlv_core::units::format_size(limit);
                match writer.forget_oldest(limit - limit / 4) {
                    Ok(Some(from)) => {
                        stats.kept_from_ns.store(from, Ordering::Relaxed);
                        if !said_rolling {
                            said_rolling = true;
                            tell(output, || {
                                format!("the rewind buffer is full ({size}). From now on, its oldest part is dropped")
                            });
                        }
                    }
                    // No keyframe to start from yet: try again later.
                    Ok(None) if writer.bytes_kept() < limit + limit / 4 => {}
                    outcome => {
                        full = true;
                        let why = match outcome {
                            Err(e) => format!(" ({e:#})"),
                            _ => String::new(),
                        };
                        warn(
                            output,
                            last_ts.get(),
                            format!(
                                "the recording is full ({size}). memlive still shows new events, but does not save \
                                 them{why}"
                            ),
                        );
                    }
                }
            }
            stats.bytes.store(writer.bytes_kept(), Ordering::Relaxed);
            stats.raw_bytes.store(writer.bytes_raw(), Ordering::Relaxed);
            stats.events.store(writer.events_written(), Ordering::Relaxed);
            let (captures, captured) = writer.captures();
            stats.captures.store(captures, Ordering::Relaxed);
            stats.captured_bytes.store(captured, Ordering::Relaxed);
        }
        // The flight recorder: thresholds against the model, the window,
        // and a save when one is due.
        if let Some(f) = flight.as_mut()
            && failed.is_none()
            && result.is_ok()
        {
            fired.extend(f.check(writer.model()));
            fired.extend(f.signalled());
            if let Some(text) = f.fire(fired, Instant::now()) {
                stats.note(text);
            }
            if window_kept.elapsed() >= WINDOW_EVERY {
                window_kept = Instant::now();
                match writer.forget_before(f.keep_from()) {
                    Ok(Some(from)) => stats.kept_from_ns.store(from, Ordering::Relaxed),
                    Ok(None) => {}
                    Err(e) => result = Err(e.context("the flight recorder could not free its old data")),
                }
            }
            // One save at a time is written, however often a trigger fires:
            // one that comes due meanwhile waits, and what fires in between
            // joins it.
            if !writer.copying()
                && let Some(s) = f.due(Some(Instant::now()))
            {
                saving.start(&mut writer, f, s);
            }
        }
        saving.tell(stats, false);
        if let Err(e) = result {
            warn(output, last_ts.get(), format!("recording stopped: {e:#}"));
            failed = Some(e);
        }
        // Copies asked for, of everything recorded up to here. The
        // interface shows only events recorded first, so a copy holds all
        // that it had shown when it asked.
        for SaveRequest { path, reply } in saves.try_iter() {
            let started = match &failed {
                Some(e) => Err(anyhow::anyhow!("the recording stopped earlier: {e:#}")),
                None => writer.start_save_copy(&path, reply.clone()),
            };
            if let Err(e) = started {
                let _ = reply.send(Err(e));
            }
        }
        if let Some(msg) = msg.filter(|m| !matches!(m, Message::Events(e) if e.is_empty())) {
            pass_on(output, msg);
        }
        // A keyframe asked for goes after the batch that made it due, so
        // that the interface has applied those events when it reads this.
        if outside.is_some()
            && failed.is_none()
            && let Some(at) = writer.keyframe_wanted()
        {
            pass_on(output, Message::KeyframeWanted(at));
        }
    }
    // The end: a save that waits is made now; if none was ever made, the
    // flight recorder says that it kept nothing.
    if let Some(f) = flight.as_mut()
        && failed.is_none()
    {
        if let Some(s) = f.due(None) {
            saving.start(&mut writer, f, s);
        }
        if f.saves() == 0 {
            stats.note("flight recorder: nothing was saved, because no trigger fired".into());
        }
    }
    // After a failure the writer ended the file already, and finishing
    // waits for that; after any other error, it ends it with what it has.
    // It waits for the saves being written too.
    let (finished, model) = writer.finish_and_model();
    saving.tell(stats, true);
    match failed {
        Some(e) => {
            let e = match e.downcast::<Stopped>() {
                Ok(s) => anyhow::Error::new(Stopped { after: seen.saturating_sub(s.events), ..s }),
                Err(e) => e,
            };
            (Err(e.context("recording stopped")), None)
        }
        None => (finished, exit_only.then_some(model)),
    }
}

/// `e`, if it carries the copy of the program's memory made at its exit.
fn with_copy(e: &Event) -> Option<Event> {
    matches!(&e.body, Body::ExitScan(scan) if scan.image().is_some()).then(|| e.clone())
}

/// Looks through the copy `e` carries, which `writer` has recorded, with the
/// model it keeps, and records what the copy held: no one else has a model
/// to do it with. The recording waits for it, with the program gone.
fn push_found(writer: &mut Writer, e: &Event) -> Result<()> {
    match Judge::of(writer.model().heap(), e) {
        Some(judge) => writer.push(judge.run()),
        None => Ok(()),
    }
}

/// How often the flight recorder gives back what is older than its window.
const WINDOW_EVERY: Duration = Duration::from_secs(1);

/// Where everything the recorder reads goes on to, until the viewer is
/// gone.
type Out = RefCell<Option<SyncSender<Message>>>;

/// Sends `msg` on to the viewer, if there is one still. A viewer that quit
/// is gone for good; the recording goes on until the collectors stop.
fn pass_on(output: &Out, msg: Message) {
    let mut out = output.borrow_mut();
    if out.as_ref().is_some_and(|o| o.send(msg).is_err()) {
        *out = None;
    }
}

/// Warns the viewer, if there is one still.
fn tell(output: &Out, text: impl FnOnce() -> String) {
    if let Some(out) = &*output.borrow() {
        let _ = out.send(Message::Warning(text()));
    }
}

/// Warns the viewer, if there is one still, with a warning of the
/// recorder's for the session's ledger: counted, listed in Help, at exit and in
/// the log of `--log`, where [`tell`] only shows a line. Only once the
/// recording keeps no more events: the viewer applies the warning as an event
/// the recording does not hold, so that its positions would no longer be the
/// recording's.
fn warn(output: &Out, ts: u64, text: String) {
    if let Some(out) = &*output.borrow() {
        let _ = out.send(Message::warning(ts, Collector::Recorder, text));
    }
}

/// The interface of a live session leaves: it applies what was passed on to it,
/// answering the keyframe requests in it, until its stream ends, then hands
/// over its model and timeline, which the writer takes over while `recording`.
/// Waits for that. Returns why the writer goes on without a model, if it does,
/// or the error that stops the recording.
fn take_over(writer: &mut Writer, from: &Receiver<FromViewer>, recording: bool) -> Result<Option<String>> {
    loop {
        match from.recv() {
            Ok(FromViewer::Keyframe(k)) if recording => {
                writer.add_keyframe(k.raw, k.applied, k.ts, k.blocks, k.frames)?
            }
            Ok(FromViewer::Model(model, summary)) if recording => {
                return Ok(writer.take_over(*model, summary).err().map(|e| format!("{e:#}")));
            }
            Ok(FromViewer::Model(..)) => return Ok(None),
            Ok(FromViewer::Keyframe(_) | FromViewer::Leaving) => {}
            Err(_) if recording => return Ok(Some("the interface ended without handing its model over".into())),
            Err(_) => return Ok(None),
        }
    }
}

/// The flight recorder's saves being written, oldest first: each is a copy
/// of its window, which a thread of its own writes while recording goes on
/// (see [`Writer::start_save_since`]).
#[derive(Default)]
struct Saving(Vec<BeingSaved>);

/// A save being written.
struct BeingSaved {
    save: Save,
    /// The path it was asked for, for when it fails.
    path: PathBuf,
    outcome: Receiver<Result<SavedCopy>>,
}

impl Saving {
    fn start(&mut self, writer: &mut Writer, flight: &Flight, save: Save) {
        let (reply, outcome) = channel();
        let path = flight.config().output.clone();
        if let Err(e) = writer.start_save_since(&path, save.number, save.from_ns, reply.clone()) {
            let _ = reply.send(Err(e));
        }
        self.0.push(BeingSaved { save, path, outcome });
    }

    /// Tells the user of each save that is written what it holds and why it
    /// was made, or why there is none; with `wait`, of every save, once it
    /// is written.
    fn tell(&mut self, stats: &RecordingStats, wait: bool) {
        self.0.retain(|BeingSaved { save, path, outcome }| {
            let written = if wait { outcome.recv().map_err(TryRecvError::from) } else { outcome.try_recv() };
            let outcome = match written {
                Ok(outcome) => outcome,
                Err(TryRecvError::Empty) => return true,
                Err(TryRecvError::Disconnected) => Err(anyhow::anyhow!("the thread that copies the recording stopped")),
            };
            stats.unsaved.store(outcome.is_err(), Ordering::Relaxed);
            match outcome {
                Ok(copy) => {
                    let path = copy.path.display();
                    stats.note(format!(
                        "flight recorder: saved {:.1} s ({} events, {}) to {path}. To replay them: memlive replay \
                         {path} ({})",
                        copy.to_ns.saturating_sub(copy.from_ns) as f64 / 1e9,
                        copy.events,
                        mlv_core::units::format_size(copy.bytes),
                        save.why.join("; ")
                    ));
                    // Whoever sees the count finds the message.
                    stats.saves.fetch_add(1, Ordering::Release);
                }
                Err(e) => {
                    stats.note(format!("flight recorder: saving to {} failed: {e:#}", path.display()));
                    stats.saves_failed.fetch_add(1, Ordering::Release);
                }
            }
            false
        });
    }
}
