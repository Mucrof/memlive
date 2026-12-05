//! Collecting and viewing in two processes: `sudo mviewer serve PID` runs the
//! collectors, with the privileges eBPF and ptrace need, and serves their
//! stream on a Unix socket that belongs to the user who ran sudo; `mviewer view
//! SOCKET` runs the interface as that user. The interface then has the user's
//! terminal settings and environment, and writes its rewind buffer as the user,
//! in the user's runtime directory.
//!
//! `mviewer serve -- PROGRAM` starts a program instead, without root as
//! `run` does, and the program keeps serve's terminal: an interactive program,
//! a shell or Python's prompt, is then used in one terminal and watched from
//! another.
//!
//! One connection carries several processes: with `-f`, the viewer asks serve
//! to follow each child it sees in its parent's stream, as the interface asks
//! its own collectors without serve. Serve keeps a model of each process it
//! collects from, kept up to date with what it sends, so that a viewer that
//! connects later, a second one or one that comes back, starts from the state
//! the process is in and goes on from there; the model also gives a child
//! followed from its fork its parent's memory at the fork, as the interface
//! copies it without serve.
//!
//! The protocol is `mv_format::wire`. The viewer asks the collector for
//! what only the collector can do: scan the range on screen most often,
//! collect write heat, walk the heap, read memory for the hex view, scan
//! for pointers, put the user's marks into the stream, and copy memory
//! contents to keep at a mark.

use std::collections::HashMap;
use std::ffi::OsString;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, mpsc};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use mv_core::contents::CaptureRequest;
use mv_core::focus::Focus;
use mv_core::memory::MemoryReader;
use mv_core::pointers::{PointerHit, PointerScanner, Reachability};
use mv_core::{Body, Message, Model};
use mv_format::Recorder;
use mv_format::wire::{self, Hello, Reply, Request, ToServer, ToViewer};
#[cfg(feature = "collect")]
use mv_proc::target;
use mv_tui::{App, TargetSummary};

#[cfg(feature = "collect")]
use super::{Collectors, LaunchArgs, PollArgs, ProcessMemory, ProgramIo, launched_summary, prepare_launch, summary};
use super::{
    Kept, RewindSize, finish_recording, invoking_user, monotonic_ns, record_path_for, rewind_dir, start_recording,
};
#[cfg(feature = "collect")]
use crate::family::Family;

/// Where `serve` listens unless told otherwise: the runtime directory of
/// the user mviewer works for, which only that user can enter.
pub fn default_socket(pid: u32) -> PathBuf {
    rewind_dir().join(format!("mviewer-{pid}.sock"))
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// What `serve` collects for its viewers.
#[cfg(feature = "collect")]
pub enum Served<'a> {
    /// A process that runs already.
    Running(u32, TargetSummary),
    /// A program to start once the first viewer connects, on serve's own
    /// terminal, with how to trace it.
    Started(&'a [OsString], &'a LaunchArgs),
}

/// While a program serve started runs on its terminal, Ctrl-C (and Ctrl-\)
/// are the program's: they reach serve too, being sent to the terminal's
/// whole foreground process group, and serve goes on. Once the program has
/// ended, Ctrl-C ends serve.
#[cfg(feature = "collect")]
static PROGRAM_RUNS: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "collect")]
static INTERRUPTED: AtomicBool = AtomicBool::new(false);

/// The settings of the terminal on standard input, if it is one.
#[cfg(feature = "collect")]
fn saved_terminal() -> Option<libc::termios> {
    // SAFETY: termios is plain data, which tcgetattr fills on success.
    let mut t: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: a valid descriptor number and out-parameter.
    (unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut t) } == 0).then_some(t)
}

#[cfg(feature = "collect")]
extern "C" fn on_interrupt(_: libc::c_int) {
    if !PROGRAM_RUNS.load(Ordering::Relaxed) {
        INTERRUPTED.store(true, Ordering::Relaxed);
    }
}

// ----- serve ---------------------------------------------------------------

/// A viewer connected to serve. What is sent to it waits in its outbox,
/// which a thread of its own writes to its connection: a viewer that reads
/// slowly, or not at all, holds up no lock, no other viewer's greeting and
/// not serve's end (a review found that a viewer that read nothing stopped
/// every viewer's stream, kept new viewers from their greeting and serve
/// from ending when told to). The streams wait for room in its outbox, as
/// the collectors wait for room in a full ring, so that a viewer that
/// reads loses nothing; one that has read nothing for [`STALL`] while they
/// waited is let go, with a message.
#[cfg(feature = "collect")]
struct Viewer {
    /// The process that connected, for serve's messages.
    peer: u32,
    /// Its connection, shut down when the viewer goes, which ends its
    /// writer and its reader: each has a copy of its own.
    socket: UnixStream,
    out: Mutex<Outbox>,
    /// Signalled when the outbox gains or loses a frame, and when the
    /// viewer goes.
    moved: std::sync::Condvar,
    /// Its connection closed, or serve let it go: nothing more is sent to
    /// it.
    gone: AtomicBool,
    /// Where its pointer scans wait for the one thread that makes them,
    /// one after the other (started at its first scan).
    scans: Mutex<Option<mpsc::SyncSender<Scan>>>,
}

/// The frames waiting to be written to a viewer, encoded: the answers to
/// its requests, which go first, and its processes' streams.
#[cfg(feature = "collect")]
struct Outbox {
    /// Answers: replies, refusals and warnings to this viewer alone, and its
    /// greeting. They wait for one frame at most, the one being written, not
    /// behind [`ROOM`] of stream; none tells of a stream's events, so none
    /// needs to come after them.
    answers: std::collections::VecDeque<Vec<u8>>,
    /// Their bytes, with those of the answer being written.
    answer_bytes: usize,
    frames: std::collections::VecDeque<Vec<u8>>,
    /// Their bytes, with those of the frame being written.
    bytes: usize,
    /// When the viewer last took something of what waited for it: when a
    /// piece of a frame was last written to its connection, or when a frame
    /// came while nothing waited. It tells a viewer that reads slowly from
    /// one that has stopped, whoever waits for room with it and since when
    /// (see [`Viewer::wait_for_room`]).
    progress: std::time::Instant,
}

#[cfg(feature = "collect")]
impl Default for Outbox {
    fn default() -> Outbox {
        Outbox {
            answers: std::collections::VecDeque::new(),
            answer_bytes: 0,
            frames: std::collections::VecDeque::new(),
            bytes: 0,
            progress: std::time::Instant::now(),
        }
    }
}

/// An outbox that holds more than this of the streams makes them wait for
/// room in it.
#[cfg(feature = "collect")]
const ROOM: usize = 8 << 20;

/// An outbox that holds more than this of answers makes the viewer's
/// requests wait to be answered: a viewer that reads none of its answers
/// gets no more. Two of the largest reads (1 MiB each) may wait.
#[cfg(feature = "collect")]
const ANSWER_ROOM: usize = 2 << 20;

/// How long a viewer may read nothing while serve waits for room in its
/// outbox, before serve lets it go. A viewer reads all the time, in a
/// thread of its own; one stopped (Ctrl-Z), hung, or that never reads
/// would otherwise hold up its processes, which wait for room in their
/// rings meanwhile, and every viewer of them.
#[cfg(feature = "collect")]
const STALL: Duration = if cfg!(test) { Duration::from_secs(3) } else { Duration::from_secs(30) };

/// The most processes serve collects from at once, the target with the
/// children it follows: as many as the interface shows.
#[cfg(feature = "collect")]
const MAX_PROCESSES: usize = mv_tui::sessions::MAX_PROCESSES;

/// Why serve follows no more children (see [`MAX_PROCESSES`]).
#[cfg(feature = "collect")]
const FOLLOWS_ENOUGH: &str = "serve collects from as many processes as the interface shows already";

/// The most viewers serve serves at once: each has threads of its own and
/// an outbox, and may make serve stop the program for its scans.
#[cfg(feature = "collect")]
const MAX_VIEWERS: usize = 8;

/// A scan a viewer asked for: what makes its reply, and what makes the
/// reply that says why it was not made.
#[cfg(feature = "collect")]
struct Scan {
    make: Box<dyn FnOnce() -> ToViewer + Send>,
    not_made: Box<dyn FnOnce(&str) -> ToViewer + Send>,
}

/// Scans of one viewer that may wait while one is made: a viewer asks for
/// one at a time, and more are refused at once rather than kept.
#[cfg(feature = "collect")]
const SCANS_WAITING: usize = 4;

#[cfg(feature = "collect")]
impl Viewer {
    /// A viewer on `stream`, connected by process `peer`, whose writer
    /// starts now.
    fn start(stream: &UnixStream, peer: u32) -> std::io::Result<Arc<Viewer>> {
        let viewer = Arc::new(Viewer {
            peer,
            socket: stream.try_clone()?,
            out: Mutex::default(),
            moved: std::sync::Condvar::new(),
            gone: AtomicBool::new(false),
            scans: Mutex::new(None),
        });
        let (writer, mut socket) = (viewer.clone(), stream.try_clone()?);
        std::thread::Builder::new().name("mv-serve-write".into()).spawn(move || writer.write(&mut socket))?;
        Ok(viewer)
    }

    /// Writes the outbox to the connection, frame after frame, the answers
    /// first, until the viewer goes. A frame goes in pieces, each counted
    /// once written, so that a viewer that reads a large one slowly is seen
    /// to read.
    fn write(&self, socket: &mut UnixStream) {
        use std::io::Write;
        loop {
            let (frame, answer) = {
                let mut out = lock(&self.out);
                loop {
                    if self.gone.load(Ordering::Relaxed) {
                        return;
                    }
                    if let Some(frame) = out.answers.pop_front() {
                        break (frame, true);
                    }
                    if let Some(frame) = out.frames.pop_front() {
                        break (frame, false);
                    }
                    out = self.moved.wait(out).unwrap_or_else(|e| e.into_inner());
                }
            };
            for piece in frame.chunks(64 << 10) {
                if socket.write_all(piece).is_err() {
                    self.leave(None);
                    return;
                }
                lock(&self.out).progress = std::time::Instant::now();
            }
            let mut out = lock(&self.out);
            let bytes = if answer { &mut out.answer_bytes } else { &mut out.bytes };
            *bytes = bytes.saturating_sub(frame.len());
            self.moved.notify_all();
        }
    }

    /// Puts `frame`, of a process's stream, into the outbox, without
    /// waiting; false once the viewer has gone.
    fn send(&self, frame: &ToViewer) -> bool {
        self.put(frame, false)
    }

    /// Puts `frame`, an answer to this viewer, into the outbox, ahead of
    /// the streams' frames, without waiting; false once the viewer has
    /// gone.
    fn answer(&self, frame: &ToViewer) -> bool {
        self.put(frame, true)
    }

    fn put(&self, frame: &ToViewer, answer: bool) -> bool {
        if self.gone.load(Ordering::Relaxed) {
            return false;
        }
        let bytes = match wire::encode_frame(frame) {
            Ok(bytes) => bytes,
            Err(e) => {
                self.leave(Some(&format!("a frame could not be sent to it ({e})")));
                return false;
            }
        };
        let mut out = lock(&self.out);
        if self.gone.load(Ordering::Relaxed) {
            return false;
        }
        // Nothing waited: the viewer had read everything until now.
        if out.bytes == 0 && out.answer_bytes == 0 {
            out.progress = std::time::Instant::now();
        }
        if answer {
            out.answer_bytes += bytes.len();
            out.answers.push_back(bytes);
        } else {
            out.bytes += bytes.len();
            out.frames.push_back(bytes);
        }
        self.moved.notify_all();
        true
    }

    /// Waits until the outbox has room (see [`ROOM`]), or the viewer has gone.
    /// A viewer that has taken nothing of what waited for it for [`STALL`] is
    /// let go, counted from when it last did (see [`Outbox::progress`]), not
    /// from when the wait began: the streams wait for each viewer in turn, and
    /// K viewers that read nothing held the program K times [`STALL`].
    fn wait_for_room(&self) {
        self.wait_while(|out| out.bytes > ROOM);
    }

    /// Waits until the outbox has room for answers (see [`ANSWER_ROOM`]),
    /// or the viewer has gone, as [`Viewer::wait_for_room`] does.
    fn wait_for_answer_room(&self) {
        self.wait_while(|out| out.answer_bytes > ANSWER_ROOM);
    }

    fn wait_while(&self, full: impl Fn(&Outbox) -> bool) {
        let mut out = lock(&self.out);
        while full(&out) && !self.gone.load(Ordering::Relaxed) {
            if out.progress.elapsed() >= STALL {
                drop(out);
                self.leave(Some(&format!("it read nothing for {} s", STALL.as_secs())));
                return;
            }
            out = match self.moved.wait_timeout(out, Duration::from_millis(100)) {
                Ok((out, _)) => out,
                Err(e) => e.into_inner().0,
            };
        }
    }

    /// Lets the viewer go: its connection is shut down, which ends its
    /// writer and its reader, and what waited for it is dropped. With
    /// `why`, serve says so.
    fn leave(&self, why: Option<&str>) {
        if self.gone.swap(true, Ordering::Relaxed) {
            return;
        }
        let _ = self.socket.shutdown(std::net::Shutdown::Both);
        let mut out = lock(&self.out);
        out.answers.clear();
        out.frames.clear();
        (out.answer_bytes, out.bytes) = (0, 0);
        self.moved.notify_all();
        drop(out);
        if let Some(why) = why {
            eprintln!("serve let the viewer of pid {} go: {why}", self.peer);
        }
    }

    /// Makes `scan` in this viewer's scan thread, after the scans asked
    /// before it. A scan stops the program and reads all of its memory: a
    /// thread per request would let a viewer start any number at once.
    /// Every scan is answered, with its result or with why it was not
    /// made: [`SCANS_WAITING`] wait already, the scan failed. Only the
    /// scans of a viewer that went are dropped.
    fn scan(self: &Arc<Viewer>, scan: Scan) {
        let mut scans = lock(&self.scans);
        if scans.is_none() {
            let (tx, rx) = mpsc::sync_channel::<Scan>(SCANS_WAITING);
            let viewer = self.clone();
            // Ends when the viewer goes, which drops the sender.
            let started = std::thread::Builder::new().name("mv-serve-scan".into()).spawn(move || {
                for Scan { make, not_made } in rx {
                    // Not for a viewer that went: a scan stops the program.
                    if viewer.gone.load(Ordering::Relaxed) {
                        continue;
                    }
                    // A scan that panics is answered all the same, and
                    // the scans after it are still made.
                    let reply = std::panic::catch_unwind(std::panic::AssertUnwindSafe(make)).unwrap_or_else(|panic| {
                        let what = panic
                            .downcast_ref::<&str>()
                            .map(|s| s.to_string())
                            .or_else(|| panic.downcast_ref::<String>().cloned())
                            .unwrap_or_default();
                        not_made(&format!("the scan failed: {what}"))
                    });
                    viewer.answer(&reply);
                }
            });
            match started {
                Ok(_) => *scans = Some(tx),
                Err(e) => {
                    drop(scans);
                    self.answer(&(scan.not_made)(&format!("serve could not start a thread for scans: {e}")));
                    return;
                }
            }
        }
        let refused = match scans.as_ref().map(|tx| tx.try_send(scan)) {
            Some(Err(mpsc::TrySendError::Full(scan))) => Some((scan, SCANS_BUSY)),
            // Its thread ended: the next scan starts another.
            Some(Err(mpsc::TrySendError::Disconnected(scan))) => {
                *scans = None;
                Some((scan, "serve's thread for scans had ended: ask again"))
            }
            _ => None,
        };
        drop(scans);
        if let Some((scan, why)) = refused {
            self.answer(&(scan.not_made)(why));
        }
    }
}

/// What a process's stream goes through on serve.
#[cfg(feature = "collect")]
struct Stream {
    /// Every event sent so far applied: what a viewer that joins starts
    /// from.
    model: Model,
    /// The viewers it goes to.
    viewers: Vec<Arc<Viewer>>,
    /// The model at the fork of each child collected from its fork, until
    /// a viewer follows the child or declines it.
    forks: Vec<(u32, Model)>,
}

/// What the viewers' requests reach: handles on the collectors, which are
/// dropped before the collectors stop (they wait for these channels to
/// close).
#[cfg(feature = "collect")]
struct Handles {
    focus: Arc<Focus>,
    marks: mpsc::SyncSender<Message>,
    walker: Option<mpsc::SyncSender<mv_core::walk::WalkBound>>,
    capturer: Option<mpsc::SyncSender<CaptureRequest>>,
    pointers: Option<Arc<mv_proc::pointers::ProcessPointers>>,
}

/// A process serve collects from: the target, or a child it follows.
#[cfg(feature = "collect")]
struct Process {
    pid: u32,
    /// The process itself, which its pid names only until it has ended and
    /// been reaped (see [`target::Pin`]).
    pin: Arc<target::Pin>,
    target: TargetSummary,
    from_fork: bool,
    can: (bool, bool, bool),
    memory: ProcessMemory,
    handles: Mutex<Option<Handles>>,
    /// The model and the viewers under one lock: a viewer that joins gets
    /// the model, then every event after it and none twice.
    stream: Mutex<Stream>,
    collectors: Mutex<Option<Collectors>>,
    /// Its stream ended, or it exited: what collects from it was released.
    ended: AtomicBool,
    /// It exited: its handles are gone, and requests are answered that the
    /// program has ended.
    exited: AtomicBool,
    /// It came to run as another user (see [`target::Pin::changed_owner`]),
    /// and its stream was cut there: nothing more of it is sent.
    foreign: AtomicBool,
    /// The copies and marks viewers asked for that have not come back in
    /// the stream yet, the most recent [`ASKED_MAX`].
    asked: Mutex<Vec<Asked>>,
    forwarder: Mutex<Option<std::thread::JoinHandle<()>>>,
}

/// A copy or a mark a viewer asked for, which comes back in the stream:
/// whom to tell if it does not (see [`Process::unless_ended`]). The
/// interface counts the marks it waits for, and numbers its next one
/// after them: told of another viewer's, it would count one too few.
#[cfg(feature = "collect")]
struct Asked {
    what: Asking,
    viewer: std::sync::Weak<Viewer>,
}

#[cfg(feature = "collect")]
enum Asking {
    /// A copy, its mark with it.
    Copy(CaptureRequest),
    /// A mark, with the time serve gave it, and its label.
    Mark(u64, Arc<str>),
}

/// The most copies and marks kept waiting for a process (see
/// [`Process::asked`]): a copy waits while it is made, one at a time, and
/// a mark while the collectors catch up.
#[cfg(feature = "collect")]
const ASKED_MAX: usize = 64;

#[cfg(feature = "collect")]
impl Process {
    /// Starts serving `c`'s stream, from `model`.
    fn spawn(
        server: &Arc<Server>,
        mut c: Collectors,
        target: TargetSummary,
        pin: Arc<target::Pin>,
        model: Model,
        from_fork: bool,
    ) -> Result<Arc<Process>> {
        let pid = target.pid;
        let collected = c.collected.take().expect("not taken yet");
        let handles = Handles {
            focus: c.focus.clone(),
            marks: c.sender(),
            walker: c.walker.as_ref().map(|w| w.requester()),
            capturer: c.capturer.as_ref().map(|k| k.requester()),
            pointers: c.pointers.clone(),
        };
        let can = (c.walker.is_some(), c.pointers.is_some(), c.capturer.is_some());
        let p = Arc::new(Process {
            pid,
            pin,
            target,
            from_fork,
            can,
            memory: ProcessMemory::new(pid),
            handles: Mutex::new(Some(handles)),
            stream: Mutex::new(Stream { model, viewers: Vec::new(), forks: Vec::new() }),
            collectors: Mutex::new(Some(c)),
            ended: AtomicBool::new(false),
            exited: AtomicBool::new(false),
            foreign: AtomicBool::new(false),
            asked: Mutex::new(Vec::new()),
            forwarder: Mutex::new(None),
        });
        let (server_, p_) = (server.clone(), p.clone());
        let forwarder = std::thread::Builder::new()
            .name("mv-serve-stream".into())
            .spawn(move || forward(&server_, &p_, collected))
            .context("starting the thread that serves a stream")?;
        *lock(&p.forwarder) = Some(forwarder);
        lock(&server.processes).push(p.clone());
        Ok(p)
    }

    /// Adds `viewer` to the stream: it gets the process's description and
    /// model, then every event from there on.
    fn join(&self, viewer: &Arc<Viewer>) {
        let mut s = lock(&self.stream);
        if s.viewers.iter().any(|v| Arc::ptr_eq(v, viewer)) {
            return;
        }
        let model = if s.model.events_applied() > 0 || self.from_fork {
            wire::encode_model(&s.model).unwrap_or_default()
        } else {
            Vec::new()
        };
        let t = &self.target;
        let frame = ToViewer::Process(wire::Process {
            pid: self.pid,
            parent: t.parent,
            name: t.name.clone(),
            cmdline: t.cmdline.clone(),
            launched: t.launched,
            residency: t.residency.clone(),
            events: t.events.clone(),
            arch: t.arch.clone(),
            page_size: t.page_size,
            memory: true,
            walker: self.can.0,
            pointers: self.can.1,
            capture: self.can.2,
            model,
            from_fork: self.from_fork,
        });
        if viewer.send(&frame) {
            s.viewers.push(viewer.clone());
        }
    }

    /// Keeps whom to tell if what `viewer` asked for does not come back.
    fn ask(&self, what: Asking, viewer: &Arc<Viewer>) {
        let mut asked = lock(&self.asked);
        asked.retain(|a| a.viewer.strong_count() > 0);
        if asked.len() >= ASKED_MAX {
            asked.remove(0);
        }
        asked.push(Asked { what, viewer: Arc::downgrade(viewer) });
    }

    /// Who asked for `what`, which came back or will not, kept waiting no
    /// more: `None` if serve does not know (more were asked since), and
    /// `Some(None)` if the viewer that asked went.
    fn asker(&self, what: impl Fn(&Asking) -> bool) -> Option<Option<Arc<Viewer>>> {
        let mut asked = lock(&self.asked);
        let at = asked.iter().position(|a| what(&a.what))?;
        Some(asked.remove(at).viewer.upgrade())
    }

    /// The model at `child`'s fork, if one was kept.
    fn take_fork(&self, child: u32) -> Option<Model> {
        let mut s = lock(&self.stream);
        let i = s.forks.iter().position(|(c, _)| *c == child)?;
        Some(s.forks.swap_remove(i).1)
    }

    /// Answers a request of a viewer: every request that waits for an answer
    /// gets one, its result or why it was not made. Nothing is asked of a
    /// process that has ended: by its pid, it would be asked of the process
    /// that has the pid next; nor of one that runs as another user now, which
    /// its own user may not read.
    fn handle(&self, viewer: &Arc<Viewer>, request: Request) {
        let handles = lock(&self.handles);
        let unserved = lost(&self.pin);
        let Some(h) = handles.as_ref().filter(|_| unserved.is_none()) else {
            drop(handles);
            let why = match unserved {
                Some(why) => why,
                None if self.exited.load(Ordering::Relaxed) => ENDED,
                None => "serve no longer collects from this process",
            };
            refuse(viewer, self.pid, request, why);
            return;
        };
        match request {
            Request::Focus { start, end } => h.focus.set(start, end),
            Request::Heat { writes, accesses } => {
                h.focus.set_heat(writes);
                h.focus.set_access_heat(accesses);
            }
            Request::Sharing(on) => h.focus.set_sharing(on),
            // The walk, or why it failed, comes in the stream; one asked for
            // while another waits to start is made by that one. A viewer
            // asks for walks within the budget of W only: the wire has no
            // other kind.
            Request::Walk => {
                let why = match h.walker.as_ref().map(|w| w.try_send(mv_core::walk::WalkBound::Budget)) {
                    Some(Ok(()) | Err(mpsc::TrySendError::Full(_))) => None,
                    Some(Err(mpsc::TrySendError::Disconnected(_))) => Some("the heap walker has stopped"),
                    None => Some("this collector cannot stop the program"),
                };
                if let Some(why) = why {
                    refuse(viewer, self.pid, Request::Walk, why);
                }
            }
            // The mark comes back in the stream, or why it was not set. It
            // is never waited for: the stream may have no room while the
            // collectors catch up, and the interface refuses a mark then
            // too.
            Request::Mark(e) => {
                let why = match mark_from_viewer(e) {
                    Ok(mark) => match h.marks.try_send(Message::Events(vec![mark.clone()])) {
                        Ok(()) => {
                            if let Body::Mark { label } = mark.body {
                                self.ask(Asking::Mark(mark.ts_ns, label), viewer);
                            }
                            None
                        }
                        Err(mpsc::TrySendError::Full(_)) => {
                            Some("serve is busy catching up with the program: set it again in a moment".to_string())
                        }
                        Err(mpsc::TrySendError::Disconnected(_)) => Some("the process's stream has ended".into()),
                    },
                    Err(why) => Some(why),
                };
                if let Some(why) = why {
                    viewer.answer(&ToViewer::Warning {
                        pid: self.pid,
                        text: format!("{}: {why}", mv_core::MARK_NOT_SET),
                    });
                }
            }
            Request::Capture(req) => {
                // Bounded as a mark is: its label goes into the stream with the
                // copy and its mark, to every viewer and recording. A copy
                // refused is said to the viewer that asked alone, whose
                // interface counts the marks it waits for, and records the
                // warning if it records.
                let kept = mv_core::contents::NOT_KEPT;
                let refused = match (capture_from_viewer(&req), &h.capturer) {
                    (Err(why), _) => Some(format!("{kept}: {why}")),
                    (Ok(()), Some(k)) => match k.try_send(req.clone()) {
                        Ok(()) => {
                            self.ask(Asking::Copy(req.clone()), viewer);
                            None
                        }
                        Err(_) => Some(format!("{kept} at {}: still copying the one asked for before", req.label)),
                    },
                    (Ok(()), None) => Some(format!("{kept} at {}: this collector cannot stop the program", req.label)),
                };
                if let Some(text) = refused {
                    viewer.answer(&ToViewer::Warning { pid: self.pid, text });
                }
            }
            Request::Read { id, addr, len } => {
                let mut buf = vec![0u8; len.min(1 << 20) as usize];
                let read = self.memory.read(addr, &mut buf).map(|n| {
                    buf.truncate(n);
                    buf
                });
                // Read by pid: what was read is this process's only if it
                // had not ended once read, and its user's to read only if
                // it did not run as another user by then.
                let read = match lost(&self.pin) {
                    Some(why) => Err(why.into()),
                    None => read,
                };
                viewer.answer(&ToViewer::Reply { id, reply: Reply::Memory(read) });
            }
            // Scans take a while: in the viewer's scan thread, so that focus
            // and reads go on meanwhile.
            Request::WhoPoints { id, start, end, limit } => {
                let (pin, pointers) = (self.pin.clone(), h.pointers.clone());
                viewer.scan(Scan {
                    make: Box::new(move || {
                        let hits = scanned(&pin, || match &pointers {
                            Some(p) => p.who_points(start, end, limit as usize),
                            None => Err("this collector cannot stop the program".into()),
                        });
                        ToViewer::Reply { id, reply: Reply::Pointers(hits) }
                    }),
                    not_made: Box::new(move |why| ToViewer::Reply { id, reply: Reply::Pointers(Err(why.into())) }),
                });
            }
            Request::Reach { id, blocks } => {
                let (pin, pointers) = (self.pin.clone(), h.pointers.clone());
                viewer.scan(Scan {
                    make: Box::new(move || {
                        let reach = scanned(&pin, || match &pointers {
                            Some(p) => p.reachability(&blocks),
                            None => Err("this collector cannot stop the program".into()),
                        });
                        ToViewer::Reply { id, reply: Reply::Reach(reach) }
                    }),
                    not_made: Box::new(move |why| ToViewer::Reply { id, reply: Reply::Reach(Err(why.into())) }),
                });
            }
        }
    }

    /// The process exited: its handles go, which act on it by its pid, a pid
    /// that names another process once this one has been reaped, and every
    /// request from now on is answered that the program has ended.
    fn exited(&self) {
        self.exited.store(true, Ordering::Relaxed);
        drop(lock(&self.handles).take());
    }

    /// Takes out of `events` what may be of another process than this one
    /// (found by a review): the copies of memory and the heap walks made by
    /// its pid, if it has ended by now, since the pid may name the process
    /// that got it next; and everything after its end, in this batch or
    /// since an earlier one, which as root eBPF goes on tracing by the pid.
    /// A copy goes with the mark it was asked for, as when a copy fails.
    /// Gives the warnings that say what was not kept, and that a viewer's
    /// mark after the end was not set.
    ///
    /// Of a process that has come to run as another user (see
    /// [`target::Pin::changed_owner`]), which its own user may no longer
    /// read, nothing is sent from the program it executed as that user
    /// on, nor, if no such program is in the batch, from the batch in
    /// which the change was seen on (found by a review): its copies and
    /// walks are taken out as after its end, and the viewers are told.
    ///
    /// The names of a stack seen before an end (in `model`, or earlier in
    /// the batch), which the symbolizer gives once it has read the files
    /// mapped, often after the end, are kept: the symbolizer reads by the
    /// pid no more once the program has ended (not so once it runs as
    /// another user). Everything else taken out without a warning of
    /// its own is counted, for [`Unsent`] to say (a review found nearly
    /// every stack served without its names).
    fn unless_ended(&self, events: &mut Vec<mv_core::Event>, model: &Model) -> TakenOut {
        let lost = lost(&self.pin);
        let mut notes = Vec::new();
        // Who asked for each copy and viewer's mark of the batch, which is
        // waited for no more: it came, or will not.
        let askers: Vec<Option<Option<Arc<Viewer>>>> = if lock(&self.asked).is_empty() {
            Vec::new()
        } else {
            events
                .iter()
                .map(|e| match &e.body {
                    Body::Contents(c) => self.asker(
                        |a| matches!(a, Asking::Copy(r) if r.label == c.label && c.start <= r.start && r.end <= c.end),
                    ),
                    Body::Mark { label } if e.src == mv_core::Source::Launcher => {
                        self.asker(|a| matches!(a, Asking::Mark(ts, l) if *ts == e.ts_ns && l == label))
                    }
                    _ => None,
                })
                .collect()
        };
        // Where what is not sent starts, and why.
        let (end, why_after) = if self.exited.load(Ordering::Relaxed) {
            (0, ENDED)
        } else if self.foreign.load(Ordering::Relaxed) {
            (0, ANOTHER_USER)
        } else if lost == Some(ANOTHER_USER) {
            self.foreign.store(true, Ordering::Relaxed);
            notes.push(format!("nothing more of this process is served: {ANOTHER_USER}"));
            (events.iter().position(|e| matches!(e.body, Body::Exec { .. })).unwrap_or(0), ANOTHER_USER)
        } else {
            (events.iter().position(|e| matches!(e.body, Body::Exit(_))).map_or(events.len(), |at| at + 1), ENDED)
        };
        let made = |e: &mv_core::Event| matches!(e.body, Body::Contents(_) | Body::HeapWalk(_));
        let by_pid = events[..end].iter().any(made) && lost.is_some();
        let why_by_pid = lost.unwrap_or(ENDED);
        let mut out = TakenOut { notes: Vec::new(), answers: Vec::new(), unsent: 0, why: why_after };
        if end == events.len() && !by_pid && notes.is_empty() {
            return out;
        }
        let seen: std::collections::HashSet<mv_core::heap::StackId> = events[..end]
            .iter()
            .filter_map(|e| match e.body {
                Body::Stack { id, .. } => Some(id),
                _ => None,
            })
            .collect();
        let named = |id| seen.contains(&id) || model.heap().stack(id).is_some();
        let copies: Vec<(u64, Arc<str>)> = events
            .iter()
            .enumerate()
            .filter_map(|(at, e)| match &e.body {
                Body::Contents(c) if at >= end || by_pid => Some((e.ts_ns, c.label.clone())),
                _ => None,
            })
            .collect();
        // What a viewer asked for is said to it alone, as a refusal is; to none
        // if it went; to every viewer, as before, if serve no longer knows who
        // asked.
        let mut answers = Vec::new();
        let mut tell = |at: Option<usize>, text: String| match at.and_then(|at| askers.get(at).cloned()).flatten() {
            Some(Some(viewer)) => answers.push((viewer, text)),
            Some(None) => {}
            None => notes.push(text),
        };
        let mut at = 0;
        events.retain(|e| {
            let after = at >= end;
            at += 1;
            let why = if after { why_after } else { why_by_pid };
            match &e.body {
                Body::Contents(c) if after || by_pid => {
                    tell(Some(at - 1), format!("{} at {}: {why}", mv_core::contents::NOT_KEPT, c.label));
                    false
                }
                Body::HeapWalk(_) if after || by_pid => {
                    tell(None, format!("the heap could not be walked: {why}"));
                    false
                }
                Body::Mark { label } if copies.iter().any(|(ts, l)| *ts == e.ts_ns && l == label) => false,
                // A viewer's, which serve took as the process ended.
                Body::Mark { .. } if after && e.src == mv_core::Source::Launcher => {
                    tell(Some(at - 1), format!("{}: {why}", mv_core::MARK_NOT_SET));
                    false
                }
                Body::StackNames { id, .. } if after && why_after == ENDED && named(*id) => true,
                _ if after => {
                    out.unsent += 1;
                    false
                }
                _ => true,
            }
        });
        out.notes = notes.into_iter().map(|text| ToViewer::Warning { pid: self.pid, text }).collect();
        out.answers = answers.into_iter().map(|(v, text)| (v, ToViewer::Warning { pid: self.pid, text })).collect();
        out
    }

    /// Stops what collects from the process, keeping its stream: a child
    /// that exited (detaching takes about a second with eBPF).
    fn release(&self) {
        if !self.ended.swap(true, Ordering::Relaxed) {
            let mut c = lock(&self.collectors);
            if let Some(c) = c.as_mut() {
                c.release_target();
            }
        }
    }

    /// Stops everything, once no viewer can ask for anything more.
    fn stop(&self) {
        drop(lock(&self.handles).take());
        if let Some(c) = lock(&self.collectors).take() {
            c.stop();
        }
        if let Some(f) = lock(&self.forwarder).take() {
            let _ = f.join();
        }
    }
}

/// What [`Process::unless_ended`] took out of a batch of events.
#[cfg(feature = "collect")]
struct TakenOut {
    /// Warnings for every viewer: that nothing more is served, and what
    /// was asked for and not made, whose asker serve no longer knows.
    notes: Vec<ToViewer>,
    /// Warnings for one viewer: what it asked for that was not made.
    answers: Vec<(Arc<Viewer>, ToViewer)>,
    /// Events taken out without a warning of their own (see [`Unsent`]).
    unsent: u64,
    /// Why they were: the program ended, or runs as another user now.
    why: &'static str,
}

/// The events of a process's stream that serve did not send for coming
/// after its end, or after it came to run as another user (see
/// [`Process::unless_ended`]): counted, and said to its viewers, how many
/// in all so far, at most once a second while more come, and once more
/// when the stream ends if some were not said yet. Losses are counted and
/// shown, never hidden.
#[cfg(feature = "collect")]
#[derive(Default)]
struct Unsent {
    count: u64,
    said: u64,
    at: Option<std::time::Instant>,
    why: &'static str,
}

#[cfg(feature = "collect")]
impl Unsent {
    /// Counts `n` more, taken out for `why`, and gives what to say, if
    /// anything is to be said now.
    fn add(&mut self, n: u64, why: &'static str) -> Option<String> {
        self.count += n;
        if n > 0 {
            self.why = why;
        }
        if self.at.is_some_and(|at| at.elapsed() < Duration::from_secs(1)) {
            return None;
        }
        self.rest()
    }

    /// What is left to say, if anything.
    fn rest(&mut self) -> Option<String> {
        if self.count == self.said {
            return None;
        }
        (self.said, self.at) = (self.count, Some(std::time::Instant::now()));
        let (n, s) = (self.count, if self.count == 1 { "" } else { "s" });
        Some(if self.why == ANOTHER_USER {
            format!("serve sent no viewer {n} event{s} of this process collected after it came to run as another user")
        } else {
            format!(
                "serve sent no viewer {n} event{s} of this process collected after its end: the program's last, or \
                 a process's given its pid since, which serve cannot tell apart"
            )
        })
    }
}

/// Why a scan was refused (see [`Viewer::scan`]).
#[cfg(feature = "collect")]
const SCANS_BUSY: &str = "still making the scans asked for before: ask again once they are done";

/// Why a scan of a program that ended fails.
#[cfg(feature = "collect")]
const ENDED: &str = "the program has ended";

/// Why nothing of a process that ran as another user is sent any more.
#[cfg(feature = "collect")]
const ANOTHER_USER: &str = "the program now runs as another user (it executed a set-user-ID program, say)";

/// Why nothing more is read of the process `pin` holds, if nothing is: it
/// has ended (gone, or a zombie not reaped yet), and its pid may name
/// another process; or it runs as another user now (see
/// [`target::Pin::changed_owner`]), which its own user may not read, but
/// serve, root maybe, could.
#[cfg(feature = "collect")]
fn lost(pin: &target::Pin) -> Option<&'static str> {
    if pin.ended() {
        Some(ENDED)
    } else if pin.changed_owner() {
        Some(ANOTHER_USER)
    } else {
        None
    }
}

/// The result of `scan` of the process `pin` holds, which is not made once the
/// program has ended (gone, or a zombie not reaped yet), or runs as another
/// user (see [`lost`]). The scan goes by the pid, which names another process
/// once this one has been reaped: its result is this process's only if it had
/// not ended once made, and its user's to see only if the process did not run
/// as another user by then. One that failed as the program ended says so,
/// rather than how stopping a process that is gone failed.
#[cfg(feature = "collect")]
fn scanned<T>(pin: &target::Pin, scan: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    if let Some(why) = lost(pin) {
        return Err(why.into());
    }
    let made = scan();
    match lost(pin) {
        Some(why) => Err(why.into()),
        None => made,
    }
}

/// Answers `request` of `viewer` about `pid` with why it is not made: a
/// reply with the error to a request that waits for one, a warning to one
/// whose answer would come in the stream. Settings of what is shown need
/// none.
#[cfg(feature = "collect")]
fn refuse(viewer: &Viewer, pid: u32, request: Request, why: &str) {
    let frame = match request {
        Request::Read { id, .. } => ToViewer::Reply { id, reply: Reply::Memory(Err(why.into())) },
        Request::WhoPoints { id, .. } => ToViewer::Reply { id, reply: Reply::Pointers(Err(why.into())) },
        Request::Reach { id, .. } => ToViewer::Reply { id, reply: Reply::Reach(Err(why.into())) },
        Request::Mark(_) => ToViewer::Warning { pid, text: format!("{}: {why}", mv_core::MARK_NOT_SET) },
        // As the walker says when a walk fails.
        Request::Walk => ToViewer::Warning { pid, text: format!("the heap could not be walked: {why}") },
        Request::Capture(req) => ToViewer::Warning {
            pid,
            text: format!("{} at {}: {why}", mv_core::contents::NOT_KEPT, said_back(&req.label)),
        },
        Request::Focus { .. } | Request::Heat { .. } | Request::Sharing(_) => return,
    };
    viewer.answer(&frame);
}

/// The longest label a viewer's mark may have: the interface's are "mark N".
#[cfg(feature = "collect")]
const MARK_LABEL_MAX: usize = 256;

/// `label`, of a viewer's copy, as a refusal says it back to the viewer:
/// cut to [`MARK_LABEL_MAX`] bytes, at a character's boundary, with an
/// ellipsis. A copy is refused before its label is looked at, about a
/// process that ended or that serve does not serve (a review had a label
/// of 64 MiB said back whole).
#[cfg(feature = "collect")]
fn said_back(label: &str) -> std::borrow::Cow<'_, str> {
    if label.len() <= MARK_LABEL_MAX {
        return label.into();
    }
    let end = (0..=MARK_LABEL_MAX).rev().find(|&i| label.is_char_boundary(i)).unwrap_or(0);
    format!("{}…", &label[..end]).into()
}

/// Where the addresses of programs end on any machine Linux runs on (57
/// bits, with five levels of page tables): a range past it holds nothing
/// to copy.
#[cfg(feature = "collect")]
const ADDRESSES_END: u64 = 1 << 57;

/// Why a copy of memory a viewer asked for is refused, if it is. Its label
/// goes into the stream as a mark's does, with the copy, so it is bounded
/// as a mark's is (see [`mark_from_viewer`]); and its range must hold
/// something.
#[cfg(feature = "collect")]
fn capture_from_viewer(req: &CaptureRequest) -> Result<(), String> {
    if req.label.len() > MARK_LABEL_MAX {
        return Err(format!("serve refused a label of {} bytes: at most {MARK_LABEL_MAX}", req.label.len()));
    }
    if req.start >= req.end || req.end > ADDRESSES_END {
        return Err(format!("serve refused the range {:#x}-{:#x} at {}", req.start, req.end, req.label));
    }
    Ok(())
}

/// The mark a viewer asked for, as serve puts it into the stream, or why
/// it is refused. Only a mark: any other event would enter the stream, and
/// its recordings, as if collected from the program. Stamped by serve's
/// clock when it arrives, from the interface (`Source::Launcher`), as the
/// interface stamps its marks without serve.
#[cfg(feature = "collect")]
fn mark_from_viewer(e: mv_core::Event) -> Result<mv_core::Event, String> {
    match e.body {
        Body::Mark { label } if label.len() <= MARK_LABEL_MAX => {
            Ok(mv_core::Event::new(monotonic_ns(), mv_core::Source::Launcher, Body::Mark { label }))
        }
        Body::Mark { label } => Err(format!("serve refused a mark of {} bytes: at most {MARK_LABEL_MAX}", label.len())),
        _ => Err("serve refused an event sent as a mark that was not one".into()),
    }
}

/// Sends a process's stream to its viewers, applying it to its model on
/// the way, until its collectors stop.
#[cfg(feature = "collect")]
fn forward(server: &Arc<Server>, p: &Arc<Process>, collected: mpsc::Receiver<Message>) {
    let copies = |child: u32| server.family.as_ref().is_some_and(|f| f.copies(child));
    let mut unsent = Unsent::default();
    for message in collected {
        // Room with every viewer first, outside the stream lock, which a
        // viewer that joins takes (see `Viewer::wait_for_room`).
        let viewers = lock(&p.stream).viewers.clone();
        viewers.iter().for_each(|v| v.wait_for_room());
        let mut exit = None;
        let (mut notes, mut answers) = (Vec::new(), Vec::new());
        let foreign = p.foreign.load(Ordering::Relaxed);
        let mut s = lock(&p.stream);
        let frame = match message {
            // Only a recorder without a model asks it, which serve has not.
            Message::KeyframeWanted(_) => continue,
            Message::Events(mut events) => {
                let out = p.unless_ended(&mut events, &s.model);
                notes = out.notes;
                answers = out.answers;
                if let Some(text) = unsent.add(out.unsent, out.why) {
                    notes.push(ToViewer::Warning { pid: p.pid, text });
                }
                for e in &events {
                    // A child collected from its fork starts from its
                    // parent's model then, as the interface copies it
                    // without serve (see `App::with_fork_snapshots`).
                    let fork = match &e.body {
                        Body::Fork { child, .. }
                            if copies(*child) && !s.model.children().iter().any(|c| c.pid == *child) =>
                        {
                            Some(*child)
                        }
                        _ => None,
                    };
                    s.model.apply_ref(e);
                    if let Some(child) = fork {
                        let copy = s.model.inherit(child, e.tid, e.ts_ns);
                        // At most one copy a stream the family has open.
                        s.forks.retain(|(c, _)| copies(*c));
                        s.forks.push((child, copy));
                    }
                    if let Body::Exit(info) = &e.body {
                        exit = Some(*info);
                    }
                }
                Some(ToViewer::Events { pid: p.pid, events })
            }
            // A copy that failed, said to the viewer that asked for it alone,
            // as one refused is.
            Message::Warning(text) => {
                match p.asker(|a| matches!(a, Asking::Copy(r) if text.starts_with(&r.not_kept("")))) {
                    Some(asker) => {
                        answers.extend(asker.map(|v| (v, ToViewer::Warning { pid: p.pid, text })));
                        None
                    }
                    None => Some(ToViewer::Warning { pid: p.pid, text }),
                }
            }
        };
        // Nothing is sent of a batch with nothing left: after the end, even
        // when one came would tell of another process.
        if let Some(frame) = frame.filter(|f| !matches!(f, ToViewer::Events { events, .. } if events.is_empty())) {
            s.viewers.retain(|v| v.send(&frame));
        }
        for note in &notes {
            s.viewers.retain(|v| v.send(note));
        }
        drop(s);
        for (viewer, answer) in &answers {
            viewer.answer(answer);
        }
        if !foreign && p.foreign.load(Ordering::Relaxed) {
            // Run as another user from now on: nothing more is asked of it,
            // and what collects from it can go, in the background. Not
            // for the program serve started, which goes with its poller.
            drop(lock(&p.handles).take());
            if !p.target.launched {
                let p = p.clone();
                std::thread::spawn(move || p.release());
            }
        }
        if let Some(info) = exit {
            p.exited();
            if p.target.parent.is_some() {
                // A child: what collects from it can go, in the background.
                let p = p.clone();
                std::thread::spawn(move || p.release());
            } else if PROGRAM_RUNS.swap(false, Ordering::Relaxed) {
                let how = match (info.code, info.signal) {
                    (Some(code), _) => format!("exited with status {code}"),
                    (_, Some(signal)) => format!("was killed by signal {signal}"),
                    _ => "ended".to_string(),
                };
                let until = if server.stay { "Ctrl-C here" } else { "the last viewer quits (or Ctrl-C here)" };
                eprintln!("{} {how}; mviewer serve goes on until {until}", mv_core::text::printable(&p.target.name));
            }
        }
    }
    // The stream ended: what was left unsaid, to the viewers still there.
    if let Some(text) = unsent.rest() {
        let frame = ToViewer::Warning { pid: p.pid, text };
        lock(&p.stream).viewers.retain(|v| v.send(&frame));
    }
}

/// Everything serve collects from, and its viewers.
#[cfg(feature = "collect")]
struct Server {
    poll: PollArgs,
    /// With -f, the streams of the target's children from their fork.
    family: Option<Arc<Family>>,
    /// Serve started the program: it may stop and read its descendants
    /// without root.
    descendants: bool,
    /// Keep collecting when the last viewer goes (`--stay`).
    stay: bool,
    /// Who owned the target's files in /proc as serve pinned it (see
    /// [`target::owner`]): the user whose children serve follows.
    owner: Option<u32>,
    processes: Mutex<Vec<Arc<Process>>>,
    /// Children being started, with the viewers that wait for them.
    pending: Mutex<HashMap<u32, Vec<Arc<Viewer>>>>,
    viewers: Mutex<Vec<Arc<Viewer>>>,
}

#[cfg(feature = "collect")]
impl Server {
    fn find(&self, pid: u32) -> Option<Arc<Process>> {
        lock(&self.processes).iter().find(|p| p.pid == pid).cloned()
    }

    /// Greets a viewer that process `peer` connected, and adds it to every
    /// stream; nothing it is sent is written here (see [`Viewer`]). One
    /// past [`MAX_VIEWERS`] is told why it is refused, if it reads.
    fn welcome(self: &Arc<Server>, stream: UnixStream, peer: u32) -> Result<()> {
        if self.connected() >= MAX_VIEWERS {
            let text = format!("serve has {MAX_VIEWERS} viewers already, the most it serves at once");
            if stream.set_nonblocking(true).is_ok() {
                let _ = wire::write_frame(&mut &stream, &ToViewer::Warning { pid: 0, text: text.clone() });
            }
            bail!("refused the viewer of pid {peer}: {text}");
        }
        let viewer = Viewer::start(&stream, peer)?;
        let processes = lock(&self.processes).clone();
        let hello = Hello {
            version: wire::VERSION,
            monotonic_ns: monotonic_ns(),
            follows: self.family.is_some(),
            processes: processes.len() as u32,
        };
        // An answer, which goes before any frame of a stream.
        if !viewer.answer(&ToViewer::Hello(hello)) {
            bail!("the viewer went away");
        }
        for p in &processes {
            p.join(&viewer);
        }
        lock(&self.viewers).push(viewer.clone());
        let (server, requester) = (self.clone(), viewer.clone());
        let started = std::thread::Builder::new().name("mv-serve-requests".into()).spawn(move || {
            let (viewer, mut reader) = (requester, stream);
            // A request larger than serve takes ends the connection, as
            // one it cannot decode does: the viewer's own are never larger.
            while let Ok(request) = wire::read_request(&mut reader) {
                // A viewer that reads none of its answers gets no more.
                viewer.wait_for_answer_room();
                server.handle(&viewer, request);
            }
            viewer.leave(None);
            // Its scan thread ends once the scan it makes, if any, is done.
            drop(lock(&viewer.scans).take());
            lock(&server.viewers).retain(|v| !Arc::ptr_eq(v, &viewer));
            // Out of every stream at once, with its connection: a stream takes
            // a viewer that went out of its list only as it next sends to it,
            // and a quiet target's kept every viewer that came and went.
            // Children only this viewer showed and that ended can go.
            let processes = lock(&server.processes).clone();
            for p in processes {
                lock(&p.stream).viewers.retain(|v| !Arc::ptr_eq(v, &viewer));
                server.unfollow(&viewer, p.pid);
            }
        });
        if let Err(e) = started {
            viewer.leave(None);
            return Err(e.into());
        }
        Ok(())
    }

    fn handle(self: &Arc<Server>, viewer: &Arc<Viewer>, request: ToServer) {
        match request {
            ToServer::For { pid, request } => match self.find(pid) {
                Some(p) => p.handle(viewer, request),
                None => refuse(viewer, pid, request, "serve does not serve this process (any more)"),
            },
            ToServer::Follow { child, parent } => self.follow(viewer, child, parent),
            ToServer::Decline(child) => {
                if self.find(child).is_none() && !lock(&self.pending).contains_key(&child) {
                    if let Some(f) = &self.family {
                        f.close(child);
                    }
                    for p in lock(&self.processes).iter() {
                        p.take_fork(child);
                    }
                }
            }
            ToServer::Unfollow(child) => self.unfollow(viewer, child),
        }
    }

    /// Serves `child` to `viewer`: a child serve follows already, or one it
    /// starts following now, as the interface does without serve (see
    /// `Follower` in main.rs), once the kernel confirms it as a child of
    /// `parent` (see [`Server::confirm`]).
    fn follow(self: &Arc<Server>, viewer: &Arc<Viewer>, child: u32, parent: u32) {
        if let Some(p) = self.find(child) {
            p.join(viewer);
            return;
        }
        let refuse = |why: &str| viewer.answer(&ToViewer::NotFollowed { pid: child, why: why.into() });
        let Some(family) = self.family.clone() else {
            refuse("mviewer serve was started without -f");
            return;
        };
        {
            let mut pending = lock(&self.pending);
            if let Some(waiting) = pending.get_mut(&child) {
                waiting.push(viewer.clone());
                return;
            }
            // Without a stream from its fork, there was no room for it:
            // starting a tracer of its own would bring back what following
            // from the fork saves.
            if !family.followable(child) {
                refuse("its parent's tracer had no room for it at its fork");
                return;
            }
            // As many as the interface shows, the target with them: each has
            // collectors of its own, threads and descriptors, which a viewer
            // naming children without end would multiply. One that ended and
            // that no viewer shows any more makes room. A child started is
            // among the processes before it leaves those pending.
            let started = lock(&self.processes).iter().filter(|p| !pending.contains_key(&p.pid)).count();
            if started + pending.len() >= MAX_PROCESSES {
                refuse(FOLLOWS_ENOUGH);
                return;
            }
            pending.insert(child, vec![viewer.clone()]);
        }
        // A child followed from its fork has its events collected already,
        // and starts from its parent's model if it is a copy of it.
        let mut feed = family.take(child);
        let inherited =
            self.find(parent).and_then(|p| p.take_fork(child)).filter(|_| feed.as_ref().is_some_and(|f| f.copy));
        if let (Some(f), Some(model)) = (feed.as_mut(), &inherited) {
            f.seed = Some(model.address_space());
        }
        let server = self.clone();
        let spawned = std::thread::Builder::new().name("mv-serve-follow".into()).spawn(move || {
            let started = (|| {
                let pin = Arc::new(server.confirm(child, parent).map_err(anyhow::Error::msg)?);
                pin.guard();
                let info = target::inspect(child)?;
                let mut target = summary(&info, false);
                target.parent = Some(parent);
                let c =
                    Collectors::start(child, &server.poll, &mut target, None, server.descendants, Some(&family), feed)?;
                // The collectors started by its pid, which names another
                // process once the child has been reaped.
                if !pin.holds() {
                    c.stop();
                    bail!("it ended as serve started following it");
                }
                let from_fork = inherited.is_some();
                Process::spawn(&server, c, target, pin, inherited.unwrap_or_default(), from_fork)
            })();
            let waiting = lock(&server.pending).remove(&child).unwrap_or_default();
            match started {
                Ok(p) => waiting.iter().for_each(|v| p.join(v)),
                Err(e) => {
                    family.close(child);
                    let why = format!("{e:#}");
                    for v in waiting {
                        v.answer(&ToViewer::NotFollowed { pid: child, why: why.clone() });
                    }
                }
            }
        });
        if spawned.is_err() {
            lock(&self.pending).remove(&child);
            refuse("cannot start a thread");
        }
    }

    /// `child`, pinned, if the kernel says that its parent is `parent`, a
    /// process serve collects from; otherwise why serve does not follow
    /// it. A viewer names the child, and serve, which may be root, reads
    /// and stops what it follows: any process a viewer named would be
    /// reached (a review found that a viewer could name any process while
    /// nothing followed children from their fork). The parent is read by
    /// the child's pid after the pin was made, so it is the pinned child's
    /// if the pin still holds its pid after the read; and the pid the
    /// kernel gives is the parent serve collects from if that one has not
    /// ended by then, since a process keeps its pid until it has ended (a
    /// child whose parent ended has another parent by then, and is refused
    /// too). Its owner, which the pin keeps, is read by the pid before the
    /// pin is asked whether it holds.
    fn confirm(&self, child: u32, parent: u32) -> Result<target::Pin, String> {
        let Some(p) = self.find(parent) else {
            return Err(format!("its parent, process {parent}, is not one serve collects from"));
        };
        let pin = target::Pin::new(child).map_err(|e| match e.raw_os_error() {
            Some(libc::ESRCH) => "there is no such process".to_string(),
            Some(libc::EINVAL | libc::ENOENT) => "it is a thread of a process, not a process".to_string(),
            _ => format!("serve cannot hold it: {e}"),
        })?;
        let named = target::read_status(child).map(|s| s.ppid).map_err(|e| format!("{e:#}"))?;
        if !pin.holds() {
            return Err("it has ended".into());
        }
        if named != parent {
            return Err(format!("its parent is process {named}, not {parent}"));
        }
        if p.pin.ended() {
            return Err(format!("its parent, process {parent}, has ended"));
        }
        // Nor a child of another user than the program's, which executed a
        // set-user-ID program, say: serve would read what that user may not, as
        // the agent's reader refuses it. The children of a program of root's
        // are any user's.
        match (self.owner, pin.owner()) {
            (Some(0), _) => Ok(pin),
            (Some(program), Some(owner)) if owner == program => Ok(pin),
            (Some(program), Some(owner)) => Err(format!("it is user {owner}'s, the program user {program}'s")),
            _ => Err("who owns it is not known".into()),
        }
    }

    /// `viewer` no longer shows `child`: once no viewer does and the child
    /// has ended, serve forgets it.
    fn unfollow(&self, viewer: &Arc<Viewer>, child: u32) {
        let Some(p) = self.find(child).filter(|p| p.target.parent.is_some()) else { return };
        let unwatched = {
            let mut s = lock(&p.stream);
            s.viewers.retain(|v| !Arc::ptr_eq(v, viewer) && !v.gone.load(Ordering::Relaxed));
            s.viewers.is_empty()
        };
        if unwatched && p.ended.load(Ordering::Relaxed) {
            lock(&self.processes).retain(|q| !Arc::ptr_eq(q, &p));
            std::thread::spawn(move || p.stop());
        }
    }

    fn connected(&self) -> usize {
        lock(&self.viewers).iter().filter(|v| !v.gone.load(Ordering::Relaxed)).count()
    }
}

/// Listens at `path`, for the user mviewer works for: under sudo the socket
/// is made with that user's file-system identity, so that it is theirs and
/// made only where they may write, and with a umask that leaves it readable and
/// writable by its owner alone from the start, with no `chmod` after `bind`,
/// which a link put at the path meanwhile would redirect. A socket left by an
/// earlier `serve` is replaced; nothing else is.
#[cfg(feature = "collect")]
fn listen(path: &Path) -> std::io::Result<UnixListener> {
    mv_format::output::as_owner(invoking_user(), || {
        if let Ok(m) = std::fs::symlink_metadata(path) {
            if !m.file_type().is_socket() {
                return Err(std::io::Error::other(format!("{} exists and is not a socket", path.display())));
            }
            std::fs::remove_file(path)?;
        }
        // SAFETY: umask only swaps the process's mask, put back at once.
        // Files other threads make meanwhile are private too.
        let mask = unsafe { libc::umask(0o177) };
        let bound = UnixListener::bind(path);
        // SAFETY: as above.
        unsafe { libc::umask(mask) };
        bound
    })
}

/// Whether the peer of `stream` may view: the user mviewer works for (who
/// ran sudo, or who runs serve) and root, by the user ID the kernel gives
/// for the process that connected (`SO_PEERCRED`). The socket is theirs
/// alone already; this holds even if its mode were changed. Gives the pid
/// of that process.
#[cfg(feature = "collect")]
fn admitted(stream: &UnixStream) -> Result<u32, String> {
    use std::os::fd::AsRawFd;
    // SAFETY: ucred is plain data, which getsockopt fills.
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: our own socket, an out-parameter of the size given.
    let status = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if status != 0 {
        return Err(format!("refused a viewer: who it is is unknown ({})", std::io::Error::last_os_error()));
    }
    // SAFETY: geteuid has no preconditions.
    let user = invoking_user().map_or_else(|| unsafe { libc::geteuid() }, |(uid, _)| uid);
    if cred.uid == user || cred.uid == 0 {
        Ok(cred.pid as u32)
    } else {
        Err(format!("refused a viewer run by user {} (pid {}): only user {user} and root may view", cred.uid, cred.pid))
    }
}

/// `mviewer serve`: collects for the viewers that connect to `socket`, from
/// the first one until the last goes away (with `stay`, until Ctrl-C). A
/// program to start is held before it executes until the first viewer
/// connects, so that it is traced from its first instruction; its pid
/// names the socket. With -f in `poll`, the viewers may ask serve to follow
/// the target's children.
#[cfg(feature = "collect")]
pub fn serve(what: Served, poll: &PollArgs, socket: Option<PathBuf>, stay: bool) -> Result<()> {
    let (pid, mut target, launch) = match what {
        Served::Running(pid, target) => (pid, target, None),
        Served::Started(command, args) => {
            let held = prepare_launch(command, ProgramIo::Terminal, poll, args)?;
            let pid = held.held.pid();
            (pid, launched_summary(pid, command), Some(held))
        }
    };
    // Pinned from now on: the pid names another process once this one has
    // ended and been reaped, and the first viewer may take a while. Nothing
    // stops a thread by the pid once it has ended (see `Pin::guard`).
    let pin = Arc::new(target::Pin::new(pid).with_context(|| format!("holding process {pid}"))?);
    pin.guard();
    let started = launch.is_some();
    let path = socket.unwrap_or_else(|| default_socket(pid));
    let listener = listen(&path).with_context(|| format!("listening on {}", path.display()))?;
    if started {
        eprintln!(
            "mviewer serves {}: it starts once a viewer connects, and keeps this terminal. From another one:\n  \
             mviewer view {}",
            mv_core::text::printable(&target.name),
            path.display()
        );
    } else {
        eprintln!("mviewer serves pid {pid}; view it as yourself with:\n  mviewer view {}", path.display());
    }
    let (first, peer) = loop {
        let (stream, _) = listener.accept().context("waiting for a viewer")?;
        match admitted(&stream) {
            Ok(peer) => break (stream, peer),
            Err(why) => eprintln!("{why}"),
        }
    };

    if started {
        PROGRAM_RUNS.store(true, Ordering::Relaxed);
    }
    // A handler rather than ignoring the signals: a program serve starts
    // gets their default actions back when it executes.
    // SAFETY: the handler only reads and stores atomics, which is
    // async-signal-safe.
    unsafe {
        libc::signal(libc::SIGINT, on_interrupt as *const () as libc::sighandler_t);
        if started {
            libc::signal(libc::SIGQUIT, on_interrupt as *const () as libc::sighandler_t);
        }
    }
    // Told to stop, or its terminal closed, serve stops in any case.
    crate::signals::leave_on(&INTERRUPTED, &[libc::SIGTERM, libc::SIGHUP]);
    // The terminal's settings, to put back once the program is gone: an
    // interactive one stopped while it reads a line leaves it raw.
    let terminal = started.then(saved_terminal).flatten();
    // With -f, the tracer and the agent follow children from their fork.
    let family = poll.follow_forks.then(|| Arc::new(Family::default()));
    // Ended while serve waited for its first viewer, the process may have
    // given its pid to another, root's maybe, which collecting by the pid
    // would stop for a heap walk, and load the agent into with --alloc-via
    // agent (found by a review): nothing starts.
    if pin.ended() {
        bail!("process {pid} ended before collection started");
    }
    // Nor for one that came to run as another user meanwhile, which its own may
    // not read.
    if pin.changed_owner() {
        bail!("process {pid} came to run as another user before collection started: {ANOTHER_USER}");
    }
    let c = Collectors::start(pid, poll, &mut target, launch, false, family.as_ref(), None)?;
    if !pin.holds() {
        c.stop();
        bail!("process {pid} ended before collection started");
    }
    let server = Arc::new(Server {
        poll: poll.clone(),
        family,
        descendants: started,
        stay,
        owner: pin.owner(),
        processes: Mutex::new(Vec::new()),
        pending: Mutex::new(HashMap::new()),
        viewers: Mutex::new(Vec::new()),
    });
    let main = Process::spawn(&server, c, target.clone(), pin, Model::default(), false)?;
    if let Err(e) = server.welcome(first, peer) {
        eprintln!("{}", mv_core::text::printable_lines(&format!("{e:#}")));
    }
    // Later viewers, a second one or one that comes back.
    listener.set_nonblocking(true)?;
    let accepting = Arc::new(AtomicBool::new(true));
    let acceptor = {
        let (server, accepting) = (server.clone(), accepting.clone());
        std::thread::Builder::new().name("mv-serve-accept".into()).spawn(move || {
            while accepting.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        match admitted(&stream) {
                            Err(why) => eprintln!("{why}"),
                            Ok(peer) => {
                                if let Err(e) = server.welcome(stream, peer) {
                                    eprintln!("{}", mv_core::text::printable_lines(&format!("{e:#}")));
                                }
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(100))
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(100)),
                }
            }
        })?
    };
    // Until the last viewer goes away (or, once a program serve started
    // has ended, until Ctrl-C; with --stay, until Ctrl-C only).
    while !INTERRUPTED.load(Ordering::Relaxed) && (stay || server.connected() > 0) {
        std::thread::sleep(Duration::from_millis(100));
        // With no viewer to follow them, children forked meanwhile are not
        // followed: their streams would fill, and the readers that fill
        // them would wait, and the program with them.
        if let Some(f) = &server.family
            && server.connected() == 0
        {
            for child in f.untaken() {
                f.close(child);
            }
        }
    }
    accepting.store(false, Ordering::Relaxed);
    let _ = acceptor.join();
    let _ = mv_format::output::as_owner(invoking_user(), || std::fs::remove_file(&path));
    // Without waiting for any viewer: one that reads nothing holds no lock
    // this takes (see `Viewer`).
    for v in lock(&server.viewers).drain(..) {
        v.leave(None);
    }
    // No new child from here on, and no reader waits for one nobody reads.
    if let Some(f) = &server.family {
        f.close_all();
    }
    // A program serve started and still running is stopped with the
    // collectors, as quitting `run` stops its program. Children stop in
    // parallel with it (each takes about a second with eBPF).
    let running = PROGRAM_RUNS.swap(false, Ordering::Relaxed);
    let children: Vec<_> = lock(&server.processes)
        .drain(..)
        .filter(|p| !Arc::ptr_eq(p, &main))
        .map(|p| std::thread::spawn(move || p.stop()))
        .collect();
    main.stop();
    for c in children {
        let _ = c.join();
    }
    if let Some(settings) = terminal {
        // SAFETY: settings read from the same descriptor by tcgetattr.
        unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &settings) };
    }
    match (INTERRUPTED.load(Ordering::Relaxed), running) {
        (true, _) => eprintln!("interrupted; collection stopped"),
        (false, true) => {
            let name = mv_core::text::printable(&target.name);
            eprintln!("the last viewer went away; {name} was stopped, and collection with it")
        }
        (false, false) => eprintln!("the last viewer went away; collection stopped"),
    }
    Ok(())
}

// ----- view ----------------------------------------------------------------

/// The viewer's end of the connection: sends requests and hands each
/// reply to the caller waiting for it.
struct Client {
    writer: Mutex<UnixStream>,
    next: AtomicU64,
    /// The callers waiting for a reply, by request; `None` once the
    /// connection closed, when no reply can come any more.
    waiting: Mutex<Option<HashMap<u64, mpsc::Sender<Reply>>>>,
}

impl Client {
    fn send(&self, r: &ToServer) -> bool {
        wire::write_frame(&mut *lock(&self.writer), r).is_ok()
    }

    fn ask(&self, pid: u32, request: Request) -> bool {
        self.send(&ToServer::For { pid, request })
    }

    /// Sends the request `make(id)` about `pid` and waits for its reply,
    /// at most `timeout`, and no longer than the connection lasts.
    fn call(&self, pid: u32, make: impl FnOnce(u64) -> Request, timeout: Duration) -> Result<Reply, String> {
        const GONE: &str = "the collector is gone";
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel();
        match lock(&self.waiting).as_mut() {
            Some(waiting) => waiting.insert(id, tx),
            None => return Err(GONE.into()),
        };
        let forget = || {
            if let Some(waiting) = lock(&self.waiting).as_mut() {
                waiting.remove(&id);
            }
        };
        if !self.ask(pid, make(id)) {
            forget();
            return Err(GONE.into());
        }
        rx.recv_timeout(timeout).map_err(|e| {
            forget();
            match e {
                mpsc::RecvTimeoutError::Timeout => "the collector did not answer in time".to_string(),
                mpsc::RecvTimeoutError::Disconnected => GONE.to_string(),
            }
        })
    }

    fn deliver(&self, id: u64, reply: Reply) {
        if let Some(tx) = lock(&self.waiting).as_mut().and_then(|waiting| waiting.remove(&id)) {
            let _ = tx.send(reply);
        }
    }

    /// The connection closed: every caller waiting for a reply is told at
    /// once, and later ones without asking.
    fn closed(&self) {
        lock(&self.waiting).take();
    }
}

/// The hex view's memory, read by the collector.
struct RemoteMemory(Arc<Client>, u32);

impl MemoryReader for RemoteMemory {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize, String> {
        let len = buf.len() as u32;
        match self.0.call(self.1, |id| Request::Read { id, addr, len }, Duration::from_secs(2))? {
            Reply::Memory(Ok(bytes)) => {
                let n = bytes.len().min(buf.len());
                buf[..n].copy_from_slice(&bytes[..n]);
                Ok(n)
            }
            Reply::Memory(Err(e)) => Err(e),
            _ => Err("an unexpected answer from the collector".into()),
        }
    }
}

/// Pointer scans, done by the collector.
struct RemotePointers(Arc<Client>, u32);

/// Scans stop the program and read all of its memory: give them time.
const SCAN_TIMEOUT: Duration = Duration::from_secs(120);

impl PointerScanner for RemotePointers {
    fn who_points(&self, start: u64, end: u64, limit: usize) -> Result<Vec<PointerHit>, String> {
        let limit = limit as u32;
        match self.0.call(self.1, |id| Request::WhoPoints { id, start, end, limit }, SCAN_TIMEOUT)? {
            Reply::Pointers(r) => r,
            _ => Err("an unexpected answer from the collector".into()),
        }
    }

    fn reachability(&self, blocks: &[(u64, u64)]) -> Result<Reachability, String> {
        // Serve takes no more (see `wire::read_request`).
        if blocks.len() > wire::MAX_REACH_BLOCKS {
            return Err(format!(
                "a leak scan through serve takes at most {} blocks: the program has {} known",
                wire::MAX_REACH_BLOCKS,
                blocks.len()
            ));
        }
        let blocks = blocks.to_vec();
        match self.0.call(self.1, |id| Request::Reach { id, blocks }, SCAN_TIMEOUT)? {
            Reply::Reach(r) => r,
            _ => Err("an unexpected answer from the collector".into()),
        }
    }
}

/// Where the reader sends each process's stream, by pid.
type Routes = Arc<Mutex<HashMap<u32, mpsc::SyncSender<Message>>>>;

/// A process the collector announced, with its stream; or why a child the
/// viewer asked for cannot be followed.
type Arrived = (u32, Result<(wire::Process, mpsc::Receiver<Message>), String>);

/// What each session shows, which the collector must know: the range on
/// screen and the heat and sharing shown, by pid.
type Focuses = Arc<Mutex<Vec<(u32, Arc<Focus>)>>>;

/// What was last sent of a session's focus.
#[derive(Default)]
struct Sent {
    range: Option<(u64, u64)>,
    heat: (bool, bool),
    sharing: bool,
}

/// A session's recording, by pid: the recorder and where it writes.
type SessionRecording = (u32, Option<Recorder>, Option<(PathBuf, bool)>);

/// What every session of the viewer shares: the connection, the clock,
/// and how to record.
struct ViewContext {
    client: Arc<Client>,
    /// The collector's clock less the viewer's (on another machine).
    offset: i128,
    focuses: Focuses,
    /// `--record`, and `--no-dvr`, as for `run`.
    record: Option<PathBuf>,
    no_dvr: bool,
    rewind_limit: Option<u64>,
    /// The limits of the sessions' rewind buffers and how much each holds:
    /// a new buffer leaves room for what the others may still grow by.
    buffers: Vec<(u64, Arc<mv_format::recorder::RecordingStats>)>,
    /// Each session's recording, by pid, finished when the viewer quits or
    /// when the session is dropped.
    recordings: Vec<SessionRecording>,
    /// Recordings of dropped sessions, being finished.
    finishing: Vec<std::thread::JoinHandle<Option<Kept>>>,
}

impl ViewContext {
    fn reserved(&self) -> u64 {
        let held = |s: &mv_format::recorder::RecordingStats| s.bytes.load(Ordering::Relaxed);
        self.buffers.iter().map(|(limit, stats)| limit.saturating_sub(held(stats))).sum()
    }

    /// A session for a process the collector serves, from the model it
    /// sent, with the requests it can answer.
    fn open(&mut self, p: wire::Process, collected: mpsc::Receiver<Message>) -> Result<mv_tui::sessions::Session> {
        let pid = p.pid;
        let target = TargetSummary {
            pid,
            name: p.name.clone(),
            cmdline: p.cmdline.clone(),
            launched: p.launched,
            residency: p.residency.clone(),
            events: format!("{} · served", p.events),
            parent: p.parent,
            // The collector's machine, which the recording describes.
            arch: p.arch.clone(),
            page_size: p.page_size,
        };
        let model = match p.model.is_empty() {
            true => None,
            false => {
                // This session's recording numbers its events from here.
                let mut m = wire::decode_model(&p.model)?;
                m.restart_count();
                Some(m)
            }
        };
        let offset = self.offset;
        let clock = move || (monotonic_ns() as i128 + offset).max(0) as u64;
        let focus = Arc::new(Focus::default());
        lock(&self.focuses).push((pid, focus.clone()));
        let app = App::new(target.clone()).with_clock(clock).with_focus(focus);
        // `g` finds functions by name in the program's files, which are
        // there only when serve runs on this machine.
        #[cfg(feature = "collect")]
        let app = app.with_symbols(Arc::new(mv_trace::inspect::ElfSymbols::of_process(pid)));
        let mut app = app;
        // A viewer that connects after collection began, and a child
        // followed from its fork, start from the collector's model.
        if let Some(m) = &model {
            app = app.with_model(m.clone());
        }
        if p.memory {
            app = app.with_memory(Box::new(RemoteMemory(self.client.clone(), pid)));
        }
        // Marks go into the collector's stream, and come back in it.
        let (marks_tx, marks_rx) = mv_core::pipeline();
        let client = self.client.clone();
        std::thread::spawn(move || {
            for m in marks_rx {
                if let Message::Events(events) = m {
                    for e in events {
                        client.ask(pid, Request::Mark(e));
                    }
                }
            }
        });
        let record = record_path_for(self.record.as_ref(), self.no_dvr, pid, p.parent);
        let size = RewindSize { asked: self.rewind_limit, reserved: self.reserved() };
        let (rx, recorder, limit) =
            start_recording(&target, record.as_ref(), size, collected, &mut app, marks_tx, model)?;
        if let (Some(limit), Some(r)) = (limit, &recorder) {
            self.buffers.push((limit, r.stats()));
        }
        self.recordings.push((pid, recorder, record));
        if p.walker {
            // W only: serve walks within its budget, and the wire has no
            // way to ask for a walk of the whole heap.
            let (walk_tx, walk_rx) = mpsc::sync_channel::<mv_core::walk::WalkBound>(1);
            let client = self.client.clone();
            std::thread::spawn(move || {
                for _ in walk_rx {
                    client.ask(pid, Request::Walk);
                }
            });
            app = app.with_heap_walker(walk_tx, false);
        }
        if p.pointers {
            app = app.with_pointer_scanner(Arc::new(RemotePointers(self.client.clone(), pid)));
        }
        if p.capture {
            let (capture_tx, capture_rx) = mpsc::sync_channel::<CaptureRequest>(4);
            let client = self.client.clone();
            std::thread::spawn(move || {
                for req in capture_rx {
                    client.ask(pid, Request::Capture(req));
                }
            });
            app = app.with_capturer(capture_tx);
        }
        Ok((app, rx))
    }

    /// Finishes the recording of `pid`'s session, in the background.
    fn drop_session(&mut self, pid: u32) {
        lock(&self.focuses).retain(|(p, _)| *p != pid);
        if let Some(i) = self.recordings.iter().position(|r| r.0 == pid) {
            let (_, recorder, record) = self.recordings.remove(i);
            self.finishing.push(std::thread::spawn(move || finish_recording(recorder, record)));
        }
    }

    /// Finishes every recording; returns those kept.
    fn finish(self) -> Vec<Kept> {
        let mut kept: Vec<Kept> =
            self.recordings.into_iter().filter_map(|(_, r, rec)| finish_recording(r, rec)).collect();
        kept.extend(self.finishing.into_iter().filter_map(|t| t.join().ok().flatten()));
        kept
    }
}

/// Follows children through the collector: the interface asks for each
/// child it sees in its parent's stream, as it asks its own collectors
/// without serve, and the collector serves the child's stream once it
/// collects from it.
struct RemoteFollow<'a> {
    ctx: &'a mut ViewContext,
    arrived: mpsc::Receiver<Arrived>,
}

impl mv_tui::Follow for RemoteFollow<'_> {
    fn follow(&mut self, child: u32, parent: u32, _inherited: Option<Model>) {
        // The collector keeps its own copy of the parent's model at the
        // fork, which the child's session starts from.
        self.ctx.client.send(&ToServer::Follow { child, parent });
    }

    fn decline(&mut self, child: u32) {
        self.ctx.client.send(&ToServer::Decline(child));
    }

    fn started(&mut self) -> Vec<(u32, Result<mv_tui::sessions::Session, String>)> {
        let mut out = Vec::new();
        while let Ok((pid, arrived)) = self.arrived.try_recv() {
            let session = arrived.and_then(|(p, rx)| self.ctx.open(p, rx).map_err(|e| format!("{e:#}")));
            out.push((pid, session));
        }
        out
    }

    // The collector sees a child exit and stops collecting from it.
    fn exited(&mut self, _child: u32) {}

    fn unfollow(&mut self, child: u32) {
        self.ctx.client.send(&ToServer::Unfollow(child));
        self.ctx.drop_session(child);
    }
}

/// What a viewer makes of serve's warning `text` about a process whose
/// latest event so far is at `latest_ns`. A mark serve could not set is a
/// warning of the interface, which said the mark was set when it asked for
/// it: kept in the session's ledger and recording as a collector's warning
/// is, with the time of the latest event, so that the stream stays in order.
/// The rest, and a refused mark before any event, are shown as they come.
fn from_serve(text: String, latest_ns: Option<u64>) -> Message {
    match latest_ns {
        Some(ts) if text.starts_with(mv_core::MARK_NOT_SET) => {
            Message::warning(ts, mv_core::Collector::Interface, text)
        }
        _ => Message::Warning(text),
    }
}

/// `mviewer view`: shows what a collector serves on `socket`, each process
/// in a session of its own (`P` switches), recorded as `run` records.
pub fn view(socket: &Path, record: Option<PathBuf>, no_dvr: bool, rewind_limit: Option<u64>) -> Result<()> {
    let stream = UnixStream::connect(socket).with_context(|| format!("connecting to {}", socket.display()))?;
    let mut reader = stream.try_clone()?;
    let greeting = wire::read_frame::<ToViewer>(&mut reader)
        .context("reading the collector's greeting (serve admits only the user who started it, and root)")?;
    let hello = match greeting {
        ToViewer::Hello(h) => h,
        // Refused, with why: serve has as many viewers as it serves.
        ToViewer::Warning { text, .. } => bail!("{}", mv_core::text::printable(&text)),
        _ => bail!("the collector did not greet first"),
    };
    if hello.version != wire::VERSION {
        bail!("the collector speaks protocol version {}, this viewer {}", hello.version, wire::VERSION);
    }
    // The processes served now, the target first, each with its stream.
    // The collector joins this viewer to each in turn, so the stream of a
    // process joined first can send frames before the next process is
    // announced: those are kept, and routed first once routing starts.
    let routes: Routes = Arc::default();
    let mut initial = Vec::new();
    let mut early = Vec::new();
    while initial.len() < hello.processes as usize {
        match wire::read_frame::<ToViewer>(&mut reader).context("reading what the collector serves")? {
            ToViewer::Process(p) => {
                let (tx, rx) = mv_core::pipeline();
                lock(&routes).insert(p.pid, tx);
                initial.push((p, rx));
            }
            frame @ (ToViewer::Events { .. } | ToViewer::Warning { .. }) if !initial.is_empty() => early.push(frame),
            _ => bail!("the collector did not say what it serves"),
        }
    }
    let client = Arc::new(Client {
        writer: Mutex::new(stream.try_clone()?),
        next: AtomicU64::new(1),
        waiting: Mutex::new(Some(HashMap::new())),
    });
    // What arrives: each process's stream for its session, the children
    // asked for, and replies for their callers.
    let (arrived_tx, arrived) = mpsc::channel::<Arrived>();
    {
        let (client, routes) = (client.clone(), routes.clone());
        std::thread::Builder::new().name("mv-view-reader".into()).spawn(move || {
            let route = |pid: u32, message: Message| {
                let tx = lock(&routes).get(&pid).cloned();
                // A session the interface dropped reads no more.
                if let Some(tx) = tx
                    && tx.send(message).is_err()
                {
                    lock(&routes).remove(&pid);
                }
            };
            // The time of each process's latest event, which stamps the
            // warnings of serve that a session keeps.
            let mut latest: HashMap<u32, u64> = HashMap::new();
            let mut early = early.into_iter();
            while let Some(frame) = early.next().or_else(|| wire::read_frame::<ToViewer>(&mut reader).ok()) {
                match frame {
                    ToViewer::Events { pid, events } => {
                        if let Some(ts) = events.iter().map(|e| e.ts_ns).max() {
                            let t = latest.entry(pid).or_default();
                            *t = (*t).max(ts);
                        }
                        route(pid, Message::Events(events))
                    }
                    ToViewer::Warning { pid, text } => route(pid, from_serve(text, latest.get(&pid).copied())),
                    ToViewer::Reply { id, reply } => client.deliver(id, reply),
                    ToViewer::Process(p) => {
                        let (tx, rx) = mv_core::pipeline();
                        lock(&routes).insert(p.pid, tx);
                        let _ = arrived_tx.send((p.pid, Ok((p, rx))));
                    }
                    ToViewer::NotFollowed { pid, why } => {
                        let _ = arrived_tx.send((pid, Err(why)));
                    }
                    ToViewer::Hello(_) => {}
                }
            }
            // The collector closed the connection (or this viewer is
            // quitting, and nobody reads this any more): what is shown is
            // all there will be, which a live view would not otherwise say,
            // and no reply will come.
            client.closed();
            for tx in lock(&routes).values() {
                let _ = tx.try_send(Message::Warning("mviewer serve went away: nothing more will come".into()));
            }
        })?;
    }
    // The present is the collector's: on another machine (a socket
    // forwarded over SSH), its clock differs from ours by this much.
    let offset = hello.monotonic_ns as i128 - monotonic_ns() as i128;
    let mut ctx = ViewContext {
        client: client.clone(),
        offset,
        focuses: Arc::default(),
        record,
        no_dvr,
        rewind_limit,
        buffers: Vec::new(),
        recordings: Vec::new(),
        finishing: Vec::new(),
    };
    // What each session shows, and whether it shows write or access heat,
    // go to the collector when they change.
    let done = Arc::new(AtomicBool::new(false));
    {
        let (focuses, client, done) = (ctx.focuses.clone(), client.clone(), done.clone());
        std::thread::Builder::new().name("mv-view-focus".into()).spawn(move || {
            let mut sent: HashMap<u32, Sent> = HashMap::new();
            while !done.load(Ordering::Relaxed) {
                let now: Vec<(u32, Arc<Focus>)> = lock(&focuses).clone();
                for (pid, focus) in now {
                    let last = sent.entry(pid).or_default();
                    let range = focus.get();
                    if range != last.range
                        && let Some((start, end)) = range
                    {
                        if !client.ask(pid, Request::Focus { start, end }) {
                            return;
                        }
                        last.range = range;
                    }
                    let heat = (focus.heat(), focus.access_heat());
                    if heat != last.heat {
                        last.heat = heat;
                        if !client.ask(pid, Request::Heat { writes: heat.0, accesses: heat.1 }) {
                            return;
                        }
                    }
                    if focus.sharing() != last.sharing {
                        last.sharing = focus.sharing();
                        if !client.ask(pid, Request::Sharing(last.sharing)) {
                            return;
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        })?;
    }
    let mut sessions = Vec::new();
    for (p, rx) in initial {
        sessions.push(ctx.open(p, rx)?);
    }
    let result = if hello.follows {
        let mut follow = RemoteFollow { ctx: &mut ctx, arrived };
        mv_tui::run_processes(sessions, Some(&mut follow))
    } else {
        mv_tui::run_processes(sessions, None)
    };
    done.store(true, Ordering::Relaxed);
    // Closing the connection ends the reader, and with the senders of the
    // routes, the streams the recorders read: they finish their files.
    let _ = stream.shutdown(std::net::Shutdown::Both);
    lock(&routes).clear();
    let kept = ctx.finish();
    for k in &kept {
        eprintln!("{}", k.report);
    }
    if kept.len() > 1 {
        let files: Vec<String> = kept.iter().map(|k| k.path.display().to_string()).collect();
        eprintln!("replay them together with: mviewer replay {}", files.join(" "));
    }
    result
}

#[cfg(all(test, feature = "collect"))]
mod tests {
    use super::*;
    use clap::Parser;
    use std::time::Instant;

    /// How long a test waits for serve, to listen or to send a frame: a
    /// test that fails then fails, rather than waiting for ever.
    const PATIENCE: Duration = Duration::from_secs(60);

    /// The next frame from serve.
    fn frame(reader: &mut UnixStream) -> ToViewer {
        wire::read_frame::<ToViewer>(reader).expect("a frame from serve in time")
    }

    /// Reads frames until `f` finds what it looks for.
    fn wait_for<T>(reader: &mut UnixStream, mut f: impl FnMut(ToViewer) -> Option<T>) -> T {
        loop {
            if let Some(t) = f(frame(reader)) {
                return t;
            }
        }
    }

    /// A viewer's connection, whose reads give up after [`PATIENCE`].
    fn connect(socket: &Path) -> UnixStream {
        let deadline = std::time::Instant::now() + PATIENCE;
        let stream = loop {
            std::thread::sleep(Duration::from_millis(20));
            if let Ok(stream) = UnixStream::connect(socket) {
                break stream;
            }
            assert!(std::time::Instant::now() < deadline, "the server listens");
        };
        stream.set_read_timeout(Some(PATIENCE)).unwrap();
        stream
    }

    /// The greeting and the processes served, as a viewer reads them.
    fn greeting(reader: &mut UnixStream) -> (Hello, Vec<wire::Process>) {
        let ToViewer::Hello(hello) = frame(reader) else {
            panic!("no greeting first");
        };
        let processes = (0..hello.processes)
            .map(|_| match frame(reader) {
                ToViewer::Process(p) => p,
                other => panic!("not a process: {other:?}"),
            })
            .collect();
        (hello, processes)
    }

    /// Held by the tests that ask for scans: one counts the threads named
    /// for scans in this process, which another such test would add to.
    static SCANS: Mutex<()> = Mutex::new(());

    /// A program a test starts, which outlives the test: killed and reaped
    /// when dropped, also when the test fails.
    struct Program(std::process::Child);

    impl Program {
        /// `sleep`, for longer than any test takes.
        fn sleep() -> Program {
            Program(std::process::Command::new("sleep").arg("1000").spawn().expect("starting sleep"))
        }

        /// `sh` running `script`.
        fn shell(script: &str) -> Program {
            Program(std::process::Command::new("sh").args(["-c", script]).spawn().expect("starting sh"))
        }

        fn pid(&self) -> u32 {
            self.0.id()
        }

        /// The first child the program started, once it has one.
        fn child(&self) -> Killed {
            let pid = self.pid();
            let deadline = std::time::Instant::now() + PATIENCE;
            loop {
                let children = std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children")).unwrap_or_default();
                if let Some(child) = children.split_whitespace().find_map(|c| c.parse().ok()) {
                    return Killed(child);
                }
                assert!(std::time::Instant::now() < deadline, "{pid} started no child");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    /// A process a test's program started, killed when dropped (its parent
    /// reaps it, or init once its parent is gone).
    struct Killed(u32);

    impl Drop for Killed {
        fn drop(&mut self) {
            // SAFETY: plain signal delivery, to a pid that is never 0.
            unsafe { libc::kill(self.0 as libc::pid_t, libc::SIGKILL) };
        }
    }

    impl Drop for Program {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// The top of the stack, once the first snapshot of the mappings came.
    fn stack_of(reader: &mut UnixStream) -> u64 {
        wait_for(reader, |frame| match frame {
            ToViewer::Events { events, .. } => events.iter().find_map(|e| match &e.body {
                Body::Map { vma: v, .. } if v.name.as_deref() == Some("[stack]") => Some(v.end - 4096),
                _ => None,
            }),
            _ => None,
        })
    }

    fn serve_args(args: &[&str]) -> (Option<u32>, Option<PathBuf>, PollArgs, LaunchArgs, Vec<OsString>, bool) {
        let super::super::Command::Serve { pid, socket, poll, launch, command, stay } =
            super::super::Cli::parse_from(args).command
        else {
            panic!("parsed as another command");
        };
        (pid, socket, poll, launch, command, stay)
    }

    /// `serve` against a child of the test (which may read its memory
    /// without root), with a viewer's end made by hand: the greeting, the
    /// stream, a read of memory, and the end when the viewer goes away.
    /// A second viewer that connects meanwhile starts from the model serve
    /// kept, and the first going away does not end serve while it stays.
    #[test]
    fn viewers_are_served_the_stream_and_their_requests() {
        let program = Program::sleep();
        let pid = program.pid();
        let socket = std::env::temp_dir().join(format!("mviewer-test-{}.sock", std::process::id()));
        let args = ["mviewer", "serve", &pid.to_string(), "--socket", socket.to_str().unwrap(), "--via", "poll"];
        let (pid, path, poll, _, _, stay) = serve_args(&args);
        let pid = pid.expect("a pid");
        let target = super::super::summary(&mv_proc::target::inspect(pid).unwrap(), false);
        let server = std::thread::spawn(move || serve(Served::Running(pid, target), &poll, path, stay));
        let stream = connect(&socket);
        let mut reader = stream.try_clone().unwrap();
        let (hello, processes) = greeting(&mut reader);
        assert_eq!((hello.version, hello.follows, processes.len()), (wire::VERSION, false, 1));
        assert_eq!((processes[0].pid, processes[0].memory), (pid, true));
        // The facts of the collector's machine, for the viewer's recording.
        assert_eq!((processes[0].arch.as_str(), processes[0].page_size), (std::env::consts::ARCH, 4096));
        assert!(processes[0].model.is_empty(), "nothing collected before the first viewer");
        // The stream: the first snapshot of the mappings, among others.
        let stack = stack_of(&mut reader);
        let writer = Mutex::new(stream.try_clone().unwrap());
        let ask = |request| wire::write_frame(&mut *lock(&writer), &ToServer::For { pid, request }).is_ok();
        assert!(ask(Request::Read { id: 9, addr: stack, len: 64 }));
        let reply = wait_for(&mut reader, |frame| match frame {
            ToViewer::Reply { id, reply } => Some((id, reply)),
            _ => None,
        });
        assert!(matches!(reply, (9, Reply::Memory(Ok(ref bytes))) if bytes.len() == 64), "{reply:?}");
        // Without root this collector may not stop the program: a copy of
        // memory contents is refused, and the refusal says so.
        assert!(!processes[0].capture);
        let req = CaptureRequest { start: stack, end: stack + 4096, label: "mark 1".into() };
        assert!(ask(Request::Capture(req)));
        let refused = wait_for(&mut reader, |frame| match frame {
            ToViewer::Warning { text, .. } if text.starts_with(mv_core::contents::NOT_KEPT) => Some(text),
            _ => None,
        });
        assert!(refused.contains("mark 1") && refused.contains("cannot stop"), "{refused}");
        // A second viewer starts from what serve kept: the mappings.
        let second = connect(&socket);
        let mut second_reader = second.try_clone().unwrap();
        let (_, processes) = greeting(&mut second_reader);
        let model = wire::decode_model(&processes[0].model).unwrap();
        assert!(model.vmas().any(|v| v.name.as_deref() == Some("[stack]")), "the second viewer starts from the model");
        // The first goes; serve goes on answering the second, then ends
        // with it.
        drop((stream, reader, writer));
        let read = ToServer::For { pid, request: Request::Read { id: 1, addr: stack, len: 16 } };
        assert!(wire::write_frame(&mut second.try_clone().unwrap(), &read).is_ok());
        let reply = wait_for(&mut second_reader, |frame| match frame {
            ToViewer::Reply { id, reply } => Some((id, reply)),
            _ => None,
        });
        assert!(matches!(reply, (1, Reply::Memory(Ok(ref bytes))) if bytes.len() == 16), "{reply:?}");
        drop((second, second_reader));
        server.join().unwrap().unwrap();
    }

    /// `serve -- PROGRAM`: the program starts once a viewer connects, traced
    /// from its first instruction without root; serve may stop it, so it keeps
    /// memory contents when asked; and it is stopped when the viewer goes away.
    #[test]
    fn a_program_serve_starts_waits_for_the_viewer_and_ends_with_it() {
        let socket = std::env::temp_dir().join(format!("mviewer-test-{}-started.sock", std::process::id()));
        let args = ["mviewer", "serve", "--socket", socket.to_str().unwrap(), "--", "sleep", "1000"];
        let (pid, path, poll, launch, command, stay) = serve_args(&args);
        assert!(pid.is_none());
        assert_eq!(command, ["sleep", "1000"]);
        let server = std::thread::spawn(move || serve(Served::Started(&command, &launch), &poll, path, stay));
        let stream = connect(&socket);
        let mut reader = stream.try_clone().unwrap();
        let (_, processes) = greeting(&mut reader);
        let p = &processes[0];
        assert!(p.launched && p.capture && p.walker, "{p:?}");
        assert_eq!(p.name, "sleep");
        let pid = p.pid;
        // Traced from its start, and its stack is there to copy.
        let (mut from_start, mut stack) = (false, None);
        while !from_start || stack.is_none() {
            if let ToViewer::Events { events, .. } = frame(&mut reader) {
                for e in &events {
                    match &e.body {
                        Body::HeapTraced { from_start: true } => from_start = true,
                        Body::Map { vma: v, .. } if v.name.as_deref() == Some("[stack]") => stack = Some(v.end - 4096),
                        _ => {}
                    }
                }
            }
        }
        let at = stack.unwrap();
        let req = CaptureRequest { start: at, end: at + 4096, label: "mark 1".into() };
        let capture = ToServer::For { pid, request: Request::Capture(req) };
        assert!(wire::write_frame(&mut stream.try_clone().unwrap(), &capture).is_ok());
        let capture = wait_for(&mut reader, |frame| match frame {
            ToViewer::Events { events, .. } => events.into_iter().find_map(|e| match e.body {
                Body::Contents(c) => Some(c),
                _ => None,
            }),
            _ => None,
        });
        assert_eq!((&*capture.label, capture.copied()), ("mark 1", 4096), "with their bytes");
        // The viewer goes away: the program is stopped with the collectors.
        drop((stream, reader));
        server.join().unwrap().unwrap();
        assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists(), "the program was stopped");
    }

    /// A viewer's copy of memory is bounded as its mark is (found by a
    /// review): its label, which goes into the stream with the copy and its
    /// mark, to every viewer and recording, has at most [`MARK_LABEL_MAX`]
    /// bytes, and its range is not empty. One that is not is refused, with
    /// why, to that viewer alone, and nothing of it enters the stream; a
    /// copy asked for after it is made, and both viewers get it.
    #[test]
    fn a_viewers_copy_is_bounded_as_its_mark_and_refused_to_it_alone() {
        let socket = std::env::temp_dir().join(format!("mviewer-test-{}-copies.sock", std::process::id()));
        let args = ["mviewer", "serve", "--socket", socket.to_str().unwrap(), "--", "sleep", "1000"];
        let (_, path, poll, launch, command, stay) = serve_args(&args);
        let server = std::thread::spawn(move || serve(Served::Started(&command, &launch), &poll, path, stay));
        let first = connect(&socket);
        let mut first_reader = first.try_clone().unwrap();
        let (_, processes) = greeting(&mut first_reader);
        let pid = processes[0].pid;
        let stack = stack_of(&mut first_reader);
        let second = connect(&socket);
        let mut second_reader = second.try_clone().unwrap();
        greeting(&mut second_reader);
        let long: Arc<str> = "x".repeat(MARK_LABEL_MAX + 1).into();
        let copy = |start, end, label: &Arc<str>| {
            let request = Request::Capture(CaptureRequest { start, end, label: label.clone() });
            assert!(wire::write_frame(&mut first.try_clone().unwrap(), &ToServer::For { pid, request }).is_ok());
        };
        copy(stack, stack + 4096, &long);
        copy(stack, stack, &"empty".into());
        copy(stack, stack + 4096, &"after".into());
        // What a viewer gets of the copies, until the one made: the
        // refusals.
        let refusals = |reader: &mut UnixStream| {
            let mut refused = Vec::new();
            loop {
                match frame(reader) {
                    ToViewer::Warning { pid: from, text }
                        if from == pid && text.starts_with(mv_core::contents::NOT_KEPT) =>
                    {
                        refused.push(text)
                    }
                    ToViewer::Events { events, .. } => {
                        for e in &events {
                            let label = match &e.body {
                                Body::Mark { label } => label,
                                Body::Contents(c) => &c.label,
                                _ => continue,
                            };
                            assert!(label.len() <= MARK_LABEL_MAX, "the long label entered the stream");
                            if matches!(e.body, Body::Contents(_)) && &**label == "after" {
                                return refused;
                            }
                        }
                    }
                    _ => {}
                }
            }
        };
        let refused = refusals(&mut first_reader);
        assert_eq!(refused.len(), 2, "{refused:?}");
        let label = format!("serve refused a label of {} bytes: at most {MARK_LABEL_MAX}", MARK_LABEL_MAX + 1);
        assert_eq!(refused[0], format!("{}: {label}", mv_core::contents::NOT_KEPT));
        assert!(refused[1].starts_with(mv_core::contents::NOT_KEPT) && refused[1].contains("serve refused the range"));
        assert_eq!(refusals(&mut second_reader), Vec::<String>::new(), "the other viewer was told of them");
        drop((first, first_reader, second, second_reader));
        server.join().unwrap().unwrap();
    }

    /// A copy refused because the one before is still being made, or
    /// because the collectors cannot stop the program, is said to the
    /// viewer that asked alone (found by a review): before, the refusal
    /// went into the stream, and every viewer's interface counted it
    /// against the marks it waited for.
    #[test]
    fn a_copy_refused_is_said_to_its_viewer_alone() {
        let live = Program::sleep();
        let pid = live.pid();
        let (marks, stream) = mpsc::sync_channel(16);
        // A copier that takes nothing: always still copying.
        let (capturer, _copies) = mpsc::sync_channel::<CaptureRequest>(0);
        let p = Process {
            pid,
            pin: Arc::new(target::Pin::new(pid).unwrap()),
            target: super::super::summary(&target::inspect(pid).unwrap(), false),
            from_fork: false,
            can: (false, false, true),
            memory: ProcessMemory::new(pid),
            handles: Mutex::new(Some(Handles {
                focus: Arc::new(Focus::default()),
                marks,
                walker: None,
                capturer: Some(capturer),
                pointers: None,
            })),
            stream: Mutex::new(Stream { model: Model::default(), viewers: Vec::new(), forks: Vec::new() }),
            collectors: Mutex::new(None),
            ended: AtomicBool::new(false),
            exited: AtomicBool::new(false),
            foreign: AtomicBool::new(false),
            asked: Mutex::new(Vec::new()),
            forwarder: Mutex::new(None),
        };
        let (viewer, mut theirs) = viewer_pair();
        theirs.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        p.handle(&viewer, Request::Capture(CaptureRequest { start: 0x1000, end: 0x2000, label: "busy".into() }));
        match wire::read_frame::<ToViewer>(&mut theirs) {
            Ok(ToViewer::Warning { pid: from, text }) => {
                assert_eq!(from, pid);
                assert_eq!(
                    text,
                    format!("{} at busy: still copying the one asked for before", mv_core::contents::NOT_KEPT)
                );
            }
            other => panic!("the viewer that asked was not told: {other:?}"),
        }
        assert!(stream.try_recv().is_err(), "the refusal went into the stream, to every viewer");
    }

    /// `serve -f -- PROGRAM`: the viewer asks for a child it saw forked, and
    /// serve serves it on the same connection, from its parent's model at the
    /// fork, its allocations traced from there by the preload agent without
    /// root.
    #[test]
    fn serve_follows_a_forked_child_from_its_fork_for_the_viewer() {
        let socket = std::env::temp_dir().join(format!("mviewer-test-{}-forks.sock", std::process::id()));
        // Python forks a child, which allocates and sleeps, for longer
        // than the test takes: it ends with its parent, which serve stops
        // at the end. (A child that executes a program, as one a shell
        // starts, is not a copy.)
        let script = "import ctypes, os, time\nlibc = ctypes.CDLL(None)\nx = bytearray(300000)\npid = os.fork()\nif \
                      pid == 0:\n    libc.prctl(1, 9)\n    y = [bytearray(5000) for _ in range(100)]\n    \
                      time.sleep(1000)\n    os._exit(0)\nos.waitpid(pid, 0)";
        let args = ["mviewer", "serve", "-f", "--socket", socket.to_str().unwrap(), "--", "python3", "-c", script];
        let (_, path, poll, launch, command, stay) = serve_args(&args);
        let server = std::thread::spawn(move || serve(Served::Started(&command, &launch), &poll, path, stay));
        let stream = connect(&socket);
        let mut reader = stream.try_clone().unwrap();
        let (hello, processes) = greeting(&mut reader);
        assert!(hello.follows);
        let parent = processes[0].pid;
        // The fork, in the parent's stream.
        let child = wait_for(&mut reader, |frame| match frame {
            ToViewer::Events { pid, events } if pid == parent => events.iter().find_map(|e| match &e.body {
                Body::Fork { child, .. } => Some(*child),
                _ => None,
            }),
            _ => None,
        });
        let follow = ToServer::Follow { child, parent };
        assert!(wire::write_frame(&mut stream.try_clone().unwrap(), &follow).is_ok());
        let served = wait_for(&mut reader, |frame| match frame {
            ToViewer::Process(p) if p.pid == child => Some(Ok(p)),
            ToViewer::NotFollowed { pid, why } if pid == child => Some(Err(why)),
            _ => None,
        })
        .expect("serve follows the child");
        assert!(served.from_fork, "{served:?}");
        assert_eq!(served.parent, Some(parent));
        let inherited = wire::decode_model(&served.model).unwrap();
        assert!(inherited.heap().total().live_bytes >= 300_000, "the child starts with its parent's heap");
        // The child's own allocations, in its own stream.
        let mut bytes = 0;
        while bytes < 100 * 5000 {
            if let ToViewer::Events { pid, events } = frame(&mut reader)
                && pid == child
            {
                for e in &events {
                    if let Body::Alloc { size, .. } = e.body
                        && size >= 5000
                    {
                        bytes += size;
                    }
                }
            }
        }
        drop((stream, reader));
        server.join().unwrap().unwrap();
    }

    /// Serve follows only a child of a process it collects from, as the
    /// kernel says (found by a review): while nothing follows children
    /// from their fork, as when polling without root, a viewer could name
    /// any process as a child, and serve, which may be root, read and
    /// stopped it for the viewer. A process that is not the target's child
    /// is refused, with why, and so is the target's child named with a
    /// parent serve does not collect from; the target's child is followed.
    #[test]
    fn serve_follows_only_a_child_the_kernel_confirms() {
        let shell = Program::shell("sleep 1000 & wait");
        let pid = shell.pid();
        let child = shell.child();
        let other = Program::sleep();
        let socket = std::env::temp_dir().join(format!("mviewer-test-{}-confirms.sock", std::process::id()));
        let pid_arg = pid.to_string();
        let args = ["mviewer", "serve", &pid_arg, "-f", "--socket", socket.to_str().unwrap(), "--via", "poll"];
        let (_, path, poll, _, _, stay) = serve_args(&args);
        let target = super::super::summary(&mv_proc::target::inspect(pid).unwrap(), false);
        let server = std::thread::spawn(move || serve(Served::Running(pid, target), &poll, path, stay));
        let stream = connect(&socket);
        let mut reader = stream.try_clone().unwrap();
        let (hello, _) = greeting(&mut reader);
        assert!(hello.follows);
        let ask = |child, parent| {
            assert!(wire::write_frame(&mut stream.try_clone().unwrap(), &ToServer::Follow { child, parent }).is_ok())
        };
        let answer = |reader: &mut UnixStream, child: u32| {
            wait_for(reader, |frame| match frame {
                ToViewer::Process(p) if p.pid == child => Some(Ok(p)),
                ToViewer::NotFollowed { pid, why } if pid == child => Some(Err(why)),
                _ => None,
            })
        };
        // Not the target's child: the test's.
        ask(other.pid(), pid);
        let why = answer(&mut reader, other.pid()).expect_err("serve followed a process that is not a child");
        assert_eq!(why, format!("its parent is process {}, not {pid}", std::process::id()));
        // The target's child, named as the child of a process serve does
        // not collect from.
        ask(child.0, other.pid());
        let why = answer(&mut reader, child.0).expect_err("serve followed a child of a process it does not serve");
        assert!(why.contains("not one serve collects from"), "{why}");
        // The target's child, as the kernel says.
        ask(child.0, pid);
        let followed = answer(&mut reader, child.0).expect("serve follows the target's child");
        assert_eq!(followed.parent, Some(pid));
        drop((stream, reader));
        server.join().unwrap().unwrap();
    }

    /// Serve follows as many processes as the interface shows, the target
    /// with them, and refuses more, saying why (found by a review): each
    /// has collectors of its own, and a viewer named any number.
    #[test]
    fn serve_follows_no_more_processes_than_the_interface_shows() {
        let shell = Program::shell(&format!("for i in $(seq {MAX_PROCESSES}); do sleep 1000 & done; wait"));
        let pid = shell.pid();
        let deadline = Instant::now() + PATIENCE;
        let children: Vec<Killed> = loop {
            let children = std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children")).unwrap_or_default();
            let children: Vec<u32> = children.split_whitespace().filter_map(|c| c.parse().ok()).collect();
            if children.len() == MAX_PROCESSES {
                break children.into_iter().map(Killed).collect();
            }
            assert!(Instant::now() < deadline, "{pid} started {} children", children.len());
            std::thread::sleep(Duration::from_millis(10));
        };
        let socket = std::env::temp_dir().join(format!("mviewer-test-{}-follows.sock", std::process::id()));
        let pid_arg = pid.to_string();
        let args = ["mviewer", "serve", &pid_arg, "-f", "--socket", socket.to_str().unwrap(), "--via", "poll"];
        let (_, path, poll, _, _, stay) = serve_args(&args);
        let target = super::super::summary(&mv_proc::target::inspect(pid).unwrap(), false);
        let server = std::thread::spawn(move || serve(Served::Running(pid, target), &poll, path, stay));
        let stream = connect(&socket);
        let mut reader = stream.try_clone().unwrap();
        greeting(&mut reader);
        for child in &children {
            let follow = ToServer::Follow { child: child.0, parent: pid };
            assert!(wire::write_frame(&mut stream.try_clone().unwrap(), &follow).is_ok());
        }
        let (mut followed, mut refused) = (0, Vec::new());
        while followed + refused.len() < children.len() {
            match wire::read_frame::<ToViewer>(&mut reader).expect("an answer to each follow") {
                ToViewer::Process(p) if p.parent == Some(pid) => followed += 1,
                ToViewer::NotFollowed { why, .. } => refused.push(why),
                _ => {}
            }
        }
        assert_eq!((followed, refused), (MAX_PROCESSES - 1, vec![FOLLOWS_ENOUGH.to_string()]));
        drop((stream, reader, children));
        server.join().unwrap().unwrap();
    }

    /// Serve follows no child of another user than the program's, as the
    /// agent's reader follows none: serve, root maybe, would read what that
    /// user may not. A child that made itself undumpable, whose files in /proc
    /// are root's as a set-user-ID program's are, is refused, saying whose it
    /// is.
    #[test]
    fn serve_follows_no_child_of_another_user() {
        let shell = Program::shell(
            "python3 -c 'import ctypes, time; ctypes.CDLL(None).prctl(4, 0, 0, 0, 0); time.sleep(1000)' & wait",
        );
        let pid = shell.pid();
        let child = shell.child();
        let deadline = Instant::now() + PATIENCE;
        while target::owner(child.0) != Some(0) {
            assert!(Instant::now() < deadline, "the child never made itself undumpable");
            std::thread::sleep(Duration::from_millis(10));
        }
        let socket = std::env::temp_dir().join(format!("mviewer-test-{}-owner.sock", std::process::id()));
        let pid_arg = pid.to_string();
        let args = ["mviewer", "serve", &pid_arg, "-f", "--socket", socket.to_str().unwrap(), "--via", "poll"];
        let (_, path, poll, _, _, stay) = serve_args(&args);
        let target = super::super::summary(&mv_proc::target::inspect(pid).unwrap(), false);
        let server = std::thread::spawn(move || serve(Served::Running(pid, target), &poll, path, stay));
        let stream = connect(&socket);
        let mut reader = stream.try_clone().unwrap();
        let (hello, _) = greeting(&mut reader);
        assert!(hello.follows);
        let follow = ToServer::Follow { child: child.0, parent: pid };
        assert!(wire::write_frame(&mut stream.try_clone().unwrap(), &follow).is_ok());
        let why = wait_for(&mut reader, |frame| match frame {
            ToViewer::Process(p) if p.pid == child.0 => Some(Ok(p)),
            ToViewer::NotFollowed { pid, why } if pid == child.0 => Some(Err(why)),
            _ => None,
        })
        .expect_err("serve followed a child of another user");
        // SAFETY: getuid has no preconditions.
        let user = unsafe { libc::getuid() };
        assert_eq!(why, format!("it is user 0's, the program user {user}'s"));
        drop((stream, reader));
        server.join().unwrap().unwrap();
    }

    /// A program that allocates and frees in a loop, which the preload agent
    /// traces without root: a stream of some MiB a second.
    const BUSY: &str = "while True:\n    x = [bytearray(5000) for _ in range(1000)]";

    /// A viewer that reads nothing holds up nobody (found by a review): a
    /// viewer that connects meanwhile is greeted at once; the one that
    /// reads nothing is let go once it has read nothing for [`STALL`] while
    /// the stream waited for room with it; and the stream goes on to the
    /// viewer that reads. Before, serve wrote to each viewer under the
    /// stream's lock, and waited for ever.
    #[test]
    fn a_viewer_that_reads_nothing_holds_up_nobody() {
        let socket = std::env::temp_dir().join(format!("mviewer-test-{}-stall.sock", std::process::id()));
        let args = ["mviewer", "serve", "--socket", socket.to_str().unwrap(), "--", "python3", "-c", BUSY];
        let (_, path, poll, launch, command, stay) = serve_args(&args);
        let server = std::thread::spawn(move || serve(Served::Started(&command, &launch), &poll, path, stay));
        // The viewer that reads, in a thread of its own: when each frame of
        // events came.
        let reads = connect(&socket);
        let (came, events) = mpsc::channel::<Instant>();
        let reader = {
            let mut reads = reads.try_clone().unwrap();
            std::thread::spawn(move || {
                while let Ok(frame) = wire::read_frame::<ToViewer>(&mut reads) {
                    if matches!(frame, ToViewer::Events { .. }) && came.send(Instant::now()).is_err() {
                        break;
                    }
                }
            })
        };
        events.recv_timeout(PATIENCE).expect("events for the viewer that reads");
        // The viewer that reads nothing, not even its greeting: its
        // connection, then its outbox, fill within a second or two.
        let mut stalled = connect(&socket);
        std::thread::sleep(Duration::from_secs(1));
        // One more is greeted at once, and goes.
        let mut third = connect(&socket);
        third.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        greeting(&mut third);
        drop(third);
        // The one that reads nothing is let go: its connection is shut
        // down, and writing to it fails.
        let deadline = Instant::now() + PATIENCE;
        stalled.set_nonblocking(true).unwrap();
        let focus =
            wire::encode_frame(&ToServer::For { pid: 0, request: Request::Focus { start: 0, end: 0 } }).unwrap();
        let gone = loop {
            use std::io::Write;
            match stalled.write(&focus) {
                Err(e) if e.kind() != std::io::ErrorKind::WouldBlock => break Instant::now(),
                _ => {}
            }
            assert!(Instant::now() < deadline, "the viewer that reads nothing was never let go");
            std::thread::sleep(Duration::from_millis(50));
        };
        // The stream goes on to the viewer that reads.
        loop {
            let at = events.recv_timeout(PATIENCE).expect("events after the other viewer was let go");
            if at > gone {
                break;
            }
        }
        let _ = reads.shutdown(std::net::Shutdown::Both);
        reader.join().unwrap();
        drop((reads, stalled));
        server.join().unwrap().unwrap();
    }

    /// Viewers that read nothing hold the stream for [`STALL`] in all, not
    /// for [`STALL`] each (found by a review): the streams wait for room
    /// with each viewer in turn, and each wait gave its viewer [`STALL`]
    /// from its own start, so that the second viewer, which had stopped
    /// reading as early as the first, was let go [`STALL`] after the
    /// first. Now the time is counted from when each last read.
    #[test]
    fn viewers_that_read_nothing_hold_the_stream_for_one_stall_in_all() {
        let (first, _first_end) = viewer_pair();
        let (second, _second_end) = viewer_pair();
        // More than their connections and outboxes hold, which neither
        // reads.
        let frame = ToViewer::Warning { pid: 0, text: "x".repeat(1 << 20) };
        for _ in 0..(ROOM >> 20) + 4 {
            assert!(first.send(&frame) && second.send(&frame));
        }
        let start = Instant::now();
        // As a stream waits for each of its viewers in turn.
        for viewer in [&first, &second] {
            viewer.wait_for_room();
        }
        let held = start.elapsed();
        assert!(first.gone.load(Ordering::Relaxed) && second.gone.load(Ordering::Relaxed));
        assert!(held < STALL + STALL / 2, "the stream waited {held:?} for two viewers that read nothing");
    }

    /// An answer waits for the frame being written at most, not behind
    /// the streams' frames (found by a review): with four frames of stream
    /// waiting, the first of them being written, a reply put into the
    /// outbox after them comes second.
    #[test]
    fn answers_go_ahead_of_the_streams() {
        let (viewer, mut theirs) = viewer_pair();
        let frame = ToViewer::Warning { pid: 0, text: "x".repeat(1 << 20) };
        for _ in 0..4 {
            assert!(viewer.send(&frame));
        }
        // The first is being written, more than the connection holds.
        std::thread::sleep(Duration::from_millis(200));
        assert!(viewer.answer(&ToViewer::Reply { id: 7, reply: Reply::Memory(Ok(vec![1, 2, 3])) }));
        let order: Vec<bool> = (0..5)
            .map(|_| matches!(wire::read_frame::<ToViewer>(&mut theirs).unwrap(), ToViewer::Reply { id: 7, .. }))
            .collect();
        assert_eq!(order, [false, true, false, false, false]);
    }

    /// A copy refused before its label is looked at says the label back
    /// cut to [`MARK_LABEL_MAX`] bytes, at a character's boundary (a
    /// review had one of 64 MiB said back whole).
    #[test]
    fn a_refused_copy_says_its_label_back_cut() {
        let (viewer, mut theirs) = viewer_pair();
        // The second cut inside a character, which starts at an odd byte.
        for label in ["x".repeat(1 << 20), format!("x{}", "é".repeat(MARK_LABEL_MAX))] {
            let req = mv_core::contents::CaptureRequest { start: 0x1000, end: 0x2000, label: label.as_str().into() };
            refuse(&viewer, 7, Request::Capture(req), "why");
            let ToViewer::Warning { pid: 7, text } = wire::read_frame::<ToViewer>(&mut theirs).unwrap() else {
                panic!("not a warning about the process")
            };
            let cut = text.strip_prefix(&format!("{} at ", mv_core::contents::NOT_KEPT)).unwrap();
            let cut = cut.strip_suffix("…: why").expect("the label cut, and why");
            assert!(cut.len() <= MARK_LABEL_MAX && label.starts_with(cut), "{} bytes", cut.len());
            assert!(cut.len() > MARK_LABEL_MAX - 4, "{} bytes", cut.len());
        }
    }

    /// A viewer that went leaves no connection behind (found by a review):
    /// serve's end of it stayed in the target's list of viewers until a
    /// frame was next sent to them, which a quiet target may never do, so
    /// that viewers that came and went kept a descriptor each. Serve's
    /// ends of its connections are the sockets with its path in
    /// /proc/net/unix, but the one it listens on.
    #[test]
    fn a_viewer_that_went_leaves_no_connection_behind() {
        let quiet = Program::sleep();
        let pid = quiet.pid();
        let socket = std::env::temp_dir().join(format!("mviewer-test-{}-churn.sock", std::process::id()));
        let pid_arg = pid.to_string();
        let path_arg = socket.to_str().unwrap();
        let args = ["mviewer", "serve", &pid_arg, "--socket", path_arg, "--via", "poll", "--no-smaps", "--no-pages"];
        let (_, path, poll, _, _, stay) = serve_args(&args);
        let target = super::super::summary(&mv_proc::target::inspect(pid).unwrap(), false);
        let server = std::thread::spawn(move || serve(Served::Running(pid, target), &poll, path, stay));
        let ends = || {
            let unix = std::fs::read_to_string("/proc/self/net/unix").unwrap();
            unix.lines().filter(|l| l.ends_with(&format!(" {path_arg}"))).count().saturating_sub(1)
        };
        let mut stays = connect(&socket);
        greeting(&mut stays);
        // Once the first look at the target has been sent, nothing more
        // is: it sleeps.
        std::thread::sleep(Duration::from_secs(1));
        for _ in 0..5 {
            let mut goes = connect(&socket);
            greeting(&mut goes);
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while ends() > 1 {
            assert!(Instant::now() < deadline, "serve keeps {} connections for the one viewer left", ends());
            std::thread::sleep(Duration::from_millis(50));
        }
        drop(stays);
        server.join().unwrap().unwrap();
    }

    /// Serve serves at most [`MAX_VIEWERS`] viewers at once (found by a
    /// review): one more is refused before any greeting, told why if it
    /// reads; once one goes, another is served.
    #[test]
    fn serve_serves_at_most_max_viewers() {
        let (_program, _pid, socket, server) = serve_sleep("viewers");
        let mut viewers: Vec<UnixStream> = (0..MAX_VIEWERS)
            .map(|_| {
                let mut v = connect(&socket);
                greeting(&mut v);
                v
            })
            .collect();
        let mut refused = connect(&socket);
        match frame(&mut refused) {
            ToViewer::Warning { text, .. } => assert!(text.contains("the most it serves"), "{text}"),
            other => panic!("one viewer too many was served: {other:?}"),
        }
        assert!(wire::read_frame::<ToViewer>(&mut refused).is_err(), "then its connection closes");
        drop(viewers.pop());
        let deadline = Instant::now() + PATIENCE;
        loop {
            let mut v = connect(&socket);
            match frame(&mut v) {
                ToViewer::Hello(_) => break,
                ToViewer::Warning { .. } => assert!(Instant::now() < deadline, "no room once a viewer went"),
                other => panic!("not a greeting: {other:?}"),
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        drop(viewers);
        server.join().unwrap().unwrap();
        let _ = std::fs::remove_dir_all(socket.parent().unwrap());
    }

    /// Serve against a child of the test, at a socket in a directory of its
    /// own that any user may enter: the server's thread and the socket.
    fn serve_sleep(what: &str) -> (Program, u32, PathBuf, std::thread::JoinHandle<Result<()>>) {
        use std::os::unix::fs::PermissionsExt;
        let child = Program::sleep();
        let dir = std::env::temp_dir().join(format!("mviewer-test-{}-{what}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let socket = dir.join("serve.sock");
        let pid = child.pid().to_string();
        let args = ["mviewer", "serve", &pid, "--socket", socket.to_str().unwrap(), "--via", "poll"];
        let (pid, path, poll, _, _, stay) = serve_args(&args);
        let pid = pid.expect("a pid");
        let target = super::super::summary(&mv_proc::target::inspect(pid).unwrap(), false);
        let server = std::thread::spawn(move || serve(Served::Running(pid, target), &poll, path, stay));
        (child, pid, socket, server)
    }

    /// The socket is its owner's alone from the start (made with a umask,
    /// mode 0600), and a process of another user that connects all the
    /// same, once the mode was opened to all, is refused by the credentials
    /// the kernel gives for it, before any greeting, while the user's
    /// viewer is served on. The other user is `nobody`, through sudo when it
    /// needs no password.
    #[test]
    fn only_the_user_and_root_may_view() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let (_program, pid, socket, server) = serve_sleep("peers");
        let stream = connect(&socket);
        let m = std::fs::symlink_metadata(&socket).unwrap();
        // SAFETY: geteuid has no preconditions.
        assert_eq!((m.mode() & 0o777, m.uid()), (0o600, unsafe { libc::geteuid() }));
        let mut reader = stream.try_clone().unwrap();
        greeting(&mut reader);
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o666)).unwrap();
        let as_nobody = |args: &[&str]| {
            std::process::Command::new("sudo").args(["-n", "-u", "nobody"]).args(args).current_dir("/").output()
        };
        if as_nobody(&["true"]).is_ok_and(|out| out.status.success()) {
            let script = format!(
                "import socket\ns = socket.socket(socket.AF_UNIX)\ns.connect({:?})\nprint('read', len(s.recv(65536)))",
                socket.to_str().unwrap()
            );
            let out = as_nobody(&["python3", "-I", "-c", &script]).unwrap();
            let said = String::from_utf8_lossy(&out.stdout);
            assert!(out.status.success(), "{said}{}", String::from_utf8_lossy(&out.stderr));
            assert_eq!(said.trim(), "read 0", "nobody is refused before the greeting");
        } else {
            eprintln!("skipped the other user: sudo asks for a password");
        }
        // The user's viewer is served on.
        let stack = stack_of(&mut reader);
        let read = ToServer::For { pid, request: Request::Read { id: 3, addr: stack, len: 32 } };
        assert!(wire::write_frame(&mut stream.try_clone().unwrap(), &read).is_ok());
        let reply = wait_for(&mut reader, |frame| match frame {
            ToViewer::Reply { id, reply } => Some((id, reply)),
            _ => None,
        });
        assert!(matches!(reply, (3, Reply::Memory(Ok(ref bytes))) if bytes.len() == 32), "{reply:?}");
        drop((stream, reader));
        server.join().unwrap().unwrap();
        let _ = std::fs::remove_dir_all(socket.parent().unwrap());
    }

    /// A viewer's marks are marks only: an allocation sent as one is
    /// refused with a warning and never enters the stream, and a mark is
    /// stamped by serve when it arrives. A viewer's pointer scans are made
    /// one after the other in one thread of its own: a hundred `Reach`
    /// requests are all answered, by one thread.
    #[test]
    fn a_viewer_sends_only_marks_and_its_scans_take_one_thread() {
        let _alone = lock(&SCANS);
        let (_program, pid, socket, server) = serve_sleep("requests");
        let stream = connect(&socket);
        let mut reader = stream.try_clone().unwrap();
        greeting(&mut reader);
        let writer = Mutex::new(stream.try_clone().unwrap());
        let ask = |request| wire::write_frame(&mut *lock(&writer), &ToServer::For { pid, request }).is_ok();
        let forged = mv_core::Event {
            ts_ns: 1,
            tid: 4242,
            src: mv_core::Source::Agent,
            body: Body::Alloc { addr: 0xdead_0000, size: 77, stack: 0 },
        };
        assert!(ask(Request::Mark(forged)));
        let asked = monotonic_ns();
        let mark =
            || Request::Mark(mv_core::Event::new(1, mv_core::Source::Agent, Body::Mark { label: "mark 1".into() }));
        assert!(ask(mark()));
        // Serve answers a mark it cannot take while the collectors catch up
        // (their channel is full): the test asks again, as the user would.
        let (mut refused, mut marked, mut busy) = (None, None, 0);
        while refused.is_none() || marked.is_none() {
            match frame(&mut reader) {
                ToViewer::Warning { text, .. } if text.contains("not one") => {
                    assert!(text.starts_with(mv_core::MARK_NOT_SET), "{text}");
                    refused = Some(text);
                }
                ToViewer::Warning { text, .. } if text.starts_with(mv_core::MARK_NOT_SET) => {
                    assert!(text.contains("busy"), "{text}");
                    busy += 1;
                    assert!(busy < 1000, "serve stays too busy for a mark");
                    std::thread::sleep(Duration::from_millis(10));
                    assert!(ask(mark()));
                }
                ToViewer::Events { events, .. } => {
                    for e in events {
                        match &e.body {
                            Body::Alloc { addr: 0xdead_0000, .. } => panic!("the forged allocation entered the stream"),
                            Body::Mark { label } if &**label == "mark 1" => marked = Some(e),
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        if busy > 0 {
            eprintln!("serve was busy: the mark was asked for {} times", busy + 1);
        }
        let marked = marked.unwrap();
        assert!(marked.ts_ns >= asked && marked.src == mv_core::Source::Launcher, "stamped by serve: {marked:?}");
        // The threads named for scans, by thread ID.
        let scan_threads = || -> Vec<u32> {
            let tasks = std::fs::read_dir("/proc/self/task").unwrap();
            tasks
                .filter_map(|t| {
                    let t = t.ok()?;
                    let comm = std::fs::read_to_string(t.path().join("comm")).ok()?;
                    if comm.trim() != "mv-serve-scan" {
                        return None;
                    }
                    t.file_name().to_str()?.parse().ok()
                })
                .collect()
        };
        // Not one of a test that ran before and is still ending.
        let earlier: std::collections::BTreeSet<u32> = scan_threads().into_iter().collect();
        let mut seen = std::collections::BTreeSet::new();
        let mut look = || seen.extend(scan_threads().into_iter().filter(|t| !earlier.contains(t)));
        for id in 0..100 {
            assert!(ask(Request::Reach { id, blocks: vec![(0x1000, 16)] }));
            look();
        }
        let mut answered = std::collections::BTreeSet::new();
        while answered.len() < 100 {
            if let ToViewer::Reply { id, reply: Reply::Reach(_) } = frame(&mut reader) {
                answered.insert(id);
            }
            look();
        }
        assert_eq!(seen.len(), 1, "one thread made the scans: {seen:?}");
        drop((stream, reader, writer));
        server.join().unwrap().unwrap();
        let _ = std::fs::remove_dir_all(socket.parent().unwrap());
    }

    /// Every request a viewer makes is answered: scans that wait when the
    /// program ends get an answer each, and so do requests made once it has
    /// ended, or about a process serve does not serve. Serve reaps the program
    /// it started, and says how it ended.
    #[test]
    fn requests_are_answered_when_the_program_ends() {
        let _alone = lock(&SCANS);
        let socket = std::env::temp_dir().join(format!("mviewer-test-{}-ends.sock", std::process::id()));
        let args = ["mviewer", "serve", "--socket", socket.to_str().unwrap(), "--", "sleep", "1000"];
        let (_, path, poll, launch, command, stay) = serve_args(&args);
        let server = std::thread::spawn(move || serve(Served::Started(&command, &launch), &poll, path, stay));
        let stream = connect(&socket);
        let mut reader = stream.try_clone().unwrap();
        let (_, processes) = greeting(&mut reader);
        let pid = processes[0].pid;
        assert!(processes[0].pointers, "serve may stop a program it started");
        let writer = Mutex::new(stream.try_clone().unwrap());
        let ask = |pid, request| wire::write_frame(&mut *lock(&writer), &ToServer::For { pid, request }).is_ok();
        let reach = |id| Request::Reach { id, blocks: vec![(0x1000, 16)] };
        // The scans wait while the test holds the lock that stopping a
        // program takes, and the program is killed meanwhile: one waits
        // for the lock in the scan thread, up to SCANS_WAITING behind it,
        // and the rest are refused at once.
        let scans = SCANS_WAITING as u64 + 2;
        {
            let _stopping = mv_proc::stop::wait_lock();
            for id in 0..scans {
                assert!(ask(pid, reach(id)));
            }
            // SAFETY: plain signal delivery to the program serve started.
            assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
        }
        // Each is answered, and none could stop the program.
        let (mut answered, mut exit) = (std::collections::BTreeMap::new(), None);
        while answered.len() < scans as usize || exit.is_none() {
            match frame(&mut reader) {
                ToViewer::Reply { id, reply: Reply::Reach(r) } => {
                    assert!(r.is_err(), "{id}: {r:?}");
                    assert!(answered.insert(id, r).is_none(), "{id} answered twice");
                }
                ToViewer::Events { events, .. } => {
                    exit = exit.or(events.iter().find_map(|e| match e.body {
                        Body::Exit(info) => Some(info),
                        _ => None,
                    }));
                }
                _ => {}
            }
        }
        assert!(answered.keys().copied().eq(0..scans), "{answered:?}");
        // Serve reaped the program it started, and says how it ended.
        assert_eq!(exit.unwrap().signal, Some(libc::SIGKILL), "{exit:?}");
        assert!(!Path::new(&format!("/proc/{pid}")).exists(), "the program was reaped");
        // Requests once it has ended: a scan, a read, a mark and a copy, all
        // answered that the program has ended, whatever process has its pid by
        // now; and requests about a process serve does not serve.
        assert!(ask(pid, reach(100)));
        assert!(ask(pid, Request::Read { id: 101, addr: 0x1000, len: 16 }));
        let mark = |label: &str| {
            Request::Mark(mv_core::Event::new(0, mv_core::Source::Agent, Body::Mark { label: label.into() }))
        };
        assert!(ask(pid, mark("after")));
        assert!(ask(pid, Request::Capture(CaptureRequest { start: 0x1000, end: 0x2000, label: "after".into() })));
        assert!(ask(u32::MAX, reach(102)));
        assert!(ask(u32::MAX, mark("m")));
        let mut replies = std::collections::BTreeMap::new();
        let (mut refused, mut ended) = (None, Vec::new());
        while replies.len() < 3 || refused.is_none() || ended.len() < 2 {
            match frame(&mut reader) {
                ToViewer::Reply { id, reply } => {
                    replies.insert(id, reply);
                }
                ToViewer::Warning { pid: u32::MAX, text } => refused = Some(text),
                ToViewer::Warning { pid: from, text }
                    if from == pid
                        && (text.starts_with(mv_core::MARK_NOT_SET)
                            || text.starts_with(mv_core::contents::NOT_KEPT)) =>
                {
                    ended.push(text)
                }
                ToViewer::Events { events, .. } => {
                    assert!(
                        !events.iter().any(|e| matches!(e.body, Body::Mark { .. })),
                        "a mark after the end: {events:?}"
                    )
                }
                _ => {}
            }
        }
        assert_eq!(replies[&100], Reply::Reach(Err(ENDED.into())));
        assert_eq!(replies[&101], Reply::Memory(Err(ENDED.into())));
        assert_eq!(
            ended,
            [
                format!("{}: {ENDED}", mv_core::MARK_NOT_SET),
                format!("{} at after: {ENDED}", mv_core::contents::NOT_KEPT)
            ]
        );
        assert!(matches!(&replies[&102], Reply::Reach(Err(e)) if e.contains("does not serve")), "{:?}", replies[&102]);
        assert!(refused.as_ref().is_some_and(|t| t.starts_with(mv_core::MARK_NOT_SET)), "{refused:?}");
        drop((stream, reader, writer));
        server.join().unwrap().unwrap();
    }

    /// A viewer of serve's own making, and the other end of its connection.
    fn viewer_pair() -> (Arc<Viewer>, UnixStream) {
        let (ours, theirs) = UnixStream::pair().unwrap();
        theirs.set_read_timeout(Some(PATIENCE)).unwrap();
        (Viewer::start(&ours, 0).unwrap(), theirs)
    }

    /// What serve reads of a process by its pid is the process's only
    /// while it has not ended (found by a review): once the pid names
    /// another process, as when the program ended and a later one got its
    /// pid, a read and a scan are refused, and a copy of memory and a heap
    /// walk made by the pid are taken out of the stream, with the copy's
    /// mark, each with a warning. The process served here holds a pin of
    /// one that has ended, and the pid of one that runs.
    #[test]
    fn nothing_is_read_once_the_pid_names_another_process() {
        let _alone = lock(&SCANS);
        let ended = {
            let mut c = std::process::Command::new("true").spawn().expect("starting true");
            let pin = target::Pin::new(c.id()).unwrap();
            c.wait().unwrap();
            pin
        };
        let live = Program::sleep();
        let pid = live.pid();
        let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
        let stack = maps
            .lines()
            .find(|l| l.ends_with("[stack]"))
            .and_then(|l| u64::from_str_radix(l.split('-').next()?, 16).ok())
            .expect("the stack of sleep");
        let (marks, _stream) = mpsc::sync_channel(16);
        let p = Process {
            pid,
            pin: Arc::new(ended),
            target: super::super::summary(&target::inspect(pid).unwrap(), false),
            from_fork: false,
            can: (false, true, false),
            memory: ProcessMemory::new(pid),
            handles: Mutex::new(Some(Handles {
                focus: Arc::new(Focus::default()),
                marks,
                walker: None,
                capturer: None,
                pointers: Some(Arc::new(mv_proc::pointers::ProcessPointers::new(pid))),
            })),
            stream: Mutex::new(Stream { model: Model::default(), viewers: Vec::new(), forks: Vec::new() }),
            collectors: Mutex::new(None),
            ended: AtomicBool::new(false),
            exited: AtomicBool::new(false),
            foreign: AtomicBool::new(false),
            asked: Mutex::new(Vec::new()),
            forwarder: Mutex::new(None),
        };
        let (viewer, mut theirs) = viewer_pair();
        p.handle(&viewer, Request::Read { id: 1, addr: stack, len: 16 });
        p.handle(&viewer, Request::Reach { id: 2, blocks: vec![(stack, 16)] });
        let mut replies = std::collections::BTreeMap::new();
        while replies.len() < 2 {
            if let ToViewer::Reply { id, reply } = frame(&mut theirs) {
                replies.insert(id, reply);
            }
        }
        assert_eq!(replies[&1], Reply::Memory(Err(ENDED.into())));
        assert_eq!(replies[&2], Reply::Reach(Err(ENDED.into())));
        // A copy, with its mark, and a walk, made by the pid; a mark of the
        // user's and an allocation stay.
        let at = |ts, body| mv_core::Event::new(ts, mv_core::Source::Launcher, body);
        let copy = mv_core::contents::Capture::new(stack, stack + 4096, "mark 2".into());
        let mut events = vec![
            at(5, Body::Mark { label: "mark 1".into() }),
            at(6, Body::Mark { label: "mark 2".into() }),
            at(6, Body::Contents(Arc::new(copy))),
            at(7, Body::HeapWalk(Arc::default())),
            at(8, Body::Alloc { addr: 0x1000, size: 16, stack: 0 }),
        ];
        let notes = p.unless_ended(&mut events, &Model::default()).notes;
        assert_eq!(events.iter().map(|e| e.ts_ns).collect::<Vec<_>>(), [5, 8], "{events:?}");
        let texts: Vec<String> = notes
            .into_iter()
            .map(|n| match n {
                ToViewer::Warning { pid: from, text } if from == pid => text,
                other => panic!("not a warning of the process: {other:?}"),
            })
            .collect();
        assert_eq!(
            texts,
            [
                format!("{} at mark 2: {ENDED}", mv_core::contents::NOT_KEPT),
                format!("the heap could not be walked: {ENDED}")
            ]
        );
    }

    /// Nothing of a process's stream after its end reaches a viewer (found
    /// checking the fixes of a review): as root, eBPF goes on tracing by the
    /// pid of a process that has ended, and serve sent what it traced of the
    /// process given that pid next, root's maybe, to every viewer. What follows
    /// the end, in its batch and in later ones, is taken out; of what a viewer
    /// waits for, a copy and a heap walk are said not to be made, and a
    /// viewer's mark not to be set. The names of the stacks seen before the end
    /// stay, which the symbolizer gives later, after the end for most stacks of
    /// a program that ends at once; what else is taken out is counted.
    #[test]
    fn nothing_after_the_end_reaches_a_viewer() {
        let live = Program::sleep();
        let pid = live.pid();
        let (marks, _stream) = mpsc::sync_channel(16);
        let p = Process {
            pid,
            pin: Arc::new(target::Pin::new(pid).unwrap()),
            target: super::super::summary(&target::inspect(pid).unwrap(), false),
            from_fork: false,
            can: (false, false, false),
            memory: ProcessMemory::new(pid),
            handles: Mutex::new(Some(Handles {
                focus: Arc::new(Focus::default()),
                marks,
                walker: None,
                capturer: None,
                pointers: None,
            })),
            stream: Mutex::new(Stream { model: Model::default(), viewers: Vec::new(), forks: Vec::new() }),
            collectors: Mutex::new(None),
            ended: AtomicBool::new(false),
            exited: AtomicBool::new(false),
            foreign: AtomicBool::new(false),
            asked: Mutex::new(Vec::new()),
            forwarder: Mutex::new(None),
        };
        let at = mv_core::Event::new;
        let (launcher, ebpf) = (mv_core::Source::Launcher, mv_core::Source::Ebpf);
        let copy = mv_core::contents::Capture::new(0x1000, 0x2000, "copy".into());
        let names = |id, name: &str| Body::StackNames { id, names: vec![name.into()] };
        // A stack an earlier batch brought.
        let mut model = Model::default();
        model.apply_ref(&at(1, ebpf, Body::Stack { id: 3, frames: vec![0x40_1000] }));
        let mut events = vec![
            at(4, ebpf, Body::Stack { id: 1, frames: vec![0x40_1010] }),
            at(5, ebpf, Body::Alloc { addr: 0x1000, size: 16, stack: 1 }),
            at(6, mv_core::Source::ProcPoll, Body::Exit(mv_core::ExitInfo::default())),
            // Of the process that got the pid next.
            at(7, ebpf, Body::Stack { id: 2, frames: vec![0x50_1000] }),
            at(7, ebpf, Body::Alloc { addr: 0x2000, size: 32, stack: 2 }),
            // Names of the stacks seen before the end, and of one after.
            at(8, ebpf, names(1, "main")),
            at(8, ebpf, names(2, "other")),
            at(8, ebpf, names(3, "work")),
            // Of a viewer's, which serve took as the process ended.
            at(9, launcher, Body::Mark { label: "late".into() }),
            at(10, launcher, Body::Mark { label: "copy".into() }),
            at(10, launcher, Body::Contents(Arc::new(copy))),
            at(11, launcher, Body::HeapWalk(Arc::default())),
        ];
        let texts = |notes: Vec<ToViewer>| -> Vec<String> {
            notes
                .into_iter()
                .map(|n| match n {
                    ToViewer::Warning { pid: from, text } if from == pid => text,
                    other => panic!("not a warning of the process: {other:?}"),
                })
                .collect()
        };
        let out = p.unless_ended(&mut events, &model);
        let kept: Vec<(u64, Option<u32>)> = events
            .iter()
            .map(|e| match e.body {
                Body::StackNames { id, .. } => (e.ts_ns, Some(id)),
                _ => (e.ts_ns, None),
            })
            .collect();
        assert_eq!(kept, [(4, None), (5, None), (6, None), (8, Some(1)), (8, Some(3))], "{events:?}");
        // The other stack, its names and its allocation.
        assert_eq!((out.unsent, out.why), (3, ENDED));
        assert_eq!(
            texts(out.notes),
            [
                format!("{}: {ENDED}", mv_core::MARK_NOT_SET),
                format!("{} at copy: {ENDED}", mv_core::contents::NOT_KEPT),
                format!("the heap could not be walked: {ENDED}")
            ]
        );
        // Once forward has sent the end, nothing of later batches either.
        p.exited();
        let mut later = vec![
            at(12, ebpf, Body::Alloc { addr: 0x3000, size: 64, stack: 0 }),
            mv_core::Event::warning(13, mv_core::Collector::Ebpf, "about the process that got the pid"),
            at(14, ebpf, names(3, "work")),
        ];
        let out = p.unless_ended(&mut later, &model);
        assert_eq!(texts(out.notes), Vec::<String>::new());
        assert_eq!(later.iter().map(|e| e.ts_ns).collect::<Vec<_>>(), [14], "{later:?}");
        assert_eq!(out.unsent, 2);
    }

    /// What a viewer asked for and that is not made is said to it alone, as a
    /// refusal is: a copy and a mark taken out as after the process's end went
    /// to every viewer, whose interfaces count the marks they wait for, and a
    /// copy that failed too. Here one viewer asks for a copy and another for a
    /// mark of the same label, both of which come after the end.
    #[test]
    fn what_a_viewer_asked_for_and_was_not_made_is_said_to_it_alone() {
        let live = Program::sleep();
        let pid = live.pid();
        let (marks, marked) = mpsc::sync_channel(16);
        let (capturer, _copies) = mpsc::sync_channel(4);
        let p = Process {
            pid,
            pin: Arc::new(target::Pin::new(pid).unwrap()),
            target: super::super::summary(&target::inspect(pid).unwrap(), false),
            from_fork: false,
            can: (false, false, true),
            memory: ProcessMemory::new(pid),
            handles: Mutex::new(Some(Handles {
                focus: Arc::new(Focus::default()),
                marks,
                walker: None,
                capturer: Some(capturer),
                pointers: None,
            })),
            stream: Mutex::new(Stream { model: Model::default(), viewers: Vec::new(), forks: Vec::new() }),
            collectors: Mutex::new(None),
            ended: AtomicBool::new(false),
            exited: AtomicBool::new(false),
            foreign: AtomicBool::new(false),
            asked: Mutex::new(Vec::new()),
            forwarder: Mutex::new(None),
        };
        let ((copier, _copier_end), (marker, _marker_end)) = (viewer_pair(), viewer_pair());
        let label: Arc<str> = "mark 1".into();
        let copy = CaptureRequest { start: 0x1010, end: 0x1800, label: label.clone() };
        p.handle(&copier, Request::Capture(copy.clone()));
        let mark = mv_core::Event::new(0, mv_core::Source::Launcher, Body::Mark { label: label.clone() });
        p.handle(&marker, Request::Mark(mark));
        let Ok(Message::Events(mut mark)) = marked.try_recv() else { panic!("the mark was not taken") };
        let at = |ts, body| mv_core::Event::new(ts, mv_core::Source::Launcher, body);
        let made = mv_core::contents::Capture::new(0x1000, 0x2000, label.clone());
        let mut events = vec![
            at(5, Body::Exit(mv_core::ExitInfo::default())),
            at(6, Body::Mark { label: label.clone() }),
            at(6, Body::Contents(Arc::new(made))),
            mark.remove(0),
        ];
        let out = p.unless_ended(&mut events, &Model::default());
        assert_eq!(events.len(), 1, "{events:?}");
        assert!(out.notes.is_empty(), "said to every viewer: {:?}", out.notes);
        let told: Vec<(bool, String)> = out
            .answers
            .into_iter()
            .map(|(v, frame)| match frame {
                ToViewer::Warning { text, .. } => (Arc::ptr_eq(&v, &copier), text),
                other => panic!("not a warning: {other:?}"),
            })
            .collect();
        assert_eq!(
            told,
            [
                (true, format!("{} at mark 1: {ENDED}", mv_core::contents::NOT_KEPT)),
                (false, format!("{}: {ENDED}", mv_core::MARK_NOT_SET)),
            ]
        );
        // A copy that failed, as the copier says it, is known by its asker.
        p.handle(&copier, Request::Capture(copy.clone()));
        let failed = copy.not_kept("the process has exited");
        let asker = p.asker(|a| matches!(a, Asking::Copy(r) if failed.starts_with(&r.not_kept(""))));
        assert!(asker.flatten().is_some_and(|v| Arc::ptr_eq(&v, &copier)));
    }

    /// What serve did not send for coming after a process's end is said,
    /// how many in all, at most once a second while more comes, and what
    /// is left once the stream ends.
    #[test]
    fn events_not_sent_after_the_end_are_counted_and_said() {
        let mut unsent = Unsent::default();
        assert_eq!(unsent.add(0, ENDED), None);
        let said = unsent.add(2, ENDED).expect("said at once");
        assert!(said.contains(" 2 events ") && said.contains("after its end"), "{said}");
        assert_eq!(unsent.add(3, ENDED), None, "said again within the second");
        let rest = unsent.rest().expect("the rest, as the stream ends");
        assert!(rest.contains(" 5 events "), "{rest}");
        assert_eq!(unsent.rest(), None);
        let other = Unsent::default().add(1, ANOTHER_USER).unwrap();
        assert!(other.contains(" 1 event ") && other.contains("another user"), "{other}");
    }

    /// A process that comes to run as another user, one its own may not
    /// read, is served no more from then on (found by a review): a process
    /// served that executed a set-user-ID program was read, as root, by
    /// any process of its user. Here the program makes itself undumpable,
    /// which gives its files in /proc to root as a set-user-ID program's
    /// are: a read of its memory is refused, saying why, its stream is cut
    /// at the program it executed, and nothing of later batches is sent.
    #[test]
    fn a_process_that_comes_to_run_as_another_user_is_served_no_more() {
        use std::io::{BufRead, Write};
        let script = "import ctypes, sys, time\nprint('ready', flush=True)\nsys.stdin.readline()\n\
                      ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)\nprint('undumpable', flush=True)\ntime.sleep(1000)";
        let mut child = std::process::Command::new("python3")
            .args(["-c", script])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("starting python3");
        let (mut said, mut tell) = (std::io::BufReader::new(child.stdout.take().unwrap()).lines(), child.stdin.take());
        let program = Program(child);
        assert_eq!(said.next().unwrap().unwrap(), "ready");
        let pid = program.pid();
        let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
        let stack = maps
            .lines()
            .find(|l| l.ends_with("[stack]"))
            .and_then(|l| u64::from_str_radix(l.split('-').next()?, 16).ok())
            .expect("the stack of python3");
        let (marks, _stream) = mpsc::sync_channel(16);
        let p = Process {
            pid,
            pin: Arc::new(target::Pin::new(pid).unwrap()),
            target: super::super::summary(&target::inspect(pid).unwrap(), false),
            from_fork: false,
            can: (false, false, false),
            memory: ProcessMemory::new(pid),
            handles: Mutex::new(Some(Handles {
                focus: Arc::new(Focus::default()),
                marks,
                walker: None,
                capturer: None,
                pointers: None,
            })),
            stream: Mutex::new(Stream { model: Model::default(), viewers: Vec::new(), forks: Vec::new() }),
            collectors: Mutex::new(None),
            ended: AtomicBool::new(false),
            exited: AtomicBool::new(false),
            foreign: AtomicBool::new(false),
            asked: Mutex::new(Vec::new()),
            forwarder: Mutex::new(None),
        };
        let (viewer, mut theirs) = viewer_pair();
        let mut read = |id| {
            p.handle(&viewer, Request::Read { id, addr: stack, len: 16 });
            wait_for(&mut theirs, |frame| match frame {
                ToViewer::Reply { id: of, reply } if of == id => Some(reply),
                _ => None,
            })
        };
        assert!(matches!(read(1), Reply::Memory(Ok(ref bytes)) if bytes.len() == 16));
        writeln!(tell.as_mut().unwrap(), "go").unwrap();
        assert_eq!(said.next().unwrap().unwrap(), "undumpable");
        assert_eq!(read(2), Reply::Memory(Err(ANOTHER_USER.into())));
        let at = |ts, body| mv_core::Event::new(ts, mv_core::Source::Ebpf, body);
        let alloc = |addr| Body::Alloc { addr, size: 16, stack: 0 };
        let mut events = vec![at(5, alloc(0x1000)), at(6, Body::Exec { name: "sudo".into() }), at(7, alloc(0x2000))];
        let out = p.unless_ended(&mut events, &Model::default());
        assert_eq!((out.unsent, out.why), (2, ANOTHER_USER));
        let notes: Vec<String> = out
            .notes
            .into_iter()
            .map(|n| match n {
                ToViewer::Warning { pid: from, text } if from == pid => text,
                other => panic!("not a warning of the process: {other:?}"),
            })
            .collect();
        assert_eq!(events.iter().map(|e| e.ts_ns).collect::<Vec<_>>(), [5], "{events:?}");
        assert_eq!(notes, [format!("nothing more of this process is served: {ANOTHER_USER}")]);
        let mut later = vec![at(8, alloc(0x3000)), at(9, Body::Exec { name: "sleep".into() }), at(10, alloc(0x4000))];
        let out = p.unless_ended(&mut later, &Model::default());
        assert_eq!((out.notes.len(), out.unsent), (0, 3));
        assert!(later.is_empty(), "{later:?}");
    }

    /// The viewer's side never waits for a reply that cannot come: a
    /// caller returns once the connection closes, well before its time
    /// limit, and a later one at once.
    #[test]
    fn a_call_ends_when_the_connection_closes() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let client = Arc::new(Client {
            writer: Mutex::new(ours.try_clone().unwrap()),
            next: AtomicU64::new(1),
            waiting: Mutex::new(Some(HashMap::new())),
        });
        // The viewer's reader, as in `view`: it reads until the connection
        // closes.
        let reader = {
            let (client, mut ours) = (client.clone(), ours);
            std::thread::spawn(move || {
                while wire::read_frame::<ToViewer>(&mut ours).is_ok() {}
                client.closed();
            })
        };
        // A collector that reads the request and goes away without an
        // answer.
        let collector = std::thread::spawn(move || {
            let mut theirs = theirs;
            wire::read_frame::<ToServer>(&mut theirs).unwrap()
        });
        let read = |id| Request::Read { id, addr: 0x1000, len: 16 };
        let asked = std::time::Instant::now();
        assert_eq!(client.call(7, read, PATIENCE), Err("the collector is gone".to_string()));
        assert!(asked.elapsed() < PATIENCE / 2, "waited {:?}", asked.elapsed());
        assert!(matches!(collector.join().unwrap(), ToServer::For { pid: 7, request: Request::Read { .. } }));
        reader.join().unwrap();
        assert_eq!(client.call(7, read, PATIENCE), Err("the collector is gone".to_string()));
    }

    /// A mark serve could not set is kept, as a warning of the interface,
    /// at the time of the process's latest event; serve's other warnings,
    /// and a refused mark before any event, are shown and not kept.
    #[test]
    fn a_mark_serve_could_not_set_is_kept_as_the_interfaces_warning() {
        let refused = format!("{}: serve is busy catching up with the program", mv_core::MARK_NOT_SET);
        let kept = from_serve(refused.clone(), Some(42));
        assert_eq!(kept, Message::warning(42, mv_core::Collector::Interface, refused.clone()));
        let Message::Events(events) = kept else { unreachable!() };
        let mut model = Model::default();
        model.apply_ref(&events[0]);
        assert_eq!(model.ledger().message_count(), 1);
        assert_eq!(model.ledger().notes()[0].kind, mv_core::ledger::NoteKind::Warning(mv_core::Collector::Interface));
        assert_eq!(from_serve(refused.clone(), None), Message::Warning(refused));
        let not_kept = format!("{} at mark 1: still copying the one asked for before", mv_core::contents::NOT_KEPT);
        assert_eq!(from_serve(not_kept.clone(), Some(42)), Message::Warning(not_kept));
    }
}
