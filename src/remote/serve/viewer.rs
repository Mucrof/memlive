//! A viewer connected to serve: its outbox, the thread that writes the
//! outbox to its connection, and the thread that makes its scans.

use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use mlv_format::wire::{self, ToViewer};

use crate::remote::lock;

/// A viewer connected to serve. What is sent to it waits in its outbox,
/// which a thread of its own writes to its connection: a viewer that reads
/// slowly, or not at all, holds up no lock, no other viewer's greeting and
/// not serve's end. Written to directly, a viewer that read nothing would
/// stop every viewer's stream, keep new viewers from their greeting and
/// keep serve from ending when told to. The streams wait for room in its outbox, as
/// the collectors wait for room in a full ring, so that a viewer that
/// reads loses nothing; one that has read nothing for [`STALL`] while they
/// waited is let go, with a message.
pub(super) struct Viewer {
    /// The process that connected; not known of the one that started serve.
    pub(super) peer: Option<u32>,
    /// Its connection, shut down when the viewer goes, which ends its
    /// writer and its reader: each has a copy of its own.
    socket: UnixStream,
    out: Mutex<Outbox>,
    /// Signalled when the outbox gains or loses a frame, and when the
    /// viewer goes.
    moved: std::sync::Condvar,
    /// Its connection closed, or serve let it go: nothing more is sent to
    /// it.
    pub(super) gone: AtomicBool,
    /// Where its pointer scans and searches wait for the one thread that makes
    /// them, one after the other (started at its first).
    pub(super) scans: Mutex<Option<mpsc::SyncSender<Scan>>>,
}

/// The frames waiting to be written to a viewer, encoded: the answers to
/// its requests, which go first, and its processes' streams.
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
pub(super) const ROOM: usize = 8 << 20;

/// An outbox that holds more than this of answers makes the viewer's
/// requests wait to be answered: a viewer that reads none of its answers
/// gets no more. Two of the largest reads (1 MiB each) may wait.
const ANSWER_ROOM: usize = 2 << 20;

/// How long a viewer may read nothing while serve waits for room in its
/// outbox, before serve lets it go. A viewer reads all the time, in a
/// thread of its own; one stopped (Ctrl-Z), hung, or that never reads
/// would otherwise hold up its processes, which wait for room in their
/// rings meanwhile, and every viewer of them.
pub(super) const STALL: Duration = if cfg!(test) { Duration::from_secs(3) } else { Duration::from_secs(30) };

/// A scan a viewer asked for: what makes its reply, and what makes the
/// reply that says why it was not made.
pub(super) struct Scan {
    pub(super) make: Box<dyn FnOnce() -> ToViewer + Send>,
    pub(super) not_made: Box<dyn FnOnce(&str) -> ToViewer + Send>,
}

/// Scans of one viewer that may wait while one is made: a viewer asks for
/// one at a time, and more are refused at once rather than kept.
pub(super) const SCANS_WAITING: usize = 4;

impl Viewer {
    /// A viewer on `stream`, connected by process `peer`, whose writer
    /// starts now.
    pub(super) fn start(stream: &UnixStream, peer: Option<u32>) -> std::io::Result<Arc<Viewer>> {
        let viewer = Arc::new(Viewer {
            peer,
            socket: stream.try_clone()?,
            out: Mutex::default(),
            moved: std::sync::Condvar::new(),
            gone: AtomicBool::new(false),
            scans: Mutex::new(None),
        });
        let (writer, mut socket) = (viewer.clone(), stream.try_clone()?);
        std::thread::Builder::new().name("mlv-serve-write".into()).spawn(move || writer.write(&mut socket))?;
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
    pub(super) fn send(&self, frame: &ToViewer) -> bool {
        self.put(frame, false)
    }

    /// Puts `frame`, an answer to this viewer, into the outbox, ahead of
    /// the streams' frames, without waiting; false once the viewer has
    /// gone.
    pub(super) fn answer(&self, frame: &ToViewer) -> bool {
        self.put(frame, true)
    }

    fn put(&self, frame: &ToViewer, answer: bool) -> bool {
        if self.gone.load(Ordering::Relaxed) {
            return false;
        }
        let bytes = match wire::encode_frame(frame) {
            Ok(bytes) => bytes,
            Err(e) => {
                self.leave(Some(&format!("memlive serve could not send data to it ({e})")));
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
    pub(super) fn wait_for_room(&self) {
        self.wait_while(|out| out.bytes > ROOM);
    }

    /// Waits until the outbox has room for answers (see [`ANSWER_ROOM`]),
    /// or the viewer has gone, as [`Viewer::wait_for_room`] does.
    pub(super) fn wait_for_answer_room(&self) {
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

    /// Tells the viewer `why` it gets nothing, and lets it go.
    pub(super) fn turn_away(&self, why: String) {
        self.answer(&ToViewer::Warning { pid: 0, text: why });
        self.wait_while(|out| out.answer_bytes > 0);
        self.leave(None);
    }

    /// Lets the viewer go: its connection is shut down, which ends its
    /// writer and its reader, and what waited for it is dropped. With
    /// `why`, serve says so.
    pub(super) fn leave(&self, why: Option<&str>) {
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
            let of = self.peer.map(|pid| format!(" of pid {pid}")).unwrap_or_default();
            say!("memlive serve disconnected the viewer{of}: {why}");
        }
    }

    /// Makes `scan` in this viewer's scan thread, after the scans asked
    /// before it. A scan stops the program and reads all of its memory: a
    /// thread per request would let a viewer start any number at once.
    /// Every scan is answered, with its result or with why it was not
    /// made: [`SCANS_WAITING`] wait already, the scan failed. Only the
    /// scans of a viewer that went are dropped.
    pub(super) fn scan(self: &Arc<Viewer>, scan: Scan) {
        let mut scans = lock(&self.scans);
        if scans.is_none() {
            let (tx, rx) = mpsc::sync_channel::<Scan>(SCANS_WAITING);
            let viewer = self.clone();
            // Ends when the viewer goes, which drops the sender.
            let started = std::thread::Builder::new().name("mlv-serve-scan".into()).spawn(move || {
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
                        not_made(&format!("the search failed: {what}"))
                    });
                    viewer.answer(&reply);
                }
            });
            match started {
                Ok(_) => *scans = Some(tx),
                Err(e) => {
                    drop(scans);
                    self.answer(&(scan.not_made)(&format!("memlive serve could not start a thread for searches: {e}")));
                    return;
                }
            }
        }
        let refused = match scans.as_ref().map(|tx| tx.try_send(scan)) {
            Some(Err(mpsc::TrySendError::Full(scan))) => Some((scan, SCANS_BUSY)),
            // Its thread ended: the next scan starts another.
            Some(Err(mpsc::TrySendError::Disconnected(scan))) => {
                *scans = None;
                Some((scan, "memlive serve lost its thread for searches. Try again"))
            }
            _ => None,
        };
        drop(scans);
        if let Some((scan, why)) = refused {
            self.answer(&(scan.not_made)(why));
        }
    }
}

/// Why a scan was refused (see [`Viewer::scan`]).
const SCANS_BUSY: &str = "memlive serve is still busy with earlier searches. Try again when they are done";
