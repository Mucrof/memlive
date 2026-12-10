//! The terminal's input, read on a thread of its own.
//!
//! crossterm's reader loops without end once its terminal has hung up. A
//! read of a dead terminal gives end-of-file or an error, and crossterm
//! takes neither for the end: it reads again at once, for ever, without
//! returning to its caller. Any call into it can be caught so:
//!
//! - one waiting for the rest of an escape sequence, such as a mouse report
//!   that the hangup cut short;
//! - a poll for more input just after a key, when the terminal hangs up in
//!   between.
//!
//! A thread caught there never leaves: the interface would keep the core
//! busy, never act on SIGHUP, and leave the program it started running.
//! So crossterm is only ever called on a thread of its own, which sends
//! what it reads over a channel. The interface waits on that channel, and
//! polls the terminal itself for a hangup, which a poll reports without
//! reading. A reader thread caught in crossterm's loop then spins only
//! until memlive exits, which it does once the interface has left.
//!
//! A hangup found here also points standard output and error at
//! `/dev/null` ([`quiet_if_hung_up`]), as SIGHUP's handler does. Where
//! SIGHUP is ignored (`nohup`), nothing else would: restoring the terminal
//! would then print its failure with Rust's printing macros, which panic
//! when a write fails, and a second panic in the panic hook would abort
//! memlive, its program left running and its recording unfinished.

use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, TryRecvError, sync_channel};
use std::thread::JoinHandle;
use std::time::Duration;

use anyhow::Result;
use ratatui::crossterm::event::{self, Event};

/// How long the reader waits for input before it looks whether it should
/// stop: the longest a [`TermInput`] dropped waits for its thread.
const READER_POLL: Duration = Duration::from_millis(50);

/// Events read but not yet taken: a reader that gets ahead of the interface
/// waits once this many are queued.
const QUEUED: usize = 1024;

/// What a wait for input found.
#[derive(Debug)]
pub(crate) enum Next {
    /// An event, in the order the terminal sent it.
    Event(Event),
    /// Nothing within the time given.
    Idle,
    /// The terminal's other end has closed: nothing more will come.
    HungUp,
}

/// The terminal's input, read by a thread of its own (see the module's
/// header). Dropping it stops the thread, within [`READER_POLL`], unless
/// the terminal hung up and the thread is caught in crossterm.
pub(crate) struct TermInput {
    events: Receiver<std::io::Result<Event>>,
    /// The descriptor crossterm reads, polled here for a hangup.
    fd: InputFd,
    stop: Arc<AtomicBool>,
    reader: Option<JoinHandle<()>>,
    hung_up: bool,
}

impl TermInput {
    /// Starts reading the terminal.
    pub(crate) fn start() -> Result<TermInput> {
        let (tx, events) = sync_channel(QUEUED);
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let reader = std::thread::Builder::new().name("mlv-input".into()).spawn(move || {
            while !stopped.load(Ordering::Relaxed) {
                let read = match event::poll(READER_POLL) {
                    Ok(false) => continue,
                    Ok(true) => event::read(),
                    Err(e) => Err(e),
                };
                let failed = read.is_err();
                if tx.send(read).is_err() || failed {
                    return;
                }
            }
        })?;
        Ok(TermInput { events, fd: InputFd::new(), stop, reader: Some(reader), hung_up: false })
    }

    /// The next event, waiting up to `timeout` for one, or the terminal's
    /// hangup, which comes first: once it has hung up, what it sent last
    /// no longer matters.
    pub(crate) fn next(&mut self, timeout: Duration) -> Result<Next> {
        if self.hung_up() {
            return Ok(Next::HungUp);
        }
        let got = if timeout.is_zero() {
            self.events.try_recv().map_err(|e| match e {
                TryRecvError::Empty => RecvTimeoutError::Timeout,
                TryRecvError::Disconnected => RecvTimeoutError::Disconnected,
            })
        } else {
            self.events.recv_timeout(timeout)
        };
        match got {
            Ok(Ok(e)) => Ok(Next::Event(e)),
            Ok(Err(e)) => Err(anyhow::Error::new(e).context("reading the terminal")),
            Err(RecvTimeoutError::Timeout) => Ok(Next::Idle),
            // The reader ends only after sending its error, or when this
            // stopped it.
            Err(RecvTimeoutError::Disconnected) => Ok(Next::Idle),
        }
    }

    /// Whether the terminal has hung up. Once it has, standard output and
    /// error no longer reach it (see [`quiet_if_hung_up`]).
    pub(crate) fn hung_up(&mut self) -> bool {
        if !self.hung_up && self.fd.hung_up() {
            self.hung_up = true;
            quiet_if_hung_up();
        }
        self.hung_up
    }
}

/// Points standard output and error at `/dev/null` when they are a
/// terminal that hung up: what memlive prints after, the report of a
/// recording or of the messages at exit, would fail, and Rust's printing
/// macros panic when a write fails. Async-signal-safe: SIGHUP's handler
/// calls it too.
pub fn quiet_if_hung_up() {
    for fd in [libc::STDOUT_FILENO, libc::STDERR_FILENO] {
        let mut p = libc::pollfd { fd, events: 0, revents: 0 };
        // SAFETY: poll, open, dup2 and close on descriptors and a path that
        // are valid; all four are async-signal-safe.
        unsafe {
            if libc::poll(&mut p, 1, 0) == 1 && p.revents & libc::POLLHUP != 0 {
                let null = libc::open(c"/dev/null".as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
                if null >= 0 {
                    libc::dup2(null, fd);
                    libc::close(null);
                }
            }
        }
    }
}

impl Drop for TermInput {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        // A reader that may be caught in crossterm's loop is left to
        // memlive's exit; one that is not stops within READER_POLL, before
        // anything else reads the terminal (the interface after the picker
        // asks the terminal what it can draw, reading its answers itself).
        if let Some(reader) = self.reader.take()
            && !self.hung_up
            && !self.fd.hung_up()
        {
            let _ = reader.join();
        }
    }
}

/// The descriptor crossterm reads input from: standard input when it is a
/// terminal, otherwise `/dev/tty` (as crossterm's `tty_fd` chooses). Kept
/// open for the interface's life.
struct InputFd(Option<OwnedFd>);

impl InputFd {
    fn new() -> InputFd {
        // SAFETY: isatty on a descriptor number.
        if unsafe { libc::isatty(libc::STDIN_FILENO) } == 1 {
            InputFd(None)
        } else {
            InputFd(std::fs::OpenOptions::new().read(true).open("/dev/tty").ok().map(Into::into))
        }
    }

    /// Whether the terminal's other end has closed. A poll for no events
    /// reports only that (or an error), and reads nothing.
    fn hung_up(&self) -> bool {
        let fd = self.0.as_ref().map_or(libc::STDIN_FILENO, |f| f.as_raw_fd());
        let mut p = libc::pollfd { fd, events: 0, revents: 0 };
        // SAFETY: polls one descriptor; `p` is a valid buffer.
        let n = unsafe { libc::poll(&mut p, 1, 0) };
        n == 1 && p.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0
    }
}
