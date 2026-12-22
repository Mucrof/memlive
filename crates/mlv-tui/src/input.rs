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
//! what it reads over a channel and rings the interface's bell
//! ([`crate::bell`]). The interface polls the terminal itself for a
//! hangup, which a poll reports without reading. A reader thread caught in
//! crossterm's loop then spins only until memlive exits, which it does once
//! the interface has left.
//!
//! The reader sleeps in a wait of its own until the terminal sends
//! something, rather than in crossterm's poll with a timeout, which would
//! wake it every few milliseconds to see whether to stop. Only something new
//! wakes it, as with crossterm's own wait: crossterm may leave bytes unread
//! until more come, and the reader would otherwise wake for them again and
//! again. On Linux that is an epoll, edge-triggered, and elsewhere a poll (the
//! viewer is for macOS too). Beside the terminal it watches a socket
//! that a resize's SIGWINCH sends on, since crossterm learns of resizes
//! from that signal and not from the terminal, and on which it is told to
//! stop. It then takes everything crossterm can give without waiting, and
//! has crossterm read on while the terminal holds more, as after a large
//! paste ([`take_all`]). A terminal that reports a hangup is not read at
//! all: crossterm would read its end for ever.
//!
//! A hangup found here also points standard output and error at
//! `/dev/null` ([`quiet_if_hung_up`]), as SIGHUP's handler does. Where
//! SIGHUP is ignored (`nohup`), nothing else would: restoring the terminal
//! would then print its failure with Rust's printing macros, which panic
//! when a write fails, and a second panic in the panic hook would abort
//! memlive, its program left running and its recording unfinished.

use std::ffi::{CStr, OsStr};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TryRecvError, sync_channel};
use std::thread::JoinHandle;
use std::time::Duration;

use anyhow::Result;
use ratatui::crossterm::event::{self, Event};

#[cfg(target_os = "linux")]
mod epoll;
#[cfg(any(test, not(target_os = "linux")))]
mod poll;

#[cfg(target_os = "linux")]
use epoll::Wait;
#[cfg(not(target_os = "linux"))]
use poll::Wait;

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
/// header). Dropping it stops the thread at once, unless the terminal hung
/// up and the thread is caught in crossterm.
pub(crate) struct TermInput {
    events: Receiver<std::io::Result<Event>>,
    /// The descriptor crossterm reads, polled here for a hangup, and by
    /// the reader for input.
    fd: Arc<InputFd>,
    stop: Arc<AtomicBool>,
    /// The socket that wakes the reader to stop.
    nudge: UnixStream,
    reader: Option<JoinHandle<()>>,
    hung_up: bool,
}

impl TermInput {
    /// Starts reading the terminal.
    pub(crate) fn start() -> Result<TermInput> {
        TermInput::reading(InputFd::new(), crossterm_next)
    }

    /// Starts reading the events `next` gives, which come from `fd`.
    fn reading(
        fd: InputFd,
        mut next: impl FnMut() -> std::io::Result<Option<Event>> + Send + 'static,
    ) -> Result<TermInput> {
        let (tx, events) = sync_channel(QUEUED);
        let stop = Arc::new(AtomicBool::new(false));
        let fd = Arc::new(fd);
        let (nudge, nudged) = UnixStream::pair()?;
        // Neither end ever blocks: a full socket already wakes the reader.
        nudge.set_nonblocking(true)?;
        nudged.set_nonblocking(true)?;
        let resized = nudge.try_clone()?;
        let (stopped, tty) = (stop.clone(), fd.clone());
        let reader = std::thread::Builder::new()
            .name("mlv-input".into())
            .spawn(move || read_terminal(&tx, &stopped, &tty, &nudged, resized, &mut next))?;
        Ok(TermInput { events, fd, stop, nudge, reader: Some(reader), hung_up: false })
    }

    /// The descriptor the terminal's input comes from, which reports a
    /// hangup to a poll.
    pub(crate) fn fd(&self) -> RawFd {
        self.fd.raw()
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
            Ok(Err(e)) => Err(anyhow::Error::new(e).context("cannot read the terminal")),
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
    // Asked for, since macOS tells of it only then.
    quiet_if(|fd| polled(fd, libc::POLLHUP) & libc::POLLHUP != 0);
}

/// Has nothing that memlive prints from here on wait for a terminal that has
/// stopped reading: what it has no room for is lost.
pub(crate) fn print_without_waiting() {
    for fd in [libc::STDOUT_FILENO, libc::STDERR_FILENO] {
        // SAFETY: isatty on a descriptor number.
        if unsafe { libc::isatty(fd) } != 1 {
            continue;
        }
        match opened_anew(fd) {
            Some(terminal) => {
                // SAFETY: dup2 on two descriptors that are open.
                unsafe { libc::dup2(terminal.as_raw_fd(), fd) };
            }
            None => point_at_null(fd),
        }
    }
}

/// The terminal that `fd` is, opened anew for writes that never wait. Whoever
/// else has the terminal, as the shell does, shares the settings of the
/// descriptor that memlive was given. None if `fd` is no terminal, or one that
/// memlive may not open or cannot see (another user's, or a container's).
pub(crate) fn opened_anew(fd: RawFd) -> Option<File> {
    let mut name = [0u8; 256];
    // SAFETY: writes the terminal's name into `name`, of the length given.
    let failed = unsafe { libc::ttyname_r(fd, name.as_mut_ptr().cast::<libc::c_char>(), name.len()) };
    if failed != 0 {
        return None;
    }
    let path = OsStr::from_bytes(CStr::from_bytes_until_nul(&name).ok()?.to_bytes());
    OpenOptions::new().write(true).custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY).open(path).ok()
}

/// What a poll of `fd` for `events` says at once.
fn polled(fd: RawFd, events: libc::c_short) -> libc::c_short {
    let mut p = libc::pollfd { fd, events, revents: 0 };
    // SAFETY: polls one descriptor; `p` is a valid buffer.
    match unsafe { libc::poll(&mut p, 1, 0) } {
        1 => p.revents,
        _ => 0,
    }
}

/// Points those of standard output and error that are `dead` at `/dev/null`.
/// Async-signal-safe if `dead` is.
fn quiet_if(dead: impl Fn(RawFd) -> bool) {
    for fd in [libc::STDOUT_FILENO, libc::STDERR_FILENO] {
        if dead(fd) {
            point_at_null(fd);
        }
    }
}

/// Has what is written to `fd` go nowhere. Async-signal-safe.
fn point_at_null(fd: RawFd) {
    // SAFETY: open, dup2 and close on a path and descriptors that are valid;
    // all three are async-signal-safe.
    unsafe {
        let null = libc::open(c"/dev/null".as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
        if null >= 0 {
            libc::dup2(null, fd);
            libc::close(null);
        }
    }
}

/// The reader's thread: sends what the terminal gives to `tx` until `stop`
/// or a hangup. `next` gives the events, crossterm's but in tests.
fn read_terminal(
    tx: &SyncSender<std::io::Result<Event>>,
    stop: &AtomicBool,
    tty: &InputFd,
    nudged: &UnixStream,
    resized: UnixStream,
    next: &mut impl FnMut() -> std::io::Result<Option<Event>>,
) {
    // What crossterm has already. Its first poll sets up its own handler of
    // SIGWINCH.
    if !take_all(tx, stop, tty, next) {
        return;
    }
    // A resize reaches crossterm as SIGWINCH, on a socket of its own that
    // this reader does not watch. The signal sends on the reader's socket
    // too, after crossterm's, which was registered first: once the reader
    // wakes, the resize is there for crossterm to give.
    let resize = send_on_resize(&resized);
    if let Err(e) = wait_and_take(tx, stop, tty, nudged, next) {
        let _ = tx.send(Err(e));
        crate::bell::wake();
    }
    if let Some(resize) = resize {
        signal_hook::low_level::unregister(resize);
    }
    // `resized` closes only now that no signal sends on it.
    drop(resized);
}

/// Has SIGWINCH send a byte on `socket` until the action returned is
/// unregistered. The socket stays the caller's, to close after that.
/// signal-hook's `pipe::register_raw` takes its descriptor and closes it as
/// the action is unregistered: the caller's close would then close
/// whatever another thread had opened under the same number in between,
/// such as a pipe to `tput`, which crossterm runs to learn the size of a
/// terminal that hung up.
fn send_on_resize(socket: &UnixStream) -> Option<signal_hook::SigId> {
    let fd = socket.as_raw_fd();
    let send = move || {
        // SAFETY: sends one byte from a buffer of one, without waiting.
        unsafe { libc::send(fd, [1u8].as_ptr().cast(), 1, libc::MSG_DONTWAIT) };
    };
    // SAFETY: the action only sends, which is async-signal-safe, on a
    // descriptor the caller keeps open until it has unregistered the action.
    unsafe { signal_hook::low_level::register(libc::SIGWINCH, send) }.ok()
}

/// The next event crossterm has or can read without waiting.
fn crossterm_next() -> std::io::Result<Option<Event>> {
    match event::poll(Duration::ZERO) {
        Ok(false) => Ok(None),
        Ok(true) => event::read().map(Some),
        Err(e) => Err(e),
    }
}

/// Sends `tx` every event `next` gives, ringing the interface's bell after
/// each. False once the reader is to stop: told to, or its interface gone
/// or the terminal failing.
fn take(
    tx: &SyncSender<std::io::Result<Event>>,
    stop: &AtomicBool,
    next: &mut impl FnMut() -> std::io::Result<Option<Event>>,
) -> bool {
    loop {
        if stop.load(Ordering::Relaxed) {
            return false;
        }
        let read = match next() {
            Ok(None) => return true,
            Ok(Some(e)) => Ok(e),
            Err(e) => Err(e),
        };
        let failed = read.is_err();
        let sent = tx.send(read).is_ok();
        crate::bell::wake();
        if !sent || failed {
            return false;
        }
    }
}

/// [`take`], and again while the terminal holds bytes nobody has read.
/// crossterm reads at most 1 KiB of the terminal at each readiness and
/// returns at the first event it makes of them; it reads on only at the
/// next readiness, which input brings, and which the rest of a paste that
/// has all arrived would wait for. Setting the terminal's attributes as
/// they are wakes its readers as input does (see [`InputFd::wake_readers`]),
/// crossterm's epoll among them. Until nothing is left, or a wake-up took
/// nothing more.
fn take_all(
    tx: &SyncSender<std::io::Result<Event>>,
    stop: &AtomicBool,
    tty: &InputFd,
    next: &mut impl FnMut() -> std::io::Result<Option<Event>>,
) -> bool {
    let mut left = usize::MAX;
    loop {
        if !take(tx, stop, next) {
            return false;
        }
        let unread = tty.unread();
        if unread == 0 || unread >= left || !tty.wake_readers() {
            return true;
        }
        left = unread;
    }
}

/// Sleeps until the terminal sends something new or hangs up, a resize, or
/// a nudge, then takes what crossterm gives; until the reader is to stop.
fn wait_and_take(
    tx: &SyncSender<std::io::Result<Event>>,
    stop: &AtomicBool,
    tty: &InputFd,
    nudged: &UnixStream,
    next: &mut impl FnMut() -> std::io::Result<Option<Event>>,
) -> std::io::Result<()> {
    let wait = Wait::on(tty, nudged)?;
    loop {
        let hung_up = wait.sleep();
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        // A terminal that hung up is readable for ever, and crossterm would
        // read it for ever: the interface finds the hangup on its own.
        if hung_up {
            crate::bell::wake();
            return Ok(());
        }
        let mut buf = [0u8; 64];
        // SAFETY: recv into a buffer of its length, without waiting.
        while unsafe { libc::recv(nudged.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) } > 0 {}
        if !take_all(tx, stop, tty, next) {
            return Ok(());
        }
    }
}

impl Drop for TermInput {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = (&self.nudge).write(&[1]);
        // A reader waiting for room in a full queue, as when a key quit
        // with the rest of a paste still coming, gives up once the queue
        // goes: dropped with this, after the reader, it would wait for ever.
        let (_, none) = sync_channel(0);
        drop(std::mem::replace(&mut self.events, none));
        // A reader that may be caught in crossterm's loop is left to
        // memlive's exit; one that is not stops at once, before anything
        // else reads the terminal (the interface after the picker asks the
        // terminal what it can draw, reading its answers itself).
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

    fn raw(&self) -> RawFd {
        self.0.as_ref().map_or(libc::STDIN_FILENO, |f| f.as_raw_fd())
    }

    /// Whether the terminal's other end has closed. A poll for nothing else
    /// reports only that (or an error), and reads nothing.
    fn hung_up(&self) -> bool {
        polled(self.raw(), libc::POLLHUP) & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0
    }

    /// How many bytes the terminal holds that nobody has read.
    fn unread(&self) -> usize {
        let mut n: libc::c_int = 0;
        // SAFETY: FIONREAD writes one int, into `n`.
        if unsafe { libc::ioctl(self.raw(), libc::FIONREAD, &mut n) } != 0 {
            return 0;
        }
        n.max(0) as usize
    }

    /// Wakes whatever waits for the terminal's input, as input does: its
    /// attributes set as they are, which the kernel's line discipline
    /// follows with that wake-up (`n_tty_set_termios`), changing nothing
    /// else. False when the terminal took no attributes.
    fn wake_readers(&self) -> bool {
        // SAFETY: termios is plain data, which tcgetattr fills before
        // tcsetattr reads it.
        unsafe {
            let mut attrs: libc::termios = std::mem::zeroed();
            libc::tcgetattr(self.raw(), &mut attrs) == 0 && libc::tcsetattr(self.raw(), libc::TCSANOW, &attrs) == 0
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::*;

    /// A resize sends a byte on the reader's socket, which stays open once
    /// the signal no longer sends on it, for the reader to close. Closed as
    /// the signal let go of it too, the reader's close would be a second
    /// one, of whatever another thread had opened under its number in
    /// between.
    #[test]
    fn a_resize_sends_on_a_socket_that_stays_the_readers() {
        let (socket, peer) = UnixStream::pair().unwrap();
        peer.set_nonblocking(true).unwrap();
        let resize = send_on_resize(&socket).expect("an action for SIGWINCH");
        // SAFETY: raise signals this thread, and returns once its handler
        // has run.
        unsafe { libc::raise(libc::SIGWINCH) };
        let mut byte = [0u8; 1];
        assert_eq!((&peer).read(&mut byte).ok(), Some(1), "a resize sent nothing");
        signal_hook::low_level::unregister(resize);
        // SAFETY: fcntl on a descriptor number.
        let open = unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_GETFD) } != -1;
        assert!(open, "the socket closed as the signal let go of it");
    }

    /// A reader that waits for room in a full queue, its interface having
    /// stopped taking events (as when a key quits with the rest of a paste
    /// still coming), stops as its input is dropped, which waits for it.
    #[test]
    fn input_dropped_with_its_queue_full_lets_its_reader_go() {
        use std::sync::atomic::AtomicUsize;
        // The reader rings the bell after each event.
        let _bell = crate::bell::tests_lock();
        let (tty, _terminal) = UnixStream::pair().unwrap();
        let given = Arc::new(AtomicUsize::new(0));
        let counted = given.clone();
        let input = TermInput::reading(InputFd(Some(tty.into())), move || {
            counted.fetch_add(1, Ordering::Relaxed);
            Ok(Some(Event::FocusGained))
        })
        .unwrap();
        // The queue is full, and the reader holds one more event.
        while given.load(Ordering::Relaxed) <= QUEUED {
            std::thread::sleep(Duration::from_millis(1));
        }
        let (dropped, done) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            drop(input);
            let _ = dropped.send(());
        });
        assert!(done.recv_timeout(Duration::from_secs(10)).is_ok(), "dropping the input waits for its reader");
    }
}
