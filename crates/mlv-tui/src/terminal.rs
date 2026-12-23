//! The terminal while an interface has it, and its output, which a thread of
//! its own writes.
//!
//! A terminal can stop reading: the connection under it goes quiet, its
//! window hangs, its user has it hold the output. A write to it then lasts
//! until it reads again, for minutes or for ever. The interface must not wait
//! that long. It would take no more events, everything before it would fill
//! up, and the program being watched would wait in its next `malloc`. Nor
//! would it see that a signal asks memlive to leave.
//!
//! So the interface writes into memory ([`Output`]). Of a finished frame, it
//! gives the terminal what that has room for, which is all of most frames, and
//! hands the rest over to the thread. Until the terminal has taken that too, the
//! interface draws no other frame ([`Screen::ready`]). It goes on with the
//! events meanwhile, and the next frame shows the state of its own moment. The
//! frames in between are never drawn, instead of drawn and then dropped: a frame
//! holds only what changed since the one before, so that none may be missing.
//!
//! Giving the terminal back does wait until the terminal has taken everything,
//! or it would be left as the interface had it. By then the collectors have
//! stopped, and nothing waits for memlive. A signal that asks memlive to leave
//! ends that wait too, once the terminal has taken nothing for [`PATIENCE`].

use std::fs::File;
use std::io::{self, IsTerminal as _, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::panic::PanicHookInfo;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use ratatui::Frame;
use ratatui::backend::{Backend, CrosstermBackend};
use ratatui::crossterm::cursor::Show;
use ratatui::crossterm::event::{DisableMouseCapture, EnableMouseCapture};
use ratatui::crossterm::terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode};
use ratatui::crossterm::{execute, queue};

use crate::input::{opened_anew, print_without_waiting};
use crate::{LEAVE, graphics};

/// How long a terminal may take nothing before memlive, asked to leave, gives
/// up on it.
const PATIENCE: Duration = Duration::from_secs(1);

/// How much is written at a time. A terminal that is slow is told from one that
/// takes nothing by the writes that end.
const PIECE: usize = 4096;

/// A panic hook.
type Hook = Box<dyn Fn(&PanicHookInfo<'_>) + Sync + Send + 'static>;

/// Fails where no interface can be shown: memlive's output is not a terminal, or
/// there is none to read keys from. For a caller to ask before it starts or
/// attaches to a program. It writes nothing, so that no escape sequence gets into
/// the file or the pipe that the output goes to.
pub fn check_terminal() -> Result<()> {
    // Keys come from standard input or, if that is no terminal, from the one that
    // memlive was started in.
    let why = if !io::stdout().is_terminal() {
        "its output does not go to a terminal"
    } else if !io::stdin().is_terminal() && File::options().read(true).write(true).open("/dev/tty").is_err() {
        "there is no terminal to read keys from"
    } else {
        return Ok(());
    };
    bail!("memlive cannot show its interface, because {why}. Run memlive in a terminal (with ssh, add -t)")
}

/// The terminal while an interface has it: in raw mode, on its alternate
/// screen, and with a panic hook of the interface's own. Dropping it gives the
/// terminal back.
pub(crate) struct Screen {
    terminal: ratatui::Terminal<CrosstermBackend<Output>>,
    queue: Arc<Queue>,
    writer: Option<JoinHandle<()>>,
    /// The panic hook before the interface's.
    hook: Arc<Hook>,
}

impl Screen {
    /// Takes the terminal as `ratatui::init` does, but for the panic hook.
    /// ratatui's restores the terminal whichever thread panics: a collector's
    /// panic would leave the interface drawing on a terminal out of raw mode,
    /// with the panic printed over the screen. This one restores it only when
    /// the interface's own thread panics, and then tells the panic as the hook
    /// before it would. A collector's panic is its guard's to report, and any
    /// other thread's is kept for after exit.
    pub(crate) fn take() -> Result<Screen> {
        check_terminal()?;
        let prepared = |e: io::Error| anyhow::Error::new(e).context("cannot prepare the terminal");
        let terminal = io::stdout().as_fd().try_clone_to_owned().map_err(prepared)?;
        let (mut output, queue, writer) = Output::to(terminal.into()).map_err(prepared)?;
        output.at_once = opened_anew(libc::STDOUT_FILENO);
        let before: Arc<Hook> = Arc::new(std::panic::take_hook());
        let ui = std::thread::current().id();
        let (tell, held) = (before.clone(), queue.clone());
        std::panic::set_hook(Box::new(move |info| {
            if mlv_core::fault::noted_by_guard(info) {
                return;
            }
            if std::thread::current().id() == ui {
                held.give_back();
                tell(info);
            } else {
                mlv_core::fault::keep(info);
            }
        }));
        let taken = (|| -> io::Result<_> {
            enable_raw_mode()?;
            execute!(output, EnterAlternateScreen)?;
            ratatui::Terminal::new(CrosstermBackend::new(output))
        })();
        match taken {
            Ok(terminal) => Ok(Screen { terminal, queue, writer: Some(writer), hook: before }),
            Err(e) => {
                queue.give_back();
                give_back_hook(before);
                Err(prepared(e))
            }
        }
    }

    /// Has the terminal report what the mouse does, unless `MEMLIVE_NO_MOUSE`
    /// is set: most terminals then select text only with Shift held.
    pub(crate) fn take_mouse(&mut self) {
        if std::env::var_os("MEMLIVE_NO_MOUSE").is_none() {
            self.queue.lock().mouse = true;
            let _ = execute!(self.terminal.backend_mut(), EnableMouseCapture);
        }
    }

    /// Clears the screen. ratatui's own way first asks the terminal where its
    /// cursor is, and crossterm waits for the answer for ever, at full speed,
    /// when the terminal hangs up meanwhile: it tries again on the error that
    /// a dead terminal gives. The alternate screen has no cursor worth keeping.
    pub(crate) fn clear(&mut self) {
        let _ = Backend::clear(self.terminal.backend_mut());
    }

    /// Has the next frame draw every cell, for a screen that another program
    /// wrote on: a frame leaves out what the last one drew.
    pub(crate) fn repaint(&mut self) {
        // As for a new size, this clears the screen and forgets the last frame,
        // without the question that `Screen::clear` avoids.
        if let Ok(size) = self.terminal.size() {
            let _ = self.terminal.resize(size.into());
        }
    }

    /// Where to write what is no frame, and flush it. Never waits for the
    /// terminal.
    pub(crate) fn output(&mut self) -> &mut impl Write {
        self.terminal.backend_mut()
    }

    /// Whether the terminal has taken all it was given, and gets a frame. If it
    /// has not, the interface's bell rings once it has.
    pub(crate) fn ready(&self) -> bool {
        self.queue.taken()
    }

    /// [`Screen::ready`], for a loop without the bell: waits up to `time`.
    pub(crate) fn ready_within(&self, time: Duration) -> bool {
        self.queue.taken_within(time)
    }

    /// Draws a frame and hands it over. Fails once the terminal has failed.
    pub(crate) fn draw(&mut self, draw: impl FnOnce(&mut Frame)) -> io::Result<()> {
        self.terminal.draw(draw).map(|_| ())
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        // The panic hook gave it back already if this thread panics.
        self.queue.give_back();
        // A thread that still waits for the terminal is left to memlive's exit.
        if self.queue.taken()
            && let Some(writer) = self.writer.take()
        {
            let _ = writer.join();
        }
        give_back_hook(self.hook.clone());
    }
}

/// Puts back the panic hook that [`Screen::take`] replaced, unless this thread
/// panics: the hook cannot be changed then, and the attempt, a second
/// panic while unwinding, would abort memlive.
fn give_back_hook(before: Arc<Hook>) {
    if std::thread::panicking() {
        return;
    }
    let _ = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| before(info)));
}

/// What the interface writes to instead of the terminal. A flush passes on what
/// was written, and waits for nothing.
struct Output {
    queue: Arc<Queue>,
    bytes: Vec<u8>,
    /// The terminal, opened anew so that a write takes what there is room for and
    /// does not wait. Without it, the thread writes everything.
    at_once: Option<File>,
}

/// What the interface and the thread that writes share.
#[derive(Default)]
struct Queue {
    state: Mutex<State>,
    /// Told to the thread: there is something to write, or no more will come.
    more: Condvar,
    /// Told by the thread: the terminal has taken everything.
    idle: Condvar,
}

#[derive(Default)]
struct State {
    /// Handed over, but not taken up by the thread yet.
    bytes: Vec<u8>,
    /// The terminal has not taken all that was handed over.
    writing: bool,
    /// The pieces it has taken so far.
    pieces: u64,
    /// The interface waits for the terminal: its bell rings once `writing` ends.
    awaited: bool,
    /// The system's number for the error a write failed with. Nothing is
    /// written any more.
    failed: Option<i32>,
    /// The terminal reports what the mouse does.
    mouse: bool,
    /// The terminal was given back: nothing more is handed over.
    closed: bool,
    /// What the thread still has of a frame is not to be written.
    cut: bool,
}

impl Output {
    /// An output to `terminal`, with the thread that writes there.
    fn to(terminal: File) -> io::Result<(Output, Arc<Queue>, JoinHandle<()>)> {
        let queue = Arc::new(Queue::default());
        let shared = queue.clone();
        let writer = std::thread::Builder::new()
            .name("mlv-output".into())
            .stack_size(64 << 10)
            .spawn(move || shared.write_to(&terminal))?;
        Ok((Output { queue: queue.clone(), bytes: Vec::new(), at_once: None }, queue, writer))
    }
}

impl Write for Output {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut state = self.queue.lock();
        if let Some(error) = state.failed {
            self.bytes.clear();
            return Err(io::Error::from_raw_os_error(error));
        }
        if state.closed || self.bytes.is_empty() {
            self.bytes.clear();
            return Ok(());
        }
        // On a busy machine, a thread that is woken can wait for a processor for
        // longer than the write takes. An error is left for the thread to find.
        if !state.writing
            && let Some(mut terminal) = self.at_once.as_ref()
            && let Ok(n) = terminal.write(&self.bytes)
        {
            self.bytes.drain(..n);
            if self.bytes.is_empty() {
                return Ok(());
            }
        }
        state.bytes.append(&mut self.bytes);
        state.writing = true;
        drop(state);
        self.queue.more.notify_one();
        Ok(())
    }
}

impl Queue {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The thread's work: writes to `terminal` what is handed over, until the
    /// terminal is given back.
    fn write_to(&self, terminal: &File) {
        let mut state = self.lock();
        loop {
            if state.bytes.is_empty() || state.failed.is_some() {
                state.bytes.clear();
                state.writing = false;
                self.idle.notify_all();
                if std::mem::take(&mut state.awaited) {
                    crate::bell::wake();
                }
                if state.closed {
                    return;
                }
                state = self.more.wait(state).unwrap_or_else(PoisonError::into_inner);
                continue;
            }
            let bytes = std::mem::take(&mut state.bytes);
            state.cut = false;
            for piece in bytes.chunks(PIECE) {
                drop(state);
                let written = write_all(terminal, piece);
                state = self.lock();
                match written {
                    Ok(()) => state.pieces += 1,
                    Err(e) => state.failed = Some(e.raw_os_error().unwrap_or(libc::EIO)),
                }
                if state.cut || state.failed.is_some() {
                    break;
                }
            }
        }
    }

    /// Whether the terminal has taken everything. If it has not, the
    /// interface's bell rings once it has.
    fn taken(&self) -> bool {
        let mut state = self.lock();
        state.awaited = state.writing;
        !state.writing
    }

    /// Whether the terminal has taken everything, or does within `time`.
    fn taken_within(&self, time: Duration) -> bool {
        let waited = self.idle.wait_timeout_while(self.lock(), time, |state| state.writing);
        !waited.unwrap_or_else(PoisonError::into_inner).0.writing
    }

    /// Waits until the terminal has taken everything. False if it has taken
    /// nothing for `patience` and memlive is `told` to leave.
    fn taken_in_time(&self, patience: Duration, told: impl Fn() -> bool) -> bool {
        let (mut pieces, mut since) = (self.lock().pieces, Instant::now());
        while !self.taken_within(patience / 10) {
            let now = self.lock().pieces;
            if now != pieces {
                (pieces, since) = (now, Instant::now());
            } else if since.elapsed() >= patience && told() {
                return false;
            }
        }
        true
    }

    /// Has the terminal get `last` in place of what it has not taken yet, but
    /// for the piece being written.
    fn cut_short(&self, last: Vec<u8>) {
        let mut state = self.lock();
        if state.writing {
            state.bytes = last;
            state.cut = true;
        }
    }

    /// Gives the terminal back as it was, once. A terminal that has stopped
    /// reading keeps this waiting until it reads again, or until memlive is
    /// asked to leave. It then finds itself given back once it reads again, and
    /// has of what memlive prints after that as much as it has room for.
    fn give_back(&self) {
        let mut state = self.lock();
        if state.closed {
            return;
        }
        state.closed = true;
        // Begins by ending a sequence that the terminal may have only the
        // start of, its rest being dropped below.
        let mut last = b"\x1b\\".to_vec();
        if state.mouse {
            let _ = queue!(last, DisableMouseCapture);
        }
        graphics::forget(&mut last);
        let _ = queue!(last, LeaveAlternateScreen, Show);
        state.bytes.extend_from_slice(&last);
        state.writing = true;
        drop(state);
        self.more.notify_one();
        // The panic of the interface's thread asks to leave as a signal does.
        let told = || LEAVE.load(Ordering::Relaxed) || std::thread::panicking();
        let taken = self.taken_in_time(PATIENCE, told);
        if !taken {
            // The frame would fill the room again that the flush makes, by
            // dropping what the terminal has yet to read.
            self.cut_short(last);
            // SAFETY: a plain call on a descriptor, which may be no terminal.
            unsafe { libc::tcflush(libc::STDOUT_FILENO, libc::TCOFLUSH) };
        }
        if let Err(e) = disable_raw_mode() {
            let _ = writeln!(io::stderr(), "could not restore the terminal: {e}");
        }
        if !taken {
            self.taken_within(PATIENCE / 4);
            print_without_waiting();
        }
    }
}

/// Writes all of `piece`, however long the terminal takes: also to one that
/// another program has set not to have writes wait.
fn write_all(mut terminal: &File, mut piece: &[u8]) -> io::Result<()> {
    while !piece.is_empty() {
        match terminal.write(piece) {
            Ok(n) => piece = &piece[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let mut room = libc::pollfd { fd: terminal.as_raw_fd(), events: libc::POLLOUT, revents: 0 };
                // SAFETY: polls one descriptor; `room` is a valid buffer.
                unsafe { libc::poll(&mut room, 1, -1) };
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::os::fd::OwnedFd;

    use super::*;

    /// An output into a pipe, and the end to read it from.
    fn piped() -> (Output, Arc<Queue>, JoinHandle<()>, io::PipeReader) {
        let (reader, writer) = io::pipe().unwrap();
        let (output, queue, thread) = Output::to(OwnedFd::from(writer).into()).unwrap();
        (output, queue, thread, reader)
    }

    /// Reads `n` bytes, which must come.
    fn read(from: &mut io::PipeReader, n: usize) -> Vec<u8> {
        let mut bytes = vec![0; n];
        from.read_exact(&mut bytes).unwrap();
        bytes
    }

    /// Whoever writes to a terminal that stopped reading does not wait. Once it
    /// reads again, it gets everything in its order, and the interface, which
    /// had a frame to draw, is woken.
    #[test]
    fn a_terminal_that_stops_reading_holds_nobody() {
        let _lock = crate::bell::tests_lock();
        let bell = crate::bell::Bell::get().unwrap();
        let (mut output, queue, _thread, mut reader) = piped();
        // More than a pipe holds.
        let frame: Vec<u8> = (0..1 << 20).map(|i| (i / 7) as u8).collect();
        output.write_all(&frame).unwrap();
        output.flush().unwrap();
        output.write_all(b"and this").unwrap();
        output.flush().unwrap();
        assert!(!queue.taken_within(Duration::from_millis(50)), "the pipe holds less");
        bell.arm();
        assert!(!queue.taken());
        assert_eq!(read(&mut reader, frame.len()), frame);
        assert_eq!(read(&mut reader, 8), b"and this");
        let started = Instant::now();
        bell.wait(Some(Duration::from_secs(20)), reader.as_raw_fd());
        assert!(started.elapsed() < Duration::from_secs(10), "nothing woke the interface");
        assert!(queue.taken());
    }

    /// What the terminal has room for goes there from the interface's own thread,
    /// and only the rest through the other, unless that one is still writing: the
    /// terminal gets everything in its order.
    #[test]
    fn what_there_is_room_for_is_written_at_once() {
        let (mut output, queue, _thread, mut later) = piped();
        // Two pipes in place of one terminal tell who wrote what.
        let (mut now, writer) = io::pipe().unwrap();
        // SAFETY: sets a flag of a pipe of the test's own.
        assert_eq!(unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) }, 0);
        output.at_once = Some(OwnedFd::from(writer).into());
        output.write_all(b"a frame").unwrap();
        output.flush().unwrap();
        assert!(queue.taken());
        assert_eq!(read(&mut now, 7), b"a frame");
        let frame: Vec<u8> = (0..1 << 20).map(|i| (i / 7) as u8).collect();
        output.write_all(&frame).unwrap();
        output.flush().unwrap();
        assert!(!queue.taken_within(Duration::from_millis(50)), "two pipes hold less");
        output.write_all(b"the next").unwrap();
        output.flush().unwrap();
        drop(output);
        let mut start = Vec::new();
        now.read_to_end(&mut start).unwrap();
        assert!(!start.is_empty() && frame.starts_with(&start), "{} bytes at once", start.len());
        let rest = read(&mut later, frame.len() - start.len() + 8);
        assert_eq!([&start[..], &rest].concat(), [&frame[..], b"the next"].concat());
    }

    /// A terminal that reads slowly is waited for as long as it goes on, and one
    /// that takes nothing only until memlive is told to leave.
    #[test]
    fn a_terminal_is_waited_for_while_it_takes_something() {
        let patience = Duration::from_millis(400);
        let (mut output, queue, _thread, mut reader) = piped();
        output.write_all(&vec![b'x'; 512 << 10]).unwrap();
        output.flush().unwrap();
        let slow = std::thread::spawn(move || {
            for _ in 0..16 {
                std::thread::sleep(Duration::from_millis(50));
                read(&mut reader, 16 << 10);
            }
            reader
        });
        let started = Instant::now();
        assert!(!queue.taken_in_time(patience, || true), "it never reads all");
        assert!(started.elapsed() >= 2 * patience, "gave up on it while it read");
        let mut reader = slow.join().unwrap();
        // Told only later, it waits until then.
        let started = Instant::now();
        assert!(!queue.taken_in_time(patience, || started.elapsed() >= 3 * patience));
        assert!(started.elapsed() >= 3 * patience);
        read(&mut reader, 256 << 10);
        assert!(queue.taken_in_time(patience, || false));
    }

    /// A terminal that memlive gives up on gets the last words without the rest
    /// of the frame before them, for which it may have no room.
    #[test]
    fn a_frame_is_cut_short_for_the_last_words() {
        let (mut output, queue, thread, mut reader) = piped();
        output.write_all(&vec![b'x'; 1 << 20]).unwrap();
        output.flush().unwrap();
        assert!(!queue.taken_within(Duration::from_millis(50)), "the pipe holds less");
        queue.lock().closed = true;
        queue.cut_short(b"the end".to_vec());
        let mut got = vec![0; 1 << 20];
        let mut n = 0;
        while !got[..n].ends_with(b"the end") {
            n += reader.read(&mut got[n..]).unwrap();
        }
        assert!(n < 1 << 18, "{n} bytes of it were written");
        thread.join().unwrap();
        assert!(queue.taken());
    }

    /// A terminal that has its writers fail instead of wait gets everything too.
    #[test]
    fn a_full_terminal_that_refuses_a_write_is_written_to_again() {
        let (mut ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        theirs.set_nonblocking(true).unwrap();
        let (mut output, queue, _thread) = Output::to(OwnedFd::from(theirs).into()).unwrap();
        output.write_all(&vec![b'x'; 1 << 20]).unwrap();
        output.flush().unwrap();
        assert!(!queue.taken_within(Duration::from_millis(50)), "the socket holds less");
        ours.read_exact(&mut vec![0; 1 << 20]).unwrap();
        assert!(queue.taken_within(Duration::from_secs(10)));
        output.flush().expect("no write failed");
    }

    /// An error of the terminal's reaches the interface with the next frame.
    #[test]
    fn a_terminal_that_fails_fails_the_next_frame() {
        let (mut output, queue, _thread, reader) = piped();
        drop(reader);
        output.write_all(b"a frame").unwrap();
        output.flush().unwrap();
        assert!(queue.taken_within(Duration::from_secs(10)));
        output.write_all(b"the next").unwrap();
        assert_eq!(output.flush().unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    }

    /// A panic that unwinds through the terminal held while memlive stops
    /// gives the panic hook back on its way, which a panicking thread may
    /// not do: the hook stays as it is. The attempt, a second panic while
    /// unwinding, would abort memlive and leave its program running.
    #[test]
    fn a_panic_unwinds_through_the_hook_given_back() {
        struct GivenBack(Option<Arc<Hook>>);
        impl Drop for GivenBack {
            fn drop(&mut self) {
                if let Some(hook) = self.0.take() {
                    give_back_hook(hook);
                }
            }
        }
        let before: Arc<Hook> = Arc::new(Box::new(|_| {}));
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _held = GivenBack(Some(before));
            panic!("memlive failed as it stopped");
        }));
        assert!(unwound.is_err());
    }
}
