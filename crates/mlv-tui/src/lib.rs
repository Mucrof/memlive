//! The terminal interface of memlive.
//!
//! The interface consumes the same [`Message`] stream whatever produced it,
//! so the live poller today and recorded sessions later drive it in exactly
//! the same way.

pub mod app;
pub mod chunks;
pub mod eventfilter;
pub mod flashes;
pub mod graphics;
pub mod heapview;
pub mod history;
pub mod legend;
pub mod messages;
pub mod paint;
pub mod palette;
pub mod picker;
pub mod sessions;
pub mod timeview;
pub mod ui;

use std::io::Write;
use std::panic::PanicHookInfo;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use anyhow::Result;
use mlv_core::Message;
use ratatui::DefaultTerminal;
use ratatui::crossterm::event::{self, DisableMouseCapture, EnableMouseCapture, Event as TermEvent};

pub use app::{App, TargetSummary};
pub use sessions::{Follow, Processes};

/// Longest wait for input before checking for new data again. This also
/// bounds the frame rate at roughly 30 frames per second.
const INPUT_POLL: Duration = Duration::from_millis(33);
/// Longest time spent applying events between two frames.
const APPLY_BUDGET: Duration = Duration::from_millis(40);
/// Set, from a signal's handler, to have the interface leave as if the user
/// had quit: memlive then stops what it collects as when the user quits.
pub static LEAVE: AtomicBool = AtomicBool::new(false);

/// Set when the interface left because its terminal hung up, for memlive to
/// keep that in the recording and the log, which are all that remain to read.
pub static HUNG_UP: AtomicBool = AtomicBool::new(false);

/// Redraw at least this often, so that transient messages expire on time.
const IDLE_REDRAW: Duration = Duration::from_millis(250);
/// Shortest time between two frames drawn for new data alone (input
/// redraws at once): about 30 frames per second.
const FRAME: Duration = Duration::from_millis(33);

/// Runs the interface, configured by the caller, until the user quits. The terminal is restored even
/// when drawing fails, and when the interface panics (see [`take_terminal`]).
pub fn run(app: App, rx: Receiver<Message>) -> Result<()> {
    run_processes(vec![(app, rx)], None)
}

/// Runs the interface on several processes, each with its interface and
/// stream, the first one shown. With `follow`, the child processes they
/// report get sessions of their own.
pub fn run_processes(sessions: Vec<sessions::Session>, follow: Option<&mut dyn Follow>) -> Result<()> {
    run_with(Processes::new(sessions), follow)
}

/// Runs the interface on processes set up by the caller. The mouse is the
/// interface's unless `MEMLIVE_NO_MOUSE` is set: most terminals then select
/// text with Shift held.
pub fn run_with(procs: Processes, follow: Option<&mut dyn Follow>) -> Result<()> {
    let mut stopping = run_holding(procs, follow)?;
    stopping.result.take().unwrap_or(Ok(()))
}

/// The terminal after the user quit, kept showing "stopping…" while the
/// caller stops the collectors and closes the recordings: given back when
/// dropped. It holds the interface's result and what each session's ledger said
/// at the end.
pub struct Stopping {
    hook: Option<Arc<Hook>>,
    mouse: bool,
    pub result: Option<Result<()>>,
    pub ends: Vec<messages::SessionEnd>,
}

impl Drop for Stopping {
    fn drop(&mut self) {
        if self.mouse {
            let _ = ratatui::crossterm::execute!(std::io::stdout(), DisableMouseCapture);
        }
        graphics::forget();
        // ratatui::restore prints its error with eprintln!, which panics when
        // the terminal has hung up.
        if let Err(e) = ratatui::try_restore() {
            let _ = writeln!(std::io::stderr(), "could not restore the terminal: {e}");
        }
        if let Some(hook) = self.hook.take() {
            give_back_hook(hook);
        }
    }
}

/// As [`run_with`], keeping the terminal once the user quits: the
/// sessions show "stopping…" and hand their models over to the recordings
/// that are kept, and the terminal is given back when the [`Stopping`]
/// returned is dropped.
pub fn run_holding(mut procs: Processes, follow: Option<&mut dyn Follow>) -> Result<Stopping> {
    let (mut terminal, hook) = take_terminal()?;
    // Whether the terminal shows images (the pixel minimap), asked before
    // its input is read; a terminal that knows none of the questions may
    // have printed them.
    graphics::detect();
    // Cleared through the backend: the terminal's own clear first asks the
    // terminal where its cursor is (ratatui-core 0.1), and crossterm waits
    // for the answer for ever, at full speed, when the terminal hangs up
    // meanwhile: it retries on the error the dead terminal gives, so that
    // memlive never left. The alternate screen has no cursor worth keeping.
    let _ = ratatui::backend::Backend::clear(terminal.backend_mut());
    let mouse = std::env::var_os("MEMLIVE_NO_MOUSE").is_none();
    if mouse {
        let _ = ratatui::crossterm::execute!(std::io::stdout(), EnableMouseCapture);
    }
    let result = event_loop(&mut terminal, &mut procs, follow);
    let mut stopping = Stopping { hook: Some(hook), mouse, result: Some(result), ends: Vec::new() };
    procs.stopping();
    let _ = terminal.draw(|f| procs.draw(f));
    // Recordings that are kept go on until the collectors stop, from the
    // interface's models.
    procs.leave();
    stopping.ends = procs.ends();
    Ok(stopping)
}

/// A panic hook.
type Hook = Box<dyn Fn(&PanicHookInfo<'_>) + Sync + Send + 'static>;

/// Takes the terminal as `ratatui::init` does (raw mode, the alternate
/// screen), with a panic hook of the interface's own. ratatui's restored the
/// terminal whichever thread panicked, so that a collector's panic left the
/// interface drawing on a terminal out of raw mode, with the panic printed over
/// the screen. This one restores it only when the interface's own thread
/// panics, and then tells the panic as the hook before it would; a collector's
/// panic is its guard's to report, and any other thread's is kept for after
/// exit. The hook before is returned, for [`give_back_hook`].
pub(crate) fn take_terminal() -> Result<(DefaultTerminal, Arc<Hook>)> {
    let before: Arc<Hook> = Arc::new(std::panic::take_hook());
    let ui = std::thread::current().id();
    let tell = before.clone();
    std::panic::set_hook(Box::new(move |info| {
        if mlv_core::fault::noted_by_guard(info) {
            return;
        }
        if std::thread::current().id() == ui {
            let _ = ratatui::crossterm::execute!(std::io::stdout(), DisableMouseCapture);
            ratatui::restore();
            tell(info);
        } else {
            mlv_core::fault::keep(info);
        }
    }));
    let taken = (|| -> std::io::Result<DefaultTerminal> {
        ratatui::crossterm::terminal::enable_raw_mode()?;
        ratatui::crossterm::execute!(std::io::stdout(), ratatui::crossterm::terminal::EnterAlternateScreen)?;
        ratatui::Terminal::new(ratatui::backend::CrosstermBackend::new(std::io::stdout()))
    })();
    match taken {
        Ok(terminal) => Ok((terminal, before)),
        Err(e) => {
            ratatui::restore();
            give_back_hook(before);
            Err(anyhow::Error::new(e).context("taking the terminal"))
        }
    }
}

/// Puts back the panic hook [`take_terminal`] replaced.
pub(crate) fn give_back_hook(before: Arc<Hook>) {
    let _ = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| before(info)));
}

fn event_loop(
    terminal: &mut DefaultTerminal,
    procs: &mut Processes,
    mut follow: Option<&mut dyn Follow>,
) -> Result<()> {
    let mut drawn = None;
    let mut last_draw = Instant::now();
    let mut dirty = true;
    let mut last_tick = Instant::now();
    // The terminal memlive reads input from, which crossterm reads too: the
    // wait below is our own on it, so a hangup is seen rather than read.
    let input = InputFd::new();
    loop {
        // Apply what arrived since the last frame, but no longer than a
        // frame's time: under a flood of events the picture still updates
        // and keys still work, and the stages before wait (the channel is
        // bounded) rather than pile up events.
        let flowing = procs.ingest(Instant::now() + APPLY_BUDGET);
        let before = procs.list.len();
        procs.follow_children(follow.as_deref_mut());
        dirty |= procs.list.len() != before;
        let now = Instant::now();
        if procs.tick(now - last_tick) {
            dirty = true;
        }
        last_tick = now;
        let shown = (procs.active, procs.shown().view().generation());
        let since = last_draw.elapsed();
        if dirty || (drawn != Some(shown) && since >= FRAME) || since >= IDLE_REDRAW {
            if let Err(e) = terminal.draw(|f| procs.draw(f)) {
                // A terminal that hung up takes nothing, and its SIGHUP
                // asked to leave (see LEAVE).
                if LEAVE.load(Ordering::Relaxed) {
                    return Ok(());
                }
                return Err(e.into());
            }
            drawn = Some((procs.active, procs.shown().view().generation()));
            last_draw = Instant::now();
            dirty = false;
        }
        // While events flow, input is only looked at, not waited for: the
        // stages before wait on this one (the channels are bounded), and a
        // wait here would hold up the program being watched. The wait is our
        // own, on standard input (the terminal, which crossterm also reads
        // there): a terminal whose other end has closed reads end-of-file at
        // once and for ever, and crossterm's reader would spin on that, never
        // giving the loop back to leave. A direct poll instead returns the
        // hangup, so memlive leaves as its SIGHUP (which also sets LEAVE)
        // asks.
        match wait_for_input(&input, if flowing { Duration::ZERO } else { INPUT_POLL }) {
            Input::HungUp => {
                HUNG_UP.store(true, Ordering::Relaxed);
                return Ok(());
            }
            Input::Idle => {}
            Input::Ready => {
                // Handle every queued input event before the next frame, so
                // that held-down keys do not lag behind.
                loop {
                    match event::read()? {
                        TermEvent::Key(key) => {
                            procs.handle_key(key);
                            dirty = true;
                        }
                        // A pointer that only moves changes nothing drawn, and
                        // `handle_mouse` says so.
                        TermEvent::Mouse(m) => dirty |= procs.handle_mouse(m),
                        _ => dirty = true,
                    }
                    // The poll for more is crossterm's, which reads nothing
                    // when events are already parsed; a terminal gone hungry
                    // meanwhile is caught first, so it never spins.
                    if procs.quit()
                        || LEAVE.load(Ordering::Relaxed)
                        || wait_for_input(&input, Duration::ZERO) == Input::HungUp
                        || !event::poll(Duration::ZERO)?
                    {
                        break;
                    }
                }
            }
        }
        if procs.quit() || LEAVE.load(Ordering::Relaxed) {
            return Ok(());
        }
    }
}

/// What a wait for input found.
#[derive(PartialEq, Eq)]
enum Input {
    /// Input is ready to read.
    Ready,
    /// The wait ended with none (the timeout, or nothing while flowing).
    Idle,
    /// The terminal's other end has closed: its reads return end-of-file at
    /// once and for ever, which crossterm's reader would spin on.
    HungUp,
}

/// The descriptor memlive waits for input on, the one crossterm reads:
/// standard input when it is a terminal, otherwise `/dev/tty` (as
/// crossterm's `tty_fd` chooses). Kept open for the interface's life.
struct InputFd(Option<std::os::fd::OwnedFd>);

impl InputFd {
    fn new() -> Self {
        // SAFETY: isatty on a descriptor number.
        if unsafe { libc::isatty(libc::STDIN_FILENO) } == 1 {
            InputFd(None)
        } else {
            InputFd(std::fs::OpenOptions::new().read(true).open("/dev/tty").ok().map(Into::into))
        }
    }

    fn raw(&self) -> libc::c_int {
        use std::os::fd::AsRawFd;
        self.0.as_ref().map_or(libc::STDIN_FILENO, |f| f.as_raw_fd())
    }
}

/// Waits up to `timeout` for input on `input`. The poll is our own so that
/// a hangup is returned rather than read (crossterm's reader would spin on
/// the end-of-file a dead terminal gives): a hangup is reported whatever
/// the events asked for.
fn wait_for_input(input: &InputFd, timeout: Duration) -> Input {
    let mut p = libc::pollfd { fd: input.raw(), events: libc::POLLIN, revents: 0 };
    let ms = timeout.as_millis().min(i32::MAX as u128) as libc::c_int;
    // SAFETY: polls one descriptor; `p` is a valid buffer.
    let n = unsafe { libc::poll(&mut p, 1, ms) };
    if n == 1 && p.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
        Input::HungUp
    } else if n == 1 && p.revents & libc::POLLIN != 0 {
        Input::Ready
    } else {
        Input::Idle
    }
}
