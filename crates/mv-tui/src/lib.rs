//! The terminal interface of mviewer.
//!
//! The interface consumes the same [`Message`] stream whatever produced it,
//! so the live poller today and recorded sessions later drive it in exactly
//! the same way.

pub mod app;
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

use std::panic::PanicHookInfo;
use std::sync::Arc;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use anyhow::Result;
use mv_core::Message;
use ratatui::DefaultTerminal;
use ratatui::crossterm::event::{self, DisableMouseCapture, EnableMouseCapture, Event as TermEvent, MouseEventKind};

pub use app::{App, TargetSummary};
pub use sessions::{Follow, Processes};

/// Longest wait for input before checking for new data again. This also
/// bounds the frame rate at roughly 30 frames per second.
const INPUT_POLL: Duration = Duration::from_millis(33);
/// Longest time spent applying events between two frames.
const APPLY_BUDGET: Duration = Duration::from_millis(40);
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
/// interface's unless `MVIEWER_NO_MOUSE` is set: most terminals then select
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
        ratatui::restore();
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
    let _ = terminal.clear();
    let mouse = std::env::var_os("MVIEWER_NO_MOUSE").is_none();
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
        if mv_core::fault::noted_by_guard(info) {
            return;
        }
        if std::thread::current().id() == ui {
            let _ = ratatui::crossterm::execute!(std::io::stdout(), DisableMouseCapture);
            ratatui::restore();
            tell(info);
        } else {
            mv_core::fault::keep(info);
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
            terminal.draw(|f| procs.draw(f))?;
            drawn = Some((procs.active, procs.shown().view().generation()));
            last_draw = Instant::now();
            dirty = false;
        }
        // While events flow, input is only looked at, not waited for: the
        // stages before wait on this one (the channels are bounded), and a
        // wait here would hold up the program being watched.
        if event::poll(if flowing { Duration::ZERO } else { INPUT_POLL })? {
            // Handle every queued input event before the next frame, so that
            // held-down keys do not lag behind.
            loop {
                match event::read()? {
                    TermEvent::Key(key) => {
                        procs.handle_key(key);
                        dirty = true;
                    }
                    // A pointer that only moves changes nothing.
                    TermEvent::Mouse(m) if m.kind != MouseEventKind::Moved => dirty |= procs.handle_mouse(m),
                    _ => dirty = true,
                }
                if procs.quit() || !event::poll(Duration::ZERO)? {
                    break;
                }
            }
        }
        if procs.quit() {
            return Ok(());
        }
    }
}
