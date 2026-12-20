//! The terminal interface of memlive.
//!
//! The interface consumes the same [`Message`] stream whatever produced it,
//! so the live poller today and recorded sessions later drive it in exactly
//! the same way.
//!
//! # When it draws
//!
//! The interface draws a frame when something shown changes, and sleeps in
//! between (the module `bell` says what wakes it):
//!
//! - a key, a click or a resize draws at once;
//! - an event from the collectors draws within a frame's time (33 ms), but
//!   the samples they send every second or two whatever happens, and what
//!   the present gives while the view is paused, within a second;
//! - what changes with time alone has the frame redrawn when it does
//!   ([`App::redraw_by`], [`App::chrome_by`]): a clock's next second, a
//!   message that expires, a flash that fades, a color mode's age that a
//!   cell outgrows;
//! - work done beside the interface, and playback, have it come back every
//!   frame's time while under way ([`App::tick_at`]).
//!
//! Most of a frame's work is the map tab's body: the map, or the hex view in
//! its place. A frame for what lies around it alone, a clock's next second,
//! a message, a sample the header or the inspector shows, memlive's
//! footprint, copies the body from the frame before instead
//! ([`app::BodyPlan`]).

pub mod app;
mod bell;
pub mod chunks;
mod clipboard;
pub mod corestack;
pub mod coreview;
pub mod eventfilter;
pub mod flashes;
pub mod footprint;
pub mod graphics;
pub mod heap_end;
pub mod heapview;
pub mod history;
mod input;
pub mod legend;
pub(crate) mod lists;
pub mod messages;
pub mod paint;
pub mod palette;
pub mod picker;
pub mod sessions;
pub mod share;
pub(crate) mod spots;
pub mod timeview;
mod tmux;
pub mod tour;
pub mod ui;

use std::io::Write;
use std::panic::PanicHookInfo;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use mlv_core::Message;
use ratatui::DefaultTerminal;
use ratatui::crossterm::event::{DisableMouseCapture, EnableMouseCapture, Event as TermEvent};

pub use app::{App, TargetSummary};
pub use bell::wake;
pub use input::quiet_if_hung_up;
pub use sessions::{Follow, Processes, ShownKey};

use crate::app::BodyPlan;
use crate::input::{Next, TermInput};

/// Longest time spent applying events between two frames.
const APPLY_BUDGET: Duration = Duration::from_millis(40);
/// Set, from a signal's handler, to have the interface leave as if the user
/// had quit: memlive then stops what it collects as when the user quits.
pub static LEAVE: AtomicBool = AtomicBool::new(false);

/// Set when the interface left because its terminal hung up, for memlive to
/// keep that in the recording and the log, which are all that remain to read.
pub static HUNG_UP: AtomicBool = AtomicBool::new(false);

/// Shortest time between two frames drawn for new data alone (input
/// redraws at once): about 30 frames per second.
const FRAME: Duration = Duration::from_millis(33);
/// Longest a change from the collectors waits to be drawn when it is not
/// drawn at once: the samples they send every second or two, and what the
/// present gives while the view is paused (the timeline's new data, the
/// messages not read).
const SOON: Duration = Duration::from_secs(1);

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
    let mouse = take_mouse();
    let result = event_loop(&mut terminal, &mut procs, follow);
    let mut stopping = Stopping { hook: Some(hook), mouse, result: Some(result), ends: Vec::new() };
    procs.stopping();
    let _ = terminal.draw(|f| procs.draw(f));
    procs.end_program();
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
            Err(anyhow::Error::new(e).context("cannot prepare the terminal"))
        }
    }
}

/// Has the terminal report what the mouse does, unless `MEMLIVE_NO_MOUSE` is
/// set. Returns whether it was asked to.
pub(crate) fn take_mouse() -> bool {
    let mouse = std::env::var_os("MEMLIVE_NO_MOUSE").is_none();
    if mouse {
        let _ = ratatui::crossterm::execute!(std::io::stdout(), EnableMouseCapture);
    }
    mouse
}

/// Puts back the panic hook [`take_terminal`] replaced, unless this thread
/// panics: the hook cannot be changed then, and the attempt, a second
/// panic while unwinding, would abort memlive.
pub(crate) fn give_back_hook(before: Arc<Hook>) {
    if std::thread::panicking() {
        return;
    }
    let _ = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| before(info)));
}

fn event_loop(
    terminal: &mut DefaultTerminal,
    procs: &mut Processes,
    mut follow: Option<&mut dyn Follow>,
) -> Result<()> {
    let bell = bell::Bell::get().context("cannot set up the interface")?;
    procs.relay().context("cannot connect the collectors to the interface")?;
    let mut drawn: Option<Drawn> = None;
    let mut last_draw: Option<Instant> = None;
    let mut dirty = true;
    let mut last_tick = Instant::now();
    // Read on a thread of its own, so that a terminal that hangs up never
    // holds this one (see `input`).
    let mut input = TermInput::start()?;
    loop {
        // A ring from here on wakes the wait at the end of the loop.
        bell.arm();
        // Every event queued is handled before the next frame, so that
        // held-down keys do not lag behind, and a key that woke the loop is
        // drawn in this turn. A terminal that hung up has memlive leave as
        // its SIGHUP (which also sets LEAVE) asks.
        while !procs.quit() && !LEAVE.load(Ordering::Relaxed) {
            match input.next(Duration::ZERO)? {
                Next::HungUp => {
                    HUNG_UP.store(true, Ordering::Relaxed);
                    return Ok(());
                }
                Next::Idle => break,
                Next::Event(TermEvent::Key(key)) => {
                    procs.handle_key(key);
                    dirty = true;
                }
                // A pointer that only moves changes nothing drawn, and
                // `handle_mouse` says so.
                Next::Event(TermEvent::Mouse(m)) => dirty |= procs.handle_mouse(m),
                Next::Event(_) => dirty = true,
            }
        }
        dirty |= procs.shown().catch_up();
        if procs.quit() || LEAVE.load(Ordering::Relaxed) {
            return Ok(());
        }
        // A terminal that takes nothing any more fails the next frame too.
        if let Some(text) = procs.shown().take_copied()
            && let Ok(Some(but)) = clipboard::copy(terminal.backend_mut(), &text)
        {
            procs.shown().say_of_copy(but);
        }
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
        let since = last_draw.map(|t| now.duration_since(t));
        let news = News::since(&drawn, procs);
        let body_due = procs.redraw_at().is_some_and(|t| t <= now);
        let due = body_due
            || news.chrome
            || procs.chrome_at().is_some_and(|t| t <= now)
            || (news.changed && since.is_none_or(|s| s >= FRAME))
            || (news.unseen && since.is_none_or(|s| s >= SOON));
        if dirty || due {
            // A frame for time, samples or the footprint alone draws the map
            // tab's body only when it said it would go stale by then, and
            // keeps what it draws for the next such frame.
            procs.plan_body(match (dirty || news.changed, body_due) {
                (true, _) => BodyPlan::Draw,
                (false, true) => BodyPlan::DrawAndKeep,
                (false, false) => BodyPlan::Reuse,
            });
            if let Err(e) = terminal.draw(|f| procs.draw(f)) {
                // A terminal that hung up takes nothing, and its SIGHUP
                // asked to leave (see LEAVE). Where SIGHUP is ignored
                // (`nohup`), the terminal itself says it hung up.
                if LEAVE.load(Ordering::Relaxed) {
                    return Ok(());
                }
                if input.hung_up() {
                    HUNG_UP.store(true, Ordering::Relaxed);
                    return Ok(());
                }
                return Err(e.into());
            }
            drawn = Some(Drawn::of(procs));
            last_draw = Some(Instant::now());
            dirty = false;
        }
        // While events flow, the loop goes straight back to them: the
        // stages before wait on this one (the channels are bounded), and a
        // wait here would hold up the program being watched.
        if flowing {
            continue;
        }
        // Otherwise it sleeps until the bell rings (a key, data, a signal),
        // the terminal hangs up, or the next moment something shown changes
        // with time, or a change held back is due.
        let now = Instant::now();
        let mut wake = [procs.redraw_at(), procs.chrome_at(), procs.tick_at(now)].into_iter().flatten().min();
        if let Some(last) = last_draw {
            let news = News::since(&drawn, procs);
            let held = [news.changed.then_some(last + FRAME), news.unseen.then_some(last + SOON)];
            wake = wake.into_iter().chain(held.into_iter().flatten()).min();
        }
        bell.wait(wake.map(|t| t.saturating_duration_since(now)), input.fd());
    }
}

/// What a frame showed, to tell what changed since.
struct Drawn {
    /// What is drawn at once when it changes.
    shown: ShownKey,
    /// Everything the collectors sent.
    live: u64,
    /// memlive's footprint in the header.
    chrome: u64,
}

impl Drawn {
    fn of(procs: &Processes) -> Drawn {
        Drawn { shown: procs.shown_key(), live: procs.live_generation(), chrome: procs.chrome_key() }
    }
}

/// What changed since a frame.
struct News {
    /// Something drawn at once: a frame within a frame's time.
    changed: bool,
    /// Something the collectors sent: a frame within a second.
    unseen: bool,
    /// memlive's footprint: a frame now.
    chrome: bool,
}

impl News {
    fn since(drawn: &Option<Drawn>, procs: &Processes) -> News {
        match drawn {
            Some(d) => News {
                changed: d.shown != procs.shown_key(),
                unseen: d.live != procs.live_generation(),
                chrome: d.chrome != procs.chrome_key(),
            },
            None => News { changed: true, unseen: true, chrome: true },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
