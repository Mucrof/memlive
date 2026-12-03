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
pub mod paint;
pub mod palette;
pub mod picker;
pub mod sessions;
pub mod timeview;
pub mod ui;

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
/// when drawing fails (and, through ratatui's panic hook, on panics).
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
pub fn run_with(mut procs: Processes, follow: Option<&mut dyn Follow>) -> Result<()> {
    let mut terminal = ratatui::init();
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
    if mouse {
        let _ = ratatui::crossterm::execute!(std::io::stdout(), DisableMouseCapture);
    }
    graphics::forget();
    ratatui::restore();
    // Recordings that are kept go on until the collectors stop, from the
    // interface's models.
    procs.leave();
    result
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
