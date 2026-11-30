//! The terminal interface of mviewer.
//!
//! The interface consumes the same [`Message`] stream whatever produced it,
//! so the live poller today and recorded sessions later drive it in exactly
//! the same way.

pub mod app;
pub mod heapview;
pub mod history;
pub mod legend;
pub mod paint;
pub mod palette;
pub mod ui;

use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, Instant};

use anyhow::Result;
use mv_core::Message;
use ratatui::DefaultTerminal;
use ratatui::crossterm::event::{self, Event as TermEvent};

pub use app::{App, TargetSummary};

/// Longest wait for input before checking for new data again. This also
/// bounds the frame rate at roughly 30 frames per second.
const INPUT_POLL: Duration = Duration::from_millis(33);
/// Longest time spent applying events between two frames.
const APPLY_BUDGET: Duration = Duration::from_millis(40);
/// Redraw at least this often, so that transient messages expire on time.
const IDLE_REDRAW: Duration = Duration::from_millis(250);

/// Runs the interface, configured by the caller, until the user quits. The terminal is restored even
/// when drawing fails (and, through ratatui's panic hook, on panics).
pub fn run(app: App, rx: Receiver<Message>) -> Result<()> {
    let mut terminal = ratatui::init();
    let result = event_loop(&mut terminal, app, rx);
    ratatui::restore();
    result
}

fn event_loop(terminal: &mut DefaultTerminal, mut app: App, rx: Receiver<Message>) -> Result<()> {
    let mut drawn_generation = None;
    let mut last_draw = Instant::now();
    let mut dirty = true;
    let mut collector_gone = false;
    let mut last_tick = Instant::now();
    loop {
        // Apply what arrived since the last frame, but no longer than a
        // frame's time: under a flood of events the picture still updates
        // and keys still work, and the stages before wait (the channel is
        // bounded) rather than pile up events.
        let budget = Instant::now() + APPLY_BUDGET;
        while !collector_gone && Instant::now() < budget {
            match rx.try_recv() {
                Ok(msg) => app.ingest(msg),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => collector_gone = true,
            }
        }
        let now = Instant::now();
        if app.tick(now - last_tick) {
            dirty = true;
        }
        last_tick = now;
        if dirty || drawn_generation != Some(app.view().generation()) || last_draw.elapsed() >= IDLE_REDRAW {
            terminal.draw(|f| ui::draw(f, &mut app))?;
            drawn_generation = Some(app.view().generation());
            last_draw = Instant::now();
            dirty = false;
        }
        if event::poll(INPUT_POLL)? {
            // Handle every queued input event before the next frame, so that
            // held-down keys do not lag behind.
            loop {
                match event::read()? {
                    TermEvent::Key(key) => app.handle_key(key),
                    TermEvent::Resize(..) => {}
                    _ => {}
                }
                dirty = true;
                if app.quit || !event::poll(Duration::ZERO)? {
                    break;
                }
            }
        }
        if app.quit {
            return Ok(());
        }
    }
}
