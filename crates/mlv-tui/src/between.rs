//! The terminal between two runs of a program (`Ctrl+R`). It stays memlive's: the last
//! frame of the run before is on the screen, with a line that says what memlive does.
//! By then that run's sessions and collectors are gone, and nothing here waits for
//! the program.

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use anyhow::Result;
use ratatui::Frame;
use ratatui::buffer::Buffer;
use ratatui::crossterm::event::{Event as TermEvent, KeyCode, KeyEventKind};
use ratatui::layout::Rect;

use crate::app::Look;
use crate::input::{Next, TermInput};
use crate::sessions::{Processes, Told};
use crate::terminal::Screen;
use crate::typing::{alone, ctrl};
use crate::{Follow, HUNG_UP, LEAVE, Stopping, ui};

/// How often a question here looks whether a signal asked memlive to leave.
const LOOK: Duration = Duration::from_millis(250);

/// How long the last run's frame stays for the memory of the next run to be known. The
/// map would be empty for a moment otherwise.
const EMPTY: Duration = Duration::from_millis(300);

/// The terminal, and how the next run is to be shown on it.
pub struct Between {
    screen: Screen,
    handed: Handed,
}

/// What a run leaves to the next one.
pub(crate) struct Handed {
    look: Look,
    told: Told,
    /// Its last frame.
    last: Buffer,
}

impl Handed {
    /// What `procs` leaves as the user asks for the next run: before the program is
    /// ended, which can change how it is looked at.
    pub(crate) fn by(procs: &mut Processes) -> Handed {
        Handed { look: Look::of(procs.shown()), told: procs.told(), last: Buffer::default() }
    }

    /// The program of `procs` has ended. Their last frame says that it is started again.
    pub(crate) fn draw_last(&mut self, screen: &mut Screen, procs: &mut Processes) {
        let says = format!("starting {} again…", procs.list[0].app.target.name);
        procs.has_stopped();
        let _ = screen.draw(|f| {
            procs.draw(f);
            self.last = f.buffer_mut().clone();
            say_over(f, &self.last, &says);
        });
    }
}

impl Stopping {
    /// The terminal for the next run of the program, if the user asked for one. Without
    /// it, this is dropped as ever, and the terminal given back.
    pub fn between(self) -> Option<Between> {
        let Stopping { screen, handed, .. } = self;
        handed.map(|handed| Between { screen, handed })
    }
}

impl Between {
    /// Shows `text`, and waits for the user: true for `Ctrl+R`, and false for `q` and
    /// `Esc`, or where a signal or a closed terminal has memlive leave.
    pub fn ask(&mut self, text: &str) -> Result<bool> {
        let mut input = TermInput::start()?;
        let mut dirty = true;
        while !LEAVE.load(Ordering::Relaxed) {
            if dirty && self.screen.ready_within(LOOK) {
                if let Err(e) = self.screen.draw(|f| say_over(f, &self.handed.last, text)) {
                    return if input.hung_up() { Ok(false) } else { Err(e.into()) };
                }
                dirty = false;
            }
            match input.next(LOOK)? {
                Next::HungUp => {
                    HUNG_UP.store(true, Ordering::Relaxed);
                    break;
                }
                Next::Event(TermEvent::Key(key)) if key.kind != KeyEventKind::Release => match key.code {
                    _ if ctrl(&key, 'r') => return Ok(true),
                    _ if ctrl(&key, 'c') => break,
                    KeyCode::Char('q') | KeyCode::Esc if alone(&key) => break,
                    _ => {}
                },
                Next::Event(TermEvent::Resize(..)) => dirty = true,
                Next::Event(_) | Next::Idle => {}
            }
        }
        Ok(false)
    }
}

/// Runs the interface as [`crate::run_holding`] does, for the next run of a program: on
/// the terminal that the run before left, and in the same view. `says` is shown first.
pub fn run_on(between: Between, mut procs: Processes, follow: Option<&mut dyn Follow>, says: String) -> Stopping {
    let Between { screen, handed } = between;
    procs.was_told(handed.told);
    let app = procs.shown();
    app.look_as(handed.look);
    app.set_status(says);
    let until = Instant::now() + EMPTY;
    while procs.shown().view().first_vma().is_none() && Instant::now() < until && !LEAVE.load(Ordering::Relaxed) {
        if !procs.ingest(Instant::now() + Duration::from_millis(5)) {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    crate::hold(screen, procs, follow)
}

/// Draws `last`, as far as it still fits the terminal, with `text` over its last line.
fn say_over(f: &mut Frame, last: &Buffer, text: &str) {
    let area = f.area();
    for at in area.intersection(last.area).positions() {
        f.buffer_mut()[at] = last[at].clone();
    }
    let line = Rect { y: area.bottom().saturating_sub(1), height: area.height.min(1), ..area };
    ui::draw_message(f, line, text);
    ui::scrub(f.buffer_mut());
}
