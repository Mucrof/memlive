//! A guided tour: what `memlive demo` shows under a session with a program of
//! memlive's own.
//!
//! A [`Scenario`] is a program that does one thing, an act at a time, and the
//! [`Step`]s that lead through it. A step's hint says what to look at and which
//! keys to press. The step ends once they have had their effect, or when the
//! user asks for the next one ([`NEXT`]): the keys are then pressed for them,
//! since the hints that follow speak of what those keys show.
//!
//! The program acts only where a step has it act, and says with a mark
//! (`MLV_MARK`) that it has. So nothing it does goes unseen, however long the
//! user takes.
//!
//! What a hint speaks of may not be on screen, when the user has looked
//! elsewhere meanwhile. The way back then stands in the hint's place.

use std::borrow::Cow;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

use crate::app::{App, BUSY_POLL, Tab};
use crate::sessions::Processes;

mod band;
pub mod list;

pub(crate) use band::Band;
pub use band::{fits, title_fits};

/// Goes on to the next step.
pub const NEXT: char = ';';

/// Goes back to the hint before, to read it again.
pub const BACK: char = ':';

/// How often a key is pressed for the user until it has had its effect: more
/// often than any list of choices is long.
const MOST_PRESSES: usize = 24;

/// How long a hint waits at most for what the program just did to be known
/// whole (see [`App::knows_up_to`]).
const MOST_WAIT: Duration = Duration::from_secs(2);

/// A program that does one thing, and the steps that show it.
#[derive(Debug)]
pub struct Scenario {
    /// What `memlive demo NAME` takes, and the program, to know what to do.
    pub name: &'static str,
    /// What it shows, in a few words.
    pub title: &'static str,
    /// Its child processes are followed, as with `memlive run -f`.
    pub follows_forks: bool,
    pub steps: &'static [Step],
}

/// What to look at, and which keys to press.
#[derive(Debug)]
pub struct Step {
    /// The keys stand between backticks, in the order to press them (see
    /// [`keys`]).
    pub hint: &'static str,
    /// Where the hint is true, and its keys do what it says.
    pub view: View,
    pub ends: Ends,
}

/// What ends a step besides [`NEXT`].
#[derive(Clone, Copy, Debug)]
pub enum Ends {
    /// Nothing: its hint is only to be read.
    Read,
    /// Nothing either, and not before this is true: the hint says what will
    /// show, which takes a while, and those after it speak of that.
    Shown(fn(&App) -> bool),
    /// Nothing either, and the program then does its next act.
    Act,
    /// Its keys, once this says that they had their effect.
    Done(fn(&App) -> bool),
    /// As `Done`, its last key pressed as often as that takes.
    Until(fn(&App) -> bool),
}

/// A part of the interface that a hint speaks of: at the present, but for those
/// that say otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum View {
    /// Any: the hint's keys work everywhere.
    Any,
    /// The map itself, not the hex view in its place, nor the whole inspector
    /// over it.
    Map,
    /// The hex view, with nothing over it.
    Hex,
    Tab(Tab),
    /// Full screen, whatever moment it stands at.
    Timeline,
    /// The past, at the moment that the steps before went to, and one tab or
    /// any.
    Past(Option<Tab>),
}

/// What leads back to the view that a hint speaks of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Way {
    /// A key, and what it shows.
    Key(&'static str, &'static str),
    /// Going to the step's moment of the past, which no one key does.
    Moment,
}

impl View {
    /// The way there from what `app` shows; `None` where that is it.
    fn way(self, app: &App) -> Option<Way> {
        let tab = match self {
            View::Timeline => return app.time_view.is_none().then_some(Way::Key("t", "in the timeline")),
            View::Past(_) if app.following() => return Some(Way::Moment),
            View::Past(tab) => tab,
            _ if !app.following() => return Some(Way::Key("$", "in the present")),
            View::Any => None,
            View::Map | View::Hex => Some(Tab::Map),
            View::Tab(tab) => Some(tab),
        };
        if let Some(tab) = tab
            && (app.tab != tab || app.time_view.is_some())
        {
            return Some(tab_key(tab));
        }
        let place = match self {
            View::Hex => "in the hex view",
            View::Map => "on the map",
            _ => return None,
        };
        match app.hex.is_some() == (self == View::Hex) {
            // `x` closes the inspector too.
            false => Some(Way::Key("x", place)),
            true => app.inspector.open.then_some(Way::Key("e", place)),
        }
    }
}

/// The key that shows `tab`, and what that is.
fn tab_key(tab: Tab) -> Way {
    match tab {
        Tab::Map => Way::Key("1", "in the Map tab"),
        Tab::Mappings => Way::Key("2", "in the Mappings tab"),
        Tab::Sites => Way::Key("3", "in the Sites tab"),
        Tab::Threads => Way::Key("4", "in the Threads tab"),
        Tab::Events => Way::Key("5", "in the Events tab"),
        Tab::Stats => Way::Key("6", "in the Stats tab"),
        Tab::Malloc => Way::Key("7", "in the Malloc tab"),
        Tab::Help => Way::Key("8", "in the Help tab"),
    }
}

/// The keys a hint names, in order, and the texts it has typed.
pub fn keys(hint: &str) -> impl Iterator<Item = &str> {
    hint.split('`').skip(1).step_by(2)
}

/// The key a hint calls `name`; several for a text to type, a letter each.
pub fn presses(name: &str) -> Vec<KeyEvent> {
    let code = match name {
        "Enter" => KeyCode::Enter,
        "Esc" => KeyCode::Esc,
        "Tab" => KeyCode::Tab,
        "Backspace" => KeyCode::Backspace,
        "space" => KeyCode::Char(' '),
        "Home" => KeyCode::Home,
        "End" => KeyCode::End,
        "←" => KeyCode::Left,
        "→" => KeyCode::Right,
        "↑" => KeyCode::Up,
        "↓" => KeyCode::Down,
        _ => return name.chars().map(|c| KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE)).collect(),
    };
    vec![KeyEvent::new(code, KeyModifiers::NONE)]
}

/// The tour of a session: where it is in its scenario.
pub struct Tour {
    scenario: &'static Scenario,
    /// The step whose hint is shown.
    at: usize,
    /// The furthest step reached. The hints before it are only read again.
    reached: usize,
    /// Since that step began, its effect was seen missing, or a key was
    /// pressed. Without either, a step whose effect is there as it begins would
    /// end before its hint was read.
    open: bool,
    /// The user asked for the next step, which waits for what this one's hint
    /// says will show.
    waits: bool,
    /// Acts the program was told to do.
    acts: usize,
    /// It has yet to say that it did the last of them or, before any, that it
    /// is ready.
    acting: bool,
    /// When it was seen to say so.
    said: Option<Instant>,
    /// Tells the program to do its next act.
    act: Box<dyn FnMut()>,
    /// The moment of the past shown last, for the steps that speak of it.
    moment: Option<u64>,
    /// Set once the last step is reached.
    finished: Arc<AtomicBool>,
    /// Counts the changes of what the tour shows.
    changes: u64,
}

impl Tour {
    /// `act` tells the program to do its next act.
    pub fn new(scenario: &'static Scenario, act: Box<dyn FnMut()>) -> Tour {
        Tour {
            scenario,
            at: 0,
            reached: 0,
            open: false,
            waits: false,
            acts: 0,
            acting: true,
            said: None,
            act,
            moment: None,
            finished: Arc::default(),
            changes: 0,
        }
    }

    /// Becomes true once the last step is reached.
    pub fn finished(&self) -> Arc<AtomicBool> {
        self.finished.clone()
    }

    /// Differs from what it was when the tour shows something else.
    pub(crate) fn changes(&self) -> u64 {
        self.changes
    }

    fn step(&self) -> &'static Step {
        &self.scenario.steps[self.at]
    }

    fn show(&mut self, step: usize) {
        self.at = step.min(self.scenario.steps.len() - 1);
        self.changes += 1;
        if self.at > self.reached {
            self.reached = self.at;
            (self.open, self.waits) = (false, false);
        }
        if self.at + 1 == self.scenario.steps.len() {
            self.finished.store(true, Ordering::Relaxed);
        }
    }

    /// Takes a key: one of the tour's own, or one for the session shown.
    /// While something is typed into a prompt, every key goes there.
    pub(crate) fn handle_key(&mut self, procs: &mut Processes, key: KeyEvent) {
        let typing = procs.shown().prompt.is_some();
        match key.code {
            KeyCode::Char(NEXT) if !typing && key.kind != KeyEventKind::Release => {
                procs.shown().release_message();
                self.go_on(procs);
            }
            KeyCode::Char(BACK) if !typing && key.kind != KeyEventKind::Release => {
                self.show(self.at.saturating_sub(1));
            }
            _ => {
                procs.shown().release_message();
                procs.press(key);
                self.open = true;
            }
        }
        self.look(procs);
    }

    /// The mouse did something in the session shown, which can end a step as a
    /// key does.
    pub(crate) fn clicked(&mut self, procs: &mut Processes) {
        self.open = true;
        self.look(procs);
    }

    /// The user asks for the next step.
    fn go_on(&mut self, procs: &mut Processes) {
        if self.at < self.reached {
            return self.show(self.at + 1);
        }
        if has_ended(procs) {
            return press(procs, "q");
        }
        if self.acting {
            return;
        }
        match self.step().view.way(procs.shown()) {
            Some(Way::Key(key, _)) => return press(procs, key),
            Some(Way::Moment) => {
                if let Some(t) = self.moment {
                    procs.shown().go_to_time(t);
                }
                return;
            }
            None => {}
        }
        match self.step().ends {
            Ends::Read => self.show(self.at + 1),
            Ends::Shown(_) => {
                self.waits = true;
                self.changes += 1;
            }
            Ends::Act => {
                self.acts += 1;
                self.acting = true;
                self.changes += 1;
                (self.act)();
            }
            Ends::Done(_) => {
                self.open = true;
                keys(self.step().hint).for_each(|key| press(procs, key));
            }
            Ends::Until(met) => {
                self.open = true;
                let Some(key) = keys(self.step().hint).last() else { return };
                for _ in 0..MOST_PRESSES {
                    press(procs, key);
                    if met(procs.shown()) {
                        return;
                    }
                }
            }
        }
    }

    /// Goes on if this step has ended. True if what the tour shows changed.
    pub(crate) fn look(&mut self, procs: &mut Processes) -> bool {
        let before = self.changes;
        procs.list.iter_mut().for_each(|p| p.app.hold_messages = true);
        if !procs.shown().following() {
            self.moment = Some(procs.shown().playhead());
        }
        if self.acting && self.has_acted(&mut procs.list[0].app) {
            self.acting = false;
            self.said = None;
            self.changes += 1;
            if self.acts > 0 {
                self.show(self.reached + 1);
            }
        } else if !self.acting {
            match self.scenario.steps[self.reached].ends {
                Ends::Done(met) | Ends::Until(met) => match met(procs.shown()) {
                    true if self.open => self.show(self.reached + 1),
                    true => {}
                    false => self.open = true,
                },
                Ends::Shown(met) if self.waits && met(procs.shown()) => self.show(self.reached + 1),
                Ends::Shown(_) | Ends::Read | Ends::Act => {}
            }
        }
        before != self.changes
    }

    /// Whether the program said that it has done its act, and all of it can be
    /// shown: the hints that follow name functions, and go back in time to it.
    fn has_acted(&mut self, program: &mut App) -> bool {
        let Some(t) = program.timeline.marks.iter().filter(|m| !m.own).nth(self.acts).map(|m| m.t) else {
            return false;
        };
        let said = *self.said.get_or_insert_with(Instant::now);
        program.knows_up_to(t) || said.elapsed() >= MOST_WAIT
    }

    /// When to look again though nothing may have happened.
    pub(crate) fn look_at(&self, now: Instant) -> Option<Instant> {
        (self.said.is_some() || self.waits).then(|| now + BUSY_POLL)
    }

    /// What the tour says now, with the keys between backticks.
    fn says(&self, procs: &Processes) -> Cow<'static, str> {
        let app = &procs.list[procs.active].app;
        if self.at < self.reached {
            return self.step().hint.into();
        }
        if has_ended(procs) {
            return "The program has ended. Press `q` to go back to the list of lessons.".into();
        }
        if self.acting && self.acts == 0 {
            return "Starting the program…".into();
        }
        match self.step().view.way(app) {
            Some(Way::Key(key, place)) => format!("This step continues {place}. Press `{key}` to go there.").into(),
            Some(Way::Moment) => {
                format!("This step is about an earlier moment. Press `{NEXT}` to go back to it.").into()
            }
            None => self.step().hint.into(),
        }
    }
}

/// Whether the scenario's program has ended, which no step has it do.
fn has_ended(procs: &Processes) -> bool {
    procs.list[0].app.live().exited().is_some()
}

/// Presses the key a hint calls `name`, or types it, for the user.
fn press(procs: &mut Processes, name: &str) {
    presses(name).into_iter().for_each(|key| procs.press(key));
}
