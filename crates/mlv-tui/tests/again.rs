//! `Ctrl+R` starts the program again that memlive started. One that still runs is
//! ended for that only after the user said yes, and never in vain: not if it could not
//! be started again.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::mpsc::{self, SyncSender};
use std::time::{Duration, Instant};

use mlv_core::{Body, Event, Message, Source};
use mlv_tui::tour::{Ends, Scenario, Step, Tour, View};
use mlv_tui::{App, Processes, TargetSummary};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};

const QUESTION: &str = " server is still running. End it and start it again?  y yes  n no ";

/// The session of a program that memlive started.
struct Session {
    procs: Processes,
    events: SyncSender<Message>,
    /// Why the program could not be started now, if it could not.
    cannot: Rc<RefCell<Option<&'static str>>>,
}

impl Session {
    fn new() -> Session {
        let mut session = Session::attached();
        let cannot = session.cannot.clone();
        session.procs.again = Some(Box::new(move || cannot.borrow().map_or(Ok(()), |why| Err(why.into()))));
        session
    }

    /// The same of one that it did not start.
    fn attached() -> Session {
        let (events, rx) = mpsc::sync_channel(4);
        let target = TargetSummary { pid: 42, name: "server".into(), ..TargetSummary::default() };
        Session { procs: Processes::new(vec![(App::new(target), rx)]), events, cannot: Rc::default() }
    }

    fn ends(&mut self) {
        let exit = Event::new(9, Source::ProcPoll, Body::Exit(Default::default()));
        self.events.send(Message::Events(vec![exit])).unwrap();
        self.procs.ingest(Instant::now() + Duration::from_secs(1));
    }

    fn press(&mut self, code: KeyCode) {
        self.procs.handle_key(code.into());
    }

    fn press_ctrl(&mut self, c: char) {
        self.procs.handle_key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL));
    }

    fn screen(&mut self) -> String {
        let mut term = Terminal::new(TestBackend::new(80, 24)).unwrap();
        term.draw(|f| self.procs.draw(f)).unwrap();
        let cells = term.backend().buffer();
        let rows = (0..24).map(|y| (0..80).map(|x| cells[(x, y)].symbol()).collect::<String>() + "\n");
        let screen = rows.collect();
        println!("{screen}");
        screen
    }

    /// What the last line of the screen says.
    fn last_line(&mut self) -> String {
        self.screen().lines().last().unwrap().to_string()
    }

    /// Clicks on `text` in the last line.
    fn click(&mut self, text: &str) {
        let line = self.last_line();
        let at = line.find(text).unwrap_or_else(|| panic!("{text:?} is not in {line:?}"));
        let column = line[..at].chars().count() as u16;
        let kind = MouseEventKind::Down(MouseButton::Left);
        self.procs.handle_mouse(MouseEvent { kind, column, row: 23, modifiers: KeyModifiers::NONE });
    }
}

#[test]
fn a_program_that_still_runs_is_ended_only_after_a_yes() {
    let mut session = Session::new();
    for no in [KeyCode::Char('n'), KeyCode::Esc, KeyCode::Enter, KeyCode::Char('q')] {
        session.press_ctrl('r');
        assert!(session.last_line().starts_with(QUESTION.trim_end()), "it asks");
        session.press(no);
        assert!(!session.procs.quit(), "{no:?} ended it");
        assert!(session.last_line().starts_with(" server keeps running"));
    }
    session.press_ctrl('r');
    session.press_ctrl('r');
    assert!(!session.procs.quit(), "the key itself is no answer");
    session.press_ctrl('r');
    session.press(KeyCode::Char('y'));
    assert!(session.procs.quit());
    session.procs.signal_program = Some(Box::new(|_| ()));
    session.procs.stopping();
    let says = "stopping server to start it again. If it has not exited after a second, memlive\n kills it";
    assert!(session.screen().contains(says));
}

/// The question then says so, and "no" is no longer said to leave a program running.
#[test]
fn a_program_can_end_while_memlive_asks() {
    let mut session = Session::new();
    session.press_ctrl('r');
    session.ends();
    assert!(session.last_line().starts_with(" server has ended. Start it again?  y yes  n no "));
    session.press(KeyCode::Char('n'));
    assert!(session.last_line().starts_with(" Ctrl+R start again "));
    assert!(!session.procs.quit());
}

/// There is nothing to ask then. The last line says that it can be started again.
#[test]
fn a_program_that_has_ended_is_started_again_at_once() {
    let mut session = Session::new();
    assert!(!session.last_line().contains("Ctrl+R"), "it still runs");
    session.ends();
    let hints = session.last_line();
    assert!(hints.starts_with(" Ctrl+R start again ") && hints.contains(" q quit "), "{hints}");
    session.press_ctrl('r');
    assert!(session.procs.quit());
}

#[test]
fn a_program_that_cannot_be_started_now_is_not_ended_for_it() {
    let why = "memlive cannot start ./server again now, because its file is missing";
    let mut session = Session::new();
    *session.cannot.borrow_mut() = Some(why);
    session.press_ctrl('r');
    assert!(session.screen().contains(why));
    session.press(KeyCode::Char('y'));
    assert!(!session.procs.quit(), "nothing was asked");
    // Its file goes while the question is open.
    *session.cannot.borrow_mut() = None;
    session.press_ctrl('r');
    *session.cannot.borrow_mut() = Some(why);
    session.press(KeyCode::Char('y'));
    assert!(!session.procs.quit() && session.screen().contains(why));
    // Nor does one that has ended leave its session for that.
    session.ends();
    session.press_ctrl('r');
    assert!(!session.procs.quit() && session.screen().contains(why));
}

#[test]
fn clicks_answer_the_question_and_start_it() {
    let mut session = Session::new();
    session.press_ctrl('r');
    session.click("still running");
    assert!(session.last_line().starts_with(QUESTION.trim_end()), "beside the answers a click does nothing");
    session.click("n no");
    assert!(session.last_line().starts_with(" server keeps running"));
    session.press_ctrl('r');
    session.click("yes");
    assert!(session.procs.quit());
    let mut session = Session::new();
    session.ends();
    session.click("start again");
    assert!(session.procs.quit());
}

/// Enter on its line in the help does what the key does.
#[test]
fn the_help_starts_it() {
    let mut session = Session::new();
    session.press(KeyCode::Char('?'));
    session.press(KeyCode::Char('/'));
    "restart".chars().for_each(|c| session.press(KeyCode::Char(c)));
    session.press(KeyCode::Enter);
    session.press(KeyCode::Enter);
    assert!(session.last_line().starts_with(QUESTION.trim_end()));
}

#[test]
fn a_program_that_memlive_did_not_start_is_left_alone() {
    let mut session = Session::attached();
    session.ends();
    assert!(!session.last_line().contains("Ctrl+R"), "the last line offers it");
    session.press_ctrl('r');
    assert!(session.last_line().starts_with(" Ctrl+R only works with a program that memlive started itself"));
    let mut session = Session::attached();
    // In the demo, there is a way to start its program again.
    const STEP: Step = Step { hint: "Look at the map.", view: View::Map, ends: Ends::Read };
    static LESSON: Scenario = Scenario { name: "one", title: "The first", follows_forks: false, steps: &[STEP] };
    session.procs.tour = Some(Tour::new(&LESSON, Box::new(|| ())));
    session.press_ctrl('r');
    assert!(session.screen().contains("Ctrl+R does not work in the demo. Press q to go back to the list"));
    assert!(!session.procs.quit());
}
