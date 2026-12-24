//! The tour under a session: a step ends once its keys have done what its hint
//! says, or when the user asks for the next; the program acts only when a step
//! has it act; and a hint covers nothing of the session.

use std::cell::Cell;
use std::rc::Rc;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, SyncSender};
use std::time::{Duration, Instant};

use mlv_core::memory::MemoryReader;
use mlv_core::vma::classify;
use mlv_core::{Body, Event, ExitInfo, Message, Perms, Source, Vma};
use mlv_tui::app::Tab;
use mlv_tui::heapview::SiteSort;
use mlv_tui::tour::{BACK, Ends, NEXT, Scenario, Step, Thing, Tour, View, keys, presses};
use mlv_tui::{App, Processes, TargetSummary};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};

static SCENARIO: Scenario = Scenario {
    name: "try",
    title: "A tour to try",
    follows_forks: false,
    steps: &[
        Step { hint: "Press `3` to see the sites.", view: View::Any, ends: Ends::Done(|app| app.tab == Tab::Sites) },
        Step { hint: "Now the program does something.", view: View::Tab(Tab::Sites), ends: Ends::Act },
        Step {
            hint: "Press `s` until the list is sorted by growth.",
            view: View::Tab(Tab::Sites),
            ends: Ends::Until(|app| app.sites.sort == SiteSort::Growth),
        },
        Step { hint: "That was all. Press `q` to finish.", view: View::Any, ends: Ends::Done(|app| app.quit) },
    ],
};

/// Steps about the map, and about the hex view in its place.
static ON_THE_MAP: Scenario = Scenario {
    name: "map",
    title: "The map and the bytes",
    follows_forks: false,
    steps: &[
        Step { hint: "Look at the map.", view: View::Map, ends: Ends::Read },
        Step { hint: "Press `x` to see the bytes.", view: View::Map, ends: Ends::Done(|app| app.hex.is_some()) },
        Step { hint: "Look at the bytes.", view: View::Hex, ends: Ends::Read },
        Step { hint: "Press `q` to finish.", view: View::Any, ends: Ends::Done(|app| app.quit) },
    ],
};

/// A step about what will show, which takes a while.
static IN_A_WHILE: Scenario = Scenario {
    name: "while",
    title: "Something that takes a while",
    follows_forks: false,
    steps: &[
        Step {
            hint: "Soon there is a block.",
            view: View::Any,
            ends: Ends::Shown(|app| app.view().heap().total().live_count > 0, "The program has to allocate a block."),
        },
        Step { hint: "There it is. Press `q` to finish.", view: View::Any, ends: Ends::Done(|app| app.quit) },
    ],
};

/// The one block of 64 bytes.
const BLOCK: Thing = Thing::Memory("the block", |app| {
    app.view().heap().allocations().find(|(_, block)| block.size == 64).map(|(start, _)| (start, start + 64))
});

/// Steps about one thing each, which the cursor can leave.
static ABOUT_A_THING: Scenario = Scenario {
    name: "thing",
    title: "One thing",
    follows_forks: false,
    steps: &[
        Step { hint: "This block is in use.", view: View::On(&View::Map, BLOCK), ends: Ends::Act },
        Step { hint: "Now it is free.", view: View::On(&View::Map, BLOCK), ends: Ends::Read },
        Step {
            hint: "Press `l` to see what calls grow.",
            view: View::On(&View::Tab(Tab::Sites), Thing::Site("grow")),
            ends: Ends::Done(|app| app.sites.open.as_deref() == Some("grow")),
        },
        Step { hint: "That was all. Press `q` to finish.", view: View::Any, ends: Ends::Done(|app| app.quit) },
    ],
};

/// Memory that holds nothing.
struct Zeros;

impl MemoryReader for Zeros {
    fn read(&self, _: u64, buf: &mut [u8]) -> Result<usize, String> {
        buf.fill(0);
        Ok(buf.len())
    }
}

/// A session with a tour, and a program that the test plays.
struct Played {
    procs: Processes,
    program: SyncSender<Message>,
    asked: Rc<Cell<usize>>,
}

/// 64 KiB at 0x10000.
fn mapping() -> Body {
    let perms = Perms::parse("rw-p").unwrap();
    let kind = classify(perms, 0, None);
    Body::map(Vma { start: 0x10000, end: 0x20000, perms, offset: 0, dev: (0, 0), inode: 0, kind, name: None })
}

impl Played {
    fn new() -> Played {
        Played::of(&SCENARIO)
    }

    fn of(scenario: &'static Scenario) -> Played {
        let (program, rx) = mpsc::sync_channel(16);
        let app = App::new(TargetSummary { pid: 42, name: "try".into(), ..TargetSummary::default() });
        let app = app.with_memory(Box::new(Zeros));
        let mut procs = Processes::new(vec![(app, rx)]);
        let asked = Rc::new(Cell::new(0));
        let acts = asked.clone();
        procs.tour = Some(Tour::new(scenario, Box::new(move || acts.set(acts.get() + 1))));
        Played { procs, program, asked }
    }

    /// The program has done what it was asked to.
    fn acts(&mut self) {
        self.tells(Body::Mark { label: "done".into() });
    }

    fn tells(&mut self, what: Body) {
        self.program.send(Message::Events(vec![Event::new(5, Source::Agent, what)])).unwrap();
        self.procs.ingest(Instant::now() + Duration::from_secs(1));
        self.procs.tick(Duration::from_millis(50));
    }

    fn press(&mut self, c: char) {
        self.procs.handle_key(KeyEvent::from(KeyCode::Char(c)));
    }

    fn screen(&mut self, w: u16, h: u16) -> Vec<String> {
        let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
        term.draw(|f| self.procs.draw(f)).unwrap();
        let buf = term.backend().buffer().clone();
        (0..h).map(|y| (0..w).map(|x| buf[(x, y)].symbol()).collect()).collect()
    }

    /// The hint shown, with the line above it.
    fn hint(&mut self) -> String {
        self.screen(80, 24)[21..].join("\n")
    }

    fn expect(&mut self, texts: &[&str]) {
        let hint = self.hint();
        for text in texts {
            assert!(hint.contains(text), "no {text:?} in:\n{hint}");
        }
    }
}

/// By the keys its hints name, the tour goes from one step to the next: not
/// before the program is ready, nor while it acts.
#[test]
fn the_keys_a_hint_names_lead_to_the_next_one() {
    let mut tour = Played::new();
    let finished = tour.procs.tour.as_ref().unwrap().finished();
    tour.expect(&["A tour to try · 1 of 4", "wait…", "Starting the program…"]);
    tour.press('3');
    tour.expect(&["1 of 4", "Starting the program…"]);
    tour.acts();
    // The key was pressed already, and the hint is there to be read.
    tour.expect(&["1 of 4", "Press 3 to see the sites."]);
    tour.press('3');
    tour.expect(&["2 of 4", "Now the program does something.", ": back  ; next"]);
    assert_eq!(tour.asked.get(), 0, "the program acts only when it is asked to");
    tour.press(NEXT);
    tour.press(NEXT);
    assert_eq!(tour.asked.get(), 1, "asked once");
    tour.expect(&["2 of 4", ": back  wait…", "Now the program does something."]);
    tour.acts();
    tour.expect(&["3 of 4", "Press s until the list is sorted by growth."]);
    for _ in 0..4 {
        tour.expect(&["3 of 4"]);
        tour.press('s');
    }
    tour.expect(&["4 of 4"]);
    assert!(finished.load(Ordering::Relaxed));
    tour.press('q');
    assert!(tour.procs.quit());
}

/// `S` saves the screen as it is seen, the hint below the session included.
#[test]
fn a_saved_screen_holds_the_hint() {
    let mut tour = Played::new();
    tour.acts();
    let seen = tour.screen(80, 24);
    assert!(seen[22].contains("to see the sites."), "{seen:#?}");
    tour.press('S');
    let path = std::env::temp_dir().join(format!("memlive-tour-{}.html", std::process::id()));
    let offered = tour.procs.shown().prompt.as_ref().expect("a name is asked for").input.chars().count();
    (0..offered).for_each(|_| tour.procs.handle_key(KeyEvent::from(KeyCode::Backspace)));
    path.to_str().unwrap().chars().for_each(|c| tour.press(c));
    tour.procs.handle_key(KeyEvent::from(KeyCode::Enter));
    let html = std::fs::read_to_string(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    let text = html.split("<pre>\n").nth(1).unwrap().split("\n</pre>").next().unwrap();
    let seen: Vec<String> = seen.iter().map(|line| mlv_tui::share::escaped(line.trim_end())).collect();
    assert_eq!(text, seen.join("\n"));
}

/// Asked for the next step, the tour presses the keys of this one, so that the
/// hints after it speak of what is shown; from elsewhere it first goes back to
/// where the hint is true.
#[test]
fn the_next_step_can_be_asked_for() {
    let mut tour = Played::new();
    tour.acts();
    tour.press(NEXT);
    tour.expect(&["2 of 4"]);
    assert_eq!(tour.procs.shown().tab, Tab::Sites);
    tour.press('6');
    tour.expect(&["2 of 4", "This step continues in the Sites tab. Press 3 to go there."]);
    tour.press(NEXT);
    assert_eq!((tour.procs.shown().tab, tour.asked.get()), (Tab::Sites, 0));
    tour.expect(&["2 of 4", "Now the program does something."]);
    tour.press(NEXT);
    tour.acts();
    tour.press(NEXT);
    assert_eq!(tour.procs.shown().sites.sort, SiteSort::Growth);
    tour.expect(&["4 of 4"]);
    tour.press(NEXT);
    assert!(tour.procs.quit());
}

/// A hint about the map, or about the bytes in its place, is true only where
/// nothing covers them: not while the whole inspector does, nor the other.
#[test]
fn the_way_back_to_the_map_goes_by_what_covers_it() {
    let mut tour = Played::of(&ON_THE_MAP);
    tour.tells(mapping());
    tour.acts();
    tour.expect(&["1 of 4", "Look at the map."]);
    tour.press('e');
    tour.expect(&["1 of 4", "This step continues on the map. Press e to go there."]);
    tour.press(NEXT);
    tour.expect(&["1 of 4", "Look at the map."]);
    tour.press('x');
    tour.expect(&["1 of 4", "This step continues on the map. Press x to go there."]);
    tour.press('e');
    tour.expect(&["1 of 4", "This step continues on the map. Press x to go there."]);
    tour.press(NEXT);
    tour.expect(&["1 of 4", "Look at the map."]);

    tour.press(NEXT);
    tour.press('x');
    tour.expect(&["3 of 4", "Look at the bytes."]);
    tour.press('e');
    tour.expect(&["3 of 4", "This step continues in the hex view. Press e to go there."]);
    tour.press('x');
    tour.expect(&["3 of 4", "This step continues in the hex view. Press x to go there."]);
    tour.press(NEXT);
    tour.expect(&["3 of 4", "Look at the bytes."]);
}

/// The hints before can be read again, and nothing happens by that.
#[test]
fn a_hint_can_be_read_again() {
    let mut tour = Played::new();
    tour.acts();
    tour.press(BACK);
    tour.expect(&["1 of 4"]);
    tour.press('3');
    tour.press(BACK);
    tour.expect(&["1 of 4", "Press 3 to see the sites."]);
    tour.press(NEXT);
    tour.expect(&["2 of 4"]);
    assert_eq!(tour.asked.get(), 0);
}

/// While something is typed, the tour's keys are text.
#[test]
fn what_is_typed_into_a_prompt_is_not_for_the_tour() {
    let mut tour = Played::new();
    tour.acts();
    tour.press('/');
    tour.press(NEXT);
    tour.press(BACK);
    let typed = tour.procs.shown().prompt.as_ref().map(|p| p.input.clone());
    assert_eq!(typed, Some(format!("{NEXT}{BACK}")));
    tour.expect(&["1 of 4"]);
    assert!(!tour.hint().contains("; next"), "it offers no key that would be typed:\n{}", tour.hint());
    tour.procs.handle_key(KeyEvent::from(KeyCode::Esc));
    tour.expect(&["1 of 4", "; next"]);
}

/// A hint names the functions that allocate: it waits until they have names.
#[test]
fn a_hint_waits_for_the_names_of_functions() {
    let mut tour = Played::new();
    tour.tells(Body::Stack { id: 1, frames: vec![0x1000], cut: false });
    tour.tells(Body::Alloc { addr: 0x10, size: 8, stack: 1 });
    tour.acts();
    tour.expect(&["Starting the program…"]);
    assert!(tour.procs.tick_at(Instant::now()).is_some(), "it looks again, though nothing else may happen");
    tour.tells(Body::StackNames { id: 1, names: vec!["load".into()] });
    tour.expect(&["Press 3 to see the sites."]);
}

/// A hint that says what will show is there until the user asks for the next,
/// and at least until it does show: the hints after it speak of that.
#[test]
fn a_step_waits_for_what_its_hint_says_will_show() {
    let block = |at| Body::Alloc { addr: at, size: 8, stack: 0 };
    let mut tour = Played::of(&IN_A_WHILE);
    tour.acts();
    tour.expect(&["1 of 2", "; next", "Soon there is a block."]);
    tour.press(NEXT);
    tour.expect(&["1 of 2", "wait…", "The program has to allocate a block."]);
    assert!(tour.procs.tick_at(Instant::now()).is_some(), "it looks again, though nothing else may happen");
    tour.tells(block(0x10));
    tour.expect(&["2 of 2", "There it is."]);

    let mut tour = Played::of(&IN_A_WHILE);
    tour.tells(block(0x10));
    tour.acts();
    tour.expect(&["1 of 2", "; next", "Soon there is a block."]);
    tour.press(NEXT);
    tour.expect(&["2 of 2", "There it is."]);
}

/// The keys of a step act on what is under the cursor. When that has left what
/// the hint speaks of, or a list was sorted anew under it, the tour says so and
/// leads back, before it presses a key of the hint for the user.
#[test]
fn the_cursor_is_led_back_to_what_a_step_is_about() {
    let about_the_block = "This step is about the block. Press ; to go back to it.";
    let mut tour = Played::of(&ABOUT_A_THING);
    tour.tells(mapping());
    for (id, name) in [(1, "load"), (2, "grow")] {
        tour.tells(Body::Stack { id, frames: vec![0x1000 * u64::from(id)], cut: false });
        tour.tells(Body::StackNames { id, names: vec![name.into()] });
    }
    tour.tells(Body::Alloc { addr: 0x11000, size: 4096, stack: 1 });
    tour.tells(Body::Alloc { addr: 0x18000, size: 64, stack: 2 });
    tour.tells(Body::Alloc { addr: 0x19000, size: 32, stack: 2 });
    tour.acts();
    // The cursor begins at the start of the mapping.
    tour.expect(&["1 of 4", about_the_block]);
    tour.press(NEXT);
    tour.expect(&["1 of 4", "This block is in use."]);
    assert_eq!((tour.procs.shown().grid.cursor, tour.asked.get()), (Some(0x18000), 0));
    tour.press(NEXT);
    assert_eq!(tour.asked.get(), 1);

    // A block that is gone is where it was.
    tour.tells(Body::Free { addr: 0x18000, size: None, stack: 0 });
    tour.acts();
    tour.expect(&["2 of 4", "Now it is free."]);
    tour.press('l');
    tour.expect(&["2 of 4", about_the_block]);
    tour.press(NEXT);
    tour.expect(&["2 of 4", "Now it is free."]);
    tour.press(NEXT);

    tour.expect(&["3 of 4", "This step continues in the Sites tab. Press 3 to go there."]);
    tour.press(NEXT);
    // `load` has more, and is first.
    tour.expect(&["3 of 4", "This step is about grow. Press ; to go back to it."]);
    tour.press('l');
    tour.expect(&["3 of 4", "This step is about grow."]);
    tour.press(NEXT);
    tour.expect(&["3 of 4", "Press l to see what calls grow."]);
    tour.press(NEXT);
    tour.expect(&["4 of 4"]);
}

/// An act takes a moment. When one takes longer, the tour says that the program
/// is still at it, so that nobody looks for something to press.
#[test]
fn an_act_that_takes_long_is_said_to() {
    let mut tour = Played::new();
    tour.acts();
    tour.press('3');
    tour.press(NEXT);
    tour.expect(&["2 of 4", "wait…", "Now the program does something."]);
    std::thread::sleep(Duration::from_millis(3100));
    assert!(tour.procs.tick_at(Instant::now()).is_some(), "it looks again, though nothing else may happen");
    tour.procs.tick(Duration::from_millis(50));
    tour.expect(&["2 of 4", "wait…", "The program is still busy with this."]);
    tour.acts();
    tour.expect(&["3 of 4", "Press s until the list is sorted by growth."]);
}

/// The program's end, which the tour did not ask for, is told.
#[test]
fn a_program_that_ended_is_told() {
    let mut tour = Played::new();
    tour.acts();
    tour.press('3');
    tour.press(NEXT);
    tour.expect(&["2 of 4", "wait…"]);
    let exit = Event::new(9, Source::ProcPoll, Body::Exit(ExitInfo::default()));
    tour.program.send(Message::Events(vec![exit])).unwrap();
    tour.procs.ingest(Instant::now() + Duration::from_secs(1));
    tour.expect(&["2 of 4", "; next", "The program has ended. Press q to go back to the list of lessons."]);
    tour.press(NEXT);
    assert!(tour.procs.quit());
}

/// The session draws in the rows the hint leaves, as it does on a screen that
/// much lower, and the hint in its own.
#[test]
fn a_hint_covers_nothing() {
    let mut tour = Played::new();
    tour.acts();
    for (w, h) in [(80, 24), (120, 44)] {
        let with = tour.screen(w, h);
        let hint = tour.procs.tour.take();
        let without = tour.screen(w, h - 3);
        tour.procs.tour = hint;
        assert_eq!(with[..h as usize - 3], without[..]);
        assert!(with[h as usize - 3].contains("A tour to try · 1 of 4"));
    }
}

/// No size of the terminal is too small to draw a hint on. One too narrow for
/// its two lines gives it more, to be read whole.
#[test]
fn a_hint_is_drawn_at_every_size() {
    let mut tour = Played::new();
    tour.acts();
    for (w, h) in [(1, 1), (2, 4), (3, 9), (80, 11), (500, 200)] {
        tour.screen(w, h);
    }
    tour.press('3');
    let narrow = tour.screen(16, 24).join("\n");
    for line in ["Now the", "program does", "something."] {
        assert!(narrow.contains(line), "no {line:?} in:\n{narrow}");
    }
}

/// The tour's own keys do nothing else, on any tab and in the views that have
/// keys of their own.
#[test]
fn the_tours_keys_are_free() {
    let mut tour = Played::new();
    tour.acts();
    tour.procs.tour = None;
    let mut unanswered = |open: &str, what: &str| {
        open.chars().for_each(|c| tour.press(c));
        for c in [NEXT, BACK] {
            tour.press(c);
            let said = tour.procs.shown().status().unwrap_or_default().to_string();
            let free = said.starts_with(&format!("{c} does nothing here. Press ")) || said.starts_with("timeline (");
            assert!(free, "{c} on {what}: {said}");
        }
    };
    for (i, tab) in Tab::ALL.iter().enumerate() {
        unanswered(&(i + 1).to_string(), &format!("{tab:?}"));
    }
    unanswered("1x", "the hex view");
    unanswered("1e", "the whole inspector");
    unanswered("1t", "the timeline");
}

/// The help has them, and Enter there presses the first.
#[test]
fn the_help_presses_the_tours_key() {
    let mut tour = Played::new();
    tour.acts();
    tour.press('3');
    tour.press(BACK);
    tour.expect(&["1 of 4"]);
    "?/tutorial".chars().for_each(|c| tour.press(c));
    for _ in 0..2 {
        tour.procs.handle_key(KeyEvent::from(KeyCode::Enter));
    }
    tour.expect(&["2 of 4"]);
    assert_eq!(tour.procs.shown().tab, Tab::Sites);
}

/// What stands between backticks is a key by its name, or a text to type.
#[test]
fn keys_are_read_from_a_hint() {
    let hint = "Type `=` `16` `Enter`, then `space`.";
    assert_eq!(keys(hint).collect::<Vec<_>>(), ["=", "16", "Enter", "space"]);
    let codes = |name| presses(name).iter().map(|k| k.code).collect::<Vec<_>>();
    assert_eq!(codes("16"), [KeyCode::Char('1'), KeyCode::Char('6')]);
    assert_eq!(codes("Enter"), [KeyCode::Enter]);
    assert_eq!(codes("space"), [KeyCode::Char(' ')]);
    assert_eq!(codes("↓"), [KeyCode::Down]);
}

/// A click leads through a tour as the keys do: on a key that its hint names, on
/// the tour's own, and on what the hint speaks of, wherever that is on the
/// screen.
#[test]
fn clicks_lead_through_a_tour() {
    for size in [(80, 24), (120, 44), (250, 70)] {
        let mut tour = Played::new();
        tour.acts();
        let mut now = Instant::now();
        // On the last row that has the text: a hint is under all else.
        let mut click = |tour: &mut Played, text: &str| {
            let rows = tour.screen(size.0, size.1);
            let y = rows.iter().rposition(|row| row.contains(text)).unwrap_or_else(|| panic!("{text}: {rows:#?}"));
            let column = rows[y][..rows[y].find(text).unwrap()].chars().count() as u16;
            let kind = MouseEventKind::Down(MouseButton::Left);
            now += Duration::from_secs(1);
            let press = MouseEvent { kind, column, row: y as u16, modifiers: KeyModifiers::NONE };
            assert!(tour.procs.handle_mouse_at(press, now), "{text} at {size:?}");
        };
        click(&mut tour, "3 Sites");
        tour.expect(&["2 of 4", "Now the program does something."]);
        click(&mut tour, "next");
        assert_eq!(tour.asked.get(), 1, "at {size:?}");
        tour.expect(&["wait…"]);
        tour.acts();
        tour.expect(&["3 of 4"]);
        for _ in 0..4 {
            click(&mut tour, "s until");
        }
        tour.expect(&["4 of 4", "That was all."]);
        click(&mut tour, ": back");
        tour.expect(&["3 of 4"]);
        click(&mut tour, "; next");
        tour.expect(&["4 of 4"]);
        assert!(!tour.procs.quit());
        click(&mut tour, "q to finish");
        assert!(tour.procs.quit(), "at {size:?}");
    }
}

/// A hint that has something looked for can be clicked through, the text to type
/// too. While there is nothing to type it into, a click on it presses none of its
/// letters, and no other key is typed into the prompt.
#[test]
fn a_text_that_a_hint_names_is_typed_by_a_click() {
    static LOOKS: Scenario = Scenario {
        name: "look",
        title: "Looking for a name",
        follows_forks: false,
        steps: &[
            Step {
                hint: "Press `/`, type `log_in` and press `Enter`. Then press `x` to see it.",
                view: View::Any,
                ends: Ends::Read,
            },
            Step { hint: "Press `q` to finish.", view: View::Any, ends: Ends::Done(|app| app.quit) },
        ],
    };
    let mut tour = Played::of(&LOOKS);
    tour.acts();
    let mut now = Instant::now();
    let mut click = |tour: &mut Played, text: &str, later: u64| {
        let rows = tour.screen(80, 24);
        let y = (21..24).find(|&y| rows[y].contains(text)).unwrap_or_else(|| panic!("{text}: {rows:#?}"));
        let column = rows[y][..rows[y].find(text).unwrap()].chars().count() as u16;
        let kind = MouseEventKind::Down(MouseButton::Left);
        now += Duration::from_millis(later);
        let press = MouseEvent { kind, column, row: y as u16, modifiers: KeyModifiers::NONE };
        let acted = tour.procs.handle_mouse_at(press, now);
        (acted, tour.procs.shown().prompt.as_ref().map(|p| p.input.clone()))
    };
    let typed = |text: &str| Some(text.to_string());
    assert_eq!(click(&mut tour, "log_in", 1000), (false, None));
    assert_eq!(tour.procs.shown().grid.cursor, Played::of(&LOOKS).procs.shown().grid.cursor);
    assert_eq!(click(&mut tour, "/, type", 1000), (true, typed("")));
    assert_eq!(click(&mut tour, "x to see", 1000), (false, typed("")));
    assert_eq!(click(&mut tour, "log_in", 1000), (true, typed("log_in")));
    assert_eq!(click(&mut tour, "log_in", 100), (false, typed("log_in")), "once, if clicked twice");
    assert_eq!(click(&mut tour, "Enter", 1000), (true, None));
    assert!(
        tour.procs.shown().status().is_some_and(|said| said.contains("log_in")),
        "{:?}",
        tour.procs.shown().status()
    );
    // Nothing is typed into the question of `y`: a letter would answer it, and
    // those after it would be keys again.
    tour.tells(mapping());
    tour.tells(Body::HeapTraced { from_start: true });
    tour.tells(Body::Alloc { addr: 0x10000, size: 48, stack: 0 });
    tour.screen(80, 24);
    tour.press('y');
    assert!(tour.procs.shown().prompt.is_some());
    assert_eq!(click(&mut tour, "log_in", 1000), (false, typed("")));
}

/// The rows of the hint are not the session's: a click there, beside the keys it
/// names, does nothing, and the wheel scrolls nothing. Above them it does.
#[test]
fn the_hints_rows_take_nothing_for_the_session() {
    let mut tour = Played::new();
    tour.acts();
    tour.press('?');
    let mouse = |tour: &mut Played, kind, row| {
        tour.screen(80, 24);
        tour.procs.handle_mouse(MouseEvent { kind, column: 40, row, modifiers: KeyModifiers::NONE })
    };
    let help = tour.screen(80, 24);
    for row in 21..24 {
        assert!(!mouse(&mut tour, MouseEventKind::ScrollDown, row), "row {row}");
        assert!(!mouse(&mut tour, MouseEventKind::Down(MouseButton::Left), row), "row {row}");
    }
    assert_eq!(tour.screen(80, 24), help);
    assert!(mouse(&mut tour, MouseEventKind::ScrollDown, 10));
    assert_ne!(tour.screen(80, 24), help);
}

/// `y` under a tour copies what the session shows, by the keys and by clicks on
/// the line that asks, which is the session's last. The hint stays.
#[test]
fn y_copies_from_the_session_above_the_hint() {
    let mut tour = Played::of(&ON_THE_MAP);
    tour.tells(mapping());
    tour.tells(Body::HeapTraced { from_start: true });
    tour.tells(Body::Alloc { addr: 0x10000, size: 48, stack: 0 });
    tour.acts();
    tour.screen(80, 24);
    tour.press('y');
    let asks = tour.screen(80, 24)[20].clone();
    assert!(asks.starts_with(" copy  a address  b block"), "{asks:?}");
    tour.expect(&["1 of 4", "Look at the map."]);
    tour.press('b');
    let block = tour.procs.shown().take_copied().unwrap();
    assert!(block.starts_with("0x10000, 48 bytes"), "{block}");
    tour.press('y');
    tour.screen(80, 24);
    let kind = MouseEventKind::Down(MouseButton::Left);
    let press =
        MouseEvent { kind, column: asks.find("address").unwrap() as u16, row: 20, modifiers: KeyModifiers::NONE };
    assert!(tour.procs.handle_mouse(press));
    assert_eq!(tour.procs.shown().take_copied().as_deref(), Some("0x10000"));
    tour.expect(&["1 of 4", "Look at the map.", "; next"]);
}
