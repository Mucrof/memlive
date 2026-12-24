//! `Esc` leads back to where a key was pressed: the whole screen is the same
//! again, one press a step. What is open ends first.

mod common;

use std::sync::Arc;

use mlv_core::{Body, Event, Message, Source};
use mlv_tui::app::Tab;
use mlv_tui::{App, Processes, TargetSummary};
use ratatui::Terminal;
use ratatui::backend::TestBackend;

use common::{HEAP, LIB, S, Scans, Session, click, codes, draw, events, hints, press_at};

/// Each key that goes to something, pressed at each place, leads to `tab`; `Esc`
/// brings back the screen as it was, and one more changes nothing.
#[test]
fn esc_goes_back_to_where_a_key_was_pressed() {
    let on_the_map = "1++jjll";
    let cases = [
        (on_the_map, "R", Tab::Events),
        (on_the_map, "p", Tab::Events),
        (on_the_map, "B", Tab::Events),
        (on_the_map, "E", Tab::Map),
        (on_the_map, "?", Tab::Help),
        (on_the_map, "⇤", Tab::Help),
        (on_the_map, "g7f0010001000⏎", Tab::Map),
        (on_the_map, "glibfoo⏎", Tab::Map),
        (on_the_map, "/request⏎", Tab::Map),
        (on_the_map, "/request⏎nnN", Tab::Map),
        // The screen after a zoom and a selection, with the whole inspector, and
        // with the bytes.
        ("1gheap⏎1++lvll", "p", Tab::Events),
        ("1gheap⏎1++e", "?", Tab::Help),
        ("1gheap⏎1xjj", "p", Tab::Events),
        ("1t", "?", Tab::Help),
        ("2jj", "⏎", Tab::Map),
        ("2jj", "p", Tab::Events),
        ("3j", "⏎", Tab::Map),
        ("3jl", "?", Tab::Help),
        ("4j", "⏎", Tab::Map),
        ("4j", "B", Tab::Events),
        ("5jj", "R", Tab::Events),
        ("5falloc⏎", "R", Tab::Events),
        ("6j", "⏎", Tab::Map),
        ("6j", "R", Tab::Events),
        ("6", "p", Tab::Events),
        ("6", "E", Tab::Map),
    ];
    for (place, keys, to) in cases {
        let mut s = Session::new();
        let before = s.shows(place);
        let there = s.shows(keys);
        assert_eq!(s.app.tab, to, "{keys} after {place}:\n{there}");
        assert_ne!(there, before, "{keys} after {place}");
        assert_eq!(s.shows("⎋"), before, "Esc after {keys} after {place}, where this was shown:\n{there}");
        if !["v", "e", "x", "t", "falloc"].iter().any(|open| place.contains(open)) {
            assert_eq!(s.shows("⎋"), before, "another Esc after {keys} after {place}");
        }
        assert!(!s.app.quit);
    }
}

/// From one place to the next, `Esc` goes the whole way back, a step a press.
#[test]
fn esc_takes_back_one_step_at_a_press() {
    let mut s = Session::new();
    let ways = [
        // What keeps the memory, the variable on the map, who points there, the
        // second pointer's place, its history, and Help over all that.
        &["1++jj", "R", "⏎", "p", "j", "⏎", "B", "?"][..],
        // The thread that has a pointer, and from there its stack.
        &["2j", "R", "jj", "⏎", "⏎", "g555555570000⏎", "?"],
        // From one list to another, and from the pointers to a pointer to those to it.
        &["3", "⏎", "p", "jj", "p", "j", "p"],
        // A list pressed again is made anew, and no step.
        &["4", "R", "⏎", "p"],
    ];
    for way in ways {
        let mut left = Vec::new();
        for keys in way {
            let screen = s.shows(keys);
            // Moving in a list is no step.
            if keys.chars().all(|key| key == 'j') {
                left.pop();
            }
            left.push(screen);
        }
        for (screen, keys) in left.iter().rev().skip(1).zip(way.iter().rev()) {
            assert_eq!(&s.shows("⎋"), screen, "back over {keys} in {way:?}");
        }
        assert_eq!(s.shows("⎋"), left[0], "{way:?}");
    }
    // `R` in its own list makes no step.
    let before = s.shows("1");
    s.shows("RRR");
    assert_eq!(s.shows("⎋"), before);
}

/// Of many steps the last ones are kept.
#[test]
fn the_oldest_steps_are_forgotten() {
    let mut s = Session::new();
    s.press("++");
    let places: Vec<u64> = (0..20).map(|i| HEAP + 0x1000 * i).collect();
    for at in &places {
        s.press(&format!("g{at:x}⏎"));
    }
    let mut back = Vec::new();
    for _ in 0..30 {
        s.press("⎋");
        back.push(s.app.grid.aim);
    }
    let expected: Vec<Option<u64>> = places[3..19].iter().rev().map(|at| Some(*at)).collect();
    assert_eq!(&back[..16], &expected);
    assert!(back[16..].iter().all(|at| *at == Some(places[3])), "{back:x?}");
}

/// The keys of a tab start afresh, from another one: only Help keeps the way back.
#[test]
fn the_keys_of_a_tab_start_afresh() {
    for keys in ["2", "⇥"] {
        let mut s = Session::new();
        s.shows("g7f0010001000⏎");
        let there = s.shows(keys);
        assert!(!hints(&there).contains("Esc"), "{there}");
        assert_eq!(s.shows("⎋"), there, "{keys}");
    }
    // A click on a title is its key.
    let mut s = Session::new();
    s.shows("g7f0010001000⏎");
    click(&mut s.app, "2 Mappings");
    let there = s.screen();
    assert_eq!((s.app.tab, s.shows("⎋")), (Tab::Mappings, there));
    // The list of a scan is then closed first, and nothing leads further.
    s.shows("1R1");
    assert!(s.shows("5").contains("what keeps the memory"));
    assert!(!s.shows("⎋").contains("what keeps the memory"));
    assert_eq!(s.app.tab, Tab::Events);
    let events = s.screen();
    assert_eq!(s.shows("⎋"), events);
    // The key of the tab shown changes nothing, and so not the way back.
    let mut s = Session::new();
    let before = s.shows("2jj");
    s.shows("⏎1");
    assert_eq!(s.shows("⎋"), before);
    // Help keeps it, whichever key opened it.
    let number = Tab::ALL.len().to_string();
    for help in ["?", &number] {
        let mut s = Session::new();
        let start = s.shows("2jj");
        let results = s.shows("R");
        s.shows(help);
        assert_eq!(s.app.tab, Tab::Help, "{help}");
        assert_eq!(s.shows("⎋"), results, "{help}");
        assert_eq!(s.shows("⎋"), start, "{help}");
    }
    // Tab after Tab, one starts afresh on the way there.
    let mut s = Session::new();
    s.shows("2jjR");
    while s.app.tab != Tab::Help {
        s.shows("⇥");
    }
    for _ in 0..2 {
        s.shows("⎋");
        assert_eq!(s.app.tab, Tab::ALL[Tab::ALL.len() - 2]);
    }
}

/// `Esc` ends what is open, the one on top first, and only then goes back.
#[test]
fn what_is_open_ends_first() {
    let mut s = Session::new();
    let start = s.shows("++jj");
    s.shows("g555555570000⏎");
    // A selection, the bytes, the whole inspector, and a question.
    s.shows("vllxe");
    s.press("g");
    assert!(s.app.prompt.is_some());
    s.press("⎋");
    assert!(s.app.prompt.is_none() && s.app.inspector.open);
    // The full-screen timeline over all of them.
    s.shows("t");
    let mut ends = Vec::new();
    for _ in 0..4 {
        s.press("⎋");
        let app = &s.app;
        ends.push((app.time_view.is_none(), !app.inspector.open, app.hex.is_none(), app.selection.is_none()));
    }
    let (yes, no) = (true, false);
    assert_eq!(ends, [(yes, no, no, no), (yes, yes, no, no), (yes, yes, yes, no), (yes, yes, yes, yes)]);
    s.app.clear_status();
    assert_eq!(s.app.grid.cursor, Some(HEAP + 0x200), "where the selection ended");
    assert_eq!(s.shows("⎋"), start);

    // A selection that was ended stays so on the way back, one that was not is
    // there again.
    s.shows("vllg555555580000⏎⎋");
    assert!(s.app.selection.is_none());
    s.shows("⎋");
    assert!(s.app.selection.is_none());
    s.shows("vllp⏎⎋⎋");
    assert!(s.app.selection.is_some());

    // A filter set in a history ends first; one from before belongs to the events.
    let mut s = Session::new();
    s.shows("5fvm⏎1gheap⏎1++B");
    assert_eq!(s.app.events.filter.text, "vm");
    s.shows("f alloc⏎⎋");
    assert!(s.app.biography.is_some() && s.app.events.filter.is_empty());
    s.shows("⎋");
    assert_eq!((s.app.tab, s.app.events.filter.text.as_str()), (Tab::Map, "vm"));
}

/// A message on the last line costs no press of its own.
#[test]
fn a_message_takes_no_press() {
    let mut s = Session::new();
    let start = s.shows("3j");
    s.press("⏎c");
    assert!(s.app.status().is_some());
    s.press("⎋");
    assert_eq!((s.app.tab, s.app.status()), (Tab::Sites, None));
    assert_eq!(s.screen(), start);
    // With nothing to go back to, that is all it does.
    s.press("w");
    assert!(s.app.status().is_some());
    s.press("⎋");
    assert_eq!(s.app.status(), None);
    assert_eq!(s.screen(), start);
}

/// What a key brought along goes back with it, unless the user chose otherwise
/// since.
#[test]
fn what_came_along_goes_back_too() {
    let mut s = Session::new();
    let colors = s.app.color_mode;
    s.press("3⏎");
    assert!(s.app.solo.is_some() && s.app.color_mode != colors);
    let said = s.app.status().unwrap();
    assert!(said.starts_with("solo: ") && said.ends_with(" (s: end, Esc: back to the sites)"), "{said}");
    s.shows("⎋");
    assert!(s.app.solo.is_none() && s.app.color_mode == colors);
    s.shows("⏎c");
    let chosen = s.app.color_mode;
    s.shows("s⎋");
    assert!(s.app.solo.is_none() && s.app.color_mode == chosen);
}

/// In the hex view Backspace goes back. The view itself closes first, and all the
/// jumps in it are one step; one that came with a finding closes with it.
#[test]
fn a_visit_to_the_hex_view_is_one_step() {
    let mut s = Session::new();
    s.shows("gheap⏎1xlljfg555555572000⏎f");
    assert_eq!(s.app.hex.as_ref().unwrap().cursor, 0x5555_5557_3000);
    s.shows("⎋");
    assert!(s.app.hex.is_none());
    assert_eq!(s.app.cursor_cell().map(|(start, _)| start), Some(0x5555_5557_3000));
    s.shows("⎋");
    assert_eq!(s.app.grid.aim, Some(HEAP + 0x12), "where the first of them was pressed");
    // Without a jump, the map only follows the cursor of the view.
    let mut s = Session::new();
    let there = s.shows("gheap⏎21xjj⎋");
    assert!(!hints(&there).contains("Esc"), "{there}");
    assert_eq!(s.app.grid.aim, Some(HEAP + 0x20));

    let results = s.shows("p");
    s.shows("⏎");
    assert!(s.app.hex.is_some());
    s.press("llf");
    assert!(s.app.status().unwrap().contains("(Backspace: go back)"));
    s.app.clear_status();
    let bytes = s.screen();
    assert!(hints(&bytes).contains(" x close  Esc back to the results "), "{bytes}");
    assert_eq!(s.shows("⎋"), results);
    // `x` shows the place on the map; opened again, the view is the user's own.
    s.shows("⏎x");
    assert_eq!((s.app.tab, s.app.hex.is_none()), (Tab::Map, true));
    s.shows("x⎋");
    assert_eq!((s.app.tab, s.app.hex.is_none()), (Tab::Map, true));
    assert_eq!(s.shows("⎋"), results);
}

/// Enter in a history goes to a moment, and `Esc` back from there, too. If the
/// user has gone to another one since, the time stays.
#[test]
fn the_moment_of_an_event_goes_back_too() {
    let mut s = Session::new();
    s.shows("gheap⏎1");
    let start = s.shows("+");
    let history = s.shows("B");
    s.press("⏎");
    assert!(s.app.status().unwrap().ends_with(" (Esc: back to the history)"), "{:?}", s.app.status());
    assert!(!s.app.following());
    assert_eq!(s.shows("⎋"), history);
    assert!(s.app.following());
    s.shows("⏎>");
    let moment = s.app.playhead();
    s.shows("⎋");
    assert_eq!((s.app.tab, s.app.playhead()), (Tab::Events, moment));
    s.press("⎋");
    let said = "when you were here, the map was live. Now it shows the moment +";
    assert!(s.app.status().is_some_and(|text| text.starts_with(said)), "{:?}", s.app.status());
    s.press("$");
    assert_eq!(s.shows(""), start);
}

/// A place that is not as it was says so.
#[test]
fn a_place_that_is_gone_says_so() {
    let unmap = |ts: u64, start, len| vec![Event::new(ts, Source::ProcPoll, Body::unmap(start, len))];
    let mut s = Session::new();
    s.shows("2jjj");
    let row = s.app.mappings.selected;
    s.shows("⏎");
    s.happens(unmap(13 * S, LIB, 0x20_0000));
    s.press("⎋");
    assert_eq!((s.app.tab, s.app.mappings.selected), (Tab::Mappings, row));
    assert_eq!(s.app.status(), Some("what was selected is gone by now. Select another row"));

    let mut s = Session::new();
    s.shows("glibfoo⏎1gheap⏎");
    s.happens(unmap(13 * S, LIB, 0x20_0000));
    s.press("⎋");
    assert_eq!((s.app.grid.aim, s.app.status()), (Some(LIB), Some("nothing is mapped here any more")));
    s.app.clear_status();
    assert!(!hints(&s.screen()).is_empty());

    // The bytes of a program that is shown as it was are not known.
    let mut s = Session::new();
    s.shows("gheap⏎1xp");
    s.shows("<⎋");
    assert!(s.app.hex.is_none());
    assert_eq!(s.app.grid.aim, Some(HEAP));
}

/// The last line says where `Esc` leads, and nothing of it where it leads nowhere.
#[test]
fn the_last_line_says_where_esc_leads() {
    for (keys, says) in [
        ("", None),
        ("jj", None),
        ("+", None),
        ("]]", None),
        ("R", Some("Esc back to the map")),
        ("R⏎", Some("Esc back to the results")),
        ("B⏎", Some("Esc back to the history")),
        ("gheap⏎", Some("Esc back to where you were")),
        ("gheap⏎1xp", Some("Esc back to the hex view")),
        ("2⏎", Some("Esc back to the mappings")),
        ("3⏎", Some("Esc back to the sites")),
        ("4⏎", Some("Esc back to the threads")),
        ("5R", Some("Esc back to the events")),
        ("5falloc⏎", Some("Esc clear the filter")),
        ("6⏎", Some("Esc back to the Heap tab")),
        ("?R", Some("Esc back to Help")),
        ("vl", Some("Esc end the selection")),
        ("Rj⏎", Some("Esc back to the list")),
        ("?", Some("? Esc back")),
    ] {
        let mut s = Session::new();
        s.shows(keys);
        for (width, height) in [(80, 24), (120, 40)] {
            let screen = draw(&mut s.app, width, height);
            let hints = hints(&screen);
            assert!(hints.contains("? "), "{keys} at {width}: {hints}");
            match says {
                Some(says) => assert!(hints.contains(says), "{keys} at {width}: {hints}"),
                None => assert!(!hints.contains("Esc"), "{keys} at {width}: {hints}"),
            }
        }
    }
}

/// A click that goes to something is a step as well.
#[test]
fn a_click_on_the_minimap_is_a_step() {
    let mut s = Session::new();
    s.press("M++jj");
    s.app.clear_status();
    // It takes a tall screen.
    let before = draw(&mut s.app, 140, 60);
    let (y, row) = before.lines().enumerate().find(|(_, row)| row.contains("minimap")).expect("the minimap is shown");
    let x = row[..row.find("minimap").unwrap()].chars().count();
    let from = s.app.grid.cursor;
    assert!(press_at(&mut s.app, (x as u16, y as u16 + 1)));
    assert_ne!(s.app.grid.cursor, from);
    s.press("⎋");
    assert_eq!(draw(&mut s.app, 140, 60), before);
}

/// `P` goes to another process, and `Esc` back to the one before and its place:
/// from there on, the way back is as it was. One that is gone says so.
#[test]
fn esc_goes_back_to_the_process_before() {
    let named = |pid, name: &str| TargetSummary { pid, name: name.into(), ..TargetSummary::default() };
    let app = |pid, name| {
        let mut app = App::new(named(pid, name)).with_pointer_scanner(Arc::new(Scans));
        app.ingest(Message::Events(events()));
        app.clear_status();
        app
    };
    let all = [app(100, "server"), app(101, "worker"), app(102, "logger")];
    let mut procs = Processes::new(all.into_iter().map(|app| (app, std::sync::mpsc::channel().1)).collect());
    let press = |procs: &mut Processes, keys: &str| {
        for key in codes(keys) {
            procs.handle_key(key);
            let mut term = Terminal::new(TestBackend::new(120, 40)).unwrap();
            term.draw(|f| procs.draw(f)).unwrap();
        }
        let app = procs.shown();
        (app.target.pid, app.tab, app.grid.aim)
    };
    assert_eq!(press(&mut procs, "gheap⏎"), (100, Tab::Map, Some(HEAP)));
    assert_eq!(press(&mut procs, "p").1, Tab::Events);
    assert_eq!(press(&mut procs, "P").0, 101);
    assert_eq!(press(&mut procs, "P").0, 102);
    assert_eq!(press(&mut procs, "glibfoo⏎"), (102, Tab::Map, Some(LIB)));
    assert_eq!(press(&mut procs, "⎋").0, 102);
    assert_eq!(press(&mut procs, "⎋").0, 101);
    assert_eq!(procs.shown().status(), Some("process 101 (worker), 2 of 3"));
    assert_eq!(press(&mut procs, "⎋"), (100, Tab::Events, Some(HEAP)));
    assert_eq!(press(&mut procs, "⎋"), (100, Tab::Map, Some(HEAP)));
    assert_ne!(press(&mut procs, "⎋").2, Some(HEAP));
    let last = press(&mut procs, "⎋");
    assert_eq!(press(&mut procs, "⎋"), last);
    // The one in the middle goes.
    press(&mut procs, "2PP");
    procs.list.remove(1);
    procs.active = 1;
    let there = press(&mut procs, "⎋");
    assert_eq!(there.0, 102);
    let said = "you cannot go back to process 101: it has ended, and memlive needed its place for another one";
    assert_eq!(procs.shown().status(), Some(said));
    assert_eq!(press(&mut procs, "⎋"), (100, Tab::Mappings, last.2));
}

/// The map has two forms: with all of the memory, or with what is in RAM alone. The
/// one that was shown belongs to the place.
#[test]
fn esc_leads_back_to_the_map_of_what_is_in_ram() {
    let mut s = Session::new();
    let there = s.shows("1Ull");
    s.shows("gheap⏎U");
    s.press("⎋");
    assert_eq!(s.screen(), there);
    // `U` itself is no step. A second one takes it back.
    let whole = s.shows("U");
    s.press("⎋");
    assert_eq!(s.screen(), whole);
    assert_eq!(s.shows("U"), there);
}
