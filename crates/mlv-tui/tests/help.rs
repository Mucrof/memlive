//! The Help tab: `?` opens it at the part for the view shown, a search finds a line
//! by other words too, and Enter does what a line says. Every key stands in it.

mod common;

use std::collections::BTreeSet;
use std::sync::mpsc::channel;
use std::time::Instant;

use mlv_core::{Collector, Event, Message, Source};
use mlv_tui::app::Tab;
use mlv_tui::{App, Processes, TargetSummary};
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseEvent, MouseEventKind};

use common::{ARENA, S, Screen, Session, click, codes, draw, events, hints, map, press_at};

/// Each view with keys of its own: the title of its part of the help, and what to
/// press to get there, to one row and to another, so that every key that moves
/// something does so from one of them.
const VIEWS: [(&str, &[&str]); 14] = [
    ("Map", &["1gheap⏎1+++JJ"]),
    ("Map", &[INSPECTOR]),
    ("Hex view", &["1gheap⏎1xfjjl"]),
    ("Full-screen timeline", &["1thhh"]),
    ("RAM of the computer", &["1rjjlll", "1r"]),
    ("Mappings tab", &["2jj"]),
    ("Sites tab", &["3", "3lj"]),
    ("Threads tab", &["4", "4j"]),
    ("Events tab", &["5", "5kkk"]),
    ("Results of a scan", &["1R", "1Rj"]),
    ("Results of a scan", &["1gheap⏎1++p", "1gheap⏎1++pjj"]),
    ("History of a piece of memory", &["1gheap⏎1B", "1gheap⏎1Bkk"]),
    ("Heap tab", &["6", "6j"]),
    ("Help", &["1⇤", "1?", "1?jjj"]),
];

/// The whole inspector, which has a line of its own under the title for the map.
const INSPECTOR: &str = "1gheap⏎1+ejj";

/// The keys that a session leaves to what holds the sessions.
const NOT_A_SESSIONS: [char; 4] = ['S', 'P', ';', ':'];

/// What the program looks like after `keys`, without a message.
fn at(keys: &str) -> Session {
    let mut s = Session::new();
    s.shows(keys);
    s
}

/// A line of the help on the screen: the row where it begins, its title, what
/// stands in its first column, and all its text.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Line {
    y: u16,
    title: String,
    name: String,
    text: String,
    selected: bool,
}

/// The first row of the tab, below its border.
const TOP: u16 = 4;

/// The rows of the tab, without its border.
fn rows(screen: &str) -> Vec<String> {
    let inside = screen.lines().skip_while(|row| !row.starts_with('┌')).skip(1).take_while(|row| !row.starts_with('└'));
    inside.map(|row| row.trim_matches('│').trim_end().to_string()).collect()
}

/// The lines of the help on the screen, which an empty row separates.
fn lines(screen: &str) -> Vec<Line> {
    let (mut lines, mut title, mut goes_on) = (Vec::<Line>::new(), String::new(), false);
    for (y, row) in (TOP..).zip(rows(screen)) {
        let (name, text) = match row.char_indices().nth(23) {
            Some((at, _)) => row.split_at(at),
            None => (&row[..], ""),
        };
        let is_title = !row.starts_with([' ', '▌']);
        match (row.is_empty(), goes_on) {
            (true, _) => {}
            (_, true) if is_title => title.push_str(&format!(" {row}")),
            (_, true) => {
                let last = lines.last_mut().expect("a line");
                last.text.push_str(&format!(" {}", row.trim_start_matches([' ', '▌'])));
            }
            _ if is_title => title = row.clone(),
            _ => {
                let selected = row.starts_with('▌');
                let name = name.trim_matches([' ', '▌']).to_string();
                lines.push(Line { y, title: title.clone(), name, text: text.trim().into(), selected });
            }
        }
        goes_on = !row.is_empty();
    }
    lines
}

/// The whole help, on a screen that has room for it.
fn whole(s: &mut Session) -> Screen {
    let size = std::mem::replace(&mut s.size, (120, 700));
    let screen = s.screen();
    s.size = size;
    assert_eq!(rows(&screen).last().unwrap(), "", "there is more of it");
    screen
}

fn names(lines: &[Line]) -> Vec<&str> {
    lines.iter().map(|line| line.name.as_str()).collect()
}

/// The keys that a terminal sends, without Ctrl and Alt.
fn every_key() -> impl Iterator<Item = KeyEvent> {
    use KeyCode::*;
    let others = [Left, Right, Up, Down, PageUp, PageDown, Home, End, Enter, Backspace, Tab, BackTab];
    (' '..='~').map(Char).chain(others).map(KeyEvent::from)
}

/// Whether `key` does something after `keys`, or says why it cannot.
fn does_something(keys: &str, key: KeyEvent) -> bool {
    match key.code {
        KeyCode::Char(c) if NOT_A_SESSIONS.contains(&c) => return true,
        // It changes how the sites of every session are told apart.
        KeyCode::Char('L') if keys.starts_with('3') => return true,
        _ => {}
    }
    let mut s = Session::new();
    // So low that all lists scroll.
    s.size = (100, 20);
    let before = s.shows(keys);
    s.app.handle_key(key);
    let said = s.app.status().unwrap_or_default();
    let others = ["timeline (h l: move", "the RAM of the computer (hjkl: move"];
    if said.contains(" does nothing here. Press ") || others.iter().any(|names| said.starts_with(names)) {
        return false;
    }
    matches!(key.code, KeyCode::Char(_)) || s.screen() != before
}

/// In each view, the help has the keys that do something, and no others.
#[test]
fn every_key_stands_in_the_help() {
    std::thread::scope(|scope| {
        for (view, places) in VIEWS {
            scope.spawn(move || {
                let told = at(places[0]).app.keys_in_help();
                for key in every_key() {
                    let does = places.iter().any(|keys| does_something(keys, key));
                    assert_eq!(told.contains(&key), does, "{view}, after {places:?}: {key:?}");
                }
                // The map and the bytes have larger steps with Shift.
                for code in [KeyCode::Left, KeyCode::Right, KeyCode::Up, KeyCode::Down] {
                    let key = KeyEvent::new(code, KeyModifiers::SHIFT);
                    assert!(!told.contains(&key) || does_something(places[0], key), "{view}: {key:?}");
                }
                let with_ctrl = told.iter().filter(|key| key.modifiers == KeyModifiers::CONTROL);
                let with_ctrl: BTreeSet<char> = with_ctrl.filter_map(|key| key.code.as_char()).collect();
                assert_eq!(with_ctrl, BTreeSet::from(['c', 'l', 'r', 's']), "{view}");
            });
        }
    });
    for c in 'a'..='z' {
        let mut s = at("1");
        s.app.handle_key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL));
        assert_eq!(s.app.prompt.is_some() || s.app.quit, "cs".contains(c), "Ctrl+{c}");
    }
}

/// `?` opens the help at the part for the view, with its first line selected, and
/// Home goes to the top. So does the last line say.
#[test]
fn the_help_opens_at_the_part_for_the_view() {
    for (width, height) in [(80, 24), (120, 40)] {
        for (view, places) in &VIEWS[..13] {
            let mut s = at(places[0]);
            s.app.set_status("a message about the view");
            s.press("?");
            assert_eq!(s.app.tab, Tab::Help);
            let screen = draw(&mut s.app, width, height);
            if places[0] == INSPECTOR {
                assert_eq!(lines(&screen).iter().find(|line| line.selected).unwrap().name, "e", "{screen}");
            } else {
                let title = rows(&screen).into_iter().find(|row| !row.is_empty()).unwrap();
                assert!(title.starts_with(view), "{places:?} at {width}:\n{screen}");
                assert!(lines(&screen)[0].selected, "{screen}");
                assert!(screen.contains(&format!(" help · {view}")), "{screen}");
            }
            let last = hints(&screen);
            assert!(
                last.contains(" Home top ") && last.contains(" / search ") && last.contains("? Esc back"),
                "{last}"
            );
            s.press("⇱");
            assert_eq!(rows(&draw(&mut s.app, width, height))[0], "This session");
        }
    }
    // A tab's own key shows it as it was left.
    let mut s = at("1⇤");
    assert_eq!(rows(&s.screen())[0], "This session");
    s.press("⇟jj");
    let there = s.screen();
    s.press("1⇤");
    assert_eq!(s.screen(), there);
}

/// One empty row follows every line, whole or found, and two are above a title.
/// Nothing is wider than the screen.
#[test]
fn an_empty_row_follows_every_line() {
    for search in ["", "/memory⏎"] {
        let mut s = at("1⇤");
        s.press(search);
        for width in [80, 120] {
            let screen = draw(&mut s.app, width, 1200);
            let rows = rows(&screen);
            let rows = &rows[..rows.iter().rposition(|row| !row.is_empty()).unwrap()];
            let is_title = |row: &str| !row.is_empty() && !row.starts_with([' ', '▌']);
            assert!(is_title(&rows[0]));
            for (i, row) in rows.iter().enumerate().skip(1).filter(|(_, row)| !row.is_empty()) {
                let empty = rows[..i].iter().rev().take_while(|row| row.is_empty()).count();
                // The first column of a line that goes on is empty.
                let begins = row.replace('▌', " ").chars().take(5).any(|c| c != ' ');
                match empty {
                    0 if is_title(row) => assert!(is_title(&rows[i - 1]), "above {row}"),
                    _ if is_title(row) => assert_eq!(empty, 2, "above {row}"),
                    _ if begins => assert!(empty <= 1, "above {row}"),
                    _ => assert_eq!(empty, 0, "above {row}"),
                }
            }
            let found = lines(&screen);
            assert!(found.len() > 10, "{screen}");
            assert_eq!(found.iter().filter(|line| line.selected).count(), 1);
        }
    }
    // Each key has a line of its own.
    let all = lines(&whole(&mut at("1⇤")));
    let names = names(&all);
    for name in ["o", "f", "b", "F", "D", "u", "#", "Backspace", "space", "Ctrl+S", "{  }", "drag"] {
        assert!(names.contains(&name), "{name}: {names:?}");
    }
    for name in ["data from ", "losses ", "messages ", "color ", "shade ", "bar "] {
        assert!(names.iter().any(|line| line.starts_with(name)), "{name}: {names:?}");
    }
}

/// The last text of a page is the first one of the next, and the other way round.
#[test]
fn a_page_keeps_a_row_of_the_one_before() {
    for (width, height) in [(80, 24), (120, 40), (80, 14)] {
        let mut s = at("1⇤");
        let text = |s: &mut Session| -> Vec<String> {
            rows(&draw(&mut s.app, width, height)).into_iter().map(|row| row.replace('▌', " ")).collect()
        };
        let first = |page: &[String]| page.iter().find(|row| !row.is_empty()).unwrap().clone();
        let last = |page: &[String]| page.iter().rfind(|row| !row.is_empty()).unwrap().clone();
        let top = text(&mut s);
        for (key, back) in [("⇟", false), ("⇞", true)] {
            let mut pages = vec![text(&mut s)];
            loop {
                s.press(key);
                let page = text(&mut s);
                if page == *pages.last().unwrap() {
                    break;
                }
                pages.push(page);
            }
            assert!(pages.len() > 10, "{key}: {}", pages.len());
            // The last turn goes only as far as there is more.
            for turn in pages.windows(2).take(pages.len() - 2) {
                let (above, below) = if back { (&turn[1], &turn[0]) } else { (&turn[0], &turn[1]) };
                assert_eq!(last(above), first(below), "{key}: {turn:#?}");
            }
        }
        assert_eq!(text(&mut s), top);
        // The arrows come through all of it as well, and what they select is on the
        // screen.
        let end = names(&lines(&whole(&mut s))).last().unwrap().to_string();
        let mut before = None;
        let seen = loop {
            let screen = draw(&mut s.app, width, height);
            let line = lines(&screen).into_iter().find(|line| line.selected).expect("a selected line");
            if before.as_ref() == Some(&screen) {
                break line.name;
            }
            before = Some(screen);
            s.press("j");
        };
        assert_eq!(seen, end);
    }
}

/// What fits stays on the screen while one types, under its title, also where the
/// help has another word for it.
#[test]
fn a_search_finds_a_line_by_other_words_too() {
    for (typed, expected) in [
        ("leak", &["R"][..]),
        ("copy", &["y"]),
        ("go back in time", &["space", ",  .", "<  >", "^  $"]),
        ("screenshot", &["S"]),
        ("undo", &["Backspace"]),
        ("exit", &["q, Ctrl+C"]),
        ("Ctrl+S", &["Ctrl+S"]),
        ("restart", &["Ctrl+R"]),
        ("B", &["B"]),
        ("stack allocated", &["i  I"]),
    ] {
        let all = lines(&whole(&mut at("1?")));
        let mut s = at("1?/");
        for c in typed.chars() {
            s.press(&c.to_string());
            let found = lines(&whole(&mut s));
            assert!(found[0].selected && found.len() < all.len(), "{typed}: {found:?}");
        }
        let screen = whole(&mut s);
        let found = lines(&screen);
        assert_eq!(names(&found)[0], expected[0], "{typed}: {screen}");
        assert!(expected.iter().all(|name| names(&found).contains(name)), "{typed}: {screen}");
        assert!(found.len() < all.len() / 3, "{typed}: {screen}");
        for line in &found {
            assert!(
                all.iter().any(|l| (&l.title, &l.name, &l.text) == (&line.title, &line.name, &line.text)),
                "{line:?}"
            );
        }
        let title = format!(" help · {} place", found.len());
        assert!(screen.contains(&title) && screen.contains(&format!(" for \"{typed}\" ")), "{screen}");
        assert!(hints(&screen).starts_with(&format!("search the help: {typed}█")), "{screen}");
    }
    // The words are marked, on the selected line as on the others.
    let mut s = at("1?/leak");
    let marked = s.screen().marked();
    assert!(marked.len() > 5 && marked.iter().all(|word| word == "leak"), "{marked:?}");
}

/// Enter ends the typing, `n` and `N` go on, `Esc` ends the search, with the line
/// that was found among the others, and then the help.
#[test]
fn a_search_ends_before_the_help_does() {
    let mut s = at("1gheap⏎1+");
    let map = s.screen();
    s.press("?jjj");
    let help = s.screen();
    let selected = |s: &mut Session| {
        let screen = s.screen();
        let lines = lines(&screen).into_iter().filter(|line| line.selected).map(|line| line.name).collect::<Vec<_>>();
        assert_eq!(lines.len(), 1, "{screen}");
        lines[0].clone()
    };
    // Left while it is typed, all is as before.
    s.press("/leak⎋");
    assert_eq!(s.screen(), help);
    // Nothing is typed.
    s.press("/⏎");
    assert_eq!(s.screen(), help);
    s.press("/leak⏎");
    let found = lines(&s.screen());
    assert!(found.len() > 2 && found[0].selected);
    assert!(hints(&s.screen()).contains(" Esc whole help "), "{}", s.screen());
    s.press("n");
    assert_eq!(selected(&mut s), found[1].name);
    s.press("Nnj");
    let there = lines(&s.screen()).into_iter().find(|line| line.selected).unwrap();
    assert_eq!(there.name, found[2].name);
    s.press("⎋");
    let around = lines(&s.screen());
    assert!(around.len() > 5 && around.iter().any(|line| line.selected && line.text == there.text), "{around:?}");
    assert_eq!(s.app.tab, Tab::Help);
    // `n` goes on in the whole help, and past its end from the top.
    let mut seen = BTreeSet::new();
    for _ in 0..found.len() {
        s.press("n");
        seen.insert(lines(&s.screen()).into_iter().find(|line| line.selected).unwrap().text);
    }
    assert_eq!(seen.len(), found.len());
    s.press("⎋");
    assert_eq!(s.screen(), map);

    // What is not there is said, and `Esc` leads back to where one was.
    s.press("?jjj");
    s.press("/nosuchword");
    let nothing = "Nothing in the help fits \"nosuchword\". Try another word, or press Esc to see the whole help.";
    assert!(s.screen().contains(nothing), "{}", s.screen());
    // Nor does Enter then do what is no longer on the screen.
    s.press("⏎⏎jk⏎⎋");
    assert_eq!(s.screen(), help);
    s.press("n");
    assert_eq!(s.app.status(), Some("nothing in the help fits \"nosuchword\""));
}

/// Enter on a line does what its key does where the help was opened, or says why it
/// does not. The way back is then the same too.
#[test]
fn enter_does_what_the_line_says() {
    std::thread::scope(|scope| {
        for (view, place) in [
            ("Map", "1gheap⏎1+++JJ"),
            ("Hex view", "1gheap⏎1xfjjl"),
            ("Full-screen timeline", "1thhh"),
            ("Results of a scan", "1gheap⏎1Rj"),
            ("Heap tab", "6"),
        ] {
            scope.spawn(move || {
                let all = lines(&{
                    let mut s = at(place);
                    s.press("?");
                    whole(&mut s)
                });
                // The help with the line before selected, if Enter did not leave it.
                let mut before: Option<Session> = None;
                let mut pressed = 0;
                for line in &all {
                    let name = line.name.split_whitespace().next().unwrap_or_default();
                    let name = name.strip_suffix(',').filter(|name| !name.is_empty()).unwrap_or(name);
                    let mut s = before.take().map_or_else(
                        || at(place),
                        |mut s| {
                            s.press("j");
                            s
                        },
                    );
                    if s.app.tab != Tab::Help {
                        s.press("?");
                        whole(&mut s);
                        press_at(&mut s.app, (5, line.y));
                        s.screen();
                        // The rest of it comes on the screen, for the next `j` to leave it.
                        s.press(if line == &all[0] { "" } else { "kj" });
                    }
                    let screen = s.screen();
                    let on = lines(&screen).into_iter().find(|line| line.selected).unwrap();
                    assert!(on.name == line.name && line.text.starts_with(&on.text), "{on:?} for {line:?}");
                    let says_so = hints(&screen).contains(" Enter do it ");
                    s.press("⏎");
                    if s.app.tab == Tab::Help && s.app.prompt.is_none() {
                        // Nothing at all happens only on a line without a key.
                        let own = line.title == "Help" && s.app.status().is_none();
                        assert_eq!(says_so, s.app.status().is_some() || own, "{view}: {line:?}");
                        s.app.clear_status();
                        // Some of its own keys select another line.
                        before = (line.title != "Help").then_some(s);
                        continue;
                    }
                    let key = match name {
                        "space" => KeyEvent::from(KeyCode::Char(' ')),
                        "Enter" => KeyEvent::from(KeyCode::Enter),
                        "Esc" => KeyEvent::from(KeyCode::Esc),
                        "Backspace" => KeyEvent::from(KeyCode::Backspace),
                        name if name.starts_with("Ctrl+") => {
                            let letter = name.chars().last().unwrap().to_ascii_lowercase();
                            KeyEvent::new(KeyCode::Char(letter), KeyModifiers::CONTROL)
                        }
                        name => KeyEvent::from(KeyCode::Char(name.chars().next().expect("a key"))),
                    };
                    let apart = NOT_A_SESSIONS.map(KeyCode::Char).contains(&key.code);
                    if apart || line.title == "Help" || line.title == "Sites tab" && name == "L" {
                        continue;
                    }
                    pressed += 1;
                    // Each screen is drawn right after its key: a message in the last row stays
                    // for some seconds only, and `at` takes longer on a slow computer.
                    let and_back = |s: &mut Session| {
                        let shown = s.screen();
                        s.press("⎋⎋");
                        [shown, s.screen()]
                    };
                    let by_enter = and_back(&mut s);
                    let mut other = at(place);
                    other.app.handle_key(key);
                    assert_eq!(by_enter, and_back(&mut other), "{view}: {line:?}");
                }
                assert!(pressed > 15, "{view}: {pressed}");
            });
        }
    });
}

/// The keys that no session knows are pressed too: those for the screen, for the
/// processes, and for the demo.
#[test]
fn enter_also_does_what_no_session_does() {
    let app = |pid| {
        let mut app = App::new(TargetSummary { pid, name: "shop".into(), ..TargetSummary::default() });
        app.ingest(Message::Events(events()));
        (app, channel().1)
    };
    let mut procs = Processes::new(vec![app(100), app(101)]);
    let mut press = |keys: &str| {
        codes(keys).for_each(|key| procs.handle_key(key));
        let app = procs.shown();
        (app.target.pid, app.tab, app.prompt.is_some(), app.status().unwrap_or_default().to_string())
    };
    // The screen is saved without the help.
    let (_, tab, asks, _) = press("2?/screenshot⏎⏎");
    assert_eq!((tab, asks), (Tab::Mappings, true));
    press("⎋");
    let (pid, tab, ..) = press("?/next process⏎⏎");
    assert_eq!((pid, tab), (101, Tab::Mappings));
    let (pid, tab, ..) = press("⎋");
    assert_eq!((pid, tab), (100, Tab::Mappings));
    let (_, tab, _, said) = press("?/tutorial⏎⏎");
    assert_eq!((tab, &said[..]), (Tab::Mappings, "; works only in the demo. To start it, run `memlive demo`"));
}

/// `⚠` leads to the messages, and counts them until they were on the screen. So does
/// Home meanwhile, also where they do not fit on the first page.
#[test]
fn the_badge_leads_to_the_messages() {
    let said = "something is not as it should be";
    for (height, key) in [(24, "click"), (24, "⇱"), (12, "⇱")] {
        let mut s = Session::new();
        s.happens(vec![Event::warning(13 * S, Collector::Setup, said)]);
        s.app.clear_status();
        let map = s.screen();
        assert!(map.contains("⚠ 1"), "{map}");
        // At the part for the map, they are not.
        s.press("?");
        let help = draw(&mut s.app, 80, height);
        assert!(help.contains("⚠ 1") && hints(&help).contains(" Home messages "), "{help}");
        if key == "click" {
            s.press("⎋");
            click(&mut s.app, "⚠ 1");
        } else {
            s.press(key);
        }
        let help = draw(&mut s.app, 80, height);
        let line = lines(&help).into_iter().find(|line| line.selected).unwrap();
        assert!(line.name.starts_with("messages") && line.text.ends_with(said), "{help}");
        assert!(!help.contains('⚠') && hints(&help).contains(" Home top "), "{help}");
        s.press("⇱");
        assert!(lines(&draw(&mut s.app, 80, height))[0].selected);
        s.press("⎋");
        assert!(!s.screen().contains('⚠'));
    }
}

/// An old kernel does not say what it skipped of memlive's eBPF programs. The losses
/// then say that they may not be all, if there are such programs.
#[test]
fn losses_that_the_kernel_does_not_tell_are_named_as_possible() {
    let said = "This kernel does not say when it skips one of memlive's eBPF programs.";
    let told = |s: &mut Session| whole(s).contains(said);
    for untold in [false, true] {
        let mut s = at("1?⇱");
        s.app.untold_skips = untold;
        assert!(!told(&mut s), "no such program runs");
        let change = map(13 * S, ARENA, 0x1_0000, "rw-p", "");
        s.happens(vec![Event { src: Source::Ebpf, ..change }]);
        assert_eq!(told(&mut s), untold);
    }
}

/// A click selects a line, and a second one does what it says. The wheel scrolls,
/// while one types too.
#[test]
fn the_mouse_scrolls_and_selects() {
    let mut s = at("1gheap⏎1+");
    let map = s.screen();
    s.press("?");
    let screen = s.screen();
    let place = (3, lines(&screen).iter().find(|line| line.name == "-").unwrap().y);
    press_at(&mut s.app, place);
    assert_eq!(lines(&s.screen()).iter().find(|line| line.selected).unwrap().name, "-");
    assert_eq!(s.screen().replace('▌', " "), screen.replace('▌', " "), "nothing moves");
    press_at(&mut s.app, place);
    let mut zoomed = at("1gheap⏎1+");
    zoomed.press("-");
    assert_eq!(s.screen(), zoomed.screen());

    let mut s = at("1gheap⏎1+");
    let text = |s: &mut Session| rows(&draw(&mut s.app, 80, 24).replace('▌', " "));
    let wheel = |s: &mut Session, kind, modifiers| {
        let turn = MouseEvent { kind, column: 30, row: 15, modifiers };
        s.app.handle_mouse_at(turn, Instant::now());
        text(s)
    };
    s.press("?");
    let before = text(&mut s);
    let after = wheel(&mut s, MouseEventKind::ScrollDown, KeyModifiers::NONE);
    assert_eq!(after[0], before[3]);
    assert_eq!(wheel(&mut s, MouseEventKind::ScrollUp, KeyModifiers::NONE)[0], before[0]);
    let after = wheel(&mut s, MouseEventKind::ScrollDown, KeyModifiers::ALT);
    assert_eq!(&after[0], before.iter().rfind(|row| !row.is_empty()).unwrap());
    // A turn among what was found goes on with that.
    s.press("/memory");
    let found = text(&mut s);
    let after = wheel(&mut s, MouseEventKind::ScrollDown, KeyModifiers::NONE);
    assert_eq!(after[0], found[3]);
    assert!(s.app.prompt.is_none());
    s.press("⎋⎋");
    assert_eq!(s.screen(), map);
}

/// `Esc` brings back the help as it was, from where a key led.
#[test]
fn esc_goes_back_to_the_line_in_the_help() {
    for keys in ["glibfoo⏎", "R", "E"] {
        let mut s = at("1gheap⏎1+");
        let map = s.screen();
        s.press("?⇟jj/leak⏎j");
        let help = s.shows("");
        s.shows(keys);
        assert_ne!(s.app.tab, Tab::Help);
        s.shows("?");
        s.shows("⎋");
        assert_ne!(s.app.tab, Tab::Help);
        assert_eq!(s.shows("⎋"), help, "{keys}");
        s.press("⎋⎋");
        assert_eq!(s.shows(""), map, "{keys}");
    }
}
