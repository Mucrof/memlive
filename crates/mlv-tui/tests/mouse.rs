//! The tabs' lists and the mouse on all of the screen, at the size of a small,
//! of a common and of a large terminal. What a test points at is where the
//! screen drawn has it.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use mlv_core::arena::ARENA_SIZE;
use mlv_core::heap::NO_STACK;
use mlv_core::memory::MemoryReader;
use mlv_core::pages::{PageFlags, PageRun};
use mlv_core::pointers::{Holder, PointerHit, Pointers};
use mlv_core::vma::classify;
use mlv_core::{Body, Event, Message, Perms, Source, Vma};
use mlv_format::biography::Biography;
use mlv_tui::app::{BiographyState, BiographyView, FindingsKind, FindingsState, FindingsView, Found, SortKey, Tab};
use mlv_tui::heapview::{SiteSort, Solo};
use mlv_tui::palette::ColorMode;
use mlv_tui::{App, TargetSummary, ui};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::style::{Color, Modifier};

const SIZES: [(u16, u16); 3] = [(80, 24), (120, 44), (250, 70)];

const S: u64 = 1_000_000_000;
const EXE: u64 = 0x5555_5555_4000;
const LIBS: u64 = 0x7f00_1000_0000;
const ARENA: u64 = 0x7f00_0000_0000;

/// More rows than the largest of those terminals has.
const MANY: u64 = 90;

fn map(start: u64, len: u64, perms: &str, name: Option<&str>) -> Event {
    let perms = Perms::parse(perms).unwrap();
    let name: Option<Arc<str>> = name.map(Arc::from);
    let kind = classify(perms, 0, name.as_deref());
    let v = Vma { start, end: start + len, perms, offset: 0, dev: (0, 0), inode: 0, kind, name };
    Event::new(S, Source::ProcPoll, Body::map(v))
}

/// The start of the `i`th thread's arena.
fn arena(i: u64) -> u64 {
    0x7f40_0000_0000 + i * 2 * ARENA_SIZE
}

/// A thread's arena, whose memory malloc uses to the end.
fn arena_at(start: u64) -> Event {
    map(start, ARENA_SIZE, "rw-p", None)
}

/// The start of the `i`th library.
fn lib(i: u64) -> u64 {
    LIBS + i * 0x10_0000
}

/// The `i`th block, of the `i`th site and thread.
fn block(i: u64) -> u64 {
    ARENA + 0x1000 + 0x100 * i
}

/// A program with more mappings, sites and threads than any screen has rows.
fn program() -> App {
    let mut app = App::new(TargetSummary { pid: 1000, name: "demo".into(), ..TargetSummary::default() });
    let by = |tid, body| Event { ts_ns: 2 * S, tid, src: Source::Agent, body };
    let mut events = vec![map(EXE, 0x5000, "r-xp", Some("/usr/bin/demo")), map(ARENA, 0x20_0000, "rw-p", None)];
    events.push(by(1000, Body::HeapTraced { from_start: true }));
    for i in 0..MANY {
        let (tid, id) = (1000 + i as u32, i as u32 + 1);
        events.push(map(lib(i), 0x1000 * (i + 1), "r--p", Some(&format!("/usr/lib/lib{i:02}.so"))));
        events.push(Event::new(S, Source::ProcPoll, Body::ThreadStart { tid, name: format!("worker{i:02}").into() }));
        events.push(by(tid, Body::Stack { id, frames: vec![EXE + 0x10 * i, EXE + 0x3000], cut: false }));
        events.push(by(tid, Body::StackNames { id, names: vec![format!("site_{i:02}").into(), "main".into()] }));
        // The first site has the most bytes, and so the first row.
        events.push(by(tid, Body::Alloc { addr: block(i), size: 200 - i, stack: id }));
        events.push(by(tid, Body::ThreadStack { tid, start: lib(i), end: lib(i) + 0x1000, tls: 0 }));
    }
    app.ingest(Message::Events(events));
    app
}

/// Shows the arenas of as many threads.
fn show_arenas(app: &mut App) {
    app.ingest(Message::Events((0..MANY).map(|i| arena_at(arena(i))).collect()));
    app.tab = Tab::Heap;
}

/// Shows the pointers found in the blocks, one in each.
fn show_findings(app: &mut App) {
    let found = (0..MANY).map(|i| PointerHit { holder: Holder::Memory(block(i)), value: EXE });
    app.findings = Some(FindingsView {
        what: FindingsKind::WhoPoints { start: EXE, end: EXE + 8 },
        state: FindingsState::Done(Found::Pointers(Pointers { hits: found.collect(), ..Pointers::default() })),
        selected: 0,
        stacks: Default::default(),
    });
    app.tab = Tab::Events;
}

/// Shows a biography of which every block's allocation is a part.
fn show_biography(app: &mut App) {
    let event = |i| Event {
        ts_ns: 2 * S,
        tid: 1000,
        src: Source::Agent,
        body: Body::Alloc { addr: block(i), size: 8, stack: 1 },
    };
    let events: Vec<(u64, Event)> = (0..MANY).map(|i| (i, event(i))).collect();
    let state = BiographyState::Done(Biography { total: MANY, events, ..Biography::default() });
    app.biography = Some(BiographyView { start: ARENA, end: ARENA + 0x20_0000, state, selected: 0 });
    app.tab = Tab::Events;
}

/// A list of the interface.
struct List {
    show: fn(&mut App),
    selected: fn(&App) -> usize,
    /// What its `i`th row says, and no other.
    says: fn(u64) -> String,
}

const LISTS: [List; 6] = [
    List {
        show: |app| app.tab = Tab::Mappings,
        selected: |app| app.mappings.selected,
        // After the program and the arena, which are no libraries.
        says: |i| if i < 2 { String::new() } else { format!("lib{:02}.so", i - 2) },
    },
    List { show: |app| app.tab = Tab::Sites, selected: |app| app.sites.selected, says: |i| format!("site_{i:02}") },
    List {
        show: |app| app.tab = Tab::Threads,
        selected: |app| app.threads.selected,
        says: |i| format!("worker{i:02}"),
    },
    List {
        show: show_findings,
        selected: |app| app.findings.as_ref().unwrap().selected,
        says: |i| format!("{:x} ", block(i)),
    },
    List {
        show: show_biography,
        selected: |app| app.biography.as_ref().unwrap().selected,
        says: |i| format!("{:x} ", block(i)),
    },
    List {
        show: show_arenas,
        selected: |app| app.heap.selected,
        // The blocks are in no arena.
        says: |i| match i {
            0..MANY => format!("{:#x} ", arena(i)),
            MANY => "mapped separately".into(),
            _ => String::new(),
        },
    },
];

/// The screen as drawn last.
struct Screen(Buffer);

impl Screen {
    fn of(app: &mut App, (w, h): (u16, u16)) -> Screen {
        let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
        term.draw(|f| ui::draw(f, app)).unwrap();
        Screen(term.backend().buffer().clone())
    }

    fn row(&self, y: u16) -> String {
        (0..self.0.area.width).map(|x| self.0[(x, y)].symbol()).collect()
    }

    fn rows(&self) -> Vec<String> {
        (0..self.0.area.height).map(|y| self.row(y)).collect()
    }

    /// Where `text` begins.
    fn at(&self, text: &str) -> (u16, u16) {
        let y = self.rows().iter().position(|row| row.contains(text));
        let y = y.unwrap_or_else(|| panic!("{text:?} is not on the screen:\n{}", self.rows().join("\n")));
        self.within(y as u16, text)
    }

    /// Where `text` begins in the screen's row `y`.
    fn within(&self, y: u16, text: &str) -> (u16, u16) {
        let row = self.row(y);
        let before = row.find(text).unwrap_or_else(|| panic!("{text:?} is not in {row:?}"));
        (row[..before].chars().count() as u16, y)
    }

    /// The rows drawn as the selected one of a list is, as column `x` shows.
    fn selected(&self, x: u16) -> Vec<u16> {
        let is_selected = |y: &u16| {
            let cell = &self.0[(x, *y)];
            cell.bg == Color::Indexed(237) || cell.modifier.contains(Modifier::REVERSED)
        };
        (0..self.0.area.height).filter(is_selected).collect()
    }
}

fn mouse(kind: MouseEventKind, (column, row): (u16, u16)) -> MouseEvent {
    MouseEvent { kind, column, row, modifiers: KeyModifiers::NONE }
}

fn press_key(app: &mut App, code: KeyCode) {
    app.handle_key(KeyEvent::from(code));
}

/// A moment long after any given before.
fn later() -> Instant {
    static GIVEN: AtomicU64 = AtomicU64::new(0);
    Instant::now() + Duration::from_secs(10 * GIVEN.fetch_add(1, Ordering::Relaxed))
}

/// A click that no other came shortly before.
fn click(app: &mut App, at: (u16, u16)) -> bool {
    press(app, at, later())
}

fn press(app: &mut App, at: (u16, u16), now: Instant) -> bool {
    let acted = app.handle_mouse_at(mouse(MouseEventKind::Down(MouseButton::Left), at), now);
    app.handle_mouse_at(mouse(MouseEventKind::Up(MouseButton::Left), at), now);
    acted
}

/// A double click, with the frame that the loop draws between its two presses.
fn double_click(app: &mut App, at: (u16, u16), size: (u16, u16)) {
    let now = later();
    press(app, at, now);
    Screen::of(app, size);
    press(app, at, now + Duration::from_millis(250));
}

#[test]
fn a_click_on_a_title_shows_its_tab() {
    for size in SIZES {
        let mut app = program();
        for (number, tab) in Tab::ALL.into_iter().enumerate().rev() {
            let line = Screen::of(&mut app, size).row(2);
            let at = line.find(&format!("{} ", number + 1)).or_else(|| line.find(&format!("{}", number + 1)));
            let at = line[..at.expect("every tab is on the line")].chars().count() as u16;
            assert!(click(&mut app, (at, 2)), "{tab:?} at {size:?}: {line}");
            assert_eq!(app.tab, tab, "at {size:?}: {line}");
        }
        // Between two titles, and after the last.
        for at in [0, size.0 - 1] {
            assert!(!click(&mut app, (at, 2)));
        }
        assert_eq!(app.tab, Tab::Map);
        // Help goes back to where a click opened it from, as with its key.
        press_key(&mut app, KeyCode::Char('4'));
        let help = Screen::of(&mut app, size).at("7 Help");
        click(&mut app, (help.0 + 5, 2));
        press_key(&mut app, KeyCode::Esc);
        assert_eq!(app.tab, Tab::Threads);
    }
}

impl Screen {
    /// The rows of `list` on the screen, each with a place in it.
    fn rows_of(&self, list: &List) -> Vec<(usize, (u16, u16))> {
        let rows = self.rows();
        let place = |i: u64| {
            let says = (list.says)(i);
            let y = rows.iter().position(|row| !says.is_empty() && row.contains(&says))?;
            Some((i as usize, self.within(y as u16, &says)))
        };
        // The mappings come with two that are no libraries.
        (0..MANY + 2).filter_map(place).collect()
    }
}

/// A click selects the row under the pointer. The rows hold still, those of a
/// list scrolled to its end too: the next click finds them where they were.
#[test]
fn a_click_selects_the_row_under_it() {
    for size in SIZES {
        for list in &LISTS {
            let mut app = program();
            (list.show)(&mut app);
            for key in [KeyCode::Home, KeyCode::End] {
                press_key(&mut app, key);
                let before = Screen::of(&mut app, size);
                let rows = before.rows_of(list);
                for (i, at) in [1, rows.len() / 2, 0, rows.len() - 1].map(|i| rows[i]) {
                    let what = format!("{} at {size:?}", (list.says)(i as u64));
                    assert!(click(&mut app, at), "{what}");
                    assert_eq!((list.selected)(&app), i, "{what}");
                    let after = Screen::of(&mut app, size);
                    assert_eq!(after.selected(at.0), [at.1], "{what}:\n{}", after.rows().join("\n"));
                    assert_eq!(after.row(at.1), before.row(at.1), "{what}");
                }
            }
        }
    }
}

/// A double click on a row does what Enter does there. Two clicks with a while
/// between them, or in two places, are two clicks.
#[test]
fn a_double_click_on_a_row_is_enter() {
    type Seen = (Tab, Option<u64>, Option<Solo>, Option<String>);
    let seen = |app: &App| -> Seen { (app.tab, app.grid.cursor, app.solo.clone(), app.status().map(String::from)) };
    for size in SIZES {
        for list in &LISTS {
            let shown = |key| {
                let mut app = program();
                Screen::of(&mut app, size);
                (list.show)(&mut app);
                press_key(&mut app, key);
                let rows = Screen::of(&mut app, size).rows_of(list);
                (app, rows)
            };
            for key in [KeyCode::Home, KeyCode::End] {
                let (mut app, rows) = shown(key);
                let (row, at) = rows[rows.len() / 2];
                double_click(&mut app, at, size);
                let (mut by_keys, _) = shown(KeyCode::Home);
                (0..row).for_each(|_| press_key(&mut by_keys, KeyCode::Down));
                press_key(&mut by_keys, KeyCode::Enter);
                assert_eq!(seen(&app), seen(&by_keys), "{} at {size:?}", (list.says)(row as u64));

                let (mut app, rows) = shown(key);
                let (one, other) = (rows[0], rows[1]);
                let now = later();
                press(&mut app, one.1, now);
                press(&mut app, one.1, now + Duration::from_millis(600));
                press(&mut app, other.1, now + Duration::from_millis(700));
                assert_eq!((list.selected)(&app), other.0);
                assert_eq!(seen(&app).0, shown(key).0.tab, "{} at {size:?}", (list.says)(other.0 as u64));
            }
        }
    }
}

/// What of a running program puts a new first row into a list of `LISTS`, and
/// whether Enter on the row that says `says(3)` showed that one.
type Moves = (usize, fn(u64) -> Body, fn(&App) -> bool);

const MOVES: [Moves; 4] = [
    (
        0,
        |i| map(0x10_0000 - 0x1000 * i, 0x1000, "r--p", None).body,
        |app| app.tab == Tab::Map && app.grid.cursor.is_some_and(|c| (lib(1)..lib(2)).contains(&c)),
    ),
    // The last sites get the most bytes.
    (
        1,
        |i| Body::Alloc { addr: ARENA + 0x10_0000 + 0x1000 * i, size: 1000 + i, stack: (MANY - i) as u32 },
        |app| app.solo == Some(Solo::Site("site_03".into())),
    ),
    (
        2,
        |i| Body::ThreadStart { tid: 900 - i as u32, name: "early".into() },
        |app| app.tab == Tab::Map && app.grid.cursor.is_some_and(|c| (lib(3)..lib(4)).contains(&c)),
    ),
    (
        5,
        |i| arena_at(arena(0) - (i + 1) * 2 * ARENA_SIZE).body,
        |app| app.tab == Tab::Map && app.grid.cursor.is_some_and(|c| (arena(3)..arena(4)).contains(&c)),
    ),
];

/// The rows of a running program's lists move, and rows come and go. The
/// selection goes along with what it was put on, and a key or a double click
/// acts on what the row was on the screen, not on what came there since.
#[test]
fn the_selection_goes_along_with_what_it_was_put_on() {
    let come = |app: &mut App, body| {
        app.ingest(Message::Events(vec![Event { ts_ns: 4 * S, tid: 1000, src: Source::Agent, body }]));
        app.clear_status();
    };
    for size in SIZES {
        for (i, moved, entered) in &MOVES {
            let list = &LISTS[*i];
            let says = |row: u64| (list.says)(row);
            let shown = || {
                let mut app = program();
                Screen::of(&mut app, size);
                (list.show)(&mut app);
                Screen::of(&mut app, size);
                app
            };
            // By keys, one after the other without a frame in between.
            let mut app = shown();
            (0..3).for_each(|_| press_key(&mut app, KeyCode::Down));
            come(&mut app, moved(0));
            press_key(&mut app, KeyCode::Enter);
            assert!(entered(&app), "{} at {size:?}: {:?}", says(3), app.status());

            let is_selected = |app: &mut App, row: u64| {
                let screen = Screen::of(app, size);
                let (x, y) = screen.at(&says(row));
                assert_eq!(screen.selected(x), [y], "{} at {size:?}", says(row));
            };
            let mut app = shown();
            for _ in 0..3 {
                press_key(&mut app, KeyCode::Down);
                Screen::of(&mut app, size);
            }
            come(&mut app, moved(0));
            is_selected(&mut app, 3);
            assert_eq!((list.selected)(&app), 4, "{} at {size:?}", says(3));
            press_key(&mut app, KeyCode::Down);
            is_selected(&mut app, 4);
            assert_eq!((list.selected)(&app), 5, "the next row, counted from there");

            // By a double click, whose second press finds another row.
            let mut app = shown();
            let at = Screen::of(&mut app, size).at(&says(3));
            let now = later();
            press(&mut app, at, now);
            come(&mut app, moved(0));
            assert!(!Screen::of(&mut app, size).row(at.1).contains(&says(3)));
            press(&mut app, at, now + Duration::from_millis(250));
            assert!(entered(&app), "{} at {size:?}: {:?}", says(3), app.status());

            // Where nobody chose a row, the list stays at its top.
            let mut app = shown();
            for i in 0..2 {
                come(&mut app, moved(i));
                Screen::of(&mut app, size);
                assert_eq!((list.selected)(&app), 0, "at {size:?}");
            }
        }
    }
}

/// What was selected can be gone by the time a key is pressed. The key then does
/// nothing to the row that took its place.
#[test]
fn a_key_does_nothing_to_a_row_that_took_the_place_of_the_selected_one() {
    let mut app = program();
    app.tab = Tab::Threads;
    Screen::of(&mut app, SIZES[1]);
    (0..3).for_each(|_| press_key(&mut app, KeyCode::Down));
    let ended = Event { ts_ns: 4 * S, tid: 1003, src: Source::Agent, body: Body::ThreadExit { tid: 1003 } };
    app.ingest(Message::Events(vec![ended]));
    press_key(&mut app, KeyCode::Enter);
    assert_eq!((app.tab, app.status()), (Tab::Threads, Some("what was selected is gone by now. Select another row")));
    let screen = Screen::of(&mut app, SIZES[1]);
    let (x, y) = screen.at("worker04");
    assert_eq!(screen.selected(x), [y], "the row in its place is selected once it is on the screen");
    press_key(&mut app, KeyCode::Enter);
    assert_eq!(app.tab, Tab::Map);
}

/// Where a list has no row, a click does nothing: on its titles, its borders,
/// and the room under its last row.
#[test]
fn a_click_beside_the_rows_does_nothing() {
    for size in SIZES {
        let mut app = App::new(TargetSummary::default());
        app.ingest(Message::Events(vec![map(lib(0), 0x1000, "r--p", None), map(lib(1), 0x1000, "r--p", None)]));
        app.tab = Tab::Mappings;
        app.mappings.selected = 1;
        let screen = Screen::of(&mut app, size);
        let (x, y) = screen.at(&format!("{:x}", lib(0)));
        let title = screen.within(y - 1, "perm");
        for at in [title, (x, y - 2), (0, y), (x, y + 2), (size.0 - 1, y + 1)] {
            assert!(!click(&mut app, at), "{at:?} at {size:?}");
        }
        assert_eq!(app.mappings.selected, 1);
        assert!(click(&mut app, (x, y)));
        assert_eq!(app.mappings.selected, 0);
    }
}

/// Until a question on the status line is answered, the mouse reaches nothing
/// of the screen above it.
#[test]
fn a_question_takes_the_mouse() {
    let mut app = program();
    app.tab = Tab::Mappings;
    press_key(&mut app, KeyCode::Char('/'));
    let screen = Screen::of(&mut app, SIZES[0]);
    for at in [screen.at("lib05.so"), screen.at("3 Site"), screen.at("search (")] {
        assert!(!click(&mut app, at));
        assert!(!app.handle_mouse(mouse(MouseEventKind::ScrollDown, at)));
    }
    assert_eq!((app.tab, app.mappings.selected), (Tab::Mappings, 0));
    press_key(&mut app, KeyCode::Esc);
    Screen::of(&mut app, SIZES[0]);
    assert!(click(&mut app, screen.at("lib05.so")));
    assert_eq!(app.mappings.selected, 7);
}

/// The keys that the last line names are pressed by a click on them, and so is
/// a lone key by one on what it does. Where several keys stand together, each
/// is its own.
#[test]
fn a_click_presses_the_keys_named() {
    for size in SIZES {
        let mut app = program();
        let last = size.1 - 1;
        let screen = Screen::of(&mut app, size);
        let zoom = screen.within(last, "+ - zoom");
        let cell = app.grid.bytes_per_cell;
        assert!(click(&mut app, zoom));
        assert_eq!(app.grid.bytes_per_cell, cell / 4, "+ at {size:?}");
        // A message would lie over the keys.
        app.clear_status();
        Screen::of(&mut app, size);
        assert!(!click(&mut app, (zoom.0 + 5, last)), "`zoom` is neither + nor -");
        for times in 1..=3 {
            assert!(click(&mut app, (zoom.0 + 2, last)));
            assert_eq!(app.grid.bytes_per_cell, (cell / 4) << (2 * times), "- again and again, at {size:?}");
            app.clear_status();
            Screen::of(&mut app, size);
        }
        app.clear_status();
        let screen = Screen::of(&mut app, size);
        // The second of the four.
        let (x, cursor) = (screen.within(last, "hjkl move").0, app.grid.cursor);
        assert!(click(&mut app, (x + 1, last)));
        assert_ne!(app.grid.cursor, cursor, "j at {size:?}");
        let color = app.color_mode;
        Screen::of(&mut app, size);
        click(&mut app, (screen.within(last, "c color").0 + 4, last));
        assert_ne!(app.color_mode, color, "at {size:?}");
        app.clear_status();
        let help = Screen::of(&mut app, size).within(last, "? help");
        click(&mut app, (help.0 + 3, last));
        assert_eq!(app.tab, Tab::Help, "at {size:?}");
        let back = Screen::of(&mut app, size).within(last, "? Esc back");
        click(&mut app, (back.0 + 2, last));
        assert_eq!(app.tab, Tab::Map, "at {size:?}");
        // One key that a stray click must not press.
        let screen = Screen::of(&mut app, size);
        click(&mut app, (screen.within(last, "q quit").0 + 2, last));
        assert!(!app.quit && app.status().unwrap().contains("press q on the keyboard"), "{:?}", app.status());
    }
}

/// So are the keys on the timeline's border.
#[test]
fn the_timelines_border_names_keys_to_click() {
    // On a small terminal it has no room for them beside where the time stands.
    for size in [SIZES[1], SIZES[2]] {
        let mut app = program();
        let at = Screen::of(&mut app, size).at("t full screen");
        assert!(click(&mut app, at), "at {size:?}");
        assert!(app.time_view.is_some(), "at {size:?}");
        press_key(&mut app, KeyCode::Char('t'));
        let pause = Screen::of(&mut app, size).within(at.1, "space pause");
        assert!(click(&mut app, (pause.0 + 7, at.1)));
        assert!(!app.following(), "at {size:?}");
    }
}

/// A click on a column's title sorts the list by it, where the list can be. On
/// the others it does nothing.
#[test]
fn a_click_on_a_columns_title_sorts_by_it() {
    for size in SIZES {
        let mut app = program();
        app.tab = Tab::Mappings;
        press_key(&mut app, KeyCode::End);
        let screen = Screen::of(&mut app, size);
        for (title, sort) in [("size", SortKey::Size), ("RSS", SortKey::Rss), ("start", SortKey::Address)] {
            let at = screen.within(4, title);
            assert!(click(&mut app, at), "{title} at {size:?}");
            assert_eq!((app.mappings.sort, app.mappings.selected), (sort, 0), "{title} at {size:?}");
            assert!(app.status().unwrap().starts_with("sorted by "));
            app.clear_status();
        }
        assert!(!click(&mut app, screen.within(4, "perm")));
        app.tab = Tab::Sites;
        let screen = Screen::of(&mut app, size);
        for (title, sort) in [("blocks", SiteSort::Count), ("live", SiteSort::Live)] {
            assert!(click(&mut app, screen.within(4, title)), "{title} at {size:?}");
            assert_eq!(app.sites.sort, sort, "{title} at {size:?}");
        }
        assert!(!click(&mut app, screen.within(4, "site")));
    }
}

/// The badge that counts the messages not read opens Help, which lists them.
#[test]
fn a_click_on_the_unread_messages_shows_them() {
    let mut app = program();
    let warning = Body::Warning { from: mlv_core::Collector::Walker, text: "memlive could not walk the heap".into() };
    app.ingest(Message::Events(vec![Event::new(3 * S, Source::Walker, warning)]));
    app.clear_status();
    let at = Screen::of(&mut app, SIZES[1]).at("⚠ 1");
    assert!(click(&mut app, at));
    assert_eq!(app.tab, Tab::Help);
}

struct Bytes;

impl MemoryReader for Bytes {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize, String> {
        // Each word points a block further, and each byte is its address's.
        for (i, b) in buf.iter_mut().enumerate() {
            let at = addr + i as u64;
            *b = ((at & !7) + 0x100).to_le_bytes()[at as usize % 8];
        }
        Ok(buf.len())
    }
}

/// A click on a byte in the hex view, or on its character, puts the cursor on
/// it, and a double click follows the pointer there, as Enter does.
#[test]
fn a_click_on_a_byte_puts_the_cursor_on_it() {
    for size in SIZES {
        let mut app = program().with_memory(Box::new(Bytes));
        let runs = vec![PageRun { start: ARENA, end: ARENA + 0x10000, flags: PageFlags(PageFlags::PRESENT) }];
        let scan = Body::PageRuns { start: ARENA, end: ARENA + 0x10000, runs };
        app.ingest(Message::Events(vec![Event::new(3 * S, Source::PageScan, scan)]));
        app.jump_to(block(0));
        press_key(&mut app, KeyCode::Char('x'));
        // A line of the first block: its first digits, and its characters.
        let start = block(0) + 0x20;
        let line = "20 11 00 00 00 7f 00 00  28 11 00 00 00 7f 00 00";
        let (digits, y) = Screen::of(&mut app, size).at(line);
        for (dx, byte) in [(0, 0), (1, 0), (3, 1), (21, 7), (25, 8), (46, 15)] {
            assert!(click(&mut app, (digits + dx, y)), "{dx} at {size:?}");
            assert_eq!(app.hex.as_ref().unwrap().cursor, start + byte, "{dx} at {size:?}");
            assert_eq!(Screen::of(&mut app, size).at(line).1, y, "the lines hold still");
        }
        let shown = Screen::of(&mut app, size);
        let cursor = (0..size.0).find(|&x| x > digits + 48 && shown.0[(x, y)].bg == shown.0[(digits + 46, y)].bg);
        let text = cursor.expect("the cursor is on the character too") - 15;
        for byte in [0, 9, 15] {
            assert!(click(&mut app, (text + byte, y)));
            assert_eq!(app.hex.as_ref().unwrap().cursor, start + u64::from(byte), "at {size:?}");
        }
        double_click(&mut app, (digits + 25, y), size);
        assert_eq!(app.hex.as_ref().unwrap().cursor, block(1) + 0x28, "at {size:?}");
        assert!(app.status().unwrap().starts_with("followed "), "{:?}", app.status());
    }
}

/// A click on a site in the legend keeps its blocks alone on the map, another on
/// it ends that, and the legend's title goes to the next color mode.
#[test]
fn a_click_in_the_legend_singles_out_a_site() {
    for size in &SIZES[1..] {
        let mut app = program();
        app.grid.fit = false;
        app.grid.bytes_per_cell = 256;
        app.jump_to(block(0));
        app.color_mode = ColorMode::Site;
        let screen = Screen::of(&mut app, *size);
        let legend = screen.at("color: allocation site (c)");
        let rows = screen.rows();
        let y = (legend.1..size.1).find(|&y| rows[y as usize].contains("site_03")).expect("the legend names it");
        let at = screen.within(y, "site_03");
        assert!(click(&mut app, at), "at {size:?}");
        assert_eq!(app.solo, Some(Solo::Site("site_03".into())), "at {size:?}");
        let at = {
            let screen = Screen::of(&mut app, *size);
            let legend = screen.at("color: allocation site (c)").1;
            let y = (legend..size.1).find(|&y| screen.row(y).contains("site_03")).expect("still");
            screen.within(y, "site_03")
        };
        assert!(click(&mut app, at));
        assert_eq!(app.solo, None, "at {size:?}");
        let title = Screen::of(&mut app, *size).at("color: allocation site (c)");
        assert!(click(&mut app, title));
        assert_eq!(app.color_mode, ColorMode::Thread);
    }
    // On a small terminal, its title on the map's border.
    let mut app = program();
    app.color_mode = ColorMode::Site;
    let at = Screen::of(&mut app, SIZES[0]).at("site (c)");
    assert!(click(&mut app, at));
    assert_eq!(app.color_mode, ColorMode::Thread);
}

/// A click on the minimap goes to the memory it shows there.
#[test]
fn a_click_on_the_minimap_goes_there() {
    for size in &SIZES[1..] {
        let mut app = program();
        press_key(&mut app, KeyCode::Char('M'));
        app.clear_status();
        app.grid.fit = false;
        app.grid.bytes_per_cell = 4096;
        let mut last = 0;
        for (x, y) in [(0, 1), (9, 2), (3, 5)] {
            // What the inspector says above it takes more or fewer lines.
            let title = Screen::of(&mut app, *size).at("minimap · 1 dot = ");
            assert!(click(&mut app, (title.0 + x, title.1 + y)), "{x}, {y} at {size:?}");
            let cursor = app.grid.cursor.unwrap();
            assert!(cursor >= last && app.view().vma_at(cursor).is_some(), "{cursor:#x} at {size:?}");
            last = cursor + 1;
            // The part of it that the map now shows is lighter.
            let shown = Screen::of(&mut app, *size);
            let title = shown.at("minimap · 1 dot = ");
            assert_ne!(shown.0[(title.0 + x, title.1 + y)].bg, Color::Reset, "{x}, {y} at {size:?}");
        }
    }
}

/// The mark by a site shows its call paths, and hides them again.
#[test]
fn the_mark_by_a_site_opens_its_call_paths() {
    for size in SIZES {
        let mut app = program();
        app.tab = Tab::Sites;
        let (x, y) = Screen::of(&mut app, size).at("site_04");
        assert!(click(&mut app, (x - 2, y)), "at {size:?}");
        assert_eq!((app.sites.open.as_deref(), app.sites.selected), (Some("site_04"), 4));
        let screen = Screen::of(&mut app, size);
        assert!(screen.row(y).contains("▾ site_04") && screen.row(y + 1).contains("└ ← main"), "at {size:?}");
        assert!(click(&mut app, (x - 2, y)));
        assert_eq!((app.sites.open.as_deref(), app.sites.selected), (None, 4), "at {size:?}");
    }
}

/// The blocks that malloc mapped on their own are one row of the Heap tab. It
/// stays the selected one when the program frees the first of them.
#[test]
fn the_row_of_the_separate_blocks_outlives_the_first_of_them() {
    let by = |body| Event { ts_ns: 2 * S, tid: 1000, src: Source::Agent, body };
    let mut events = vec![map(0x5555_6000_0000, 0x2_1000, "rw-p", Some("[heap]"))];
    events.push(by(Body::HeapTraced { from_start: true }));
    for at in [lib(0), lib(1), lib(2)] {
        events.push(map(at, 0x4_1000, "rw-p", None));
        events.push(by(Body::Alloc { addr: at + 0x10, size: 0x4_0000, stack: 1 }));
    }
    let mut app = App::new(TargetSummary::default());
    app.ingest(Message::Events(events));
    app.tab = Tab::Heap;
    Screen::of(&mut app, SIZES[0]);
    press_key(&mut app, KeyCode::End);
    let screen = Screen::of(&mut app, SIZES[0]);
    let (x, y) = screen.at("mapped separately");
    assert_eq!(screen.selected(x), [y]);
    let free = Body::Free { addr: lib(0) + 0x10, size: None, stack: NO_STACK };
    app.ingest(Message::Events(vec![by(free), by(Body::unmap(lib(0), 0x4_1000))]));
    // On the map, that is the first of the blocks that are left.
    press_key(&mut app, KeyCode::Enter);
    assert_eq!((app.tab, app.grid.cursor), (Tab::Map, Some(lib(1))), "{:?}", app.status());
}

/// The rows of a list hold still while the selected one moves among them. The
/// wheel scrolls them at once, whichever way it turns, and takes the selected
/// row along where it would leave the screen.
#[test]
fn a_list_scrolls_no_further_than_it_must() {
    for size in SIZES {
        for list in &LISTS {
            let mut app = program();
            (list.show)(&mut app);
            press_key(&mut app, KeyCode::End);
            let rows = Screen::of(&mut app, size).rows_of(list);
            assert_eq!((list.selected)(&app), rows[rows.len() - 1].0, "the last row");
            let keys = |app: &mut App, code, times: usize| {
                (0..times).for_each(|_| press_key(app, code));
                let first = Screen::of(app, size).rows_of(list)[0].0;
                (first, (list.selected)(app))
            };
            let (first, room) = (rows[0].0, rows.len());
            let what = (list.says)(first as u64);
            assert_eq!(keys(&mut app, KeyCode::Up, room - 1), (first, first), "{what} at {size:?}");
            assert_eq!(keys(&mut app, KeyCode::Up, 3), (first - 3, first - 3), "{what} at {size:?}");
            assert_eq!(keys(&mut app, KeyCode::Down, room - 1), (first - 3, first + room - 4), "{what} at {size:?}");
            assert_eq!(keys(&mut app, KeyCode::Down, 1), (first - 2, first + room - 3), "{what} at {size:?}");

            let turn = |app: &mut App, kind| {
                app.handle_mouse(mouse(kind, rows[0].1));
                let first = Screen::of(app, size).rows_of(list)[0].0;
                (first, (list.selected)(app))
            };
            let up = MouseEventKind::ScrollUp;
            assert_eq!(turn(&mut app, up), (first - 3, first + room - 4), "{what} at {size:?}");
            assert_eq!(turn(&mut app, MouseEventKind::ScrollDown), (first - 2, first + room - 4), "{what} at {size:?}");
        }
    }
}

/// With Shift, or with Alt where the terminal keeps Shift for itself, the wheel
/// goes by a page: in a list, in a text, and on the map, where it zooms alone.
/// In the full-screen timeline it goes through time.
#[test]
fn the_wheel_goes_by_a_page_with_shift() {
    let turn = |app: &mut App, up: bool, modifiers: KeyModifiers| {
        let kind = if up { MouseEventKind::ScrollUp } else { MouseEventKind::ScrollDown };
        app.handle_mouse(MouseEvent { kind, column: 20, row: 9, modifiers })
    };
    for (size, held) in SIZES.into_iter().zip([KeyModifiers::SHIFT, KeyModifiers::ALT, KeyModifiers::SHIFT]) {
        for list in &LISTS {
            let mut app = program();
            (list.show)(&mut app);
            let page = |app: &mut App| Screen::of(app, size).rows_of(list);
            page(&mut app);
            press_key(&mut app, KeyCode::End);
            let (end, last) = (page(&mut app)[0].0, (list.selected)(&app));
            press_key(&mut app, KeyCode::Home);
            page(&mut app);
            turn(&mut app, false, held);
            // By as many rows as there is room for, or to the end.
            let first = (last + 1 - end).min(end);
            assert_eq!((page(&mut app)[0].0, (list.selected)(&app)), (first, first), "{} at {size:?}", (list.says)(9));
            turn(&mut app, true, held);
            press_key(&mut app, KeyCode::Up);
            assert!((list.selected)(&app) < first, "{} at {size:?}", (list.says)(9));
        }
        let mut app = program();
        app.tab = Tab::Help;
        let text = |app: &mut App| -> Vec<String> {
            let rows = Screen::of(app, size).rows().split_off(4);
            rows.iter().take_while(|row| !row.starts_with('└')).map(|row| row.replace('▌', " ")).collect()
        };
        let before = text(&mut app);
        turn(&mut app, false, held);
        let last = before.iter().rfind(|row| !row.trim_matches(['│', ' ']).is_empty());
        assert_eq!(text(&mut app).first(), last, "at {size:?}");
        app.tab = Tab::Map;
        app.grid.fit = false;
        app.grid.bytes_per_cell = 256;
        app.jump_to(ARENA);
        Screen::of(&mut app, size);
        let (cell, rows) = (app.grid.bytes_per_cell, app.grid.rows_visible);
        turn(&mut app, false, held);
        assert_eq!(app.grid.bytes_per_cell, cell, "it does not zoom, at {size:?}");
        let row = cell * app.grid.columns;
        assert_eq!(app.grid.cursor, Some(ARENA + row * (rows - 1)), "at {size:?}");
        turn(&mut app, true, held);
        assert_eq!(app.grid.cursor, Some(ARENA), "at {size:?}");
        press_key(&mut app, KeyCode::Char('t'));
        Screen::of(&mut app, size);
        turn(&mut app, true, held);
        let view = app.time_view.as_ref().unwrap();
        assert!(view.span.is_none() && view.cursor.is_some_and(|t| t < 3 * S), "back in time, at {size:?}");
    }
}
