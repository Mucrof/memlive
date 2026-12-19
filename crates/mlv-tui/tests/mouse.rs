//! The tabs' lists and the mouse on all of the screen, at the size of a small,
//! of a common and of a large terminal. What a test points at is where the
//! screen drawn has it.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use mlv_core::pointers::{Holder, PointerHit};
use mlv_core::vma::classify;
use mlv_core::walk::{HeapWalk, WalkedArena};
use mlv_core::{Body, Event, Message, Perms, Source, Vma};
use mlv_format::biography::Biography;
use mlv_tui::app::{BiographyState, BiographyView, FindingsKind, FindingsState, FindingsView, Found, SortKey, Tab};
use mlv_tui::heapview::{SiteSort, Solo};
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
    // Of what glibc's records said, the arenas alone.
    let arenas =
        (0..MANY).map(|i| WalkedArena { heaps: vec![(lib(i), lib(i) + 0x1000)], ..WalkedArena::new(lib(i), false) });
    let walk = HeapWalk { arenas: arenas.collect(), glibc: "2.43".into(), ..HeapWalk::default() };
    events.push(Event::new(3 * S, Source::Walker, Body::HeapWalk(Arc::new(walk))));
    app.ingest(Message::Events(events));
    // What the walk told covers the last line.
    app.clear_status();
    app
}

/// Shows the pointers found in the blocks, one in each.
fn show_findings(app: &mut App) {
    let found = (0..MANY).map(|i| PointerHit { holder: Holder::Memory(block(i)), value: EXE });
    app.findings = Some(FindingsView {
        what: FindingsKind::WhoPoints { start: EXE, end: EXE + 8 },
        state: FindingsState::Done(Found::Pointers(found.collect())),
        selected: 0,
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
        show: |app| app.tab = Tab::Malloc,
        selected: |app| app.malloc.selected,
        says: |i| format!("arena at {:#x}", lib(i)),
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
        let help = Screen::of(&mut app, size).at("8 Help");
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
    for at in [screen.at("lib05.so"), screen.at("3 Site"), screen.at("look for")] {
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
        assert!(!app.quit && app.status().unwrap().contains("q quits"), "{:?}", app.status());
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
    let warning = Body::Warning { from: mlv_core::Collector::Walker, text: "the heap could not be walked".into() };
    app.ingest(Message::Events(vec![Event::new(3 * S, Source::Walker, warning)]));
    app.clear_status();
    let at = Screen::of(&mut app, SIZES[1]).at("⚠ 1");
    assert!(click(&mut app, at));
    assert_eq!(app.tab, Tab::Help);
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
