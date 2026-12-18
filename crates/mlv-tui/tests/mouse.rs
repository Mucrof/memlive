//! The tabs' lists and the mouse, at the size of a small, of a common and of a
//! large terminal. What a test looks for or points at is found on the screen
//! drawn.

use std::sync::Arc;

use mlv_core::pointers::{Holder, PointerHit};
use mlv_core::vma::classify;
use mlv_core::walk::{HeapWalk, WalkedArena};
use mlv_core::{Body, Event, Message, Perms, Source, Vma};
use mlv_format::biography::Biography;
use mlv_tui::app::{BiographyState, BiographyView, FindingsKind, FindingsState, FindingsView, Found, Tab};
use mlv_tui::{App, TargetSummary, ui};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseEvent, MouseEventKind};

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

    /// Where `text` begins in the screen's row `y`.
    fn within(&self, y: u16, text: &str) -> (u16, u16) {
        let row = self.row(y);
        let before = row.find(text).unwrap_or_else(|| panic!("{text:?} is not in {row:?}"));
        (row[..before].chars().count() as u16, y)
    }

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

fn mouse(kind: MouseEventKind, (column, row): (u16, u16)) -> MouseEvent {
    MouseEvent { kind, column, row, modifiers: KeyModifiers::NONE }
}

fn press_key(app: &mut App, code: KeyCode) {
    app.handle_key(KeyEvent::from(code));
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
