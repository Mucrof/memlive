//! The screen at every width. A terminal too narrow for a line or a table
//! leaves whole parts of it out: a number cut short reads as another number.

use std::collections::BTreeSet;
use std::sync::Arc;

use mlv_core::heap::NO_STACK;
use mlv_core::vma::classify;
use mlv_core::{Body, Event, Message, Perms, Source, Vma, VmaUsage};
use mlv_tui::app::Tab;
use mlv_tui::{App, TargetSummary, ui};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent};

const S: u64 = 1_000_000_000;
const EXE: u64 = 0x5555_5555_4000;
const ARENA: u64 = 0x7f00_0000_0000;
const ARENA_END: u64 = ARENA + (2 << 20);
const THREAD_STACK: u64 = 0x7f00_c000_0000;
/// The page x86-64 kernels map into every process, the one mapping whose
/// address takes sixteen digits.
const VSYSCALL: u64 = 0xffff_ffff_ff60_0000;
/// A size that takes as many characters as one can, "1023.9K".
const LONG_SIZE: u64 = 1_048_470;

fn map(start: u64, end: u64, perms: &str, name: Option<&str>) -> Event {
    let perms = Perms::parse(perms).unwrap();
    let name: Option<Arc<str>> = name.map(Arc::from);
    let kind = classify(perms, 0, name.as_deref());
    let v = Vma { start, end, perms, offset: 0, dev: (0, 0), inode: 0, kind, name };
    Event::new(S, Source::ProcPoll, Body::map(v))
}

/// The rows of the screen on a terminal of `w` by `h` cells.
fn rows(app: &mut App, w: u16, h: u16) -> Vec<String> {
    let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
    term.draw(|f| ui::draw(f, app)).unwrap();
    let buf = term.backend().buffer();
    (0..h).map(|y| (0..w).map(|x| buf[(x, y)].symbol()).collect()).collect()
}

/// A program on x86-64 whose values are about as long as they get, in the
/// Threads and Mappings tabs: thread ids of seven digits, names of fifteen
/// characters, sizes such as "1023.9K", and the `[vsyscall]` page.
fn long_values(with_vsyscall: bool) -> App {
    const MAIN: u32 = 4_194_301;
    const WORKER: u32 = 4_194_302;
    let mut app = App::new(TargetSummary { pid: MAIN, name: "demo".into(), ..TargetSummary::default() });
    let by = |ts_ns, tid, body| Event { ts_ns, tid, src: Source::Agent, body };
    let mut events = vec![
        map(EXE, EXE + 0x5000, "r-xp", Some("[demo]")),
        map(ARENA, ARENA_END, "rw-p", None),
        map(ARENA_END, ARENA + (64 << 20), "---p", None),
        map(THREAD_STACK, THREAD_STACK + 0x3f_f000, "rw-p", None),
        Event::new(S, Source::ProcPoll, Body::ThreadStart { tid: MAIN, name: "demo".into() }),
        Event::new(S, Source::ProcPoll, Body::ThreadStart { tid: WORKER, name: "fifteen-letters".into() }),
        by(S, MAIN, Body::HeapTraced { from_start: true }),
        by(S, MAIN, Body::ThreadStack { tid: WORKER, start: THREAD_STACK, end: THREAD_STACK + 0x3f_f000, tls: 0 }),
        by(S, WORKER, Body::StackPointer { tid: WORKER, sp: THREAD_STACK + 0x100 }),
        by(S, WORKER, Body::StackPointer { tid: WORKER, sp: THREAD_STACK + 0x3c_f100 }),
        by(2 * S, WORKER, Body::Alloc { addr: ARENA + 0x10, size: 5000, stack: NO_STACK }),
    ];
    if with_vsyscall {
        events.push(map(VSYSCALL, VSYSCALL + 0x1000, "--xp", Some("[vsyscall]")));
    }
    let usage = VmaUsage {
        start: ARENA,
        end: ARENA_END,
        rss: LONG_SIZE,
        pss: LONG_SIZE + 100,
        swap: LONG_SIZE / 1024,
        ..VmaUsage::default()
    };
    events.push(Event::new(2 * S, Source::ProcPoll, Body::Usage(vec![usage])));
    app.ingest(Message::Events(events));
    // A baseline, then growth since; blocks of the worker freed by another.
    app.handle_key(KeyEvent::from(KeyCode::Char('d')));
    app.ingest(Message::Events(vec![
        by(99_998 * S, WORKER, Body::Alloc { addr: ARENA + 0x2000, size: LONG_SIZE, stack: NO_STACK }),
        by(99_999 * S, MAIN, Body::Free { addr: ARENA + 0x10, size: None, stack: NO_STACK }),
    ]));
    app
}

/// What the Threads and Mappings tabs say of one row, at every width: no
/// value that a wide terminal does not show, which a value cut short would
/// be. The values without a column stand on the border under the table, of
/// the selected row.
#[test]
fn tables_cut_no_value_short() {
    let words = |row: &str| -> BTreeSet<String> {
        row.split([' ', '│']).filter(|w| !w.is_empty()).map(String::from).collect()
    };
    // The selected row and the border under the table.
    let look = |app: &mut App, w: u16, key: &str| -> (BTreeSet<String>, String) {
        let rows = rows(app, w, 30);
        let row = rows.iter().find(|r| r.contains(key)).unwrap_or_else(|| panic!("no {key} at {w}: {rows:#?}"));
        let border = rows.iter().skip(4).find(|r| r.starts_with('└')).expect("the table's bottom border");
        (words(row), border.clone())
    };
    let mut app = long_values(true);
    app.tab = Tab::Threads;
    app.handle_key(KeyEvent::from(KeyCode::Down));
    let (whole, border) = look(&mut app, 300, "4194302");
    for value in ["fifteen-letters", "1023.9K", "+1019.0K", "7f0000000000", "100%", "99998.0s", "191.8K"] {
        assert!(whole.contains(value), "{value} is not among {whole:?}");
    }
    assert!(!border.contains("selected:"), "nothing is left out at 300 columns: {border}");
    for w in 60..=200 {
        let (shown, border) = look(&mut app, w, "4194302");
        assert!(shown.is_subset(&whole), "cut at {w} columns: {:?}", shown.difference(&whole).collect::<Vec<_>>());
        if w >= 120 {
            let said = words(&border).union(&shown).cloned().collect::<BTreeSet<_>>();
            assert!(whole.is_subset(&said), "{:?} is nowhere at {w} columns", whole.difference(&said));
        }
    }

    app.tab = Tab::Mappings;
    app.handle_key(KeyEvent::from(KeyCode::Home));
    app.handle_key(KeyEvent::from(KeyCode::Down));
    // A program's address is as exact with twelve digits, and the page's says
    // that it goes on.
    let arena = ("7f0000000000 ", ARENA, ARENA_END, ["7f0000000000", "7f0000200000"]);
    let vsyscall = ("f600000 ", VSYSCALL, VSYSCALL + 0x1000, ["…fffff600000", "…fffff601000"]);
    for (key, start, end, short) in [arena, vsyscall] {
        let (mut whole, _) = look(&mut app, 300, key);
        assert!(whole.contains(&format!("{start:016x}")) && whole.contains(&format!("{end:016x}")), "{whole:?}");
        whole.extend(short.map(String::from));
        for w in 60..=200 {
            let (shown, _) = look(&mut app, w, key);
            assert!(shown.is_subset(&whole), "cut at {w} columns: {:?}", shown.difference(&whole).collect::<Vec<_>>());
        }
    }
}

/// The map has as many cells a row with the `[vsyscall]` page as without it,
/// at every width. Where its sixteen digits would cost the grid half its
/// cells, as at 120 columns, its address says that digits are missing.
#[test]
fn the_vsyscall_page_costs_the_map_no_cells() {
    let (mut with, mut without) = (long_values(true), long_values(false));
    for w in 20..=300 {
        for _ in 0..2 {
            let cells = |app: &mut App| {
                rows(app, w, 40);
                app.grid_hits.as_ref().expect("the map says where it drew its cells").geom.columns
            };
            assert_eq!(cells(&mut with), cells(&mut without), "at {w} columns");
            // Normal, then dense.
            for app in [&mut with, &mut without] {
                app.handle_key(KeyEvent::from(KeyCode::Char('D')));
            }
        }
    }
    with.jump_to(VSYSCALL);
    let gutter = |app: &mut App, w: u16| -> String {
        let rows = rows(app, w, 44);
        let mut gutters = rows.iter().map(|r| r.trim_start_matches('│').split(' ').next().unwrap_or_default());
        gutters.find(|g| g.ends_with("600000")).unwrap_or_else(|| panic!("no page at {w}: {rows:#?}")).to_string()
    };
    assert_eq!(gutter(&mut with, 120), "…fffff600000");
    assert_eq!(gutter(&mut with, 130), "ffffffffff600000");
}
