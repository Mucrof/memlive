//! `y`: what there is to copy on each tab, how the status line asks which, and
//! the text that goes to the terminal's clipboard.

use std::sync::Arc;

use mlv_core::memory::MemoryReader;
use mlv_core::pointers::{Holder, PointerHit, Pointers};
use mlv_core::vma::classify;
use mlv_core::{Body, Event, FrameName, Message, Perms, Source, SourceLine, Vma};
use mlv_format::biography::Biography;
use mlv_tui::app::{BiographyState, BiographyView, FindingsKind, FindingsState, FindingsView, Found, Tab};
use mlv_tui::{App, TargetSummary, ui};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};

const S: u64 = 1_000_000_000;
const EXE: u64 = 0x5555_5555_4000;
const ARENA: u64 = 0x7f00_0000_0000;
const NODE: u64 = ARENA + 0x1010;
const BUFFER: u64 = ARENA + 0x2010;
const STACK: u64 = 0x7f00_8000_0000;
/// Where a thread's arena starts.
const REGION: u64 = 0x7f10_0000_0000;

struct Zeros;

impl MemoryReader for Zeros {
    fn read(&self, _: u64, buf: &mut [u8]) -> Result<usize, String> {
        buf.fill(0);
        Ok(buf.len())
    }
}

/// A program with a block of 24 bytes and one of 4000, each with its call
/// stack, and a second thread with a stack of its own.
fn program() -> App {
    let mut app = App::new(TargetSummary { pid: 100, name: "demo".into(), ..TargetSummary::default() });
    let map = |start: u64, len: u64, perms: &str, name: Option<&str>, stack| {
        let perms = Perms::parse(perms).unwrap();
        let name: Option<Arc<str>> = name.map(Arc::from);
        let kind = classify(perms, 0, name.as_deref());
        let vma = Vma { start, end: start + len, perms, offset: 0, dev: (0, 0), inode: 0, kind, name };
        Event { ts_ns: S, tid: 100, src: Source::Ebpf, body: Body::Map { vma: Box::new(vma), stack } }
    };
    let by = |tid, body| Event { ts_ns: 2 * S, tid, src: Source::Agent, body };
    let line =
        |function: &str, file: &str, line| SourceLine { function: function.into(), file: Some(file.into()), line };
    let named = |lines| FrameName::new(lines).unwrap();
    let main = || named(vec![line("main", "src/demo.c", 60)]);
    let stacks = [
        (1, vec![named(vec![line("make_node(int)", "src/node.h", 12), line("build()", "src/demo.c", 30)]), main()]),
        (2, vec![named(vec![line("make_buffer(unsigned long)", "src/buffer.c", 7)]), main()]),
        (3, vec![named(vec![line("map_tiles", "src/tiles.c", 44)]), main()]),
    ];
    let mut events = vec![
        map(EXE, 0x5000, "r-xp", Some("/usr/bin/demo"), 0),
        Event::new(S, Source::ProcPoll, Body::ThreadStart { tid: 100, name: "demo".into() }),
        Event::new(S, Source::ProcPoll, Body::ThreadStart { tid: 101, name: "worker".into() }),
        by(100, Body::HeapTraced { from_start: true }),
    ];
    for (id, names) in stacks {
        events.push(by(100, Body::Stack { id, frames: vec![EXE + 0x10 * u64::from(id), EXE + 0x3000], cut: id == 2 }));
        events.push(by(100, Body::StackNames { id, names }));
    }
    events.extend([
        map(ARENA, 0x20_0000, "rw-p", None, 3),
        map(STACK, 0x2_0000, "rw-p", None, 0),
        by(101, Body::Alloc { addr: NODE, size: 24, stack: 1 }),
        by(100, Body::Alloc { addr: BUFFER, size: 4000, stack: 2 }),
        by(101, Body::ThreadStack { tid: 101, start: STACK, end: STACK + 0x2_0000, tls: 0 }),
        by(101, Body::StackPointer { tid: 101, sp: STACK + 0x1_f000 }),
    ]);
    app.ingest(Message::Events(events));
    app.grid.fit = false;
    app.grid.bytes_per_cell = 16;
    app
}

fn press(app: &mut App, key: char) {
    app.handle_key(KeyEvent::from(KeyCode::Char(key)));
}

/// The last line of a terminal `width` columns wide.
fn last_line(app: &mut App, width: u16) -> String {
    let mut term = Terminal::new(TestBackend::new(width, 24)).unwrap();
    term.draw(|f| ui::draw(f, app)).unwrap();
    let buf = term.backend().buffer();
    (0..width).map(|x| buf[(x, 23)].symbol()).collect::<String>().trim_end().to_string()
}

/// What `y` copies, once the question that comes after it is answered with
/// `key`; and what the status line says then.
fn copied(app: &mut App, key: char) -> (String, String) {
    press(app, 'y');
    if app.prompt.is_some() {
        press(app, key);
    }
    assert!(app.prompt.is_none());
    let said = app.status().unwrap_or_default().to_string();
    (app.take_copied().unwrap_or_else(|| panic!("{key} copies nothing: {said}")), said)
}

/// The question names what there is at the cursor, with a key for each, and each
/// copies what it says.
#[test]
fn y_asks_what_to_copy_of_a_block() {
    let mut app = program();
    app.jump_to(NODE);
    press(&mut app, 'y');
    let question = " copy  a address  b block  s call stack  g gdb watchpoint  Esc cancel";
    assert_eq!([120, 80, 60, 20].map(|w| last_line(&mut app, w))[..2], [question, question]);
    assert_eq!(last_line(&mut app, 58), " copy  a address  b block  s call stack  g gdb watchpoint");
    assert_eq!(last_line(&mut app, 50), " copy  a  b  s  g  Esc cancel", "every key at every width");
    press(&mut app, 'b');
    let block = "0x7f0000001010, 24 bytes, make_node (inlined) node.h:12, thread 101 worker";
    assert_eq!(app.status(), Some(format!("copied the block: {block}").as_str()));
    assert_eq!(app.take_copied().as_deref(), Some(block));
    assert_eq!(app.take_copied(), None, "once");
    assert_eq!(copied(&mut app, 'a').0, "0x7f0000001010");
    let stack = "make_node (inlined) node.h:12 ← build demo.c:30 ← main demo.c:60";
    assert_eq!(copied(&mut app, 's'), (stack.into(), format!("copied the call stack: {stack}")));
    let watch = "with language c -- watch *(char (*)[24])0x7f0000001010";
    assert_eq!(copied(&mut app, 'g'), (watch.into(), format!("copied the gdb watchpoint: {watch}")));
    // A stack whose outer callers were not kept says so.
    app.jump_to(BUFFER);
    assert_eq!(copied(&mut app, 's').0, "make_buffer buffer.c:7 ← main demo.c:60 ← … (cut at 2 frames)");
}

/// Where there is one thing to copy, it is copied without a question, and where
/// there is nothing, the status line says so.
#[test]
fn y_asks_only_where_there_is_a_choice() {
    let mut app = program();
    app.jump_to(ARENA + 0x8000);
    press(&mut app, 'y');
    assert!(app.prompt.is_none());
    assert_eq!(app.take_copied().as_deref(), Some("0x7f0000008000"));
    assert_eq!(app.status(), Some("copied the address: 0x7f0000008000"));
    for tab in [Tab::Help, Tab::Events] {
        app.tab = tab;
        press(&mut app, 'y');
        assert!(app.prompt.is_none() && app.take_copied().is_none(), "{tab:?}");
        assert!(app.status().unwrap().starts_with("there is nothing to copy here"), "{tab:?}: {:?}", app.status());
    }
    app.tab = Tab::Map;
    press(&mut app, 't');
    press(&mut app, 'y');
    assert!(app.prompt.is_none() && app.take_copied().is_none(), "the full-screen timeline covers the map");
}

/// Any key but those offered ends the question, and does nothing more.
#[test]
fn another_key_copies_nothing() {
    for key in [KeyCode::Esc, KeyCode::Char('q'), KeyCode::Char('3'), KeyCode::Enter] {
        let mut app = program();
        app.jump_to(NODE);
        press(&mut app, 'y');
        app.handle_key(KeyEvent::from(key));
        assert_eq!(app.take_copied(), None, "{key:?}");
        assert_eq!(app.status(), Some("nothing was copied"), "{key:?}");
        assert!(!app.quit && app.tab == Tab::Map && app.prompt.is_none(), "{key:?}");
    }
}

/// A click answers the question too, and while it stands, reaches nothing else.
#[test]
fn a_click_takes_what_the_question_names() {
    let mut app = program();
    app.jump_to(NODE);
    press(&mut app, 'y');
    let line = last_line(&mut app, 120);
    let click = |app: &mut App, column: usize, row| {
        let kind = MouseEventKind::Down(MouseButton::Left);
        app.handle_mouse(MouseEvent { kind, column: column as u16, row, modifiers: KeyModifiers::NONE })
    };
    assert!(!click(&mut app, 1, 23) && !click(&mut app, 9, 2) && !click(&mut app, line.len() - 1, 23));
    assert!(app.prompt.is_some() && app.tab == Tab::Map);
    assert!(click(&mut app, line.find("call stack").unwrap(), 23));
    assert!(app.take_copied().unwrap().starts_with("make_node "));
}

/// Names are the program's to choose, and a pasted command must not run a second
/// one: no line break and no control character gets into the clipboard.
#[test]
fn nothing_copied_ends_a_command() {
    let mut app = program();
    let by = |body| Event { ts_ns: 3 * S, tid: 100, src: Source::Agent, body };
    let evil = "free\nshell touch /tmp/x\r\u{1b}]52;c;cHduZWQ=\u{7}\u{202e}\u{9b}2J";
    let name =
        FrameName::new(vec![SourceLine { function: evil.into(), file: Some("a\nb.c".into()), line: 3 }]).unwrap();
    app.ingest(Message::Events(vec![
        by(Body::ThreadStart { tid: 100, name: evil.into() }),
        by(Body::Stack { id: 9, frames: vec![EXE + 0x900], cut: false }),
        by(Body::StackNames { id: 9, names: vec![name] }),
        by(Body::Alloc { addr: ARENA + 0x6010, size: 40, stack: 9 }),
    ]));
    let mut texts = Vec::new();
    app.jump_to(ARENA + 0x6010);
    texts.extend(['a', 'b', 's', 'g'].map(|key| copied(&mut app, key).0));
    app.tab = Tab::Sites;
    texts.extend(['n', 's'].map(|key| copied(&mut app, key).0));
    assert!(texts.iter().any(|t| t.contains("shell touch")), "{texts:?}");
    for text in texts {
        assert!(!text.chars().any(|c| mlv_core::text::is_unsafe(c) || c != ' ' && c.is_whitespace()), "{text:?}");
    }
}

/// In the hex view, the cursor is a byte, and of a block larger than processors
/// watch, the word there is watched. On the map, it is as much as they can.
#[test]
fn a_large_block_is_watched_at_the_cursor() {
    let mut app = program().with_memory(Box::new(Zeros));
    app.jump_to(BUFFER + 0x100);
    let (text, said) = copied(&mut app, 'g');
    assert_eq!(text, "with language c -- watch *(char (*)[32])0x7f0000002110");
    assert!(said.starts_with("copied the gdb watchpoint, for 32 of the block's 4000 bytes: "), "{said}");
    press(&mut app, 'x');
    for _ in 0..3 {
        press(&mut app, 'l');
    }
    assert_eq!(copied(&mut app, 'a').0, "0x7f0000002113");
    assert_eq!(copied(&mut app, 'g').0, "with language c -- watch *(char (*)[8])0x7f0000002110");
    assert!(app.hex.is_some(), "it stays open");
}

/// The selected row of each tab's list is what there is to copy there, and on
/// the map also the range selected.
#[test]
fn each_tab_has_its_own_to_copy() {
    let mut app = program();
    app.jump_to(NODE);
    press(&mut app, 'v');
    press(&mut app, 'l');
    assert_eq!(copied(&mut app, 'r').0, "0x7f0000001010-0x7f0000001030");
    app.tab = Tab::Mappings;
    assert_eq!(copied(&mut app, 'n').0, "/usr/bin/demo");
    app.mappings.selected = 1;
    assert_eq!(copied(&mut app, 'a').0, "0x7f0000000000");
    assert_eq!(copied(&mut app, 'r').0, "0x7f0000000000-0x7f0000200000");
    assert_eq!(copied(&mut app, 's').0, "map_tiles tiles.c:44 ← main demo.c:60");
    app.tab = Tab::Sites;
    assert_eq!(copied(&mut app, 'n').0, "make_buffer(unsigned long)");
    assert_eq!(copied(&mut app, 's').0, "make_buffer ← main ← …");
    app.sites.selected = 1;
    press(&mut app, 'l');
    press(&mut app, 'j');
    assert_eq!(copied(&mut app, 's').0, "make_node ← build ← main", "the path's line has one thing to copy");
    app.tab = Tab::Threads;
    assert_eq!(copied(&mut app, 'a').0, "100", "nothing more is known of the main thread");
    app.threads.selected = 1;
    assert_eq!(copied(&mut app, 'a').0, "0x7f008001f000");
    assert_eq!(copied(&mut app, 'r').0, "0x7f0080000000-0x7f0080020000");
    assert_eq!(copied(&mut app, 't').0, "101");
    // What a pointer scan found: where the pointer is, and the block around it.
    let hit = PointerHit { holder: Holder::Memory(BUFFER + 0x40), value: NODE };
    app.findings = Some(FindingsView {
        what: FindingsKind::WhoPoints { start: NODE, end: NODE + 24 },
        state: FindingsState::Done(Found::Pointers(Pointers { hits: vec![hit], ..Pointers::default() })),
        selected: 0,
        stacks: Default::default(),
    });
    app.tab = Tab::Events;
    assert_eq!(copied(&mut app, 'a').0, "0x7f0000002050");
    assert_eq!(copied(&mut app, 'b').0, "0x7f0000002010, 4000 bytes, make_buffer buffer.c:7, thread 100 demo");
    assert_eq!(copied(&mut app, 'g').0, "with language c -- watch *(char (*)[32])0x7f0000002050");
    app.findings = None;
    let freed = Event {
        ts_ns: 4 * S,
        tid: 101,
        src: Source::Agent,
        body: Body::Realloc { old: NODE, new: BUFFER, size: 48, begin_ns: 0, stack: 1 },
    };
    let state = BiographyState::Done(Biography { total: 1, events: vec![(0, freed)], ..Biography::default() });
    app.biography = Some(BiographyView { start: NODE, end: NODE + 24, state, selected: usize::MAX });
    assert_eq!(copied(&mut app, 'a').0, "0x7f0000001010");
    assert_eq!(copied(&mut app, 's').0, "make_node (inlined) node.h:12 ← build demo.c:30 ← main demo.c:60");
    // The blocks lie in a mapping of their own.
    let mut without_arenas = program();
    without_arenas.tab = Tab::Heap;
    assert_eq!(copied(&mut without_arenas, 'a').0, "0x7f0000000000");
    // An arena comes before them.
    let perms = Perms::parse("rw-p").unwrap();
    let kind = classify(perms, 0, None);
    let (start, end) = (REGION, REGION + (64 << 20));
    let region = Vma { start, end, perms, offset: 0, dev: (0, 0), inode: 0, kind, name: None };
    app.ingest(Message::Events(vec![Event::new(5 * S, Source::ProcPoll, Body::map(region))]));
    app.tab = Tab::Heap;
    assert_eq!(copied(&mut app, 'a').0, "0x7f1000000000");
    app.heap.selected = 1;
    assert_eq!(copied(&mut app, 'a').0, "0x7f0000000000");
}
