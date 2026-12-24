//! A core file's session on an in-memory terminal: what ended the program is on
//! the first screen, the map starts there, and nothing claims what no core file
//! says. The file itself is stood in for by what the command would say of one:
//! `mlv-proc` reads files, and `mlv-testbed` compares real ones with live
//! programs.

use std::collections::BTreeSet;
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mlv_core::leaks::keepers::Keepers;
use mlv_core::leaks::moment::HeapAsker;
use mlv_core::leaks::{self, KnownHeap};
use mlv_core::memory::MemoryReader;
use mlv_core::pointers::{PointerHit, PointerScanner, Pointers, Reachability};
use mlv_core::search::{ContentSearcher, Hit, LeftOut, Pattern, Step};
use mlv_core::vma::classify;
use mlv_core::walk::{Chunk, ChunkState, HeapWalk, WalkedArena};
use mlv_core::{Body, Collector, Event, FrameName, Message, Perms, Source, SourceLine, Vma};
use mlv_tui::app::Tab;
use mlv_tui::corestack::{CoreFrame, CoreStack};
use mlv_tui::coreview::{CoreMap, CoreThread, CoreView};
use mlv_tui::palette::ColorMode;
use mlv_tui::{App, TargetSummary, ui};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::style::Color;

const EXE: u64 = 0x5555_5555_4000;
const HEAP: u64 = 0x5555_5557_0000;
const LOST: u64 = 0x7f00_0000_0000;
const CRASHED: u64 = 0x7f00_0080_0000;
const LIBC: u64 = 0x7f00_1000_0000;
const LIBSTDCPP: u64 = 0x7f00_1040_0000;
const VDSO: u64 = 0x7f00_1060_0000;
const STACK: u64 = 0x7ffc_0000_0000;
const SP: u64 = CRASHED + 0x7f_ee60;

/// A mapping of the program, with its permissions as the file tells them, the
/// bytes it holds, those read from the file mapped, and why the others are not
/// known.
struct Map {
    start: u64,
    end: u64,
    access: &'static [u8; 3],
    name: &'static str,
    held: u64,
    from_file: u64,
    missing: Option<&'static str>,
}

const fn map(start: u64, len: u64, access: &'static [u8; 3], name: &'static str, held: u64, from_file: u64) -> Map {
    Map { start, end: start + len, access, name, held, from_file, missing: None }
}

const ANOTHER: Option<&str> = Some("left out; the file at its path is a different one");

const MAPS: [Map; 10] = [
    map(EXE, 0x2000, b"r--", "/usr/bin/demo", 0x1000, 0x1000),
    map(EXE + 0x2000, 0x3000, b"r-x", "/usr/bin/demo", 0, 0x3000),
    map(HEAP, 0x21000, b"rw-", "[heap]", 0x21000, 0),
    Map { missing: Some("gdb could not read this and wrote zeros"), ..map(LOST, 8 << 20, b"rw-", "", 0, 0) },
    map(CRASHED, 8 << 20, b"rw-", "", 8 << 20, 0),
    map(CRASHED + (8 << 20), 64 << 20, b"?--", "", 64 << 20, 0),
    Map { missing: ANOTHER, ..map(LIBC, 0x18_0000, b"r-x", "/usr/lib/libc.so.6", 0, 0) },
    map(LIBSTDCPP, 0x10_0000, b"r-x", "/usr/lib/libstdc++.so.6.0.35", 0, 0x10_0000),
    map(VDSO, 0x2000, b"r-x", "[vdso]", 0x2000, 0),
    map(STACK, 0x21000, b"rw-", "[stack]", 0x21000, 0),
];

/// The memory the file holds: each byte the low one of its address, but for a
/// page of the crashed thread's stack that is a hole.
struct Held;

const HOLE: u64 = CRASHED + 0x10_0000;

impl MemoryReader for Held {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize, String> {
        let end = addr + buf.len() as u64;
        if !known().iter().any(|&(s, e)| s <= addr && end <= e) {
            return Err("not in the core file".into());
        }
        for (i, b) in buf.iter_mut().enumerate() {
            let at = addr + i as u64;
            *b = if (HOLE..HOLE + 4096).contains(&at) { 0 } else { at as u8 };
        }
        Ok(buf.len())
    }

    fn written(&self, start: u64, end: u64) -> Option<Vec<(u64, u64)>> {
        Some(if HOLE <= start && end <= HOLE + 4096 { Vec::new() } else { vec![(start, end)] })
    }
}

fn known() -> Vec<(u64, u64)> {
    MAPS.iter().filter(|m| m.missing.is_none()).map(|m| (m.start, m.end)).collect()
}

/// A scan whose result is known beforehand.
struct Scans;

const NOT_HELD: LeftOut = LeftOut { swapped: 0, unreadable: 0, unknown: 8 << 20 };

impl PointerScanner for Scans {
    fn who_points(&self, start: u64, _: u64, _: usize) -> Result<Pointers, String> {
        let hits = vec![PointerHit { holder: mlv_core::pointers::Holder::Memory(HEAP + 0x10), value: start }];
        Ok(Pointers { hits, left_out: NOT_HELD, ..Pointers::default() })
    }

    fn reachability(&self, heap: &KnownHeap, _: Option<&HeapAsker>) -> Result<Reachability, String> {
        let (unreachable, with_them) = (heap.blocks[..1].to_vec(), vec![leaks::Held::default()]);
        let blocks = heap.blocks.len();
        let mut keepers = Keepers::default();
        keepers.live = leaks::Held { bytes: 112, blocks: 2 };
        keepers.leaked = leaks::Held { bytes: 24, blocks: 1 };
        let keepers = Arc::new(keepers);
        Ok(Reachability { unreachable, with_them, blocks, left_out: NOT_HELD, keepers, ..Reachability::default() })
    }
}

/// A program that SIGSEGV ended at 0x10, in a second thread.
fn session() -> App {
    let mut app = App::new(TargetSummary {
        pid: 4242,
        name: "demo".into(),
        cmdline: "./demo --level 3".into(),
        arch: "x86_64".into(),
        page_size: 4096,
        ..TargetSummary::default()
    });
    app.truecolor = true;
    let event = |body| Event::new(1, Source::ProcPoll, body);
    let mut events: Vec<Event> = Vec::new();
    for (i, &Map { start, end, access, name, .. }) in MAPS.iter().enumerate() {
        let [read, write, exec] = [0, 1, 2].map(|i| access[i] != b'-' && access[i] != b'?');
        let perms = Perms { read, write, exec, shared: false };
        let inode = if name.starts_with('/') { i as u64 + 1 } else { 0 };
        let name = Some(name).filter(|n| !n.is_empty());
        let kind = classify(perms, inode, name);
        let name = name.map(Arc::from);
        events.push(event(Body::map(Vma { start, end, perms, offset: 0, dev: (0, 0), inode, name, kind })));
    }
    let threads = [(4243, EXE + 0x2345, SP), (4242, LIBC + 0x1234, STACK + 0x20000)];
    for (tid, _, sp) in threads {
        let name = if tid == 4242 { "demo" } else { "" };
        events.push(event(Body::ThreadStart { tid, name: name.into() }));
        events.push(event(Body::StackPointer { tid, sp }));
    }
    app.ingest(Message::Events(events));
    let mappings = MAPS.iter().map(|m| CoreMap {
        start: m.start,
        end: m.end,
        // The file's first byte is at `EXE`, as its addresses have it.
        bias: if m.name == "/usr/bin/demo" { EXE } else { m.start },
        access: *m.access,
        as_loaded: m.start == EXE,
        held: m.held,
        from_file: m.from_file,
        missing: m.missing.map(Arc::from),
    });
    let threads = threads.iter().enumerate().map(|(i, &(tid, ip, sp))| CoreThread {
        tid,
        ip,
        sp,
        stack: i as u32 + 1,
        walked: Arc::default(),
        regs: (0..16).map(|i| if i == 1 { HEAP + 0x18 } else { 0x10 }).collect(),
    });
    app.with_memory(Box::new(Held)).with_pointer_scanner(Arc::new(Scans)).with_core(CoreView {
        file: "core.4242".into(),
        writer: "the kernel",
        signal: Some("SIGSEGV at 0x10".into()),
        what: "SIGSEGV (11) at 0x10 ended the program: no memory is mapped there (SEGV_MAPERR)".into(),
        aborted: None,
        said: Arc::default(),
        more: Vec::new(),
        start: Some((SP, "the stack pointer of the thread, because nothing is mapped at 0x10".into())),
        mappings: mappings.collect(),
        omits: false,
        known: known(),
        threads: threads.collect(),
        registers: &[
            "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
            "r15",
        ],
        missing: vec!["the file is cut short: it has only 10 MiB of 72 MiB".into()],
        elsewhere: vec!["demo: /home/me/cores/demo".into()],
    })
}

/// The walk of the heap, as it comes once the interface is up: blocks of 24 and
/// 88 bytes, at [`HEAP`] + 0x10 and + 0x30.
fn walk() -> Message {
    walk_of(Vec::new())
}

/// The same walk, with malloc's records of `arenas`.
fn walk_of(arenas: Vec<WalkedArena>) -> Message {
    let chunk = |addr, size, state| Chunk { addr, size, state };
    let chunks = vec![
        chunk(HEAP, 0x20, ChunkState::InUse),
        chunk(HEAP + 0x20, 0x60, ChunkState::InUse),
        chunk(HEAP + 0x80, 0x20f80, ChunkState::Top),
    ];
    let regions = vec![(HEAP, HEAP + 0x21000)];
    let walk = HeapWalk { regions, chunks, arenas, glibc: "2.43".into(), ..HeapWalk::default() };
    Message::Events(vec![Event::new(1, Source::Walker, Body::HeapWalk(Arc::new(walk)))])
}

/// The functions at an instruction, innermost first: name, file and line.
type Functions = &'static [(&'static str, &'static str, u32)];

/// Gives the thread at `i` the call stack `frames`, as the command does once it
/// has followed it: the instruction of each, its size, with the return address
/// in its last eight bytes, and its functions: a signal's frame by the name of
/// the code its handler returns to. `cut` is why it ends early.
fn follow(app: &mut App, i: usize, frames: &[(u64, u64, Functions)], cut: Option<&str>) {
    let t = &app.core.as_ref().unwrap().threads[i];
    let (mut sp, id) = (t.sp, t.stack);
    let on_stack = frames.iter().enumerate().map(|(i, &(ip, size, functions))| {
        let frame = CoreFrame {
            ip,
            sp,
            end: sp + size,
            returns_at: if i + 1 < frames.len() { sp + size - 8 } else { 0 },
            signal: matches!(functions, [("__restore_rt", ..)]),
        };
        sp += size;
        frame
    });
    t.walked.set(CoreStack::new(on_stack.collect(), cut.map(String::from))).expect("followed once");
    let name = |&(ip, _, functions): &(u64, u64, Functions)| {
        let line = |&(function, file, line): &(&str, &str, u32)| SourceLine {
            function: function.into(),
            file: Some(file.into()),
            line,
        };
        FrameName::new(functions.iter().map(line).collect()).unwrap_or_else(|| format!("{ip:#x}").into())
    };
    let ips = frames.iter().map(|f| f.0).collect();
    let bodies = [
        Body::Stack { id, frames: ips, cut: cut.is_some() },
        Body::StackNames { id, names: frames.iter().map(name).collect() },
    ];
    app.ingest(Message::Events(bodies.map(|body| Event::new(1, Source::ProcPoll, body)).into()));
}

/// The stack of the thread that crashed: a function with one inlined in it, its
/// caller, and the C library's start of a thread, the first of which no file
/// names.
const FRAMES: [(u64, u64, Functions); 4] = [
    (EXE + 0x2345, 0x30, &[("Node::set(int)", "src/node.h", 12), ("read_null(int)", "src/demo.c", 18)]),
    (EXE + 0x2400, 0x10, &[("load(char const*)", "src/demo.c", 31)]),
    (LIBC + 0x9000, 0xe0, &[]),
    (LIBC + 0x1_3000, 8, &[("clone3", "clone3.S", 78)]),
];

fn render(app: &mut App, w: u16, h: u16) -> String {
    let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
    term.draw(|f| ui::draw(f, app)).unwrap();
    let buf = term.backend().buffer().clone();
    let mut out = String::new();
    for y in 0..h {
        for x in 0..w {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

/// The color of `text` on the screen.
fn color(app: &mut App, text: &str) -> Color {
    let mut term = Terminal::new(TestBackend::new(120, 44)).unwrap();
    term.draw(|f| ui::draw(f, app)).unwrap();
    let buf = term.backend().buffer();
    let cells = buf.content().windows(text.chars().count());
    let at = cells.map(|w| w.iter().map(|c| c.symbol()).collect::<String>()).position(|shown| shown == text);
    buf.content()[at.unwrap_or_else(|| panic!("{text:?} is not on the screen"))].fg
}

/// The background of the first row of a table that starts with `text`.
fn background(app: &mut App, text: &str) -> Color {
    let mut term = Terminal::new(TestBackend::new(120, 44)).unwrap();
    term.draw(|f| ui::draw(f, app)).unwrap();
    let buf = term.backend().buffer();
    let starts = |y: &u16| text.chars().zip(1..).all(|(c, x)| buf[(x, *y)].symbol() == c.to_string());
    let y = (0..44).find(starts).unwrap_or_else(|| panic!("no row starts with {text:?}"));
    buf[(1, y)].bg
}

fn press(app: &mut App, key: KeyCode) {
    app.handle_key(KeyEvent::from(key));
}

/// The first screen says which signal it was, at what address and in which
/// thread, and the map's cursor is at that thread's stack, where the hex view
/// then opens at the very address. `E` comes back from elsewhere.
#[test]
fn a_crash_is_on_the_first_screen() {
    let mut app = session();
    for (w, h) in [(120, 44), (80, 24)] {
        let s = render(&mut app, w, h);
        assert!(s.contains("■ SIGSEGV at 0x10"), "{s}");
        assert!(s.contains("SIGSEGV (11) at 0x10 ended the program: no memory is mapped there"), "{s}");
        assert!(s.contains("thread 4243 was in demo+0x2345"), "{s}");
    }
    let cell = app.cursor_cell().unwrap();
    assert!((cell.0..cell.1).contains(&SP), "{cell:x?}");
    press(&mut app, KeyCode::Char('x'));
    assert_eq!(app.hex.as_ref().map(|h| h.cursor), Some(SP));
    press(&mut app, KeyCode::Esc);
    press(&mut app, KeyCode::Home);
    press(&mut app, KeyCode::Char('2'));
    press(&mut app, KeyCode::Char('E'));
    assert_eq!((app.tab, app.cursor_cell()), (Tab::Map, Some(cell)));
    // Followed and named, the code the thread was in comes with its file and
    // line, and with what had called it.
    follow(&mut app, 0, &FRAMES, None);
    let s = render(&mut app, 120, 44);
    assert!(s.contains("thread 4243 was in Node::set (inlined) node.h:12 (demo+0x2345), at 0x555555556345"), "{s}");
    assert!(s.contains("called by read_null demo.c:18 ← load demo.c:31 ← libc.so.6+0x9000 ← clone3  "), "{s}");
    // On two lines, the stack has the thread's.
    let s = render(&mut app, 80, 24);
    assert!(s.contains("│ thread 4243: Node::set node.h:12 ← read_null demo.c:18 ← … "), "{s}");
}

/// A program that glibc ends itself has the C library's functions on top of its
/// own: where there is no room for all, those are counted, and the program's
/// own code is there at every width.
#[test]
fn the_programs_own_code_is_among_the_callers() {
    let mut app = session();
    let libc = |i: u64, name: Functions| (LIBC + 0x100 * i, 0x20, name);
    let frames = [
        libc(1, &[("__pthread_kill_implementation", "nptl/pthread_kill.c", 44)]),
        libc(2, &[("raise", "raise.c", 26)]),
        libc(3, &[("abort", "abort.c", 77)]),
        libc(4, &[("malloc_printerr", "malloc.c", 5341)]),
        (
            EXE + 0x2345,
            0x30,
            &[("std::vector<int>::~vector()", "stl_vector.h", 733), ("drop(Node*)", "src/node.c", 24)],
        ),
        (EXE + 0x2400, 0x10, &[("main", "src/demo.c", 31)]),
    ];
    follow(&mut app, 0, &frames, None);
    for (width, callers) in [
        (200, "raise ← abort ← malloc_printerr ← std::vector<int>::~vector ← drop node.c:24 ← main demo.c:31 "),
        (90, "3 functions of libc.so.6 ← std::vector<int>::~vector ← drop node.c:24 ← … "),
        (80, "4 functions of libraries ← drop node.c:24 ← main demo.c:31 "),
        (60, "4 functions of libraries ← drop node.c:24 ← … "),
    ] {
        let s = render(&mut app, width, 44);
        assert!(s.contains(&format!("called by {callers}")), "{callers:?} at {width} in\n{s}");
    }
    let s = render(&mut app, 80, 24);
    assert!(s.contains("thread 4243: 5 functions of libraries ← drop node.c:24 ← … (1 more: ? Home)"), "{s}");
    // With nothing more to say, the line has room for one more.
    app.core.as_mut().unwrap().missing.clear();
    let s = render(&mut app, 80, 24);
    assert!(s.contains("thread 4243: 5 functions of libraries ← drop node.c:24 ← main demo.c:31 "), "{s}");
    // An exception that nothing caught: C++'s library has functions without a
    // name, and some of its code is in the program, inlined or not.
    let mut app = session();
    let uncaught = [
        frames[0],
        frames[2],
        (LIBSTDCPP + 0x3275, 0x20, &[][..]),
        (LIBSTDCPP + 0x4901, 0x20, &[("__cxa_throw", "", 0)]),
        (EXE + 0x2100, 0x20, &[("__throw_it<int>(int)", "/usr/include/c++/15/bits/throw.h", 8)]),
        (EXE + 0x2400, 0x10, &[("check(int)", "src/demo.c", 31)]),
    ];
    follow(&mut app, 0, &uncaught, None);
    let s = render(&mut app, 90, 44);
    assert!(s.contains("called by 3 functions of libraries ← __throw_it<int> ← check demo.c:31 "), "{s}");
    press(&mut app, KeyCode::Char('4'));
    let s = render(&mut app, 120, 44);
    assert!(s.contains("check demo.c:31"), "{s}");
    let libraries = color(&mut app, "abort abort.c:77");
    for theirs in ["libstdc++.so.6.0.35+0x3275", "__cxa_throw", "__throw_it<int> throw.h:8"] {
        assert_eq!(color(&mut app, theirs), libraries, "{theirs}");
    }
    assert_ne!(color(&mut app, "check demo.c:31"), libraries);
    // Where a function does not fit, one sees that its name goes on; narrower
    // still, the border says who had called it. In the stack it has its place
    // before the addresses.
    let s = render(&mut app, 80, 44);
    assert!(s.contains(" __pthread_kill_implemen… check demo.c:31 "), "{s}");
    assert!(s.contains("│0  __pthread_kill_implementation pthread_kill.c:44 "), "{s}");
    assert!(s.contains("└ not shown: in · instruction ─"), "{s}");
    let s = render(&mut app, 66, 44);
    assert!(s.contains("└ selected: called from check demo.c:31 ─"), "{s}");
    // Without its own code there is nothing to count them for, and what called
    // the last one is not known.
    let mut app = session();
    follow(&mut app, 0, &frames[..4], Some("libc.so.6 has no unwind information for this code"));
    assert!(render(&mut app, 120, 44).contains("called by raise ← abort ← malloc_printerr ← ? "));
    app.tab = Tab::Threads;
    let s = render(&mut app, 120, 44);
    assert!(panel(&s, "threads · 2")[1].ends_with(" ?"), "the program's own code was not reached:\n{s}");
    // Where not even the first caller is known, the reason is there instead.
    let mut app = session();
    follow(&mut app, 0, &frames[..1], Some("the core file does not have the stack at 0x7f0000ffee80"));
    let s = render(&mut app, 120, 44);
    assert!(
        s.contains("memlive does not know what called it: the core file does not have the stack at 0x7f0000ffee80"),
        "{s}"
    );
    // No code of the program's is where a bad pointer led: what called it is.
    let mut app = session();
    app.core.as_mut().unwrap().threads[0].ip = 0x1234;
    follow(&mut app, 0, &[(0x1234, 8, &[]), FRAMES[1], FRAMES[3]], None);
    assert!(render(&mut app, 80, 24).contains("thread 4243: 0x1234 ← load demo.c:31 ← clone3 "));
    app.tab = Tab::Threads;
    let s = render(&mut app, 120, 44);
    let row = words(panel(&s, "threads · 2")[1]).join(" ");
    assert!(row.ends_with("nothing is mapped there load demo.c:31"), "{s}");
}

/// The kernel calls a signal's handler: its frame is a signal in the chain and
/// in the stack, whatever the code is called that the handler returns to, and
/// what the signal interrupted follows.
#[test]
fn a_signal_is_among_the_callers() {
    let mut app = session();
    let s = render(&mut app, 120, 44);
    assert!(s.contains("│ called by …  "), "the line has its place before the stack is known:\n{s}");
    let crashed: [(u64, u64, Functions); 4] = [
        (LIBC + 0x300, 0x20, &[("abort", "abort.c", 77)]),
        (EXE + 0x2100, 0x20, &[("on_signal(int)", "src/demo.c", 40)]),
        (LIBC + 0x200, 0x100, &[("__restore_rt", "libc_sigaction.c", 0)]),
        (EXE + 0x2345, 0x20, &[("read_null(int)", "src/demo.c", 18)]),
    ];
    follow(&mut app, 0, &crashed, None);
    // The other thread asks the kernel's own code for the time.
    let asks: [(u64, u64, Functions); 2] =
        [(VDSO + 0x900, 0x10, &[("__vdso_gettimeofday", "", 0)]), (EXE + 0x2400, 0x10, &[("main", "src/demo.c", 60)])];
    follow(&mut app, 1, &asks, None);
    let s = render(&mut app, 120, 44);
    assert!(s.contains("│ called by on_signal demo.c:40 ← a signal ← read_null demo.c:18  "), "{s}");
    press(&mut app, KeyCode::Char('4'));
    let s = render(&mut app, 120, 44);
    let stack = panel(&s, "call stack of thread 4243");
    assert!(stack[3].starts_with("2  signal: the kernel called the function above "), "{s}");
    assert!(panel(&s, "threads · 2")[2].ends_with(" main demo.c:60"), "{s}");
}

/// What glibc said before it ended the program takes the place of the usual
/// reasons, as soon as it is known. Before another signal, it is a line of its
/// own.
#[test]
fn glibcs_own_message_says_why() {
    const SAID: &str = "free(): double free detected in tcache 2";
    let mut app = session();
    let core = app.core.as_mut().unwrap();
    core.what = "SIGABRT (6) ended the program: it called abort() (a damaged heap, perhaps)".into();
    core.aborted = Some("SIGABRT (6) ended the program".into());
    let said = core.said.clone();
    assert!(render(&mut app, 80, 24).contains("ended the program: it called abort() (a damaged heap, perhaps) "));
    said.set(SAID.into()).unwrap();
    for (w, h) in [(80, 24), (120, 44)] {
        let s = render(&mut app, w, h);
        assert!(s.contains(&format!("│ SIGABRT (6) ended the program: \"{SAID}\" ")), "{s}");
    }
    let mut app = session();
    app.core.as_ref().unwrap().said.set(SAID.into()).unwrap();
    let s = render(&mut app, 120, 44);
    assert!(s.contains("SIGSEGV (11) at 0x10 ended the program: no memory is mapped there"), "{s}");
    assert!(s.contains(&format!("before that, glibc printed \"{SAID}\"")), "{s}");
}

/// What the file lacks is in the panel, before where the map starts, and counted
/// where there is no room; the header counts it as a message until Help has
/// shown it.
#[test]
fn what_is_missing_is_said() {
    let mut app = session();
    let s = render(&mut app, 120, 44);
    let place = |text: &str| s.find(text).unwrap_or_else(|| panic!("{text:?} in\n{s}"));
    assert!(place("the file is cut short: it has only 10 MiB of 72 MiB") < place("the map starts at 0x7f0000ffee60"));
    let s = render(&mut app, 80, 24);
    assert!(s.contains("(1 more: ? Home)"), "{s}");
    // The callers are in the thread's line, and no line of their own is missed.
    follow(&mut app, 0, &[(EXE + 0x2345, 0x20, &[("read_null(int)", "src/demo.c", 18)])], None);
    let s = render(&mut app, 80, 24);
    assert!(s.contains("│ thread 4243: read_null demo.c:18 (1 more: ? Home)"), "{s}");
}

/// No screen, wide or narrow, says what no core file tells: whether memory was
/// in RAM, how much the program used, when anything happened, who allocated a
/// block, which mappings were private.
#[test]
fn nothing_claims_what_a_core_file_does_not_say() {
    const CLAIMS: [&str; 21] = [
        "LIVE",
        "RSS",
        "peak",
        "swap",
        "resident",
        "not scanned",
        "no page scanned",
        "unscanned",
        "from the heap walk",
        "before tracing",
        "traced",
        "+0.0s",
        " old",
        "inode",
        "rw-p",
        "r--p",
        "r-xp",
        "---p",
        "W walks",
        "recording",
        "stopped",
    ];
    // Where "in RAM" is said not to be known, or a column without values is
    // explained.
    const IN_RAM: [&str; 3] = [
        "in RAM: a core file does not say",
        "which pages were in RAM",
        "A core file does not say how much of that was in RAM.",
    ];
    let mut app = session();
    let check = |app: &mut App, at: &str| {
        for (w, h) in [(180, 60), (80, 24)] {
            let s = render(app, w, h);
            for claim in CLAIMS {
                assert!(!s.contains(claim), "{at} says {claim:?}:\n{s}");
            }
            let words = s.split_whitespace().collect::<Vec<_>>().join(" ");
            let others = IN_RAM.iter().fold(words, |words, known| words.replace(known, ""));
            assert!(!others.contains("in RAM"), "{at}:\n{s}");
        }
    };
    for walked in [false, true] {
        if walked {
            app.ingest(walk());
        }
        for tab in Tab::ALL.into_iter().filter(|t| *t != Tab::Help) {
            app.tab = tab;
            check(&mut app, &format!("{tab:?}"));
        }
        app.tab = Tab::Map;
        let modes = if walked { 5 } else { 3 };
        for _ in 0..modes {
            press(&mut app, KeyCode::Char('c'));
            for Map { start, .. } in MAPS {
                app.jump_to(start + 0x20);
                let at = format!("{:?} at {start:#x}", app.color_mode);
                check(&mut app, &at);
                press(&mut app, KeyCode::Char('x'));
                check(&mut app, &format!("{at} in the hex view"));
                press(&mut app, KeyCode::Esc);
            }
        }
        assert_eq!(app.color_mode, ColorMode::Kind, "the modes of a core file come around after {modes}");
    }
    // Zoomed in, the inspector lists the blocks.
    app.grid.bytes_per_cell = 4096;
    app.grid.fit = false;
    app.jump_to(HEAP + 0x10);
    let s = render(&mut app, 180, 60);
    assert!(s.contains("0x555555570010 24B in use"), "{s}");
    check(&mut app, "the inspector");
    // Zoomed out, it gives the totals of a cell.
    app.grid.bytes_per_cell = 1 << 20;
    app.jump_to(HEAP);
    let s = render(&mut app, 180, 60);
    assert!(s.contains("heap    112B in 2 blocks"), "{s}");
    check(&mut app, "the totals of a cell");
}

/// On a narrow terminal, the two lines under the map say what the file tells of
/// the cursor's cell, or of the byte under the hex view's cursor, and why
/// contents are not known.
#[test]
fn the_lines_under_a_narrow_map_say_what_is_known() {
    let mut app = session();
    app.ingest(walk());
    app.grid.bytes_per_cell = 4096;
    app.grid.fit = false;
    // `g` takes the cursor of the map, or of the hex view, to an address.
    let lines = |app: &mut App, at: u64| -> [String; 2] {
        press(app, KeyCode::Char('g'));
        format!("{at:x}").chars().for_each(|c| press(app, KeyCode::Char(c)));
        press(app, KeyCode::Enter);
        let s = render(app, 80, 24);
        [17, 18].map(|y| s.lines().nth(y).unwrap().trim().to_string())
    };
    let legend = |app: &mut App| render(app, 80, 24).lines().nth(16).unwrap().to_string();
    let [place, contents] = lines(&mut app, LIBC + 0x4_0000);
    assert!(legend(&mut app).starts_with("└ kind (c)  ███ code  ███ stack  ?? not known  ─"), "{}", legend(&mut app));
    assert_eq!(place, "0x7f0010040000 · libc.so.6 · 1.5 MiB r-x · 1.5M not known · code");
    assert_eq!(contents, "looks ?? code · contents not known");
    let [place, contents] = lines(&mut app, HEAP);
    assert_eq!(place, "0x555555570000 · [heap] · 132 KiB rw- · heap");
    assert!(contents.ends_with(" · block 1 of 2 (i) 24B"), "{contents}");
    press(&mut app, KeyCode::Char('x'));
    let [place, contents] = lines(&mut app, LIBC + 0x4_0000);
    assert_eq!(place, "0x7f0010040000 · libc.so.6 · 1.5 MiB r-x");
    assert_eq!(contents, "page not known: left out; the file at its path is a different one");
    assert!(!legend(&mut app).contains("??"), "the hex view draws no cells: {}", legend(&mut app));
    for omits in [false, true] {
        app.core.as_mut().unwrap().omits = omits;
        let what = if omits { "listed" } else { "mapped" };
        assert_eq!(lines(&mut app, LIBC - 1), [format!("0x7f000fffffff · nothing is {what} here"), String::new()]);
    }
    // Whose frames lie on a stack: of the byte, of a small cell and of a large
    // one, which names the first and the last where there is room.
    follow(&mut app, 0, &FRAMES, None);
    let [place, _] = lines(&mut app, SP + 0x38);
    assert_eq!(place, "0x7f0000ffee98 · frame #2 load demo.c:31 · [anon] · 8 MiB rw-");
    press(&mut app, KeyCode::Char('x'));
    let [_, contents] = lines(&mut app, SP);
    assert_eq!(contents, "looks ██ stack · frames #1 to #4 · read_null demo.c:18 to clone3 clone3.S:78");
    app.grid.bytes_per_cell = 16;
    let [_, contents] = lines(&mut app, SP + 0x38);
    assert_eq!(contents, "looks ██ stack · all mapped · frame #2 load demo.c:31");
}

/// A mapping shows what of it is known and why the rest is not; on the map a
/// cell of which nothing is known is drawn `??`, and the hex view gives the
/// reason instead of bytes.
#[test]
fn contents_not_known_are_shown_as_such() {
    let mut app = session();
    render(&mut app, 120, 44);
    app.jump_to(LIBC + 0x4_0000);
    let s = render(&mut app, 120, 44);
    let row = s.lines().find(|l| l.contains("7f0010000000")).unwrap_or_else(|| panic!("{s}"));
    assert!(row.contains("??"), "{row}");
    for text in ["r-x", "1.5M not known", "left out; the file at its path", "?? contents not in the core file"] {
        assert!(s.contains(text), "{text:?} in\n{s}");
    }
    press(&mut app, KeyCode::Char('x'));
    let s = render(&mut app, 120, 44);
    assert!(s.contains("·· ·· ·· ··") && s.contains("not known"), "{s}");
    press(&mut app, KeyCode::Esc);
    // Bytes the file holds read as they are, whichever page they are on.
    app.jump_to(HEAP + 0x10);
    press(&mut app, KeyCode::Char('x'));
    let s = render(&mut app, 120, 44);
    assert!(s.contains("10 11 12 13 14 15 16 17"), "{s}");
    press(&mut app, KeyCode::Esc);
    // A hole says what it can be.
    app.jump_to(HOLE + 0x40);
    press(&mut app, KeyCode::Char('x'));
    let s = render(&mut app, 120, 44);
    assert!(s.contains("page    zeros: not in the core file") && s.contains("(never used, or a guard page)"), "{s}");
}

/// No core file says what was in RAM. `U` shows the memory whose contents it tells
/// instead, and says so.
#[test]
fn only_what_the_file_tells_has_a_cell() {
    let mut app = session();
    render(&mut app, 80, 24);
    press(&mut app, KeyCode::Char('U'));
    let s = render(&mut app, 80, 24);
    assert!(s.contains(" only what the core file knows · 73.3M · "), "{s}");
    assert!(s.contains("│not shown: 9.5M not in the core file"), "{s}");
    // The stack of the second thread is one by its stack pointer.
    let stacks = s.lines().find(|line| line.starts_with("│stacks ")).unwrap();
    assert!(stacks.ends_with(" 8.1M │"), "{s}");
    let layout = app.layout();
    for m in &MAPS {
        let shown = [m.start, m.end - 1].map(|addr| layout.line_of_addr(addr).is_some());
        assert_eq!(shown, [m.missing.is_none(); 2], "{:#x} {}", m.start, m.name);
    }
    assert!(layout.line_of_addr(app.grid.cursor.unwrap()).is_some(), "the crashed thread's stack is known");
    press(&mut app, KeyCode::Char('U'));
    let back = "the map shows the whole address space again (U: only what the core file knows)";
    assert_eq!(app.status(), Some(back));
}

/// The hex view is too narrow for all of its title, at 80 columns and beside
/// the inspector at 120: it loses whole parts.
#[test]
fn the_hex_views_title_loses_whole_parts() {
    let mut app = session();
    press(&mut app, KeyCode::Char('x'));
    for (w, end) in [(80, "Backspace back ─"), (120, "Backspace back ─"), (150, "· g go to ─")] {
        let s = render(&mut app, w, 44);
        let title = s.lines().nth(3).unwrap();
        assert!(title.contains("memory in the core file · hjkl move") && title.contains(end), "{title}");
    }
}

/// The Heap tab says what a core file tells of the heap, and leaves out what no
/// core file does: how much of it was in RAM.
#[test]
fn the_heap_tab_keeps_what_the_file_tells() {
    let mut app = session();
    app.tab = Tab::Heap;
    let words = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
    let s = render(&mut app, 80, 24);
    let start = "malloc has at least 132K from the system. memlive does not know how much of it is in use. ";
    let reading = format!("{start}memlive is still reading the heap in this core file.");
    assert!(words(&s).contains(&reading), "before the walk:\n{s}");
    let mut unread = session();
    unread.tab = Tab::Heap;
    let why = "memlive cannot read the heap: this program uses musl";
    unread.ingest(Message::warning(1, Collector::Walker, why));
    let s = render(&mut unread, 80, 24);
    assert!(words(&s).contains(&format!("{start}{why}. ")), "{s}");
    app.ingest(walk());
    let s = render(&mut app, 80, 24);
    let start = "malloc has 132K from the system: 112B in use, and 131.9K free. A core file does not say how much of \
                 that was in RAM.";
    assert!(words(&s).contains(start), "{s}");
    let header = s.lines().find(|l| l.contains("arena  ")).unwrap_or_else(|| panic!("{s}"));
    let columns: Vec<&str> = header.trim_matches('│').split("  ").map(str::trim).filter(|c| !c.is_empty()).collect();
    assert_eq!(columns, ["arena", "from system", "in use", "blocks", "free", "overhead", "frag"], "{s}");
    assert!(!s.contains("Press W"), "{s}");
}

/// Nobody walks the heap of a core file: what the Heap tab says of one names no
/// heap walk, whether memlive could read the arena or not.
#[test]
fn the_heap_tab_of_a_core_file_names_no_heap_walk() {
    let unread = "memlive does not know them, because it could not read this arena (see Help).";
    for (heaps, says) in [(vec![(HEAP, HEAP + 0x21000)], "end of the arena (top)"), (vec![], unread)] {
        let mut app = session();
        app.tab = Tab::Heap;
        let arena = WalkedArena {
            heaps,
            top: HEAP + 0x80,
            top_size: 0x20f80,
            system_mem: 0x21000,
            max_system_mem: 0x21000,
            ..WalkedArena::new(LIBC + 0x1000, true)
        };
        app.ingest(walk_of(vec![arena]));
        let s = render(&mut app, 120, 60);
        assert!(s.contains(says) && s.contains("peak: the most that the arena had from the system"), "{s}");
        assert!(!s.contains("heap walk"), "{s}");
    }
}

/// Where a file that can leave mappings out lists none, the map does not say
/// that nothing is mapped, nor the header how much was; Help says what is left
/// out.
#[test]
fn addresses_are_unlisted_where_the_file_may_omit_mappings() {
    for omits in [false, true] {
        let mut app = session();
        app.core.as_mut().unwrap().omits = omits;
        let s = render(&mut app, 120, 44);
        assert_eq!((s.contains("TiB unlisted"), s.contains("TiB unmapped")), (omits, !omits), "{s}");
        assert_eq!((s.contains("  listed "), s.contains("  VSZ ")), (omits, !omits), "{s}");
        // Nor do the inspector, the prompt for an address, and what a thread
        // was at.
        press(&mut app, KeyCode::Char('u'));
        press(&mut app, KeyCode::Char('g'));
        for c in "400000000000".chars() {
            press(&mut app, KeyCode::Char(c));
        }
        press(&mut app, KeyCode::Enter);
        app.core.as_mut().unwrap().threads[0].ip = 0x1234;
        let s = render(&mut app, 120, 44);
        let told = if omits { "listed" } else { "mapped" };
        for text in ["0x400000000000 is not", "nothing is", "was at 0x1234, where nothing is"] {
            assert!(s.contains(&format!("{text} {told}")), "{text:?} in\n{s}");
        }
        press(&mut app, KeyCode::Char('?'));
        press(&mut app, KeyCode::Home);
        assert_eq!(render(&mut app, 120, 60).contains("that the program excluded from core files"), omits);
    }
}

/// The mappings' table says how much of each is in the core file, from the file
/// mapped, or not known, with the permissions as told, and can be sorted by it.
#[test]
fn the_mappings_say_where_their_contents_are_from() {
    let mut app = session();
    app.tab = Tab::Mappings;
    let s = render(&mut app, 160, 44);
    let row = |s: &str, start: u64| -> Vec<String> {
        let start = format!("{start:012x}");
        let line = s.lines().find(|l| l.contains(&format!("│{start}")));
        line.unwrap_or_else(|| panic!("{start} in\n{s}")).split_whitespace().skip(2).map(String::from).collect()
    };
    assert_eq!(row(&s, EXE)[..6], ["8K", "r--", "read-only", "4K", "4K", "-"], "{s}");
    assert_eq!(row(&s, EXE + 0x2000)[..6], ["12K", "r-x", "code", "-", "12K", "-"], "{s}");
    assert_eq!(row(&s, LIBC)[..6], ["1.5M", "r-x", "code", "-", "-", "1.5M"], "{s}");
    assert_eq!(row(&s, CRASHED + (8 << 20))[1], "?--", "{s}");
    // By size, then by what the core file holds.
    press(&mut app, KeyCode::Char('s'));
    press(&mut app, KeyCode::Char('s'));
    let s = render(&mut app, 160, 44);
    assert!(s.contains("by bytes in the core file"), "{s}");
    let first = s.lines().nth(5).unwrap();
    assert!(first.contains(&format!("{:x}", CRASHED + (8 << 20))), "{first}\n{s}");
    press(&mut app, KeyCode::Char('s'));
    assert!(render(&mut app, 160, 44).contains("by address"));
}

/// At every width, the tables of the mappings, of the threads and of a call
/// stack show no value that a wide terminal does not, which one cut short would
/// be. The columns that do not fit are on the border, of the selected row, and a
/// function's name that is cut says so.
#[test]
fn a_core_files_tables_cut_no_value_short() {
    let words = |text: &str| -> BTreeSet<String> {
        text.split([' ', '│']).filter(|w| !w.is_empty()).map(String::from).collect()
    };
    let mut app = session();
    let crashed: [(u64, u64, Functions); 2] = [
        (LIBC + 0x9000, 0x1000, &[("a_function_with_a_name_as_long_as_they_get", "src/a_long_file_name.c", 98765)]),
        (EXE + 0x2400, 0xfffe0, &[("main", "src/demo.c", 60)]),
    ];
    follow(&mut app, 0, &crashed, None);
    let said = [
        "end 7f0010180000, kind code",
        "instruction 0x555555556345, stack pointer 0x7f0000ffee60, called from main demo.c:60",
        "instruction 0x7f0010009000, in libc.so.6+0x9000, frame 4K",
    ];
    for (tab, key, columns) in [
        (Tab::Mappings, "7f0010000000", said[0]),
        (Tab::Threads, "got the signal", said[1]),
        (Tab::Threads, "│0  ", said[2]),
    ] {
        app.tab = tab;
        (0..6).for_each(|_| press(&mut app, KeyCode::Down));
        if tab == Tab::Threads {
            press(&mut app, KeyCode::Home);
        }
        if key == "│0  " {
            press(&mut app, KeyCode::Char('l'));
        }
        let look = |app: &mut App, w: u16| -> (String, String) {
            let s = render(app, w, 30);
            let rows = s.lines().skip_while(|l| !l.contains(key));
            let row = rows.clone().next().unwrap_or_else(|| panic!("no {key} at {w}:\n{s}"));
            let border = rows.clone().find(|l| l.starts_with('└')).expect("the table's bottom border");
            // Beside a stack are the registers.
            let alone = |line: &str| line.split("││").next().unwrap().split('┘').next().unwrap().to_string();
            (alone(row), alone(border))
        };
        let (whole, border) = look(&mut app, 300);
        assert!(!border.contains("selected:"), "nothing is left out at 300 columns: {border}");
        // A file's name may lose its end, or on a narrow terminal its
        // directories.
        let name = "/usr/lib/libc.so.6";
        let is_name = |word: &str| name.starts_with(word) && word.len() > 15 || name.ends_with(word);
        let mut marked = 0;
        for w in 60..=200 {
            let (shown, border) = look(&mut app, w);
            let known = |word: &String| words(&whole).contains(word) || is_name(word);
            let cut = words(&shown).into_iter().filter(|word| !known(word)).collect::<Vec<_>>();
            assert!(cut.iter().all(|word| word.ends_with('…')), "cut at {w} columns: {cut:?}");
            marked += usize::from(shown.contains('…'));
            if w >= 80 {
                for column in columns.split(", ") {
                    let value = column.rsplit(' ').next().unwrap();
                    assert!(shown.contains(value) || border.contains(column), "{column:?} at {w}: {shown} {border}");
                }
            }
        }
        assert!(tab == Tab::Mappings || marked > 0, "the function's name was never cut");
    }
}

/// On a terminal of 80 by 24, `r` shows every register of x86-64 in the call
/// stack's place, under two threads. Where the screen is too low for that, the
/// border says how many registers are not shown.
#[test]
fn registers_without_a_row_are_counted() {
    const REGISTERS: [&str; 16] =
        ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
    let mut app = session();
    let core = app.core.as_mut().unwrap();
    core.registers = &REGISTERS;
    // As long as a value gets.
    let value = |i: u64| 0xffff_ffff_0000_abc0 + i;
    for t in &mut core.threads {
        t.regs = (0..16).map(value).collect();
    }
    app.tab = Tab::Threads;
    for w in 27..=80 {
        let s = render(&mut app, w, 60);
        assert!((0..16).all(|i| s.contains(&format!("{:#x}", value(i)))), "at {w} columns:\n{s}");
    }
    let s = render(&mut app, 80, 24);
    assert!(s.contains("call stack of thread 4243") && s.contains("r: registers") && !s.contains("rax"), "{s}");
    press(&mut app, KeyCode::Char('r'));
    let s = render(&mut app, 80, 24);
    assert!(s.contains("┌ registers of thread 4243 · r: call stack ─"), "the key back:\n{s}");
    for (h, threads, hidden) in [(44, 2, 0), (24, 2, 0), (20, 2, 6), (17, 2, 12), (15, 2, 16)] {
        let s = render(&mut app, 80, h);
        let shown = (0..16).filter(|&i| s.contains(&format!("{:#x}", value(i)))).count();
        assert_eq!(shown, 16 - hidden, "at 80×{h}:\n{s}");
        assert_eq!(s.contains(&format!(" {hidden} not shown ")), hidden > 0, "at 80×{h}:\n{s}");
        assert_eq!(s.lines().filter(|l| l.contains("signal ") || l.contains(" main ")).count(), threads, "{s}");
    }
}

/// The rows of the panel whose title has `title`, without its border.
fn panel<'a>(s: &'a str, title: &str) -> Vec<&'a str> {
    let at = s.lines().position(|l| l.contains(title)).unwrap_or_else(|| panic!("{title:?} in\n{s}"));
    s.lines().skip(at + 1).take_while(|l| l.starts_with('│')).map(|l| l.trim_matches(['│', ' '])).collect()
}

fn words(row: &str) -> Vec<&str> {
    row.split_whitespace().collect()
}

/// The threads' table starts with the one that got the signal, and says of each
/// the function it was in and the program's own that had called it. Under it
/// are the call stack and the registers of the one selected, with what those
/// point to; Enter goes to the stack of that very thread.
#[test]
fn the_threads_come_with_their_stacks_and_registers() {
    let mut app = session();
    app.ingest(walk());
    app.tab = Tab::Threads;
    let s = render(&mut app, 120, 44);
    assert!(s.contains("reading the stack…"), "{s}");
    assert_eq!(words(panel(&s, "threads · 2")[1]), ["4243", "got", "the", "signal", "demo+0x2345", "…"], "{s}");
    follow(&mut app, 0, &FRAMES, None);
    let of_main = [
        (LIBC + 0x1234, 0x80, &[("pthread_join", "pthread_join.c", 24)][..]),
        (EXE + 0x2500, 0x1c0, &[("main", "src/demo.c", 60)]),
    ];
    follow(&mut app, 1, &of_main, Some("libc.so.6: the file at its path is a different one"));
    for (w, h) in [(120, 44), (160, 44)] {
        let s = render(&mut app, w, h);
        let threads = panel(&s, "threads · 2");
        assert!(threads[1].starts_with("4243") && threads[1].contains("got the signal"), "{s}");
        assert!(threads[1].contains("Node::set (inlined) node.h:12"), "{s}");
        assert!(threads[2].starts_with("4242") && threads[2].contains("main "), "{s}");
        assert!(threads[2].contains("pthread_join") && threads[2].contains("main demo.c:60"), "{s}");
        // Beside the stack on the wide terminal.
        let rows: Vec<String> = panel(&s, "call stack of thread 4243 · 5 functions")
            .iter()
            .map(|row| words(row.split('│').next().unwrap()).join(" "))
            .collect();
        let expected = [
            "0 Node::set (inlined) node.h:12",
            "1 read_null demo.c:18 demo+0x2345 0x555555556345 48B",
            "2 load demo.c:31 demo+0x2400 0x555555556400 16B",
            "3 libc.so.6+0x9000 libc.so.6+0x9000 0x7f0010009000 224B",
            "4 clone3 clone3.S:78 libc.so.6+0x13000 0x7f0010013000 8B",
        ];
        assert_eq!(rows[1..6], expected, "{s}");
        assert!(s.contains("24 B block +0x8"), "{s}");
    }
    press(&mut app, KeyCode::Char('j'));
    let s = render(&mut app, 120, 44);
    assert!(s.contains("registers of thread 4242 demo,"), "{s}");
    let stack = panel(&s, "call stack of thread 4242 demo · 2 functions");
    assert!(
        stack.iter().any(|row| row.contains("The stack ends here: libc.so.6: the file at its path is a different one")),
        "{s}"
    );
    press(&mut app, KeyCode::Enter);
    let cell = app.cursor_cell().unwrap();
    assert!(app.tab == Tab::Map && (cell.0..cell.1).contains(&(STACK + 0x20000)), "{cell:x?}");
}

/// `l` goes into the selected thread's stack, where the keys choose a function,
/// Enter shows its frame on the map, and `h` comes back. On a small terminal
/// `r` puts the registers in the stack's place.
#[test]
fn a_stack_is_gone_through_function_by_function() {
    let mut app = session();
    app.tab = Tab::Threads;
    render(&mut app, 120, 44);
    press(&mut app, KeyCode::Char('l'));
    assert!(app.status().unwrap().contains("still reading the stack"), "{:?}", app.status());
    follow(&mut app, 0, &FRAMES, None);
    // The thread whose stack it is stays marked, less than what is selected.
    let (selected, less) = (Color::Indexed(237), Color::Indexed(235));
    assert_eq!(["4243", "0  "].map(|row| background(&mut app, row)), [selected, Color::Reset]);
    press(&mut app, KeyCode::Char('l'));
    assert_eq!(["4243", "0  "].map(|row| background(&mut app, row)), [less, selected]);
    for key in ['j', 'j', 'j', 'j', 'j', 'k', 'k'] {
        press(&mut app, KeyCode::Char(key));
    }
    assert_eq!((app.threads.in_stack, app.threads.selected), (Some(2), 0));
    render(&mut app, 120, 44);
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.tab, Tab::Map);
    assert!(app.status().unwrap().contains("the frame of load demo.c:31"), "{:?}", app.status());
    press(&mut app, KeyCode::Char('x'));
    assert_eq!(app.hex.as_ref().map(|h| h.cursor), Some(SP + 0x30));
    press(&mut app, KeyCode::Char('4'));
    assert_eq!(app.threads.in_stack, Some(2), "it is where it was");
    for leave in [KeyCode::Char('h'), KeyCode::Esc, KeyCode::Left] {
        app.threads.in_stack = Some(1);
        press(&mut app, leave);
        press(&mut app, KeyCode::Char('j'));
        assert_eq!((app.threads.in_stack, app.threads.selected), (None, 1));
        press(&mut app, KeyCode::Char('k'));
    }
    // A stack pointer that was overwritten leads nowhere.
    let mut lost = session();
    lost.core.as_mut().unwrap().threads[0].sp = 0x10;
    follow(&mut lost, 0, &FRAMES[..1], Some("the core file does not have the stack at 0x38"));
    lost.tab = Tab::Threads;
    for key in [KeyCode::Char('l'), KeyCode::Enter] {
        press(&mut lost, key);
    }
    let said = "the frame of Node::set (inlined) node.h:12 is at 0x10, where nothing is mapped";
    assert_eq!((lost.tab, lost.status()), (Tab::Threads, Some(said)));
    let shown = |app: &mut App| {
        let s = render(app, 80, 24);
        (s.contains("call stack of thread 4243"), s.contains("registers of thread 4243"))
    };
    assert_eq!(shown(&mut app), (true, false));
    press(&mut app, KeyCode::Char('r'));
    assert_eq!(shown(&mut app), (false, true));
    press(&mut app, KeyCode::Char('r'));
    assert_eq!(shown(&mut app), (true, false));
}

/// A stack longer than its place says how many functions have no row, under the
/// reason it ends, which stays in sight; the last function can be gone to. The
/// inspector counts those it does not name, also where it has little room.
#[test]
fn a_long_stack_says_what_has_no_row() {
    let mut app = session();
    let step = |i: u64| (EXE + 0x2340 + i, 0x10, &[("step(int)", "src/demo.c", 9)][..]);
    let frames: Vec<(u64, u64, Functions)> = (0..40).map(step).collect();
    follow(&mut app, 0, &frames, Some("the core file does not have the stack at 0x7f0000fff0e0"));
    let mut fewest = usize::MAX;
    for h in 24..=60 {
        // The cells of another size take the cursor elsewhere.
        render(&mut app, 120, h);
        press(&mut app, KeyCode::Char('E'));
        let s = render(&mut app, 120, h);
        let rows: Vec<Vec<&str>> = s.lines().filter_map(|l| l.split("││").nth(1)).map(words).collect();
        let Some(at) = rows.iter().position(|row| row.starts_with(&["frames", "40"])) else { continue };
        let named = rows[at + 1..].iter().take_while(|row| row[0].starts_with('#')).count();
        if named > 0 {
            let more = format!("… and {} more", 40 - named);
            assert!(rows[at + 1 + named].join(" ").starts_with(&more), "{more:?} at {h} rows:\n{s}");
            fewest = fewest.min(named);
        }
    }
    assert!(fewest < 8, "it always had the rows for as many as it names: {fewest}");
    app.tab = Tab::Threads;
    let stack = |app: &mut App, w: u16, h: u16| {
        let s = render(app, w, h);
        let rows = panel(&s, "call stack of thread 4243 · 40 functions");
        assert!(
            rows.iter()
                .any(|row| row
                    .starts_with("The stack ends here: the core file does not have the stack at 0x7f0000fff0e0")),
            "{s}"
        );
        let numbers = rows.iter().filter_map(|row| words(row).first()?.parse().ok()).collect::<Vec<usize>>();
        (numbers, s)
    };
    for (w, h) in [(80, 24), (120, 44)] {
        let (numbers, s) = stack(&mut app, w, h);
        assert!(s.contains(&format!("└ not shown: {} rows ", 40 - numbers.len())), "{}:\n{s}", numbers.len());
    }
    press(&mut app, KeyCode::Char('l'));
    press(&mut app, KeyCode::End);
    let (numbers, s) = stack(&mut app, 80, 24);
    assert_eq!((app.threads.in_stack, numbers.last()), (Some(39), Some(&39)), "{s}");
}

/// A click on a function goes into the stack shown, at that function, and one on
/// a thread comes back out, to that thread. A double click on either shows on the
/// map what Enter does. The rows of a stack longer than its panel hold still.
#[test]
fn clicks_go_into_a_stack_and_out() {
    use ratatui::crossterm::event::{KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
    let functions: Vec<(u64, u64, Functions)> = (0..60).map(|i| (LIBC + 0x1_0000 + 0x100 * i, 0x20, &[][..])).collect();
    let name = |i: u64| format!(" libc.so.6+{:#x} ", 0x1_0000 + 0x100 * i);
    for (w, h) in [(80, 24), (120, 44), (250, 70)] {
        let mut app = session();
        // What it says of the file lies over the last rows.
        app.clear_status();
        follow(&mut app, 0, &functions, None);
        follow(&mut app, 1, &functions, None);
        app.tab = Tab::Threads;
        let mut now = Instant::now();
        // A press on the line with `text` in the panel with `title`.
        let mut press_on = |app: &mut App, title: &str, text: &str, later: u64| {
            let s = render(app, w, h);
            let lines: Vec<&str> = s.lines().collect();
            let panel = lines.iter().position(|l| l.contains(title)).unwrap_or_else(|| panic!("{title}: {s}"));
            let row = lines[panel..].iter().position(|l| l.contains(text)).unwrap_or_else(|| panic!("{text}: {s}"));
            let (row, kind) = ((panel + row) as u16, MouseEventKind::Down(MouseButton::Left));
            now += Duration::from_millis(later);
            assert!(app.handle_mouse_at(MouseEvent { kind, column: 9, row, modifiers: KeyModifiers::NONE }, now));
            row
        };
        let row = press_on(&mut app, " call stack of thread 4243", &name(2), 2000);
        assert_eq!((app.threads.selected, app.threads.in_stack), (0, Some(2)), "at {w}×{h}");
        // Its end, and back by as many rows as the panel shows: they stay.
        press(&mut app, KeyCode::End);
        let last = press_on(&mut app, " call stack of thread 4243", &name(59), 2000);
        let up = press_on(&mut app, " call stack of thread 4243", &name(58), 2000);
        assert_eq!((app.threads.in_stack, last - up), (Some(58), 1), "at {w}×{h}");
        // Another thread's is shown from its first function on.
        press_on(&mut app, " threads · 2", "│4242 ", 2000);
        assert_eq!((app.threads.selected, app.threads.in_stack), (1, None), "at {w}×{h}");
        assert_eq!(press_on(&mut app, " call stack of thread 4242", &name(2), 2000), row, "at {w}×{h}");
        press_on(&mut app, " call stack of thread 4242", &name(2), 200);
        assert_eq!(app.tab, Tab::Map, "at {w}×{h}");
        assert!(app.status().unwrap().contains("the frame of libc.so.6+0x10200"), "{:?}", app.status());
        app.tab = Tab::Threads;
        for later in [2000, 200] {
            press_on(&mut app, " threads · 2", "│4243 ", later);
        }
        let cell = app.cursor_cell().unwrap();
        assert!(app.tab == Tab::Map && (cell.0..cell.1).contains(&SP), "at {w}×{h}: {cell:x?}");
        // The wheel scrolls the list that it is turned over.
        app.tab = Tab::Threads;
        app.threads.in_stack = None;
        let (stack, threads) = (press_on(&mut app, " call stack of thread 4243", &name(2), 2000), 5);
        app.threads.in_stack = None;
        render(&mut app, w, h);
        for (row, in_stack, thread) in [(stack, Some(1), 0), (stack, Some(2), 0), (threads, None, 1)] {
            let turn = MouseEvent { kind: MouseEventKind::ScrollDown, column: 9, row, modifiers: KeyModifiers::NONE };
            assert!(app.handle_mouse(turn));
            assert_eq!((app.threads.in_stack, app.threads.selected), (in_stack, thread), "{row} at {w}×{h}");
            render(&mut app, w, h);
        }
    }
}

/// `/` looks for contents from the Threads tab as from any other: what is typed
/// there is no key of the tab, `n` goes to a match from inside a stack, which
/// stays gone into, and `Esc` stops the search under way before it leaves one.
#[test]
fn the_search_and_the_keys_of_the_threads_do_not_meet() {
    let (tx, rx) = channel();
    let mut app = session().with_contents(Arc::new(Given(Mutex::new(rx))));
    follow(&mut app, 0, &FRAMES, None);
    app.tab = Tab::Threads;
    render(&mut app, 80, 24);
    let keys = |app: &mut App, text: &str| text.chars().for_each(|c| press(app, KeyCode::Char(c)));
    let state = |app: &App| (app.tab, app.threads.selected, app.threads.in_stack, app.threads.registers);
    keys(&mut app, "lj/\"rlnh");
    assert_eq!(state(&app), (Tab::Threads, 0, Some(1), false), "typed, not obeyed");
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.status(), Some("searching for \"rlnh\"…"));
    // While it runs, the keys are the tab's, and the line tells how far it is.
    keys(&mut app, "nj");
    assert_eq!((state(&app), app.status()), ((Tab::Threads, 0, Some(2), false), Some("searching for \"rlnh\"…")));
    press(&mut app, KeyCode::Esc);
    assert_eq!(state(&app), (Tab::Threads, 0, Some(2), false));
    assert_eq!(app.status(), Some("nothing found for \"rlnh\"; stopped after 0 B"));
    press(&mut app, KeyCode::Esc);
    assert_eq!(state(&app), (Tab::Threads, 0, None, false));
    // What it finds is shown on the map, and from inside a stack `n` goes on.
    let hits = [SP + 0x34, STACK + 0x20_000].map(|at| Hit { at, len: 4 }).to_vec();
    for _ in 0..2 {
        tx.send(Ok(Step { hits: hits.clone(), read: 4096, ..Step::default() })).unwrap();
    }
    app.grid.cursor = None;
    keys(&mut app, "/\"rlnh");
    press(&mut app, KeyCode::Enter);
    let deadline = Instant::now() + Duration::from_secs(20);
    while !app.tick(Duration::ZERO) {
        assert!(Instant::now() < deadline, "the search never ended");
        std::thread::sleep(Duration::from_millis(1));
    }
    let shows = |app: &App, at: u64, place: &str| {
        let cell = app.cursor_cell().unwrap();
        assert!(app.tab == Tab::Map && (cell.0..cell.1).contains(&at), "{at:#x} in {cell:x?}");
        assert!(app.status().unwrap().starts_with(place), "{:?}", app.status());
    };
    shows(&app, SP + 0x34, "match 1 of 2 for \"rlnh\": 0x7f0000ffee94 [anon] +0x7fee94 (n, N: next, previous)");
    keys(&mut app, "4lj");
    assert_eq!(state(&app), (Tab::Threads, 0, Some(1), false));
    keys(&mut app, "n");
    shows(&app, STACK + 0x20_000, "match 2 of 2 for \"rlnh\": 0x7ffc00020000 [stack] +0x20000 ");
    keys(&mut app, "4");
    assert_eq!(state(&app), (Tab::Threads, 0, Some(1), false), "the stack stays gone into");
    // `r` and `l` are what they were, with the matches marked.
    keys(&mut app, "r");
    assert_eq!(state(&app), (Tab::Threads, 0, None, true));
    keys(&mut app, "l");
    assert_eq!(state(&app), (Tab::Threads, 0, Some(0), false));
    keys(&mut app, "N");
    shows(&app, SP + 0x34, "match 1 of 2 ");
}

/// A searcher whose steps the test gives.
struct Given(Mutex<Receiver<Result<Step, String>>>);

impl ContentSearcher for Given {
    fn look(&self, _: &Pattern, _: u64, _: usize) -> Result<Step, String> {
        self.0.lock().unwrap().recv().unwrap_or(Err("no more steps given".into()))
    }
}

/// A recursion that filled a stack is one row with its number of rounds, and
/// what had begun it is in sight, numbered as gdb numbers it; also in the
/// panel.
#[test]
fn a_recursion_is_shown_once() {
    let mut app = session();
    let deeper = |ip| (ip, 0x1000, &[("deeper(int)", "src/demo.c", 9)][..]);
    let mut frames = vec![deeper(EXE + 0x2340)];
    frames.extend(vec![deeper(EXE + 0x2360); 2000]);
    frames.push((EXE + 0x2400, 0x10, &[("main", "src/demo.c", 31)]));
    follow(&mut app, 0, &frames, None);
    app.tab = Tab::Threads;
    let s = render(&mut app, 120, 44);
    let stack = panel(&s, "call stack of thread 4243 · 2002 functions");
    let rows: Vec<String> = stack[1..4].iter().map(|row| words(row)[..5].join(" ")).collect();
    let expected = ["0 deeper demo.c:9 demo+0x2340 0x555555556340", "1 2000 × deeper demo.c:9", "2001 main demo.c:31"];
    assert!(rows.iter().zip(expected).all(|(row, expected)| row.starts_with(expected)), "{rows:?}");
    assert!(s.contains("called by 2000 × deeper demo.c:9 ← main demo.c:31"), "{s}");
}

/// On a stack the inspector says whose frame the cursor is in, how large it is
/// and whether its return address is there, in the hex view too; a cell that
/// holds several names them, and beside the stack in use nothing is claimed.
#[test]
fn the_inspector_says_whose_frame_the_cursor_is_in() {
    let mut app = session();
    let lines = |app: &mut App| {
        let s = render(app, 160, 44);
        let inside = s.lines().skip_while(|l| !l.contains("inspect")).map(|l| l.rsplit('│').nth(1).unwrap_or(""));
        inside.map(|l| words(l).join(" ")).collect::<Vec<_>>().join("\n")
    };
    let has = |app: &mut App, texts: &[&str]| {
        let s = lines(app);
        assert!(s.contains(&texts.join("\n")), "{texts:?} in\n{s}");
    };
    render(&mut app, 160, 44);
    assert!(!lines(&mut app).contains("frame "), "not followed yet");
    follow(&mut app, 0, &FRAMES, None);
    press(&mut app, KeyCode::Char('x'));
    has(&mut app, &["thread 4243", "stack 296B in use", "frame #1 read_null demo.c:18", "48B, up to 0x7f0000ffee90"]);
    assert!(!lines(&mut app).contains("return address"));
    app.hex.as_mut().unwrap().cursor = SP + 0x2f;
    has(&mut app, &["frame #1 read_null demo.c:18", "48B, up to 0x7f0000ffee90", "its return address is here"]);
    app.hex.as_mut().unwrap().cursor = SP + 0x30;
    has(&mut app, &["frame #2 load demo.c:31", "16B, up to 0x7f0000ffeea0"]);
    for beside in [SP - 8, SP + 0x200] {
        app.hex.as_mut().unwrap().cursor = beside;
        has(&mut app, &["thread 4243", "stack 296B in use", "frame none: this part is not in use"]);
    }
    press(&mut app, KeyCode::Esc);
    app.grid.bytes_per_cell = 4096;
    app.grid.fit = false;
    app.jump_to(SP);
    let frames =
        ["frames 4", "#1 read_null demo.c:18", "#2 load demo.c:31", "#3 libc.so.6+0x9000", "#4 clone3 clone3.S:78"];
    has(&mut app, &frames);
    // A stack that ends early can have gone on.
    let of_main = [(LIBC + 0x1234, 0x80, &[("pthread_join", "pthread_join.c", 24)][..])];
    follow(&mut app, 1, &of_main, Some("libc.so.6: the file at its path is a different one"));
    app.jump_to(STACK + 0x20000 + 0x100);
    press(&mut app, KeyCode::Char('x'));
    app.hex.as_mut().unwrap().cursor = STACK + 0x20100;
    has(&mut app, &["thread 4242 demo (main)", "stack at least 128B in use", "frame not known: the stack is cut off"]);
}

/// The keys that move in time, watch for changes or read a running program say
/// why they do nothing, and do nothing.
#[test]
fn keys_of_a_running_program_say_why_they_do_nothing() {
    let mut app = session();
    app.ingest(walk());
    render(&mut app, 120, 44);
    let before = app.cursor_cell();
    for key in " ,.<>()^$m'TtwFWAXBdos".chars() {
        app.set_status("");
        press(&mut app, KeyCode::Char(key));
        let said = app.status().unwrap_or_default().to_string();
        assert!(said.contains("core file"), "{key:?} says {said:?}");
        assert_eq!((app.tab, app.cursor_cell(), app.prompt.is_some()), (Tab::Map, before, false), "{key:?}");
    }
    app.handle_key(KeyEvent::new(KeyCode::Char('s'), ratatui::crossterm::event::KeyModifiers::CONTROL));
    assert!(app.status().unwrap().contains("nothing to save"), "{:?}", app.status());
    press(&mut app, KeyCode::Char('W'));
    assert!(app.status().unwrap().contains("already read the whole heap"), "{:?}", app.status());
    let mut unwalked = session();
    press(&mut unwalked, KeyCode::Char('W'));
    assert!(
        unwalked.status().unwrap().contains("still reading the heap in this core file, or could not read it"),
        "{:?}",
        unwalked.status()
    );
}

/// The scans read the core file, and where part of the program's memory is not
/// known, their results say so: a pointer there would not be seen.
#[test]
fn scans_say_what_they_could_not_read() {
    let mut app = session();
    app.ingest(walk());
    render(&mut app, 120, 44);
    let mut done = |key: KeyCode, what: &str| {
        press(&mut app, key);
        for _ in 0..1000 {
            app.tick(std::time::Duration::ZERO);
            let s = render(&mut app, 200, 44);
            if s.contains(what) {
                return s;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        panic!("{key:?} did not end with {what:?}");
    };
    let s = done(KeyCode::Char('R'), "what keeps the memory");
    let not_known = "memlive did not search 8 MiB that the core file does not have. ";
    assert!(s.contains("in 2 blocks, 1 leaked") && s.contains("nothing: these blocks leaked"), "{s}");
    assert!(s.contains(&format!("{not_known}If only that memory points to a block, it counts as leaked")), "{s}");
    // Of too many blocks, a scan only has the sums.
    done(KeyCode::Char('s'), "the heap has too many blocks for memlive to note what keeps each of them");
    let s = done(KeyCode::Enter, "nothing points to");
    assert!(s.contains("nothing points to 1 of 2 blocks (24B)"), "{s}");
    assert!(s.contains(&format!("{not_known}If only that memory points to a block, the block is in this")), "{s}");
    let s = done(KeyCode::Char('p'), " found");
    assert!(s.contains("· 1 found ·"), "{s}");
    assert!(s.contains(&format!("{not_known}There may be more there.")), "{s}");
    assert!(s.contains("in block 0x555555570010 (+0x0)"), "{s}");
}

/// Help starts with the core file: what happened, the messages, and what no
/// core file says, in lines that fit.
#[test]
fn help_starts_with_the_core_file() {
    let mut app = session();
    press(&mut app, KeyCode::Char('?'));
    press(&mut app, KeyCode::Home);
    let s = render(&mut app, 100, 60);
    for text in [
        "This core file",
        "core.4242, written by the kernel",
        "what happened",
        "cut short",
        "code read from demo: /home/me/cores/demo",
        "?? on the map",
    ] {
        assert!(s.contains(text), "{text:?} in\n{s}");
    }
    assert!(
        s.contains("threads were called, or") && s.contains("                 who allocated a block and when."),
        "wrapped, not cut:\n{s}"
    );
}

/// The program of a core file does not exit any more: Help tells of no leak
/// scan at its exit, only of the one the user can ask for.
#[test]
fn help_tells_of_no_exit() {
    let mut app = session();
    press(&mut app, KeyCode::Char('?'));
    let s = render(&mut app, 120, 300);
    assert!(s.contains("the blocks that leaked, because nothing points to them any more"), "{s}");
    assert!(!s.contains("--no-leak-scan") && !s.contains("how much each site leaked"), "{s}");
}

/// Nothing is reported of its heap after the user quits either.
#[test]
fn a_core_file_has_no_report() {
    let mut app = session();
    app.ingest(walk());
    assert_eq!(app.end().heap, None);
}

/// A core file keeps 80 bytes of the command, where a longer path ends before
/// the program's name. A narrow header leaves directories out, and then names
/// the process, never a directory.
#[test]
fn a_narrow_header_names_the_process_where_the_path_is_cut() {
    let mut app = session();
    let long = format!("/{}", "directory/".repeat(8));
    for command in ["/home/someone/projects/build/demo --level 3", &long[..79], &long[..80]] {
        app.target.cmdline = command.into();
        let header = |app: &mut App, w| render(app, w, 24).lines().next().map(String::from).unwrap();
        let narrow = header(&mut app, 80);
        assert!(narrow.contains(" core file · demo "), "{narrow}");
        assert!(header(&mut app, 160).contains(command), "a wide one has the command as it is");
    }
}

/// The crash takes half of a narrow header's first line. The pid then goes, not
/// the end of the program's name.
#[test]
fn a_narrow_header_has_room_for_the_name_beside_the_crash() {
    let mut app = session();
    app.target.pid = 4_194_000;
    app.target.cmdline = "/home/someone/build/a-long-program --level 3".into();
    let screen = render(&mut app, 80, 24);
    assert!(screen.starts_with(" memlive · core file · a-long-program "), "{screen}");
}

/// Small terminals draw every tab, the hex view included.
#[test]
fn tiny_terminals_draw_a_core_file() {
    let mut app = session();
    app.ingest(walk());
    for hex in [false, true] {
        if hex {
            app.tab = Tab::Map;
            press(&mut app, KeyCode::Char('x'));
        }
        for tab in Tab::ALL {
            app.tab = tab;
            for (w, h) in [(0, 0), (1, 1), (3, 2), (4, 4), (10, 3), (30, 8), (80, 5), (12, 40)] {
                render(&mut app, w, h);
            }
        }
    }
}
