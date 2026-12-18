//! A core file's session on an in-memory terminal: what ended the program is on
//! the first screen, the map starts there, and nothing claims what no core file
//! says. The file itself is stood in for by what the command would say of one:
//! `mlv-proc` reads files, and `mlv-testbed` compares real ones with live
//! programs.

use std::collections::BTreeSet;
use std::sync::Arc;

use mlv_core::memory::MemoryReader;
use mlv_core::pointers::{PointerHit, PointerScanner, Reachability};
use mlv_core::vma::classify;
use mlv_core::walk::{Chunk, ChunkState, HeapWalk};
use mlv_core::{Body, Event, Message, Perms, Source, Vma};
use mlv_tui::app::Tab;
use mlv_tui::coreview::{CoreMap, CoreThread, CoreView};
use mlv_tui::palette::ColorMode;
use mlv_tui::{App, TargetSummary, ui};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent};

const EXE: u64 = 0x5555_5555_4000;
const HEAP: u64 = 0x5555_5557_0000;
const LOST: u64 = 0x7f00_0000_0000;
const CRASHED: u64 = 0x7f00_0080_0000;
const LIBC: u64 = 0x7f00_1000_0000;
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

const ANOTHER: Option<&str> = Some("left out; another file is at its path now");

const MAPS: [Map; 8] = [
    map(EXE, 0x2000, b"r--", "/usr/bin/demo", 0x1000, 0x1000),
    map(EXE + 0x2000, 0x3000, b"r-x", "/usr/bin/demo", 0, 0x3000),
    map(HEAP, 0x21000, b"rw-", "[heap]", 0x21000, 0),
    Map { missing: Some("gdb could not read them and wrote zeros"), ..map(LOST, 8 << 20, b"rw-", "", 0, 0) },
    map(CRASHED, 8 << 20, b"rw-", "", 8 << 20, 0),
    map(CRASHED + (8 << 20), 64 << 20, b"?--", "", 64 << 20, 0),
    Map { missing: ANOTHER, ..map(LIBC, 0x18_0000, b"r-x", "/usr/lib/libc.so.6", 0, 0) },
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

impl PointerScanner for Scans {
    fn who_points(&self, start: u64, _: u64, _: usize) -> Result<Vec<PointerHit>, String> {
        Ok(vec![PointerHit { holder: mlv_core::pointers::Holder::Memory(HEAP + 0x10), value: start }])
    }

    fn reachability(&self, blocks: &[(u64, u64)]) -> Result<Reachability, String> {
        Ok(Reachability { unreachable: blocks[..1].to_vec(), blocks: blocks.len(), ..Reachability::default() })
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
    for (i, &(tid, ip, sp)) in threads.iter().enumerate() {
        let name = if tid == 4242 { "demo" } else { "" };
        events.push(event(Body::ThreadStart { tid, name: name.into() }));
        events.push(event(Body::StackPointer { tid, sp }));
        events.push(event(Body::Stack { id: i as u32 + 1, frames: vec![ip], cut: true }));
    }
    app.ingest(Message::Events(events));
    let mappings = MAPS.iter().map(|m| CoreMap {
        start: m.start,
        end: m.end,
        access: *m.access,
        as_loaded: m.start == EXE,
        held: m.held,
        from_file: m.from_file,
        missing: m.missing.map(Arc::from),
    });
    let threads = threads.iter().enumerate().map(|(i, &(tid, ip, sp))| CoreThread {
        tid,
        ip,
        place: if ip < LIBC { "demo+0x2345".into() } else { "libc.so.6+0x1234".into() },
        stack: i as u32 + 1,
        sp,
        regs: vec![0x10, HEAP + 0x18],
    });
    app.with_memory(Box::new(Held)).with_pointer_scanner(Arc::new(Scans)).with_core(CoreView {
        file: "core.4242".into(),
        writer: "the kernel",
        signal: Some("SIGSEGV at 0x10".into()),
        what: "SIGSEGV (11) at 0x10 ended the program: no memory is mapped there (SEGV_MAPERR)".into(),
        more: Vec::new(),
        start: Some((SP, "the thread's stack pointer: nothing is mapped at 0x10".into())),
        mappings: mappings.collect(),
        omits: false,
        known: known(),
        threads: threads.collect(),
        registers: &["rax", "rbx"],
        missing: vec!["cut short: the file ends at 10 MiB of the 72 MiB its headers name".into()],
    })
}

/// The walk of the heap, as it comes once the interface is up: blocks of 24 and
/// 88 bytes, at [`HEAP`] + 0x10 and + 0x30.
fn walk() -> Message {
    let chunk = |addr, size, state| Chunk { addr, size, state };
    let chunks = vec![
        chunk(HEAP, 0x20, ChunkState::InUse),
        chunk(HEAP + 0x20, 0x60, ChunkState::InUse),
        chunk(HEAP + 0x80, 0x20f80, ChunkState::Top),
    ];
    let walk = HeapWalk { regions: vec![(HEAP, HEAP + 0x21000)], chunks, glibc: "2.43".into(), ..HeapWalk::default() };
    Message::Events(vec![Event::new(1, Source::Walker, Body::HeapWalk(Arc::new(walk)))])
}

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
    // Named, the code the thread was in comes with its file and line.
    let line = mlv_core::SourceLine { function: "read_null(int)".into(), file: Some("src/demo.c".into()), line: 18 };
    let names = vec![mlv_core::FrameName::new(vec![line]).unwrap()];
    app.ingest(Message::Events(vec![Event::new(1, Source::ProcPoll, Body::StackNames { id: 1, names })]));
    let s = render(&mut app, 120, 44);
    assert!(s.contains("thread 4243 was in read_null demo.c:18 (demo+0x2345), at 0x555555556345"), "{s}");
}

/// What the file lacks is in the panel, where it has room, and counted where it
/// has none; the header counts it as a message until Help was opened.
#[test]
fn what_is_missing_is_said() {
    let mut app = session();
    let s = render(&mut app, 120, 44);
    assert!(s.contains("cut short: the file ends at 10 MiB of the 72 MiB"), "{s}");
    let s = render(&mut app, 80, 24);
    assert!(s.contains("(and 2 more: ?)"), "{s}");
    press(&mut app, KeyCode::Char('6'));
    let s = render(&mut app, 120, 44);
    assert!(s.contains("what the core file lacks"), "{s}");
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
        "found by the walk",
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
    const IN_RAM: [&str; 6] = [
        "in RAM: not in a core file",
        "not shown: in RAM · free · bloat · trim",
        "which pages were in RAM",
        "in RAM, bloat",
        "usable in RAM",
        "trim: what malloc_trim(0) would give back",
    ];
    let mut app = session();
    let check = |app: &mut App, at: &str| {
        for (w, h) in [(180, 60), (80, 24)] {
            let s = render(app, w, h);
            for claim in CLAIMS {
                assert!(!s.contains(claim), "{at} says {claim:?}:\n{s}");
            }
            for line in s.lines().filter(|l| l.contains("in RAM")) {
                let line = line.split_whitespace().collect::<Vec<_>>().join(" ");
                assert!(IN_RAM.iter().any(|known| line.contains(known)), "{at} says {line:?}:\n{s}");
            }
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
    assert_eq!(contents, "page not known: left out; another file is at its path now");
    assert!(!legend(&mut app).contains("??"), "the hex view draws no cells: {}", legend(&mut app));
    for omits in [false, true] {
        app.core.as_mut().unwrap().omits = omits;
        let what = if omits { "listed" } else { "mapped" };
        assert_eq!(lines(&mut app, LIBC - 1), [format!("0x7f000fffffff · nothing {what} here"), String::new()]);
    }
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
    for text in ["r-x", "1.5M not known", "left out; another file is at", "?? contents not in the core file"] {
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
    assert!(s.contains("page    zeros: a hole in the core") && s.contains("never touched, or a guard page"), "{s}");
}

/// The hex view is too narrow for all of its title, at 80 columns and beside
/// the inspector at 120: it loses whole parts.
#[test]
fn the_hex_views_title_loses_whole_parts() {
    let mut app = session();
    press(&mut app, KeyCode::Char('x'));
    for (w, end) in [(80, "Backspace back ─"), (120, "Backspace back ─"), (150, "· g address ─")] {
        let s = render(&mut app, w, 44);
        let title = s.lines().nth(3).unwrap();
        assert!(title.contains("memory in the core file · hjkl move") && title.contains(end), "{title}");
    }
}

/// On a narrow terminal, the Stats tab leaves out the columns that no core file
/// fills, and says what the file lacks to the last word.
#[test]
fn a_narrow_stats_tab_keeps_what_the_file_tells() {
    let mut app = session();
    app.tab = Tab::Stats;
    let s = render(&mut app, 80, 24);
    assert!(s.contains("the Help tab says│\n│why."), "before the walk:\n{s}");
    app.ingest(walk());
    let s = render(&mut app, 80, 24);
    let header = s.lines().find(|l| l.contains("arena  ")).unwrap_or_else(|| panic!("{s}"));
    let columns: Vec<&str> = header.trim_matches('│').split("  ").map(str::trim).filter(|c| !c.is_empty()).collect();
    assert_eq!(columns, ["arena", "usable", "live", "blocks", "largest free", "frag"], "{s}");
    assert!(s.contains("not shown: in RAM · free · bloat · trim"), "{s}");
    assert!(s.contains("of the 72 MiB its headers name") && s.contains("allocated a│\n│block and when "), "{s}");
    // What this file lacks comes before what all of them do.
    app.core.as_mut().unwrap().missing.push("1.5 MiB of libc.so.6 are not known".into());
    let s = render(&mut app, 80, 24);
    assert!(s.contains("1.5 MiB of libc.so.6") && !s.contains("in no core file: which pages"), "{s}");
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
        for text in ["0x400000000000 is not", "nothing", "was at 0x1234, where nothing is"] {
            assert!(s.contains(&format!("{text} {told}")), "{text:?} in\n{s}");
        }
        press(&mut app, KeyCode::Char('?'));
        assert_eq!(render(&mut app, 120, 60).contains("marked not to be dumped"), omits);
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

/// At every width, the two tables show no value that a wide terminal does not,
/// which one cut short would be. The columns that do not fit are on the border,
/// of the selected row, and a place in the code cut inside a number says so.
#[test]
fn a_core_files_tables_cut_no_value_short() {
    let words = |text: &str| -> BTreeSet<String> {
        text.split([' ', '│']).filter(|w| !w.is_empty()).map(String::from).collect()
    };
    let mut app = session();
    let place = "a_function_with_a_long_name+0x1234 (a-library.so.6+0x98765)";
    app.core.as_mut().unwrap().threads[0].place = place.into();
    for (tab, key, columns) in [
        (Tab::Mappings, "7f0010000000", ["end 7f0010180000", "kind code"]),
        (Tab::Threads, "got the signal", ["instruction 0x555555556345", "stack pointer 0x7f0000ffee60"]),
    ] {
        app.tab = tab;
        (0..6).for_each(|_| press(&mut app, KeyCode::Down));
        if tab == Tab::Threads {
            press(&mut app, KeyCode::Home);
        }
        let look = |app: &mut App, w: u16| -> (String, String) {
            let s = render(app, w, 30);
            let row = s.lines().find(|l| l.contains(key)).unwrap_or_else(|| panic!("no {key} at {w}:\n{s}"));
            let border = s.lines().skip(4).find(|l| l.starts_with('└')).expect("the table's bottom border");
            (row.to_string(), border.to_string())
        };
        let (whole, border) = look(&mut app, 300);
        assert!(!border.contains("selected:"), "nothing is left out at 300 columns: {border}");
        // A file's name may lose its end, or on a narrow terminal its
        // directories.
        let name = "/usr/lib/libc.so.6";
        let is_name = |word: &str| name.starts_with(word) && word.len() > 15 || name.ends_with(word);
        // A place may end anywhere but inside a number.
        let is_place = |word: &str| place.contains(word) && (!word.contains("+0") || word.ends_with("98765"));
        let mut marked = 0;
        for w in 60..=200 {
            let (shown, border) = look(&mut app, w);
            let known = |word: &String| words(&whole).contains(word) || is_name(word) || is_place(word);
            let cut = words(&shown).into_iter().filter(|word| !known(word)).collect::<Vec<_>>();
            assert!(cut.iter().all(|word| word.ends_with('…')), "cut at {w} columns: {cut:?}");
            marked += usize::from(shown.contains('…'));
            if w >= 80 {
                for column in columns {
                    let value = column.rsplit(' ').next().unwrap();
                    assert!(shown.contains(value) || border.contains(column), "{column:?} at {w}: {shown} {border}");
                }
            }
        }
        assert!(tab == Tab::Mappings || marked > 0, "the place was never cut inside a number");
    }
}

/// On a terminal of 80 by 24, every register of x86-64 is there, and three
/// threads. Where the screen is too low for that, the border says how many
/// registers are not shown.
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
    for (h, threads, hidden) in [(44, 2, 0), (24, 2, 0), (20, 2, 6), (17, 2, 12), (15, 2, 16)] {
        let s = render(&mut app, 80, h);
        let shown = (0..16).filter(|&i| s.contains(&format!("{:#x}", value(i)))).count();
        assert_eq!(shown, 16 - hidden, "at 80×{h}:\n{s}");
        assert_eq!(s.contains(&format!("not shown: {hidden} of them")), hidden > 0, "at 80×{h}:\n{s}");
        assert_eq!(s.lines().filter(|l| l.contains("signal ") || l.contains(" main ")).count(), threads, "{s}");
    }
}

/// The threads' table starts with the one that got the signal, and shows the
/// registers of the one selected with what they point to; Enter goes to the
/// stack of that very thread.
#[test]
fn the_threads_come_with_their_registers() {
    let mut app = session();
    app.ingest(walk());
    app.tab = Tab::Threads;
    let s = render(&mut app, 160, 44);
    let rows: Vec<&str> = s.lines().filter(|l| l.contains("+0x2345") || l.contains("+0x1234")).collect();
    assert!(rows[0].contains("4243") && rows[0].contains("got the signal"), "{s}");
    assert!(rows[1].contains("4242") && rows[1].contains("main"), "{s}");
    assert!(s.contains("registers of thread 4243,"), "{s}");
    assert!(s.contains("24 B block +0x8"), "{s}");
    press(&mut app, KeyCode::Char('j'));
    assert!(render(&mut app, 160, 44).contains("registers of thread 4242 demo,"));
    press(&mut app, KeyCode::Enter);
    let cell = app.cursor_cell().unwrap();
    assert!(app.tab == Tab::Map && (cell.0..cell.1).contains(&(STACK + 0x20000)), "{cell:x?}");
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
    assert!(app.status().unwrap().contains("was walked whole"), "{:?}", app.status());
    let mut unwalked = session();
    press(&mut unwalked, KeyCode::Char('W'));
    assert!(unwalked.status().unwrap().contains("is being walked, or could not be"), "{:?}", unwalked.status());
}

/// The scans read the core file, and where part of the program's memory is not
/// known, their results say so: a pointer there would not be seen.
#[test]
fn scans_say_what_they_could_not_read() {
    let mut app = session();
    app.ingest(walk());
    render(&mut app, 120, 44);
    let mut done = |key: char, what: &str| {
        press(&mut app, KeyCode::Char(key));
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
    let s = done('R', "blocks unreachable");
    assert!(s.contains("1 of 2 blocks unreachable, 24B, unless from the 8M not known"), "{s}");
    let s = done('p', "pointers,");
    assert!(s.contains("1 pointers, 8M that may hold more are not known"), "{s}");
    assert!(s.contains("in block 0x555555570010 (+0x0)"), "{s}");
}

/// Help starts with the core file: what happened, the messages, and what no
/// core file says, in lines that fit.
#[test]
fn help_starts_with_the_core_file() {
    let mut app = session();
    press(&mut app, KeyCode::Char('?'));
    let s = render(&mut app, 100, 60);
    for text in ["This core file", "core.4242, written by the kernel", "what happened", "cut short", "?? on the map"] {
        assert!(s.contains(text), "{text:?} in\n{s}");
    }
    assert!(s.contains("who allocated a ") && s.contains("                 block and when"), "wrapped, not cut:\n{s}");
}

/// The program of a core file does not exit any more: Help tells of no leak
/// scan at its exit, only of the one the user can ask for.
#[test]
fn help_tells_of_no_exit() {
    let mut app = session();
    press(&mut app, KeyCode::Char('?'));
    let s = render(&mut app, 120, 300);
    assert!(s.contains("leak scan: live blocks no pointer reaches"), "{s}");
    assert!(!s.contains("--no-leak-scan") && !s.contains("what each site leaked"), "{s}");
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
