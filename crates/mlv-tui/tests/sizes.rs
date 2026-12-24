//! The screen at every width. A terminal too narrow for a line or a table
//! leaves whole parts of it out: a number cut short reads as another number.

use std::collections::BTreeSet;
use std::sync::Arc;

use mlv_core::heap::NO_STACK;
use mlv_core::leaks::image::MemoryImage;
use mlv_core::leaks::{ExitScan, Held, Leaks, Outcome};
use mlv_core::pages::{PageFlags, PageRun};
use mlv_core::vma::classify;
use mlv_core::{Body, Collector, Event, Message, Perms, Source, Vma, VmaUsage};
use mlv_tui::app::Tab;
use mlv_tui::corestack::{CoreFrame, CoreStack};
use mlv_tui::coreview::{CoreThread, CoreView};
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

/// A program with two blocks in the arena's second page, made by functions
/// with names, and the pages of the arena scanned.
fn with_blocks() -> App {
    let mut app = App::new(TargetSummary { pid: 4242, name: "demo".into(), ..TargetSummary::default() });
    let by = |ts_ns, body| Event { ts_ns, tid: 4242, src: Source::Agent, body };
    let mut events = vec![
        map(EXE, EXE + 0x5000, "r-xp", Some("/usr/bin/demo")),
        map(ARENA, ARENA_END, "rw-p", None),
        map(ARENA_END, ARENA + (64 << 20), "---p", None),
        Event::new(S, Source::ProcPoll, Body::ThreadStart { tid: 4242, name: "demo".into() }),
        by(S, Body::HeapTraced { from_start: true }),
    ];
    for (id, name) in [(1, "make_buffer"), (2, "make_vector")] {
        let pc = 0x5555_5555_6000 + id as u64;
        events.push(by(S, Body::Stack { id, frames: vec![pc], cut: false }));
        events.push(by(S, Body::StackNames { id, names: vec![name.into()] }));
        events
            .push(by(2 * S, Body::Alloc { addr: ARENA + 0x1000 + 0x100 * id as u64, size: 96 * id as u64, stack: id }));
    }
    let runs = vec![PageRun { start: ARENA, end: ARENA + 0x10000, flags: PageFlags(PageFlags::PRESENT) }];
    events.push(Event::new(3 * S, Source::PageScan, Body::PageRuns { start: ARENA, end: ARENA_END, runs }));
    app.ingest(Message::Events(events));
    app.grid.fit = false;
    app.grid.bytes_per_cell = 4096;
    app.jump_to(ARENA + 0x1000);
    app
}

/// The same program as a core file has it: its thread in a call stack of more
/// functions than a screen has rows, the last of which nothing tells, with
/// names of more characters than most screens have columns.
fn crashed() -> App {
    const STACK: u32 = 3;
    let mut app = with_blocks();
    let frame = |i: u64| CoreFrame {
        ip: EXE + 0x10 * i,
        sp: ARENA + 0x2000 + 0x40 * i,
        end: ARENA + 0x2040 + 0x40 * i,
        returns_at: ARENA + 0x2038 + 0x40 * i,
        signal: i == 2,
    };
    let frames: Vec<CoreFrame> = (0..400).map(frame).collect();
    let names = (0..400).map(|i| format!("a_function_{}{i}", "with_a_long_name_".repeat(i % 12)).into());
    let bodies = [
        Body::Stack { id: STACK, frames: frames.iter().map(|f| f.ip).collect(), cut: true },
        Body::StackNames { id: STACK, names: names.collect() },
    ];
    app.ingest(Message::Events(bodies.map(|body| Event::new(3 * S, Source::ProcPoll, body)).into()));
    let t = CoreThread {
        tid: 4242,
        ip: frames[0].ip,
        sp: frames[0].sp,
        stack: STACK,
        regs: (0..16).map(|i| ARENA + 0x1100 + i).collect(),
        ..CoreThread::default()
    };
    let why = "the core file does not have the stack at 0x7f0000008400, because it ends before that";
    t.walked.set(CoreStack::new(frames, Some(why.into()))).expect("followed once");
    app.with_core(CoreView {
        file: "core.4242".into(),
        writer: "the kernel",
        signal: Some("SIGSEGV at 0x10".into()),
        what: "SIGSEGV (11) at 0x10 ended the program: no memory is mapped there (SEGV_MAPERR)".into(),
        start: Some((ARENA + 0x2000, "the stack pointer of the thread, because nothing is mapped at 0x10".into())),
        threads: vec![t],
        registers: &[
            "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
            "r15",
        ],
        ..CoreView::default()
    })
}

/// Memory that reads as "memlive " over and over.
struct Text;

impl mlv_core::memory::MemoryReader for Text {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize, String> {
        for (i, b) in buf.iter_mut().enumerate() {
            *b = b"memlive "[(addr as usize + i) % 8];
        }
        Ok(buf.len())
    }
}

/// The two lines under the map on a terminal `w` columns wide and 24 high,
/// each as its parts.
fn strip(app: &mut App, w: u16) -> [Vec<String>; 2] {
    let rows = rows(app, w, 24);
    [17, 18].map(|y| rows[y].trim().split(" · ").map(String::from).collect())
}

/// On a terminal of 80 by 24, two lines under the map describe the cursor's
/// cell, and the map's bottom border is the legend.
#[test]
fn a_narrow_map_describes_the_cursors_cell_under_it() {
    let mut app = with_blocks().with_memory(Box::new(Text));
    let press = |app: &mut App, keys: &str| keys.chars().for_each(|c| app.handle_key(KeyEvent::from(KeyCode::Char(c))));
    let [place, contents] = strip(&mut app, 80);
    assert_eq!(place, ["0x7f0000001000", "[anon]", "2 MiB rw-p", "64K in RAM", "malloc arena"]);
    assert_eq!(contents, ["looks ▂▂ malloc arena", "all in RAM", "block 1 of 2 (i) 96B make_buffer"]);
    let legend = rows(&mut app, 80, 24)[16].clone();
    assert!(legend.starts_with("└ kind (c)  ███ code  ███ malloc arena  ─"), "{legend}");
    press(&mut app, "i");
    assert!(strip(&mut app, 80)[1].contains(&"block 2 of 2 (i) 192B make_vector".to_string()), "the block i picks");
    // A selection, then a cell without a mapping.
    press(&mut app, "vll");
    let [_, contents] = strip(&mut app, 80);
    assert_eq!(contents[..4], ["selected 12 KiB", "12K mapped", "12K in RAM", "heap 288B in 2 blocks"]);
    press(&mut app, "v");
    app.jump_to(EXE + 0x6000);
    let [place, contents] = strip(&mut app, 80);
    assert_eq!(place, ["0x55555555a000", "nothing is mapped in this cell"]);
    assert_eq!(contents, ["demo ends 4 KiB below", "[anon] starts 41.7 TiB above"]);
    // The byte under the hex view's cursor.
    app.jump_to(ARENA + 0x1100);
    press(&mut app, "x");
    press(&mut app, "lll");
    let [place, contents] = strip(&mut app, 80);
    assert_eq!(place, ["0x7f0000001103", "in 96 B make_buffer +0x3", "[anon]", "2 MiB rw-p"]);
    assert_eq!(contents, ["u8 108 'l'", "u32 1702259052", "string \"live memlive memlive memlive m…"]);
    // One where nothing is mapped has no page to speak of.
    press(&mut app, "g55555555a000");
    app.handle_key(KeyEvent::from(KeyCode::Enter));
    assert_eq!(strip(&mut app, 80), [vec!["0x55555555a000", "nothing is mapped here"], vec![""]]);
}

/// Narrower still, the lines lose whole parts, the least useful first: what
/// a line says, the line of a wider terminal says too.
#[test]
fn the_lines_under_a_narrow_map_lose_whole_parts() {
    let mut app = with_blocks().with_memory(Box::new(Text));
    let check = |app: &mut App| {
        let mut wider = strip(app, 89);
        for w in (40..89).rev() {
            let narrower = strip(app, w);
            for (line, wide) in narrower.iter().zip(&wider) {
                assert!(line.iter().all(|part| wide.contains(part)), "at {w} columns: {line:?}, wider: {wide:?}");
                assert!(!line[0].is_empty(), "nothing left at {w} columns");
            }
            wider = narrower;
        }
    };
    check(&mut app);
    app.handle_key(KeyEvent::from(KeyCode::Char('v')));
    check(&mut app);
    app.handle_key(KeyEvent::from(KeyCode::Esc));
    app.handle_key(KeyEvent::from(KeyCode::Char('x')));
    check(&mut app);
}

/// A low terminal keeps rows for the map before the lines under it get any.
#[test]
fn a_low_map_keeps_its_rows() {
    for (h, lines, cells) in [(24, 2, 11), (17, 2, 4), (16, 1, 4), (15, 0, 4), (12, 0, 1)] {
        let mut app = with_blocks();
        let rows = rows(&mut app, 80, h);
        let strip = rows.iter().filter(|r| r.starts_with(" 0x7f0000001000") || r.starts_with(" looks ")).count();
        assert_eq!(strip, lines, "at 80×{h}: {rows:#?}");
        assert_eq!(app.grid_hits.map(|hits| hits.rows.len()), Some(cells), "rows of cells at 80×{h}");
    }
}

/// The header names the program, without the directories it is in where the
/// terminal has no room for them.
#[test]
fn the_header_names_the_program() {
    let mut app = with_blocks();
    let first = |app: &mut App, w: u16| rows(app, w, 24)[0].clone();
    for (cmdline, narrow) in [
        ("/home/someone/work/target/release/demo /tmp/input", "run · demo /tmp/input"),
        ("./demo --level 3", "run · ./demo --level 3"),
        ("demo /home/someone/a-file", "run · demo /home/someone/a-fi"),
        ("a-directory-without-a-name/ input", "run · a-directory-without-a-n"),
    ] {
        app.target.cmdline = cmdline.into();
        app.target.launched = true;
        assert!(first(&mut app, 80).contains(narrow), "{}", first(&mut app, 80));
        assert!(first(&mut app, 120).contains(&format!("run · {cmdline}")), "{}", first(&mut app, 120));
    }
    // A wide terminal has room for most paths, but not for every one.
    app.target.cmdline = format!("/home/someone/{}demo --level 3", "a-directory/".repeat(6));
    for (w, shown) in [(120, "run · demo --level 3  "), (180, "/a-directory/demo --level 3  ")] {
        assert!(first(&mut app, w).contains(shown), "at {w}: {}", first(&mut app, w));
    }
    // Where its name has no room beside the pid, that goes, and then how
    // memlive came to the program. At every width an argument may be cut, but
    // not to another number.
    (app.target.pid, app.target.parent) = (4_194_001, Some(4_194_000));
    app.target.cmdline = "/opt/a-program-of-many-letters 65536 98765".into();
    for (w, shown) in [
        (114, " memlive · pid 4194001 · child of 4194000 · /opt/a-program-of-many-letters 65536 98765  "),
        (110, " memlive · pid 4194001 · child of 4194000 · a-program-of-many-letters 65536 98765  "),
        (89, " memlive · child of 4194000 · a-program-of-many-letters 65536  "),
        (80, " memlive · a-program-of-many-letters 65536 98765  "),
        (74, " memlive · a-program-of-many-letters 65536 987…  "),
    ] {
        let line = first(&mut app, w);
        assert!(line.starts_with(shown), "at {w}: {line}");
    }
}

/// What the leak scan at the program's exit found: `bytes` of `make_buffer`'s.
fn scan_at_exit(bytes: u64) -> ExitScan {
    let held = Held { bytes, blocks: 1 };
    let mut scan = ExitScan::copied(MemoryImage::with_room([(ARENA, ARENA + 0x1000)]), 0);
    scan.outcome = Outcome::Found(Leaks { leaked: held, live: held, stacks: vec![(1, held)], ..Leaks::default() });
    scan
}

/// The Sites and Heap tabs leave out whole columns too, and each of their
/// values stays whole.
#[test]
fn sites_and_arenas_cut_no_value_short() {
    let words = |row: &str| -> BTreeSet<String> {
        // The name of a site, after its mark, may be cut.
        let row = row.split('▸').next().unwrap_or_default();
        row.split([' ', '│']).filter(|w| !w.is_empty()).map(String::from).collect()
    };
    let mut app = with_blocks();
    let by = |ts_ns, body| Event { ts_ns, tid: 4242, src: Source::Agent, body };
    app.handle_key(KeyEvent::from(KeyCode::Char('d')));
    app.ingest(Message::Events(vec![
        by(4 * S, Body::Alloc { addr: ARENA + 0x10_0000, size: LONG_SIZE, stack: 1 }),
        by(5 * S, Body::Free { addr: ARENA + 0x1100, size: None, stack: NO_STACK }),
        by(6 * S, Body::ExitScan(Arc::new(scan_at_exit(LONG_SIZE)))),
    ]));
    let cases = [(Tab::Sites, "make_buffer", "+1023.8K"), (Tab::Heap, "0x7f0000000000", "1.0M")];
    for (tab, key, value) in cases {
        app.tab = tab;
        let row = |app: &mut App, w| -> String {
            let rows = rows(app, w, 24);
            rows.iter().find(|r| r.contains(key)).unwrap_or_else(|| panic!("no {key} at {w}: {rows:#?}")).clone()
        };
        let whole = words(&row(&mut app, 300));
        assert!(whole.contains(value), "{value} is not among {whole:?}");
        for w in 60..=200 {
            let shown = words(&row(&mut app, w));
            assert!(shown.is_subset(&whole), "{tab:?} cut at {w}: {:?}", shown.difference(&whole).collect::<Vec<_>>());
            assert!(shown.contains(value), "{tab:?} at {w} columns: {shown:?}");
        }
    }
    // What has no column is said of the selected row. The title says what growth
    // and leaks are measured from.
    app.tab = Tab::Sites;
    let sites = rows(&mut app, 80, 24).join("\n");
    let title = "┌ sites · 2 · by live bytes (s) · growth since +2.0s · leaked: at the exit ";
    assert!(sites.contains(title) && sites.contains(" 1023.9K   ▸ make_buffer "), "{sites}");
    assert!(sites.contains("selected: trend ") && sites.contains(" · allocs 2 "), "{sites}");
    app.tab = Tab::Heap;
    let heap = rows(&mut app, 80, 24).join("\n");
    assert!(heap.contains("└ selected: in RAM 64K · free "), "{heap}");
}

/// The names that are too long for a list are cut where they still tell one
/// from the other: the function's, not the class's, and the file's, not that of
/// its directories.
#[test]
fn names_too_long_for_a_list_still_differ() {
    let mut app = with_blocks();
    let by = |body| Event { ts_ns: 3 * S, tid: 1, src: Source::Agent, body };
    let mut events = Vec::new();
    for (id, function) in [(11, "AllocateBuffer"), (12, "AllocateHeader")] {
        let name = format!("acme::storage::BufferPool::{function}(unsigned long)");
        events.push(by(Body::Stack { id, frames: vec![0x1000 * u64::from(id), 0x100], cut: false }));
        events.push(by(Body::StackNames { id, names: vec![name.as_str().into(), "main".into()] }));
        events.push(by(Body::Alloc { addr: ARENA + 0x4_0000 + 0x100 * u64::from(id), size: 64, stack: id }));
    }
    let library = "/usr/lib/x86_64-linux-gnu/a-directory-of-many-letters-more/libstorage.so.1.2.3";
    events.push(map(ARENA - 0x9000, ARENA - 0x8000, "r--p", Some(library)));
    app.ingest(Message::Events(events));
    for w in [60, 80, 100, 120, 160, 250] {
        // The narrowest table has room for a part of the file's name only.
        let library = if w == 60 { "libstorag…" } else { "libstorage.so.1.2.3" };
        for (tab, names) in [(Tab::Sites, &["AllocateBuffer", "AllocateHeader"][..]), (Tab::Mappings, &[library])] {
            app.tab = tab;
            let rows = rows(&mut app, w, 24);
            for name in names {
                assert!(rows.iter().any(|r| r.contains(name)), "{name} at {w}: {rows:#?}");
            }
        }
    }
}

/// A title too long for a narrow terminal loses whole parts, and a list of
/// files shows the names that tell them apart.
#[test]
fn narrow_tabs_lose_whole_parts_of_a_title_and_keep_file_names() {
    let mut app = with_blocks();
    let mut title = |tab, w| {
        app.tab = tab;
        let rows = rows(&mut app, w, 24);
        let top = rows.iter().find(|r| r.starts_with('┌')).expect("the tab's border");
        top.trim_matches(['┌', '─', '┐']).to_string()
    };
    for tab in [Tab::Mappings, Tab::Sites, Tab::Threads, Tab::Events, Tab::Heap] {
        let whole = title(tab, 300);
        let parts: Vec<&str> = whole.trim().split(" · ").collect();
        for w in 60..90 {
            let shown = title(tab, w);
            let shown: Vec<&str> = shown.trim().split(" · ").collect();
            assert!(
                shown[0] == parts[0] && shown.iter().all(|p| parts.contains(p)),
                "{tab:?} at {w} columns: {shown:?}"
            );
        }
    }
    app.ingest(Message::Events(vec![map(
        EXE + 0x10_0000,
        EXE + 0x10_5000,
        "r--p",
        Some("/usr/lib/a/long/path/of/lib.so"),
    )]));
    for tab in [Tab::Mappings, Tab::Events] {
        app.tab = tab;
        let screen = rows(&mut app, 80, 24).join("\n");
        assert!(screen.contains(" lib.so ") && !screen.contains("/usr"), "{tab:?}: {screen}");
    }
}

/// On a wide terminal, the legend has a column of its own at the right end
/// where the map leaves room for it, and no column beside the map's cells
/// stays blank. A map whose rows have just doubled their cells leaves less:
/// there the legend stands under the inspector, as on smaller terminals.
#[test]
fn a_wide_terminal_gives_the_legend_a_column() {
    let panels = |app: &mut App, w: u16| -> (Vec<String>, u16) {
        let rows = rows(app, w, 70);
        // The header names the colors too.
        let legends = rows[3..].iter().filter(|r| r.contains("color: ")).count();
        assert_eq!(legends, 1, "one legend at {w}: {rows:#?}");
        let titles =
            rows[3].split(['┌', '─', '┐']).map(|t| t.trim().split(" · ").next().unwrap_or_default().to_string());
        let hits = app.grid_hits.as_ref().expect("the map says where it drew its cells");
        let cells = hits.x + hits.geom.columns as u16 * hits.cell_w;
        (titles.filter(|t| !t.is_empty()).collect(), hits.right - cells)
    };
    let (two, three) = (["map", "inspect"].as_slice(), ["map", "inspect", "legend"].as_slice());
    // Addresses of 12 digits, and of 16.
    for (mut app, room_from) in [(with_blocks(), 231), (long_values(true), 235)] {
        for w in 90..190 {
            assert_eq!(panels(&mut app, w).0, two, "at {w} columns");
        }
        for (w, shown) in [(190, two), (room_from - 1, two), (room_from, three), (250, three), (280, three)] {
            assert_eq!(panels(&mut app, w), (shown.iter().map(|t| t.to_string()).collect(), 0), "at {w} columns");
        }
        // 128 cells a row, and the room beside them.
        for (w, shown) in [(320, two), (350, two), (363, three), (500, three)] {
            assert_eq!(panels(&mut app, w), (shown.iter().map(|t| t.to_string()).collect(), 0), "at {w} columns");
        }
    }
}

/// The hex view's lines are shorter than the map's rows: from 190 columns
/// on, they leave the legend its column.
#[test]
fn a_wide_terminal_shows_the_legend_beside_the_hex_view() {
    let mut app = with_blocks().with_memory(Box::new(Text));
    rows(&mut app, 120, 44);
    app.handle_key(KeyEvent::from(KeyCode::Char('x')));
    for (w, column) in [(180, false), (189, false), (190, true), (200, true), (250, true)] {
        let rows = rows(&mut app, w, 44);
        assert_eq!(rows[3].contains("┐┌ legend "), column, "at {w}: {}", rows[3]);
        assert!(rows[3].contains("┐┌ inspect "), "at {w}: {}", rows[3]);
        assert!(rows[4].contains("|memlive memlive |"), "the text is whole at {w}: {}", rows[4]);
    }
}

/// On a terminal of 80 columns a prompt keeps the end of what is typed and
/// its cursor in view, and a message that is longer takes the rows it needs.
#[test]
fn a_narrow_terminal_shows_what_is_typed_and_whole_messages() {
    let mut app = with_blocks();
    let press = |app: &mut App, keys: &str| keys.chars().for_each(|c| app.handle_key(KeyEvent::from(KeyCode::Char(c))));
    press(&mut app, "/");
    assert_eq!(rows(&mut app, 80, 24)[23].trim_end(), "search (name, size, tid N, \"text\", x:ff, =42): █");
    assert_eq!(rows(&mut app, 60, 24)[23].trim_end(), "search: █");
    let name = "a_function_whose_name_is_longer_than_the_columns_that_are_left_for_it";
    press(&mut app, name);
    let line = rows(&mut app, 80, 24)[23].clone();
    assert!(line.ends_with("_columns_that_are_left_for_it█") && line.contains(": …"), "{line}");
    app.handle_key(KeyEvent::from(KeyCode::Esc));
    // "true scale: … at its real size (u: fold it again)": 88 columns.
    press(&mut app, "u");
    let screen = rows(&mut app, 80, 24);
    let message = format!("{} {}", screen[22].trim(), screen[23].trim());
    assert!(message.starts_with("true scale: ") && message.ends_with("(u: fold it again)"), "{message}");
}

/// At every width, a message is whole, over as many rows as it takes, and
/// typing longer than the line shows its end. A message too long for six
/// rows says that it goes on.
#[test]
fn long_messages_and_typing_show_their_ends() {
    let mut app = with_blocks();
    let path = format!("/home/someone/{}/recording-1234567890.mlvr", "a-directory/".repeat(8));
    let message = format!("saved 1234567 events, 98.7M, to {path}");
    for w in 60..=200 {
        app.set_status(message.clone());
        let screen = rows(&mut app, w, 44);
        // A path longer than a row is cut into rows, without a space.
        let end: String = screen[38..].iter().map(|r| r.trim()).collect::<Vec<_>>().concat().replace(' ', "");
        assert!(end.ends_with(&message.replace(' ', "")), "at {w} columns: {:#?}", &screen[38..]);
    }
    app.set_status("a word and ".repeat(100));
    let screen = rows(&mut app, 120, 44);
    assert!(screen[38].starts_with(" a word") && screen[43].trim_end().ends_with('…'), "{:#?}", &screen[36..]);
    app.clear_status();
    app.handle_key(KeyEvent::from(KeyCode::Char('/')));
    path.chars().for_each(|c| app.handle_key(KeyEvent::from(KeyCode::Char(c))));
    for w in 60..=160 {
        let line = rows(&mut app, w, 44).pop().unwrap_or_default();
        assert!(line.contains(": …") && line.ends_with("1234567890.mlvr█"), "at {w} columns: {line}");
    }
}

/// The timeline, under the tabs and over the whole screen, loses whole parts
/// of its lines where they do not fit, and no number its end.
#[test]
fn the_timeline_cuts_no_number_short() {
    let press = |app: &mut App, keys: &str| keys.chars().for_each(|c| app.handle_key(KeyEvent::from(KeyCode::Char(c))));
    let mut app = with_blocks();
    // More than 100 000 events a second, a mark with a long name, and a
    // watched cell.
    let block = ARENA + 0x20_0000;
    let burst = (0..20_000u64).map(|i| {
        let body = match i % 2 {
            0 => Body::Alloc { addr: block, size: 64, stack: 1 },
            _ => Body::Free { addr: block, size: None, stack: NO_STACK },
        };
        Event { ts_ns: 6 * S + i * 1000, tid: 4242, src: Source::Agent, body }
    });
    app.ingest(Message::Events(burst.collect()));
    let mark = Body::Mark { label: "a phase with a long name".into() };
    app.ingest(Message::Events(vec![Event::new(7 * S, Source::Launcher, mark)]));
    rows(&mut app, 120, 44);
    press(&mut app, "w");
    // Its message would stand over the timeline's border.
    app.clear_status();
    let border = |row: &str, w: u16| {
        let end = row.chars().rev().nth(1);
        assert!(matches!(end, Some(' ' | '─')), "cut at {w} columns: {row}");
    };
    for w in 60..=130 {
        let screen = rows(&mut app, w, 44);
        let lines: Vec<&String> =
            screen.iter().filter(|r| r.starts_with("┌ timeline") || r.starts_with("└ peak")).collect();
        assert_eq!(lines.len(), 2, "at {w} columns: {screen:#?}");
        lines.iter().for_each(|line| border(line, w));
        // The watched cell's address goes before the changes counted there.
        assert!(lines[0].contains(" · watching ") && lines[0].contains(" (0 changes) "), "at {w}: {}", lines[0]);
        assert_eq!(lines[0].contains(" 0x7f0000001000 "), w >= 108, "at {w}: {}", lines[0]);
    }
    press(&mut app, "t");
    app.clear_status();
    let mut without_peak = Vec::new();
    for w in 60..=130 {
        let screen = rows(&mut app, w, 24);
        border(screen.iter().find(|r| r.starts_with("┌ timeline")).expect("the timeline's title"), w);
        let said = |row: &str| row.trim_matches(['│', ' ']).to_string();
        let cursor = screen.iter().map(|r| said(r)).find(|r| r.starts_with("cursor ")).expect("the cursor's line");
        // It ends with the moment of the cursor or of the mark, or the keys.
        let end = cursor.rsplit(' ').next().unwrap_or_default();
        assert!(end == "it)" || (end.starts_with('+') && end.ends_with('s')), "cut at {w} columns: {cursor}");
        let bands: Vec<usize> = (0..screen.len()).filter(|&y| screen[y].contains(" at the cursor")).collect();
        assert_eq!(bands.len(), 3, "at {w} columns: {screen:#?}");
        for y in bands {
            let title = said(&screen[y]);
            match title.split_once(" · peak in view ") {
                // The scale under the title starts at the peak.
                Some((_, peak)) => assert_eq!(said(&screen[y + 1]).split(" ┤").next(), Some(peak), "at {w}: {title}"),
                None => {
                    assert!(title.ends_with(" at the cursor"), "cut at {w} columns: {title}");
                    without_peak.push(w);
                }
            }
        }
    }
    assert!(without_peak.contains(&60) && !without_peak.contains(&100), "{without_peak:?}");
}

/// Help says the same at every width: where one of its lines does not fit,
/// they wrap, and no word of them is lost.
#[test]
fn help_says_the_same_at_every_width() {
    let mut app = with_blocks();
    let message = "a message as long as it takes to say what went wrong, ".repeat(4) + "and where";
    app.ingest(Message::Events(vec![Event::warning(5 * S, Collector::Poller, message.as_str())]));
    app.clear_status();
    app.tab = Tab::Help;
    let text = |app: &mut App, w: u16| -> Vec<String> {
        let rows = rows(app, w, 1500);
        rows[4..].iter().take_while(|r| !r.starts_with('└')).map(|r| r.trim_matches(['│', '▌']).to_string()).collect()
    };
    let words = |text: Vec<String>| -> Vec<String> { text.join(" ").split_whitespace().map(String::from).collect() };
    let whole = words(text(&mut app, 300));
    assert!(whole.len() > 1000 && whole.join(" ").contains(&message), "{whole:?}");
    for w in [60, 80, 89, 90, 100, 120, 150, 189] {
        assert_eq!(words(text(&mut app, w)), whole, "at {w} columns");
    }
    // Where its lines do not fit, they are joined before they wrap: the first
    // two rows of the text on reading the map are full.
    for (w, full) in [(80, 65), (120, 105)] {
        let rows = text(&mut app, w);
        let at = rows
            .iter()
            .position(|r| r.contains("Each row of the map starts at the address"))
            .expect("the text on the map");
        assert!(rows[at..at + 2].iter().all(|r| r.trim().chars().count() > full), "at {w}: {:#?}", &rows[at..at + 2]);
    }
}

/// Every view draws on terminals of any shape without a panic: a single
/// cell, a few rows, the sizes on both sides of where the screen lays itself
/// out anew, and a wall of a thousand columns. What stays open while the
/// terminal changes its size is drawn at each in turn.
#[test]
fn no_size_of_the_terminal_panics() {
    let press = |app: &mut App, keys: &str| keys.chars().for_each(|c| app.handle_key(KeyEvent::from(KeyCode::Char(c))));
    let map = || with_blocks().with_memory(Box::new(Text));
    let views: [(&str, &dyn Fn() -> App); 23] = [
        ("map", &map),
        ("dense Hilbert map with the minimap", &|| with(map(), |app| press(app, "D#M"))),
        ("map at true scale", &|| with(map(), |app| press(app, "u0"))),
        ("only what is in RAM", &|| with(map(), |app| press(app, "U"))),
        ("the same in large cells", &|| with(map(), |app| press(app, "U**+"))),
        ("the same in dense mode", &|| with(map(), |app| press(app, "UDj"))),
        ("selection", &|| with(map(), |app| press(app, "vlljj"))),
        ("colors by site, against a baseline", &|| with(map(), |app| press(app, "d"))),
        ("hex view", &|| with(map(), |app| press(app, "x"))),
        ("whole inspector", &|| with(map(), |app| press(app, "e"))),
        ("whole inspector of a byte", &|| with(map(), |app| press(app, "xe"))),
        ("full-screen timeline", &|| with(map(), |app| press(app, "t"))),
        ("prompt", &|| with(map(), |app| press(app, "/a long word to look for"))),
        ("long values, mappings", &|| with(long_values(true), |app| press(app, "2"))),
        ("sites with their call paths", &|| with(map(), |app| press(app, "d3l"))),
        ("long values, threads", &|| with(long_values(true), |app| press(app, "4"))),
        ("events", &|| with(map(), |app| press(app, "5"))),
        ("arenas", &|| with(long_values(true), |app| press(app, "6"))),
        ("help", &|| with(map(), |app| press(app, "7"))),
        ("map of a core file", &crashed),
        ("whole inspector of a core file's stack", &|| with(crashed(), |app| press(app, "Ee"))),
        ("call stack in a core file", &|| with(crashed(), |app| press(app, "4ljjjj"))),
        ("registers in a core file", &|| with(crashed(), |app| press(app, "4r"))),
    ];
    let widths = [1, 2, 3, 5, 10, 19, 20, 29, 30, 39, 45, 79, 80, 89, 90, 119, 120, 128, 129, 179, 180, 187, 235, 1000];
    let heights = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 15, 16, 17, 24, 39, 40, 70, 300];
    let sizes = widths.iter().flat_map(|&w| [(w, 1), (w, 5), (w, 24)]);
    let sizes: Vec<(u16, u16)> =
        sizes.chain(heights.iter().flat_map(|&h| [(1, h), (20, h), (80, h), (250, h)])).collect();
    for (name, view) in views {
        // A first frame puts the cursor where the keys start from.
        let mut app = view();
        for &(w, h) in &sizes {
            let drawn = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| rows(&mut app, w, h)));
            assert!(drawn.is_ok(), "{name} at {w}×{h}");
        }
    }
}

fn with(mut app: App, change: impl Fn(&mut App)) -> App {
    rows(&mut app, 120, 44);
    change(&mut app);
    app
}
