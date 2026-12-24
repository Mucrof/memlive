//! Renders the interface into an in-memory terminal and checks what a user
//! would see. Run with `--nocapture` to print the screens.

use std::sync::Arc;

use mlv_core::layout::Line;
use mlv_core::vma::classify;
use mlv_core::{Body, Counters, Event, Message, Perms, Source, Vma};
use mlv_tui::app::Tab;
use mlv_tui::squares::SquareSize;
use mlv_tui::{App, TargetSummary, ui};
use ratatui::Terminal;
use ratatui::backend::TestBackend;

fn vma(start: u64, end: u64, perms: &str, inode: u64, name: Option<&str>) -> Event {
    let perms = Perms::parse(perms).unwrap();
    let name: Option<Arc<str>> = name.map(Arc::from);
    let v =
        Vma { start, end, perms, offset: 0, dev: (8, 1), inode, kind: classify(perms, inode, name.as_deref()), name };
    Event::new(1, Source::ProcPoll, Body::map(v))
}

/// A small process: an executable, a heap, a glibc-style arena with a guard
/// reservation, libc and a stack.
fn sample_app() -> App {
    let mut app = App::new(TargetSummary {
        pid: 4242,
        name: "demo".into(),
        cmdline: "./demo --level 3".into(),
        launched: true,
        residency: "PAGEMAP_SCAN".into(),
        events: "/proc, read 10 times per second".into(),
        parent: None,
        ..TargetSummary::default()
    });
    app.truecolor = true;
    app.ingest(Message::Events(sample_events()));
    app
}

/// The events of [`sample_app`]'s process.
fn sample_events() -> Vec<Event> {
    vec![
        vma(0x5555_5555_4000, 0x5555_5555_6000, "r--p", 11, Some("/usr/bin/demo")),
        vma(0x5555_5555_6000, 0x5555_5555_9000, "r-xp", 11, Some("/usr/bin/demo")),
        vma(0x5555_5555_9000, 0x5555_5555_a000, "rw-p", 11, Some("/usr/bin/demo")),
        vma(0x5555_5557_0000, 0x5555_5559_1000, "rw-p", 0, Some("[heap]")),
        vma(0x7f00_0000_0000, 0x7f00_0002_1000, "rw-p", 0, None),
        vma(0x7f00_0002_1000, 0x7f00_0400_0000, "---p", 0, None),
        vma(0x7f00_1000_0000, 0x7f00_1002_8000, "r--p", 22, Some("/usr/lib/libc.so.6")),
        vma(0x7f00_1002_8000, 0x7f00_101b_0000, "r-xp", 22, Some("/usr/lib/libc.so.6")),
        vma(0x7ffc_0000_0000, 0x7ffc_0002_1000, "rw-p", 0, Some("[stack]")),
        Event::new(1, Source::ProcPoll, Body::ThreadStart { tid: 4242, name: "demo".into() }),
        Event::new(
            1,
            Source::ProcPoll,
            Body::Counters(Box::new(Counters { rss: 3 << 20, threads: 1, ..Default::default() })),
        ),
    ]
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
    println!("{out}");
    out
}

/// A cell whose one mapped page is not its first is described by that page:
/// of the first, which is not mapped, nothing is ever known.
#[test]
fn a_cell_with_one_page_mapped_at_its_end_is_described_by_that_page() {
    use mlv_core::pages::{PageFlags, PageRun};
    use ratatui::crossterm::event::{KeyCode, KeyEvent};
    let (start, end) = (0x7000_1000, 0x7000_2000);
    let mut app = App::new(TargetSummary::default());
    let runs = vec![PageRun { start, end, flags: PageFlags(PageFlags::PRESENT) }];
    let scan = Event::new(2, Source::PageScan, Body::PageRuns { start, end, runs });
    app.ingest(Message::Events(vec![vma(start, end, "rw-p", 0, None), scan]));
    render(&mut app, 120, 30);
    for c in "=8K".chars() {
        app.handle_key(KeyEvent::from(KeyCode::Char(c)));
    }
    app.handle_key(KeyEvent::from(KeyCode::Enter));
    let screen = render(&mut app, 120, 30);
    assert!(screen.contains("cell    8 KiB at 0x70000000"), "a cell that begins a page before");
    assert!(screen.contains("page    in RAM"));
}

/// Memory that nothing may read.
struct NotToBeRead;

impl mlv_core::memory::MemoryReader for NotToBeRead {
    fn read(&self, at: u64, _: &mut [u8]) -> Result<usize, String> {
        panic!("memlive read {at:#x}");
    }
}

/// A guard page is named as one: it has no contents that could be in RAM or
/// swapped out. A cell of several pages counts it. The view of the bytes says
/// why it shows none, in a line that is whole on a screen of 80 columns.
#[test]
fn a_guard_page_is_called_one() {
    use mlv_core::pages::{PageFlags, PageRun};
    use ratatui::crossterm::event::{KeyCode, KeyEvent};
    let (start, end) = (0x7000_0000, 0x7000_4000);
    let mut app = App::new(TargetSummary::default()).with_memory(Box::new(NotToBeRead));
    let runs = vec![
        PageRun { start, end: start + 0x1000, flags: PageFlags(PageFlags::GUARD) },
        PageRun { start: start + 0x3000, end, flags: PageFlags(PageFlags::PRESENT) },
    ];
    let scan = Event::new(2, Source::PageScan, Body::PageRuns { start, end, runs });
    app.ingest(Message::Events(vec![vma(start, end, "rw-p", 0, None), scan]));
    render(&mut app, 120, 30);
    let mut cells_of = |size: &str| {
        for c in size.chars() {
            app.handle_key(KeyEvent::from(KeyCode::Char(c)));
        }
        app.handle_key(KeyEvent::from(KeyCode::Enter));
        render(&mut app, 120, 30)
    };
    assert!(cells_of("=4K").contains("page    guard page, no access"));
    let pages = cells_of("=16K");
    assert!(pages.contains("pages   1/4 in RAM") && pages.contains("1 guard") && !pages.contains("swapped"));
    cells_of("=4K");
    app.handle_key(KeyEvent::from(KeyCode::Char('x')));
    let bytes = render(&mut app, 80, 24);
    assert!(bytes.contains("0x70000000: guard page (the program crashes if it touches this page)"), "{bytes}");
}

#[test]
fn overview_fits_and_folds_gaps() {
    let mut app = sample_app();
    let screen = render(&mut app, 120, 30);
    assert!(screen.contains("pid 4242"));
    assert!(screen.contains("unmapped"), "gaps are folded");
    assert!(screen.contains("555555550000") || screen.contains("555555554000"), "row gutter shows addresses");
    assert!(screen.contains("[]"), "cursor is drawn");
    assert!(screen.contains("/usr/bin/demo"), "inspector shows the mapping under the cursor");
    assert!(app.grid.fit);
}

#[test]
fn zooming_to_pages_shows_exact_rows() {
    let mut app = sample_app();
    render(&mut app, 120, 30);
    app.jump_to(0x7f00_0000_0000);
    app.handle_key(ratatui::crossterm::event::KeyEvent::from(ratatui::crossterm::event::KeyCode::Char('Z')));
    let screen = render(&mut app, 120, 30);
    assert!(screen.contains("7f0000000000"));
    assert!(!app.grid.fit);
}

/// Below a page the header names the stop a cell is at, and the ruler counts
/// bytes in hex, to add onto the row's address in the gutter.
#[test]
fn sixteen_bytes_a_cell_is_named_and_the_ruler_counts_bytes() {
    use ratatui::crossterm::event::{KeyCode, KeyEvent};
    let mut app = sample_app();
    render(&mut app, 120, 30);
    app.jump_to(0x5555_5557_0000);
    for c in "=4K".chars() {
        app.handle_key(KeyEvent::from(KeyCode::Char(c)));
    }
    app.handle_key(KeyEvent::from(KeyCode::Enter));
    let screen = render(&mut app, 120, 30);
    assert!(screen.contains("cell 4 KiB (page)"), "the header names the stop");
    assert!(screen.contains("+64K"), "a page or more: the ruler gives sizes");
    for _ in 0..4 {
        app.handle_key(KeyEvent::from(KeyCode::Char('+')));
    }
    let screen = render(&mut app, 120, 30);
    assert!(screen.contains("cell 16 B (malloc alignment)"));
    assert!(screen.contains("+0x80") && screen.contains("+0x100"), "below a page: hex offsets");
}

#[test]
fn other_tabs_render() {
    let mut app = sample_app();
    for tab in [Tab::Mappings, Tab::Threads, Tab::Events, Tab::Help] {
        app.tab = tab;
        let screen = render(&mut app, 120, 44);
        match tab {
            Tab::Mappings => assert!(screen.contains("libc.so.6")),
            Tab::Threads => assert!(screen.contains("4242")),
            Tab::Events => assert!(screen.contains("map")),
            _ => assert!(screen.contains("Reading the map") && screen.contains("shade")),
        }
    }
}

/// The help tab is taller than most terminals: it scrolls to its end.
#[test]
fn help_scrolls_to_its_end() {
    use ratatui::crossterm::event::{KeyCode, KeyEvent};
    let mut app = sample_app();
    app.tab = Tab::Help;
    assert!(!render(&mut app, 120, 30).contains("Quit. If memlive started the program, the program ends too,"));
    app.handle_key(KeyEvent::from(KeyCode::End));
    let screen = render(&mut app, 120, 30);
    assert!(
        screen.contains("Quit. If memlive started the program, the program ends too,"),
        "the last line is reachable"
    );
    app.handle_key(KeyEvent::from(KeyCode::Home));
    assert!(render(&mut app, 120, 30).contains("This session"));
}

/// Help lists every tab with the number that shows it, as the tab line
/// does, and says how to go back.
#[test]
fn help_names_every_tab_by_its_number() {
    use ratatui::crossterm::event::{KeyCode, KeyEvent};
    let mut app = sample_app();
    app.tab = Tab::Help;
    app.handle_key(KeyEvent::from(KeyCode::End));
    let screen = render(&mut app, 120, 60);
    let tabs = "Switch tabs: 1 Map, 2 Mappings, 3 Sites, 4 Threads, 5 Events, 6 Heap, 7 Help";
    assert!(screen.contains(tabs), "the tabs are named");
    assert_eq!(Tab::ALL.len(), 7, "a new tab needs its name in this test");
    assert!(screen.contains("Press ? or Esc to go back."));
}

/// A busy header at 120 columns: the heap, the calls a second and what
/// tracing them costs come before the process's memory, so the cost per
/// call fits; how memlive collects is left to Help.
#[test]
fn a_busy_header_at_120_columns_shows_the_cost_per_call() {
    let mut app = sample_app();
    let agent = |ts, body| Event { ts_ns: ts, tid: 4242, src: Source::Agent, body };
    let mut events = vec![agent(2, Body::HeapTraced { from_start: true })];
    events.extend((0..2000u64).map(|i| agent(3, Body::Alloc { addr: 0x5555_5557_0000 + 64 * i, size: 48, stack: 0 })));
    // Two reports of the agent's counters, a second apart: 1.2 million calls
    // a second, at 180 ns each.
    let cost =
        |calls: u64| Body::TracerCost { calls, sampled: calls / 64, sampled_ns: calls / 64 * 180, blocked_ns: 0 };
    events.push(agent(1_000_000_000, cost(1_000_000)));
    events.push(agent(2_000_000_000, cost(2_200_000)));
    app.ingest(Message::Events(events));
    app.target.events = "agent (malloc, mmap) + /proc, read 10 times per second (eBPF needs root)".into();
    let screen = render(&mut app, 120, 44);
    let header = screen.lines().nth(1).unwrap();
    assert!(header.contains("heap ") && header.contains("in 2000 blocks"), "{header}");
    assert!(header.contains("tracing 180 ns/call"), "the cost per call: {header}");
    assert!(header.contains("RSS"), "{header}");
    assert!(!header.contains("events:") && !header.contains("pages:"), "collection is said in Help: {header}");
    // Narrower, the process's memory goes before the cost.
    let narrow = render(&mut app, 80, 24);
    let header = narrow.lines().nth(1).unwrap();
    assert!(header.contains("tracing 180 ns/call") && !header.contains("VSZ"), "{header}");
}

/// What a call costs is the mean of the calls measured: that of a few is no
/// figure to show, as single ones cost a hundred times as much as the others.
/// The time that the program waited for memlive is counted: it is shown at once.
#[test]
fn the_cost_per_call_waits_until_enough_calls_were_measured() {
    let header = |measured: u64, blocked_ns: u64| {
        let mut app = sample_app();
        let agent = |ts_ns, body| Event { ts_ns, tid: 0, src: Source::Agent, body };
        let cost = |ts_ns, calls, blocked_ns| {
            agent(ts_ns, Body::TracerCost { calls, sampled: measured, sampled_ns: measured * 250, blocked_ns })
        };
        app.ingest(Message::Events(vec![
            agent(2, Body::HeapTraced { from_start: true }),
            cost(1_000_000_000, 0, 0),
            cost(2_000_000_000, measured * 64, blocked_ns),
        ]));
        render(&mut app, 120, 44).lines().nth(1).unwrap().to_string()
    };
    for (measured, shown) in [(1, false), (299, false), (300, true)] {
        let quick = header(measured, 0);
        assert_eq!(quick.contains("tracing 250 ns/call"), shown, "{measured} calls measured: {quick}");
        assert_eq!(quick.contains("tracing"), shown, "{measured} calls measured: {quick}");
        let waited = header(measured, 30_000_000);
        assert_eq!(waited.contains("tracing: 3.0% of a core waiting for memlive"), !shown, "{waited}");
        assert_eq!(waited.contains("of a core + 3.0% waiting for memlive"), shown, "{waited}");
    }
}

/// At 80×24, 120×44 and 250×70, the hint line of every tab, of the hex
/// view and of the full-screen timeline ends with the way to Help: hints are
/// left out, least useful first, until the line fits. On Help it ends with
/// the way back. The tab line shows Help's title, and that of the tab shown.
#[test]
fn every_tab_shows_the_way_to_help() {
    use ratatui::crossterm::event::{KeyCode, KeyEvent};
    let draw = |app: &mut App, w: u16, h: u16| -> (String, String) {
        app.clear_status();
        let screen = render(app, w, h);
        let row = |line: Option<&str>| line.unwrap().trim_end().to_string();
        (row(screen.lines().nth(2)), row(screen.lines().last()))
    };
    for (w, h) in [(80, 24), (120, 44), (250, 70)] {
        for tab in Tab::ALL {
            let mut app = sample_app();
            app.tab = tab;
            let (tabs, hints) = draw(&mut app, w, h);
            let end = if tab == Tab::Help { "? Esc back" } else { "? help" };
            assert!(hints.ends_with(end), "{tab:?} at {w}×{h}: {hints:?}");
            assert!(hints.chars().count() <= w as usize, "{tab:?} at {w}×{h}: {hints:?}");
            assert!(tabs.ends_with("7 Help") && tabs.contains(tab.title()), "{tab:?} at {w}×{h}: {tabs:?}");
        }
        let mut app = sample_app().with_memory(Box::new(Counting));
        app.jump_to(0x5555_5555_4000);
        app.handle_key(KeyEvent::from(KeyCode::Char('x')));
        assert!(app.hex.is_some());
        let (_, hints) = draw(&mut app, w, h);
        assert!(hints.ends_with("? help") && hints.contains("follow pointer"), "hex view at {w}×{h}: {hints:?}");
        let mut app = sample_app();
        app.handle_key(KeyEvent::from(KeyCode::Char('t')));
        let (_, hints) = draw(&mut app, w, h);
        assert!(hints.ends_with("? help") && hints.contains("cursor"), "timeline at {w}×{h}: {hints:?}");
    }
    // Wide enough, the map's hints are all there.
    let (_, hints) = draw(&mut sample_app(), 250, 70);
    assert!(hints.contains("# hilbert"), "{hints:?}");
}

/// The timeline panel's title names the keys that move in time, as many
/// as fit.
#[test]
fn the_timeline_names_its_keys() {
    let mut app = sample_app();
    let screen = render(&mut app, 250, 70);
    let title = screen.lines().find(|l| l.contains("timeline ·")).unwrap();
    assert!(title.contains("t full screen") && title.contains("space pause") && title.contains(", . step"), "{title}");
    let screen = render(&mut app, 80, 24);
    let title = screen.lines().find(|l| l.contains("timeline ·")).unwrap();
    assert!(!title.contains("( )"), "the least useful are left out: {title}");
}

#[test]
fn terminals_a_row_or_two_tall_do_not_panic() {
    for h in 1..4 {
        for w in [3, 20, 80] {
            render(&mut sample_app(), w, h);
            let mut empty = App::new(TargetSummary {
                pid: 1,
                name: "x".into(),
                cmdline: "x".into(),
                launched: true,
                residency: String::new(),
                events: String::new(),
                parent: None,
                ..TargetSummary::default()
            });
            render(&mut empty, w, h);
        }
    }
}

/// Terminals from 0×0 to 4×4 cells draw every tab, in every color mode, live,
/// paused and replaying, with each of the views that take the place of the map
/// or of the screen (the full-screen timeline, the hex view, the whole
/// inspector, a prompt, a biography, a selection, a difference), without a
/// panic. The views open after
/// a first draw, which puts the map's cursor where they start from: the live
/// sessions read memory, and the replay has a capture, for the hex view. A
/// biography is read from the recording, which only the replay has here.
/// Pressed before any draw, the keys would open nothing: the hex view, a
/// selection and a biography cannot open then.
#[test]
fn terminals_of_up_to_four_by_four_cells_draw_every_tab_and_mode() {
    use mlv_tui::palette::ColorMode;
    use ratatui::crossterm::event::{KeyCode, KeyEvent};
    let ebpf = |body| Event { ts_ns: 2, tid: 4242, src: Source::Ebpf, body };
    let heap = 0x5555_5557_0000u64;
    let mut events = sample_events();
    events.extend([
        ebpf(Body::HeapTraced { from_start: true }),
        ebpf(Body::Stack { id: 1, frames: vec![0x5555_5555_7000], cut: false }),
        ebpf(Body::Alloc { addr: heap + 0x10, size: 4000, stack: 1 }),
        ebpf(Body::Alloc { addr: heap + 0x2000, size: 100, stack: 1 }),
    ]);
    let mut capture = mlv_core::contents::Capture::new(heap, heap + 0x1000, "mark 1".into());
    capture.push_copied(heap, &[0x5a; 0x1000]);
    events.extend([
        Event::new(3, Source::Launcher, Body::Mark { label: "mark 1".into() }),
        Event::new(3, Source::Launcher, Body::Contents(Arc::new(capture))),
    ]);
    let path = std::env::temp_dir().join(format!("memlive-tui-test-{}-tiny.mlvr", std::process::id()));
    let header = mlv_format::Header { version: mlv_format::file::VERSION, target_pid: 4242, ..Default::default() };
    let mut w = mlv_format::Writer::create(&path, &header, mlv_format::WriterConfig::default()).unwrap();
    for e in &events {
        w.push(e.clone()).unwrap();
    }
    w.finish().unwrap();
    let modes = [
        ColorMode::Kind,
        ColorMode::Perms,
        ColorMode::Object,
        ColorMode::Pages,
        ColorMode::Writes,
        ColorMode::Accesses,
        ColorMode::Sharing,
        ColorMode::Site,
        ColorMode::Thread,
        ColorMode::Arena,
        ColorMode::Age,
        ColorMode::Size,
    ];
    let views: [&[char]; 8] = [&[], &['t'], &['x'], &['g'], &['B'], &['v', 'l'], &['d'], &['e']];
    for state in ["live", "paused", "replaying"] {
        for tab in Tab::ALL {
            for mode in modes {
                for keys in views {
                    let mut app = match state {
                        "replaying" => {
                            sample_app().replaying(mlv_format::Player::new(mlv_format::Reader::open(&path).unwrap()))
                        }
                        _ => sample_app().with_memory(Box::new(Counting)),
                    };
                    if state != "replaying" {
                        app.ingest(Message::Events(events[sample_events().len()..].to_vec()));
                    }
                    app.tab = Tab::Map;
                    quiet_render(&mut app, 80, 24);
                    if state == "paused" {
                        app.handle_key(KeyEvent::from(KeyCode::Char(' ')));
                    }
                    app.color_mode = mode;
                    for &k in keys {
                        app.handle_key(KeyEvent::from(KeyCode::Char(k)));
                    }
                    let opened = match keys {
                        ['x'] => app.hex.is_some(),
                        ['e'] => app.inspector.open,
                        ['v', 'l'] => app.selection.is_some(),
                        ['B'] => app.biography.is_some() == (state == "replaying"),
                        _ => true,
                    };
                    assert!(opened, "{state}, keys {keys:?}: {:?}", app.status());
                    app.tab = tab;
                    for w in 0..=4 {
                        for h in 0..=4 {
                            let screen =
                                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| quiet_render(&mut app, w, h)));
                            assert!(screen.is_ok(), "{w}×{h}, {state}, {tab:?}, {mode:?}, keys {keys:?}");
                        }
                    }
                }
            }
        }
    }
    std::fs::remove_file(&path).unwrap();
}

/// Draws `app` on a terminal of `w` by `h` cells, printing nothing.
fn quiet_render(app: &mut App, w: u16, h: u16) {
    let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
    term.draw(|f| ui::draw(f, app)).unwrap();
}

/// The cell holding the last byte of the address space ends at 2^64.
#[test]
fn the_last_cell_of_the_address_space_can_be_watched() {
    use ratatui::crossterm::event::{KeyCode, KeyEvent};
    let mut app = sample_app();
    app.ingest(Message::Events(vec![vma(0xffff_ffff_ff60_0000, 0xffff_ffff_ff60_1000, "--xp", 0, Some("[vsyscall]"))]));
    render(&mut app, 120, 44);
    for k in [KeyCode::End, KeyCode::Char('-'), KeyCode::Char('L'), KeyCode::Char('w')] {
        app.handle_key(KeyEvent::from(k));
        render(&mut app, 120, 44);
    }
    assert!(app.watch.is_some());
}

/// Memory that reads as its own address's low byte.
struct Counting;

impl mlv_core::memory::MemoryReader for Counting {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize, String> {
        for (i, b) in buf.iter_mut().enumerate() {
            *b = (addr as usize).wrapping_add(i) as u8;
        }
        Ok(buf.len())
    }
}

/// The hex view on the last pages of the address space: its window stops
/// short of the end, and moving and drawing there neither panics nor
/// wraps to address 0.
#[test]
fn the_hex_view_at_the_top_of_the_address_space() {
    use ratatui::crossterm::event::{KeyCode, KeyEvent};
    let mut app = sample_app().with_memory(Box::new(Counting));
    app.ingest(Message::Events(vec![vma(0xffff_ffff_ffff_d000, 0xffff_ffff_ffff_f000, "rw-p", 0, None)]));
    render(&mut app, 120, 44);
    app.handle_key(KeyEvent::from(KeyCode::End));
    for _ in 0..20 {
        app.handle_key(KeyEvent::from(KeyCode::Char('+')));
    }
    app.handle_key(KeyEvent::from(KeyCode::Char('x')));
    // Page down to the very end of the address space, and past it.
    for _ in 0..20_000 {
        app.handle_key(KeyEvent::from(KeyCode::PageDown));
    }
    for k in [KeyCode::Down, KeyCode::Right, KeyCode::PageDown, KeyCode::Up] {
        app.handle_key(KeyEvent::from(k));
        render(&mut app, 120, 44);
        let hex = app.hex.as_ref().expect("open");
        assert!(hex.top <= mlv_tui::app::hex_top_limit(hex.rows), "{:x}", hex.top);
        assert!(hex.top > 0xffff_ffff_fff0_0000, "it went to the end, not around: {:x}", hex.top);
        assert!(hex.cursor >= hex.top && hex.cursor < hex.top + hex.rows * 16, "{:x} {:x}", hex.top, hex.cursor);
    }
}

/// The hex view on terminals of up to 4 by 4 cells: its footer goes on the
/// last row inside its border, and a view without one shows none (opening the
/// view in the test of terminals of up to four by four cells found it written
/// outside a terminal 3 cells wide and 0 high, a panic).
#[test]
fn the_hex_view_draws_on_terminals_without_rows() {
    use ratatui::crossterm::event::{KeyCode, KeyEvent};
    let mut app = sample_app().with_memory(Box::new(Counting));
    render(&mut app, 80, 24);
    app.handle_key(KeyEvent::from(KeyCode::Char('x')));
    assert!(app.hex.is_some(), "the hex view is open");
    for w in 0..=4 {
        for h in 0..=4 {
            quiet_render(&mut app, w, h);
        }
    }
}

#[test]
fn narrow_terminals_drop_the_inspector() {
    let mut app = sample_app();
    let screen = render(&mut app, 60, 20);
    assert!(!screen.contains("┌ inspect") && screen.contains(" e inspector "), "its key in its place: {screen}");
    let screen = render(&mut app, 90, 20);
    assert!(screen.contains("┌ inspect ") && !screen.contains(" e inspector "), "{screen}");
}

/// Home in the Events tab shows a whole page of the first events, and the next key goes
/// on from there.
#[test]
fn the_first_events_fill_the_events_tab() {
    use ratatui::crossterm::event::{KeyCode, KeyEvent};
    let mut app = sample_app();
    let start = |i: u32| Body::ThreadStart { tid: 5000 + i, name: format!("worker-{i:02}").into() };
    let events = (0..60).map(|i| Event { ts_ns: 2, tid: 4242, src: Source::Ebpf, body: start(i) });
    app.ingest(Message::Events(events.collect()));
    app.tab = Tab::Events;
    let all = app.view().event_log().len();
    let mut shown = |key| {
        app.handle_key(KeyEvent::from(key));
        let screen = render(&mut app, 100, 30);
        (screen.matches(" 0.000s ").count(), screen.contains("[heap]"), screen.contains("following"))
    };
    let (page, beginning, following) = shown(KeyCode::End);
    assert!(page > 10 && !beginning && following, "{page}");
    assert_eq!(shown(KeyCode::Home), (page, true, false));
    // Down shows what follows at once.
    assert_eq!((1..=all).find(|_| shown(KeyCode::Down).2), Some(all - page));
}

/// With allocations traced: the Sites and Heap tabs, the blocks in the
/// inspector, and the hatching of heap that predates tracing.
#[test]
fn traced_heaps_show_sites_blocks_and_unknown_memory() {
    let mut app = sample_app();
    let ebpf = |body| Event { ts_ns: 2, tid: 4242, src: Source::Ebpf, body };
    let arena = 0x7f00_0000_0000u64;
    app.ingest(Message::Events(vec![
        ebpf(Body::HeapTraced { from_start: false }),
        ebpf(Body::Stack { id: 1, frames: vec![0x5555_5555_7000, 0x5555_5555_7100], cut: false }),
        ebpf(Body::StackNames {
            id: 1,
            names: vec!["operator new(unsigned long)".into(), "Cache::grow(unsigned long)".into()],
        }),
        ebpf(Body::Alloc { addr: arena + 0x10, size: 4000, stack: 1 }),
        ebpf(Body::Alloc { addr: arena + 0x2000, size: 100, stack: 1 }),
    ]));
    // The [heap] existed before tracing and holds no traced block: unknown.
    app.grid.fit = false;
    app.grid.bytes_per_cell = 4096;
    app.jump_to(0x5555_5557_0000);
    let screen = render(&mut app, 140, 40);
    assert!(screen.contains("╱╱"), "heap from before tracing is hatched");
    assert!(screen.contains("heap 4.0K"), "the header counts live heap");
    app.jump_to(arena);
    let screen = render(&mut app, 140, 40);
    assert!(screen.contains("Cache::grow"), "the inspector lists the block and its site");
    app.tab = Tab::Sites;
    let screen = render(&mut app, 140, 30);
    assert!(screen.contains("Cache::grow(unsigned long)") && screen.contains("4.0K"), "the Sites tab");
    app.tab = Tab::Heap;
    let screen = render(&mut app, 140, 30);
    assert!(screen.contains("malloc has 264K from the system: 4.0K in use, "), "{screen}");
    assert!(screen.contains("memlive does not know all blocks from before tracing started."), "{screen}");
}

/// The Sites tab says how fast a site grows that keeps growing, once it has a minute of
/// data. Only then is there a column for it, also where there is little room.
#[test]
fn the_sites_tab_says_how_fast_a_site_grows() {
    let mut app = sample_app();
    let arena = 0x7f00_0000_0000u64;
    let agent = |ts_ns, body| Event { ts_ns, tid: 4242, src: Source::Agent, body };
    let name = |id: u32, site: &str| agent(2, Body::StackNames { id, names: vec!["malloc".into(), site.into()] });
    app.ingest(Message::Events(vec![
        agent(2, Body::HeapTraced { from_start: true }),
        name(1, "add_session"),
        name(2, "load_catalog"),
        agent(2, Body::Alloc { addr: arena + 0x10_0000, size: 30_000, stack: 2 }),
    ]));
    app.tab = Tab::Sites;
    let second = 1_000_000_000;
    let row = |app: &mut App, until: u64, width: u16| -> [String; 2] {
        let seen = app.view().last_ts_ns() / second + 1;
        let blocks =
            (seen..=until).map(|t| agent(t * second, Body::Alloc { addr: arena + t * 512, size: 400, stack: 1 }));
        app.ingest(Message::Events(blocks.collect()));
        let screen = render(app, width, 24);
        ["add_session", "load_catalog"].map(|site| screen.lines().find(|l| l.contains(site)).expect(site).to_string())
    };
    let [grows, _] = row(&mut app, 50, 120);
    assert!(grows.contains("↗ ") && !grows.contains("/min"), "{grows}");
    // On a narrow terminal, the figure stays longer than the curve.
    for (until, width, curve) in [(61, 120, true), (62, 80, false), (63, 200, true)] {
        let [grows, stays] = row(&mut app, until, width);
        assert!(grows.contains("↗ ") == curve && grows.contains(" +23K/min "), "{width}: {grows}");
        assert!(!stays.contains("/min") && !stays.contains('↗'), "{width}: {stays}");
    }
}

/// A cell is the site's that holds the most bytes in it, not the largest
/// block's: thirty 64-byte blocks of one site outweigh a 1 KiB block of
/// another. At 1 MiB a cell the inspector names that site with its share of
/// the cell's live bytes, and `s` solos it.
#[test]
fn a_cell_names_the_site_with_the_most_bytes_and_its_share() {
    use mlv_tui::heapview::Solo;
    use ratatui::crossterm::event::{KeyCode, KeyEvent};
    let mut app = sample_app();
    let agent = |body| Event { ts_ns: 2, tid: 4242, src: Source::Agent, body };
    let arena = 0x7f00_0000_0000u64;
    let mut events = vec![
        agent(Body::HeapTraced { from_start: true }),
        agent(Body::StackNames { id: 1, names: vec!["Small::make()".into()] }),
        agent(Body::StackNames { id: 2, names: vec!["Big::make()".into()] }),
    ];
    // As glibc cuts chunks: a 16-byte header before each block.
    let mut chunk = arena;
    for _ in 0..30 {
        events.push(agent(Body::Alloc { addr: chunk + 16, size: 64, stack: 1 }));
        chunk += 80;
    }
    events.push(agent(Body::Alloc { addr: chunk + 16, size: 1024, stack: 2 }));
    app.ingest(Message::Events(events));
    app.grid.fit = false;
    app.grid.bytes_per_cell = 1 << 20;
    app.jump_to(arena);
    let screen = render(&mut app, 140, 40);
    assert!(screen.contains("mostly  Small::make (65%)"), "1920 of 2944 bytes: {screen}");
    app.handle_key(KeyEvent::from(KeyCode::Char('s')));
    assert_eq!(app.solo, Some(Solo::Site("Small::make()".into())));
}

/// A jump shows the block it lands on, not the first block of its cell:
/// Enter on a site in the Sites tab shows a block of that site, and `{` `}`
/// go through the blocks of a cell one by one before leaving it.
#[test]
fn jumps_show_the_block_they_land_on() {
    use ratatui::crossterm::event::{KeyCode, KeyEvent};
    let mut app = sample_app();
    let agent = |body| Event { ts_ns: 2, tid: 4242, src: Source::Agent, body };
    let arena = 0x7f00_0000_0000u64;
    let mut events = vec![agent(Body::HeapTraced { from_start: true })];
    for (id, name) in [(1, "Small::make()"), (2, "Big::make()")] {
        events.push(agent(Body::Stack { id, frames: vec![0x5555_5555_7000 + 0x100 * u64::from(id)], cut: false }));
        events.push(agent(Body::StackNames { id, names: vec![name.into()] }));
    }
    for (addr, size, stack) in [(0x10, 64, 1), (0x60, 1024, 2), (0x470, 64, 1), (0x2010, 64, 1)] {
        events.push(agent(Body::Alloc { addr: arena + addr, size, stack }));
    }
    app.ingest(Message::Events(events));
    app.grid.fit = false;
    app.grid.bytes_per_cell = 4096;
    let picked = |app: &App| {
        let cell = app.grid.cursor.unwrap();
        let blocks = mlv_tui::heapview::cell_blocks(app.view().heap(), cell, cell + app.grid.bytes_per_cell);
        (cell, blocks[app.picked_block(cell, &blocks)].addr)
    };
    // Big::make holds the most live bytes: the Sites tab lists it first.
    app.tab = Tab::Sites;
    app.handle_key(KeyEvent::from(KeyCode::Enter));
    assert_eq!(picked(&app), (arena, arena + 0x60));
    let screen = render(&mut app, 140, 40);
    assert!(screen.contains("▸0x7f0000000060"), "the inspector marks Big::make's block: {screen}");
    let mut key = |c: char| {
        app.handle_key(KeyEvent::from(KeyCode::Char(c)));
        picked(&app)
    };
    assert_eq!(key('}'), (arena, arena + 0x470), "the next block of the same cell");
    assert_eq!(key('}'), (arena + 0x2000, arena + 0x2010));
    assert_eq!(key('{'), (arena, arena + 0x470));
    assert_eq!(key('{'), (arena, arena + 0x60));
    assert_eq!(key('{'), (arena, arena + 0x10));
    assert_eq!(key('{'), (arena, arena + 0x10), "no block before the first");
}

/// At 16 bytes a cell the inspector counts bytes: a cell inside a block
/// holds that block, though the block starts before it, and a selection of
/// 64 bytes in a page in RAM holds 64 bytes in RAM, not the page.
#[test]
fn the_inspector_counts_bytes_below_a_page() {
    use mlv_core::pages::{PageFlags, PageRun};
    use ratatui::crossterm::event::{KeyCode, KeyEvent};
    let mut app = sample_app();
    let ebpf = |body| Event { ts_ns: 2, tid: 4242, src: Source::Ebpf, body };
    let arena = 0x7f00_0000_0000u64;
    let runs = vec![PageRun { start: arena, end: arena + 0x21000, flags: PageFlags(PageFlags::PRESENT) }];
    app.ingest(Message::Events(vec![
        Event::new(2, Source::PageScan, Body::PageRuns { start: arena, end: arena + 0x21000, runs }),
        ebpf(Body::HeapTraced { from_start: true }),
        ebpf(Body::Alloc { addr: arena + 0x10, size: 200, stack: 1 }),
    ]));
    app.grid.fit = false;
    app.grid.bytes_per_cell = 16;
    app.jump_to(arena + 0x40);
    let screen = render(&mut app, 140, 40);
    assert!(screen.contains("16B in 1 block, 0B free"), "the block that holds the cell");
    assert!(screen.contains("0x7f0000000010 200B"), "and the inspector lists it");
    app.handle_key(KeyEvent::from(KeyCode::Char('v')));
    for _ in 0..3 {
        app.handle_key(KeyEvent::from(KeyCode::Char('l')));
    }
    let screen = render(&mut app, 140, 40);
    assert!(screen.contains("64B mapped, 64B in RAM"), "the selection's own bytes");
}

/// The sample program with a full heap: 3000 blocks of `size` bytes, one every
/// `apart` bytes as its allocator cuts them, none freed, and all in RAM.
fn with_blocks_that_stay(size: u64, apart: u64) -> App {
    use mlv_core::pages::{PageFlags, PageRun};
    let mut app = sample_app();
    let (heap, end) = (0x5555_5557_0000u64, 0x5555_5559_1000u64);
    let agent = |body| Event { ts_ns: 2, tid: 4242, src: Source::Agent, body };
    let runs = vec![PageRun { start: heap, end, flags: PageFlags(PageFlags::PRESENT) }];
    let mut events = vec![
        Event::new(2, Source::PageScan, Body::PageRuns { start: heap, end, runs }),
        agent(Body::HeapTraced { from_start: true }),
    ];
    // The cache of the first thread comes before the first chunk.
    let first = heap + 0x290 + 16;
    events.extend((0..3000).map(|k| agent(Body::Alloc { addr: first + k * apart, size, stack: 1 })));
    app.ingest(Message::Events(events));
    app
}

/// malloc puts a header before each block and rounds its size up. That is
/// overhead, not memory that was freed: a program that never frees has nothing
/// free but the end of its heap, in one piece.
#[test]
fn the_heap_tab_tells_overhead_from_free_memory() {
    use mlv_core::walk::{HeapWalk, MallocParams, WalkedArena};
    // What the tab says of the memory, and the figures of the heap, by the names
    // of their columns.
    let shown = |app: &mut App| {
        app.tab = Tab::Heap;
        let screen = render(app, 200, 40);
        let rows: Vec<&str> = screen.lines().map(|l| l.trim_matches(['│', ' '])).collect();
        let row = rows.iter().position(|l| l.contains("[heap]")).unwrap_or_else(|| panic!("{screen}"));
        let cells = |row: &str| row.split("  ").map(|c| c.trim().to_string()).filter(|c| !c.is_empty()).collect();
        let (titles, figures): (Vec<String>, Vec<String>) = (cells(rows[row - 1]), cells(rows[row]));
        let first = rows.iter().position(|l| l.contains(" from the system")).unwrap_or_else(|| panic!("{screen}"));
        let said = rows[first..row - 2].join(" ");
        (said, titles.into_iter().zip(figures).skip(2).map(|(title, of)| format!("{title}: {of}")).collect::<Vec<_>>())
    };
    let (said, heap) = shown(&mut with_blocks_that_stay(24, 32));
    // 3000 blocks of 24 bytes take 32 each, after the 0x290 bytes of the cache.
    let parts = "malloc has 264K from the system: 70.3K in use, 24.1K that malloc adds to the blocks, 37.6K free but \
                 still in RAM, and 132.0K free and not in RAM.";
    assert!(said.contains(parts), "{said}");
    let figures = ["from system: 132K", "in use: 70.3K", "blocks: 3000", "free in RAM: 37.6K", "in RAM: 132K"];
    assert_eq!(heap[..5], figures);
    assert_eq!(heap[5..], ["free: 37.6K", "overhead: 24.1K", "frag: 0%", "largest free: 37.6K"]);
    // Another allocator, which has memory besides [heap]: what it needs besides
    // the blocks is not known, and the screen says so.
    let mut app = with_blocks_that_stay(40, 40);
    let of_its_own = 0x7f20_0000_0000;
    app.ingest(Message::Events(vec![
        vma(of_its_own, of_its_own + 0x1_0000, "rw-p", 0, None),
        Event { ts_ns: 3, tid: 4242, src: Source::Agent, body: Body::Alloc { addr: of_its_own, size: 64, stack: 1 } },
    ]));
    let (said, heap) = shown(&mut app);
    let start = "The program does not use glibc's malloc. Its allocator has 328K from the system, and 117.2K of that is \
                 in use. The rest is free, or holds the allocator's own records, which memlive cannot read.";
    assert!(said.contains(start), "{said}");
    let figures = ["from system: 132K", "in use: 117.2K", "blocks: 3000", "unknown: 14.8K", "in RAM: 132K"];
    assert_eq!(heap, figures, "these are all columns");
    let screen = render(&mut app, 200, 40);
    assert!(screen.contains("mapped memory ") && screen.contains(" from system: memory that the allocator got "));
    assert!(!screen.contains("trim") && !screen.contains("walk the heap"), "{screen}");
    // A walk finds glibc's records, which say nothing of this memory.
    let main = WalkedArena { trim_known: true, ..WalkedArena::new(0x7f00_101a_0000, true) };
    let walk = HeapWalk { arenas: vec![main], params: Some(MallocParams::default()), ..HeapWalk::default() };
    app.ingest(Message::Events(vec![Event::new(4, Source::Walker, Body::HeapWalk(Arc::new(walk)))]));
    assert_eq!(shown(&mut app), (said, heap));
    let screen = render(&mut app, 200, 40);
    assert!(!screen.contains("trim") && !screen.contains("free chunks of the"), "{screen}");
}

/// How many arenas malloc makes at most is another number since glibc 2.44. Where the
/// version is not known, the tab does not say it.
#[test]
fn the_heap_tab_says_how_many_arenas_there_can_be() {
    use mlv_core::walk::{HeapWalk, MallocParams, WalkedArena};
    let settings = |glibc: &str, arena_max| {
        let params = Some(MallocParams { arena_max, arena_test: 8, tcache_count: 16, ..MallocParams::default() });
        let main = WalkedArena { system_mem: 0x21000, ..WalkedArena::new(0x7f00_101a_0000, true) };
        let walk = HeapWalk { arenas: vec![main], params, glibc: glibc.into(), ..HeapWalk::default() };
        let mut app = with_blocks_that_stay(24, 32);
        app.tab = Tab::Heap;
        app.ingest(Message::Events(vec![Event::new(4, Source::Walker, Body::HeapWalk(Arc::new(walk)))]));
        let screen = render(&mut app, 200, 40);
        let line = screen.lines().find(|line| line.contains(" · thread caches: ")).expect("malloc's settings");
        let (said, _) = line.split_once(" · thread caches: ").unwrap();
        said.split_once("arenas: ").unwrap().1.to_string()
    };
    assert_eq!(settings("2.43", 0), "1 of up to 8 per core");
    assert_eq!(settings("2.44", 0), "1 · limit 8, or 1 per core if that is more");
    assert_eq!(settings("2.44", 3), "1 of up to 3");
    assert_eq!(settings("linked statically, 2.43 or 2.44", 0), "1");
    assert_eq!(settings("linked statically, 2.35 to 2.41", 0), "1 of up to 8 per core");
}

/// A sentence under the tables is there as a whole, or not at all.
#[test]
fn the_heap_tab_cuts_no_sentence_short() {
    let mut app = with_blocks_that_stay(24, 32);
    app.tab = Tab::Heap;
    let mut seen = [0; 4];
    for height in 14..44 {
        let words = render(&mut app, 80, height).split_whitespace().collect::<Vec<_>>().join(" ");
        let texts = [
            ("That needs a 64-bit program", "root or `memlive run`."),
            ("memlive does not know the free chunks", "nor malloc's settings."),
            ("free in RAM: memory", "in RAM or not"),
            ("overhead: what malloc", "all in one piece)"),
        ];
        for (seen, (start, end)) in seen.iter_mut().zip(texts) {
            assert_eq!(words.contains(start), words.contains(end), "{height} rows: {words}");
            *seen += u32::from(words.contains(start));
        }
    }
    assert!(seen.is_sorted_by(|a, b| a > b) && seen[3] > 0, "the first ones stay the longest: {seen:?}");
}

/// Where another allocator has the heap, a walk finds no block of it. That does not
/// mean that nothing is in use.
#[test]
fn the_heap_tab_does_not_take_unknown_blocks_for_none() {
    use mlv_core::walk::{HeapWalk, WalkedArena};
    let mut app = sample_app();
    app.tab = Tab::Heap;
    // What the tab shows, in one line.
    let words = |app: &mut App| {
        let screen = render(app, 120, 40);
        let (_, below) = screen.split_once("7 Help").unwrap_or_else(|| panic!("{screen}"));
        let (tab, _) = below.split_once(" timeline ").unwrap_or_else(|| panic!("{screen}"));
        tab.split_whitespace().collect::<Vec<_>>().join(" ")
    };
    let start = "from the system. memlive does not know how much of it is in use, because it is not tracing";
    let before = words(&mut app);
    assert!(before.contains("malloc has at least 264K") && before.contains(start), "{before}");
    let arenas = vec![WalkedArena { trim_known: true, ..WalkedArena::new(0x7f00_101a_0000, true) }];
    let walk = HeapWalk { arenas, ..HeapWalk::default() };
    app.ingest(Message::Events(vec![Event::new(2, Source::Walker, Body::HeapWalk(Arc::new(walk)))]));
    let after = words(&mut app);
    let other = "The program does not use glibc's malloc. Its allocator has at least 264K from the system.";
    assert!(after.contains(other) && after.contains(start), "{after}");
    for not_known in ["in use blocks", "0B", "trim", "free chunks of the"] {
        assert!(!after.contains(not_known), "{not_known}: {after}");
    }
}

/// A block that runs past its end can write over the size of the free chunk at the
/// end of the heap. That size is not taken for free memory.
#[test]
fn the_heap_tab_says_that_a_size_is_damaged() {
    use mlv_core::walk::{BinTally, HeapWalk, WalkedArena, WalkedCache};
    let (heap, end) = (0x5555_5557_0000u64, 0x5555_5559_1000u64);
    let main = WalkedArena {
        heaps: vec![(heap, end)],
        threads: vec![4242],
        system_mem: end - heap,
        top: heap + 0x1000,
        top_size: 0x6161_6161_6161_6160,
        bins: vec![BinTally { index: 3, count: 5, bytes: 240, min: 48, max: 48 }],
        ..WalkedArena::new(0x7f00_101a_0000, true)
    };
    let skipped = vec!["the main arena from 0x555555571000 on: it is damaged there".into()];
    // A thread's cache can hold more than its arena has: chunks of other arenas.
    let large = BinTally { index: 60, count: 2, bytes: 2 << 20, min: 1 << 20, max: 1 << 20 };
    let caches = vec![WalkedCache { tid: 4242, addr: heap + 16, bins: vec![large] }];
    let walk = HeapWalk { arenas: vec![main], caches, skipped, glibc: "2.43".into(), ..HeapWalk::default() };
    let mut app = sample_app();
    app.ingest(Message::Events(vec![Event::new(2, Source::Walker, Body::HeapWalk(Arc::new(walk)))]));
    app.tab = Tab::Heap;
    let screen = render(&mut app, 120, 40);
    let title = " free chunks of the main arena · at least 240B, and 2M in caches · heap walk at ";
    assert!(screen.contains(title), "{screen}");
    let row = screen.lines().find(|l| l.contains("end of the arena (top) ")).unwrap_or_else(|| panic!("{screen}"));
    let cells: Vec<&str> =
        row.split("  ").map(|cell| cell.trim_matches(['│', ' '])).filter(|c| !c.is_empty()).collect();
    assert_eq!(cells, ["end of the arena (top)", "1", "?", "its size is damaged"], "{screen}");
}

/// The inspector says why a full cell holds fewer bytes of blocks than it has.
#[test]
fn the_inspector_says_what_malloc_adds_to_the_blocks() {
    let page = 0x5555_5557_1000u64;
    let mut app = with_blocks_that_stay(24, 32);
    app.grid.fit = false;
    app.grid.bytes_per_cell = 4096;
    app.jump_to(page);
    let screen = render(&mut app, 140, 40);
    assert!(screen.contains("heap    3K in 128 blocks ") && screen.contains("1K overhead, 0B free"), "{screen}");
    assert!(screen.contains("all in live blocks"), "{screen}");
    // The first page starts with malloc's own records: 2.5K, 1.5K and 0B are
    // all of its 4K.
    app.jump_to(page - 4096);
    let screen = render(&mut app, 140, 40);
    assert!(screen.contains("heap    2.5K in 107 blocks ") && screen.contains("1.5K overhead, 0B free"), "{screen}");
    // 16 bytes in which a chunk ends: the last 8 of its block, and the size of
    // the next chunk.
    app.grid.bytes_per_cell = 16;
    app.jump_to(page + 0x10);
    let screen = render(&mut app, 140, 40);
    assert!(screen.contains("heap    8B in 1 block ") && screen.contains("8B overhead, 0B free"), "{screen}");
    app.jump_to(page - 4096);
    let screen = render(&mut app, 140, 40);
    assert!(screen.contains("heap    16B overhead, 0B free"), "{screen}");
    let mut app = with_blocks_that_stay(40, 40);
    app.grid.fit = false;
    app.grid.bytes_per_cell = 4096;
    app.jump_to(page);
    let screen = render(&mut app, 140, 40);
    assert!(screen.contains(" blocks, 0B free") && !screen.contains("overhead"), "{screen}");
}

/// In a program that ran before memlive came, a page can have blocks that nobody saw.
/// The inspector does not call what is left of it free, nor say that nothing is.
#[test]
fn the_inspector_says_where_older_blocks_can_be() {
    let page = 0x5555_5557_1000u64;
    let mut app = sample_app();
    let ebpf = |body| Event { ts_ns: 2, tid: 4242, src: Source::Ebpf, body };
    app.ingest(Message::Events(vec![
        ebpf(Body::HeapTraced { from_start: false }),
        ebpf(Body::Alloc { addr: page + 0x10, size: 40, stack: 1 }),
        ebpf(Body::Alloc { addr: page + 0x40, size: 40, stack: 1 }),
    ]));
    app.grid.fit = false;
    app.grid.bytes_per_cell = 4096;
    app.jump_to(page);
    let screen = render(&mut app, 140, 40);
    assert!(screen.contains("heap    80B in 2 blocks") && screen.contains("16B overhead, rest unknown"), "{screen}");
    app.ingest(Message::Events(vec![ebpf(Body::Free { addr: page + 0x10, size: None, stack: 0 })]));
    let screen = render(&mut app, 140, 40);
    let lines = ["8B overhead, 40B free ", "        rest unknown "];
    assert!(lines.iter().all(|line| screen.contains(line)) && !screen.contains(" 0B free"), "{screen}");
}

/// A block whose stack went deeper than the frames kept, and a mapping of whose
/// callers only one was found: the inspector ends each stack with the cut, after the
/// frames it shows.
#[test]
fn the_inspector_says_that_a_stack_was_cut() {
    let mut app = sample_app();
    let agent = |body| Event { ts_ns: 2, tid: 4242, src: Source::Agent, body };
    let arena = 0x7f00_0000_0000u64;
    let frames: Vec<u64> = (0..16).map(|i| 0x5555_5555_7000 + 0x10 * i).collect();
    let mut names: Vec<mlv_core::FrameName> = vec!["malloc".into(), "PyMem_Malloc".into()];
    names.extend((2..16).map(|i| format!("eval_frame_{i}").into()));
    app.ingest(Message::Events(vec![
        agent(Body::HeapTraced { from_start: false }),
        agent(Body::Stack { id: 2, frames, cut: true }),
        agent(Body::StackNames { id: 2, names }),
        agent(Body::Alloc { addr: arena + 0x10, size: 4000, stack: 2 }),
    ]));
    app.grid.fit = false;
    app.grid.bytes_per_cell = 4096;
    app.jump_to(arena);
    let screen = render(&mut app, 160, 50);
    assert!(screen.contains("stack   0x7f0000000010, cut at 16"), "said where the stack starts: {screen}");
    assert!(screen.contains("eval_frame_11"), "the frames shown");
    assert!(screen.contains("… 4 more callers, cut at 16 frames"), "{screen}");
    // A call path of the site in the Sites tab says so before its callers.
    app.tab = Tab::Sites;
    app.handle_key(ratatui::crossterm::event::KeyEvent::from(ratatui::crossterm::event::KeyCode::Char('l')));
    let screen = render(&mut app, 160, 30);
    assert!(screen.contains("(cut) ← eval_frame_2 ← eval_frame_3"), "{screen}");

    app.ingest(Message::Events(vec![
        agent(Body::Stack { id: 4, frames: vec![0x5555_5556_7000], cut: true }),
        agent(Body::StackNames { id: 4, names: vec!["mapper".into()] }),
        agent(Body::Map { vma: Box::new(a_region()), stack: 4 }),
    ]));
    app.tab = Tab::Map;
    app.jump_to(a_region().start);
    let screen = render(&mut app, 160, 50);
    assert!(screen.contains("… the stack is cut at 1 frame "), "{screen}");
    assert_eq!(screen.matches("cut at").count(), 1, "said once: {screen}");
}

/// 1 MiB of anonymous memory where the sample process has nothing.
fn a_region() -> Vma {
    let perms = Perms::parse("rw-p").unwrap();
    Vma {
        start: 0x7f00_2000_0000,
        end: 0x7f00_2010_0000,
        perms,
        offset: 0,
        dev: (0, 0),
        inode: 0,
        name: None,
        kind: classify(perms, 0, None),
    }
}

/// The sample process with the cursor on a page that holds one block, whose
/// call stack is 16 functions deep: malloc, then level_1 to level_15.
fn with_a_deep_stack() -> App {
    let mut app = sample_app();
    let agent = |body| Event { ts_ns: 2, tid: 4242, src: Source::Agent, body };
    let arena = 0x7f00_0000_0000u64;
    let frames: Vec<u64> = (0..16).map(|i| 0x5555_5555_7000 + 0x10 * i).collect();
    let mut names: Vec<mlv_core::FrameName> = vec!["malloc".into()];
    names.extend((1..16).map(|i| format!("level_{i}").into()));
    app.ingest(Message::Events(vec![
        agent(Body::HeapTraced { from_start: false }),
        agent(Body::Stack { id: 2, frames, cut: false }),
        agent(Body::StackNames { id: 2, names }),
        agent(Body::Alloc { addr: arena + 0x10, size: 4000, stack: 2 }),
    ]));
    app.grid.fit = false;
    app.grid.bytes_per_cell = 4096;
    app.jump_to(arena);
    app
}

/// A block whose stack has more rows than the inspector's panel has left,
/// and a mapping whose stack has: the panel shows as many rows as fit, and
/// the line that ends the stack says how many callers follow. Cut at the
/// panel's bottom, a stack would look whole.
#[test]
fn a_stack_longer_than_the_inspector_says_how_many_callers_follow() {
    // The stack's rows on `screen` and the callers said to follow are all
    // 16, fewer rows than the inspector shows at most (`most`): the panel's
    // height cut the stack. `row` is the text of a row.
    let check = |screen: &str, most: usize, row: &dyn Fn(usize) -> String| {
        let at = screen.find(" more callers").unwrap_or_else(|| panic!("the line that ends the stack: {screen}"));
        let more: usize = screen[..at].rsplit(' ').next().and_then(|n| n.parse().ok()).expect("a count");
        let shown = 16 - more;
        assert!((2..most).contains(&shown), "{shown} rows shown: {screen}");
        assert!(screen.contains(&row(shown - 1)) && !screen.contains(&row(shown)), "{shown} rows: {screen}");
    };
    let mut app = with_a_deep_stack();
    let row = |i: usize| if i == 0 { "malloc ".to_string() } else { format!("level_{i} ") };
    check(&render(&mut app, 160, 32), 12, &row);

    // The code that made a mapping, shown where the cell holds no block.
    let agent = |body| Event { ts_ns: 2, tid: 4242, src: Source::Agent, body };
    let frames: Vec<u64> = (0..16).map(|i| 0x5555_5556_7000 + 0x10 * i).collect();
    let names: Vec<mlv_core::FrameName> = (0..16).map(|i| format!("mapper_{i}").into()).collect();
    app.ingest(Message::Events(vec![
        agent(Body::Stack { id: 4, frames, cut: false }),
        agent(Body::StackNames { id: 4, names }),
        agent(Body::Map { vma: Box::new(a_region()), stack: 4 }),
    ]));
    app.jump_to(a_region().start);
    check(&render(&mut app, 160, 38), 8, &|i| format!("mapper_{i} "));
}

/// `e` shows the whole inspector over the map and the timeline, with the
/// legend beside it, also on a terminal that has no room for the inspector
/// beside the map. What does not fit scrolls, so that every row of a deep
/// stack can be read; another cell is described from its first row on.
#[test]
fn the_whole_inspector_scrolls_through_all_it_says() {
    use ratatui::crossterm::event::{KeyCode, KeyEvent};
    for (w, h) in [(60, 20), (80, 24), (120, 30)] {
        let mut app = with_a_deep_stack();
        render(&mut app, w, h);
        let press = |app: &mut App, code| app.handle_key(KeyEvent::from(code));
        press(&mut app, KeyCode::Char('e'));
        let screen = render(&mut app, w, h);
        assert!(screen.contains(" inspect · lines 1–") && screen.contains(" · e Esc back "), "{w}×{h}: {screen}");
        assert!(!screen.contains("timeline ·") && !screen.contains(" map ·"), "{w}×{h}: {screen}");
        let mut seen = screen;
        let mut top = 0;
        loop {
            press(&mut app, KeyCode::PageDown);
            seen.push_str(&render(&mut app, w, h));
            if app.inspector.scroll == top {
                break;
            }
            top = app.inspector.scroll;
        }
        for i in 1..16 {
            assert!(seen.contains(&format!("level_{i} ")), "level_{i} is out of reach at {w}×{h}: {seen}");
        }
        assert!(!seen.contains("more callers"), "{w}×{h}: {seen}");
        assert!(seen.contains("color: kind (c)") && seen.contains("RSS     "), "{w}×{h}: {seen}");
        // The next cell, from its top.
        press(&mut app, KeyCode::Char('l'));
        let screen = render(&mut app, w, h);
        assert!(screen.contains("cursor  0x7f0000001000"), "{w}×{h}: {screen}");
        assert_eq!(app.inspector.scroll, 0);
    }
}

/// The map under the whole inspector stays as it was, and takes no clicks.
/// `e`, Esc and `x` uncover it, and so does what shows something on the map
/// from another tab; Help comes back to the inspector.
#[test]
fn the_whole_inspector_gives_the_map_back_as_it_was() {
    use ratatui::crossterm::event::{KeyCode, KeyEvent, MouseButton, MouseEventKind};
    let press = |app: &mut App, code| app.handle_key(KeyEvent::from(code));
    let mut app = with_a_deep_stack().with_memory(Box::new(Counting));
    for (w, h) in [(80, 24), (120, 44)] {
        let before = render(&mut app, w, h);
        let hits = app.grid_hits.clone().expect("the map says where it drew its cells");
        press(&mut app, KeyCode::Char('e'));
        render(&mut app, w, h);
        let cursor = app.grid.cursor;
        let row = hits.rows.iter().position(|r| r.is_some()).unwrap() as u16;
        let (x, y) = (hits.x + 4 * hits.cell_w, hits.y + row);
        assert!(!app.handle_mouse(mouse(MouseEventKind::Down(MouseButton::Left), x, y)));
        app.handle_mouse(mouse(MouseEventKind::ScrollDown, x, y));
        assert_eq!(app.grid.cursor, cursor, "a covered cell takes no click, and the wheel does not zoom");
        assert!(app.inspector.scroll > 0, "the wheel scrolls");
        press(&mut app, KeyCode::Esc);
        assert!(!app.inspector.open);
        assert_eq!(render(&mut app, w, h), before, "the map as it was at {w}×{h}");
    }
    press(&mut app, KeyCode::Char('e'));
    press(&mut app, KeyCode::Char('e'));
    assert!(!app.inspector.open);
    press(&mut app, KeyCode::Char('e'));
    press(&mut app, KeyCode::Char('x'));
    assert!(app.hex.is_some() && !app.inspector.open, "the hex view is not covered");
    press(&mut app, KeyCode::Char('e'));
    let screen = render(&mut app, 80, 24);
    assert!(screen.contains("byte background:") && screen.contains("mapping "), "what the hex view shows: {screen}");
    press(&mut app, KeyCode::Char('x'));
    assert!(app.hex.is_none() && !app.inspector.open, "x closes the hex view to the map");
    // From another tab: Help goes back to the inspector, a mapping is shown
    // on the map.
    press(&mut app, KeyCode::Char('e'));
    press(&mut app, KeyCode::Char('?'));
    press(&mut app, KeyCode::Esc);
    assert!(app.tab == Tab::Map && app.inspector.open);
    press(&mut app, KeyCode::Char('2'));
    render(&mut app, 80, 24);
    press(&mut app, KeyCode::Enter);
    assert!(app.tab == Tab::Map && !app.inspector.open, "Enter in a list shows the map");
}

/// A block allocated by a helper the compiler inlined: the inspector shows
/// the helper as its site, marked inlined, and each function at its file's
/// line; the site's call paths name the function it was inlined into.
#[test]
fn the_inspector_shows_inlined_functions_and_lines() {
    let mut app = sample_app();
    let agent = |body| Event { ts_ns: 2, tid: 4242, src: Source::Agent, body };
    let arena = 0x7f00_0000_0000u64;
    let at = |function: &str, file: &str, line| mlv_core::SourceLine {
        function: function.into(),
        file: Some(file.into()),
        line,
    };
    let inner = vec![at("make_node(int)", "/src/lib/node.h", 12), at("build(int)", "/src/tree.cc", 57)];
    let names: Vec<mlv_core::FrameName> = vec![
        "malloc".into(),
        mlv_core::FrameName::new(inner).unwrap(),
        mlv_core::FrameName::new(vec![at("main", "/src/main.cc", 9)]).unwrap(),
    ];
    app.ingest(Message::Events(vec![
        agent(Body::HeapTraced { from_start: false }),
        agent(Body::Stack { id: 2, frames: vec![0x5555_5555_7000, 0x5555_5555_7100, 0x5555_5555_7200], cut: false }),
        agent(Body::StackNames { id: 2, names }),
        agent(Body::Alloc { addr: arena + 0x10, size: 4000, stack: 2 }),
    ]));
    app.grid.fit = false;
    app.grid.bytes_per_cell = 4096;
    app.jump_to(arena);
    let screen = render(&mut app, 160, 50);
    let rows: Vec<&str> = screen.lines().collect();
    let at_row = |text: &str| rows.iter().position(|r| r.contains(text)).unwrap_or_else(|| panic!("{text}: {screen}"));
    // The site under the block, then the stack's rows in order, malloc's
    // first.
    let site = at_row("  make_node (inlined) node.h:12 ");
    assert!(site < at_row("  malloc ") && at_row("  malloc ") < at_row("  build tree.cc:57 "), "{screen}");
    assert!(at_row("  build tree.cc:57 ") < at_row("  main main.cc:9 "), "{screen}");
    app.tab = Tab::Sites;
    let screen = render(&mut app, 160, 30);
    assert!(screen.contains("make_node"), "the helper is the site: {screen}");
    app.handle_key(ratatui::crossterm::event::KeyEvent::from(ratatui::crossterm::event::KeyCode::Char('l')));
    let screen = render(&mut app, 160, 30);
    assert!(screen.contains("← build ← main"), "its callers: {screen}");
}

/// Two allocations on two lines of one function make one site; `L` in the
/// Sites tab splits it by line, the callers at their lines too, and `L`
/// again joins them.
#[test]
fn sites_split_by_line_and_join_again() {
    use ratatui::crossterm::event::{KeyCode, KeyEvent};
    let mut app = sample_app();
    let agent = |body| Event { ts_ns: 2, tid: 4242, src: Source::Agent, body };
    let arena = 0x7f00_0000_0000u64;
    let at = |function: &str, file: &str, line| {
        mlv_core::FrameName::new(vec![mlv_core::SourceLine {
            function: function.into(),
            file: Some(file.into()),
            line,
        }])
        .unwrap()
    };
    let mut events = vec![agent(Body::HeapTraced { from_start: false })];
    for (id, line) in [(2, 57), (3, 58)] {
        let frames = vec![0x5555_5555_7000, 0x5555_5555_7100 + u64::from(line), 0x5555_5555_7200];
        let names = vec!["malloc".into(), at("build(int)", "/src/tree.cc", line), at("main", "/src/main.cc", 9)];
        events.push(agent(Body::Stack { id, frames, cut: false }));
        events.push(agent(Body::StackNames { id, names }));
        events.push(agent(Body::Alloc { addr: arena + 0x1_0000 * u64::from(id), size: 4000, stack: id }));
    }
    app.ingest(Message::Events(events));
    app.tab = Tab::Sites;
    let screen = render(&mut app, 160, 30);
    assert!(screen.contains("build(int)") && !screen.contains("tree.cc:57"), "one site by function: {screen}");
    app.handle_key(KeyEvent::from(KeyCode::Char('L')));
    let screen = render(&mut app, 160, 30);
    assert!(screen.contains("build tree.cc:57") && screen.contains("build tree.cc:58"), "{screen}");
    assert!(screen.contains("split by line (L)"), "{screen}");
    app.handle_key(KeyEvent::from(KeyCode::Char('l')));
    let screen = render(&mut app, 160, 30);
    assert!(screen.contains("← main main.cc:9"), "the callers at their lines: {screen}");
    app.handle_key(KeyEvent::from(KeyCode::Char('L')));
    let screen = render(&mut app, 160, 30);
    assert!(!screen.contains("tree.cc:57") && screen.contains("L: by line"), "joined again: {screen}");
}

/// In dense mode a character holds two cells. Where only the lower one is
/// mapped, the upper half must show the terminal's background: drawn as
/// `▀` with the default foreground, it showed the text color instead, a
/// light gray that no legend entry explained.
#[test]
fn dense_mode_leaves_empty_upper_halves_dark() {
    let mut app = App::new(TargetSummary { pid: 1, ..TargetSummary::default() });
    app.truecolor = true;
    // The mapping starts one page into a row and fills the next row, which
    // dense mode draws in the same characters: the row's first cell is
    // empty above a mapped one.
    app.ingest(Message::Events(vec![vma(0x7f00_0000_1000, 0x7f00_0020_0000, "rw-p", 0, None)]));
    app.grid.fit = false;
    app.grid.bytes_per_cell = 4096;
    app.grid.size = SquareSize::Dense;
    let mut term = Terminal::new(TestBackend::new(100, 30)).unwrap();
    term.draw(|f| ui::draw(f, &mut app)).unwrap();
    let buf = term.backend().buffer().clone();
    let cells: Vec<_> = buf.content().iter().collect();
    assert!(cells.iter().any(|c| c.symbol() == "▄"), "upper half empty, lower half mapped");
    for c in &cells {
        if c.symbol() == "▀" || c.symbol() == "▄" {
            assert_ne!(c.fg, ratatui::style::Color::Reset, "a half block in the text color");
        }
    }
}

/// After a heap walk: the blocks from before tracing are blocks of their own
/// color, not unknown memory; the inspector says what the walk found, also
/// where free memory is kept; the Heap tab knows all of the heap, and Help
/// reports the walk.
#[test]
fn a_heap_walk_turns_unknown_memory_into_blocks_and_free_chunks() {
    use mlv_core::walk::{Chunk, ChunkState, HeapWalk};
    let mut app = sample_app();
    let heap = 0x5555_5557_0000u64;
    let walk = HeapWalk {
        regions: vec![(heap, 0x5555_5559_1000)],
        chunks: vec![
            Chunk { addr: heap, size: 0x2010, state: ChunkState::InUse },
            Chunk { addr: heap + 0x2010, size: 0x90, state: ChunkState::Tcache { tid: 4242 } },
            Chunk { addr: heap + 0x20a0, size: 0x1ef60, state: ChunkState::Top },
        ],
        stopped_ns: 1_500_000,
        ..HeapWalk::default()
    };
    app.ingest(Message::Events(vec![
        Event { ts_ns: 2, tid: 4242, src: Source::Ebpf, body: Body::HeapTraced { from_start: false } },
        Event::new(3, Source::Walker, Body::HeapWalk(Arc::new(walk))),
    ]));
    app.color_mode = mlv_tui::palette::ColorMode::Site;
    app.grid.fit = false;
    app.grid.bytes_per_cell = 4096;
    app.jump_to(heap);
    let screen = render(&mut app, 140, 40);
    let heap_row = screen.lines().find(|l| l.contains("555555570000 ")).expect("the brk heap's row");
    assert!(!heap_row.contains('╱'), "nothing in the brk heap is unknown any more: {heap_row}");
    assert!(screen.contains("blocks from before tracing (heap walk)"), "the legend's entry for them");
    assert!(screen.contains("from the heap walk at +") && screen.contains("(allocated before tracing)"));
    app.jump_to(heap + 0x2000);
    let screen = render(&mut app, 140, 40);
    assert!(screen.contains("in the cache (tcache) of thread 4242"), "where the free chunk is kept");
    app.tab = Tab::Heap;
    let screen = render(&mut app, 140, 30);
    let row = screen.lines().find(|l| l.contains("main ([heap])")).unwrap_or_else(|| panic!("{screen}"));
    assert!(row.contains(" 132K ") && row.contains(" 8.0K ") && row.contains(" 1 "), "{screen}");
    app.tab = Tab::Help;
    let screen = render(&mut app, 140, 30);
    assert!(screen.contains("heap walk      at +0.0s: 3 chunks, 1 block from before tracing, "), "{screen}");
}

/// The minimap: braille dots for the whole address space under the inspector,
/// toggled with M.
#[test]
fn the_minimap_shows_the_whole_space_in_braille() {
    let mut app = sample_app();
    app.handle_key(ratatui::crossterm::event::KeyEvent::from(ratatui::crossterm::event::KeyCode::Char('M')));
    let screen = render(&mut app, 160, 50);
    assert!(screen.contains("minimap · 1 dot = "), "its title");
    assert!(screen.contains("lit: mapped (no page scanned)"), "without residency, dots show mapped memory");
    assert!(screen.chars().any(|c| ('\u{2801}'..='\u{28ff}').contains(&c)), "lit braille dots");
    app.handle_key(ratatui::crossterm::event::KeyEvent::from(ratatui::crossterm::event::KeyCode::Char('M')));
    assert!(!render(&mut app, 160, 50).contains("minimap ·"), "M turns it off");
}

/// `/` finds blocks by size, thread or name, and `n` and `N` go through the
/// matches in address order.
#[test]
fn search_finds_blocks_and_n_goes_through_them() {
    use ratatui::crossterm::event::{KeyCode, KeyEvent};
    let mut app = sample_app();
    let arena = 0x7f00_0000_0000u64;
    let at = |body| Event { ts_ns: 2, tid: 4242, src: Source::Agent, body };
    let mut events = vec![
        at(Body::HeapTraced { from_start: true }),
        at(Body::StackNames { id: 1, names: vec!["Cache::grow()".into()] }),
        at(Body::StackNames { id: 2, names: vec!["Parser::token()".into()] }),
    ];
    for (k, (size, stack)) in [(64, 2), (4096, 1), (32, 2), (8192, 1)].into_iter().enumerate() {
        events.push(at(Body::Alloc { addr: arena + 0x4000 * k as u64, size, stack }));
    }
    app.ingest(Message::Events(events));
    app.grid.fit = false;
    app.grid.bytes_per_cell = 4096;
    app.jump_to(0x5555_5555_4000);
    let type_text = |app: &mut App, text: &str| {
        for c in text.chars() {
            app.handle_key(KeyEvent::from(KeyCode::Char(c)));
        }
        app.handle_key(KeyEvent::from(KeyCode::Enter));
    };
    type_text(&mut app, "/size >1K");
    assert_eq!(app.grid.cursor, Some(arena + 0x4000), "the first block over 1 KiB");
    let screen = render(&mut app, 140, 40);
    assert!(screen.contains("match 1 of 2 for size >1K"), "the status says which");
    app.handle_key(KeyEvent::from(KeyCode::Char('n')));
    assert_eq!(app.grid.cursor, Some(arena + 0xc000));
    app.handle_key(KeyEvent::from(KeyCode::Char('n')));
    assert_eq!(app.grid.cursor, Some(arena + 0x4000), "around the end");
    type_text(&mut app, "/parser");
    assert_eq!(app.grid.cursor, Some(arena + 0x8000), "by site name, from the cursor on");
    app.handle_key(KeyEvent::from(KeyCode::Char('N')));
    assert_eq!(app.grid.cursor, Some(arena));
    assert_eq!(mlv_tui::app::Query::parse("tid 77"), Ok(mlv_tui::app::Query::Thread(77)));
    assert_eq!(mlv_tui::app::Query::parse("1K-2K"), Ok(mlv_tui::app::Query::Size { lo: 1024, hi: 2048 }));
}

/// Access heat: cells are colored by how long ago a page of theirs was found
/// used, and cells with no page that could be told about say so, instead of
/// passing for cold ones.
#[test]
fn recent_accesses_color_cells_by_age_and_say_what_is_not_tracked() {
    use ratatui::crossterm::event::{KeyCode, KeyEvent};
    let mut app = sample_app();
    let base = 0x7f00_0000_0000u64;
    let round = |s: u64, tracked: Vec<(u64, u64)>, accessed: Vec<(u64, u64)>| {
        let body =
            Body::Accesses(Box::new(mlv_core::AccessRound { start: base, end: base + 0x21000, tracked, accessed }));
        Event::new(s * 1_000_000_000, Source::PageScan, body)
    };
    app.ingest(Message::Events(vec![
        round(1, vec![(base, base + 0x10000)], vec![(base + 0x2000, base + 0x3000)]),
        round(5, vec![(base, base + 0x10000)], vec![(base, base + 0x1000)]),
    ]));
    app.color_mode = mlv_tui::palette::ColorMode::Accesses;
    render(&mut app, 160, 40);
    app.jump_to(base);
    app.handle_key(KeyEvent::from(KeyCode::Char('Z')));
    let screen = render(&mut app, 160, 40);
    for label in [
        "color: recent accesses",
        "accessed in the last second",
        "accessed in the last 10 s",
        "not accessed in the last minute",
        "not tracked: not in RAM, or shared",
    ] {
        assert!(screen.contains(label), "{label}");
    }
    assert!(screen.contains("looks   ██ accessed in the last second"), "the cursor's cell");
}

/// The copy-on-write view: cells are colored by how widely most of their pages
/// in RAM share their frames.
#[test]
fn the_sharing_view_tells_private_pages_from_shared_ones() {
    use mlv_core::pages::Sharers;
    use ratatui::crossterm::event::{KeyCode, KeyEvent};
    let mut app = sample_app();
    let base = 0x7f00_0000_0000u64;
    let runs = vec![
        (base, base + 0x4000, Sharers::PRIVATE),
        (base + 0x4000, base + 0x8000, 2),
        (base + 0x8000, base + 0x9000, 40),
        (base + 0x9000, base + 0xa000, Sharers::SHARED),
    ];
    let body = Body::Sharing { start: base, end: base + 0x21000, runs };
    app.ingest(Message::Events(vec![Event::new(2_000_000_000, Source::PageScan, body)]));
    app.color_mode = mlv_tui::palette::ColorMode::Sharing;
    render(&mut app, 160, 40);
    app.jump_to(base);
    app.handle_key(KeyEvent::from(KeyCode::Char('Z')));
    let screen = render(&mut app, 160, 40);
    for label in [
        "color: sharing (copy-on-write)",
        "private: only in this process",
        "shared with 1 other (after a fork)",
        "shared with several mappings",
        "shared, unknown with how many",
        "not in RAM, or not scanned yet",
    ] {
        assert!(screen.contains(label), "{label}");
    }
}

/// The target executed another program: the header names it, the timeline marks
/// the epoch, and `'` goes to it.
#[test]
fn an_exec_is_named_in_the_header_and_marked_on_the_timeline() {
    let mut app = sample_app();
    let at = |ts: u64, body| Event::new(ts, Source::Ebpf, body);
    app.ingest(Message::Events(vec![
        at(2_000_000_000, Body::unmap(0, u64::MAX)),
        at(2_000_000_000, Body::Exec { name: "worker".into() }),
        at(4_000_000_000, Body::Counters(Box::new(Counters { rss: 4 << 20, threads: 1, ..Default::default() }))),
    ]));
    let screen = render(&mut app, 120, 30);
    assert!(screen.lines().next().is_some_and(|l| l.contains("⇒ worker")), "the header names the new program");
    assert!(screen.contains('▼'), "the timeline marks the epoch");
    // ' goes to marks and execs (in a session with a rewind buffer).
    assert_eq!(app.timeline.next_mark(0), Some((2_000_000_000, "exec worker".to_string())));
}

/// A collector that failed is named in the header, by the layer it stopped, or
/// by itself when it stopped none; the Events tab lists the failure with its
/// message.
#[test]
fn a_failed_collector_is_named_in_the_header() {
    use mlv_core::{Collector, Layer, Layers};
    let mut app = sample_app();
    let fault = |from: Collector, stops: Layers| {
        let text = format!("panicked at crates/x.rs:1:1: MEMLIVE_PANIC={} asked it to fail", from.name());
        Event::new(2_000_000_000, from.source(), Body::Fault { from, stops, text: text.into() })
    };
    app.ingest(Message::Events(vec![
        fault(Collector::Pages, Layers::of(&[Layer::Pages])),
        fault(Collector::Walker, Layers::NONE),
    ]));
    let screen = render(&mut app, 160, 30);
    let header = screen.lines().nth(1).unwrap_or_default();
    assert!(header.contains(" FAILED pages (the page scanner) · the heap walker "), "{header}");
    app.tab = Tab::Events;
    let screen = render(&mut app, 160, 30);
    assert!(screen.contains("the page scanner stopped: panicked at crates/x.rs:1:1: MEMLIVE_PANIC=pages"), "{screen}");
}

/// A layer that losses counted in different units degraded says what it
/// lost in each, in the header and in Help: records and blocks are not
/// added up into one figure such as "heap: 10 lost".
#[test]
fn a_degraded_layer_says_what_it_lost_in_each_unit() {
    use mlv_core::Loss;
    let mut app = sample_app();
    app.ingest(Message::Events(vec![
        Event::new(2_000_000_000, Source::Agent, Body::Lost { loss: Loss::AgentRing, count: 7 }),
        Event::new(2_000_000_000, Source::Ebpf, Body::Lost { loss: Loss::EbpfLive, count: 3 }),
    ]));
    let screen = render(&mut app, 200, 40);
    let header = screen.lines().nth(1).unwrap_or_default();
    assert!(header.contains(" DEGRADED heap: 7 records and 3 blocks lost "), "{header}");
    app.tab = Tab::Help;
    let screen = render(&mut app, 200, 40);
    assert!(screen.contains(", 7 records and 3 blocks lost"), "{screen}");
}

/// What a heap walk left out, which the model draws from the walk rather
/// than from a warning that comes as an event, is logged as it comes, as
/// the warnings are (`--log` missed it).
#[test]
fn what_a_heap_walk_left_out_is_logged_as_it_comes() {
    let path = std::env::temp_dir().join(format!("memlive-tui-test-{}-walk.log", std::process::id()));
    let log = mlv_tui::messages::MessageLog::new(std::fs::File::create(&path).unwrap(), || 0);
    let mut app = sample_app().with_log(log);
    let part = "the arena at 0x7f0000000000: a thread was using it at every try";
    let walk = mlv_core::walk::HeapWalk { skipped: vec![part.into()], ..Default::default() };
    app.ingest(Message::Events(vec![Event::new(5, Source::Walker, Body::HeapWalk(Arc::new(walk)))]));
    let logged = std::fs::read_to_string(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    let line = format!("pid 4242 (demo): warning: the heap walker: the heap walk left out {part}");
    assert!(logged.lines().any(|l| l.ends_with(&line)), "{logged}");
    assert_eq!(logged.lines().count(), 1, "{logged}");
}

/// Two warnings given at start are counted unread in the header ("⚠ 2"), and
/// listed in Help's "This session", with the method of collection; opening Help
/// reads them.
#[test]
fn warnings_given_at_start_are_listed_in_help() {
    use mlv_core::Collector;
    let mut app = sample_app();
    let start = 1_000_000_000;
    app.ingest(Message::Events(vec![
        Event::new(
            start,
            Source::Launcher,
            Body::Collection { method: "agent (malloc) + /proc, read 10 times per second".into() },
        ),
        Event::warning(
            start,
            Collector::Setup,
            "--alloc state needs eBPF (root), so the agent reports every call instead",
        ),
        Event::warning(start, Collector::Setup, "the agent reports every call: --min-alloc applies to eBPF"),
    ]));
    assert_eq!(app.unread(), 2);
    let screen = render(&mut app, 220, 40);
    let header = screen.lines().nth(1).unwrap_or_default();
    assert!(header.contains(" ⚠ 2 "), "{header}");
    assert!(!header.contains("agent (malloc)"), "the header leaves the method to Help: {header}");
    app.tab = Tab::Help;
    let screen = render(&mut app, 220, 40);
    assert!(screen.contains("This session"), "{screen}");
    assert!(screen.contains("data from      agent (malloc) + /proc, read 10 times per second"), "{screen}");
    assert!(screen.contains("setting up: --alloc state needs eBPF (root), so the agent reports every call instead"));
    assert!(screen.contains("setting up: the agent reports every call: --min-alloc applies to eBPF"), "{screen}");
    assert_eq!(app.unread(), 0, "opening Help read them");
    app.tab = Tab::Map;
    let screen = render(&mut app, 220, 40);
    assert!(!screen.lines().nth(1).unwrap_or_default().contains('⚠'));
}

/// A mapping a traced call made says which code made it, in the inspector, the
/// Mappings tab and the Events tab, and the site mode colors it by that code.
#[test]
fn a_traced_mapping_says_who_made_it() {
    let mut app = sample_app();
    let perms = Perms::parse("rw-p").unwrap();
    let region = Vma {
        start: 0x7f00_2000_0000,
        end: 0x7f00_2010_0000,
        perms,
        offset: 0,
        dev: (0, 0),
        inode: 0,
        name: None,
        kind: classify(perms, 0, None),
    };
    let traced = |body| Event { ts_ns: 5, tid: 4242, src: Source::Agent, body };
    app.ingest(Message::Events(vec![
        traced(Body::Stack { id: 2, frames: vec![0x5555_5555_6100, 0x5555_5555_6200], cut: false }),
        traced(Body::StackNames { id: 2, names: vec!["map_tiles(int)".into(), "main".into()] }),
        traced(Body::Map { vma: Box::new(region), stack: 2 }),
    ]));
    app.jump_to(0x7f00_2000_0000);
    let screen = render(&mut app, 160, 40);
    assert!(screen.contains("made by mmap in map_tiles"), "the inspector names the code");
    assert!(screen.contains("thread 4242 demo"), "and the thread");
    app.tab = Tab::Mappings;
    let screen = render(&mut app, 160, 40);
    assert!(screen.contains("made by") && screen.contains("mmap map_tiles"), "a column in the Mappings tab");
    let narrow = render(&mut app, 120, 40);
    assert!(!narrow.contains("made by"), "only where the names keep their room");
    app.tab = Tab::Events;
    let screen = render(&mut app, 160, 40);
    assert!(screen.contains("← map_tiles"), "the Events tab follows the change with its code");
    app.tab = Tab::Map;
    for _ in 0..20 {
        if app.color_mode == mlv_tui::palette::ColorMode::Site {
            break;
        }
        app.handle_key(ratatui::crossterm::event::KeyEvent::from(ratatui::crossterm::event::KeyCode::Char('c')));
    }
    assert_eq!(app.color_mode, mlv_tui::palette::ColorMode::Site, "c offers the site mode");
    let screen = render(&mut app, 160, 40);
    assert!(screen.contains("map_tiles"), "the site mode's legend lists the code that mapped memory");
}

fn mouse(
    kind: ratatui::crossterm::event::MouseEventKind,
    column: u16,
    row: u16,
) -> ratatui::crossterm::event::MouseEvent {
    ratatui::crossterm::event::MouseEvent {
        kind,
        column,
        row,
        modifiers: ratatui::crossterm::event::KeyModifiers::NONE,
    }
}

/// The mouse on the map: a click puts the cursor on the cell drawn under the
/// pointer, a drag selects from where it began, and the wheel zooms in at the
/// cell under the pointer.
#[test]
fn the_mouse_moves_selects_and_zooms() {
    use ratatui::crossterm::event::{MouseButton, MouseEventKind};
    let mut app = sample_app();
    render(&mut app, 120, 30);
    let h = app.grid_hits.clone().expect("the map says where it drew its cells");
    // The third cell of the first row that shows memory.
    let row = h.rows.iter().position(|r| r.is_some()).unwrap() as u16;
    let (x, y) = (h.x + 2 * h.cell_w, h.y + row);
    let addr = app.cell_at(x, y).unwrap();
    assert_eq!(addr % app.grid.bytes_per_cell, 0, "a cell's start");
    assert!(app.handle_mouse(mouse(MouseEventKind::Down(MouseButton::Left), x, y)));
    assert_eq!(app.grid.cursor, Some(addr));
    let screen = render(&mut app, 120, 30);
    let line: String = screen.lines().nth(y as usize).unwrap().chars().skip(x as usize).take(2).collect();
    assert_eq!(line, "[]", "the cursor is drawn where the click was");
    // Dragging two cells right selects the three.
    app.handle_mouse(mouse(MouseEventKind::Drag(MouseButton::Left), x + 2 * h.cell_w, y));
    app.handle_mouse(mouse(MouseEventKind::Up(MouseButton::Left), x + 2 * h.cell_w, y));
    let b = app.grid.bytes_per_cell;
    assert_eq!(app.selected_range(), Some((addr, addr + 3 * b)));
    // A click elsewhere ends the selection; the wheel zooms in there.
    app.handle_mouse(mouse(MouseEventKind::Down(MouseButton::Left), x, y));
    assert_eq!(app.selection, None);
    assert!(app.handle_mouse(mouse(MouseEventKind::ScrollUp, x, y)));
    assert!(app.grid.bytes_per_cell < b, "zoomed in");
    assert_eq!(app.geometry().cell_base(app.grid.cursor.unwrap()), app.geometry().cell_base(addr));
    // Outside the cells, nothing happens.
    assert!(!app.handle_mouse(mouse(MouseEventKind::Down(MouseButton::Left), 0, 0)));
}

/// A zoom moves a cell to another column, since each row starts at a
/// multiple of its size. While the pointer stays still, the wheel keeps
/// zooming at the cell it zoomed at first, as Enter and `-` keep zooming at
/// the cursor, and turning it back returns there. A pointer that moves to
/// another cell, or a cursor moved by a key, starts again from the cell
/// under the pointer.
#[test]
fn the_wheel_keeps_zooming_at_its_cell_while_the_pointer_stays() {
    use ratatui::crossterm::event::{KeyCode, KeyEvent, MouseEventKind};
    let mut app = sample_app();
    // Large enough to fill the screen at each size of cell.
    let large = 0x7f00_4000_0000;
    app.ingest(Message::Events(vec![vma(large, large + (256 << 20), "rw-p", 0, None)]));
    app.grid.fit = false;
    app.grid.bytes_per_cell = 64 * 1024;
    render(&mut app, 120, 30);
    app.jump_to(large);
    render(&mut app, 120, 30);
    let h = app.grid_hits.clone().unwrap();
    // The sixth cell of its first row.
    let row = |r: &Option<Line>| matches!(r, Some(Line::Row { base, .. }) if *base == large);
    let (x, y) = (h.x + 5 * h.cell_w, h.y + h.rows.iter().position(row).unwrap() as u16);
    let addr = app.cell_at(x, y).unwrap();
    for _ in 0..3 {
        assert!(app.handle_mouse(mouse(MouseEventKind::ScrollUp, x, y)));
        render(&mut app, 120, 30);
        assert_eq!(app.grid.cursor, Some(addr), "zoomed in at the cell first pointed at");
    }
    assert_eq!(app.grid.bytes_per_cell, 1024);
    assert_ne!(app.cell_at(x, y), Some(addr), "the cell has moved from under the pointer");
    for _ in 0..3 {
        assert!(app.handle_mouse(mouse(MouseEventKind::ScrollDown, x, y)));
        render(&mut app, 120, 30);
    }
    assert_eq!((app.grid.bytes_per_cell, app.grid.cursor), (64 * 1024, Some(addr)), "back where it began");
    // In at the cell, then the pointer goes away and back: it points at
    // what now lies under it.
    app.handle_mouse(mouse(MouseEventKind::ScrollUp, x, y));
    render(&mut app, 120, 30);
    app.handle_mouse(mouse(MouseEventKind::Moved, x + h.cell_w, y));
    app.handle_mouse(mouse(MouseEventKind::Moved, x, y));
    let under = app.cell_at(x, y).unwrap();
    assert_ne!(under, addr);
    app.handle_mouse(mouse(MouseEventKind::ScrollUp, x, y));
    render(&mut app, 120, 30);
    assert_eq!(app.grid.cursor, Some(under), "zoomed in at the cell now under the pointer");
    // So after a key moves the cursor.
    app.handle_key(KeyEvent::from(KeyCode::Char('l')));
    let (under, cursor) = (app.cell_at(x, y).unwrap(), app.grid.cursor.unwrap());
    app.handle_mouse(mouse(MouseEventKind::ScrollDown, x, y));
    let cell = |a| app.geometry().cell_base(a);
    assert_ne!(cell(under), cell(cursor), "zooming out at the cursor would go elsewhere");
    assert_eq!(app.grid.cursor, Some(cell(under)), "zoomed out at the cell under the pointer");
}

/// The wheel zooms in as `+` does: on the first data of the cell under the
/// pointer, here the program's first page, 16 KiB into a cell of 64 KiB;
/// turned back, it returns to that cell, and in again to the same data.
/// Where `z` keeps the address, the wheel zooms in at the cell's start.
#[test]
fn the_wheel_zooms_in_onto_the_first_data_of_the_cell_pointed_at() {
    use ratatui::crossterm::event::{KeyCode, KeyEvent, MouseEventKind};
    let mut app = sample_app();
    app.grid.fit = false;
    app.grid.bytes_per_cell = 64 * 1024;
    render(&mut app, 120, 30);
    let (cell, program) = (0x5555_5555_0000, 0x5555_5555_4000);
    let h = app.grid_hits.clone().unwrap();
    let (x, y) = (0..h.rows.len() as u16)
        .flat_map(|row| (h.x..h.right).step_by(h.cell_w as usize).map(move |x| (x, h.y + row)))
        .find(|&(x, y)| app.cell_at(x, y) == Some(cell))
        .expect("the cell is drawn");
    let turn = |app: &mut App, kind| {
        assert!(app.handle_mouse(mouse(kind, x, y)));
        render(app, 120, 30);
        (app.grid.bytes_per_cell, app.grid.cursor)
    };
    assert_eq!(turn(&mut app, MouseEventKind::ScrollUp), (16 * 1024, Some(program)));
    assert_eq!(turn(&mut app, MouseEventKind::ScrollDown), (64 * 1024, Some(cell)));
    assert_eq!(turn(&mut app, MouseEventKind::ScrollUp), (16 * 1024, Some(program)));
    assert_eq!(turn(&mut app, MouseEventKind::ScrollDown), (64 * 1024, Some(cell)));
    for _ in 0..2 {
        app.handle_key(KeyEvent::from(KeyCode::Char('z')));
    }
    assert_eq!(turn(&mut app, MouseEventKind::ScrollUp), (16 * 1024, Some(cell)));
}

/// Pools the program names (include/memlive.h) have a color of their own
/// in the site mode, and the legend names them; the block from malloc that
/// holds them keeps its site where no pool block is.
#[test]
fn pools_get_a_color_of_their_own() {
    let mut app = sample_app();
    let agent = |body| Event { ts_ns: 2, tid: 4242, src: Source::Agent, body };
    let arena = 0x7f00_0000_0000u64;
    app.ingest(Message::Events(vec![
        agent(Body::HeapTraced { from_start: true }),
        agent(Body::Stack { id: 2, frames: vec![0x5555_5555_7000], cut: false }),
        agent(Body::StackNames { id: 2, names: vec!["Frames::reserve".into()] }),
        agent(Body::Alloc { addr: arena, size: 0x20000, stack: 2 }),
        agent(Body::PoolAlloc { pool: "frames".into(), addr: arena, size: 0x3000, stack: 2 }),
    ]));
    app.grid.fit = false;
    app.grid.bytes_per_cell = 4096;
    app.color_mode = mlv_tui::palette::ColorMode::Site;
    app.jump_to(arena);
    let screen = render(&mut app, 140, 40);
    assert!(screen.contains("pool frames"), "the legend names the pool");
    assert!(screen.contains("Frames::reserve"), "and the block that holds it, where no pool block is");
}

/// `u` draws the map at true scale: nothing folded, so the distance between two
/// mappings on screen is their distance in memory; the overview then needs
/// coarser cells.
#[test]
fn true_scale_draws_unmapped_memory_at_its_size() {
    let mut app = sample_app();
    let folded = render(&mut app, 120, 30);
    assert!(folded.contains("┄ ") && folded.contains(" unmapped ┄"), "folded by default");
    let coarse = app.grid.bytes_per_cell;
    app.handle_key(ratatui::crossterm::event::KeyEvent::from(ratatui::crossterm::event::KeyCode::Char('u')));
    let unfolded = render(&mut app, 120, 30);
    assert!(!unfolded.contains(" unmapped ┄"), "nothing folded");
    assert!(unfolded.contains("true scale (u)"), "the map's title says so");
    assert!(app.grid.bytes_per_cell > coarse, "the whole space on one screen needs coarser cells");
    let layout = app.layout();
    assert!((0..layout.total_lines()).all(|l| matches!(layout.line(l), Some(Line::Row { .. }))));
}

/// The heap of a thread: 132 KiB in use of the 64 MiB that glibc reserves for
/// it. Nothing but its shape tells what it is when memlive runs without root.
#[test]
fn the_heap_of_a_thread_is_called_the_same_everywhere() {
    let mut app = sample_app();
    let arena = 0x7f00_0000_0000u64;
    app.jump_to(arena);
    app.grid.bytes_per_cell = 1 << 20;
    let screen = render(&mut app, 160, 48);
    let line = |what: &str| screen.lines().find(|l| l.contains(what)).unwrap_or_else(|| panic!("no {what}"));
    assert!(line("looks ").contains("malloc arena"), "the cell is not colored by the reservation");
    assert!(line("132 KiB  rw-p").contains("malloc arena"), "the mapping");
    assert!(line("███ malloc arena").contains('│'), "the legend");
    assert!(!screen.contains("anonymous"));
    // The lines under the map of a narrow screen.
    let narrow = render(&mut app, 80, 24);
    assert!(narrow.contains("malloc arena") && !narrow.contains("anonymous"));
    app.tab = Tab::Mappings;
    let table = render(&mut app, 160, 48);
    let row = |perms: &str| table.lines().find(|l| l.contains("7f0000") && l.contains(perms)).unwrap().to_string();
    assert!(row("rw-p").contains("malloc arena"));
    assert!(row("---p").contains("guard/reserve"), "address space kept for later is not in use");
}

/// What holds nothing of the program's takes a line each, however large: an
/// arena's reservation, and the rings of memlive's agent, whose line says
/// how little of them is in RAM. A click on such a line puts the cursor
/// there, drawn in the cursor's red, and the inspector describes the
/// mapping. `u` draws both at their size.
#[test]
fn reserved_memory_and_the_agents_rings_fold_into_a_line_each() {
    use mlv_core::pages::{PageFlags, PageRun};
    use ratatui::crossterm::event::{KeyCode, KeyEvent, MouseButton, MouseEventKind};
    let mut app = sample_app();
    let rings = 0x7f00_2000_0000;
    let rings_end = rings + 0x17c8_0000;
    let written = PageRun { start: rings + 0x10_0000, end: rings + 0x11_c000, flags: PageFlags(PageFlags::PRESENT) };
    app.ingest(Message::Events(vec![
        vma(rings, rings_end, "rw-s", 77, Some("/memfd:memlive-agent-rings (deleted)")),
        Event::new(2, Source::PageScan, Body::PageRuns { start: rings, end: rings_end, runs: vec![written] }),
    ]));
    render(&mut app, 120, 40);
    for c in "=4K".chars() {
        app.handle_key(KeyEvent::from(KeyCode::Char(c)));
    }
    app.handle_key(KeyEvent::from(KeyCode::Enter));
    app.jump_to(0x7f00_0000_0000);
    let screen = render(&mut app, 120, 40);
    let line = |screen: &str, what: &str| screen.lines().position(|l| l.contains(what));
    assert!(line(&screen, "┄ 63.8 MiB reserved, no access ┄").is_some(), "the arena's reservation is one line");
    app.jump_to(0x7f00_101a_0000);
    let screen = render(&mut app, 120, 40);
    let agent = "380.5 MiB used by memlive's agent, not by the program (112K in RAM)";
    let y = line(&screen, agent).expect("the agent's rings are one line");
    assert!(!screen.contains("folded"), "the cursor is not on a fold");
    let hits = app.grid_hits.clone().expect("a map drawn");
    let click = mouse(MouseEventKind::Down(MouseButton::Left), hits.x + 4, y as u16);
    assert!(app.handle_mouse(click), "a click on the fold");
    assert_eq!(app.grid.cursor, Some(rings));
    let screen = render(&mut app, 120, 40);
    assert!(screen.contains(&format!("[ {agent} ]")), "the fold under the cursor is bracketed");
    assert!(screen.contains("folded  into one line (u: unfold)"));
    assert!(screen.contains("memlive-agent-rings"), "the inspector names the mapping");
    // The wheel zooms there too, and back.
    let turn = |app: &mut App, kind| {
        assert!(app.handle_mouse(mouse(kind, hits.x + 4, y as u16)), "{kind:?}");
        render(app, 120, 40);
        (app.grid.bytes_per_cell, app.cursor_fold().map(|(start, ..)| start))
    };
    assert_eq!(turn(&mut app, MouseEventKind::ScrollDown), (16 << 10, Some(rings)));
    assert_eq!(turn(&mut app, MouseEventKind::ScrollUp), (4 << 10, Some(rings)));
    app.handle_key(KeyEvent::from(KeyCode::Char('u')));
    let screen = render(&mut app, 120, 40);
    assert!(!screen.contains("not by the program") && !screen.contains("reserved, no access"), "nothing folds");
    assert!(screen.contains("7f0020000000"), "the rings' own rows");
}

/// The label of a fold gives up its least telling words where it would not
/// fit, rather than be cut off: how much is in RAM stays.
#[test]
fn the_label_of_a_fold_fits_the_map() {
    use mlv_core::pages::{PageFlags, PageRun};
    let mut app = App::new(TargetSummary::default());
    let (start, end) = (0x7f00_0000_0000, 0x7f00_2000_0000);
    let written =
        PageRun { start: start + 0x1000_0000, end: start + 0x1001_c000, flags: PageFlags(PageFlags::PRESENT) };
    app.ingest(Message::Events(vec![
        vma(0x5555_5555_4000, 0x5555_5555_6000, "rw-p", 11, Some("/usr/bin/demo")),
        vma(start, end, "rw-s", 77, Some("/memfd:memlive-agent-rings (deleted)")),
        vma(0xffff_ffff_ff60_0000, 0xffff_ffff_ff60_1000, "--xp", 0, Some("[vsyscall]")),
        Event::new(2, Source::PageScan, Body::PageRuns { start, end, runs: vec![written] }),
    ]));
    let mut labels = |width: u16| -> Vec<String> {
        let screen = render(&mut app, width, 40);
        let folds = screen.lines().filter(|l| l.contains("┄ "));
        folds.map(|l| l.split('│').nth(1).unwrap().trim_matches([' ', '┄']).to_string()).collect()
    };
    let shown = labels(200);
    assert_eq!(shown[1], "512 MiB used by memlive's agent, not by the program (112K in RAM)");
    assert!(shown[2].ends_with("unmapped (end of user space, then the kernel's half)"), "{shown:?}");
    let shown = labels(110);
    assert_eq!(shown[1], "512 MiB used by memlive (112K in RAM)");
    assert!(shown[2].ends_with("unmapped (end of user space)"), "{shown:?}");
    assert_eq!(labels(42)[1], "512 MiB used by memlive");
}

/// Text from the program reaches no cell with what a terminal would act on:
/// escape sequences lose their control characters, which ratatui drops, and the
/// bidirectional-text controls, which it keeps in the cell before them, are
/// taken out; on every tab.
#[test]
fn text_from_the_program_cannot_drive_the_terminal() {
    let hostile = "x\u{1b}]0;title\u{7}\u{202e}txt.exe\u{2066}\u{1b}]52;c;cHduZWQ=\u{7}\u{9b}2Jy";
    let mut app = App::new(TargetSummary {
        pid: 4242,
        name: hostile.into(),
        cmdline: format!("./{hostile} --level {hostile}"),
        launched: true,
        residency: "PAGEMAP_SCAN".into(),
        events: "/proc, read 10 times per second".into(),
        parent: None,
        ..TargetSummary::default()
    });
    app.truecolor = true;
    let path = format!("/tmp/{hostile}.so");
    app.ingest(Message::Events(vec![
        vma(0x5555_5555_4000, 0x5555_5555_6000, "r-xp", 11, Some(&path)),
        vma(0x5555_5557_0000, 0x5555_5559_1000, "rw-p", 0, Some("[heap]")),
        vma(0x7ffc_0000_0000, 0x7ffc_0002_1000, "rw-p", 0, Some("[stack]")),
        Event::new(1, Source::ProcPoll, Body::ThreadStart { tid: 4242, name: hostile.into() }),
        Event::new(1, Source::Agent, Body::HeapTraced { from_start: true }),
        Event::new(
            2,
            Source::Agent,
            Body::Stack { id: 1, frames: vec![0x5555_5555_4100, 0x5555_5555_4200], cut: false },
        ),
        Event::new(2, Source::Agent, Body::StackNames { id: 1, names: vec![hostile.into(), hostile.into()] }),
        Event::new(3, Source::Agent, Body::Alloc { addr: 0x5555_5557_0010, size: 64, stack: 1 }),
        Event::new(4, Source::Agent, Body::Mark { label: hostile.into() }),
        Event::new(
            4,
            Source::ProcPoll,
            Body::Counters(Box::new(Counters { rss: 3 << 20, threads: 1, ..Default::default() })),
        ),
    ]));
    let mut shown = 0;
    for tab in Tab::ALL {
        app.tab = tab;
        let mut term = Terminal::new(TestBackend::new(160, 40)).unwrap();
        term.draw(|f| ui::draw(f, &mut app)).unwrap();
        let cells = &term.backend().buffer().content;
        let acted_on: Vec<char> =
            cells.iter().flat_map(|c| c.symbol().chars()).filter(|&c| mlv_core::text::is_unsafe(c)).collect();
        assert!(acted_on.is_empty(), "{tab:?} drew {acted_on:?}");
        let screen: String = cells.iter().map(|c| c.symbol()).collect();
        shown += screen.matches("txt.exe").count();
    }
    assert!(shown > 0, "the text is shown, without what was taken out");
}

/// A recording whose beginning was damaged says neither which process it is of
/// nor how memlive came to it.
#[test]
fn the_header_leaves_out_what_a_damaged_recording_lost() {
    let mut app = App::new(TargetSummary { name: "unknown".into(), ..TargetSummary::default() });
    for width in [120, 60] {
        let screen = render(&mut app, width, 30);
        assert!(screen.starts_with(" memlive · unknown "), "{screen}");
    }
    // Here what stands on the right takes the whole line.
    assert!(render(&mut app, 30, 30).starts_with("  ● LIVE cell "));
}

/// The numbers of an event are those that a program reported, or what is left
/// in a damaged recording. The list ends a range at the last address, and one
/// that ends before it starts has no bytes.
#[test]
fn the_ranges_in_the_list_of_events_end_at_the_last_address() {
    let mut app = sample_app();
    let (start, len, stack) = (u64::MAX - 0xfff, 0x2000, 0);
    let reported = |body| Event { ts_ns: 5, tid: 4242, src: Source::Agent, body };
    app.ingest(Message::Events(vec![
        reported(Body::Unmap { start, len, stack }),
        reported(Body::Protect { start, len, perms: Perms::parse("rw-p").unwrap(), stack }),
        reported(Body::Discard { start, len, stack }),
        reported(Body::ThreadStack { tid: 4243, start, end: 0x1000, tls: 0 }),
        vma(start, 0x1000, "rw-p", 0, None),
    ]));
    app.tab = Tab::Events;
    let screen = render(&mut app, 120, 30);
    assert_eq!(screen.matches("…ffffffff000-…fffffffffff").count(), 3, "{screen}");
    let inverted: Vec<&str> = screen.lines().filter(|l| l.contains("…ffffffff000-000000001000")).collect();
    assert!(inverted.len() == 2 && inverted.iter().all(|l| l.contains(" 0B ")), "{screen}");
}

/// Nobody saw glibc allocate the cache of a thread, which a heap walk finds. Of a wrong
/// free inside it, the inspector does not say who allocated the block, nor when.
#[test]
fn a_wrong_free_in_a_block_that_a_walk_found_names_no_allocation() {
    use mlv_core::walk::{Chunk, ChunkState, HeapWalk};
    use ratatui::crossterm::event::{KeyCode, KeyEvent};
    const S: u64 = 1_000_000_000;
    let mut app = sample_app();
    let agent = |ts_ns, body| Event { ts_ns, tid: 4242, src: Source::Agent, body };
    let heap = 0x5555_5557_0000u64;
    let chunk = Chunk { addr: heap, size: 0x290, state: ChunkState::TcacheStruct { tid: 4242 } };
    let walk = HeapWalk { regions: vec![(heap, heap + 0x290)], chunks: vec![chunk], ..HeapWalk::default() };
    app.ingest(Message::Events(vec![
        agent(2, Body::HeapTraced { from_start: true }),
        agent(S, Body::HeapWalk(Arc::new(walk))),
        agent(2 * S, Body::Free { addr: heap + 0x20, size: None, stack: 0 }),
        agent(4 * S, Body::Mark { label: "later".into() }),
    ]));
    app.handle_key(KeyEvent::from(KeyCode::Char('E')));
    let screen = render(&mut app, 140, 40);
    assert!(screen.contains("block   0x555555570010, 648 B "), "{screen}");
    assert!(screen.contains("(glibc's per-thread caches)") && !screen.contains("from thread"), "{screen}");
}

/// Draws a frame, and says how long it waits for the next one that `app` asks for,
/// for its map or for what lies around it, if any: at least and at most, as a slow
/// machine takes a while to draw one.
fn redraw_in(app: &mut App) -> Option<(std::time::Duration, std::time::Duration)> {
    let before = std::time::Instant::now();
    render(app, 140, 40);
    let at = [app.redraw_at(), app.chrome_at()].into_iter().flatten().min();
    at.map(|at| (at.saturating_duration_since(std::time::Instant::now()), at.saturating_duration_since(before)))
}

/// What changes on the map with time alone has the frame drawn again when
/// it does, while the moment shown follows a present that moves: a flash
/// fades a frame at a time, and in the age mode a block's cell steps to
/// "10 s" a second after the block was born, before the clock's next
/// second. Paused, neither moves.
#[test]
fn the_map_asks_for_frames_as_flashes_fade_and_blocks_age() {
    use std::cell::Cell;
    use std::rc::Rc;
    use std::time::Duration;
    const MS: u64 = 1_000_000;
    let now = Rc::new(Cell::new(2400 * MS));
    let clock = now.clone();
    let mut app = sample_app().with_clock(move || clock.get());
    let arena = 0x7f00_0000_0000u64;
    let traced = |ts: u64, body| Event { ts_ns: ts, tid: 4242, src: Source::Agent, body };
    app.ingest(Message::Events(vec![
        traced(1000 * MS, Body::HeapTraced { from_start: true }),
        traced(1500 * MS, Body::Alloc { addr: arena + 0x10, size: 4000, stack: 0 }),
    ]));
    app.grid.fit = false;
    app.grid.bytes_per_cell = 4096;
    app.jump_to(arena);
    app.color_mode = mlv_tui::palette::ColorMode::Age;
    // Born at 1.5 s, the block's cell steps at 2.5 s, before the clock's
    // next second at 3 s.
    let step = redraw_in(&mut app).expect("the age step asks for a frame");
    assert!(step.0 <= Duration::from_millis(101) && step.1 > Duration::from_millis(50), "{step:?}");
    // A flash fades a frame at a time.
    app.color_mode = mlv_tui::palette::ColorMode::Kind;
    app.grid.flashes = true;
    app.ingest(Message::Events(vec![traced(2350 * MS, Body::Alloc { addr: arena + 0x2000, size: 64, stack: 0 })]));
    let fade = redraw_in(&mut app).expect("a fading flash asks for a frame");
    assert!(fade.0 <= Duration::from_millis(40), "{fade:?}");
    // Once faded, the clock's next second is all that is asked for.
    now.set(3600 * MS);
    let next = redraw_in(&mut app).expect("the clock asks for its next second");
    assert!(next.1 > Duration::from_millis(300), "{next:?}");
    // Paused with the timeline held still, the moment shown stands still: a
    // block born just under a second before it does not step.
    app.color_mode = mlv_tui::palette::ColorMode::Age;
    app.ingest(Message::Events(vec![traced(3550 * MS, Body::Alloc { addr: arena + 0x3000, size: 64, stack: 0 })]));
    now.set(4500 * MS);
    let key = |c| ratatui::crossterm::event::KeyEvent::from(ratatui::crossterm::event::KeyCode::Char(c));
    app.handle_key(key(' '));
    app.handle_key(key('T'));
    let paused = redraw_in(&mut app);
    assert!(paused.is_none_or(|(_, most)| most > Duration::from_millis(500)), "{paused:?}");
}
