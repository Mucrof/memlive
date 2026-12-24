//! What keeps the program's memory alive, as the interface shows it: the list that
//! `R` opens, where its rows lead, the way to a block in the inspector, and the
//! blocks of one keeper alone on the map.
//!
//! The program is a small shop. Its variable `sessions` has a table of 20 nodes,
//! each with a session, and `latest` points to one of those. A buffer of a request
//! is on the main thread's stack, and a worker has one in a register. Three blocks
//! leaked, two of them with text.

use std::sync::Arc;
use std::time::Duration;

use mlv_core::leaks::image::{Area, AreaKind, ImageThread, MemoryImage};
use mlv_core::leaks::keepers::Keepers;
use mlv_core::leaks::moment::HeapAsker;
use mlv_core::leaks::{Elsewhere, KnownHeap, reach};
use mlv_core::pointers::{PointerScanner, Pointers, Reachability};
use mlv_core::search::LeftOut;
use mlv_core::symbols::{DataNames, Variable};
use mlv_core::vma::classify;
use mlv_core::walk::{Chunk, ChunkState, HeapWalk};
use mlv_core::{Body, Event, Message, Perms, Source, Vma};
use mlv_tui::app::Tab;
use mlv_tui::share::screen::{Screen, off_screen};
use mlv_tui::{App, Processes, TargetSummary, ui};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent};

const S: u64 = 1_000_000_000;
const EXE: u64 = 0x5555_5555_4000;
const DATA: u64 = 0x5555_5555_9000;
const HEAP: u64 = 0x5555_5557_0000;
const STACK: u64 = 0x7ffc_0000_0000;
const SHOP: &str = "/usr/bin/shop";

/// The variables of the program.
const SESSIONS: u64 = DATA + 0x100;
const LATEST: u64 = DATA + 0x200;

const NODES: u64 = 20;
const TABLE: u64 = HEAP + 0x10;

fn node(i: u64) -> u64 {
    HEAP + 0x2000 + 0x40 * i
}

fn session(i: u64) -> u64 {
    HEAP + 0x4000 + 0x810 * i
}

const REQUEST: u64 = HEAP + 0x1_8000;
const IN_A_REGISTER: u64 = HEAP + 0x1_9000;

fn lost(i: u64) -> u64 {
    HEAP + 0x1_a000 + 0x300 * i
}

/// The memory of the program, with a pointer at each of these places.
fn memory() -> MemoryImage {
    let areas = [
        (DATA, DATA + 0x1000, AreaKind::Other),
        (HEAP, HEAP + 0x2_1000, AreaKind::Anonymous),
        (STACK, STACK + 0x4000, AreaKind::MainStack),
    ];
    let mut image = MemoryImage::with_room(areas.map(|(start, end, _)| (start, end)));
    image.areas = areas.map(|(start, end, kind)| Area { start, end, kind }).to_vec();
    let thread = |tid, stack_from, registers| ImageThread { tid, tp: 0, stack_from, registers };
    image.threads = vec![thread(1, STACK + 0x2000, vec![]), thread(2, 0, vec![IN_A_REGISTER + 8])];
    let mut words = vec![(SESSIONS + 8, TABLE), (LATEST, session(7)), (STACK + 0x2100, REQUEST)];
    for i in 0..NODES {
        words.extend([(TABLE + 8 * i, node(i)), (node(i) + 0x10, session(i))]);
    }
    let at = |address: u64| {
        let mut before = 0;
        for &(start, end, _) in &areas {
            if (start..end).contains(&address) {
                return (before + address - start) as usize;
            }
            before += end - start;
        }
        panic!("{address:#x}")
    };
    let room = image.room();
    words.iter().for_each(|&(place, to)| room[at(place)..][..8].copy_from_slice(&to.to_le_bytes()));
    let texts = [(lost(0), "GET /orders/206 HTTP/1.1\r\nHost: shop\r\n"), (lost(2) + 8, "customer-12\0")];
    texts.iter().for_each(|&(place, text)| room[at(place)..][..text.len()].copy_from_slice(text.as_bytes()));
    image
}

/// A scan of that memory, ten seconds after the program began. The memory has no
/// records of glibc's, so it is said whose the blocks are.
struct Scans {
    left_out: LeftOut,
    glibcs: bool,
}

impl PointerScanner for Scans {
    fn who_points(&self, _: u64, _: u64, _: usize) -> Result<Pointers, String> {
        Ok(Pointers::default())
    }

    fn reachability(&self, heap: &KnownHeap, _: Option<&HeapAsker>) -> Result<Reachability, String> {
        let variable =
            |name: &str, start, size| Variable { name: name.into(), start, end: start + size, path: SHOP.into() };
        let names = DataNames {
            variables: vec![variable("sessions", SESSIONS, 56), variable("latest", LATEST, 8)],
            files: vec![(DATA, DATA + 0x1000, SHOP.into())],
        };
        let found = reach(&memory(), Elsewhere::default(), heap, |_| names);
        let mut keepers = Keepers::clone(&found.keepers);
        keepers.glibcs = self.glibcs;
        let (keepers, left_out) = (Arc::new(keepers), self.left_out);
        Ok(Reachability { at_ns: 10 * S, stopped_ns: 1_500_000, left_out, keepers, ..found })
    }
}

fn alloc(ts_ns: u64, addr: u64, size: u64, stack: u32) -> Event {
    Event { ts_ns, tid: 1, src: Source::Agent, body: Body::Alloc { addr, size, stack } }
}

/// The first 11 seconds of the program, traced since it began.
fn shop() -> App {
    shop_with(Scans { left_out: LeftOut::default(), glibcs: true }, Some(true))
}

/// The same with `scans`. Unless tracing began `from_start`, the program can have
/// blocks that memlive does not know; where that is `None`, no allocation is traced.
fn shop_with(scans: Scans, from_start: Option<bool>) -> App {
    shop_of(scans, events(from_start))
}

/// What memlive sees of the program in that time.
fn events(from_start: Option<bool>) -> Vec<Event> {
    let map = |start: u64, len: u64, perms: &str, name: &str| {
        let (perms, inode) = (Perms::parse(perms).unwrap(), u64::from(name == SHOP));
        let kind = classify(perms, inode, Some(name));
        let v = Vma { start, end: start + len, perms, offset: 0, dev: (8, 1), inode, kind, name: Some(name.into()) };
        Event::new(S, Source::ProcPoll, Body::map(v))
    };
    let by = |body| Event { ts_ns: 2 * S, tid: 1, src: Source::Agent, body };
    let mut events = vec![
        map(EXE, 0x5000, "r-xp", SHOP),
        map(DATA, 0x1000, "rw-p", SHOP),
        map(HEAP, 0x2_1000, "rw-p", "[heap]"),
        map(STACK, 0x4000, "rw-p", "[stack]"),
        Event::new(S, Source::ProcPoll, Body::ThreadStart { tid: 1, name: "shop".into() }),
        Event::new(S, Source::ProcPoll, Body::ThreadStart { tid: 2, name: "http-0".into() }),
    ];
    events.extend(from_start.map(|from_start| by(Body::HeapTraced { from_start })));
    for (id, site) in (1..).zip(["grow_table", "add_session", "make_session", "read_request", "audit"]) {
        events.push(by(Body::Stack { id, frames: vec![EXE + 0x10 * u64::from(id), EXE + 0x3000], cut: false }));
        events.push(by(Body::StackNames { id, names: vec![site.into(), "main".into()] }));
    }
    if from_start.is_some() {
        events.push(alloc(3 * S, TABLE, 4096, 1));
        events.extend((0..NODES).flat_map(|i| [alloc(3 * S, node(i), 48, 2), alloc(3 * S, session(i), 2048, 3)]));
        events.extend([alloc(3 * S, REQUEST, 512, 4), alloc(3 * S, IN_A_REGISTER, 100, 4)]);
        events.extend((0..3).map(|i| alloc(3 * S, lost(i), 700, 5)));
    }
    events.push(Event::new(11 * S, Source::ProcPoll, Body::Mark { label: "now".into() }));
    events
}

fn shop_of(scans: Scans, events: Vec<Event>) -> App {
    let target = TargetSummary { pid: 1, name: "shop".into(), launched: true, ..TargetSummary::default() };
    let mut app = App::new(target).with_pointer_scanner(Arc::new(scans));
    app.ingest(Message::Events(events));
    app.clear_status();
    app
}

fn render(app: &mut App, width: u16, height: u16) -> String {
    let mut term = Terminal::new(TestBackend::new(width, height)).unwrap();
    term.draw(|f| ui::draw(f, app)).unwrap();
    let buf = term.backend().buffer();
    let row = |y| (0..width).map(|x| buf[(x, y)].symbol()).collect::<String>();
    let screen = (0..height).map(row).collect::<Vec<_>>().join("\n");
    println!("{screen}\n");
    screen
}

fn press(app: &mut App, keys: &str) {
    for key in keys.chars() {
        let code = match key {
            '⏎' => KeyCode::Enter,
            '⎋' => KeyCode::Esc,
            key => KeyCode::Char(key),
        };
        app.handle_key(KeyEvent::from(code));
    }
}

/// The screen once `R`, pressed on the map, has its result.
fn scanned(app: &mut App, width: u16, height: u16) -> String {
    render(app, width, height);
    press(app, "R");
    for _ in 0..1000 {
        app.tick(Duration::ZERO);
        let screen = render(app, width, height);
        if screen.contains("what keeps the memory") {
            return screen;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("no result")
}

/// `row` without the space between its columns.
fn joined(row: &str) -> String {
    row.trim_matches(['│', ' ']).split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The table of the blocks that leaked, from its header on.
fn table(screen: &str) -> Vec<&str> {
    let rows = screen.lines().skip_while(|row| !row.contains("address"));
    rows.map(|row| row.trim_matches('│').trim_end()).take_while(|row| !row.is_empty()).collect()
}

/// The rows of the list, without the space between their columns.
fn rows(screen: &str) -> Vec<String> {
    let rows = screen.lines().skip_while(|row| !row.contains("held by")).skip(1);
    rows.map(joined).take_while(|row| !row.is_empty()).collect()
}

#[test]
fn what_keeps_the_most_comes_first() {
    for (width, height) in [(80, 24), (120, 40)] {
        let mut app = shop();
        let screen = scanned(&mut app, width, height);
        let expected = [
            "44.9K 42.9K 41 sessions shop",
            "2.1K 3 nothing: these blocks leaked",
            "2K 0B 1 latest shop",
            "512B 512B 1 stack of thread 1 shop",
            "100B 100B 1 registers of thread 2 http-0",
        ];
        assert_eq!(rows(&screen), expected);
        assert!(screen.contains("what keeps the memory · 47.6K in 46 blocks, 3 leaked"), "{screen}");
        let more = " · program stopped for 1.5 ms · Enter: go there · Esc: back";
        assert_eq!(screen.contains(&format!("3 leaked{more}")), width == 120, "{screen}");
        assert!(screen.contains("More than one of these keep 2K in 1 block."), "{screen}");
        assert!(screen.contains("sessions is a variable of shop: 56 bytes at 0x555555559100."), "{screen}");
        press(&mut app, "jjj");
        let screen = render(&mut app, width, height);
        assert_eq!(rows(&screen), expected, "the list holds still while the selection moves");
        assert!(screen.contains("Functions that have not returned yet keep these blocks."), "{screen}");
    }
}

/// Blocks that memlive does not know can lead to others, and memory that it did
/// not search can have the only pointer to a block that counts as leaked.
#[test]
fn the_list_says_what_is_missing_from_it() {
    let left_out = LeftOut { swapped: 8 << 20, ..LeftOut::default() };
    let mut app = shop_with(Scans { left_out, glibcs: true }, Some(false));
    let screen = scanned(&mut app, 80, 24);
    let text = screen.replace(['│', '\n'], " ").split_whitespace().collect::<Vec<_>>().join(" ");
    let missing = [
        "memlive does not know every block of the heap, so a variable can keep more than this list says. Walk the \
         heap (W), then press R again.",
        "memlive did not search 8 MiB that is swapped out. If only that memory points to a block, it counts as leaked \
         but is still in use.",
    ];
    assert!(missing.iter().all(|note| text.contains(note)), "{screen}");
    assert_eq!(rows(&screen)[0], "44.9K 42.9K 41 sessions shop");
}

/// memlive was told to leave out small blocks, such as the nodes of the table. Only
/// they point to the sessions, which are in use all the same. A heap walk finds the
/// nodes, but leaves them out as well, so the list does not ask for one.
#[test]
fn what_small_blocks_keep_does_not_count_as_leaked() {
    let mut events = events(Some(true));
    events.retain(|e| !matches!(e.body, Body::Alloc { size: ..64, .. }));
    let traced = events.iter().position(|e| matches!(e.body, Body::HeapTraced { .. })).unwrap();
    events.insert(traced + 1, Event { body: Body::SmallBlocksLeftOut { min_size: 64 }, ..events[traced].clone() });
    let mut app = shop_of(Scans { left_out: LeftOut::default(), glibcs: true }, events);
    let screen = scanned(&mut app, 120, 40);
    assert!(screen.contains("in 26 blocks, 3 leaked"), "{screen}");
    let text = screen.replace(['│', '\n'], " ").split_whitespace().collect::<Vec<_>>().join(" ");
    let note = "memlive does not know every block of the heap (--min-alloc leaves out blocks smaller than 64 B), so a \
                variable can keep more than this list says.";
    assert!(text.contains(note) && !text.contains("Walk the heap"), "{screen}");
}

/// The records of another allocator look like pointers of the program: that no block
/// seems lost does not say that none leaked.
#[test]
fn the_list_says_what_another_allocator_can_hide() {
    let mut app = shop_with(Scans { left_out: LeftOut::default(), glibcs: false }, Some(true));
    let free = |i| Event {
        ts_ns: 9 * S,
        tid: 1,
        src: Source::Agent,
        body: Body::Free { addr: lost(i), size: None, stack: 0 },
    };
    app.ingest(Message::Events((0..3).map(free).collect()));
    let screen = scanned(&mut app, 120, 40);
    assert!(screen.contains("in 43 blocks, no leaks found"), "{screen}");
    let text = screen.replace(['│', '\n'], " ").split_whitespace().collect::<Vec<_>>().join(" ");
    let note = "The program does not use glibc's malloc. The records of its own allocator point to blocks too, and \
                memlive cannot tell them from the program's pointers. So \"only it\" can be too low, and a leak can \
                stay hidden.";
    assert!(text.contains(note), "{screen}");
}

/// The shop where memlive does not see its calls of malloc, after a heap walk at
/// `ts_ns` that left the parts of the heap in `skipped` out.
fn walked(ts_ns: u64, skipped: &[&str]) -> App {
    let mut app = shop_with(Scans { left_out: LeftOut::default(), glibcs: true }, None);
    let chunk =
        |(block, size): (u64, u64)| Chunk { addr: block - 16, size: (size + 23) & !15, state: ChunkState::InUse };
    let nodes = (0..NODES).flat_map(|i| [(node(i), 48), (session(i), 2048)]);
    let mut chunks: Vec<Chunk> = nodes.chain([(TABLE, 4096)]).map(chunk).collect();
    chunks.sort_by_key(|c| c.addr);
    let skipped = skipped.iter().map(|part| part.to_string()).collect();
    let walk = HeapWalk { regions: vec![(HEAP, HEAP + 0x2_1000)], chunks, skipped, ..HeapWalk::default() };
    app.ingest(Message::Events(vec![Event::new(ts_ns, Source::Walker, Body::HeapWalk(Arc::new(walk)))]));
    app
}

/// Where memlive does not see the calls of malloc, the scan walks the heap itself. Its
/// list needs no walk before it, and says what its own walk left out.
#[test]
fn the_list_says_what_the_scans_own_walk_left_out() {
    let said = |skipped: &[&str], width| {
        let screen = scanned(&mut walked(10 * S, skipped), width, 24);
        assert!(rows(&screen)[0].ends_with("41 sessions shop") && !screen.contains("press R again"), "{screen}");
        screen.replace(['│', '\n'], " ").split_whitespace().collect::<Vec<_>>().join(" ")
    };
    let whole = said(&[], 120);
    assert!(whole.contains("in 41 blocks, nothing leaked") && !whole.contains("does not know"), "{whole}");
    let (part, unknown) =
        ("the arena at 0x7f0000000030: a thread is using it", "does not know every block of the heap");
    let less = said(&[part], 80);
    assert!(less.contains(unknown) && less.contains(&format!("this list says. It left out {part}. ")), "{less}");
    let less = said(&[part, "a chunk"], 80);
    assert!(less.contains(&format!("It left out {part} (and 1 more part: see Help). ")), "{less}");
    // That is not said of the parts that another walk left out.
    let screen = scanned(&mut walked(9 * S, &[part]), 120, 24);
    assert!(screen.contains(unknown) && !screen.contains("It left out"), "{screen}");
    // Without a block there is no list.
    let mut app = shop_with(Scans { left_out: LeftOut::default(), glibcs: true }, None);
    let screen = scanned(&mut app, 120, 24);
    assert!(screen.contains("memlive knew of no block in use when it looked."), "{screen}");
}

/// Nobody asked for the walk that a scan makes for itself, so the status line does not
/// tell of it. It tells of the one that comes next.
#[test]
fn the_walk_of_a_scan_is_not_announced() {
    let mut app = shop_with(Scans { left_out: LeftOut::default(), glibcs: true }, None);
    let walk = |ts_ns| {
        let walk = HeapWalk { stopped_ns: 2_000_000, ..HeapWalk::default() };
        Message::Events(vec![Event::new(ts_ns, Source::Walker, Body::HeapWalk(Arc::new(walk)))])
    };
    scanned(&mut app, 120, 24);
    app.ingest(walk(10 * S));
    assert_eq!(app.status(), None);
    app.ingest(walk(11 * S));
    assert!(app.status().is_some_and(|text| text.starts_with("heap walk: ")), "{:?}", app.status());
}

/// Enter goes to a variable, to the thread that has the pointer in a register, or
/// to the list of the blocks that leaked, from which Esc leads back.
#[test]
fn enter_goes_to_what_a_row_stands_for() {
    let mut app = shop();
    scanned(&mut app, 120, 40);
    press(&mut app, "⏎");
    render(&mut app, 120, 40);
    assert_eq!((app.tab, app.cursor_cell().map(|c| c.0 <= SESSIONS && SESSIONS < c.1)), (Tab::Map, Some(true)));
    assert_eq!(app.status(), Some("sessions is at 0x555555559100 (Esc: back to the results)"));

    press(&mut app, "5j⏎");
    let leaked = render(&mut app, 120, 40);
    assert!(leaked.contains("leak scan · nothing points to 3 of 46 blocks (2.1K)"), "{leaked}");
    press(&mut app, "j⎋");
    let back = render(&mut app, 120, 40);
    assert!(back.contains("Nothing points to these blocks any more"), "the same row is selected:\n{back}");

    press(&mut app, "jjj⏎");
    render(&mut app, 120, 40);
    let said = "a register of thread 2 http-0 has the pointer (Esc: back to the results)";
    assert_eq!((app.tab, app.threads.selected, app.status()), (Tab::Threads, 1, Some(said)));
    press(&mut app, "5⎋");
    assert!(app.findings.is_none());
}

/// Nobody knows how old a block is that only a heap walk found. A list with no other
/// blocks has no column for that, and none for the text if no block has any.
#[test]
fn a_lost_block_has_an_age_if_it_was_seen_allocated() {
    let listed = |freed: u64| {
        let mut app = shop_with(Scans { left_out: LeftOut::default(), glibcs: true }, Some(false));
        let free = |i| Event::new(8 * S, Source::Agent, Body::Free { addr: lost(i), size: None, stack: 0 });
        let chunk = Chunk { addr: lost(3) - 16, size: 720, state: ChunkState::InUse };
        let regions = vec![(chunk.addr, chunk.addr + chunk.size)];
        let walk = HeapWalk { regions, chunks: vec![chunk], ..HeapWalk::default() };
        let walk = Event::new(9 * S, Source::Walker, Body::HeapWalk(Arc::new(walk)));
        app.ingest(Message::Events((0..freed).map(free).chain([walk]).collect()));
        let kept = rows(&scanned(&mut app, 120, 40));
        let leaked = kept.iter().position(|row| row.ends_with("nothing: these blocks leaked")).unwrap();
        press(&mut app, &("j".repeat(leaked) + "⏎"));
        let rows: Vec<String> = table(&render(&mut app, 120, 40)).iter().map(|row| joined(row)).collect();
        (rows, app)
    };
    let walked = "55555558a900 712B (allocated before tracing)";
    let seen = "55555558a600 700B audit 8.0s +0x8 \"customer-12\"";
    assert_eq!(listed(2).0, ["address size site age text", walked, seen]);
    let (rows, mut app) = listed(3);
    assert_eq!(rows, ["address size site", walked]);
    // The copy gives it none either, and the inspector says what is known.
    press(&mut app, "yb");
    assert_eq!(app.take_copied().as_deref(), Some("0x55555558a900, 712 bytes"));
    press(&mut app, "⏎");
    let screen = render(&mut app, 120, 40);
    assert!(screen.contains("712B from the heap walk") && screen.contains(" at +8.0s"), "{screen}");
}

/// The blocks that leaked are listed with the text in each.
#[test]
fn a_lost_block_shows_its_text() {
    for (width, height, site_width) in [(80, 24, 16), (120, 40, 28)] {
        let mut app = shop();
        scanned(&mut app, width, height);
        press(&mut app, "j⏎");
        let screen = render(&mut app, width, height);
        let expected = [
            ["address", "size", "site", "age", "text"],
            ["55555558a000", "700B", "audit", "8.0s", "\"GET /orders/206 HTTP/1.1\""],
            ["55555558a300", "700B", "audit", "8.0s", ""],
            ["55555558a600", "700B", "audit", "8.0s", "+0x8 \"customer-12\""],
        ];
        let expected = expected.map(|[address, size, site, age, text]| {
            let row = format!("{address:<12} {size:<7} {site:<site_width$} {age:<8} {text}");
            row.trim_end().to_string()
        });
        assert_eq!(table(&screen), expected, "{screen}");
    }
}

/// The texts are contents of the program's memory. The question for the name of a picture
/// says that they are on it.
#[test]
fn a_picture_with_the_text_in_lost_blocks_is_no_surprise() {
    let mut app = shop();
    scanned(&mut app, 120, 40);
    let mut procs = Processes::new(vec![(app, std::sync::mpsc::channel().1)]);
    let mut asked = |keys: &str| {
        press(&mut procs.list[0].app, keys);
        let draw = |procs: &mut Processes| Screen { cells: off_screen((120, 40), |f| procs.draw(f)), title: "".into() };
        draw(&mut procs);
        procs.handle_key(KeyEvent::from(KeyCode::Char('S')));
        let screen = draw(&mut procs).text();
        procs.handle_key(KeyEvent::from(KeyCode::Esc));
        screen.lines().last().unwrap().to_string()
    };
    let of_keepers = asked("");
    assert!(of_keepers.starts_with("save this screen as"), "{of_keepers}");
    let of_texts = asked("j⏎");
    assert!(of_texts.starts_with("save this screen and the memory contents on it as"), "{of_texts}");
}

/// The inspector tells what keeps a block, and the blocks on the way there. That
/// says nothing of another block that has its place since.
#[test]
fn the_inspector_has_the_way_to_a_block() {
    let mut app = shop();
    scanned(&mut app, 120, 50);
    let of = |app: &mut App, block: u64| -> Vec<String> {
        app.jump_to(block);
        app.grid.fit = false;
        app.grid.bytes_per_cell = 16;
        app.jump_to(block);
        let screen = render(app, 120, 50);
        let inspector = screen.lines().filter_map(|row| row.rsplit('│').nth(1));
        let rows: Vec<String> = inspector.map(|row| row.trim().to_string()).collect();
        let from = rows.iter().position(|row| row.starts_with("held by"));
        from.map_or(Vec::new(), |from| {
            let arrows = rows[from + 1..].iter().take_while(|row| row.starts_with('→'));
            rows[from..from + 1].iter().chain(arrows).cloned().collect()
        })
    };
    let expected = ["held by sessions+0x8 at +9.0s", "→ 4K grow_table", "→ 48B add_session", "→ this block"];
    assert_eq!(of(&mut app, session(3)), expected);
    assert_eq!(of(&mut app, session(7)), ["held by latest and 1 more at +9.0s"]);
    assert_eq!(of(&mut app, lost(1)), ["held by nothing at +9.0s: it leaked"]);

    // A block on the way was freed, and another one has its place.
    let free =
        |addr| Event { ts_ns: 12 * S, tid: 1, src: Source::Agent, body: Body::Free { addr, size: None, stack: 0 } };
    app.ingest(Message::Events(vec![free(node(3)), alloc(12 * S, node(3), 40, 5), free(session(4))]));
    app.ingest(Message::Events(vec![alloc(12 * S, session(4), 2048, 3)]));
    let changed = format!("→ {:#x}, freed since", node(3));
    assert_eq!(of(&mut app, session(3))[2], changed);
    assert!(of(&mut app, session(4)).is_empty());
}

/// `s` shows on the map only the blocks that the selected row stands for, of
/// those that still live.
#[test]
fn the_map_shows_what_one_keeps() {
    let mut app = shop();
    scanned(&mut app, 120, 40);
    let free = Body::Free { addr: node(0), size: None, stack: 0 };
    app.ingest(Message::Events(vec![Event { ts_ns: 12 * S, tid: 1, src: Source::Agent, body: free }]));
    app.ingest(Message::Events(vec![alloc(12 * S, node(0), 48, 2)]));
    press(&mut app, "s");
    let looks = |app: &mut App, block: u64| {
        app.grid.fit = false;
        app.grid.bytes_per_cell = 16;
        app.jump_to(block);
        let screen = render(app, 120, 50);
        let row = screen.lines().find_map(|row| row.split_once("looks ")).expect("how the cell looks").1;
        row.trim_matches(['│', ' ', '█', '▓', '▒', '░']).to_string()
    };
    assert_eq!((app.tab, app.status()), (Tab::Map, Some("solo: kept by sessions (s: end)")));
    let screen = render(&mut app, 120, 50);
    assert!(screen.contains("solo: kept by sessions (s: end)"), "{screen}");
    assert!(looks(&mut app, TABLE).ends_with("grow_table"));
    assert!(looks(&mut app, session(7)).ends_with("make_session"));
    for other in [node(0), REQUEST, lost(0)] {
        assert!(looks(&mut app, other).ends_with("other blocks (solo)"), "{other:#x}");
    }
    // The blocks that leaked are what nothing keeps.
    press(&mut app, "5js");
    assert_eq!(app.status(), Some("solo: kept by nothing (s: end)"));
    assert!(looks(&mut app, lost(0)).ends_with("audit") && looks(&mut app, TABLE).ends_with("other blocks (solo)"));
    press(&mut app, "s");
    assert!(looks(&mut app, TABLE).ends_with("grow_table"));
}

#[test]
fn a_variables_name_and_place_can_be_copied() {
    let mut app = shop();
    scanned(&mut app, 120, 40);
    let mut copied = |keys: &str| {
        press(&mut app, keys);
        app.take_copied()
    };
    assert_eq!(copied("yn").as_deref(), Some("sessions"));
    assert_eq!(copied("ya").as_deref(), Some("0x555555559100"));
    assert_eq!(copied("yr").as_deref(), Some("0x555555559100-0x555555559138"));
}
