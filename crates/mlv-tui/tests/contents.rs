//! `/` for contents of memory on an in-memory terminal: what it says, where it
//! goes and what it marks, over a program whose memory is known, over a core
//! file and over what a recording kept. `mlv-proc` searches real programs,
//! and `mlv-testbed` finds what its programs hold.

use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mlv_core::contents::{Capture, PageCopy};
use mlv_core::memory::MemoryReader;
use mlv_core::pages::{PAGE_SIZE, PageFlags, PageRun};
use mlv_core::search::{ContentSearcher, Hit, LeftOut, MAX_HITS, Memory, Pattern, Refused, Step, step};
use mlv_core::vma::classify;
use mlv_core::{Body, Event, Message, Perms, Source, Vma};
use mlv_tui::app::Tab;
use mlv_tui::coreview::CoreView;
use mlv_tui::{App, TargetSummary, ui};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::style::Color;

const S: u64 = 1_000_000_000;
const ARENA: u64 = 0x7f00_0000_0000;
const STACK: u64 = 0x7ffc_0000_0000;
/// Blocks in the arena: of 24 bytes by `make_name`, of 32 by `make_rec`.
const NAME: u64 = ARENA + 0x2a0;
const REC: u64 = ARENA + 0x2c0;
/// A copy of the name's text on the stack.
const COPY: u64 = STACK + 0x20f00;
/// Where the program's library is mapped, which nothing reads.
const LIBRARY: u64 = 0x7e00_0000_0000;

/// The memory of a program: the arena's first pages and the stack's last, all in
/// RAM. A test may change it.
#[derive(Clone)]
struct Program(Arc<Mutex<Regions>>);

/// Bytes, by the address of the first.
type Regions = Vec<(u64, Vec<u8>)>;

impl Program {
    fn new() -> Program {
        let program = Program(Arc::new(Mutex::new(vec![(ARENA, vec![0; 0x3000]), (STACK + 0x1e000, vec![0; 0x3000])])));
        program.put(NAME + 8, b"user=demo");
        program.put(COPY, b"user=demo");
        program.put(REC + 16, &42u64.to_le_bytes());
        program.put(REC + 24, &2.5f64.to_le_bytes());
        program
    }

    fn put(&self, at: u64, bytes: &[u8]) {
        let mut regions = self.0.lock().unwrap();
        let region = regions.iter_mut().find(|(start, held)| (*start..start + held.len() as u64).contains(&at));
        let (start, held) = region.expect("an address of the program's");
        let from = (at - *start) as usize;
        held[from..from + bytes.len()].copy_from_slice(bytes);
    }
}

impl MemoryReader for Program {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize, String> {
        for (start, held) in self.0.lock().unwrap().iter() {
            let from = addr.wrapping_sub(*start) as usize;
            if let Some(bytes) = held.get(from..).and_then(|rest| rest.get(..buf.len())) {
                buf.copy_from_slice(bytes);
                return Ok(buf.len());
            }
        }
        Err("address not readable".into())
    }
}

/// The program's memory as a step of the search reads it.
struct Held<'a>(&'a Program);

impl Memory for Held<'_> {
    fn next_part(&mut self, pos: u64, end: u64, parts: &mut Vec<(u64, u64)>) -> Result<u64, String> {
        parts.push((pos, end));
        Ok(end)
    }

    fn left_out(&self, _: u64, _: u64) -> LeftOut {
        LeftOut::default()
    }

    fn read(&self, at: u64, buf: &mut [u8]) -> Result<usize, Refused> {
        MemoryReader::read(self.0, at, buf).map_err(|_| Refused::Page)
    }
}

impl ContentSearcher for Program {
    fn look(&self, what: &Pattern, from: u64, limit: usize) -> Result<Step, String> {
        let maps: Vec<(u64, u64)> = self.0.lock().unwrap().iter().map(|(s, b)| (*s, s + b.len() as u64)).collect();
        step(&mut Held(self), maps, what, from, limit, || false)
    }
}

/// A searcher whose steps the test gives, one for each it asks for.
struct Given(Mutex<std::sync::mpsc::Receiver<Result<Step, String>>>);

impl ContentSearcher for Given {
    fn look(&self, _: &Pattern, _: u64, _: usize) -> Result<Step, String> {
        self.0.lock().unwrap().recv().unwrap_or(Err("no more steps given".into()))
    }
}

fn given() -> (Sender<Result<Step, String>>, Arc<Given>) {
    let (tx, rx) = channel();
    (tx, Arc::new(Given(Mutex::new(rx))))
}

fn events() -> Vec<Event> {
    let map = |start: u64, end: u64, name: Option<&str>| {
        let perms = Perms::parse("rw-p").unwrap();
        let kind = classify(perms, 0, name);
        let name = name.map(Arc::from);
        let v = Vma { start, end, perms, offset: 0, dev: (0, 0), inode: 0, kind, name };
        Event::new(S, Source::ProcPoll, Body::map(v))
    };
    let in_ram = |start: u64, end: u64, from: u64, to: u64| {
        let runs = vec![PageRun { start: from, end: to, flags: PageFlags(PageFlags::PRESENT) }];
        Event::new(S, Source::PageScan, Body::PageRuns { start, end, runs })
    };
    let by = |body| Event { ts_ns: S, tid: 4242, src: Source::Ebpf, body };
    vec![
        map(LIBRARY, LIBRARY + 0x1000, Some("/usr/lib/demo/libnames.so.1")),
        map(ARENA, ARENA + 0x21000, None),
        map(STACK, STACK + 0x21000, Some("[stack]")),
        in_ram(ARENA, ARENA + 0x21000, ARENA, ARENA + 0x3000),
        in_ram(STACK, STACK + 0x21000, STACK + 0x1e000, STACK + 0x21000),
        Event::new(S, Source::ProcPoll, Body::ThreadStart { tid: 4242, name: "demo".into() }),
        by(Body::HeapTraced { from_start: true }),
        by(Body::StackNames { id: 1, names: vec!["make_name".into()] }),
        by(Body::StackNames { id: 2, names: vec!["make_rec".into()] }),
        by(Body::Alloc { addr: NAME, size: 24, stack: 1 }),
        by(Body::Alloc { addr: REC, size: 32, stack: 2 }),
    ]
}

fn target() -> TargetSummary {
    TargetSummary { pid: 4242, name: "demo".into(), cmdline: "./demo".into(), ..TargetSummary::default() }
}

/// The program, live, in pages of 16 cells a row.
fn live() -> (App, Program) {
    let program = Program::new();
    let mut app = App::new(target()).with_memory(Box::new(program.clone())).with_contents(Arc::new(program.clone()));
    app.ingest(Message::Events(events()));
    (by_pages(app), program)
}

fn by_pages(mut app: App) -> App {
    app.truecolor = true;
    app.grid.fit = false;
    app.grid.bytes_per_cell = PAGE_SIZE;
    draw(&mut app, 140, 44);
    app
}

fn press(app: &mut App, key: KeyCode) {
    app.handle_key(KeyEvent::from(key));
}

/// Types `/`, `text` and Enter.
fn look_for(app: &mut App, text: &str) {
    for c in std::iter::once('/').chain(text.chars()) {
        press(app, KeyCode::Char(c));
    }
    press(app, KeyCode::Enter);
}

/// Ticks as the interface's loop does until nothing is under way.
fn settle(app: &mut App) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while app.tick_at(Instant::now()).is_some() {
        app.tick(Duration::ZERO);
        assert!(Instant::now() < deadline, "the search never ended: {:?}", app.status());
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn find(app: &mut App, text: &str) -> String {
    look_for(app, text);
    settle(app);
    said(app)
}

fn said(app: &App) -> String {
    app.status().unwrap_or_default().to_string()
}

fn draw(app: &mut App, w: u16, h: u16) -> Buffer {
    let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
    term.draw(|f| ui::draw(f, app)).unwrap();
    term.backend().buffer().clone()
}

fn rows(buf: &Buffer) -> Vec<String> {
    let row = |y| (0..buf.area.width).map(|x| buf[(x, y)].symbol()).collect();
    (0..buf.area.height).map(row).collect()
}

/// What the map draws for the cell at `addr`: its two characters, and the
/// legend's line of the mark.
fn cell(app: &mut App, addr: u64) -> (String, Option<String>) {
    let buf = draw(app, 140, 44);
    let hits = app.grid_hits.clone().expect("the map is drawn");
    let at = (0..buf.area.height)
        .flat_map(|y| (0..buf.area.width).map(move |x| (x, y)))
        .find(|&(x, y)| app.cell_at(x, y) == Some(addr))
        .unwrap_or_else(|| panic!("{addr:#x} is not on screen, {hits:?}"));
    let text = [at, (at.0 + 1, at.1)].map(|at| buf[at].symbol().to_string()).concat();
    let legend =
        rows(&buf).into_iter().find_map(|row| row.find("• ").map(|at| row[at..].trim_end_matches(['│', ' ']).into()));
    (text, legend)
}

/// A text is found where the program holds it, each hit named by its block, by
/// its size and site and the offset in it, or by its mapping. `n` and `N` go
/// through the hits and around their end.
#[test]
fn a_text_is_found_and_named_by_what_holds_it() {
    let (mut app, _) = live();
    let first = format!("match 1 of 2 for \"user=\": {:#x} 24 B make_name +0x8 (n, N: next, previous)", NAME + 8);
    assert_eq!(find(&mut app, "\"user=\""), first);
    assert_eq!(app.cursor_cell(), Some((ARENA, ARENA + PAGE_SIZE)));
    press(&mut app, KeyCode::Char('n'));
    let second = format!("match 2 of 2 for \"user=\": {COPY:#x} [stack] +0x20f00 (n, N: next, previous)");
    assert_eq!(said(&app), second);
    assert_eq!(app.cursor_cell(), Some((STACK + 0x20000, STACK + 0x21000)));
    press(&mut app, KeyCode::Char('n'));
    assert_eq!(said(&app), first, "around the end");
    press(&mut app, KeyCode::Char('N'));
    assert_eq!(said(&app), second);
    // From another tab too, without the closing quote: the first from the cursor
    // on.
    app.tab = Tab::Heap;
    assert!(find(&mut app, "\"demo").starts_with("match 2 of 2 for \"demo\": "), "{}", said(&app));
    assert_eq!(app.tab, Tab::Map);
    assert_eq!(find(&mut app, "\"nobody\""), "\"nobody\" was not found in the 24 KiB in RAM");
}

/// Two hits in one cell of the map: `n` goes to each, though the cursor stays.
#[test]
fn n_goes_through_the_hits_of_one_cell() {
    let (mut app, program) = live();
    program.put(ARENA + 0x100, b"user=root");
    let found = find(&mut app, "\"user=");
    assert!(found.contains(&format!("1 of 3 for \"user=\": {:#x} [anon] +0x100", ARENA + 0x100)), "{found}");
    for (i, at) in [(2, NAME + 8), (3, COPY), (1, ARENA + 0x100)] {
        press(&mut app, KeyCode::Char('n'));
        assert!(said(&app).starts_with(&format!("match {i} of 3 for \"user=\": {at:#x} ")), "{}", said(&app));
    }
    // From another cell, the last hit before it and the first after.
    for (key, i) in [('N', 2), ('n', 3)] {
        app.jump_to(ARENA + 0x1000);
        press(&mut app, KeyCode::Char(key));
        assert!(said(&app).starts_with(&format!("match {i} of 3")), "{}", said(&app));
    }
}

/// Bytes and numbers: a number says as what it was found.
#[test]
fn bytes_and_numbers_are_found() {
    let (mut app, _) = live();
    let at = |found: &str, text: &str| assert!(found.contains(text), "{found}");
    at(&find(&mut app, "x:75 73 65723d"), &format!("1 of 2 for x:75 73 65723d: {:#x} 24 B make_name +0x8", NAME + 8));
    at(&find(&mut app, "=42"), &format!("1 of 1 for =42: {:#x} 32 B make_rec +0x10, 8 bytes", REC + 16));
    at(&find(&mut app, "=2.5"), &format!("1 of 1 for =2.5: {:#x} 32 B make_rec +0x18, a double", REC + 24));
    assert_eq!(
        find(&mut app, "x:75 7"),
        "3 hex digits do not make whole bytes. Write two digits for each byte, like this: x:de ad be ef"
    );
    assert!(find(&mut app, "=4 2").contains("is not a number"), "{}", said(&app));
    // A name is still a name, and ends the search for contents.
    at(&find(&mut app, "make_rec"), "match 1 of 1 for make_rec: ");
    assert!(app.marked_contents().is_none());
}

/// The map marks the cells that held a hit: the first of a cell's two
/// characters is the mark, and the second shows what it did. The legend says
/// what the mark means and when that was, and `Esc` ends it.
#[test]
fn the_map_marks_the_cells_that_held_it() {
    let (mut app, program) = live();
    program.put(ARENA + 0x1800, b"user=root");
    let before = cell(&mut app, ARENA + 0x1000);
    assert_eq!((before.0.chars().count(), before.1), (2, None));
    find(&mut app, "\"user=");
    let legend = Some("• held \"user=\" at +0.0s (Esc)".to_string());
    // The cursor is on the first.
    assert_eq!(cell(&mut app, ARENA), ("[]".into(), legend.clone()));
    let marked = cell(&mut app, ARENA + 0x1000);
    assert_eq!(marked, (format!("•{}", before.0.chars().last().unwrap()), legend.clone()));
    assert_eq!(cell(&mut app, ARENA + 0x2000).0.find('•'), None, "a cell without a hit");
    // A cell that holds a stack pointer keeps half of that mark.
    app.ingest(Message::Events(vec![Event::new(S, Source::ProcPoll, Body::StackPointer { tid: 4242, sp: COPY - 64 })]));
    assert_eq!(cell(&mut app, STACK + 0x20000).0, "•◂");
    // Dense, a cell is only a color, which is what the memory is.
    press(&mut app, KeyCode::Char('D'));
    assert!(!rows(&draw(&mut app, 140, 44)).concat().contains('•'));
    press(&mut app, KeyCode::Char('D'));
    press(&mut app, KeyCode::Esc);
    assert_eq!(cell(&mut app, ARENA + 0x1000), (before.0, None));
    // The hits stay for `n`, which marks them again.
    press(&mut app, KeyCode::Char('n'));
    assert_eq!(cell(&mut app, ARENA + 0x1000).1, legend);
}

/// On a terminal too narrow for the inspector, the legend on the map's border
/// names the mark, and in the hex view what is black on gray.
#[test]
fn a_narrow_terminal_names_what_is_marked() {
    let (mut app, _) = live();
    find(&mut app, "\"user=");
    let border = |app: &mut App| -> (String, Buffer, u16) {
        let buf = draw(app, 80, 24);
        let rows = rows(&buf);
        let y = rows.iter().position(|r| r.starts_with("└ kind (c)")).unwrap_or_else(|| panic!("{rows:#?}"));
        (rows[y].clone(), buf, y as u16)
    };
    let map = border(&mut app).0;
    assert!(map.contains(" malloc arena  • \"user=\"  "), "{map}");
    press(&mut app, KeyCode::Char('x'));
    let (hex, buf, y) = border(&mut app);
    let at = hex.find("\"user=\"").map(|at| hex[..at].chars().count() as u16).unwrap_or_else(|| panic!("{hex}"));
    assert_eq!((buf[(at, y)].fg, buf[(at, y)].bg), (Color::Black, Color::Gray), "{hex}");
    press(&mut app, KeyCode::Char('x'));
    press(&mut app, KeyCode::Esc);
    let map = border(&mut app).0;
    assert!(!map.contains("user="), "no longer marked: {map}");
}

/// The hex view goes to each hit, and shows the bytes that hold it black on
/// gray, in both columns: those on screen now, whatever the search found when.
#[test]
fn the_hex_view_marks_the_bytes() {
    let (mut app, program) = live();
    app.jump_to(ARENA);
    press(&mut app, KeyCode::Char('x'));
    find(&mut app, "\"user=demo");
    assert_eq!(app.hex.as_ref().map(|h| h.cursor), Some(NAME + 8));
    let marked = |app: &mut App| {
        let buf = draw(app, 160, 44);
        let mut out = String::new();
        for (x, y) in (0..44).flat_map(|y| (0..110).map(move |x| (x, y))) {
            let c = &buf[(x, y)];
            if (c.fg, c.bg) == (Color::Black, Color::Gray) {
                out.push_str(c.symbol());
            }
        }
        (out, rows(&buf).concat().contains("black on gray: \"user=demo\""))
    };
    // The first byte is under the cursor. The text goes on in the next line.
    assert_eq!(marked(&mut app), (" 73 65 72 3d 64 65 6dser=dem6fo".into(), true));
    program.put(NAME + 8, b"gone");
    assert_eq!(marked(&mut app), (String::new(), false));
    // A text that begins in the page above the first line.
    program.put(STACK + 0x1effb, b"user=demo");
    press(&mut app, KeyCode::Char('x'));
    app.jump_to(STACK + 0x1f000);
    press(&mut app, KeyCode::Char('x'));
    assert_eq!(app.hex.as_ref().map(|h| h.top), Some(STACK + 0x1f000));
    assert_eq!(marked(&mut app), (" 65 6d 6femo".into(), true), "its d is under the cursor");
    press(&mut app, KeyCode::Char('n'));
    press(&mut app, KeyCode::Char('n'));
    let told = format!("{:#x} 24 B make_name +0x8, changed since (n, N", NAME + 8);
    assert!(said(&app).contains(&told), "{}", said(&app));
}

/// While it runs, the status line tells how far it is, `n` goes through what
/// was found so far, and `Esc` ends it: the hits stay, and nothing asks for
/// another step.
#[test]
fn a_search_under_way_tells_how_far_it_is_and_esc_ends_it() {
    let (tx, searcher) = given();
    let (app, _) = live();
    let mut app = app.with_contents(searcher.clone());
    look_for(&mut app, "\"user=");
    assert_eq!(app.status(), Some("searching for \"user=\"…"));
    let next = |app: &mut App, step: Step| {
        tx.send(Ok(step)).unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        while !app.tick(Duration::ZERO) {
            assert!(Instant::now() < deadline, "the step never came");
            std::thread::sleep(Duration::from_millis(1));
        }
    };
    let hit = |at| Hit { at, len: 5 };
    next(&mut app, Step { next: Some(ARENA), read: 512 << 20, ..Step::default() });
    assert_eq!(app.status(), Some("searching for \"user=\": 512 MiB searched, nothing found (Esc: stop)"));
    next(&mut app, Step { hits: vec![hit(NAME + 8)], next: Some(STACK), read: 512 << 20, ..Step::default() });
    assert_eq!(app.status(), Some("searching for \"user=\": 1 GiB searched, 1 found (Esc: stop)"));
    press(&mut app, KeyCode::Char('n'));
    assert!(said(&app).starts_with("match 1 of 1 so far for \"user=\": "), "{}", said(&app));
    press(&mut app, KeyCode::Esc);
    assert_eq!(said(&app), "1 found for \"user=\"; stopped after 1 GiB (n, N: next, previous)");
    assert_eq!(app.tick_at(Instant::now()), None, "nothing is waited for");
    // The step under way ends the thread, as nobody takes it.
    tx.send(Ok(Step { next: Some(STACK), ..Step::default() })).unwrap();
    drop(app);
    let deadline = Instant::now() + Duration::from_secs(20);
    while Arc::strong_count(&searcher) > 1 {
        assert!(Instant::now() < deadline, "the search went on after Esc");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// A search that ends after the user went on does not take the view away from
/// there; `n` does.
#[test]
fn the_view_stays_where_the_user_went_meanwhile() {
    let (tx, searcher) = given();
    let (app, _) = live();
    let mut app = app.with_contents(searcher);
    look_for(&mut app, "\"user=");
    press(&mut app, KeyCode::Char('l'));
    let there = app.cursor_cell();
    tx.send(Ok(Step { hits: vec![Hit { at: COPY, len: 5 }], ..Step::default() })).unwrap();
    settle(&mut app);
    assert_eq!(said(&app), "1 found for \"user=\" (n, N: next, previous)");
    assert_eq!(app.cursor_cell(), there);
    press(&mut app, KeyCode::Char('n'));
    assert_eq!(app.cursor_cell(), Some((STACK + 0x20000, STACK + 0x21000)));
}

/// What lies in a file's mapping is named by the file's name, without the
/// directories, which would push the rest off the line.
#[test]
fn a_hit_in_a_file_s_mapping_is_named_by_the_file() {
    let (tx, searcher) = given();
    let (app, _) = live();
    let mut app = app.with_contents(searcher);
    tx.send(Ok(Step { hits: vec![Hit { at: LIBRARY + 0x80, len: 5 }], ..Step::default() })).unwrap();
    let found = find(&mut app, "\"user=");
    assert_eq!(found, "match 1 of 1 for \"user=\": 0x7e0000000080 libnames.so.1 +0x80 (n, N: next, previous)");
}

/// What was not searched is said, and a search that found as much as it keeps
/// says where it ended.
#[test]
fn what_a_search_leaves_out_is_said() {
    let (tx, searcher) = given();
    let (app, _) = live();
    let mut app = app.with_contents(searcher);
    let left_out = LeftOut { swapped: 34 << 20, unreadable: 4096, unknown: 0 };
    tx.send(Ok(Step { read: 3 << 30, left_out, ..Step::default() })).unwrap();
    assert_eq!(
        find(&mut app, "\"user="),
        "\"user=\" was not found in the 3 GiB in RAM; memlive did not search 34 MiB that is swapped out and 4 KiB that \
         is not readable"
    );
    let hits: Vec<Hit> = (0..MAX_HITS as u64).map(|i| Hit { at: ARENA + 8 * i, len: 8 }).collect();
    let end = ARENA + 8 * MAX_HITS as u64;
    tx.send(Ok(Step { hits, next: Some(end), read: 1 << 20, ..Step::default() })).unwrap();
    let found = find(&mut app, "=0");
    assert!(found.starts_with("match 1 of the first 100000 for =0: 0x7f0000000000 [anon] +0x0, 8 bytes"), "{found}");
    assert!(
        found.contains(&format!("; memlive stopped searching at {end:#x} because it found so many (n, N")),
        "{found}"
    );
    press(&mut app, KeyCode::Char('n'));
    assert!(said(&app).starts_with("match 2 of the first 100000"), "{}", said(&app));
}

/// A program whose memory cannot be read, one that has ended, and a session
/// without access: each says why nothing is searched.
#[test]
fn what_cannot_be_searched_says_why() {
    let (tx, searcher) = given();
    let (app, program) = live();
    let mut app = app.with_contents(searcher);
    tx.send(Err("memlive cannot read memory contents: this needs root".into())).unwrap();
    let why = "cannot search: memlive cannot read memory contents: this needs root";
    assert_eq!(find(&mut app, "\"user="), why);
    // It ended in the middle of the search: what was found stays.
    tx.send(Ok(Step { hits: vec![Hit { at: NAME + 8, len: 5 }], next: Some(STACK), read: 4096, ..Step::default() }))
        .unwrap();
    tx.send(Err("the program has ended".into())).unwrap();
    let found = find(&mut app, "\"user=");
    assert!(found.starts_with("match 1 of 1 for \"user=\": "), "{found}");
    assert!(found.contains("; stopped after 4 KiB: the program has ended (n, N"), "{found}");
    app.apply_live(Event::new(2 * S, Source::ProcPoll, Body::Exit(mlv_core::ExitInfo::default())));
    assert!(find(&mut app, "\"user=").starts_with("the program has ended, so "), "{}", said(&app));
    let mut without = App::new(target());
    without.ingest(Message::Events(events()));
    assert_eq!(find(&mut without, "\"user="), "memlive has no access to memory contents in this session");
    let mut viewer = without.with_memory(Box::new(program));
    assert_eq!(find(&mut viewer, "\"user="), "memlive cannot search memory contents in this session");
}

/// In a core file, what it lacks is said to be not searched, and the mark of a
/// hit names no time: nothing goes on.
#[test]
fn a_core_file_is_searched() {
    struct Core(Program);
    impl ContentSearcher for Core {
        fn look(&self, what: &Pattern, from: u64, limit: usize) -> Result<Step, String> {
            let left_out = LeftOut { unknown: 72 << 20, ..LeftOut::default() };
            Ok(Step { left_out, ..self.0.look(what, from, limit)? })
        }
    }
    let (app, program) = live();
    program.put(ARENA + 0x1800, b"user=root");
    let mut app = app.with_contents(Arc::new(Core(program))).with_core(CoreView { file: "core".into(), ..core_view() });
    let found = find(&mut app, "\"user=");
    assert!(
        found.ends_with("; memlive did not search 72 MiB that the core file does not have (n, N: next, previous)"),
        "{found}"
    );
    let mark = cell(&mut app, ARENA + 0x1000).1;
    assert_eq!(mark.as_deref(), Some("• holds \"user=\" (Esc)"));
    let none = find(&mut app, "\"nobody");
    assert!(
        none.starts_with("\"nobody\" was not found in the 24 KiB of the core file; memlive did not search 72 MiB"),
        "{none}"
    );
}

/// From another tab, `n` shows the map, or the hex view if that is open there.
#[test]
fn n_on_another_tab_shows_the_match() {
    let (mut app, _) = live();
    find(&mut app, "\"user=");
    press(&mut app, KeyCode::Char('3'));
    press(&mut app, KeyCode::Char('n'));
    assert_eq!((app.tab, app.cursor_cell()), (Tab::Map, Some((STACK + 0x20000, STACK + 0x21000))));
    for tab in ['x', '4'] {
        press(&mut app, KeyCode::Char(tab));
    }
    press(&mut app, KeyCode::Char('n'));
    assert_eq!((app.tab, app.hex.as_ref().map(|h| h.cursor)), (Tab::Map, Some(NAME + 8)));
}

fn core_view() -> CoreView {
    CoreView {
        file: "core".into(),
        writer: "the kernel",
        known: vec![(ARENA, ARENA + 0x3000), (STACK + 0x1e000, STACK + 0x21000)],
        ..CoreView::default()
    }
}

/// A file removed when dropped: a search opens the recording again.
struct Temp(std::path::PathBuf);

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// The program, recorded: `captures`, each with its time.
fn replay(name: &str, captures: Vec<(u64, Capture)>) -> (App, Temp) {
    use mlv_format::{Header, Player, Reader, Writer, WriterConfig};
    let path = std::env::temp_dir().join(format!("memlive-contents-{}-{name}.mlvr", std::process::id()));
    let origin = mlv_format::Origin { tool: "test".into(), ..Default::default() };
    let header = Header { version: mlv_format::file::VERSION, origin, ..Default::default() };
    let mut w = Writer::create(&path, &header, WriterConfig::default()).unwrap();
    let kept = captures.into_iter().map(|(ts, c)| Event::new(ts, Source::Launcher, Body::Contents(Arc::new(c))));
    let end = Event::new(9 * S, Source::Launcher, Body::Mark { label: "the end".into() });
    for e in events().into_iter().chain(kept).chain([end]) {
        w.push(e).unwrap();
    }
    w.finish().unwrap();
    let app = App::new(target()).replaying(Player::new(Reader::open(&path).unwrap()));
    (by_pages(app), Temp(path))
}

/// A page of `at`'s range, with `text` at `at`.
fn page(at: u64, text: &[u8]) -> Vec<u8> {
    let mut page = vec![0; PAGE_SIZE as usize];
    let from = (at % PAGE_SIZE) as usize;
    page[from..from + text.len()].copy_from_slice(text);
    page
}

/// In a recording, what `X` kept is searched: of each address the latest copy at
/// the moment shown, as the hex view shows it. Text that begins in one copy and
/// ends in another, of two moments, is none.
#[test]
fn a_replay_searches_what_was_kept() {
    let mut first = Capture::new(ARENA, ARENA + 0x4000, "mark 1".into());
    first.push_copied(ARENA, &page(NAME + 8, b"user=demo"));
    first.push_copied(ARENA + 0x1000, &page(ARENA + 0x1800, b"user=early"));
    first.push_missing(ARENA + 0x2000, ARENA + 0x3000, PageCopy::NotInRam);
    first.push_missing(ARENA + 0x3000, ARENA + 0x4000, PageCopy::Swapped);
    let mut second = Capture::new(ARENA + 0x1000, ARENA + 0x2000, "mark 2".into());
    let mut bytes = page(ARENA + 0x1900, b"user=late");
    bytes[..4].copy_from_slice(b"ser=");
    second.push_copied(ARENA + 0x1000, &bytes);
    // Its last byte would make a hit with the next copy's first ones.
    first.bytes[0xfff] = b'u';
    let (mut app, _file) = replay("kept", vec![(3 * S, first), (5 * S, second)]);
    let found = find(&mut app, "\"user=");
    assert!(found.starts_with(&format!("match 1 of 2 for \"user=\": {:#x} 24 B make_name", NAME + 8)), "{found}");
    assert!(found.contains("; memlive did not search 4 KiB that is swapped out (n, N"), "{found}");
    press(&mut app, KeyCode::Char('n'));
    assert!(said(&app).contains(&format!("2 of 2 for \"user=\": {:#x} [anon]", ARENA + 0x1900)), "{}", said(&app));
    assert_eq!(cell(&mut app, ARENA).1.as_deref(), Some("• holds \"user=\" (Esc)"));
    // The hex view there shows the same copy.
    press(&mut app, KeyCode::Char('x'));
    let screen = rows(&draw(&mut app, 160, 44)).join("\n");
    assert!(screen.contains("memory saved at mark 2") && screen.contains("user=late"), "{screen}");
    press(&mut app, KeyCode::Esc);
    // Two seconds before, only the first was kept: `n` searches that.
    press(&mut app, KeyCode::Char('^'));
    for _ in 0..40 {
        if app.view().captures().len() == 1 {
            break;
        }
        press(&mut app, KeyCode::Char('.'));
    }
    assert_eq!(app.view().captures().len(), 1);
    app.jump_to(ARENA + 0x1000);
    press(&mut app, KeyCode::Char('n'));
    settle(&mut app);
    assert!(said(&app).contains(&format!("2 of 2 for \"user=\": {:#x} [anon]", ARENA + 0x1800)), "{}", said(&app));
    assert_eq!(
        find(&mut app, "\"late"),
        "\"late\" was not found in the 8 KiB of saved contents; memlive did not search 4 KiB that is swapped out"
    );
}

/// Where nothing was kept, a search in the past says so.
#[test]
fn a_replay_without_contents_says_so() {
    let (mut app, _file) = replay("none", Vec::new());
    let found = find(&mut app, "\"user=");
    assert!(found.starts_with("no memory contents were saved before this moment"), "{found}");
    press(&mut app, KeyCode::Char('n'));
    assert!(said(&app).starts_with("no memory contents were saved"), "{}", said(&app));
}

/// What needs the running program says that a replay has none. `$` goes to the
/// end of the recording there, where the same key is refused again.
#[test]
fn a_replay_sends_nobody_back_to_the_present() {
    let (mut app, _file) = replay("no-present", Vec::new());
    app.jump_to(ARENA);
    let refused = [
        ('X', "you can only save the contents of a running program, not of a replay"),
        ('W', "memlive can only walk the heap of a running program, not of a replay"),
        ('R', "memlive can only search for pointers in a running program, not in a replay"),
        ('p', "memlive can only search for pointers in a running program, not in a replay"),
        (
            'x',
            "no memory contents were saved before this moment. A replay only has the contents that were saved with X \
             while the program ran",
        ),
    ];
    for (key, why) in refused {
        press(&mut app, KeyCode::Char(key));
        assert_eq!(said(&app), why, "{key}");
    }
}

/// What was typed goes nowhere else: into no recording, into no file of
/// messages, and not into the model, whose events a viewer gets.
#[test]
fn what_was_typed_is_not_recorded() {
    let path = std::env::temp_dir().join(format!("memlive-contents-{}.log", std::process::id()));
    let log = mlv_tui::messages::MessageLog::new(std::fs::File::create(&path).unwrap(), || 0);
    let (tx, rx) = std::sync::mpsc::sync_channel(16);
    let (app, _) = live();
    let mut app = app.with_log(log).with_marks(tx);
    let generation = app.live_generation();
    for typed in ["\"user=", "\"secret", "x:75 73", "=42"] {
        find(&mut app, typed);
        press(&mut app, KeyCode::Char('n'));
    }
    assert!(rx.try_recv().is_err(), "something was sent to the recording");
    assert_eq!(app.live_generation(), generation, "something was put into the model");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
    std::fs::remove_file(&path).unwrap();
}

/// The prompt names what it takes, with room to type at 80 columns.
#[test]
fn the_prompt_fits_a_small_terminal() {
    for (w, h) in [(80, 24), (90, 30), (140, 44)] {
        let (mut app, _) = live();
        for c in "/\"user=demo\"".chars() {
            press(&mut app, KeyCode::Char(c));
        }
        let last = rows(&draw(&mut app, w, h)).pop().unwrap();
        assert!(last.trim_end().ends_with("=42): \"user=demo\"█"), "{w}x{h}: {last}");
        assert!(last.contains("\"text\"") && last.contains("x:"), "{last}");
    }
}

/// With matches marked, the map, its legend and the hex view draw at any size.
#[test]
fn the_marks_draw_on_terminals_of_any_size() {
    let (mut app, _) = live();
    find(&mut app, "\"user=");
    for view in ["map", "hex"] {
        for (w, h) in (1..=130).step_by(3).chain([300, 1000]).flat_map(|w| [1, 3, 6, 12, 24, 70].map(|h| (w, h))) {
            let drawn = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(draw(&mut app, w, h))));
            assert!(drawn.is_ok(), "the {view} at {w}×{h}");
        }
        press(&mut app, KeyCode::Char('x'));
    }
}
