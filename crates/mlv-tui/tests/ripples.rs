//! `O` on an in-memory terminal: what a block points to lights up, step by step,
//! over a program whose memory is known and over what a recording kept of it.
//! `mlv-proc` reads real programs.
//!
//! The program keeps a list of eight nodes in its variable `head`. They lie in their
//! order, each with a block after it that the list does not lead to. The last node
//! points into a block of 64 KiB far away, whose last word points to the first node
//! again.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mlv_core::contents::{Capture, PageCopy};
use mlv_core::pages::{PAGE_SIZE, PageFlags, PageRun};
use mlv_core::ripples::{LiveBlocks, Progress, RippleReader, Ripples, spread};
use mlv_core::search::{LeftOut, Memory, Refused};
use mlv_core::symbols::{FoundSymbol, MappedFile, SymbolFinder, SymbolKind, SymbolSearch};
use mlv_core::vma::classify;
use mlv_core::walk::HeapWalk;
use mlv_core::{Body, Event, Message, Perms, Source, Vma};
use mlv_format::{Header, Player, Reader, Writer, WriterConfig};
use mlv_tui::app::Tab;
use mlv_tui::history::{Mode, RecordingInfo};
use mlv_tui::palette::ColorMode;
use mlv_tui::ripple::{Origin, Spread};
use mlv_tui::{App, TargetSummary, ui};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::style::Color;

const S: u64 = 1_000_000_000;
const EXE: u64 = 0x5555_5555_4000;
const DATA: u64 = 0x5555_5555_9000;
const ARENA: u64 = 0x7f00_0000_0000;
const STACK: u64 = 0x7ffc_0000_0000;
const LIST: &str = "/usr/bin/list";

/// The variable, and the stack pointer.
const HEAD: u64 = DATA + 0x100;
const SP: u64 = STACK + 0x2_0f00;

const NODES: u64 = 8;
const NODE: u64 = 24;
const FAR: u64 = ARENA + 0x1_0010;
const LARGE: u64 = 0x1_0000;

/// Two cells for each node: its own, and one for the block after it.
const CELL: u64 = 0x100;

fn node(i: u64) -> u64 {
    ARENA + 0x1000 + 2 * CELL * i
}

fn other(i: u64) -> u64 {
    node(i) + CELL
}

/// The memory of the program, by its words. All others are zero.
#[derive(Clone)]
struct Program(Arc<Mutex<BTreeMap<u64, u64>>>);

impl Program {
    fn new() -> Program {
        let mut words = BTreeMap::from([(HEAD, node(0)), (SP + 0x40, node(6)), (FAR + LARGE - 8, node(0) + 8)]);
        words.extend((1..NODES).map(|i| (node(i - 1), node(i))));
        words.insert(node(NODES - 1), FAR + 0x100);
        Program(Arc::new(Mutex::new(words)))
    }

    /// The bytes of the page at `page`.
    fn page(&self, page: u64) -> Vec<u8> {
        let mut bytes = vec![0; PAGE_SIZE as usize];
        for (at, word) in self.0.lock().unwrap().range(page..page + PAGE_SIZE) {
            bytes[(at - page) as usize..][..8].copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }
}

impl Memory for Program {
    fn next_part(&mut self, pos: u64, end: u64, parts: &mut Vec<(u64, u64)>) -> Result<u64, String> {
        parts.push((pos, end));
        Ok(end)
    }

    fn left_out(&self, _: u64, _: u64) -> LeftOut {
        LeftOut::default()
    }

    fn read(&self, at: u64, buf: &mut [u8]) -> Result<usize, Refused> {
        let page = at / PAGE_SIZE * PAGE_SIZE;
        let from = (at - page) as usize;
        let len = buf.len().min(PAGE_SIZE as usize - from);
        buf[..len].copy_from_slice(&self.page(page)[from..from + len]);
        Ok(len)
    }
}

impl RippleReader for Program {
    fn ripples(&self, blocks: &LiveBlocks, start: u64, end: u64, progress: &Progress) -> Result<Ripples, String> {
        spread(&mut self.clone(), blocks, start, end, progress)
    }
}

/// Its variable, by name.
struct Symbols;

impl SymbolFinder for Symbols {
    fn find(&self, name: &str, _: &[MappedFile]) -> SymbolSearch {
        let head =
            FoundSymbol { name: "head".into(), addr: HEAD, size: 8, kind: SymbolKind::Variable, path: LIST.into() };
        SymbolSearch { found: if name == "head" { vec![head] } else { Vec::new() }, ..SymbolSearch::default() }
    }
}

fn alloc(ts_ns: u64, addr: u64, size: u64, stack: u32) -> Event {
    Event { ts_ns, tid: 1, src: Source::Agent, body: Body::Alloc { addr, size, stack } }
}

fn free(ts_ns: u64, addr: u64) -> Event {
    Event { ts_ns, tid: 1, src: Source::Agent, body: Body::Free { addr, size: None, stack: 0 } }
}

fn events() -> Vec<Event> {
    let map = |start: u64, len: u64, perms: &str, name: Option<&str>| {
        let (perms, inode) = (Perms::parse(perms).unwrap(), u64::from(name == Some(LIST)));
        let kind = classify(perms, inode, name);
        let name = name.map(Arc::from);
        let v = Vma { start, end: start + len, perms, offset: 0, dev: (8, 1), inode, kind, name };
        Event::new(S, Source::ProcPoll, Body::map(v))
    };
    let by = |body| Event { ts_ns: S, tid: 1, src: Source::Agent, body };
    let mut events = vec![
        map(EXE, 0x5000, "r-xp", Some(LIST)),
        map(DATA, 0x1000, "rw-p", Some(LIST)),
        map(ARENA, 0x2_1000, "rw-p", None),
        map(STACK, 0x2_1000, "rw-p", Some("[stack]")),
        Event::new(S, Source::ProcPoll, Body::ThreadStart { tid: 1, name: "list".into() }),
        Event::new(S, Source::ProcPoll, Body::StackPointer { tid: 1, sp: SP }),
        by(Body::HeapTraced { from_start: true }),
        by(Body::StackNames { id: 1, names: vec!["make_node".into(), "main".into()] }),
        by(Body::StackNames { id: 2, names: vec!["make_other".into(), "main".into()] }),
    ];
    events.extend((0..NODES).flat_map(|i| [alloc(2 * S, node(i), NODE, 1), alloc(2 * S, other(i), 200, 2)]));
    events.push(alloc(2 * S, FAR, LARGE, 2));
    events
}

fn target() -> TargetSummary {
    TargetSummary { pid: 1, name: "list".into(), cmdline: "./list".into(), ..TargetSummary::default() }
}

fn by_cells(mut app: App) -> App {
    app.truecolor = true;
    app.grid.fit = false;
    app.grid.bytes_per_cell = CELL;
    app.jump_to(node(0));
    draw(&mut app, 140, 44);
    app
}

fn live() -> (App, Program) {
    let program = Program::new();
    let mut app = App::new(target()).with_ripples(Arc::new(program.clone())).with_symbols(Arc::new(Symbols));
    app.ingest(Message::Events(events()));
    (by_cells(app), program)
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

/// `O`, and all that it reads.
fn start(app: &mut App) {
    press(app, "O");
    all_read(app);
}

fn all_read(app: &mut App) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while app.ripple_shown().is_some_and(|ripple| ripple.reading().is_some()) {
        assert!(Instant::now() < deadline, "the reading never ended");
        app.tick(Duration::ZERO);
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn spreading(app: &App) -> &Spread {
    app.ripple_shown().and_then(|ripple| ripple.spread()).unwrap_or_else(|| panic!("{:?}", app.status()))
}

/// Lets `ms` go by, a frame's time after the other.
fn wait(app: &mut App, ms: u64) {
    for _ in 0..ms / 10 {
        app.tick(Duration::from_millis(10));
    }
}

fn said(app: &App) -> String {
    app.status().unwrap_or_default().to_string()
}

fn draw(app: &mut App, w: u16, h: u16) -> Buffer {
    let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
    term.draw(|f| ui::draw(f, app)).unwrap();
    term.backend().buffer().clone()
}

fn text(buf: &Buffer) -> String {
    let row = |y| (0..buf.area.width).map(|x| buf[(x, y)].symbol()).collect::<String>();
    let screen = (0..buf.area.height).map(row).collect::<Vec<_>>().join("\n");
    println!("{screen}\n");
    screen
}

/// What the map draws for the cell at `addr`: its first two characters, in the last
/// of its rows where it has several, and its color.
fn cell(app: &App, buf: &Buffer, addr: u64) -> (String, Color) {
    let mut places = (0..buf.area.height).rev().flat_map(|y| (0..buf.area.width).map(move |x| (x, y)));
    let at = places.find(|&(x, y)| app.cell_at(x, y) == Some(addr)).expect("the cell is on the screen");
    let drawn = [at, (at.0 + 1, at.1)].map(|at| buf[at].symbol()).concat();
    // A mark or a frame is drawn on the color, and a square in it.
    let color = if drawn == "()" || drawn.starts_with(' ') { buf[at].bg } else { buf[at].fg };
    (drawn, color)
}

fn light(color: Color) -> u32 {
    let Color::Rgb(r, g, b) = color else { panic!("{color:?}") };
    2 * u32::from(r) + 7 * u32::from(g) + u32::from(b)
}

/// A step comes every half second. What it reached is lit in the color of the
/// memory, the newest step the brightest, and everything else steps back.
#[test]
fn a_list_lights_up_step_by_step() {
    let (mut app, _) = live();
    let before = draw(&mut app, 140, 44);
    let heap = cell(&app, &before, other(0)).1;
    start(&mut app);
    // The cursor leaves the cell where they start.
    app.jump_to(ARENA);
    for step in 0..NODES {
        assert_eq!(spreading(&app).step(), step as u32);
        let screen = draw(&mut app, 140, 44);
        let colors: Vec<Color> = (0..NODES).map(|i| cell(&app, &screen, node(i)).1).collect();
        let (lit, not_yet) = colors.split_at(step as usize + 1);
        assert!(lit.is_sorted_by(|a, b| light(*a) < light(*b)), "step {step}: {lit:?}");
        assert!(light(lit[step as usize]) > light(heap), "the newest step glows: {lit:?}");
        let beside: Vec<Color> = (0..NODES).map(|i| cell(&app, &screen, other(i)).1).collect();
        assert!(not_yet.iter().chain(&beside).all(|color| *color == beside[0]), "{not_yet:?} {beside:?}");
        assert_ne!(beside[0], heap);
        assert_eq!(cell(&app, &screen, node(0)).0, "()", "where they started");
        // Two steps a second for two seconds, and faster from then on.
        while spreading(&app).step() == step as u32 {
            wait(&mut app, 10);
        }
    }
    wait(&mut app, 3000);
    assert!(spreading(&app).at_end());
    let screen = draw(&mut app, 140, 44);
    assert_eq!(light(cell(&app, &screen, FAR - 0x10).1), light(heap), "at the end the last step has the color itself");
    press(&mut app, "O");
    assert!(app.ripple_shown().is_none());
    app.clear_status();
    app.jump_to(node(0));
    assert_eq!(text(&draw(&mut app, 140, 44)), text(&before), "the map is as it was");
}

/// The inspector counts along, and says at the end what all of it is. So does the
/// line under a map too narrow for one.
#[test]
fn the_counts_go_along() {
    let (mut app, _) = live();
    start(&mut app);
    let screen = text(&draw(&mut app, 140, 44));
    for line in
        ["ripples from 24 B make_node", "step    0 of 8: this block", "in all  1 block, 24B", "read    at +1.0s"]
    {
        assert!(screen.contains(line), "{line}");
    }
    press(&mut app, "...");
    let screen = text(&draw(&mut app, 140, 44));
    let legend = ["first step ████████ newest step", "lit cells are always full"];
    for line in ["step    3 of 8: 1 block, 24B", "in all  4 blocks, 96B"].into_iter().chain(legend) {
        assert!(screen.contains(line), "{line}");
    }
    let narrow = text(&draw(&mut app, 80, 24));
    assert!(narrow.contains("step 3 of 8: 1 block, 24B · in all 4 blocks, 96B"));
    // The legend names what is lit first.
    assert!(narrow.contains("where the ripples started"));
    let legend = narrow.lines().find(|line| line.contains("darker: earlier step  +")).expect("the legend");
    assert!(legend.contains("███ malloc arena  "), "{legend}");
    press(&mut app, ".....");
    let screen = text(&draw(&mut app, 140, 44));
    for line in ["end     after 8 steps", "in all  9 blocks, 64.2K", "this block and all it leads to"] {
        assert!(screen.contains(line), "{line}");
    }
    let narrow = text(&draw(&mut app, 80, 24));
    assert!(narrow.contains("end after 8 steps · in all 9 blocks, 64.2K · outside 1 block (Z: fit)"));
    press(&mut app, "Z");
    let narrow = text(&draw(&mut app, 80, 24));
    assert!(narrow.contains("end after 8 steps · in all 9 blocks, 64.2K · this block and all it leads to"));
}

/// Space holds the ripples and lets them go on, `.` and `,` go a step on and back,
/// and Esc ends them. Without them, these keys do what they always do.
#[test]
fn the_keys_move_the_ripples_while_there_are_any() {
    let (mut app, _) = live();
    let pauses = |app: &mut App| text(&draw(app, 140, 44)).contains("space pause · , . step");
    assert!(pauses(&mut app));
    start(&mut app);
    assert!(!pauses(&mut app), "the timeline does not promise what the keys do not do now");
    wait(&mut app, 600);
    press(&mut app, " ");
    wait(&mut app, 5000);
    assert_eq!((spreading(&app).step(), app.following()), (1, true), "held, and the view goes on");
    assert_eq!(app.tick_at(Instant::now()), None, "nothing moves");
    press(&mut app, "..,");
    assert_eq!((spreading(&app).step(), spreading(&app).is_held()), (2, true));
    press(&mut app, " ");
    wait(&mut app, 600);
    assert_eq!(spreading(&app).step(), 3);
    wait(&mut app, 9000);
    assert_eq!((spreading(&app).step(), app.tick_at(Instant::now())), (8, None));
    press(&mut app, " ");
    assert_eq!(spreading(&app).step(), 0, "they start again");
    let shades = (app.grid.shading, app.grid.flashes);
    press(&mut app, "oF");
    assert_eq!((app.grid.shading, app.grid.flashes), shades);
    assert_eq!(said(&app), "the brightness shows the steps of the ripples now (O: end)");
    // On another tab the keys have their own meaning, and the ripples wait.
    press(&mut app, "6 ");
    assert!(app.ripple_shown().is_none() && !app.following());
    wait(&mut app, 5000);
    press(&mut app, " 1");
    assert_eq!((spreading(&app).step(), app.following()), (0, true));
    press(&mut app, "⎋");
    assert!(app.ripple_shown().is_none() && app.following());
    press(&mut app, " ");
    assert!(!app.following(), "Space pauses again");
    // Where nothing is reached, there is nothing to hold.
    press(&mut app, " ");
    app.jump_to(EXE);
    start(&mut app);
    assert!(pauses(&mut app));
    press(&mut app, " ");
    assert!(!app.following());
}

/// Solo mode and the ripples both choose what is lit: the later one ends the other.
/// A selection is what they start from, and is then used up.
#[test]
fn solo_mode_takes_the_place_of_the_ripples() {
    let (mut app, _) = live();
    press(&mut app, "s");
    assert!(app.solo.is_some());
    start(&mut app);
    assert!(app.solo.is_none() && app.ripple_shown().is_some());
    press(&mut app, "s");
    assert!(app.solo.is_some() && app.ripple_shown().is_none());
}

/// They start from the block under the cursor, or from all blocks of a range; and where
/// there is none, from a variable, the stack in use, or the memory itself.
#[test]
fn they_start_from_what_the_cursor_stands_on() {
    let (mut app, _) = live();
    let from = |app: &App| app.ripple_shown().map(|r| (r.start.origin, r.start.start, r.start.name.clone())).unwrap();
    let counts = |app: &App| spreading(app).found().by_step().iter().map(|held| held.blocks).collect::<Vec<_>>();
    // The third and the fourth node, with the blocks after them.
    app.jump_to(node(2));
    press(&mut app, "vlll");
    start(&mut app);
    assert_eq!(from(&app), (Origin::Blocks, node(2), "4 blocks".into()));
    assert_eq!(counts(&app), [4, 1, 1, 1, 1, 1, 1, 1], "around to the second node");
    assert!(app.selection.is_none());
    press(&mut app, "O");
    // Of two blocks in a cell, the first, or the one that `i` goes to.
    app.grid.bytes_per_cell = 2 * CELL;
    app.jump_to(node(1));
    for (keys, at, name) in [("", node(1), "24 B make_node"), ("i", other(1), "200 B make_other")] {
        press(&mut app, keys);
        start(&mut app);
        assert_eq!(from(&app), (Origin::Block, at, name.into()));
        press(&mut app, "O");
    }
    app.grid.bytes_per_cell = CELL;
    // A variable, found by its name.
    press(&mut app, "ghead⏎");
    start(&mut app);
    assert_eq!(from(&app), (Origin::Variable, HEAD, "variable head".into()));
    assert_eq!(counts(&app), [0, 1, 1, 1, 1, 1, 1, 1, 1, 1]);
    assert!(text(&draw(&mut app, 140, 44)).contains("step    0 of 9: this variable"));
    press(&mut app, "O");
    // The stack from where the thread uses it.
    app.jump_to(SP);
    start(&mut app);
    assert_eq!(from(&app), (Origin::Stack, SP, "the stack of thread 1 list".into()));
    assert_eq!(counts(&app)[..3], [0, 1, 1]);
    press(&mut app, "O");
    // Memory of the program's file that points to nothing.
    app.jump_to(EXE);
    start(&mut app);
    assert_eq!(from(&app), (Origin::Memory, EXE, "256 B of list".into()));
    let screen = text(&draw(&mut app, 140, 44));
    assert!(screen.contains("this memory points to no block") && !screen.contains("one step"));
    press(&mut app, "O");
    // All blocks of a large cell, from the first one on, and `Z` goes to that.
    app.grid.bytes_per_cell = 2 * LARGE;
    app.jump_to(ARENA);
    start(&mut app);
    assert_eq!(from(&app), (Origin::Blocks, node(0), "17 blocks".into()));
    press(&mut app, "Z");
    assert!(app.grid.bytes_per_cell < LARGE);
    assert!(app.cursor_cell().is_some_and(|(start, end)| (start..end).contains(&node(0))));
}

/// Why nothing starts, in a sentence.
#[test]
fn where_nothing_starts_it_says_why() {
    let (mut app, _) = live();
    let refused = |app: &mut App| {
        press(app, "O");
        assert!(app.ripple_shown().is_none());
        said(app)
    };
    app.jump_to(ARENA);
    assert_eq!(
        refused(&mut app),
        "there is no live block in this cell. Put the cursor on a block, a variable or a stack"
    );
    app.jump_to(node(0));
    app.apply_live(Event::new(9 * S, Source::ProcPoll, Body::Exit(mlv_core::ExitInfo::default())));
    assert_eq!(refused(&mut app), "the program has ended, so memlive can no longer read its pointers");
    let mut without = App::new(target());
    without.ingest(Message::Events(events()));
    let mut without = by_cells(without);
    assert_eq!(refused(&mut without), "memlive has no access to memory contents in this session");
    let mut untraced = App::new(target()).with_ripples(Arc::new(Program::new()));
    untraced.ingest(Message::Events(events().into_iter().take(6).collect()));
    let mut untraced = by_cells(untraced);
    let why = refused(&mut untraced);
    assert!(why.starts_with("memlive does not know the program's blocks"), "{why}");
}

/// A reading that fails says why, and one under way ends with the ripples.
#[test]
fn a_reading_that_fails_says_why() {
    struct Fails;
    impl RippleReader for Fails {
        fn ripples(&self, _: &LiveBlocks, _: u64, _: u64, _: &Progress) -> Result<Ripples, String> {
            Err("the program has ended".into())
        }
    }
    let (app, _) = live();
    let mut app = app.with_ripples(Arc::new(Fails));
    start(&mut app);
    assert!(app.ripple_shown().is_none());
    assert_eq!(said(&app), "memlive could not follow the pointers: the program has ended");
}

/// The program goes on. A block that it frees meanwhile stays lit as it was read,
/// with who allocated it, and one that it allocates there since is not taken for
/// it. When the memory itself is gone, nothing is drawn there.
#[test]
fn what_the_program_does_meanwhile_does_no_harm() {
    let (mut app, _) = live();
    app.color_mode = ColorMode::Site;
    start(&mut app);
    press(&mut app, "...");
    app.jump_to(ARENA);
    let lit = |app: &mut App, i: u64| {
        let screen = draw(app, 140, 44);
        cell(app, &screen, node(i)).1
    };
    let before = lit(&mut app, 2);
    let events = vec![free(5 * S, node(1)), free(5 * S, node(2)), alloc(6 * S, node(2), 100, 2)];
    app.ingest(Message::Events(events));
    assert_eq!(lit(&mut app, 2), before, "the block that was read");
    assert_eq!(spreading(&app).so_far().blocks, 4);
    app.ingest(Message::Events(vec![Event::new(7 * S, Source::ProcPoll, Body::unmap(ARENA, 0x2_1000))]));
    press(&mut app, ".....");
    text(&draw(&mut app, 140, 44));
    // Another program in its place has nothing of all this.
    app.ingest(Message::Events(vec![Event::new(8 * S, Source::ProcPoll, Body::Exec { name: "other".into() })]));
    app.tick(Duration::ZERO);
    assert!(app.ripple_shown().is_none());
}

/// What the ripples reached outside the screen is counted, and `Z` shows it.
#[test]
fn what_lies_outside_the_screen_is_counted() {
    let (mut app, _) = live();
    draw(&mut app, 140, 22);
    start(&mut app);
    press(&mut app, ".......");
    assert!(!text(&draw(&mut app, 140, 22)).contains("outside"), "all nodes are on the screen");
    press(&mut app, ".");
    assert!(text(&draw(&mut app, 140, 22)).contains("outside 1 block (Z: fit)"));
    press(&mut app, "Z");
    let screen = text(&draw(&mut app, 140, 44));
    assert!(!screen.contains("outside"), "{screen}");
    let all_fit = "everything that the ripples reach now fits on the screen";
    assert_eq!(said(&app), all_fit);
    assert_eq!(spreading(&app).step(), 8, "they stay where they were");
    // Before all is read, it is not known what that will be.
    press(&mut app, "Z");
    let bytes = app.grid.bytes_per_cell;
    press(&mut app, "O+++OZ");
    assert_eq!(said(&app), "memlive fits everything on the screen once it has followed the pointers");
    assert!(app.grid.bytes_per_cell < bytes);
    all_read(&mut app);
    assert_eq!((said(&app).as_str(), app.grid.bytes_per_cell), (all_fit, bytes));
}

/// The view of what is in RAM shows them too. What is outside is counted by the cells on
/// the screen, as groups that follow each other there can have others between their
/// addresses. A block that is not in RAM has no cell, so `Z` does not help with it.
#[test]
fn they_spread_among_what_is_in_ram_too() {
    let (mut app, _) = live();
    let scan = |start: u64, pages: u64, in_ram: &[u64]| {
        let page = |&page: &u64| start + page * PAGE_SIZE;
        let run = |at: u64| PageRun { start: at, end: at + PAGE_SIZE, flags: PageFlags(PageFlags::PRESENT) };
        let runs = in_ram.iter().map(page).map(run).collect();
        Event::new(3 * S, Source::PageScan, Body::PageRuns { start, end: page(&pages), runs })
    };
    // The nodes are in RAM, and the last page of the large block.
    let in_ram =
        [scan(EXE, 5, &[0, 1, 2, 3, 4]), scan(DATA, 1, &[0]), scan(ARENA, 33, &[1, 32]), scan(STACK, 33, &[32])];
    app.ingest(Message::Events(in_ram.to_vec()));
    press(&mut app, "U");
    (app.grid.fit, app.grid.bytes_per_cell) = (false, CELL);
    app.jump_to(node(0));
    draw(&mut app, 140, 44);
    start(&mut app);
    press(&mut app, "...");
    app.jump_to(DATA);
    let screen = draw(&mut app, 140, 44);
    let lights = [1, 2, 3].map(|i| light(cell(&app, &screen, node(i)).1));
    assert!(lights.is_sorted_by(|a, b| a < b), "{lights:?}");
    let others = [other(0), node(4), other(7)].map(|at| cell(&app, &screen, at).1);
    assert!(others.iter().all(|color| light(*color) < lights[0]), "{others:?}");
    assert_eq!(cell(&app, &screen, node(0)).0, "()");
    assert!(!text(&screen).contains("outside"));

    // The end of the program and the stack are on the screen, and the list lies between.
    press(&mut app, ".....");
    app.grid.bytes_per_cell = 16;
    app.jump_to(SP);
    let screen = text(&draw(&mut app, 140, 22));
    assert!(app.shown.get().is_some_and(|(start, end)| start < node(0) && FAR + LARGE < end));
    assert!(screen.contains("outside 9 blocks (Z: fit)"));
    press(&mut app, "Z");
    assert_eq!(said(&app), "what is in RAM of everything that the ripples reach now fits on the screen");
    assert!(!text(&draw(&mut app, 140, 22)).contains("outside"));

    app.ingest(Message::Events(vec![scan(ARENA, 33, &[1])]));
    // On a slow computer, what was in RAM before is shown for a moment longer.
    let deadline = Instant::now() + Duration::from_secs(5);
    while !text(&draw(&mut app, 140, 22)).contains("outside 1 block not in RAM (U: map)") {
        assert!(Instant::now() < deadline, "{}", text(&draw(&mut app, 140, 22)));
    }
    press(&mut app, "UZ");
    assert_eq!(said(&app), "everything that the ripples reach now fits on the screen");
    assert!(!text(&draw(&mut app, 140, 22)).contains("outside"));
    assert_eq!(spreading(&app).step(), 8);
}

/// Zooming in goes to what is lit, not to the first of all blocks in the cell.
#[test]
fn zooming_in_goes_to_what_is_lit() {
    let (mut app, _) = live();
    app.jump_to(node(2));
    draw(&mut app, 140, 44);
    start(&mut app);
    press(&mut app, ",");
    app.grid.bytes_per_cell = PAGE_SIZE;
    app.jump_to(node(0));
    draw(&mut app, 140, 44);
    app.grid.aim = None;
    press(&mut app, "+");
    assert!(said(&app).starts_with("the cursor moved to the first lit block in the cell"), "{}", said(&app));
    let cursor = app.cursor_cell().expect("the cursor is on the map");
    assert!((cursor.0..cursor.1).contains(&node(2)), "{cursor:x?}");
}

/// A file removed when dropped: the reading opens the recording again.
struct Temp(std::path::PathBuf);

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// The program, recorded, with `captures` of its memory, each with its time.
fn replay(name: &str, captures: Vec<(u64, Capture)>) -> (App, Temp) {
    let path = std::env::temp_dir().join(format!("memlive-ripples-{}-{name}.mlvr", std::process::id()));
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
    (by_cells(app), Temp(path))
}

/// In a recording they follow what `X` saved, of each address the latest copy by
/// then, and say how much it had not.
#[test]
fn a_replay_follows_what_was_saved() {
    let program = Program::new();
    let mut first = Capture::new(ARENA, ARENA + 0x4000, "mark 1".into());
    first.push_missing(ARENA, ARENA + 0x1000, PageCopy::NotInRam);
    first.push_copied(ARENA + 0x1000, &program.page(ARENA + 0x1000));
    first.push_missing(ARENA + 0x2000, ARENA + 0x4000, PageCopy::Swapped);
    // By the second copy, the fourth node points to the seventh.
    program.0.lock().unwrap().insert(node(3), node(6));
    let mut second = Capture::new(ARENA + 0x1000, ARENA + 0x2000, "mark 2".into());
    second.push_copied(ARENA + 0x1000, &program.page(ARENA + 0x1000));
    let (mut app, _file) = replay("saved", vec![(3 * S, first), (5 * S, second)]);
    start(&mut app);
    let found = spreading(&app).found();
    let steps: Vec<(u64, u32)> = found.blocks.iter().map(|b| (b.start, b.step)).collect();
    let nodes = [(0, 0), (1, 1), (2, 2), (3, 3), (6, 4), (7, 5)].map(|(i, step)| (node(i), step));
    assert_eq!(steps, [&nodes[..], &[(FAR, 6)]].concat());
    assert_eq!(found.left_out, LeftOut { unknown: LARGE, ..LeftOut::default() });
    let screen = text(&draw(&mut app, 140, 44));
    assert!(screen.contains("unread  64K that X had not saved") && !screen.contains("read    at"), "{screen}");
    press(&mut app, "......");
    assert!(text(&draw(&mut app, 140, 44)).contains("as far as memlive could read"));
    assert!(text(&draw(&mut app, 80, 24)).contains("end after 6 steps · in all 7 blocks, 64.1K · unread 64K"));
    app.jump_to(FAR + PAGE_SIZE);
    press(&mut app, "O");
    start(&mut app);
    let narrow = text(&draw(&mut app, 80, 24));
    assert!(narrow.contains("this block points to no other block, as far as memlive could read · unread 64K"));
    // Another moment has other blocks.
    press(&mut app, "<");
    app.tick(Duration::ZERO);
    assert!(app.ripple_shown().is_none(), "{:?}", app.mode);
    // The first copy alone, two seconds before.
    press(&mut app, "^");
    for _ in 0..60 {
        if app.view().captures().len() == 1 {
            break;
        }
        press(&mut app, ".");
    }
    app.jump_to(node(0));
    start(&mut app);
    assert_eq!(spreading(&app).found().blocks.len(), 9);
}

/// Without any contents, a recording cannot tell what points where. While the
/// program still runs, the present can.
#[test]
fn a_recording_without_contents_says_so() {
    let (mut app, _file) = replay("none", Vec::new());
    press(&mut app, "O");
    assert!(app.ripple_shown().is_none());
    assert!(said(&app).starts_with("no memory contents were saved before this moment. A replay"), "{}", said(&app));

    let path = std::env::temp_dir().join(format!("memlive-ripples-{}-paused.mlvr", std::process::id()));
    let _file = Temp(path.clone());
    let cfg = WriterConfig { flush_every: Duration::ZERO, ..WriterConfig::default() };
    let mut w = Writer::create(&path, &Header::default(), cfg).unwrap();
    let player = Player::new(Reader::open_live(&path, w.index()).unwrap());
    let info = RecordingInfo { path, stats: Default::default(), kept: false, limit: None, in_ram: false };
    let (to, _from) = std::sync::mpsc::sync_channel(16);
    let mut app = App::new(target()).with_ripples(Arc::new(Program::new())).with_recording(player, info, to);
    for e in events() {
        w.push(e).unwrap();
    }
    w.tick().unwrap();
    w.sync().unwrap();
    app.ingest(Message::Events(events()));
    let mut app = by_cells(app);
    press(&mut app, " O");
    assert!(matches!(app.mode, Mode::History { .. }) && app.ripple_shown().is_none());
    assert!(said(&app).ends_with("where the blocks pointed then. Press $ to go back to live"), "{}", said(&app));
    press(&mut app, "$");
    start(&mut app);
    assert_eq!(spreading(&app).last(), 8);
}

/// Where memlive does not know every block of the heap, the ripples can miss some.
/// They say so, with the key that finds them.
#[test]
fn unknown_blocks_are_not_passed_over_in_silence() {
    let (to, _asked) = std::sync::mpsc::sync_channel(1);
    let mut app = App::new(target()).with_ripples(Arc::new(Program::new())).with_heap_walker(to, true);
    let mut events = events();
    for e in &mut events {
        if let Body::HeapTraced { from_start } = &mut e.body {
            *from_start = false;
        }
    }
    app.ingest(Message::Events(events));
    let mut app = by_cells(app);
    start(&mut app);
    let why = "memlive does not know every block of the heap, so the ripples can miss some (W: walk the heap)";
    assert_eq!(said(&app), why);
    press(&mut app, "........");
    let screen = text(&draw(&mut app, 140, 44));
    assert!(screen.contains("all it leads to that memlive knows"));
    assert!(screen.contains("unknown some blocks of the heap (W: walk the heap)"));
    app.jump_to(other(1));
    press(&mut app, "O");
    start(&mut app);
    let narrow = text(&draw(&mut app, 80, 24));
    assert!(narrow.contains("this block points to no other block that memlive knows"));
    // A walk that left a part of the heap out.
    let skipped = vec![format!("the heap at {ARENA:#x}: damaged at {:#x}", ARENA + 0x40)];
    let walk = |s: u64, skipped: Vec<String>| {
        let walk = Body::HeapWalk(Arc::new(HeapWalk { skipped, ..HeapWalk::default() }));
        Message::Events(vec![Event::new(s * S, Source::Walker, walk)])
    };
    app.ingest(walk(3, skipped));
    assert!(text(&draw(&mut app, 140, 44)).contains("unknown some blocks of the heap (A: walk the whole heap)"));
    // Once a walk has found all, the ripples can follow them.
    app.ingest(walk(4, Vec::new()));
    assert!(text(&draw(&mut app, 140, 44)).contains("unknown some blocks of the heap (O twice: follow them too)"));
    press(&mut app, "O");
    start(&mut app);
    let screen = text(&draw(&mut app, 140, 44));
    assert!(screen.contains("this block points to no other block") && !screen.contains("unknown some"));
}

/// Where memlive stops at its limit, the blocks reached do not pass for all there
/// are.
#[test]
fn it_says_that_there_are_more() {
    struct Limited(Program);
    impl RippleReader for Limited {
        fn ripples(&self, blocks: &LiveBlocks, start: u64, end: u64, progress: &Progress) -> Result<Ripples, String> {
            Ok(Ripples { more: true, ..self.0.ripples(blocks, start, end, progress)? })
        }
    }
    let (app, program) = live();
    let mut app = app.with_ripples(Arc::new(Limited(program)));
    start(&mut app);
    press(&mut app, "........");
    let wide = text(&draw(&mut app, 140, 44));
    assert!(wide.contains("there are more, but memlive") && !wide.contains("all it leads to"));
    let narrow = text(&draw(&mut app, 80, 24));
    assert!(narrow.contains("end after 8 steps · in all 9 blocks, 64.2K · there are more"));
}

/// A session without a recording can be paused: they read what the program holds
/// now, and go on when the view does.
#[test]
fn they_stay_when_the_view_goes_on() {
    let (mut app, _) = live();
    press(&mut app, " ");
    assert!(matches!(app.mode, Mode::Frozen(_)));
    start(&mut app);
    press(&mut app, "$");
    app.tick(Duration::ZERO);
    assert!(app.following() && app.ripple_shown().is_some());
}

/// In larger cells the order shows as well, and a white frame marks where they
/// started, inside which the cell keeps its light.
#[test]
fn larger_cells_show_the_order_too() {
    let (mut app, _) = live();
    start(&mut app);
    press(&mut app, "...");
    app.jump_to(ARENA);
    for times in [2, 4] {
        press(&mut app, "*");
        let screen = draw(&mut app, 140, 44);
        assert_eq!(app.grid.squares().columns(), 2 * times);
        let lights = [1, 2, 3].map(|i| light(cell(&app, &screen, node(i)).1));
        assert!(lights.is_sorted_by(|a, b| a < b), "{times} times: {lights:?}");
        let others = [other(0), node(4), node(7)].map(|at| cell(&app, &screen, at).1);
        assert!(others.iter().all(|color| light(*color) < lights[0]), "{times} times: {others:?}");
        let (_, frame) = cell(&app, &screen, node(0));
        assert_eq!(frame, Color::White, "{times} times");
        assert!(text(&screen).contains("white frame: where ripples started"));
    }
}

/// Every color mode has a color for what is lit, and the map draws at any size.
#[test]
fn they_draw_in_every_mode_and_at_any_size() {
    let (mut app, _) = live();
    start(&mut app);
    press(&mut app, "....");
    app.jump_to(ARENA);
    let others = {
        let screen = draw(&mut app, 140, 44);
        cell(&app, &screen, other(0)).1
    };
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
        ColorMode::Diff,
    ];
    for mode in modes {
        app.color_mode = mode;
        let screen = draw(&mut app, 140, 44);
        assert_eq!(cell(&app, &screen, other(0)).1, others, "{mode:?}");
        assert_ne!(cell(&app, &screen, node(4)).1, others, "{mode:?}");
        assert!(light(cell(&app, &screen, node(1)).1) < light(cell(&app, &screen, node(4)).1), "{mode:?}");
    }
    app.color_mode = ColorMode::Kind;
    for key in ["", "D", "#", "D", "*", "*", "#", "_", "_", "M", "e"] {
        press(&mut app, key);
        for (w, h) in (1..=130).step_by(3).chain([300]).flat_map(|w| [1, 3, 6, 12, 24, 70].map(|h| (w, h))) {
            let drawn = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(draw(&mut app, w, h))));
            assert!(drawn.is_ok(), "{key:?} at {w}×{h}");
        }
    }
    assert_eq!(app.tab, Tab::Map);
}
