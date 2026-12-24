//! The RAM of the computer on the key `r`: what the view shows of a picture that
//! the test draws in the reader's place, and what its keys and clicks do.

use std::sync::Arc;
use std::time::{Duration, Instant};

use mlv_core::computer::{BLOCK, Board, Page, Pages, Picture, Ram, Use};
use mlv_core::vma::classify;
use mlv_core::{Body, Event, Message, Perms, Source, Vma, VmaKind};
use mlv_tui::app::Tab;
use mlv_tui::squares::SquareSize;
use mlv_tui::{App, TargetSummary, ui};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::style::Color;

const PAGE: u64 = 4096;
const MIB: u64 = 1 << 20;
const HEAP: u64 = 0x5555_5557_0000;
const STACK: u64 = 0x7f00_0c00_0000;
const LIBC: u64 = 0x7f00_1000_0000;

fn map(start: u64, end: u64, perms: &str, inode: u64, name: Option<&str>) -> Event {
    let perms = Perms::parse(perms).unwrap();
    let name: Option<Arc<str>> = name.map(Arc::from);
    let v =
        Vma { start, end, perms, offset: 0, dev: (8, 1), inode, kind: classify(perms, inode, name.as_deref()), name };
    Event::new(1, Source::ProcPoll, Body::map(v))
}

fn session() -> App {
    let mut app = App::new(TargetSummary { pid: 4242, name: "demo".into(), ..TargetSummary::default() });
    app.truecolor = true;
    let event = |body| Event::new(1, Source::Ebpf, body);
    app.ingest(Message::Events(vec![
        map(HEAP, HEAP + 2 * MIB, "rw-p", 0, Some("[heap]")),
        map(STACK, STACK + 8 * MIB, "rw-p", 0, None),
        map(LIBC, LIBC + 2 * MIB, "r-xp", 22, Some("/usr/lib/libc.so.6")),
        event(Body::ThreadStart { tid: 4242, name: "demo".into() }),
        event(Body::ThreadStart { tid: 4243, name: "worker".into() }),
        event(Body::ThreadStack { tid: 4243, start: STACK, end: STACK + 8 * MIB, tls: 0 }),
    ]));
    app
}

/// A session that can show the RAM, and where the test draws it.
fn with_ram() -> (App, Arc<Board>) {
    let board = Arc::new(Board::default());
    (session().with_computer(board.clone()), board)
}

fn owner(kind: VmaKind) -> u8 {
    VmaKind::ALL.iter().position(|k| *k == kind).unwrap() as u8
}

/// Draws a computer with twice 64 MiB of RAM. The first half of it is free, but
/// for 300 pages of the program's heap from 4 MiB on. Files are in the second,
/// four pages of a thread's stack, and 2 MiB of each use that there is besides. Of
/// libc, ten pages are in RAM, at 160 MiB.
fn draw_ram(board: &Board) {
    let ram = Ram::new(&[(0, 64 * MIB), (128 * MIB, 192 * MIB)]);
    let now = Instant::now();
    let mut picture = Picture::new(ram.clone());
    for block in 0..picture.blocks() {
        let mut uses = [match block {
            0..32 => Use::Free,
            50 => Use::Kernel,
            51 => Use::Programs,
            52 => Use::Other,
            _ => Use::Files,
        }; BLOCK];
        if block == 40 {
            uses[7] = Use::Broken;
        }
        picture.read(block, &uses, now);
    }
    let mut pages = Pages::default();
    let heap = (0..300).map(|i| (HEAP + i * PAGE, 1024 + i, VmaKind::Heap, false));
    let stack = (0..4).map(|i| (STACK + 8 * MIB - (4 - i) * PAGE, 40_000 + i, VmaKind::Stack, false));
    let libc = (0..10).map(|i| (LIBC + i * PAGE, 40_960 + i, VmaKind::Code, true));
    for (addr, frame, kind, shared) in heap.chain(stack).chain(libc) {
        let index = ram.index_of(frame).unwrap();
        picture.find(index);
        picture.own(index, Use::Owned(owner(kind)));
        pages.push(Page { addr, index, shared });
    }
    picture.end_look(Arc::new(pages), now, false);
    board.begin(picture);
}

fn screen(app: &mut App, w: u16, h: u16) -> Buffer {
    let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
    term.draw(|f| ui::draw(f, app)).unwrap();
    term.backend().buffer().clone()
}

fn rows(buf: &Buffer) -> Vec<String> {
    let row = |y| (0..buf.area.width).map(|x| buf[(x, y)].symbol()).collect::<String>();
    (0..buf.area.height).map(row).collect()
}

fn text(app: &mut App, w: u16, h: u16) -> String {
    let text = rows(&screen(app, w, h)).join("\n");
    println!("{text}\n");
    text
}

fn press(app: &mut App, keys: &str) {
    for key in keys.chars() {
        app.handle_key(KeyEvent::from(match key {
            '\n' => KeyCode::Enter,
            '\x1b' => KeyCode::Esc,
            key => KeyCode::Char(key),
        }));
    }
}

/// Each session that cannot show the RAM says why, in a sentence that fits the
/// status line's rows.
#[test]
fn where_there_is_no_view_of_the_ram_a_sentence_says_why() {
    let mut served = session();
    served.served = true;
    let mut traced_only = session();
    traced_only.traced_only = true;
    let (mut past, _board) = with_ram();
    past.handle_key(KeyEvent::from(KeyCode::Char(' ')));
    for (mut app, why) in [
        (session(), "Start memlive with sudo"),
        (served, "run memlive there with sudo"),
        (traced_only, "ended before memlive could follow it"),
        (past, "Press $ to go back to the present"),
    ] {
        press(&mut app, "r");
        assert!(app.ram_view.is_none());
        let said = app.status().expect("nothing is said").to_string();
        assert!(said.contains(why), "{said}");
        let shown = text(&mut app, 80, 24).replace('\n', " ");
        let last = said.split(' ').next_back().unwrap();
        assert!(shown.contains(last), "{said} is cut");
    }
}

/// The reader reads only while the view is open, and what it is told to look at
/// is what the screen shows.
#[test]
fn the_ram_is_read_while_the_view_is_open() {
    let (mut app, board) = with_ram();
    screen(&mut app, 80, 24);
    assert_eq!(board.wanted(), None);
    press(&mut app, "r");
    let wanted = board.wanted().expect("nothing is asked for");
    assert_eq!(wanted.memory.len(), 3, "{:?}", wanted.memory);
    let waiting = text(&mut app, 80, 24);
    assert!(waiting.contains("memlive is about to read"), "{waiting}");
    draw_ram(&board);
    screen(&mut app, 80, 24);
    assert_eq!(board.wanted().unwrap().shown, (0, 192 * MIB / PAGE));
    press(&mut app, "++");
    let (first, end) = board.wanted().unwrap().shown;
    assert!(end - first < 64 * MIB / PAGE, "{first} {end}");
    press(&mut app, "\x1b");
    assert!(app.ram_view.is_none() && board.wanted().is_none());
    assert!(board.see(|_| ()).is_none(), "the picture's memory is given back");
    board.refuse("nobody asked".into());
    press(&mut app, "r");
    board.refuse("the kernel hides from memlive which addresses are RAM".into());
    let refused = text(&mut app, 80, 24);
    assert!(refused.contains("the kernel hides from memlive which addresses are RAM"), "{refused}");
}

#[test]
fn the_view_names_each_color_and_the_cursors_square() {
    let (mut app, board) = with_ram();
    screen(&mut app, 80, 24);
    // For the first row of the mappings, the heap.
    press(&mut app, "2r");
    draw_ram(&board);
    let shown = text(&mut app, 80, 24);
    for expected in [
        "RAM of this computer · 128 MiB · at most 1 s old · 512 KiB per cell",
        "● LIVE cell 512 KiB (fit)",
        "+4M",
        "64 MiB of addresses without RAM",
        "demo",
        "██ heap 1.2M",
        "██ stack 16K",
        "██ code 40K",
        "██ free 62.8M",
        "██ files 57.9M",
        "██ other programs 2M",
        "██ the kernel 2M",
        "×× broken 4K",
        "██ other 2M",
        // The cursor is where the heap begins.
        "0x400000",
        "512K the heap · 128 of the 300 pages of the mapping are here",
    ] {
        assert!(shown.contains(expected), "{expected:?} is missing in\n{shown}");
    }
    let shown = text(&mut app, 120, 40);
    for expected in [
        "cursor  0x400000",
        "cell    128 KiB of RAM at 0x400000",
        "demo: 128K",
        "in all of the RAM",
        "•  of the mapping",
        "32 of the 300 pages of the mapping are here",
    ] {
        assert!(shown.contains(expected), "{expected:?} is missing in\n{shown}");
    }
    // Broken RAM is named where it lies, little as it is.
    app.ram_view.as_mut().unwrap().go_to(144 * MIB / PAGE);
    let shown = text(&mut app, 80, 24);
    assert!(shown.contains(" 0x9000000 ×█ · 4K broken · 508K files"), "{shown}");
}

/// A process that has started another program since is called by that one's name.
#[test]
fn the_view_names_the_program_that_runs_now() {
    let (mut app, board) = with_ram();
    app.ingest(Message::Events(vec![
        Event::new(2, Source::Ebpf, Body::Exec { name: "next".into() }),
        map(HEAP, HEAP + 2 * MIB, "rw-p", 0, Some("[heap]")),
    ]));
    screen(&mut app, 80, 24);
    press(&mut app, "r");
    draw_ram(&board);
    let shown = text(&mut app, 80, 24);
    assert!(shown.contains("│ next ██ code 40K  ██ heap 1.2M"), "{shown}");
}

/// The square under the cursor of the map is looked for in the RAM, and a page
/// in the RAM on the map.
#[test]
fn enter_goes_from_a_page_in_ram_to_the_map() {
    let (mut app, board) = with_ram();
    screen(&mut app, 80, 24);
    app.jump_to(STACK + 8 * MIB - PAGE);
    press(&mut app, "r");
    draw_ram(&board);
    let shown = text(&mut app, 80, 24);
    assert!(shown.contains("the stack of thread 4243 (worker)"), "{shown}");
    // Down to the single page frames, on the page itself.
    for _ in 0..4 {
        press(&mut app, "\n");
        screen(&mut app, 80, 24);
    }
    let shown = text(&mut app, 80, 24);
    assert!(shown.contains("4 KiB per cell"), "{shown}");
    let page = STACK + 8 * MIB - 4 * PAGE;
    assert!(shown.contains(&format!("the page {page:#x} of demo")), "{shown}");
    press(&mut app, "\n");
    assert!(app.ram_view.is_none() && app.tab == Tab::Map);
    let cell = app.geometry().cell_base(page);
    assert_eq!(app.grid.cursor, Some(cell));
    assert!(app.status().unwrap().ends_with("in the RAM of the computer (Esc: back to the RAM)"), "{:?}", app.status());
    // Esc leads back to the page in the RAM, and then closes the view.
    press(&mut app, "\x1b");
    draw_ram(&board);
    let shown = text(&mut app, 80, 24);
    assert!(shown.contains("4 KiB per cell") && shown.contains(&format!("the page {page:#x} of demo")), "{shown}");
    // A moment of the past has no such view.
    press(&mut app, "\n \x1b");
    assert!(app.ram_view.is_none());
    assert!(app.status().unwrap().contains("Press $ to go back to the present"), "{:?}", app.status());
    press(&mut app, " ");
    // Where the program has nothing, the key says so.
    press(&mut app, "r");
    draw_ram(&board);
    screen(&mut app, 80, 24);
    for _ in 0..5 {
        press(&mut app, "+");
        screen(&mut app, 80, 24);
    }
    app.handle_key(KeyEvent::from(KeyCode::Home));
    screen(&mut app, 80, 24);
    press(&mut app, "\n");
    assert!(app.ram_view.is_some());
    assert!(app.status().unwrap().starts_with("there is no page of demo at this place"), "{:?}", app.status());
}

/// Broken RAM has a sign, and so have the pages of the map's cell.
#[test]
fn broken_ram_and_the_pages_looked_for_have_signs() {
    let (mut app, board) = with_ram();
    screen(&mut app, 80, 24);
    press(&mut app, "2r");
    draw_ram(&board);
    let buf = screen(&mut app, 80, 24);
    let view = app.ram_view.as_ref().unwrap();
    let signs = |sign: &str| {
        let at = (view.hits.y..view.hits.bottom).flat_map(|y| (view.hits.x..view.hits.right).map(move |x| (x, y)));
        at.filter(|&(x, y)| buf[(x, y)].symbol() == sign).collect::<Vec<_>>()
    };
    // Block 40 is the ninth of the second half: 144 MiB, in the square of 512 KiB.
    let broken = signs("×");
    assert_eq!(broken.len(), 1, "{broken:?}");
    let square = view.square_at(broken[0].0, broken[0].1).unwrap();
    assert_eq!(square * PAGE, 144 * MIB);
    // The heap has 300 pages from 4 MiB on, and the cursor is on the first square.
    let marked: Vec<u64> = signs("•").iter().map(|&(x, y)| view.square_at(x, y).unwrap() * PAGE).collect();
    assert_eq!(marked, [4 * MIB + 512 * 1024, 5 * MIB]);
}

/// The bar stands on the color of what the rest of the square is used for.
#[test]
fn a_bar_stands_on_the_color_of_the_rest() {
    let (mut app, board) = with_ram();
    screen(&mut app, 80, 24);
    press(&mut app, "r");
    draw_ram(&board);
    let buf = screen(&mut app, 80, 24);
    let hits = app.ram_view.as_ref().unwrap().hits;
    // 300 pages in squares of 128: the third has 44 of them, a third of it.
    let third = &buf[(hits.x + 2 * 10 + 1, hits.y)];
    assert_eq!((third.symbol(), third.bg), ("▂", Color::Rgb(48, 48, 54)));
    assert_eq!(third.fg, Color::Rgb(235, 130, 60));
    let free = &buf[(hits.x, hits.y)];
    assert_eq!((free.symbol(), free.fg), ("█", Color::Rgb(48, 48, 54)));
}

/// A small terminal has no room for every amount. The legend says how many are
/// missing, and `e` shows the inspector with all of them, as on the map.
#[test]
fn the_whole_legend_is_one_key_away() {
    let (mut app, board) = with_ram();
    screen(&mut app, 80, 24);
    press(&mut app, "2r");
    draw_ram(&board);
    let shown = text(&mut app, 60, 24);
    let missing = ["██ stack 16K", "██ code 40K"];
    assert!(missing.iter().all(|entry| !shown.contains(entry)) && shown.contains("+2 (e)"), "{shown}");
    assert!(shown.contains("×× broken 4K") && shown.contains("•  of the mapping 1.2M"), "these stay\n{shown}");
    press(&mut app, "e");
    let shown = text(&mut app, 60, 24);
    for expected in ["cursor  0x400000", "demo: 1M", "in all of the RAM", "██ stack", "██ code", "×× broken"]
    {
        assert!(shown.contains(expected), "{expected:?} is missing in\n{shown}");
    }
    assert!(!shown.contains("RAM of this computer") && !shown.contains("more colors"), "{shown}");
    app.handle_key(KeyEvent::from(KeyCode::Esc));
    assert!(text(&mut app, 60, 24).contains("RAM of this computer"));
    // A low terminal has the legend under the squares, and the inspector beside them.
    let shown = text(&mut app, 120, 30);
    assert!(shown.contains("demo ██ code 40K") && !shown.contains("in all of the RAM"), "{shown}");
    assert!(shown.contains("cursor  0x400000"), "{shown}");
    app.handle_key(KeyEvent::from(KeyCode::Esc));
    assert!(app.ram_view.is_none());
}

/// What is on the screen is read more often than the rest: the title says how old
/// that is, and the legend how old its amounts are.
#[test]
fn the_title_tells_the_age_of_what_is_shown() {
    let (mut app, board) = with_ram();
    screen(&mut app, 120, 40);
    press(&mut app, "2r");
    draw_ram(&board);
    let before = Instant::now() - Duration::from_secs(100);
    board.draw(|picture| picture.read(60, &[Use::Files; BLOCK], before)).unwrap();
    let shown = text(&mut app, 120, 40);
    assert!(shown.contains("at most 101 s old · 128 KiB") && shown.contains("in all of the RAM  "), "{shown}");
    press(&mut app, "+");
    let shown = text(&mut app, 120, 40);
    assert!(shown.contains("at most 1 s old · 32 KiB"), "{shown}");
    assert!(shown.contains("in all of the RAM, at most 101 s old"), "{shown}");
}

/// `*` and `_` resize the squares here as on the map, whose squares follow, and the
/// bar in one goes over all of its rows.
#[test]
fn the_squares_can_be_larger() {
    let (mut app, board) = with_ram();
    screen(&mut app, 160, 60);
    press(&mut app, "r");
    draw_ram(&board);
    screen(&mut app, 160, 60);
    let cell = app.ram_view.as_ref().unwrap().cell_bytes();
    press(&mut app, "**");
    app.handle_key(KeyEvent::from(KeyCode::Home));
    let buf = screen(&mut app, 160, 60);
    assert_eq!(app.status(), Some("the cells are now 4 times as wide and high as normal (*: larger, _: smaller)"));
    let view = app.ram_view.as_ref().unwrap();
    assert_eq!((view.size(), app.grid.size), (SquareSize::Fourfold, SquareSize::Fourfold));
    assert_eq!(view.cell_bytes(), cell, "a square stands for as much as before");
    assert!(!view.fits());
    // 300 pages from 4 MiB on, in squares of 32: the tenth of them has 12.
    assert_eq!(cell, 128 * 1024);
    let square = (4 * MIB + 9 * cell) / PAGE;
    let places = (view.hits.y..view.hits.bottom).flat_map(|y| (view.hits.x..view.hits.right).map(move |x| (x, y)));
    let (x, y) = places.into_iter().find(|&(x, y)| view.square_at(x, y) == Some(square)).expect("it is on the screen");
    let column: Vec<_> =
        (0..4).map(|row| &buf[(x + 4, y + row)]).map(|cell| (cell.symbol(), cell.fg, cell.bg)).collect();
    let (heap, free) = (Color::Rgb(235, 130, 60), Color::Rgb(48, 48, 54));
    let parts = [("▄", free, Color::Reset), ("█", free, Color::Reset), ("▂", heap, free), ("█", heap, free)];
    assert_eq!(column, parts, "12 of 32 pages are 10 of 28 eighths");
    assert_eq!(buf[(x + 7, y + 3)].symbol(), " ", "the gap between two squares");
    // As small as here, and no smaller.
    press(&mut app, "___");
    screen(&mut app, 160, 60);
    assert_eq!(app.status(), Some("the cells can't get any smaller here (*: larger)"));
    assert_eq!(app.grid.size, SquareSize::Normal);
}

/// A click moves the cursor, a double click zooms in as Enter does, and the wheel
/// zooms at the square under the pointer.
#[test]
fn the_mouse_works_as_on_the_map() {
    let (mut app, board) = with_ram();
    screen(&mut app, 80, 24);
    press(&mut app, "r");
    draw_ram(&board);
    screen(&mut app, 80, 24);
    let hits = app.ram_view.as_ref().unwrap().hits;
    let mouse = |kind, column, row| MouseEvent { kind, column, row, modifiers: KeyModifiers::NONE };
    let cell =
        |app: &App| (app.ram_view.as_ref().unwrap().cursor().0 * PAGE, app.ram_view.as_ref().unwrap().cell_bytes());
    let (x, y) = (hits.x + 6, hits.y + 1);
    assert!(app.handle_mouse(mouse(MouseEventKind::Down(MouseButton::Left), x, y)));
    assert_eq!(cell(&app), (16 * MIB + 3 * 512 * 1024, 512 * 1024));
    screen(&mut app, 80, 24);
    assert!(app.handle_mouse(mouse(MouseEventKind::Down(MouseButton::Left), x, y)));
    assert_eq!(cell(&app), (16 * MIB + 3 * 512 * 1024, 128 * 1024), "a double click");
    // Out again, at the same square, wherever it is drawn by now.
    for _ in 0..3 {
        screen(&mut app, 80, 24);
        app.handle_mouse(mouse(MouseEventKind::ScrollDown, x, y));
    }
    assert!(app.ram_view.as_ref().unwrap().fits());
    // With Shift it goes by a page. The list under the view takes none of it.
    press(&mut app, "2");
    let list = rows(&screen(&mut app, 80, 24));
    press(&mut app, "r");
    draw_ram(&board);
    screen(&mut app, 80, 24);
    for _ in 0..3 {
        press(&mut app, "+");
        screen(&mut app, 80, 24);
    }
    let first = |app: &App| app.ram_view.as_ref().unwrap().shown().0;
    let before = first(&app);
    let by_a_page = |kind| MouseEvent { modifiers: KeyModifiers::SHIFT, ..mouse(kind, x, y) };
    for _ in 0..2 {
        app.handle_mouse(by_a_page(MouseEventKind::ScrollDown));
    }
    screen(&mut app, 80, 24);
    assert!(first(&app) > before);
    press(&mut app, "r");
    assert_eq!(rows(&screen(&mut app, 80, 24))[3..23], list[3..23]);
}

/// The keys that show another tab close the view, and those without a use name
/// the ones there are.
#[test]
fn other_keys_leave_the_view_or_say_what_it_has() {
    let (mut app, board) = with_ram();
    screen(&mut app, 80, 24);
    press(&mut app, "r");
    draw_ram(&board);
    press(&mut app, "x");
    assert!(app.ram_view.is_some());
    assert!(app.status().unwrap().contains("r or Esc: close"), "{:?}", app.status());
    press(&mut app, "2");
    assert!(app.ram_view.is_none());
    assert_eq!(app.tab, Tab::Mappings);
    press(&mut app, "r");
    assert!(app.ram_view.is_some(), "from another tab");
    press(&mut app, "t");
    assert!(app.ram_view.is_none() && app.time_view.is_some());
}

/// A terminal can have any size, and a square too. What is cut is cut between two
/// words of the legend, not inside of an amount.
#[test]
fn the_view_fits_on_any_screen() {
    let (mut app, board) = with_ram();
    screen(&mut app, 80, 24);
    press(&mut app, "r");
    draw_ram(&board);
    for size in SquareSize::ALL {
        app.grid.size = size;
        for h in [1, 2, 3, 5, 8, 10, 12, 16, 24, 40, 70] {
            for w in [1, 2, 7, 12, 20, 40, 60, 80, 89, 90, 100, 130, 250] {
                screen(&mut app, w, h);
                let view = app.ram_view.as_ref().unwrap();
                let (first, end) = view.shown();
                let (cursor, _) = view.cursor();
                assert!((first..end).contains(&cursor), "the cursor is not on the screen at {w}×{h}");
            }
        }
        let shown = text(&mut app, 80, 40);
        assert!(shown.contains("██ heap 1.2M"), "{shown}");
        let drawn = app.ram_view.as_ref().unwrap().size();
        assert_eq!(drawn, size.clamp(SquareSize::Normal, SquareSize::Fourfold), "as large as there is room for");
    }
}
