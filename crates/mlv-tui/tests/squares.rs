//! The size of the map's squares on the screen: `*` makes them larger, `_`
//! smaller, and each goes on standing for as much memory.

use std::sync::Arc;

use mlv_core::layout::Line;
use mlv_core::pages::{PageFlags, PageRun};
use mlv_core::vma::classify;
use mlv_core::{Body, Event, Message, Perms, Source, Vma};
use mlv_tui::squares::SquareSize;
use mlv_tui::{App, TargetSummary, ui};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::{Buffer, Cell};
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::style::Color;

const EXE: u64 = 0x5555_5555_4000;
const HEAP: u64 = 0x5555_5560_0000;
const HEAP_END: u64 = HEAP + (4 << 20);
const LIB: u64 = 0x7f00_0000_0000;
const STACK: u64 = 0x7ffc_0000_0000;

fn map(start: u64, end: u64, perms: &str, name: &str) -> Event {
    let perms = Perms::parse(perms).unwrap();
    let inode = u64::from(name.starts_with('/'));
    let kind = classify(perms, inode, Some(name));
    let name: Option<Arc<str>> = Some(name.into());
    Event::new(1, Source::ProcPoll, Body::map(Vma { start, end, perms, offset: 0, dev: (0, 0), inode, name, kind }))
}

/// A program whose memory is all in RAM, with 24-bit color.
fn app() -> App {
    let mut app = App::new(TargetSummary { pid: 4242, name: "demo".into(), ..TargetSummary::default() });
    app.truecolor = true;
    let maps = [
        (EXE, EXE + 0x5000, "r-xp", "/usr/bin/demo"),
        (HEAP, HEAP_END, "rw-p", "[heap]"),
        (LIB, LIB + (2 << 20), "r-xp", "/usr/lib/libdemo.so"),
        (STACK, STACK + 0x21000, "rw-p", "[stack]"),
    ];
    let mut events: Vec<Event> = maps.iter().map(|&(start, end, perms, name)| map(start, end, perms, name)).collect();
    events.extend(maps.map(|(start, end, ..)| {
        let runs = vec![PageRun { start, end, flags: PageFlags(PageFlags::PRESENT) }];
        Event::new(2, Source::PageScan, Body::PageRuns { start, end, runs })
    }));
    app.ingest(Message::Events(events));
    app
}

fn draw(app: &mut App, (w, h): (u16, u16)) -> Buffer {
    let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
    term.draw(|f| ui::draw(f, app)).unwrap();
    term.backend().buffer().clone()
}

fn press(app: &mut App, keys: &str) {
    keys.chars().for_each(|c| app.handle_key(KeyEvent::from(KeyCode::Char(c))));
}

/// The columns and rows whose background is the cursor's red, or in two
/// characters its brackets.
fn cursor_on(buf: &Buffer) -> Option<(u16, u16, u16, u16)> {
    let red = Color::Rgb(255, 30, 30);
    let at = |i: usize| buf.pos_of(i);
    let on = |(_, c): &(usize, &Cell)| c.bg == red || (c.fg == red && matches!(c.symbol(), "▀" | "▄"));
    let places: Vec<(u16, u16)> = buf.content.iter().enumerate().filter(on).map(|(i, _)| at(i)).collect();
    let (xs, ys) = (places.iter().map(|p| p.0), places.iter().map(|p| p.1));
    Some((xs.clone().min()?, ys.clone().min()?, xs.max()?, ys.max()?))
}

/// The address a line of the map begins with, as its gutter shows it.
fn addresses(buf: &Buffer) -> Vec<u64> {
    let row = |y: u16| (0..buf.area.width).map(|x| buf[(x, y)].symbol()).collect::<String>();
    let first = |y: u16| row(y).trim_start_matches('│').split(' ').next().map(str::to_string);
    (4..buf.area.height).filter_map(first).filter_map(|a| u64::from_str_radix(&a, 16).ok()).collect()
}

/// Each size shows a quarter as many cells as the one before, each for as much
/// memory, and the cursor stays on its cell and in view. `_` leads back to the
/// first view.
#[test]
fn larger_squares_stand_for_as_much_memory() {
    let mut app = app();
    let first = draw(&mut app, (120, 40));
    assert!(app.grid.fit && app.grid.squares() == SquareSize::Normal);
    app.jump_to(HEAP + (1 << 20));
    let before = draw(&mut app, (120, 40));
    let (bytes, cursor) = (app.grid.bytes_per_cell, app.grid.cursor);
    let cells = |app: &App| app.grid_hits.as_ref().unwrap().geom.columns;
    let normal = cells(&app);
    for (i, (size, columns, rows)) in [(SquareSize::Double, 4, 2), (SquareSize::Fourfold, 8, 4)].into_iter().enumerate()
    {
        press(&mut app, "*");
        let buf = draw(&mut app, (120, 40));
        assert_eq!(app.grid.squares(), size);
        assert_eq!((app.grid.bytes_per_cell, app.grid.cursor), (bytes, cursor), "{size:?}");
        assert_eq!(cells(&app), normal >> (i + 1), "{size:?}");
        let (x0, y0, x1, y1) = cursor_on(&buf).expect("the cursor is in view");
        assert_eq!((x1 - x0 + 1, y1 - y0 + 1), (columns, rows), "{size:?}: the frame takes the whole square");
        assert!(!text(&buf).contains("(fit)"), "a part of the whole is on the screen: {}", text(&buf));
    }
    press(&mut app, "__");
    let after = draw(&mut app, (120, 40));
    assert_eq!(map_of(&after), map_of(&before));
    assert!(text(&after).contains("(fit)"), "{}", text(&after));
    // Zoomed by hand meanwhile, it stays as it is.
    press(&mut app, "*+_");
    assert!(!app.grid.fit && app.grid.squares() == SquareSize::Normal);
    press(&mut app, "0");
    app.jump_to(EXE);
    assert_eq!(map_of(&draw(&mut app, (120, 40))), map_of(&first));
}

/// memlive started with larger cells shows what `*` would: cells for as much memory
/// as normal ones, and the first rows of them. `0` goes back to that overview.
#[test]
fn an_overview_in_larger_cells_is_the_same_overview() {
    let overview = |size, terminal| {
        let mut app = app();
        app.grid.size = size;
        draw(&mut app, terminal);
        (app.grid.bytes_per_cell, app)
    };
    for terminal in [(80, 24), (120, 40)] {
        let (bytes, _) = overview(SquareSize::Normal, terminal);
        for size in [SquareSize::Double, SquareSize::Fourfold] {
            let (larger, mut app) = overview(size, terminal);
            assert_eq!((app.grid.squares(), larger), (size, bytes), "{terminal:?}");
            assert!(cursor_on(&draw(&mut app, terminal)).is_some());
            press(&mut app, "+0");
            draw(&mut app, terminal);
            assert_eq!(app.grid.bytes_per_cell, bytes, "{size:?} at {terminal:?}");
            let says = "with cells of the normal size (_), the whole address space now fits on the screen";
            assert_eq!(app.status(), Some(says));
        }
    }
}

fn text(buf: &Buffer) -> String {
    let row = |y: u16| (0..buf.area.width).map(move |x| buf[(x, y)].symbol()).collect::<String>() + "\n";
    (0..buf.area.height).map(row).collect()
}

/// The map of a screen 120 columns wide: without the lines around it, which tell
/// the time and what a key did.
fn map_of(buf: &Buffer) -> Vec<Cell> {
    (3..33).flat_map(|y| (0..79).map(move |x| (x, y))).map(|at| buf[at].clone()).collect()
}

/// The cursor's square stays as high on the screen as it was where the rows above
/// it allow, and in view everywhere.
#[test]
fn the_cursor_keeps_its_place_on_the_screen() {
    let mut app = app();
    press(&mut app, "=");
    "16K\n".chars().for_each(|c| {
        app.handle_key(KeyEvent::from(if c == '\n' { KeyCode::Enter } else { KeyCode::Char(c) }));
    });
    for offset in (0..4 << 20).step_by(200 << 10) {
        app.jump_to(HEAP + offset);
        let top = |app: &mut App| cursor_on(&draw(app, (120, 40))).expect("the cursor is in view").1;
        let was = top(&mut app);
        press(&mut app, "*");
        let now = top(&mut app);
        assert!(was.abs_diff(now) <= 1, "{offset:#x}: from row {was} to {now}");
        press(&mut app, "*");
        top(&mut app);
        press(&mut app, "__");
        assert!(top(&mut app).abs_diff(was) <= 3, "{offset:#x}");
    }
}

/// Every character of a large square, its gap too, is the square's to the mouse.
#[test]
fn a_click_anywhere_on_a_large_square_goes_to_its_cell() {
    let mut app = app();
    app.jump_to(HEAP + (1 << 20));
    draw(&mut app, (120, 40));
    press(&mut app, "**");
    draw(&mut app, (120, 40));
    let hits = app.grid_hits.clone().unwrap();
    let is_heap = |l: &Option<Line>| matches!(l, Some(Line::Row { base, .. }) if (HEAP..HEAP_END).contains(base));
    let y0 = hits.rows.iter().position(is_heap).unwrap() as u16;
    let Some(Line::Row { base, .. }) = hits.rows[y0 as usize] else { unreachable!() };
    for (x, y) in (0..3 * 8).flat_map(|x| (0..4).map(move |y| (x, y))) {
        let kind = MouseEventKind::Down(MouseButton::Left);
        app.handle_mouse(MouseEvent { kind, column: hits.x + x, row: hits.y + y0 + y, modifiers: KeyModifiers::NONE });
        let cell = base + u64::from(x / 8) * hits.geom.bytes_per_cell;
        assert_eq!(app.grid.cursor, Some(cell), "at column {x}, row {y}");
    }
}

/// Scrolled to its end, the map shows its last rows and stays there as the cursor
/// goes up among them. Fewer rows fit than the screen has lines.
#[test]
fn large_squares_scroll_to_the_last_row_and_hold_still() {
    let mut app = app();
    app.jump_to(HEAP);
    draw(&mut app, (100, 30));
    press(&mut app, "=");
    for c in "4K".chars() {
        app.handle_key(KeyEvent::from(KeyCode::Char(c)));
    }
    app.handle_key(KeyEvent::from(KeyCode::Enter));
    for _ in 0..2 {
        press(&mut app, "*");
        app.handle_key(KeyEvent::from(KeyCode::End));
        let end = addresses(&draw(&mut app, (100, 30)));
        assert!(end.last().is_some_and(|&a| a >= STACK), "{end:x?}");
        app.handle_key(KeyEvent::from(KeyCode::Up));
        assert_eq!(addresses(&draw(&mut app, (100, 30))), end, "one row up, and nothing scrolled");
        // Page by page to the first row again, with the cursor always in view.
        for _ in 0..2000 {
            app.handle_key(KeyEvent::from(KeyCode::PageUp));
            assert!(cursor_on(&draw(&mut app, (100, 30))).is_some());
            if app.grid.top_line == 0 {
                break;
            }
        }
        assert_eq!(app.grid.top_line, 0);
    }
}

/// Where a size has no room, the key says so and changes nothing, and squares
/// that were larger before the terminal shrank are drawn as large as they fit.
#[test]
fn squares_are_no_larger_than_there_is_room_for() {
    let mut app = app();
    draw(&mut app, (80, 24));
    press(&mut app, "**");
    draw(&mut app, (80, 24));
    assert_eq!(app.grid.squares(), SquareSize::Fourfold);
    let before = (app.grid.bytes_per_cell, app.grid.cursor, app.grid.size);
    press(&mut app, "*");
    assert_eq!(app.status(), Some("this terminal is too small for larger cells: 2 rows of 8 must fit (_: smaller)"));
    assert_eq!((app.grid.bytes_per_cell, app.grid.cursor, app.grid.size), before);
    let shown = |app: &mut App, size| {
        draw(app, size);
        app.grid.squares()
    };
    assert_eq!(shown(&mut app, (60, 18)), SquareSize::Double);
    assert_eq!(shown(&mut app, (30, 12)), SquareSize::Normal);
    assert_eq!(shown(&mut app, (80, 24)), SquareSize::Fourfold, "they come back with the room");
    // From the size that is seen, and not from the one there was no room for.
    shown(&mut app, (60, 18));
    press(&mut app, "_");
    assert_eq!(app.grid.squares(), SquareSize::Normal);
}

/// `D` goes to the dense squares and back to the size from before, and fits the
/// overview again as it always did. `_` gets there too, with the same cells.
#[test]
fn dense_mode_returns_to_the_size_from_before() {
    let mut app = app();
    draw(&mut app, (120, 40));
    press(&mut app, "*");
    draw(&mut app, (120, 40));
    let bytes = app.grid.bytes_per_cell;
    press(&mut app, "D");
    draw(&mut app, (120, 40));
    assert_eq!(app.grid.squares(), SquareSize::Dense);
    press(&mut app, "D");
    draw(&mut app, (120, 40));
    assert_eq!((app.grid.squares(), app.grid.bytes_per_cell), (SquareSize::Double, bytes));
    press(&mut app, "__");
    draw(&mut app, (120, 40));
    assert_eq!((app.grid.squares(), app.grid.bytes_per_cell), (SquareSize::Dense, bytes));
    press(&mut app, "_");
    assert_eq!(app.status(), Some("the cells can't get any smaller (*: larger)"));
}

/// The program that a process starts is shown with squares as large, and so is
/// one that the user switches to.
#[test]
fn another_process_has_squares_as_large() {
    let mut app = app();
    draw(&mut app, (120, 40));
    press(&mut app, "*");
    draw(&mut app, (120, 40));
    let mut other = self::app();
    draw(&mut other, (120, 40));
    let bytes = other.grid.bytes_per_cell;
    other.adopt_look(&app);
    draw(&mut other, (120, 40));
    assert_eq!((other.grid.squares(), other.grid.bytes_per_cell), (SquareSize::Double, bytes));
    press(&mut other, "_");
    draw(&mut other, (120, 40));
    assert_eq!((other.grid.squares(), other.grid.bytes_per_cell), (SquareSize::Normal, bytes));
}
