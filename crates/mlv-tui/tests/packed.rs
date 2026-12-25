//! The map's other view (`U`): only the memory in RAM, put together by what it is
//! used for.

use std::cell::Cell;
use std::collections::BTreeSet;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use mlv_core::packed::Use;
use mlv_core::pages::{PageFlags, PageRun};
use mlv_core::vma::classify;
use mlv_core::{Body, Event, Message, Perms, Source, Vma};
use mlv_tui::squares::SquareSize;
use mlv_tui::{App, TargetSummary, ui};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};

const K: u64 = 1024;
const M: u64 = 1 << 20;
const S: u64 = 1_000_000_000;
const EXE: u64 = 0x5555_5555_4000;
const HEAP: u64 = 0x5555_5560_0000;
const ARENA: u64 = 0x7f00_0000_0000;
const LIB: u64 = 0x7f00_8000_0000;
const ANON: u64 = 0x7f00_9000_0000;
const STACK: u64 = 0x7ffc_0000_0000;

fn map(at: u64, start: u64, end: u64, perms: &str, name: &str) -> Event {
    let perms = Perms::parse(perms).unwrap();
    let inode = u64::from(name.starts_with('/'));
    let name: Option<Arc<str>> = (!name.is_empty()).then(|| name.into());
    let kind = classify(perms, inode, name.as_deref());
    Event::new(at, Source::ProcPoll, Body::map(Vma { start, end, perms, offset: 0, dev: (0, 0), inode, name, kind }))
}

fn unmap(at: u64, start: u64, end: u64) -> Event {
    Event::new(at, Source::Ebpf, Body::unmap(start, end - start))
}

/// A scan of `[start, end)` that found `in_ram` of it in RAM.
fn scan(at: u64, start: u64, end: u64, in_ram: &[(u64, u64)]) -> Event {
    let run = |&(start, end)| PageRun { start, end, flags: PageFlags(PageFlags::PRESENT) };
    Event::new(at, Source::PageScan, Body::PageRuns { start, end, runs: in_ram.iter().map(run).collect() })
}

/// A program of which a part is in RAM: of the heap 3 MiB in two pieces, of a
/// thread's heap 1 MiB, of the library two pieces, and of a large mapping 64 KiB
/// at its end.
fn events() -> Vec<Event> {
    let arena_end = ARENA + 2 * M;
    vec![
        map(S, EXE, EXE + 0x5000, "r-xp", "/usr/bin/demo"),
        map(S, HEAP, HEAP + 8 * M, "rw-p", "[heap]"),
        map(S, ARENA, arena_end, "rw-p", ""),
        map(S, arena_end, ARENA + 64 * M, "---p", ""),
        map(S, LIB, LIB + 2 * M, "r-xp", "/usr/lib/libdemo.so"),
        map(S, ANON, ANON + 256 * M, "rw-p", ""),
        map(S, STACK, STACK + 132 * K, "rw-p", "[stack]"),
        scan(S, EXE, EXE + 0x5000, &[(EXE, EXE + 0x5000)]),
        scan(S, HEAP, HEAP + 8 * M, &[(HEAP, HEAP + 2 * M), (HEAP + 6 * M, HEAP + 7 * M)]),
        scan(S, ARENA, arena_end, &[(ARENA, ARENA + M)]),
        scan(S, arena_end, ARENA + 64 * M, &[]),
        scan(S, LIB, LIB + 2 * M, &[(LIB, LIB + 200 * K), (LIB + M, LIB + M + 60 * K)]),
        scan(S, ANON, ANON + 256 * M, &[(ANON + 255 * M, ANON + 255 * M + 64 * K)]),
        scan(S, STACK, STACK + 132 * K, &[(STACK + 100 * K, STACK + 132 * K)]),
    ]
}

const IN_RAM: u64 = 20 * K + 3 * M + M + 260 * K + 64 * K + 32 * K;

/// The program at the moment that the clock says.
fn app() -> (App, Rc<Cell<u64>>) {
    let now = Rc::new(Cell::new(S));
    let clock = now.clone();
    let summary = TargetSummary { pid: 4242, name: "demo".into(), ..TargetSummary::default() };
    let mut app = App::new(summary).with_clock(move || clock.get());
    app.truecolor = true;
    app.ingest(Message::Events(events()));
    (app, now)
}

fn draw(app: &mut App, (w, h): (u16, u16)) -> Buffer {
    let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
    term.draw(|f| ui::draw(f, app)).unwrap();
    term.backend().buffer().clone()
}

/// Draws `app` until it shows what is expected. Only a slow computer needs more than one
/// frame: finding out what is in RAM may take a part of the time alone, so what was known
/// before is shown a moment longer.
fn draw_until(app: &mut App, size: (u16, u16), shown: impl Fn(&App) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    draw(app, size);
    while !shown(app) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
        draw(app, size);
    }
}

fn text(buf: &Buffer) -> String {
    let row = |y: u16| (0..buf.area.width).map(|x| buf[(x, y)].symbol()).collect::<String>() + "\n";
    (0..buf.area.height).map(row).collect()
}

fn press(app: &mut App, keys: &str) {
    keys.chars().for_each(|c| app.handle_key(KeyEvent::from(KeyCode::Char(c))));
}

/// All cells, as `(line, column, address)`.
fn cells(app: &App) -> Vec<(u64, u64, u64)> {
    let layout = app.layout();
    let columns = layout.geometry().columns;
    let places = (0..layout.total_lines()).flat_map(|line| (0..columns).map(move |column| (line, column)));
    places.filter_map(|(line, column)| Some((line, column, layout.cell(line, column)?))).collect()
}

const TERMINALS: [(u16, u16); 3] = [(80, 24), (120, 40), (200, 60)];

/// Every page in RAM is in one of the cells, and in no other, whatever a cell stands
/// for. All of them are on the screen, and fill at least half of its rows.
#[test]
fn the_cells_hold_what_is_in_ram() {
    for terminal in TERMINALS {
        let (mut app, _) = app();
        press(&mut app, "U");
        let buf = draw(&mut app, terminal);
        assert!(text(&buf).contains("only what is in RAM · 4.4M · "), "{}", text(&buf));
        let (lines, rows) = (app.layout().total_lines(), app.grid.term_rows);
        assert!(lines <= rows, "{terminal:?}: {lines} lines on {rows} rows");
        assert!(lines >= rows / 2 || app.grid.bytes_per_cell == 4 * K, "{terminal:?}: {lines} lines on {rows} rows");
        for zoom in ["", "+", "+", "+", "----", "-"] {
            press(&mut app, zoom);
            draw(&mut app, terminal);
            let addresses: BTreeSet<u64> = cells(&app).iter().map(|&(.., addr)| addr).collect();
            assert_eq!(addresses.len(), cells(&app).len(), "none is there twice");
            let bytes = app.grid.bytes_per_cell;
            let in_ram = |&addr: &u64| app.view().residency().resident_bytes(addr, addr + bytes);
            assert!(addresses.iter().all(|addr| in_ram(addr) > 0));
            assert_eq!(addresses.iter().map(in_ram).sum::<u64>(), IN_RAM, "{bytes} per cell");
        }
    }
}

/// Each group says what it is and how much of it is in RAM. What is mapped and not
/// shown is said above them, by the reason.
#[test]
fn the_groups_have_names_and_figures() {
    let (mut app, _) = app();
    let more = 0x7f10_0000_0000;
    let swapped = PageRun { start: more, end: more + 8 * K, flags: PageFlags(PageFlags::SWAPPED) };
    app.ingest(Message::Events(vec![
        map(S, more, more + 40 * K, "rw-p", ""),
        Event::new(S, Source::PageScan, Body::PageRuns { start: more, end: more + 24 * K, runs: vec![swapped] }),
    ]));
    press(&mut app, "U");
    let shown = text(&draw(&mut app, (80, 24)));
    let line = |name: &str| shown.lines().find(|line| line.starts_with(&format!("│{name} "))).unwrap_or_default();
    for (name, figure) in
        [("heap", "3M"), ("thread heap", "1M"), ("program+libs", "280K"), ("stacks", "32K"), ("other memory", "64K")]
    {
        assert!(line(name).trim_end_matches('│').ends_with(&format!(" {figure} ")), "{name}: {shown}");
    }
    assert!(shown.contains("│not shown: 325.8M not in RAM, 8K swapped out, 16K not scanned yet"), "{shown}");
    // Where a group began above the screen, its first line there says the same.
    app.jump_to(HEAP + 7 * M - 4 * K);
    press(&mut app, "=4K");
    app.handle_key(KeyEvent::from(KeyCode::Enter));
    let shown = text(&draw(&mut app, (80, 24)));
    let group = app.layout().packed().unwrap().group_of(app.grid.top_line).unwrap().clone();
    assert!(group.what == Use::Heap && group.first_line < app.grid.top_line, "{shown}");
    let first = shown.lines().nth(5).unwrap();
    assert!(first.starts_with("│heap ") && first.ends_with(" 3M │"), "{shown}");
}

/// The cursor keeps its address from one view to the other and back, and where
/// nothing is in RAM there, it is on the first memory of its cell that is.
#[test]
fn the_cursor_keeps_its_address() {
    let (mut app, _) = app();
    draw(&mut app, (120, 40));
    for (at, there) in [
        (HEAP + 64 * K, HEAP + 64 * K),
        (STACK, STACK + 100 * K),
        (LIB + M, LIB + M),
        (ANON + 255 * M, ANON + 255 * M),
        (EXE, EXE),
    ] {
        app.jump_to(at);
        draw(&mut app, (120, 40));
        let (cursor, bytes) = (app.grid.cursor, app.grid.bytes_per_cell);
        press(&mut app, "U");
        draw(&mut app, (120, 40));
        let here = app.grid.cursor.unwrap();
        assert_eq!(here, there - there % app.grid.bytes_per_cell, "{at:#x}");
        assert!(app.layout().line_of_addr(here).is_some(), "{at:#x} has a cell");
        press(&mut app, "U");
        draw(&mut app, (120, 40));
        assert_eq!((app.grid.cursor, app.grid.bytes_per_cell), (cursor, bytes), "{at:#x}: back");
    }
    // Moved meanwhile, it stays where it was moved to.
    app.jump_to(HEAP);
    press(&mut app, "U");
    draw(&mut app, (120, 40));
    press(&mut app, "ll");
    let moved = app.grid.cursor.unwrap();
    assert_eq!(moved, HEAP + 2 * app.grid.bytes_per_cell);
    press(&mut app, "U");
    draw(&mut app, (120, 40));
    assert_eq!(app.grid.cursor, Some(moved - moved % app.grid.bytes_per_cell));
}

/// The cursor is on a cell that is there, also when cells get smaller without a key
/// that zooms, and in a program whose first mapping is not in RAM.
#[test]
fn the_cursor_begins_and_stays_on_memory_in_ram() {
    let (mut app, _) = app();
    press(&mut app, "U");
    draw(&mut app, (80, 24));
    app.jump_to(EXE);
    draw(&mut app, (80, 24));
    assert_eq!((app.grid.bytes_per_cell, app.grid.cursor), (32 * K, Some(EXE - 16 * K)));
    press(&mut app, "D");
    draw(&mut app, (80, 24));
    assert!(app.grid.bytes_per_cell < 32 * K, "dense cells are smaller");
    assert_eq!(app.grid.cursor, Some(EXE), "the first cell of the old one would show nothing");

    let mut other = App::new(TargetSummary { pid: 4243, name: "other".into(), ..TargetSummary::default() });
    let mut its = events();
    its.extend([map(S, 64 * K, 128 * K, "rw-p", ""), scan(S, 64 * K, 128 * K, &[])]);
    other.ingest(Message::Events(its));
    other.adopt_look(&app);
    draw(&mut other, (80, 24));
    assert_eq!(other.grid.cursor, Some(EXE), "the first memory in RAM");
}

/// Memory that is not in RAM has no cell. The view says so where the cursor is sent
/// there, and the next key goes to the cell nearest to it.
#[test]
fn an_address_that_is_not_in_ram_has_no_cell() {
    let (mut app, _) = app();
    draw(&mut app, (80, 24));
    press(&mut app, "U");
    draw(&mut app, (80, 24));
    let hole = HEAP + 4 * M;
    app.jump_to(hole);
    app.clear_status();
    let shown = text(&draw(&mut app, (80, 24)));
    assert!(shown.contains("not in RAM, so this view has no cell for it (U: whole address space)"), "{shown}");
    assert_eq!(app.grid.cursor, Some(hole));
    press(&mut app, "l");
    assert_eq!(app.grid.cursor, Some(HEAP + 6 * M));
    press(&mut app, "h");
    assert_eq!(app.grid.cursor, Some(HEAP + 2 * M - app.grid.bytes_per_cell));
}

/// `[` and `]` go to the mappings that have cells here. `Z` fills the screen with one,
/// and keys that need the whole address space say so.
#[test]
fn the_keys_of_the_map_go_on_working() {
    let (mut app, _) = app();
    press(&mut app, "U");
    draw(&mut app, (120, 40));
    let mut places = Vec::new();
    app.jump_to(EXE);
    for _ in 0..5 {
        press(&mut app, "]");
        places.push(app.grid.cursor.unwrap());
    }
    let cell = |addr: u64| addr - addr % app.grid.bytes_per_cell;
    let stack = cell(STACK + 100 * K);
    assert_eq!(places, [HEAP, ARENA, LIB, cell(ANON + 255 * M), stack]);
    press(&mut app, "]");
    assert_eq!(
        (app.grid.cursor, app.status()),
        (Some(stack), Some("this is the last mapping with a cell in this view"))
    );
    press(&mut app, "[[");
    assert_eq!(app.grid.cursor, Some(LIB));

    // The library alone, in the largest cells that leave none of it out.
    press(&mut app, "Z");
    draw(&mut app, (120, 40));
    let lines = |app: &App| app.layout().packed().unwrap().lines_of(LIB, LIB + 2 * M).unwrap();
    let (first, last) = lines(&app);
    assert_eq!(app.grid.top_line, first);
    assert!(last - first < app.grid.term_rows && last - first >= app.grid.term_rows / 2, "{first}..{last}");
    press(&mut app, "=4K");
    app.handle_key(KeyEvent::from(KeyCode::Enter));
    assert_eq!(app.grid.bytes_per_cell, 4 * K);
    press(&mut app, "0");
    draw(&mut app, (120, 40));
    assert_eq!(app.status(), Some("all the memory in RAM now fits on the screen"));
    assert!(app.layout().total_lines() <= app.grid.term_rows);

    for key in ["u", "#"] {
        let before = cells(&app);
        press(&mut app, key);
        draw(&mut app, (120, 40));
        assert_eq!(app.status(), Some("this only makes sense for the whole address space (U: go back to it)"));
        assert_eq!(cells(&app), before);
    }
    app.clear_status();
    let screen = text(&draw(&mut app, (250, 70)));
    let hints = screen.lines().last().unwrap();
    assert!(hints.contains("U whole address space") && !hints.contains("hilbert"), "{hints}");
}

/// Keys can come faster than frames. Those right after `U` do what they do once the other
/// view is drawn.
#[test]
fn keys_that_come_with_it_find_the_other_view() {
    for terminal in TERMINALS {
        for key in ["Z", "+", "-", "*", "D", "]", "j", "v", "y"] {
            let [with_a_frame, at_once] = [true, false].map(|frame| {
                let (mut app, _) = app();
                draw(&mut app, terminal);
                app.jump_to(LIB);
                let mut places = Vec::new();
                for _ in ["there", "back"] {
                    press(&mut app, "U");
                    if frame {
                        draw(&mut app, terminal);
                    }
                    press(&mut app, key);
                    draw(&mut app, terminal);
                    places.push((app.grid.packed, app.grid.columns, app.grid.bytes_per_cell, app.grid.cursor));
                }
                places
            });
            assert_eq!(at_once, with_a_frame, "{key} at {terminal:?}");
        }
    }
}

/// Up and down, the cursor keeps to its column over lines that are shorter, and left
/// and right it goes through every cell.
#[test]
fn the_cursor_goes_from_line_to_line() {
    let (mut app, _) = app();
    press(&mut app, "U");
    draw(&mut app, (80, 24));
    let all = cells(&app);
    app.jump_to(all[0].2);
    for &(line, column, addr) in &all {
        assert_eq!(app.grid.cursor, Some(addr), "line {line}, column {column}");
        press(&mut app, "l");
    }
    let &(.., last) = all.last().unwrap();
    assert_eq!(app.grid.cursor, Some(last), "it stops at the last one");

    let &(_, column, start) = all.iter().filter(|cell| cell.0 == 0).max_by_key(|cell| cell.1).unwrap();
    app.jump_to(start);
    let place = |app: &App| *all.iter().find(|cell| Some(cell.2) == app.grid.cursor).unwrap();
    for line in 1..=all.last().unwrap().0 {
        press(&mut app, "j");
        let here = place(&app);
        let longest = all.iter().filter(|cell| cell.0 == line).map(|cell| cell.1).max().unwrap();
        assert_eq!((here.0, here.1), (line, column.min(longest)));
    }
    press(&mut app, "K");
    press(&mut app, "K");
    assert_eq!(app.grid.cursor, Some(start), "back in its column");
}

/// A click goes to the cell under it at every size of the squares, and all cells
/// are on the screen in dense mode too, where two lines share a row.
#[test]
fn a_click_goes_to_the_cell_under_it() {
    for size in SquareSize::ALL {
        let (mut app, _) = app();
        app.grid.size = size;
        press(&mut app, "U");
        draw(&mut app, (200, 60));
        assert_eq!(app.grid.squares(), size);
        let hits = app.grid_hits.clone().unwrap();
        let mut clicked = BTreeSet::new();
        // Down each column: two clicks beside each other are a double click.
        for x in (0..hits.geom.columns as u16 * hits.cell_w).step_by(hits.cell_w.into()) {
            for y in 0..hits.rows.len() as u16 {
                let (column, row) = (hits.x + x, hits.y + y);
                let Some(addr) = app.cell_at(column, row) else { continue };
                let kind = MouseEventKind::Down(MouseButton::Left);
                app.handle_mouse(MouseEvent { kind, column, row, modifiers: KeyModifiers::NONE });
                assert_eq!(app.grid.cursor, Some(addr), "{size:?}");
                clicked.insert(addr);
            }
        }
        let shown = app.grid.top_line..app.grid.top_line + app.grid.rows_visible;
        let there: BTreeSet<u64> = cells(&app).iter().filter(|c| shown.contains(&c.0)).map(|c| c.2).collect();
        // Of two dense lines on one row, a click takes the upper.
        let all = if size.is_dense() { clicked.is_subset(&there) } else { clicked == there };
        assert!(all && !clicked.is_empty(), "{size:?}: {clicked:x?}, but {there:x?}");
    }
}

/// A heap that grows gets rows at its end: all other cells keep their places, those
/// of the groups below it one row further down.
#[test]
fn rows_hold_still_while_a_heap_grows() {
    let (mut app, now) = app();
    press(&mut app, "U");
    draw(&mut app, (80, 24));
    let before = cells(&app);
    let heap = |cells: &[(u64, u64, u64)]| {
        cells.iter().copied().filter(|cell| (HEAP..HEAP + 8 * M).contains(&cell.2)).collect::<Vec<_>>()
    };
    now.set(2 * S);
    let in_ram = [(HEAP, HEAP + 2 * M), (HEAP + 6 * M, HEAP + 8 * M)];
    app.ingest(Message::Events(vec![scan(2 * S, HEAP, HEAP + 8 * M, &in_ram)]));
    draw_until(&mut app, (80, 24), |app| cells(app).len() > before.len());
    let after = cells(&app);
    assert_eq!(heap(&after)[..heap(&before).len()], heap(&before)[..], "the heap's");
    assert!(heap(&after).len() > heap(&before).len());
    let down = after.last().unwrap().0 - before.last().unwrap().0;
    let below = |cells: &[(u64, u64, u64)], down: u64| {
        let others = cells.iter().filter(|cell| !(HEAP..HEAP + 8 * M).contains(&cell.2));
        others.map(|&(line, column, addr)| (line - down, column, addr)).collect::<Vec<_>>()
    };
    assert_eq!(below(&after, down), below(&before, 0), "the others");
}

/// The size of a cell stays as it is while the program has more in RAM for a moment,
/// again and again, and changes once that stays.
#[test]
fn a_moment_changes_no_size() {
    let (mut app, now) = app();
    press(&mut app, "U");
    draw(&mut app, (80, 24));
    let bytes = app.grid.bytes_per_cell;
    // More than fits on the screen with cells of that size.
    let more = 0x7f10_0000_0000;
    let come = |at: u64| {
        vec![map(at, more, more + 64 * M, "rw-p", ""), scan(at, more, more + 64 * M, &[(more, more + 64 * M)])]
    };
    let mut is_shown = |tenths: u64, events: Vec<Event>, expected: &dyn Fn(u64, bool) -> bool| {
        now.set(tenths * S / 10);
        app.ingest(Message::Events(events));
        let fits = |app: &App| app.layout().total_lines() <= app.grid.term_rows;
        draw_until(&mut app, (80, 24), |app| expected(app.grid.bytes_per_cell, fits(app)));
        let (size, fits) = (app.grid.bytes_per_cell, fits(&app));
        assert!(expected(size, fits), "at {tenths} tenths of a second: {size} per cell, all on the screen: {fits}");
        size
    };
    is_shown(30, Vec::new(), &|size, fits| size == bytes && fits);
    for second in 4..12 {
        is_shown(10 * second, come(second * S), &|size, fits| size == bytes && !fits);
        let gone = vec![unmap(second * S + S / 2, more, more + 64 * M)];
        is_shown(10 * second + 5, gone, &|size, fits| size == bytes && fits);
    }
    is_shown(200, come(20 * S), &|size, fits| size == bytes && !fits);
    // It stays: everything is on the screen again.
    let larger = is_shown(210, Vec::new(), &|size, fits| size > bytes && fits);
    is_shown(220, vec![unmap(22 * S, more, more + 64 * M)], &|size, fits| size == larger && fits);
    // Smaller cells can wait.
    is_shown(310, Vec::new(), &|size, fits| size == larger && fits);
    is_shown(320, Vec::new(), &|size, fits| size == bytes && fits);
}

/// Before the first scan, nothing is known to be in RAM, and the view says that
/// instead of showing an empty program.
#[test]
fn nothing_read_yet_is_said() {
    let mut app = App::new(TargetSummary { pid: 4242, name: "demo".into(), ..TargetSummary::default() });
    app.ingest(Message::Events(vec![map(S, HEAP, HEAP + M, "rw-p", "[heap]")]));
    press(&mut app, "U");
    let shown = text(&draw(&mut app, (80, 24)));
    assert!(shown.contains("memlive has not found out yet what is in RAM (U: whole address space)"), "{shown}");
}
