//! Tests of the interface's state: the map's cursor, zoom, jumps and
//! search, what it tells the residency scanner, the hex view, pausing,
//! heap walks, and what is refused once the program has ended.

use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use mlv_core::focus::Focus;
use mlv_core::leaks::KnownHeap;
use mlv_core::leaks::moment::HeapAsker;
use mlv_core::memory::MemoryReader;
use mlv_core::pages::PageFlags;
use mlv_core::pointers::{PointerScanner, Pointers, Reachability};
use mlv_core::symbols::{MappedFile, SymbolFinder};
use mlv_core::vma::classify;
use mlv_core::walk::{DOES_NOT_FIT, WalkBound};
use mlv_core::{Body, Event, Message, Perms, Source, Vma};
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use super::grid::{zoomed_in, zoomed_out};
use super::*;
use crate::squares::SquareSize;
use mlv_core::layout::MAX_BYTES_PER_CELL;

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

/// Once the program has ended, its pid may name another process: a walk
/// (`W`, or `A` for the whole heap), a copy of contents, a pointer scan or
/// a read of its memory is refused with a message, rather than asked of the
/// collectors that stop and read the program by its pid. They were asked,
/// and a walk asked for 2 s after the end stopped the threads of the
/// process given the pid.
#[test]
fn what_stops_or_reads_the_program_is_refused_once_it_has_ended() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Scans(Arc<AtomicUsize>);
    impl PointerScanner for Scans {
        fn who_points(&self, _: u64, _: u64, _: usize) -> Result<Pointers, String> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(Pointers::default())
        }
        fn reachability(&self, _: &KnownHeap, _: Option<&HeapAsker>) -> Result<Reachability, String> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(Reachability::default())
        }
    }
    struct Reads(Arc<AtomicUsize>);
    impl MemoryReader for Reads {
        fn read(&self, _: u64, buf: &mut [u8]) -> Result<usize, String> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(buf.len())
        }
    }
    let (scans, reads) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (walk_tx, walks) = std::sync::mpsc::sync_channel(1);
    let (copy_tx, copies) = std::sync::mpsc::sync_channel(4);
    let mut app = app_with(&[(0x10000, 0x30000, "")])
        .with_heap_walker(walk_tx, true)
        .with_capturer(copy_tx)
        .with_pointer_scanner(Arc::new(Scans(scans.clone())))
        .with_memory(Box::new(Reads(reads.clone())));
    fixed_grid(&mut app);
    app.apply_live(Event::new(5, Source::ProcPoll, Body::Exit(mlv_core::ExitInfo::default())));
    for k in ['W', 'A', 'X', 'p', 'R', 'x'] {
        app.status = None;
        app.handle_key(key(KeyCode::Char(k)));
        let status = app.status.as_ref().map(|s| s.0.clone()).unwrap_or_default();
        assert!(status.contains("the program has ended"), "{k}: {status}");
    }
    assert!(walks.try_recv().is_err(), "a walk was asked for");
    assert!(copies.try_recv().is_err(), "a copy was asked for");
    assert!(app.findings.is_none(), "a pointer scan was started");
    assert!(app.hex.is_none(), "the hex view opened on the program's memory");
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(scans.load(Ordering::Relaxed), 0, "the program was scanned for pointers");
    assert_eq!(reads.load(Ordering::Relaxed), 0, "the program's memory was read");
}

fn app_with(ranges: &[(u64, u64, &str)]) -> App {
    let ranges: Vec<(u64, u64, &str, &str)> = ranges.iter().map(|&(s, e, name)| (s, e, "rw-p", name)).collect();
    app_with_mappings(&ranges)
}

/// An app that shows mappings `(start, end, permissions, name)`.
fn app_with_mappings(mappings: &[(u64, u64, &str, &str)]) -> App {
    let mut app = App::new(TargetSummary::default());
    for &(start, end, perms, name) in mappings {
        let perms = Perms::parse(perms).unwrap();
        let name: Option<std::sync::Arc<str>> = (!name.is_empty()).then(|| name.into());
        let vma = Vma {
            start,
            end,
            perms,
            offset: 0,
            dev: (0, 0),
            inode: 0,
            kind: classify(perms, 0, name.as_deref()),
            name,
        };
        app.apply_live(Event::new(0, Source::ProcPoll, Body::map(vma)));
    }
    app
}

/// 16 cells of 4 KiB per row (64 KiB rows), 10 visible rows.
fn fixed_grid(app: &mut App) {
    app.grid.fit = false;
    app.grid.bytes_per_cell = 4096;
    app.prepare_grid(16, 10);
}

#[test]
fn cursor_starts_on_the_first_mapping_and_wraps_rows() {
    let mut app = app_with(&[(0x10000, 0x30000, "")]);
    fixed_grid(&mut app);
    assert_eq!(app.grid.cursor, Some(0x10000));
    app.handle_key(key(KeyCode::Left)); // already at the first cell
    assert_eq!(app.grid.cursor, Some(0x10000));
    for _ in 0..16 {
        app.handle_key(key(KeyCode::Right));
    }
    assert_eq!(app.grid.cursor, Some(0x20000), "wrapped to the next row");
    app.handle_key(key(KeyCode::Up));
    assert_eq!(app.grid.cursor, Some(0x10000));
}

#[test]
fn vertical_moves_jump_over_folded_gaps() {
    let mut app = app_with(&[(0x10000, 0x20000, ""), (0x7f00_0000_0000, 0x7f00_0001_0000, "")]);
    fixed_grid(&mut app);
    app.handle_key(key(KeyCode::Right));
    app.handle_key(key(KeyCode::Down));
    assert_eq!(app.grid.cursor, Some(0x7f00_0000_1000), "same column, next row past the gap");
}

/// A glibc arena: two rows and a bit the program uses, then the rest of its
/// 64 MiB without access, then a mapping of the program's again.
const ARENA: u64 = 0x7f00_0000_0000;
const AFTER: u64 = ARENA + (64 << 20);
const WITH_A_RESERVATION: [(u64, u64, &str, &str); 3] =
    [(ARENA, ARENA + 0x21000, "rw-p", ""), (ARENA + 0x21000, AFTER, "---p", ""), (AFTER, AFTER + 0x20000, "rw-p", "")];

/// A reservation takes one line, which the keys that move the cursor step
/// over, from row to row and from the last cell of one to the first of the
/// next.
#[test]
fn the_cursor_steps_over_memory_without_access() {
    let mut app = app_with_mappings(&WITH_A_RESERVATION);
    fixed_grid(&mut app);
    assert_eq!(app.layout().total_lines(), 6, "three rows, the fold and two rows");
    let go = |app: &mut App, code| {
        app.handle_key(key(code));
        app.grid.cursor.unwrap()
    };
    app.jump_to(ARENA + 0x20000 + 0x1000);
    assert_eq!(go(&mut app, KeyCode::Down), AFTER + 0x1000, "the same column past the fold");
    assert_eq!(go(&mut app, KeyCode::Up), ARENA + 0x21000, "and back, onto the row the reservation shares");
    assert_eq!(go(&mut app, KeyCode::End), AFTER + 0x10000);
    assert_eq!(go(&mut app, KeyCode::Home), ARENA);
    app.jump_to(AFTER);
    assert_eq!(go(&mut app, KeyCode::Left), ARENA + 0x2f000, "the last cell before the fold");
    assert_eq!(go(&mut app, KeyCode::Right), AFTER, "the first cell after it");
    assert_eq!(app.cursor_fold(), None, "the keys never stop on it");
}

/// A jump into memory that is folded away puts the cursor on the fold's
/// line, which stays on screen; from there the keys go on to the rows beside
/// it. `Z` has nothing to fit there and says so, and `u` draws the memory
/// at its size, the cursor on the cell jumped to.
#[test]
fn a_jump_into_memory_without_access_shows_its_fold() {
    let mut app = app_with_mappings(&WITH_A_RESERVATION);
    fixed_grid(&mut app);
    app.prepare_grid(16, 2);
    let inside = ARENA + (32 << 20);
    let jump = |app: &mut App| {
        app.jump_to(inside);
        assert_eq!(app.cursor_fold(), Some((ARENA + 0x30000, AFTER, mlv_core::layout::Fold::Reserved)));
        let layout = app.prepare_grid(16, 2);
        let shown = app.grid.top_line..app.grid.top_line + 2;
        assert!(shown.contains(&layout.line_showing(inside).unwrap()), "the fold is off the screen");
    };
    for (code, to) in [
        (KeyCode::Down, AFTER),
        (KeyCode::Up, ARENA + 0x20000),
        (KeyCode::Right, AFTER),
        (KeyCode::Left, ARENA + 0x2f000),
    ] {
        jump(&mut app);
        app.handle_key(key(code));
        assert_eq!(app.grid.cursor, Some(to), "{code:?}");
    }
    jump(&mut app);
    let (top, size) = (app.grid.top_line, app.grid.bytes_per_cell);
    app.handle_key(key(KeyCode::Char('Z')));
    assert!(
        app.status().unwrap().contains("folds this memory into one line. Press u to unfold it"),
        "{:?}",
        app.status()
    );
    assert_eq!((app.grid.top_line, app.grid.bytes_per_cell), (top, size), "nothing moved");
    app.handle_key(key(KeyCode::Char('u')));
    let layout = app.prepare_grid(16, 10);
    assert_eq!((app.cursor_fold(), app.grid.cursor), (None, Some(inside)));
    assert!(layout.line_of_addr(inside).is_some(), "drawn at its size");
    app.handle_key(key(KeyCode::Char('Z')));
    assert_ne!(app.grid.bytes_per_cell, size, "Z fits the reservation then");
}

/// Memory that folds may be the first or the last there is, or all of it:
/// Home and End go to the first and last rows, and where there is no row the
/// cursor stays on the fold it starts on.
#[test]
fn folds_at_the_ends_of_memory_leave_the_first_and_last_rows_reachable() {
    let rings = "/memfd:memlive-agent-rings (deleted)";
    let (reserved, used) = ((0x10000, 0x110000, "---p", ""), (0x110000, 0x130000, "rw-p", ""));
    let mut app = app_with_mappings(&[reserved, used, (0x130000, 0x930000, "rw-s", rings)]);
    fixed_grid(&mut app);
    assert_eq!(app.layout().total_lines(), 4);
    assert_eq!(app.grid.cursor, Some(0x10000), "the cursor starts on the first mapping, a fold");
    for (code, to) in [(KeyCode::Home, 0x110000), (KeyCode::End, 0x120000), (KeyCode::Down, 0x120000)] {
        app.handle_key(key(code));
        assert_eq!(app.grid.cursor, Some(to), "{code:?}");
    }
    let mut app = app_with_mappings(&[reserved]);
    fixed_grid(&mut app);
    for code in [KeyCode::Down, KeyCode::Right, KeyCode::End, KeyCode::Home, KeyCode::Left, KeyCode::Up] {
        app.handle_key(key(code));
        assert_eq!(app.grid.cursor, Some(0x10000), "{code:?}");
        app.prepare_grid(16, 10);
    }
}

#[test]
fn zoom_keeps_the_cursor_and_backspace_restores() {
    let mut app = app_with(&[(0x10000, 0x110000, "")]);
    app.grid.fit = false;
    app.grid.bytes_per_cell = 64 * 1024;
    app.prepare_grid(16, 10);
    app.jump_to(0x50000);
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.grid.bytes_per_cell, 16 * 1024);
    assert_eq!(app.grid.cursor, Some(0x50000));
    assert!(!app.grid.fit);
    app.handle_key(key(KeyCode::Backspace));
    assert_eq!(app.grid.bytes_per_cell, 64 * 1024);
}

/// Four presses of `+` go from a page to malloc's 16-byte granule, where
/// `+` stops and says how to go finer.
#[test]
fn plus_goes_from_a_page_to_16_bytes_in_four_presses() {
    let mut app = app_with(&[(0x10000, 0x110000, "")]);
    fixed_grid(&mut app);
    app.jump_to(0x10040);
    let mut sizes = vec![app.grid.bytes_per_cell];
    for _ in 0..5 {
        app.handle_key(key(KeyCode::Char('+')));
        sizes.push(app.grid.bytes_per_cell);
    }
    assert_eq!(sizes, [4096, 1024, 256, 64, 16, 16]);
    assert!(app.status().unwrap().contains("For smaller cells, down to 1 byte, press ="), "{:?}", app.status());
    assert_eq!(app.grid.cursor, Some(0x10040), "zoomed in around the address gone to");
}

/// `+` and `-` stop at a huge page, a page and 16 bytes on their way,
/// wherever they start.
#[test]
fn zoom_steps_stop_at_a_huge_page_a_page_and_16_bytes() {
    let mut b = 64 << 20;
    let mut sizes = vec![b];
    while b > 16 {
        b = zoomed_in(b);
        sizes.push(b);
    }
    let k = 1024;
    assert_eq!(sizes, [64 << 20, 16 << 20, 4 << 20, 2 << 20, 512 * k, 128 * k, 32 * k, 8 * k, 4 * k, k, 256, 64, 16]);
    let mut b = 8;
    let mut sizes = vec![b];
    while b < 8 << 20 {
        b = zoomed_out(b);
        sizes.push(b);
    }
    assert_eq!(sizes, [8, 16, 64, 256, k, 4 * k, 16 * k, 64 * k, 256 * k, 1 << 20, 2 << 20, 8 << 20]);
    assert_eq!(zoomed_in(2), 1, "a byte a cell at the finest");
    assert_eq!(zoomed_out(MAX_BYTES_PER_CELL / 2), MAX_BYTES_PER_CELL, "and 64 GiB at the coarsest");
}

/// The overview keeps a page a cell or more, while `Z` and `=` go below it.
#[test]
fn only_the_overview_keeps_a_page_a_cell() {
    let mut app = app_with(&[(0x10000, 0x11000, "")]);
    app.prepare_grid(16, 10);
    assert!(app.grid.fit);
    assert_eq!(app.grid.bytes_per_cell, 4096, "one page fits at a byte a cell, but the overview stops at a page");
    app.handle_key(key(KeyCode::Char('Z')));
    // 4 KiB on 10 rows of 16 cells: 32 B a cell is the finest that fits.
    assert_eq!(app.grid.bytes_per_cell, 32);
    for c in "=1".chars() {
        app.handle_key(key(KeyCode::Char(c)));
    }
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.grid.bytes_per_cell, 1);
    for c in "=64G".chars() {
        app.handle_key(key(KeyCode::Char(c)));
    }
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.grid.bytes_per_cell, MAX_BYTES_PER_CELL);
}

#[test]
fn bracket_keys_visit_mappings_in_order() {
    let mut app = app_with(&[(0x10000, 0x11000, ""), (0x40000, 0x41000, ""), (0x90000, 0x91000, "")]);
    fixed_grid(&mut app);
    app.handle_key(key(KeyCode::Char(']')));
    assert_eq!(app.grid.cursor, Some(0x40000));
    app.handle_key(key(KeyCode::Char(']')));
    assert_eq!(app.grid.cursor, Some(0x90000));
    app.handle_key(key(KeyCode::Char('[')));
    assert_eq!(app.grid.cursor, Some(0x40000));
}

#[test]
fn goto_accepts_addresses_and_names() {
    let mut app =
        app_with(&[(0x10000, 0x11000, "/usr/bin/x"), (0x7f00_0000_0000, 0x7f00_0000_1000, "/usr/lib/libc.so.6")]);
    fixed_grid(&mut app);
    for c in "g7f0000000000".chars() {
        app.handle_key(key(KeyCode::Char(c)));
    }
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.grid.cursor, Some(0x7f00_0000_0000));
    for c in "gx".chars() {
        app.handle_key(key(KeyCode::Char(c)));
    }
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.grid.cursor, Some(0x10000), "name search wraps around");
}

/// Two functions named `grow`, two named `visit`, of which the better match is
/// at the higher address, and one whose name only contains `mal`, in the
/// program's executable.
struct FakeSymbols;

impl SymbolFinder for FakeSymbols {
    fn find(&self, name: &str, files: &[MappedFile]) -> mlv_core::symbols::SymbolSearch {
        use mlv_core::symbols::{FoundSymbol, SymbolKind, SymbolSearch};
        assert_eq!(files.len(), 1, "the executable, not the anonymous mapping");
        let at = |addr, name: &str| FoundSymbol {
            name: name.into(),
            addr,
            size: 16,
            kind: SymbolKind::Function,
            path: files[0].path.clone(),
        };
        match name {
            "grow" => SymbolSearch {
                found: vec![at(0x12000, "Cache::grow()"), at(0x18000, "Pool::grow()")],
                exact: true,
                ..SymbolSearch::default()
            },
            "visit" => SymbolSearch {
                found: vec![at(0x18000, "visit(int)"), at(0x12000, "Tree::visit()")],
                exact: true,
                ..SymbolSearch::default()
            },
            "mal" => SymbolSearch { found: vec![at(0x14000, "malloc")], ..SymbolSearch::default() },
            _ => SymbolSearch::default(),
        }
    }
}

#[test]
fn goto_finds_functions_by_name_and_n_goes_through_them() {
    let mut app = app_with(&[(0x10000, 0x20000, "/usr/bin/x"), (0x7f00_0000_0000, 0x7f00_0001_0000, "")]);
    // The executable is a file: an inode of its own.
    let mut exe = app.view().vma_at(0x10000).unwrap().clone();
    exe.inode = 42;
    app.apply_live(Event::new(1, Source::ProcPoll, Body::map(exe)));
    app = app.with_symbols(Arc::new(FakeSymbols));
    fixed_grid(&mut app);
    let type_in = |app: &mut App, text: &str| {
        for c in text.chars() {
            app.handle_key(key(KeyCode::Char(c)));
        }
        app.handle_key(key(KeyCode::Enter));
    };
    type_in(&mut app, "ggrow");
    assert_eq!(app.grid.cursor, Some(0x12000));
    assert!(app.status().unwrap().contains("function Cache::grow() (x, 16 B)"), "{:?}", app.status());
    app.handle_key(key(KeyCode::Char('n')));
    assert_eq!(app.grid.cursor, Some(0x18000), "n goes to the next one");
    type_in(&mut app, "ggrow");
    assert_eq!(app.grid.cursor, Some(0x12000), "the best match, not the one at the cursor");
    // The best match, though the other one is the next after the cursor. The
    // matches are gone through in their own order.
    type_in(&mut app, "g10000");
    type_in(&mut app, "gvisit");
    assert_eq!(app.grid.cursor, Some(0x18000));
    assert!(app.status().unwrap().starts_with("match 1 of 2 for visit: 0x18000"), "{:?}", app.status());
    for (key_pressed, shown) in [('n', 0x12000), ('n', 0x18000), ('N', 0x12000), ('N', 0x18000)] {
        app.handle_key(key(KeyCode::Char(key_pressed)));
        assert_eq!(app.grid.cursor, Some(shown), "{key_pressed}");
    }
    type_in(&mut app, "gmal");
    assert_eq!(app.grid.cursor, Some(0x14000));
    assert!(app.status().unwrap().contains("these names contain it"), "{:?}", app.status());
    type_in(&mut app, "gnothing");
    assert!(app.status().unwrap().contains("no mapping, function or variable"), "{:?}", app.status());
}

/// `g` goes to the mapping whose name fits best. A directory is the worst fit: all
/// that lies in it has its name, and a function is likelier meant.
#[test]
fn goto_prefers_a_mapping_s_own_name_to_that_of_its_directory() {
    let (program, heap, kit) = (0x10000, 0x40000, 0x7f00_0000_0000);
    let mut app = app_with(&[
        (program, 0x20000, "/src/visitor/shop"),
        (heap, 0x50000, "[heap]"),
        (kit, kit + 0x10000, "/src/visitor/libshopkit.so"),
        (kit + 0x20000, kit + 0x30000, "/src/visitor/libheap.so"),
    ]);
    let mut exe = app.view().vma_at(program).unwrap().clone();
    exe.inode = 42;
    app.apply_live(Event::new(1, Source::ProcPoll, Body::map(exe)));
    app = app.with_symbols(Arc::new(FakeSymbols));
    fixed_grid(&mut app);
    let mut goes_to = |text: &str| {
        for c in "g".chars().chain(text.chars()) {
            app.handle_key(key(KeyCode::Char(c)));
        }
        app.handle_key(key(KeyCode::Enter));
        app.grid.cursor.unwrap()
    };
    assert_eq!(goes_to("heap"), heap);
    assert_eq!(goes_to("heap"), heap, "not the library after it");
    assert_eq!(goes_to("shop"), program, "from the heap, below which it is mapped");
    assert_eq!(goes_to("lib"), kit);
    assert_eq!(goes_to("lib"), kit + 0x20000, "the next that fits as well");
    assert_eq!(goes_to("visit"), 0x18000, "the function");
    assert_eq!(goes_to("visitor"), kit, "no function has this name");
}

/// Until it is moved, the cursor stands on the first mapping, so that the
/// inspector has something to describe. A larger terminal has smaller cells: the
/// one at the start of the larger cell may hold nothing.
#[test]
fn the_cursor_stays_on_the_first_mapping_until_it_is_moved() {
    let start = 0x5555_5555_4000;
    let mut app = app_with(&[(start, start + (1 << 30), "")]);
    let holds_the_first = |app: &App| {
        let cell = app.grid.cursor.unwrap();
        (cell..cell + app.grid.bytes_per_cell).contains(&start)
    };
    let fit = |app: &mut App, columns: u64, rows: u64| {
        app.prepare_grid(columns, rows);
        app.grid.bytes_per_cell
    };
    let (large, small) = (fit(&mut app, 16, 4), fit(&mut app, 128, 40));
    assert!(large > small && start % large > small, "{large:#x} {small:#x}");
    assert!(holds_the_first(&app), "{:#x?}", app.grid.cursor);
    // A mapping that comes to lie before it is the first from then on.
    let before = Vma { start: start - (4 << 20), end: start - (3 << 20), ..app.view().vma_at(start).unwrap().clone() };
    app.apply_live(Event::new(1, Source::ProcPoll, Body::map(before.clone())));
    fit(&mut app, 128, 40);
    assert!((before.start..before.end).contains(&(app.grid.cursor.unwrap() + small - 1)), "{:#x?}", app.grid.cursor);
    // Moved, it keeps its place.
    app.handle_key(key(KeyCode::Right));
    let moved = app.grid.cursor;
    app.apply_live(Event::new(2, Source::ProcPoll, Body::unmap(before.start, before.len())));
    fit(&mut app, 128, 40);
    assert_eq!(app.grid.cursor, moved);
}

#[test]
fn zooming_in_after_goto_closes_in_on_the_address() {
    let mut app = app_with(&[(0x100000, 0x200000, "")]);
    fixed_grid(&mut app);
    app.grid.bytes_per_cell = 256 * 1024;
    for c in "g1234f0".chars() {
        app.handle_key(key(KeyCode::Char(c)));
    }
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.grid.cursor, Some(0x100000), "the cell holding the address");
    app.handle_key(key(KeyCode::Char('+')));
    assert_eq!(app.grid.cursor, Some(0x120000), "64 KiB cells: the one holding it, not the first");
    app.handle_key(key(KeyCode::Char('+')));
    assert_eq!(app.grid.cursor, Some(0x120000), "16 KiB cells: 0x1234f0 is in the first");
    app.handle_key(key(KeyCode::Char('+')));
    assert_eq!(app.grid.cursor, Some(0x123000));
    // Moved away, the cursor zooms around itself again.
    app.handle_key(key(KeyCode::Right));
    app.handle_key(key(KeyCode::Char('+')));
    assert_eq!(app.grid.cursor, Some(0x124000));
}

/// A cell of 128 KiB whose mapping starts 96 KiB in: zooming in puts the
/// cursor on the mapping's first cell of 32 KiB, not on the empty one at
/// the cell's start, and says so. Backspace lands there too. `z` goes
/// through the other ways: the first mapped byte, which is the same here,
/// and the cell's start, as zooming in did before.
#[test]
fn zooming_in_lands_on_the_first_data_of_the_cell() {
    let heap = 0x62cd_8939_8000;
    let mut app = app_with(&[(heap, heap + 0x40000, "")]);
    app.grid.fit = false;
    app.grid.bytes_per_cell = 128 * 1024;
    app.prepare_grid(16, 10);
    let cell = 0x62cd_8938_0000;
    app.grid.cursor = Some(cell);
    app.handle_key(key(KeyCode::Char('+')));
    assert_eq!((app.grid.bytes_per_cell, app.grid.cursor), (32 * 1024, Some(heap)));
    assert_eq!(
        app.status(),
        Some(
            "the cursor moved to the first mapped memory in the cell, 96 KiB further on, at 0x62cd89398000 (z: change this)"
        )
    );
    app.handle_key(key(KeyCode::Char('-')));
    assert_eq!(app.grid.cursor, Some(cell));
    app.handle_key(key(KeyCode::Backspace));
    assert_eq!((app.grid.bytes_per_cell, app.grid.cursor), (32 * 1024, Some(heap)), "Backspace lands alike");
    let zoom_from_the_cell = |app: &mut App| {
        app.handle_key(key(KeyCode::Char('-')));
        app.clear_status();
        app.handle_key(key(KeyCode::Char('+')));
        app.grid.cursor
    };
    app.handle_key(key(KeyCode::Char('z')));
    assert_eq!(app.grid.landing, Landing::Mapped);
    assert_eq!(
        app.status(),
        Some("when you zoom in, the cursor goes to the first mapped byte in the cell (z: change this)")
    );
    assert_eq!(zoom_from_the_cell(&mut app), Some(heap));
    app.handle_key(key(KeyCode::Char('z')));
    assert_eq!(app.grid.landing, Landing::Address);
    assert_eq!(zoom_from_the_cell(&mut app), Some(cell), "at the cell's start, whatever it holds");
    assert_eq!(app.status(), None, "nothing to say where the cursor kept its address");
    app.handle_key(key(KeyCode::Char('z')));
    assert_eq!(app.grid.landing, Landing::Data, "z goes round");
    assert_eq!(zoom_from_the_cell(&mut app), Some(heap));
}

/// Memory without access holds no data: zooming in on the first data goes
/// past a guard page to the memory after it, while the first mapped byte
/// is the guard's. A cell holding nothing but a reservation lands on it,
/// rather than on the unmapped memory before it.
#[test]
fn the_first_data_is_past_memory_without_access() {
    let mut app = app_with(&[(0x108000, 0x120000, "")]);
    for (start, end) in [(0x104000, 0x108000), (0x134000, 0x140000)] {
        let perms = Perms::parse("---p").unwrap();
        let kind = classify(perms, 0, None);
        let vma = Vma { start, end, perms, offset: 0, dev: (0, 0), inode: 0, kind, name: None };
        app.apply_live(Event::new(0, Source::ProcPoll, Body::map(vma)));
    }
    app.grid.fit = false;
    app.grid.bytes_per_cell = 64 * 1024;
    app.prepare_grid(16, 10);
    let zoom_at = |app: &mut App, cell: u64| {
        app.grid.bytes_per_cell = 64 * 1024;
        app.grid.cursor = Some(cell);
        app.handle_key(key(KeyCode::Char('+')));
        app.grid.cursor
    };
    assert_eq!(zoom_at(&mut app, 0x100000), Some(0x108000), "past the guard");
    assert_eq!(zoom_at(&mut app, 0x130000), Some(0x134000), "on the reservation");
    app.grid.landing = Landing::Mapped;
    assert_eq!(zoom_at(&mut app, 0x100000), Some(0x104000), "the first mapped byte is the guard's");
}

/// In the allocator's memory, mapped from its start, the first data is
/// the first live block: zooming in goes past the free memory before it.
/// In solo mode it is the first block the solo keeps. The first mapped
/// byte is the cell's start.
#[test]
fn in_the_heap_zooming_in_lands_on_the_first_live_block() {
    use crate::heapview::Solo;
    let mut app = app_with(&[(0x400000, 0x480000, "[heap]")]);
    let agent = |body| Event::new(1, Source::Agent, body);
    app.apply_live(agent(Body::HeapTraced { from_start: true }));
    for (id, name) in [(1, "Small::make()"), (2, "Big::make()")] {
        app.apply_live(agent(Body::StackNames { id, names: vec![name.into()] }));
    }
    for (addr, size, stack) in [(0x428010, 64, 1), (0x438010, 4000, 2)] {
        app.apply_live(agent(Body::Alloc { addr, size, stack }));
    }
    app.grid.fit = false;
    app.grid.bytes_per_cell = 128 * 1024;
    app.prepare_grid(16, 10);
    let zoom_at = |app: &mut App| {
        app.grid.bytes_per_cell = 128 * 1024;
        app.grid.cursor = Some(0x420000);
        app.handle_key(key(KeyCode::Char('+')));
        app.grid.cursor
    };
    assert_eq!(zoom_at(&mut app), Some(0x428000), "past 32 KiB of free memory");
    assert!(
        app.status().unwrap().starts_with("the cursor moved to the first live block in the cell, 32.0 KiB further on")
    );
    app.color_mode = ColorMode::Site;
    app.solo = Some(Solo::Site("Big::make()".into()));
    assert_eq!(zoom_at(&mut app), Some(0x438000), "the soloed site's block");
    assert!(
        app.status()
            .unwrap()
            .starts_with("the cursor moved to the first soloed block in the cell, 96.0 KiB further on")
    );
    app.grid.landing = Landing::Mapped;
    assert_eq!(zoom_at(&mut app), Some(0x420000), "the heap is mapped from the cell's start");
}

#[test]
fn z_fits_the_first_mapping_of_a_cell_that_starts_before_it() {
    let mut app = app_with(&[(0x101000, 0x102000, "/usr/bin/x")]);
    fixed_grid(&mut app);
    app.grid.bytes_per_cell = 64 * 1024;
    app.jump_to(0x101000);
    assert_eq!(app.grid.cursor, Some(0x100000), "the cell starts before the mapping");
    app.handle_key(key(KeyCode::Char('Z')));
    assert_eq!(app.grid.cursor, Some(0x101000), "the mapping fits the screen");
    assert!(app.grid.bytes_per_cell < 64 * 1024);
}

/// Ctrl+W and Ctrl+U take back what was typed into a prompt, and Ctrl+C closes
/// it. It quits only without one.
#[test]
fn a_prompt_takes_the_keys_that_edit_a_line() {
    let mut app = app_with(&[(0x10000, 0x30000, "")]);
    fixed_grid(&mut app);
    let ctrl = |c: char| KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL);
    let typed = |app: &App| app.prompt.as_ref().map(|p| p.input.clone());
    "/name two".chars().for_each(|c| app.handle_key(key(KeyCode::Char(c))));
    app.handle_key(ctrl('w'));
    assert_eq!(typed(&app).as_deref(), Some("name "));
    app.handle_key(ctrl('u'));
    assert_eq!(typed(&app).as_deref(), Some(""));
    app.handle_key(ctrl('c'));
    assert_eq!((typed(&app), app.quit), (None, false));
    app.handle_key(ctrl('c'));
    assert!(app.quit);
}

#[test]
fn granularity_prompt_requires_a_power_of_two() {
    let mut app = app_with(&[(0x10000, 0x110000, "")]);
    fixed_grid(&mut app);
    for c in "=16K".chars() {
        app.handle_key(key(KeyCode::Char(c)));
    }
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.grid.bytes_per_cell, 16 * 1024);
    for c in "=12K".chars() {
        app.handle_key(key(KeyCode::Char(c)));
    }
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.grid.bytes_per_cell, 16 * 1024);
    assert!(app.status().unwrap().contains("power of two"));
}

#[test]
fn hilbert_cursor_moves_spatially_and_round_trips() {
    let mut app = app_with(&[(0x0, 0x100000, "")]);
    app.grid.hilbert = true;
    fixed_grid(&mut app);
    // 16 columns, 8x8 tiles: two tiles per band. The first cell is the
    // top-left corner; one step down stays in the first column.
    assert_eq!(app.grid.cursor, Some(0));
    app.handle_key(key(KeyCode::Down));
    let geom = app.geometry();
    assert_eq!(geom.position(app.grid.cursor.unwrap()), (0, 1));
    // Walk across the band and back.
    for _ in 0..15 {
        app.handle_key(key(KeyCode::Right));
    }
    assert_eq!(geom.position(app.grid.cursor.unwrap()), (15, 1));
    for _ in 0..15 {
        app.handle_key(key(KeyCode::Left));
    }
    assert_eq!(geom.position(app.grid.cursor.unwrap()), (0, 1));
}

#[test]
fn dense_mode_pairs_rows_but_not_gaps() {
    let mut app = app_with(&[(0x10000, 0x30000, ""), (0x7f00_0000_0000, 0x7f00_0003_0000, "")]);
    app.grid.size = SquareSize::Dense;
    let layout = {
        fixed_grid(&mut app);
        app.layout()
    };
    // Lines: row, row, gap, row, row, row.
    let rows = screen_rows(&layout, 0, 10, SquareSize::Dense);
    let row = |y, first, second| ScreenRow { first, second, y, rows: 1 };
    assert_eq!(rows[0], row(0, 0, Some(1)));
    assert_eq!(rows[1], row(1, 2, None), "the gap stands alone");
    assert_eq!(rows[2], row(2, 3, Some(4)));
    assert_eq!(rows[3], row(3, 5, None));
}

/// The overview's granularity and the layout are kept from one frame to the
/// next, and made again once what they come from changes: the mappings, the
/// space on screen, the arrangement or the scale. After each change they
/// are what a session that never kept them finds.
#[test]
fn the_kept_layout_follows_each_change_it_depends_on() {
    // What a new session with the same mappings and display settings finds.
    fn fresh(app: &App, columns: u64, rows: u64) -> (u64, u64) {
        let mut other = App::new(TargetSummary::default());
        for v in app.live().vmas() {
            other.apply_live(Event::new(0, Source::ProcPoll, Body::map(v.clone())));
        }
        let g = &app.grid;
        (other.grid.size, other.grid.hilbert, other.grid.true_scale) = (g.size, g.hilbert, g.true_scale);
        let layout = other.prepare_grid(columns, rows);
        (other.grid.bytes_per_cell, layout.total_lines())
    }
    fn map(app: &mut App, start: u64, end: u64) {
        let perms = Perms::parse("rw-p").unwrap();
        let vma =
            Vma { start, end, perms, offset: 0, dev: (0, 0), inode: 0, kind: classify(perms, 0, None), name: None };
        app.apply_live(Event::new(1, Source::ProcPoll, Body::map(vma)));
    }
    let mut app = app_with(&[(0x10000, 0x30000, ""), (0x7f00_0000_0000, 0x7f00_0003_0000, "")]);
    let check = |app: &mut App, columns: u64, rows: u64, what: &str| {
        // No size is held for what might be there for a moment only.
        app.fit_anew();
        let layout = app.prepare_grid(columns, rows);
        assert_eq!((app.grid.bytes_per_cell, layout.total_lines()), fresh(app, columns, rows), "after {what}");
    };
    check(&mut app, 16, 10, "the first frame");
    let kept = app.layout();
    assert!(Rc::ptr_eq(&kept, &app.prepare_grid(16, 10)), "nothing changed, yet the layout was built again");
    map(&mut app, 0x5555_0000_0000, 0x5555_0100_0000);
    check(&mut app, 16, 10, "a new mapping");
    map(&mut app, 0x10000, 0x90000);
    check(&mut app, 16, 10, "a mapping that grew");
    app.apply_live(Event::new(2, Source::ProcPoll, Body::unmap(0x5555_0000_0000, 0x100_0000)));
    check(&mut app, 16, 10, "an unmapped one");
    let rows = app.layout().total_lines();
    let none = Perms::parse("---p").unwrap();
    app.apply_live(Event::new(
        3,
        Source::ProcPoll,
        Body::Protect { start: 0x10000, len: 0x80000, perms: none, stack: mlv_core::heap::NO_STACK },
    ));
    check(&mut app, 16, 10, "a mapping whose access was taken away");
    assert!(app.layout().total_lines() < rows, "it folds");
    check(&mut app, 16, 3, "fewer rows");
    check(&mut app, 64, 3, "more columns");
    app.grid.size = SquareSize::Dense;
    check(&mut app, 64, 3, "dense mode");
    app.grid.hilbert = true;
    check(&mut app, 64, 3, "the Hilbert layout");
    app.grid.true_scale = true;
    check(&mut app, 64, 3, "true scale");
    assert!(!Rc::ptr_eq(&kept, &app.layout()), "the first layout outlived the changes");
}

/// The overview of a program that maps more memory at times: of more mappings than
/// there are rows, far apart.
struct Moments {
    app: App,
    now: Rc<std::cell::Cell<u64>>,
}

impl Moments {
    fn new() -> Moments {
        let now = Rc::new(std::cell::Cell::new(0));
        let clock = now.clone();
        Moments { app: app_with(&[(0x10000, 0x30000, "")]).with_clock(move || clock.get()), now }
    }

    /// The size of a cell at this many tenths of a second, once the program maps more or
    /// unmaps it, if it does.
    fn size_at(&mut self, tenths: u64, mapped: Option<bool>) -> u64 {
        let at = tenths * 100_000_000;
        self.now.set(at);
        let event = |(start, end)| {
            let perms = Perms::parse("rw-p").unwrap();
            let kind = classify(perms, 0, None);
            let vma = Vma { start, end, perms, offset: 0, dev: (0, 0), inode: 0, kind, name: None };
            let body = if mapped == Some(true) { Body::map(vma) } else { Body::unmap(start, end - start) };
            Event::new(at, Source::ProcPoll, body)
        };
        let extra = (1..=12).map(|i: u64| (i << 32, (i << 32) + 0x10000));
        self.app.ingest(Message::Events(extra.filter(|_| mapped.is_some()).map(event).collect()));
        self.app.prepare_grid(16, 10);
        self.app.grid.bytes_per_cell
    }
}

/// The overview keeps its size of cell while the program maps memory for a moment,
/// again and again. The cells get larger once such memory was there for a second, and
/// smaller ten seconds after it is gone.
#[test]
fn memory_mapped_for_a_moment_leaves_the_fitted_size() {
    let mut program = Moments::new();
    let mut size_at = |tenths, mapped| program.size_at(tenths, mapped);
    assert_eq!([size_at(0, Some(false)), size_at(20, None)], [4096; 2]);
    for second in 3..9 {
        assert_eq!(size_at(10 * second, Some(true)), 4096, "mapped at {second} s");
        assert_eq!(size_at(10 * second + 5, Some(false)), 4096, "unmapped half a second later");
    }
    assert_eq!([size_at(100, Some(true)), size_at(109, None)], [4096; 2]);
    let larger = size_at(110, None);
    assert!(larger > 4096, "it stays, and everything is on the screen");
    assert_eq!([size_at(120, Some(false)), size_at(219, None)], [larger; 2]);
    assert_eq!(size_at(220, None), 4096);
}

/// The same from the program's beginning on: everything is on the screen in its first
/// second, and soon after that the size is the one for what stays. A program that this
/// one executes begins in the same way.
#[test]
fn an_overview_settles_though_a_program_begins_with_moments() {
    let mut program = Moments::new();
    for start in [0, 300] {
        if start > 0 {
            program.now.set(start * 100_000_000);
            let exec = Event::new(start * 100_000_000, Source::Ebpf, Body::Exec { name: "next".into() });
            program.app.ingest(Message::Events(vec![exec]));
        }
        let steps = (0..200).map(|i| (start + i, [Some(false), None, None, Some(true), None][i as usize % 5]));
        let sizes: Vec<u64> = steps.map(|(tenths, mapped)| program.size_at(tenths, mapped)).collect();
        assert_eq!(sizes[..3], [4096; 3], "from {start} on");
        assert!(sizes[3..10].iter().all(|&size| size > 4096), "from {start} on: {sizes:?}");
        assert_eq!(sizes[25..], [4096; 175], "from {start} on");
    }
}

/// The samples collectors send every second or two whatever happens (what
/// tracing costs, smaps) leave what is drawn at once as it was: the next
/// frame shows them. Any other event, and a message, change it; and the
/// present's count of events tells the loop that something came.
#[test]
fn periodic_samples_wait_for_the_next_frame() {
    let mut app = app_with(&[(0x10000, 0x30000, "")]);
    let (shown, live) = (app.shown_key(), app.live_generation());
    let cost = Body::TracerCost { calls: 10, sampled: 1, sampled_ns: 300, blocked_ns: 0 };
    app.ingest(Message::Events(vec![
        Event::new(5, Source::Agent, cost),
        Event::new(6, Source::ProcPoll, Body::Usage(Vec::new())),
    ]));
    assert_eq!(app.shown_key(), shown, "a periodic sample asked for a frame at once");
    assert_ne!(app.live_generation(), live, "the present's events did not count the sample");
    let rss = mlv_core::Counters { rss: 1 << 20, ..Default::default() };
    app.ingest(Message::Events(vec![Event::new(7, Source::ProcPoll, Body::Counters(Box::new(rss)))]));
    assert_ne!(app.shown_key(), shown, "new counters wait for the next frame");
    let shown = app.shown_key();
    app.set_status("something to say");
    assert_ne!(app.shown_key(), shown, "a message waits for the next frame");
    let shown = app.shown_key();
    app.end_stream();
    assert_ne!(app.shown_key(), shown, "the stream's end waits for the next frame");
}

/// While playing, the loop comes back every frame's time for the next
/// step, and paused it has no reason to.
#[test]
fn playback_asks_the_loop_back_each_frame() {
    let mut app = app_with(&[(0x10000, 0x30000, "")]);
    let now = Instant::now();
    assert_eq!(app.tick_at(now), None, "an idle session asked the loop back");
    app.mode = Mode::History { playing: true, speed: 1.0 };
    assert_eq!(app.tick_at(now), Some(now + BUSY_POLL));
    app.mode = Mode::History { playing: false, speed: 1.0 };
    assert_eq!(app.tick_at(now), None);
}

/// Paused, what the present gives changes nothing drawn at once: the
/// frame within a second shows the timeline it grows.
#[test]
fn paused_the_present_waits_for_the_next_frame() {
    let mut app = app_with(&[(0x10000, 0x30000, "")]);
    app.handle_key(key(KeyCode::Char(' ')));
    let (shown, live) = (app.shown_key(), app.live_generation());
    let rss = mlv_core::Counters { rss: 1 << 20, ..Default::default() };
    app.ingest(Message::Events(vec![Event::new(7, Source::ProcPoll, Body::Counters(Box::new(rss)))]));
    assert_eq!(app.shown_key(), shown, "the paused view changed");
    assert_ne!(app.live_generation(), live, "the present's change went unnoticed");
}

/// The calls a second in the header are measured again a second after the
/// last measure while there are any, so that a program that stops calling
/// is seen to; once none came in a second, no frame is asked for.
#[test]
fn the_rate_of_calls_asks_for_the_frame_that_measures_it_again() {
    let mut app = app_with(&[(0x10000, 0x30000, "")]);
    app.update_rates();
    assert_eq!(app.chrome_at(), None, "no call, nothing to measure");
    let traced = |ts, body| Event { ts_ns: ts, tid: 1, src: Source::Agent, body };
    app.apply_live(traced(1, Body::HeapTraced { from_start: true }));
    app.apply_live(traced(2, Body::Alloc { addr: 0x10010, size: 64, stack: 0 }));
    app.update_rates();
    let at = app.chrome_at().expect("a call asks for the next measure");
    assert!(at <= Instant::now() + Duration::from_secs(1));
    // A second later: a call a second, and the next measure asked for.
    let a_second_on = |app: &mut App| {
        app.forget_chrome();
        let (_, before) = app.rate_sample.unwrap();
        app.rate_sample = Some((Instant::now() - Duration::from_secs(1), before));
        app.update_rates();
    };
    a_second_on(&mut app);
    assert!(app.heap_rate > 0.0);
    assert!(app.chrome_at().is_some(), "a rate of calls did not ask for the next measure");
    // Another second without calls: the rate is nothing, and stays so.
    a_second_on(&mut app);
    assert_eq!(app.heap_rate, 0.0);
    assert_eq!(app.chrome_at(), None, "a rate of nothing asked for frames");
}

/// A wrong free settles a second after it, which the status line then
/// says: the loop is asked back for it, though no event may come.
#[test]
fn a_wrong_free_asks_the_loop_back_when_it_settles() {
    let now = Rc::new(std::cell::Cell::new(5_000_000_000u64));
    let clock = now.clone();
    let mut app = app_with(&[(0x10000, 0x30000, "")]).with_clock(move || clock.get());
    let traced = |ts, body| Event { ts_ns: ts, tid: 1, src: Source::Agent, body };
    app.apply_live(traced(1_000_000_000, Body::HeapTraced { from_start: true }));
    app.apply_live(traced(4_800_000_000, Body::Free { addr: 0x10010, size: None, stack: 0 }));
    assert_eq!(app.view().heap().errors().len(), 1, "a free of no block is a wrong one");
    let t = Instant::now();
    assert_eq!(app.tick_at(t), Some(t + Duration::from_millis(800)));
    now.set(6_000_000_000);
    assert_eq!(app.tick_at(t), None, "a settled free asks for nothing more");
}

/// Draws `app` on a terminal of 140 × 40.
fn draw(app: &mut App) {
    let mut term = ratatui::Terminal::new(ratatui::backend::TestBackend::new(140, 40)).unwrap();
    term.draw(|f| crate::ui::draw(f, app)).unwrap();
}

/// The Threads tab finds each thread's arenas at most twice a second: a
/// change to the model within that time asks for the frame that finds them
/// again, and none does while the model stays as it is.
#[test]
fn the_threads_tab_finds_the_arenas_again_after_a_change() {
    let mut app = app_with(&[(0x10000, 0x30000, "")]);
    app.tab = Tab::Threads;
    draw(&mut app);
    assert_eq!(app.redraw_at(), None);
    let traced = |ts, body| Event { ts_ns: ts, tid: 1, src: Source::Agent, body };
    app.apply_live(traced(1, Body::HeapTraced { from_start: true }));
    draw(&mut app);
    let at = app.redraw_at().expect("the arenas found before the change ask to be found again");
    assert!(at <= Instant::now() + Duration::from_millis(500));
}

/// A frame planned to reuse the map tab's body copies the map from the
/// frame that kept it, and draws what lies around it anew, the inspector
/// with the latest smaps; a frame that draws the map without keeping it
/// leaves nothing older to reuse.
#[test]
fn a_frame_for_what_lies_around_the_map_alone_keeps_the_map() {
    let mut app = app_with(&[(0x10000, 0x30000, "")]);
    let mut term = ratatui::Terminal::new(ratatui::backend::TestBackend::new(140, 40)).unwrap();
    let mut frame = |app: &mut App, plan| {
        app.body_plan.set(plan);
        term.draw(|f| crate::ui::draw(f, app)).unwrap();
        let buf = term.backend().buffer().clone();
        (0..buf.area.height)
            .map(|y| (0..buf.area.width).map(|x| buf[(x, y)].symbol().to_string()).collect::<String>())
            .collect::<Vec<_>>()
    };
    let first = frame(&mut app, BodyPlan::DrawAndKeep);
    // The rows of the map's cells, as far as they reach.
    let right = app.grid_hits.as_ref().expect("no map drawn").right as usize;
    let map = |rows: &[String]| rows[3..30].iter().map(|l| l.chars().take(right).collect()).collect::<Vec<String>>();
    // The cursor moves, and a message and smaps come. The loop plans to
    // reuse the body only when nothing in it changed; here something did,
    // to tell a map reused from one drawn.
    app.handle_key(key(KeyCode::Char('l')));
    app.set_status("a message");
    let usage = mlv_core::VmaUsage { start: 0x10000, end: 0x30000, rss: 3 << 20, ..Default::default() };
    app.ingest(Message::Events(vec![Event::new(5, Source::ProcPoll, Body::Usage(vec![usage]))]));
    let reused = frame(&mut app, BodyPlan::Reuse);
    assert_eq!(map(&first), map(&reused), "the map was drawn again");
    let cursor = format!("cursor  {:#x}", app.grid.cursor.unwrap());
    assert!(reused.iter().any(|l| l.contains(&cursor)), "the inspector was not drawn anew");
    let rss = format!("{}  PSS", mlv_core::units::format_size_short(3 << 20));
    assert!(reused.iter().any(|l| l.contains(&rss)), "the inspector did not show the smaps");
    assert!(reused.iter().any(|l| l.contains("a message")), "the status line was not drawn anew");
    let drawn = frame(&mut app, BodyPlan::Draw);
    assert_ne!(map(&first), map(&drawn), "the cursor did not move");
    let again = frame(&mut app, BodyPlan::Reuse);
    assert_eq!(map(&drawn), map(&again), "an older map was reused");
    // A map reused still goes stale when it said it would, as a frame that
    // draws it finds again.
    let soon = Instant::now() + Duration::from_secs(3);
    app.redraw_by(soon);
    frame(&mut app, BodyPlan::Reuse);
    assert_eq!(app.redraw_at(), Some(soon), "the reused map's moment was forgotten");
    frame(&mut app, BodyPlan::Draw);
    assert_ne!(app.redraw_at(), Some(soon), "a map drawn kept the moment of the one before");
}

struct FakeMemory(std::collections::HashMap<u64, u64>);

impl MemoryReader for FakeMemory {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize, String> {
        let v = self.0.get(&addr).copied().unwrap_or(0);
        buf.copy_from_slice(&v.to_le_bytes()[..buf.len()]);
        Ok(buf.len())
    }
}

#[test]
fn hex_view_follows_pointers_only_on_resident_pages() {
    use mlv_core::pages::PageRun;
    let mut app = app_with(&[(0x10000, 0x12000, ""), (0x50000, 0x51000, "")]);
    app.memory = Some(Box::new(FakeMemory([(0x10008, 0x50010)].into())));
    fixed_grid(&mut app);
    let present = PageFlags(PageFlags::PRESENT);
    let runs = vec![PageRun { start: 0x10000, end: 0x11000, flags: present }];
    app.apply_live(Event::new(1, Source::PageScan, Body::PageRuns { start: 0x10000, end: 0x12000, runs }));
    app.handle_key(key(KeyCode::Char('x')));
    assert_eq!(app.hex.as_ref().unwrap().cursor, 0x10000);
    app.handle_key(key(KeyCode::Char('L')));
    app.handle_key(key(KeyCode::Char('f')));
    assert_eq!(app.hex.as_ref().unwrap().cursor, 0x50010, "followed the pointer");
    // The target page was never scanned as resident: it is not read.
    assert!(app.hex_word().is_err());
    app.handle_key(key(KeyCode::Backspace));
    assert_eq!(app.hex.as_ref().unwrap().cursor, 0x10008);
    app.handle_key(key(KeyCode::Esc));
    assert!(app.hex.is_none());
    assert_eq!(app.grid.cursor, Some(0x10000));
}

/// Bytes read from the program change without an event: the hex view in
/// the present asks to be drawn again four times a second, and not once
/// closed.
#[test]
fn the_hex_view_reads_the_present_again() {
    let mut app = app_with(&[(0x10000, 0x12000, "")]);
    app.memory = Some(Box::new(FakeMemory([(0x10008, 7)].into())));
    fixed_grid(&mut app);
    app.handle_key(key(KeyCode::Char('x')));
    draw(&mut app);
    let at = app.redraw_at().expect("the hex view asks to read again");
    assert!(at <= Instant::now() + Duration::from_millis(250));
    app.handle_key(key(KeyCode::Esc));
    app.clear_status();
    draw(&mut app);
    assert!(app.redraw_at().is_none_or(|t| t > Instant::now() + Duration::from_millis(250)));
}

/// Without root, memlive cannot read the memory of a program that it did not start. The
/// hex view says so in whole sentences, where the bytes would be, on terminals of any size.
#[test]
fn the_hex_view_says_in_full_why_it_has_no_bytes() {
    struct Refused(&'static str);
    impl MemoryReader for Refused {
        fn read(&self, _: u64, _: &mut [u8]) -> Result<usize, String> {
            Err(self.0.into())
        }
    }
    let why = "memlive cannot read memory contents. This needs root, or a program that you started with `memlive run`";
    let mut app = app_with(&[(0x10000, 0x12000, "")]);
    app.memory = Some(Box::new(Refused(why)));
    let flags = PageFlags(PageFlags::PRESENT);
    let runs = vec![mlv_core::pages::PageRun { start: 0x10000, end: 0x12000, flags }];
    app.apply_live(Event::new(1, Source::PageScan, Body::PageRuns { start: 0x10000, end: 0x12000, runs }));
    app.jump_to(0x10000);
    app.handle_key(key(KeyCode::Char('x')));
    let shown = |app: &mut App, w: u16, h: u16| {
        let mut term = ratatui::Terminal::new(ratatui::backend::TestBackend::new(w, h)).unwrap();
        term.draw(|f| crate::ui::draw(f, app)).unwrap();
        let screen = term.backend().to_string();
        // The rows of the view, without the panel beside it and without addresses.
        let rows = screen.lines().filter_map(|line| line.trim_matches('"').strip_prefix('│')?.split('│').next());
        rows.map(|row| row.trim().to_string()).collect::<Vec<_>>()
    };
    for (w, h) in [(80, 24), (120, 40), (220, 50)] {
        let rows = shown(&mut app, w, h);
        let words = rows.iter().filter(|row| row.starts_with("0000") && !row.contains("··"));
        let words: Vec<&str> = words.map(|row| row.split_once(' ').unwrap().1.trim()).collect();
        assert_eq!(words.join(" "), why, "at {w} by {h}: {rows:#?}");
        assert!(rows[0].contains("·· ··"), "the first row is the cursor's: {}", rows[0]);
        assert_eq!(rows.iter().filter(|row| row.contains('…')).count(), 0, "{rows:#?}");
        let under = rows.iter().rfind(|row| row.starts_with("0x10000")).unwrap();
        assert!(under == "0x10000" || under.ends_with(why), "{under}");
    }
    // Under the cursor, its letters stay what they are.
    app.handle_key(key(KeyCode::Char('j')));
    assert!(shown(&mut app, 80, 24)[1].ends_with(" memlive cannot read memory contents. This needs root, or a"));
}

/// The hex cursor moves by a byte, and with Shift by a word; `f` follows
/// the pointer in the word under the cursor from any of its bytes, to the
/// very byte it names, which need not start a word.
#[test]
fn the_hex_cursor_moves_by_bytes_and_lands_on_the_byte_a_pointer_names() {
    use mlv_core::pages::PageRun;
    let mut app = app_with(&[(0x10000, 0x12000, ""), (0x50000, 0x51000, "")]);
    app.memory = Some(Box::new(FakeMemory([(0x10008, 0x50013)].into())));
    fixed_grid(&mut app);
    let present = PageFlags(PageFlags::PRESENT);
    let runs = vec![PageRun { start: 0x10000, end: 0x11000, flags: present }];
    app.apply_live(Event::new(1, Source::PageScan, Body::PageRuns { start: 0x10000, end: 0x12000, runs }));
    app.handle_key(key(KeyCode::Char('x')));
    let mut moved = Vec::new();
    for k in [KeyCode::Char('l'), KeyCode::Right, KeyCode::Char('L'), KeyCode::Char('j'), KeyCode::Char('h')] {
        app.handle_key(key(k));
        moved.push(app.hex.as_ref().unwrap().cursor);
    }
    assert_eq!(moved, [0x10001, 0x10002, 0x1000a, 0x1001a, 0x10019]);
    app.handle_key(key(KeyCode::Char('k')));
    app.handle_key(key(KeyCode::Char('f')));
    assert_eq!(app.hex.as_ref().unwrap().cursor, 0x50013, "on the byte the pointer names");
    app.handle_key(key(KeyCode::Backspace));
    assert_eq!(app.hex.as_ref().unwrap().cursor, 0x10009, "back on the byte it left");
}

/// What another tab goes to, with Enter, `g` or `n`, is shown in the hex view
/// if that is open on the map, and Backspace goes back. The map's keys go on
/// from the byte under its cursor.
#[test]
fn the_hex_view_goes_where_other_tabs_and_the_maps_keys_go() {
    let mut app = app_with(&[(0x10000, 0x12000, "a"), (0x50000, 0x51000, "b"), (0x90000, 0x91000, "c")]);
    app.memory = Some(Box::new(FakeMemory([].into())));
    fixed_grid(&mut app);
    let keys = |app: &mut App, text: &str| {
        for c in text.chars() {
            app.handle_key(key(if c == '\n' { KeyCode::Enter } else { KeyCode::Char(c) }));
        }
    };
    let at = |app: &App| (app.tab, app.hex.as_ref().unwrap().cursor);
    keys(&mut app, "x2j\n");
    assert_eq!(at(&app), (Tab::Map, 0x50000), "Enter on the second mapping");
    app.handle_key(key(KeyCode::Backspace));
    assert_eq!(at(&app), (Tab::Map, 0x10000));
    keys(&mut app, "4g90010\n");
    assert_eq!(at(&app), (Tab::Map, 0x90010), "g on the Threads tab");
    keys(&mut app, "[");
    assert_eq!(at(&app), (Tab::Map, 0x50000), "the mapping before that byte's");
    keys(&mut app, "x");
    assert_eq!((app.hex.is_some(), app.grid.cursor), (false, Some(0x50000)));
}

/// The hex view hides the map, so a key that only changes the map does nothing
/// there, and says so.
#[test]
fn keys_in_the_hex_view_leave_the_hidden_map_as_it_is() {
    let mut app = app_with(&[(0x10000, 0x12000, "a"), (0x50000, 0x51000, "b")]);
    app.memory = Some(Box::new(FakeMemory([].into())));
    fixed_grid(&mut app);
    app.handle_key(key(KeyCode::Char('x')));
    let state = |app: &App| {
        let g = &app.grid;
        let looks = [g.fit, g.borders, g.bars, g.shading, g.flashes, g.hilbert, g.true_scale, g.packed];
        let (hex, solo) = (app.hex.as_ref().map(|h| h.cursor), app.solo.is_some());
        (g.bytes_per_cell, g.cursor, looks, g.size, g.landing, app.selection, solo, hex)
    };
    let before = state(&app);
    for c in "v+-0zZsiIFboD*_uU#".chars() {
        app.clear_status();
        app.handle_key(key(KeyCode::Char(c)));
        assert_eq!(app.status(), Some(format!("{c} does nothing here. Press ? for help").as_str()));
        assert_eq!(state(&app), before, "{c}");
    }
    for code in [KeyCode::Home, KeyCode::End] {
        app.handle_key(key(code));
        assert_eq!(state(&app), before, "{code:?}");
    }
}

/// `B`, `p`, `w` and `X` act on what the selected row of a list stands for, and
/// not on the cell of the map that the cursor was on. In the hex view they act
/// on the block under its cursor. Where there is no one place, they say so.
#[test]
fn a_key_acts_on_the_selected_row() {
    let (heap, stack) = ((0x400000, 0x480000), (0x7ff0_0000, 0x7ff2_0000));
    let mut app = app_with(&[(0x10000, 0x12000, "a"), (heap.0, heap.1, "[heap]"), (stack.0, stack.1, "[stack]")]);
    app.target.pid = 7;
    app.memory = Some(Box::new(FakeMemory([].into())));
    fixed_grid(&mut app);
    app.apply_live(Event::new(1, Source::ProcPoll, Body::ThreadStart { tid: 7, name: "main".into() }));
    let agent = |body| Event::new(1, Source::Agent, body);
    app.apply_live(agent(Body::HeapTraced { from_start: true }));
    for (id, name) in [(1, "one()"), (2, "several()")] {
        app.apply_live(agent(Body::StackNames { id, names: vec![name.into()] }));
    }
    for (addr, size, stack) in [(0x400010, 64, 1), (0x400100, 100, 2), (0x400200, 100, 2)] {
        app.apply_live(agent(Body::Alloc { addr, size, stack }));
    }
    let mut watched = |keys: &str| {
        app.watch = None;
        app.clear_status();
        for c in keys.chars() {
            app.handle_key(key(if c == '\n' { KeyCode::Enter } else { KeyCode::Char(c) }));
        }
        let place = app.watch.as_ref().map(|w| (w.addr, w.addr + w.len));
        place.ok_or_else(|| app.status().unwrap_or_default().to_string())
    };
    assert_eq!(watched("w"), Ok((0x10000, 0x11000)), "the cell under the cursor");
    assert_eq!(watched("2jw"), Ok(heap), "the mapping selected");
    assert_eq!(watched("4w"), Ok(stack), "the stack of the thread selected");
    let several = "several has 2 blocks. Press Enter to go to the largest one on the map, then w";
    assert_eq!(watched("3w"), Err(several.into()));
    assert_eq!(watched("3jw"), Ok((0x400010, 0x400050)), "the only block of the site selected");
    assert_eq!(watched("6w"), Ok(heap), "the arena selected");
    assert_eq!(watched("7w"), Err("w does nothing here. Press / to search the help".into()));
    assert_eq!(watched("1xg400014\nw"), Ok((0x400010, 0x400050)), "the block under the hex cursor");
    assert_eq!(watched("g10014\nw"), Ok((0x10010, 0x10020)), "the line, where no block is");
    assert_eq!(watched("2kw"), Ok((0x10000, 0x12000)), "the mapping selected, not the byte in the hex view");
}

/// Enter in the list of sites leads to the block that matters most there: the largest one of
/// the site, or of the call path selected. Of blocks of one size, it is the first.
#[test]
fn enter_on_a_site_goes_to_its_largest_block() {
    let mut app = app_with(&[(0x400000, 0x480000, "[heap]")]);
    fixed_grid(&mut app);
    let agent = |body| Event::new(1, Source::Agent, body);
    app.apply_live(agent(Body::HeapTraced { from_start: true }));
    for (id, caller) in [(1, "first()"), (2, "second()")] {
        app.apply_live(agent(Body::StackNames { id, names: vec!["make()".into(), caller.into()] }));
    }
    let blocks = [(0x410010, 64, 1), (0x420010, 9000, 2), (0x430010, 9000, 2), (0x440010, 500, 1)];
    for (addr, size, stack) in blocks {
        app.apply_live(agent(Body::Alloc { addr, size, stack }));
    }
    let mut goes_to = |keys: &str| {
        for c in keys.chars() {
            app.handle_key(key(if c == '\n' { KeyCode::Enter } else { KeyCode::Char(c) }));
        }
        (app.grid.cursor.unwrap() & !0xfff, app.status().unwrap().split(" (").next().unwrap().to_string())
    };
    assert_eq!(goes_to("3\n"), (0x420000, "solo: make, at its largest block of 8.8 KiB".to_string()));
    // The site's paths: the larger one first.
    assert_eq!(goes_to("3ljj\n"), (0x440000, "solo: make, at its largest block of 500 B".to_string()));
}

/// A message that tells the keys of a view goes as soon as that view is closed or out of
/// sight. It would tell the user to press a key that does something else there.
#[test]
fn a_message_about_the_keys_of_a_view_goes_with_it() {
    let mut app = app_with(&[(0x400000, 0x480000, "[heap]")]);
    fixed_grid(&mut app);
    let agent = |body| Event::new(1, Source::Agent, body);
    app.apply_live(agent(Body::HeapTraced { from_start: true }));
    app.apply_live(agent(Body::StackNames { id: 1, names: vec!["make()".into(), "main".into()] }));
    app.apply_live(agent(Body::Alloc { addr: 0x410010, size: 64, stack: 1 }));
    let mut said_after = |keys: &str| {
        keys.chars().for_each(|c| app.handle_key(key(KeyCode::Char(c))));
        app.status().map(str::to_string)
    };
    let paths = Some("call paths of make, innermost function first (h: close)".to_string());
    assert_eq!(said_after("3l"), paths);
    assert_eq!(said_after("5"), None, "on another tab");
    assert_eq!(said_after("3"), paths, "back, with the call paths still open");
    assert_eq!(said_after("h"), None, "closed");
    assert!(said_after("t").is_some_and(|said| said.starts_with("full-screen timeline (")));
    assert_eq!(said_after("2"), None, "a key that closes the timeline and shows a tab");
}

#[test]
fn focus_follows_the_visible_rows() {
    let mut app = app_with(&[(0x10000, 0x30000, "")]);
    let focus = Arc::new(Focus::default());
    app.focus = Some(focus.clone());
    fixed_grid(&mut app);
    assert_eq!(focus.get(), Some((0x10000, 0x30000)));
}

#[test]
fn pause_without_a_recording_freezes_the_view() {
    let mut app = app_with(&[]);
    app.handle_key(key(KeyCode::Char(' ')));
    let perms = Perms::parse("rw-p").unwrap();
    let vma = Vma {
        start: 0x1000,
        end: 0x2000,
        perms,
        offset: 0,
        dev: (0, 0),
        inode: 0,
        name: None,
        kind: classify(perms, 0, None),
    };
    app.ingest(Message::Events(vec![Event::new(0, Source::ProcPoll, Body::map(vma))]));
    assert_eq!(app.view().vma_count(), 0, "the frozen view does not change");
    assert_eq!(app.live().vma_count(), 1, "but the live model does");
    app.handle_key(key(KeyCode::Char(' ')));
    assert_eq!(app.view().vma_count(), 1);
}

/// `A` asks the walker for a walk of the whole heap and `W` for one within
/// its budget, and a walk that left a part out because it did not fit says
/// which part and why, and that `A` walks it. Through serve, whose viewers
/// can ask only for walks within its budget, `A` says so and asks for
/// nothing.
#[test]
fn a_walks_the_whole_heap_and_a_walk_that_did_not_fit_says_so() {
    use mlv_core::walk::HeapWalk;
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let mut app = app_with(&[(0x10000, 0x30000, "")]).with_heap_walker(tx, true);
    app.handle_key(key(KeyCode::Char('A')));
    assert_eq!(rx.try_recv(), Ok(WalkBound::Whole));
    app.handle_key(key(KeyCode::Char('W')));
    assert_eq!(rx.try_recv(), Ok(WalkBound::Budget));
    let part = format!("the main arena: {DOES_NOT_FIT} the 100 ms that memlive may stop the program for");
    let walk = HeapWalk { skipped: vec![part.clone()], stopped_ns: 52_000_000, ..HeapWalk::default() };
    app.ingest(Message::Events(vec![Event::new(1, Source::Walker, Body::HeapWalk(Arc::new(walk)))]));
    let status = &app.status.as_ref().expect("the walk is announced").0;
    assert!(status.contains("the program was stopped for 52.0 ms"), "{status}");
    assert!(status.contains(&part) && status.contains("A: walk the whole heap"), "{status}");
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let mut viewer = app_with(&[(0x10000, 0x30000, "")]).with_heap_walker(tx, false);
    viewer.handle_key(key(KeyCode::Char('A')));
    assert!(rx.try_recv().is_err(), "a viewer asked serve for a walk of the whole heap");
    let status = &viewer.status.as_ref().expect("A is answered").0;
    assert!(status.contains("memlive serve cannot do this"), "{status}");
}

/// `?` and Esc on Help go back to the tab Help was opened from, whichever
/// key opened it. Without that, Help could be left only by choosing a tab.
#[test]
fn help_goes_back_to_the_tab_it_was_opened_from() {
    let mut app = app_with(&[(0x10000, 0x30000, "")]);
    app.handle_key(key(KeyCode::Char('?')));
    assert_eq!(app.tab, Tab::Help);
    app.handle_key(key(KeyCode::Esc));
    assert_eq!(app.tab, Tab::Map, "Esc goes back to the map");
    app.handle_key(key(KeyCode::Char('3')));
    app.handle_key(key(KeyCode::Char('?')));
    app.handle_key(key(KeyCode::Char('?')));
    assert_eq!(app.tab, Tab::Sites, "? goes back too");
    app.handle_key(key(KeyCode::Char('7')));
    app.handle_key(key(KeyCode::Esc));
    assert_eq!(app.tab, Tab::Sites, "Help opened by its number");
    app.handle_key(key(KeyCode::Char('6')));
    app.handle_key(key(KeyCode::Tab));
    assert_eq!(app.tab, Tab::Help);
    app.handle_key(key(KeyCode::Char('?')));
    assert_eq!(app.tab, Tab::Heap, "Help reached with Tab");
    // The full-screen timeline opened over Help: `?` closes it and shows
    // Help, rather than leaving Help unseen.
    app.handle_key(key(KeyCode::Char('?')));
    app.handle_key(key(KeyCode::Char('t')));
    assert!(app.time_view.is_some());
    app.handle_key(key(KeyCode::Char('?')));
    assert!(app.time_view.is_none());
    assert_eq!(app.tab, Tab::Help);
}

/// Zoomed in, mappings that appear or go away above the screen leave the
/// view where it is: the same address on the top line and the cursor on the
/// same screen row. Held by its line index, the view was pushed down by the
/// rows a new mapping added above it.
#[test]
fn the_map_holds_its_place_when_mappings_change_above_it() {
    // 256 rows of 64 KiB, 10 on screen; the cursor in the middle of the
    // screen, where the rows added above would push it down without a
    // scroll.
    let mut app = app_with(&[(0x7f00_0000_0000, 0x7f00_0100_0000, "")]);
    fixed_grid(&mut app);
    app.jump_to(0x7f00_0050_0000);
    for _ in 0..5 {
        app.handle_key(key(KeyCode::Up));
    }
    let cursor = 0x7f00_004b_0000;
    let layout = app.prepare_grid(16, 10);
    let (top, row) = (app.grid.top_line, layout.line_of_addr(cursor).unwrap() - app.grid.top_line);
    assert_eq!((layout.line_start(top), row), (Some(0x7f00_0047_0000), 4));
    let held = |app: &mut App, what: &str| {
        let layout = app.prepare_grid(16, 10);
        let top = app.grid.top_line;
        assert_eq!(layout.line_start(top), Some(0x7f00_0047_0000), "{what}: the same address on top");
        assert_eq!(app.grid.cursor, Some(cursor), "{what}");
        assert_eq!(layout.line_of_addr(cursor).unwrap() - top, row, "{what}: the cursor's row");
        top
    };
    // Four rows and a folded gap appear above the screen.
    let perms = Perms::parse("rw-p").unwrap();
    let (start, end) = (0x10000, 0x50000);
    let vma = Vma { start, end, perms, offset: 0, dev: (0, 0), inode: 0, kind: classify(perms, 0, None), name: None };
    app.apply_live(Event::new(1, Source::ProcPoll, Body::map(vma)));
    assert_eq!(held(&mut app, "mapped above"), top + 5);
    app.apply_live(Event::new(2, Source::ProcPoll, Body::unmap(start, end - start)));
    assert_eq!(held(&mut app, "unmapped above"), top);
}

/// `c` names the mode and its place among those it goes through, and a
/// collector of heat starts only once its mode has been shown for half a
/// second: passing through recent writes on the way to another mode costs
/// the program no page faults.
#[test]
fn c_names_its_place_and_heat_waits_until_the_mode_is_shown() {
    let focus = Arc::new(Focus::default());
    let mut app = app_with(&[(0x10000, 0x30000, "")]).with_focus(focus.clone());
    // Kind, then permissions, backing object, page state, recent writes.
    for _ in 0..4 {
        app.handle_key(key(KeyCode::Char('c')));
    }
    assert_eq!(app.color_mode, ColorMode::Writes);
    let status = app.status().unwrap_or_default().to_string();
    assert!(status.starts_with("color by recent writes (5 of 7). "), "{status}");
    assert!(!focus.heat(), "not as soon as the mode is passed");
    // The frame that starts the collector is asked for.
    app.forget_chrome();
    app.sync_focus(true);
    assert!(app.chrome_at().is_some_and(|t| t <= Instant::now() + HEAT_SETTLE), "{:?}", app.chrome_at());
    std::thread::sleep(HEAT_SETTLE);
    app.sync_focus(true);
    assert!(focus.heat(), "once shown for half a second");
    app.handle_key(key(KeyCode::Char('c')));
    assert!(!focus.heat() && !focus.access_heat(), "the next mode stops it at once, and waits");
    assert_eq!(
        app.status(),
        Some(
            "color by recent accesses (6 of 7): every second, memlive checks which of the pages in view were used (needs root, takes about 1 µs per page)"
        )
    );
    // Without soft-dirty bits, recent writes are not among them, nor recent
    // accesses without root.
    let fifth = |writes, accesses| {
        let mut app = app_with(&[(0x10000, 0x30000, "")]).with_heat(writes, accesses);
        for _ in 0..4 {
            app.handle_key(key(KeyCode::Char('c')));
        }
        app.status().unwrap().to_string()
    };
    assert_eq!(fifth(false, true), "color by recent accesses (5 of 6)");
    assert_eq!(fifth(true, false), "color by recent writes (5 of 6)");
    assert_eq!(fifth(false, false), "color by sharing (copy-on-write) (5 of 5)");
}

/// `C` goes back through the color modes `c` goes through, naming each
/// as `c` does, and `#` switches the map to the Hilbert layout and back.
#[test]
fn capital_c_goes_back_through_the_colors_and_hash_switches_the_layout() {
    let mut app = app_with(&[(0x10000, 0x30000, "")]);
    fixed_grid(&mut app);
    app.handle_key(key(KeyCode::Char('C')));
    assert_eq!(app.color_mode, ColorMode::Sharing);
    assert_eq!(app.status(), Some("color by sharing (copy-on-write) (7 of 7)"));
    app.handle_key(key(KeyCode::Char('c')));
    assert_eq!(app.status(), Some("color by kind (1 of 7)"));
    assert!(!app.grid.hilbert, "C changes the colors only");
    app.handle_key(key(KeyCode::Char('#')));
    assert!(app.grid.hilbert);
    app.handle_key(key(KeyCode::Char('#')));
    assert!(!app.grid.hilbert);
}

/// A message goes by itself after a few seconds. Held, as a tour holds them, it
/// stays until the next key, which ends it only if it would have gone by then.
#[test]
fn a_held_message_stays_until_the_next_key() {
    let mut app = app_with(&[(0x10000, 0x30000, "")]);
    let age = |app: &mut App| app.status.as_mut().expect("a message").1 -= Duration::from_secs(4);
    app.set_status("not held");
    age(&mut app);
    assert_eq!(app.status(), None);
    app.hold_messages = true;
    app.set_status("held");
    age(&mut app);
    assert_eq!(app.status(), Some("held"));
    app.release_message();
    assert_eq!(app.status(), None);
    app.set_status("new");
    app.release_message();
    assert_eq!(app.status(), Some("new"));
    // A longer message takes longer to read.
    app.hold_messages = false;
    let long = "To see them, run: sudo memlive attach 1234. ".repeat(3);
    app.set_status(long.as_str());
    age(&mut app);
    assert_eq!(app.status(), Some(long.as_str()));
    age(&mut app);
    age(&mut app);
    assert_eq!(app.status(), None);
}

/// A plain key that does nothing where it is pressed is answered on the
/// status line, rather than ignored without a word; the keys that move
/// through a tab say nothing.
#[test]
fn keys_that_do_nothing_say_so() {
    let mut app = app_with(&[(0x10000, 0x30000, "")]);
    fixed_grid(&mut app);
    for tab in Tab::ALL {
        app.tab = tab;
        app.clear_status();
        app.handle_key(key(KeyCode::Char('Y')));
        let what = if tab == Tab::Help { "/ to search the help" } else { "? for help" };
        assert_eq!(app.status(), Some(format!("Y does nothing here. Press {what}").as_str()), "{tab:?}");
        app.clear_status();
        app.handle_key(key(KeyCode::Down));
        assert_eq!(app.status(), None, "{tab:?}: Down moves");
        app.handle_key(KeyEvent::new(KeyCode::Char('Y'), KeyModifiers::ALT));
        assert_eq!(app.status(), None, "{tab:?}: Alt+Y may be the terminal's");
    }
}

/// A key with Ctrl or Alt never does what the key does alone. Ctrl+L has the
/// next frame draw every cell, in a prompt too.
#[test]
fn a_key_with_ctrl_or_alt_is_another_key() {
    let mut app = app_with(&[(0x10000, 0x30000, "")]);
    fixed_grid(&mut app);
    app.jump_to(0x10000);
    let state = |app: &App| (app.tab, app.grid.cursor, app.following(), app.hex.is_some(), app.time_view.is_some());
    let before = state(&app);
    for tab in Tab::ALL {
        app.tab = tab;
        for held in [KeyModifiers::CONTROL, KeyModifiers::ALT] {
            for c in ('a'..='z').chain('0'..='9').chain([' ', ',', '+', '/']) {
                if held == KeyModifiers::ALT || !"cls".contains(c) {
                    app.handle_key(KeyEvent::new(KeyCode::Char(c), held));
                }
            }
            app.handle_key(KeyEvent::new(KeyCode::Right, held));
        }
        assert!(app.tab == tab && !app.quit && app.prompt.is_none() && app.status().is_none(), "{tab:?}");
    }
    app.tab = before.0;
    assert_eq!(state(&app), before);

    let again = KeyEvent::new(KeyCode::Char('l'), KeyModifiers::CONTROL);
    assert!(!app.take_repaint());
    app.handle_key(again);
    assert!(app.take_repaint() && !app.take_repaint(), "once");
    app.handle_key(key(KeyCode::Char('g')));
    app.handle_key(again);
    assert!(app.take_repaint());
    assert_eq!(app.prompt.as_ref().map(|p| p.input.as_str()), Some(""));
}

/// A heap walk finds the blocks of one moment. That is no tracing, and Help does not
/// call it that.
#[test]
fn a_heap_walk_alone_is_not_called_tracing() {
    use mlv_core::walk::{Chunk, ChunkState, HeapWalk};
    let mut app = app_with_mappings(&[(0x5555_0000, 0x5557_1000, "rw-p", "[heap]")]);
    let block = Chunk { addr: 0x5555_0290, size: 0x40, state: ChunkState::InUse };
    let walk = HeapWalk { regions: vec![(0x5555_0000, 0x5557_1000)], chunks: vec![block], ..HeapWalk::default() };
    app.ingest(Message::Events(vec![Event::new(2, Source::Walker, Body::HeapWalk(Arc::new(walk)))]));
    assert_eq!(app.view().heap().len(), 1);
    app.tab = Tab::Help;
    let mut term = ratatui::Terminal::new(ratatui::backend::TestBackend::new(120, 44)).unwrap();
    term.draw(|f| crate::ui::draw(f, &mut app)).unwrap();
    let help = term.backend().to_string();
    assert!(help.contains("not traced. memlive can trace them only if it starts the program, or as root"), "{help}");
}

/// Of a program whose allocations are not traced, memlive knows no block. It
/// says so, where it would otherwise look as if the program had none.
#[test]
fn an_untraced_session_says_what_it_does_not_know() {
    let mut app = app_with_mappings(&[(0x5555_0000, 0x5557_1000, "rw-p", "[heap]")]);
    let screen = |app: &mut App, tab: Tab, w: u16| {
        app.tab = tab;
        app.clear_status();
        let mut term = ratatui::Terminal::new(ratatui::backend::TestBackend::new(w, 44)).unwrap();
        term.draw(|f| crate::ui::draw(f, app)).unwrap();
        let buf = term.backend().buffer().clone();
        (0..44).map(|y| (0..w).map(|x| buf[(x, y)].symbol()).collect::<String>() + "\n").collect::<String>()
    };
    let words = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    let how = "To trace them, start the program with `memlive run`, or attach as root, and leave out --alloc off.";
    for w in [80, 120, 250] {
        let shown = words(&screen(&mut app, Tab::Heap, w));
        let at_least = "malloc has at least 132K from the system. memlive does not know how much of it is in use, \
                        because it is not tracing allocations.";
        assert!(shown.contains(&format!("{at_least} {how}")), "{shown}");
        assert!(!shown.contains("Press W"), "there is no walker: {shown}");
        // The table has what is known, and no column for the rest.
        assert!(shown.contains("│arena from system │ │main ([heap]) 132K │"), "{shown}");
    }
    let help = screen(&mut app, Tab::Help, 120);
    assert!(help.contains("not traced. memlive can trace them only if it starts the program, or as root"), "{help}");
    app.target.launched = true;
    let help = screen(&mut app, Tab::Help, 120);
    assert!(help.contains("not traced, because memlive was started with --alloc off"), "{help}");
    // The list of sites says how to trace them, or, once it is known, the reason.
    let sites = |app: &mut App| {
        let shown = screen(app, Tab::Sites, 80).replace('│', "");
        shown.split_whitespace().collect::<Vec<_>>().join(" ")
    };
    let shown = sites(&mut app);
    assert!(shown.contains(how), "{shown}");
    app.ingest(Message::warning(1, mlv_core::Collector::Setup, "allocations are not traced: no tracefs"));
    let help = screen(&mut app, Tab::Help, 120);
    assert!(help.contains("not traced (see the messages above)"), "{help}");
    let shown = words(&screen(&mut app, Tab::Heap, 80));
    assert!(shown.contains("is not tracing allocations. The reason: no tracefs."), "{shown}");
    let shown = sites(&mut app);
    let why = "The reason: no tracefs. You can still look at the program's memory on the map.";
    assert!(shown.contains(why) && !shown.contains("To trace them"), "{shown}");
    let said = |app: &mut App, keys: &str| {
        app.tab = Tab::Map;
        keys.chars().for_each(|c| app.handle_key(key(KeyCode::Char(c))));
        app.handle_key(key(KeyCode::Enter));
        app.status().unwrap_or_default().to_string()
    };
    let why = "memlive does not know the program's blocks, because it is not tracing its allocations";
    assert_eq!(said(&mut app, "/make_node"), format!("no mapping or thread matches make_node. {why}"));
    screen(&mut app, Tab::Map, 120);
    app.handle_key(key(KeyCode::Char('}')));
    assert_eq!(app.status(), Some(why));
    // From here on they are, but what came before is still not known.
    let traced = Event::new(1, Source::Agent, Body::HeapTraced { from_start: false });
    app.ingest(Message::Events(vec![traced]));
    let before = "memlive does not know the blocks from before tracing started (W: walk the heap to find them)";
    assert_eq!(said(&mut app, "/make_node"), format!("nothing matches make_node. {before}"));
    let shown = words(&screen(&mut app, Tab::Heap, 120));
    let some = "memlive does not know how much of it is in use, because tracing started after the program did.";
    assert!(shown.contains(some), "{shown}");
    // Traced from its start, nothing is unknown.
    let traced = Event::new(2, Source::Agent, Body::HeapTraced { from_start: true });
    app.ingest(Message::Events(vec![traced]));
    assert_eq!(said(&mut app, "/make_node"), "nothing matches make_node");
    let shown = words(&screen(&mut app, Tab::Heap, 120));
    assert!(shown.contains("malloc has 132K from the system: 0B in use, and 132K free."), "{shown}");
    assert!(!shown.contains("does not know how much") && !shown.contains("does not know all"), "{shown}");
}

/// A heap walk tells an untraced session which blocks there were. The Heap tab says
/// that they are from then, and Help counts no calls, since memlive saw none.
#[test]
fn the_blocks_of_a_walk_alone_are_said_to_be_of_that_moment() {
    use mlv_core::walk::{Chunk, ChunkState, HeapWalk};
    let mut app = app_with(&[(0x10000, 0x31000, "[heap]")]);
    let chunks = vec![Chunk { addr: 0x10000, size: 0x1000, state: ChunkState::InUse }];
    let walk = HeapWalk { chunks, regions: vec![(0x10000, 0x31000)], glibc: "2.43".into(), ..HeapWalk::default() };
    app.ingest(Message::Events(vec![Event::new(2, Source::Walker, Body::HeapWalk(Arc::new(walk)))]));
    let screen = |app: &mut App, tab: Tab| {
        app.tab = tab;
        let mut term = ratatui::Terminal::new(ratatui::backend::TestBackend::new(120, 44)).unwrap();
        term.draw(|f| crate::ui::draw(f, app)).unwrap();
        let buf = term.backend().buffer();
        let text: String = buf.content().iter().map(|cell| cell.symbol()).collect();
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    };
    let shown = screen(&mut app, Tab::Heap);
    let then =
        "memlive has not seen the program's calls of malloc, so it only knows the blocks from the latest heap walk.";
    assert!(shown.contains("4.0K in use") && shown.contains(then), "{shown}");
    let help = screen(&mut app, Tab::Help);
    assert!(help.contains("heap walk at +") && !help.contains("malloc calls"), "{help}");
    // The header says when that was, and no thread is said to have allocated nothing.
    assert!(shown.contains(" heap 4.0K in 1 block at +0.0s RSS "), "{shown}");
    let thread = Body::ThreadStart { tid: 7, name: "worker".into() };
    app.ingest(Message::Events(vec![Event::new(3, Source::ProcPoll, thread)]));
    let threads = screen(&mut app, Tab::Threads);
    assert!(threads.contains("7 worker 0.0s"), "{threads}");
    // Traced as well, it goes on from there.
    app.ingest(Message::Events(vec![Event::new(4, Source::Ebpf, Body::HeapTraced { from_start: false })]));
    let shown = screen(&mut app, Tab::Threads);
    assert!(shown.contains(" heap 4.0K in 1 block ") && !shown.contains("1 block at +"), "{shown}");
    assert!(shown.contains("7 worker 0B"), "{shown}");
}

/// Help names where the data is from once, also in a viewer and in a replay, which add
/// something to it. Both are named where it changed since the start.
#[test]
fn the_help_names_the_source_of_the_data_once() {
    let first = "agent (malloc) + /proc, read 10 times per second";
    let named = |events: String, method: &str| {
        let mut app = App::new(TargetSummary { events, ..TargetSummary::default() });
        let method = Body::Collection { method: method.into() };
        app.ingest(Message::Events(vec![Event::new(1, Source::Launcher, method)]));
        app.tab = Tab::Help;
        let mut term = ratatui::Terminal::new(ratatui::backend::TestBackend::new(250, 44)).unwrap();
        term.draw(|f| crate::ui::draw(f, &mut app)).unwrap();
        let help = term.backend().to_string();
        // A long one goes on in the line below.
        let lines = help.lines().skip_while(|line| !line.contains("data from")).take(2);
        lines.flat_map(|line| line.split([' ', '│', '"'])).filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ")
    };
    for events in ["", first, &format!("{first} · served through ssh"), &format!("recorded with {first}")] {
        let line = named(events.to_string(), first);
        assert!(line.contains(events) && line.matches("agent (malloc)").count() == 1, "{line}");
    }
    let line = named(format!("eBPF + {first}"), "/proc, read 10 times per second (the eBPF reader failed)");
    assert!(line.contains(&format!("reader failed) (since +0.0s; at the start: eBPF + {first})")), "{line}");
}

/// `W` is offered where it walks the heap, and not once the program has ended.
#[test]
fn the_heap_tab_offers_a_walk_while_there_can_be_one() {
    let (tx, _rx) = std::sync::mpsc::sync_channel(1);
    let mut app = app_with(&[(0x10000, 0x31000, "[heap]")]).with_heap_walker(tx, true);
    app.tab = Tab::Heap;
    let shown = |app: &mut App| {
        let mut term = ratatui::Terminal::new(ratatui::backend::TestBackend::new(120, 44)).unwrap();
        term.draw(|f| crate::ui::draw(f, app)).unwrap();
        let screen: String = term.backend().buffer().content().iter().map(|cell| cell.symbol()).collect();
        screen.split_whitespace().collect::<Vec<_>>().join(" ")
    };
    let screen = shown(&mut app);
    assert!(screen.contains("A heap walk (W) finds the blocks") && screen.contains(" W walk the heap "), "{screen}");
    let whole = "If the heap is too large for that, press A to read all of it.";
    assert!(screen.contains(whole), "{screen}");
    app.walk_whole = false;
    let screen = shown(&mut app);
    assert!(screen.contains("Press W to walk the heap.") && !screen.contains(whole), "{screen}");
    app.ingest(Message::Events(vec![Event::new(2, Source::ProcPoll, Body::Exit(mlv_core::ExitInfo::default()))]));
    app.clear_status();
    let screen = shown(&mut app);
    assert!(!screen.contains("(W)") && !screen.contains(" W walk the heap "), "{screen}");
    assert!(screen.contains("The program has ended, and there was no heap walk."), "{screen}");
}

/// Without a heap, the Heap tab says so, and offers no key that needs an arena.
#[test]
fn the_heap_tab_of_a_program_without_a_heap_offers_no_arena() {
    let shown = |app: &mut App| {
        app.tab = Tab::Heap;
        let mut term = ratatui::Terminal::new(ratatui::backend::TestBackend::new(120, 44)).unwrap();
        term.draw(|f| crate::ui::draw(f, app)).unwrap();
        let screen: String = term.backend().buffer().content().iter().map(|cell| cell.symbol()).collect();
        screen.split_whitespace().collect::<Vec<_>>().join(" ")
    };
    let quiet = (0x10000, 0x31000, "/usr/bin/quiet");
    let (choose, copy) = ("↑ ↓ arena Enter show it on the map", "y copy");
    let mut app = app_with(&[quiet]);
    let screen = shown(&mut app);
    assert!(screen.contains("memlive found no memory that belongs to malloc in this program."), "{screen}");
    assert!(!screen.contains(choose) && !screen.contains(copy), "{screen}");
    app.apply_live(Event::new(1, Source::Agent, Body::HeapTraced { from_start: true }));
    let screen = shown(&mut app);
    assert!(screen.contains("The program has not allocated any memory with malloc yet."), "{screen}");
    assert!(!screen.contains(choose) && !screen.contains(copy), "{screen}");
    let screen = shown(&mut app_with(&[quiet, (0x40000, 0x61000, "[heap]")]));
    assert!(screen.contains(choose) && screen.contains(copy), "{screen}");
}

/// Once the program executed one that the agent is not in, no figure of the heap
/// before is shown as the new program's.
#[test]
fn a_heap_is_not_taken_for_that_of_the_next_program() {
    use mlv_core::walk::HeapWalk;
    let heap = (0x5555_0000, 0x5557_1000, "rw-p", "[heap]");
    let agent = (0x7000_0000, 0x7000_1000, "rw-s", "/memfd:memlive-agent-rings (deleted)");
    let mut app = app_with_mappings(&[heap, agent]);
    let screen = |app: &mut App, tab: Tab| {
        app.tab = tab;
        let mut term = ratatui::Terminal::new(ratatui::backend::TestBackend::new(160, 50)).unwrap();
        term.draw(|f| crate::ui::draw(f, app)).unwrap();
        let buf = term.backend().buffer().clone();
        (0..50).map(|y| (0..160).map(|x| buf[(x, y)].symbol()).collect::<String>() + "\n").collect::<String>()
    };
    let at = |s: u64, src, body| Event::new(s * 1_000_000_000, src, body);
    app.ingest(Message::Events(vec![
        at(1, Source::Agent, Body::HeapTraced { from_start: true }),
        at(2, Source::Agent, Body::Alloc { addr: 0x5555_0100, size: 4096, stack: 0 }),
        at(3, Source::Walker, Body::HeapWalk(Arc::new(HeapWalk { glibc: "2.43".into(), ..HeapWalk::default() }))),
    ]));
    assert!(screen(&mut app, Tab::Map).contains("heap 4K in 1 block"));
    let heap_tab = screen(&mut app, Tab::Heap);
    assert!(heap_tab.contains("4K in use") && heap_tab.contains("heap walk at +"), "{heap_tab}");
    assert!(screen(&mut app, Tab::Sites).contains("(no call stack)"));
    assert!(screen(&mut app, Tab::Help).contains("traced since +"));
    let unmap = |(start, end, ..): (u64, u64, &str, &str)| Body::Unmap { start, len: end - start, stack: 0 };
    let perms = Perms::parse("rw-p").unwrap();
    let new = Vma {
        start: 0x40_0000,
        end: 0x42_1000,
        perms,
        offset: 0,
        dev: (0, 0),
        inode: 0,
        kind: classify(perms, 0, Some("[heap]")),
        name: Some("[heap]".into()),
    };
    app.ingest(Message::Events(vec![
        at(4, Source::ProcPoll, Body::Exec { name: "static".into() }),
        at(4, Source::Reconcile, unmap(heap)),
        at(4, Source::Reconcile, unmap(agent)),
        at(4, Source::Reconcile, Body::map(new)),
    ]));
    let map = screen(&mut app, Tab::Map);
    assert!(!map.contains(" in 0 blocks") && !map.contains(" in 1 block"), "{map}");
    let heap_tab = screen(&mut app, Tab::Heap);
    assert!(heap_tab.contains("because the program executed static at +"), "{heap_tab}");
    assert!(!heap_tab.contains("4K in use") && !heap_tab.contains("heap walk at +"), "{heap_tab}");
    let sites = screen(&mut app, Tab::Sites);
    assert!(sites.contains("The program executed static at +"), "{sites}");
    assert!(!sites.contains("(no call stack)"), "{sites}");
    app.handle_key(key(KeyCode::Enter));
    assert_eq!((app.tab, app.status()), (Tab::Sites, Some("this list is empty")));
    let help = screen(&mut app, Tab::Help);
    assert!(help.contains("not traced since the program executed static at +"), "{help}");
}

/// What changed the watched cell is told as it happens, with what the model knew
/// of the block just before.
#[test]
fn a_change_of_the_watched_cell_is_told_in_a_sentence() {
    let mut app = app_with(&[(0x400000, 0x480000, "[heap]")]);
    fixed_grid(&mut app);
    app.handle_key(key(KeyCode::Char('w')));
    let by = |ns, body| Event { ts_ns: ns, tid: 7, src: Source::Agent, body };
    let mut said = |events: Vec<Event>| {
        app.clear_status();
        app.ingest(Message::Events(events));
        app.status().unwrap_or_default().to_string()
    };
    said(vec![
        by(1, Body::HeapTraced { from_start: true }),
        by(1, Body::ThreadStart { tid: 7, name: "worker".into() }),
        by(1, Body::StackNames { id: 1, names: vec!["make_node".into()] }),
    ]);
    let allocated = "thread 7 (worker) allocated 48 bytes at 0x400010 in make_node";
    let alloc = |ns, addr| by(ns, Body::Alloc { addr, size: 48, stack: 1 });
    assert_eq!(said(vec![alloc(2, 0x400010)]), format!("the watched cell changed: {allocated}"));
    assert_eq!(said(vec![alloc(3, 0x440000)]), "", "another cell");
    let freed = "thread 7 (worker) freed 48 bytes at 0x400010. It was allocated in make_node";
    let free = by(4, Body::Free { addr: 0x400010, size: Some(56), stack: mlv_core::heap::NO_STACK });
    assert_eq!(said(vec![free]), format!("the watched cell changed: {freed}"));
}
