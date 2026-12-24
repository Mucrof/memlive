//! What the panel and the line in its place say of the functions and variables under the
//! cursor, and when files are read for it.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::mpsc::Sender;

use mlv_core::names::{Found, Load};
use mlv_core::symbols::{FoundSymbol, SymbolFinder, SymbolKind, SymbolSearch};
use mlv_core::vma::classify;
use mlv_core::{Body, Event, Perms, Source};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::KeyCode;

use super::*;
use crate::TargetSummary;
use crate::bell::tests_lock;

/// The program `kinds`, as its file says where its parts go: 6 MiB of zeros follow its
/// data.
const LOADS: [Load; 3] = [
    Load { offset: 0, size: 0x600, address: 0, memory: 0x600, write: false },
    Load { offset: 0x1000, size: 0x1d00, address: 0x1000, memory: 0x1d00, write: false },
    Load { offset: 0x2d10, size: 0x230, address: 0x3d10, memory: 0x60_2000, write: true },
];

/// Where the program is, and its variables. Its memory of zeros ends at `END`.
const BASE: u64 = 0x5555_5555_4000;
const TABLE: u64 = BASE + 0x500;
const SETTINGS: u64 = BASE + 0x3d40;
const IMAGE_CACHE: u64 = BASE + 0x4040;
const END: u64 = BASE + 0x60_6000;
const HEAP: u64 = END + 0x10_0000;
const LIBRARY: u64 = 0x7f00_0000_0000;

fn found(symbols: &[(u64, u64, &str)]) -> Found {
    let mut found = Found::default();
    symbols.iter().for_each(|&(at, size, name)| found.add(at, size, name));
    found
}

/// What is asked of the files, in order, and what they answer.
#[derive(Default)]
struct Files {
    asked: Mutex<Vec<(String, u64)>>,
    /// Each reading waits for a word from here, if it is there.
    gate: Mutex<Option<Receiver<()>>>,
    /// The file was stripped.
    stripped: bool,
    refused: Option<&'static str>,
    /// Somebody has written to it since.
    changed: AtomicBool,
}

impl SymbolFinder for Files {
    fn find(&self, name: &str, files: &[MappedFile]) -> SymbolSearch {
        assert_eq!(name, "_work", "the only one that the tests look for");
        let path = files[0].path.clone();
        let work = FoundSymbol { name: name.into(), addr: BASE + 0x1240, size: 64, kind: SymbolKind::Function, path };
        SymbolSearch { found: vec![work], exact: true, ..SymbolSearch::default() }
    }

    fn names(&self, file: &MappedFile, seen_ns: u64) -> Answer {
        self.asked.lock().unwrap().push((file.path.clone(), seen_ns));
        if let Some(gate) = &*self.gate.lock().unwrap() {
            gate.recv().unwrap();
        }
        if self.changed.load(Relaxed) {
            return Err("somebody has changed it".into());
        }
        if let Some(why) = self.refused {
            return Err(why.into());
        }
        let functions = [(0x1040, 512, "main"), (0x1240, 64, "work"), (0x1240, 64, "_work")];
        let variables = [
            (SETTINGS - BASE, 256, "settings"),
            (TABLE - BASE, 64, "vtable for acme::Row"),
            (IMAGE_CACHE - BASE, 6 << 20, "image_cache"),
            (0x60_4040, 4096, "names"),
            (0x60_5040, 8, "acme::storage::BufferPool<acme::Row>::instances_made_so_far"),
        ];
        let variables = if self.stripped { &variables[..1] } else { &variables[..] };
        let (functions, variables) = (found(&functions), found(variables));
        Ok(Some(Arc::new(FileNames::new(LOADS.to_vec(), functions, variables, str::to_owned, self.stripped))))
    }

    fn are_outdated(&self, _: &Arc<FileNames>) -> bool {
        self.changed.load(Relaxed)
    }
}

impl Files {
    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().iter().map(|(path, _)| path.clone()).collect()
    }
}

fn map(ts_ns: u64, range: (u64, u64), perms: &str, offset: u64, inode: u64, name: Option<&str>) -> Event {
    let perms = Perms::parse(perms).unwrap();
    let dev = if inode == 0 { (0, 0) } else { (8, 1) };
    let (kind, name) = (classify(perms, inode, name), name.map(Into::into));
    Event::new(
        ts_ns,
        Source::ProcPoll,
        Body::map(Vma { start: range.0, end: range.1, perms, offset, dev, inode, name, kind }),
    )
}

/// The mappings of a file with these parts at `base`, the last for its zeros.
fn loaded(ts_ns: u64, base: u64, inode: u64, path: &str) -> [Event; 4] {
    let of_file = |start, end, perms, offset| map(ts_ns, (base + start, base + end), perms, offset, inode, Some(path));
    [
        of_file(0, 0x1000, "r--p", 0),
        of_file(0x1000, 0x3000, "r-xp", 0x1000),
        of_file(0x3000, 0x4000, "rw-p", 0x2000),
        map(ts_ns, (base + 0x4000, base + 0x60_6000), "rw-p", 0, 0, None),
    ]
}

/// The program with its heap, and `files` to ask.
fn kinds(files: &Arc<Files>) -> App {
    program(files, "/home/me/kinds")
}

/// The same with its file at `path`.
fn program(files: &Arc<Files>, path: &str) -> App {
    let mut app = App::new(TargetSummary::default()).with_symbols(files.clone());
    loaded(1, BASE, 7, path).into_iter().for_each(|e| app.apply_live(e));
    app.apply_live(map(1, (HEAP, HEAP + 0x2_1000), "rw-p", 0, 0, Some("[heap]")));
    app
}

fn type_in(app: &mut App, keys: &str) {
    for c in keys.chars() {
        let code = if c == '⏎' { KeyCode::Enter } else { KeyCode::Char(c) };
        app.handle_key(code.into());
    }
}

/// A cell of `size` with the cursor at `at`.
fn put_cursor(app: &mut App, at: u64, size: &str) {
    type_in(app, &format!("={size}⏎"));
    type_in(app, &format!("g{at:x}⏎"));
}

fn screen(app: &mut App, (width, height): (u16, u16)) -> String {
    let mut term = Terminal::new(TestBackend::new(width, height)).unwrap();
    term.draw(|f| crate::ui::draw(f, app)).unwrap();
    let buf = term.backend().buffer();
    (0..height).map(|y| (0..width).map(|x| buf[(x, y)].symbol()).collect::<String>() + "\n").collect()
}

/// Lets the time pass for which the cursor stays, without waiting for it.
fn rest(app: &mut App) {
    if let Some(wanted) = app.names.wanted.get_mut() {
        wanted.since -= REST;
    }
    app.tick(Duration::ZERO);
}

/// Draws, rests and draws again once the names are there.
fn shown(app: &mut App, size: (u16, u16)) -> String {
    screen(app, size);
    rest(app);
    while app.names.reading.is_some() {
        std::thread::sleep(Duration::from_millis(1));
        app.tick(Duration::ZERO);
    }
    screen(app, size)
}

/// What the panel says after the cursor's address and before the next key, in one
/// line.
fn said(screen: &str) -> String {
    let after = screen.lines().skip_while(|row| !row.contains("cursor  0x")).skip(1);
    let rows: Vec<&str> = after.filter_map(|row| row.rsplit('│').nth(1)).map(str::trim_end).collect();
    let mut said: Vec<&str> = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        if i == 0 && !(row.starts_with("is in ") || row.starts_with("here ")) || i > 0 && !row.starts_with("     ") {
            break;
        }
        said.push(row);
    }
    said.join("\n")
}

/// The same line in the strip under the map.
fn strip(screen: &str) -> &str {
    let row = screen.lines().find(|row| row.trim_start().starts_with("0x5555") && row.contains(" · "));
    row.unwrap_or_else(|| panic!("no strip:\n{screen}")).trim()
}

const NARROW: (u16, u16) = (80, 24);
const USUAL: (u16, u16) = (120, 40);
const WIDE: (u16, u16) = (200, 50);

/// A cell in one variable is said to be in it, on each size of terminal, and so is one
/// in a function. The hex view tells where in it the byte is.
#[test]
fn the_panel_names_what_the_cursor_is_in() {
    let _bell = tests_lock();
    let files = Arc::new(Files::default());
    let mut app = kinds(&files);
    put_cursor(&mut app, IMAGE_CACHE + 0x10_0000, "4K");
    assert_eq!(said(&shown(&mut app, USUAL)), "is in   variable image_cache\n        of kinds, 6 MiB");
    assert_eq!(said(&screen(&mut app, WIDE)), "is in   variable image_cache of kinds, 6 MiB");
    let narrow = screen(&mut app, NARROW);
    assert!(strip(&narrow).contains(" · in variable image_cache of kinds, 6 MiB · "), "{narrow}");
    put_cursor(&mut app, BASE + 0x1100, "64");
    assert_eq!(said(&screen(&mut app, WIDE)), "is in   function main of kinds, 512 B");
    put_cursor(&mut app, TABLE, "64");
    assert_eq!(said(&screen(&mut app, WIDE)), "is in   vtable for acme::Row of kinds, 64 B");
    assert_eq!(files.asked(), ["/home/me/kinds"], "the file is read once");
}

/// Of a cell with several, the panel says how many, and as many as it has room for, the
/// largest first, in two rows. Where one has no room with its size, the name is there
/// alone. The panel that covers the map lists more.
#[test]
fn a_cell_with_several_tells_the_largest() {
    let _bell = tests_lock();
    let files = Arc::new(Files::default());
    let mut app = kinds(&files);
    put_cursor(&mut app, BASE, "16M");
    let there = said(&shown(&mut app, USUAL));
    assert_eq!(there, "here    2 functions and 5 variables of\n        kinds: image_cache 6 MiB, …");
    let wide = said(&screen(&mut app, WIDE));
    assert_eq!(
        wide,
        "here    2 functions and 5 variables of kinds:\n        image_cache 6 MiB, names 4 KiB, main 512 B, …"
    );
    let narrow = screen(&mut app, NARROW);
    assert!(strip(&narrow).contains("2 functions and 5 variables of kinds: image_cache 6 MiB, …"), "{narrow}");
    type_in(&mut app, "e");
    let whole = screen(&mut app, WIDE);
    // The space in the size is one at which no row breaks.
    assert!(whole.contains("BufferPool<acme::Row>::instances_made_so_far 8\u{a0}B"), "{whole}");
    let mut library = program(&files, "/usr/lib/libacme-storage.so.12");
    put_cursor(&mut library, BASE, "16M");
    let there = said(&shown(&mut library, USUAL));
    assert_eq!(there, "here    2 functions and 5 variables of\n        libacme-sto…: image_cache, …");
}

/// What reaches out of the cell is there with a part. The panel does not tell its size
/// next to that of what is all there, where it could be taken for what the cell has.
#[test]
fn a_cell_has_a_part_of_what_reaches_out_of_it() {
    let _bell = tests_lock();
    let files = Arc::new(Files::default());
    let mut app = kinds(&files);
    put_cursor(&mut app, BASE, "64K");
    let there = said(&shown(&mut app, USUAL));
    assert_eq!(there, "here    2 functions and 3 variables of\n        kinds: part of image_cache, …");
    let wide = said(&screen(&mut app, WIDE));
    assert_eq!(wide, "here    2 functions and 3 variables of kinds:\n        part of image_cache, main 512 B, …");
    let narrow = screen(&mut app, NARROW);
    assert!(strip(&narrow).contains("2 functions and 3 variables of kinds: part of image_cache, …"), "{narrow}");
    // One alone, that starts in the middle of the cell and ends after it.
    put_cursor(&mut app, IMAGE_CACHE & !0x7f, "128");
    assert_eq!(said(&screen(&mut app, USUAL)), "here    part of variable image_cache\n        of kinds, 6 MiB");
    let narrow = screen(&mut app, NARROW);
    assert!(strip(&narrow).contains(" · part of variable image_cache of kinds, 6 MiB"), "{narrow}");
    // One that is all there, and nothing else.
    put_cursor(&mut app, SETTINGS & !0x3ff, "1K");
    type_in(&mut app, &format!("g{:x}⏎", SETTINGS));
    assert_eq!(said(&screen(&mut app, WIDE)), "here    variable settings of kinds, 256 B");
}

/// What lies between two variables has no name, but is said to belong to the file, as
/// the kernel does not tell that of zeros. The code between two functions, and the
/// heap, have none.
#[test]
fn memory_without_a_name_has_none() {
    let _bell = tests_lock();
    let files = Arc::new(Files::default());
    let mut app = kinds(&files);
    put_cursor(&mut app, SETTINGS + 0x100, "64");
    assert_eq!(said(&shown(&mut app, USUAL)), "is in   data of kinds");
    let narrow = screen(&mut app, NARROW);
    assert!(strip(&narrow).contains(" · in data of kinds · "), "{narrow}");
    put_cursor(&mut app, END - 0x40, "64");
    assert_eq!(said(&screen(&mut app, USUAL)), "is in   data of kinds");
    for at in [BASE + 0x1280, BASE + 0x400, HEAP, END + 0x1000] {
        put_cursor(&mut app, at, "64");
        assert_eq!(said(&shown(&mut app, USUAL)), "", "{at:#x}");
    }
}

/// Under the hex cursor, the byte's own variable, and how far into it the byte is.
#[test]
fn the_hex_view_tells_where_in_a_variable_a_byte_is() {
    let _bell = tests_lock();
    struct Zeros;
    impl mlv_core::memory::MemoryReader for Zeros {
        fn read(&self, _: u64, buf: &mut [u8]) -> Result<usize, String> {
            buf.fill(0);
            Ok(buf.len())
        }
    }
    let files = Arc::new(Files::default());
    let mut app = kinds(&files).with_memory(Box::new(Zeros));
    put_cursor(&mut app, IMAGE_CACHE & !0xfff, "4K");
    shown(&mut app, USUAL);
    type_in(&mut app, "x");
    type_in(&mut app, &format!("g{:x}⏎", IMAGE_CACHE + 0x1f0));
    let there = said(&screen(&mut app, USUAL));
    assert_eq!(there, "is in   variable image_cache+0x1f0\n        of kinds, 6 MiB");
    let narrow = screen(&mut app, NARROW);
    assert!(strip(&narrow).contains(" · in variable image_cache+0x1f0 of kinds, 6 MiB"), "{narrow}");
}

/// The panel and `g` call a function the same: of several names, the panel tells the
/// one that was looked for. Without that, the plainest, and in the panel that covers
/// the map the others too.
#[test]
fn a_function_has_the_name_that_was_looked_for() {
    let _bell = tests_lock();
    let files = Arc::new(Files::default());
    let mut app = kinds(&files);
    put_cursor(&mut app, BASE + 0x1240, "64");
    assert_eq!(said(&shown(&mut app, WIDE)), "is in   function work of kinds, 64 B");
    type_in(&mut app, "e");
    let whole = screen(&mut app, WIDE);
    assert!(whole.contains("also    _work"), "{whole}");
    type_in(&mut app, "eg_work⏎");
    assert_eq!(app.grid.cursor, Some(BASE + 0x1240));
    assert_eq!(said(&screen(&mut app, WIDE)), "is in   function _work of kinds, 64 B");
    // In a larger cell, it comes before what is larger.
    type_in(&mut app, "=16M⏎g_work⏎");
    let there = said(&screen(&mut app, USUAL));
    assert_eq!(there, "here    2 functions and 5 variables of\n        kinds: _work 64 B, …");
}

/// No file is read while the cursor moves on, one after another where it stays, and the
/// interface goes on meanwhile. What it knows is there at once.
#[test]
fn a_file_is_read_where_the_cursor_stays() {
    let _bell = tests_lock();
    let files = Arc::new(Files::default());
    let (go_on, gate): (Sender<()>, _) = channel();
    *files.gate.lock().unwrap() = Some(gate);
    let mut app = kinds(&files);
    let library = |i: u64| LIBRARY + i * 0x100_0000;
    for i in 0..50 {
        let path = format!("/lib/{i}.so");
        loaded(1, library(i), 100 + i, &path).into_iter().for_each(|e| app.apply_live(e));
    }
    type_in(&mut app, "=4K⏎");
    for i in 0..50 {
        type_in(&mut app, &format!("g{:x}⏎", library(i) + 0x1000));
        assert_eq!(said(&screen(&mut app, USUAL)), "");
        // A tick right after the key: the cursor has not stayed there.
        app.names.wanted.get_mut().as_mut().unwrap().since = Instant::now();
        app.tick(Duration::ZERO);
    }
    // It stays in the heap, which has no names to read.
    type_in(&mut app, &format!("g{HEAP:x}⏎"));
    screen(&mut app, USUAL);
    rest(&mut app);
    assert_eq!(files.asked(), Vec::<String>::new());
    type_in(&mut app, &format!("g{:x}⏎", library(49) + 0x1000));
    screen(&mut app, USUAL);
    rest(&mut app);
    // The file is being read: the next one waits for its turn, and the panel for both.
    type_in(&mut app, &format!("g{:x}⏎", IMAGE_CACHE + 0x1000));
    assert_eq!(said(&screen(&mut app, USUAL)), "");
    rest(&mut app);
    assert!(app.names.reading.is_some());
    while files.asked().is_empty() {
        std::thread::yield_now();
    }
    assert_eq!(files.asked(), ["/lib/49.so"]);
    go_on.send(()).unwrap();
    go_on.send(()).unwrap();
    assert!(said(&shown(&mut app, USUAL)).contains("image_cache"));
    assert_eq!(files.asked(), ["/lib/49.so", "/home/me/kinds"]);
    type_in(&mut app, &format!("g{:x}⏎", library(49) + 0x1000));
    assert_eq!(said(&screen(&mut app, USUAL)), "here    2 functions of 49.so:\n        main 512 B, work 64 B");
    assert_eq!(files.asked().len(), 2);
}

/// A session that can ask nobody does not draw anew for it.
#[test]
fn without_a_finder_nothing_is_wanted() {
    let _bell = tests_lock();
    let mut app = kinds(&Arc::new(Files::default()));
    app.symbols = None;
    put_cursor(&mut app, IMAGE_CACHE + 0x1000, "4K");
    assert_eq!(said(&screen(&mut app, USUAL)), "");
    assert!(app.names.wanted.get_mut().is_none());
}

/// The names of a file go with its mapping. If the program loads it again, or another
/// under the same number, memlive asks for it again, with the time of that.
#[test]
fn names_go_with_the_mapping() {
    let _bell = tests_lock();
    let files = Arc::new(Files::default());
    let mut app = kinds(&files);
    let load = |app: &mut App, ts_ns: u64| {
        loaded(ts_ns, LIBRARY, 9, "/lib/plugin.so").into_iter().for_each(|e| app.apply_live(e));
    };
    load(&mut app, 5);
    put_cursor(&mut app, LIBRARY + 0x1100, "64");
    assert!(said(&shown(&mut app, USUAL)).contains("function main"));
    app.apply_live(Event::new(8, Source::ProcPoll, Body::unmap(LIBRARY, 0x60_6000)));
    assert_eq!(said(&screen(&mut app, USUAL)), "");
    app.tick(Duration::ZERO);
    assert!(app.names.known.get_mut().is_empty());
    load(&mut app, 9);
    assert_eq!(said(&screen(&mut app, USUAL)), "", "it can be another build");
    assert!(said(&shown(&mut app, USUAL)).contains("function main"));
    let asked: Vec<u64> = files.asked.lock().unwrap().iter().map(|(_, seen_ns)| *seen_ns).collect();
    assert_eq!(asked, [5, 9]);
}

/// Once somebody has written to the file, its names are no longer those of what the
/// program has, and go at once.
#[test]
fn names_go_when_somebody_writes_to_the_file() {
    let _bell = tests_lock();
    let files = Arc::new(Files::default());
    let mut app = kinds(&files);
    put_cursor(&mut app, IMAGE_CACHE + 0x1000, "4K");
    assert!(said(&shown(&mut app, USUAL)).contains("image_cache"));
    files.changed.store(true, Relaxed);
    assert_eq!(said(&screen(&mut app, USUAL)), "");
    type_in(&mut app, "e");
    let whole = shown(&mut app, WIDE);
    assert!(whole.contains("names   memlive knows no names in kinds: somebody has changed it"), "{whole}");
    assert_eq!(files.asked().len(), 2);
}

/// Where the file has no names, or memlive cannot read them, there is no line. The panel
/// that covers the map says once why.
#[test]
fn only_the_whole_panel_says_why_there_are_no_names() {
    let _bell = tests_lock();
    let stripped = Files { stripped: true, ..Files::default() };
    let refused = Files { refused: Some("somebody has changed the file"), ..Files::default() };
    for (files, beside, why) in
        [(stripped, "is in   data of kinds", "kinds was stripped"), (refused, "", "somebody has changed the file")]
    {
        let files = Arc::new(files);
        let mut app = kinds(&files);
        put_cursor(&mut app, IMAGE_CACHE + 0x1000, "4K");
        assert_eq!(said(&shown(&mut app, USUAL)), beside);
        assert!(!screen(&mut app, NARROW).contains(why));
        type_in(&mut app, "e");
        let whole = screen(&mut app, WIDE);
        assert_eq!(whole.matches(why).count(), 1, "{whole}");
        assert_eq!(files.asked().len(), 1, "it is not asked again for nothing");
    }
}

/// A stripped file still names what other files use of it. That is not all that there
/// is.
#[test]
fn a_stripped_file_has_at_least_what_it_names() {
    let _bell = tests_lock();
    let mut app = kinds(&Arc::new(Files { stripped: true, ..Files::default() }));
    put_cursor(&mut app, BASE, "16M");
    assert_eq!(said(&shown(&mut app, USUAL)), "here    at least 2 functions and\n        1 variable of kinds: main, …");
    assert_eq!(
        said(&screen(&mut app, WIDE)),
        "here    at least 2 functions and 1 variable of kinds:\n        main 512 B, settings 256 B, work 64 B"
    );
}

/// The debug file of a stripped one can come later. The names that there are stay on the
/// screen until then.
#[test]
fn a_stripped_file_is_asked_again_after_a_while() {
    let _bell = tests_lock();
    let files = Arc::new(Files { stripped: true, ..Files::default() });
    let mut app = kinds(&files);
    put_cursor(&mut app, SETTINGS, "64");
    let there = said(&shown(&mut app, USUAL));
    assert!(there.contains("variable settings"));
    app.names.known.get_mut()[0].2 -= STRIPPED_FOR;
    assert_eq!(said(&screen(&mut app, USUAL)), there);
    rest(&mut app);
    assert_eq!(said(&screen(&mut app, USUAL)), there, "while it is read");
    assert_eq!(said(&shown(&mut app, USUAL)), there);
    assert_eq!(files.asked().len(), 2);
}
