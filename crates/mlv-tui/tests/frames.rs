//! Snapshots of rendered frames: the map in every color mode, with its legend
//! and the inspector, in 24-bit color and in the 256-color palette, over the
//! whole address space and zoomed into the heap. The colors are settled; these
//! snapshots keep them as they are, and show any change to them as a diff to
//! review.
//!
//! A snapshot lists the screen's rows, each followed by the styles of its
//! cells as runs, once for 24-bit color and once for 256 colors. A style is
//! named by a hash of what it is (foreground, background, modifiers), so
//! that a change to one style renames no other. The table of names comes
//! first.
//!
//! After an intended change, `INSTA_UPDATE=always cargo test --release -p
//! mlv-tui --test frames` writes the new snapshots; review them with `git
//! diff` before committing.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use mlv_core::pages::{PageFlags, PageRun, Sharers};
use mlv_core::vma::classify;
use mlv_core::{Body, Collector, Counters, Event, Message, Perms, Source, Vma};
use mlv_tui::palette::ColorMode;
use mlv_tui::{App, TargetSummary, ui};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Cell;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::style::{Color, Modifier};

const S: u64 = 1_000_000_000;
const EXE: u64 = 0x5555_5555_4000;
const HEAP: u64 = 0x5555_5557_0000;
const HEAP_END: u64 = 0x5555_5559_1000;
const ARENA: u64 = 0x7f00_0000_0000;
const ANON: u64 = 0x7f00_0800_0000;
const JIT: u64 = 0x7f00_0900_0000;
const MEMFD: u64 = 0x7f00_0a00_0000;
const FILE: u64 = 0x7f00_0b00_0000;
const THREAD_STACK: u64 = 0x7f00_0c00_0000;
const LIBC: u64 = 0x7f00_1000_0000;
const STACK: u64 = 0x7ffc_0000_0000;
const VVAR: u64 = 0x7ffc_1000_0000;

fn at(ts: u64, src: Source, body: Body) -> Event {
    Event { ts_ns: ts, tid: 4242, src, body }
}

fn by(ts: u64, tid: u32, body: Body) -> Event {
    Event { ts_ns: ts, tid, src: Source::Ebpf, body }
}

fn map(start: u64, end: u64, perms: &str, inode: u64, name: Option<&str>) -> Event {
    let perms = Perms::parse(perms).unwrap();
    let name: Option<Arc<str>> = name.map(Arc::from);
    let v =
        Vma { start, end, perms, offset: 0, dev: (8, 1), inode, kind: classify(perms, inode, name.as_deref()), name };
    at(S, Source::ProcPoll, Body::map(v))
}

/// A residency scan of `[start, end)` at `ts`, with the given runs.
fn scan(ts: u64, start: u64, end: u64, runs: &[(u64, u64, u8)]) -> Event {
    let runs = runs.iter().map(|&(s, e, f)| PageRun { start: s, end: e, flags: PageFlags(f) }).collect();
    at(ts, Source::PageScan, Body::PageRuns { start, end, runs })
}

const P: u8 = PageFlags::PRESENT;
const F: u8 = PageFlags::FILE;
const K: u64 = 1024;

fn target() -> TargetSummary {
    TargetSummary {
        pid: 4242,
        name: "demo".into(),
        cmdline: "./demo --level 3".into(),
        launched: false,
        residency: "PAGEMAP_SCAN".into(),
        events: "eBPF".into(),
        parent: None,
        ..TargetSummary::default()
    }
}

/// The process of [`process_events`], live.
fn process() -> App {
    let mut app = App::new(target());
    app.ingest(Message::Events(process_events()));
    app
}

/// A process with a bit of everything the map can show: an executable,
/// the brk heap from before tracing started, a glibc arena with its
/// reservation, an anonymous mapping half on the zero page, JIT code,
/// shared memory, a file, a thread stack, libc, the main stack, vvar and
/// vdso; pages in RAM, swapped out, on the zero page and untouched; recent
/// writes and accesses; pages shared after a fork; blocks of three sites
/// and three threads, and memory freed but still in RAM.
fn process_events() -> Vec<Event> {
    let mut events = vec![
        map(EXE, EXE + 0x2000, "r--p", 11, Some("/usr/bin/demo")),
        map(EXE + 0x2000, EXE + 0x5000, "r-xp", 11, Some("/usr/bin/demo")),
        map(EXE + 0x5000, EXE + 0x7000, "rw-p", 11, Some("/usr/bin/demo")),
        map(HEAP, HEAP_END, "rw-p", 0, Some("[heap]")),
        map(ARENA, ARENA + 0x21000, "rw-p", 0, None),
        map(ARENA + 0x21000, ARENA + (64 << 20), "---p", 0, None),
        map(ANON, ANON + (1 << 20), "rw-p", 0, None),
        map(JIT, JIT + 0x10000, "r-xp", 0, None),
        map(MEMFD, MEMFD + 0x40000, "rw-s", 99, Some("/memfd:pool (deleted)")),
        map(FILE, FILE + (1 << 20), "r--p", 33, Some("/usr/share/demo/data.bin")),
        map(THREAD_STACK, THREAD_STACK + (8 << 20) + 0x1000, "rw-p", 0, None),
        map(LIBC, LIBC + 0x28000, "r--p", 22, Some("/usr/lib/libc.so.6")),
        map(LIBC + 0x28000, LIBC + 0x1b0000, "r-xp", 22, Some("/usr/lib/libc.so.6")),
        map(LIBC + 0x1b0000, LIBC + 0x1b4000, "rw-p", 22, Some("/usr/lib/libc.so.6")),
        map(STACK, STACK + 0x21000, "rw-p", 0, Some("[stack]")),
        map(VVAR, VVAR + 0x4000, "r--p", 0, Some("[vvar]")),
        map(VVAR + 0x4000, VVAR + 0x6000, "r-xp", 0, Some("[vdso]")),
        at(S, Source::ProcPoll, Body::ThreadStart { tid: 4242, name: "demo".into() }),
        at(S, Source::ProcPoll, Body::ThreadStart { tid: 4243, name: "loader".into() }),
        at(S, Source::ProcPoll, Body::ThreadStart { tid: 4244, name: "render".into() }),
        by(S, 4242, Body::ThreadStack { tid: 4243, start: THREAD_STACK, end: THREAD_STACK + (8 << 20), tls: 0 }),
    ];
    // Pages: a scan of each mapping, as the residency scanner sends them.
    let heap_runs = [(HEAP, HEAP + 64 * K, P), (HEAP + 64 * K, HEAP + 96 * K, PageFlags::SWAPPED)];
    events.extend([
        scan(2 * S, EXE, EXE + 0x7000, &[(EXE, EXE + 0x7000, P | F)]),
        scan(2 * S, HEAP, HEAP_END, &heap_runs),
        scan(2 * S, ARENA, ARENA + 0x21000, &[(ARENA, ARENA + 0x18000, P)]),
        scan(
            2 * S,
            ANON,
            ANON + (1 << 20),
            &[(ANON, ANON + 256 * K, P), (ANON + 256 * K, ANON + 768 * K, P | PageFlags::ZERO)],
        ),
        scan(2 * S, JIT, JIT + 0x10000, &[(JIT, JIT + 0x8000, P)]),
        scan(2 * S, MEMFD, MEMFD + 0x40000, &[(MEMFD, MEMFD + 0x20000, P | F)]),
        scan(2 * S, FILE, FILE + (1 << 20), &[(FILE, FILE + 256 * K, P | F)]),
        scan(
            2 * S,
            THREAD_STACK + (8 << 20) - 0x10000,
            THREAD_STACK + (8 << 20) + 0x1000,
            &[(THREAD_STACK + (8 << 20) - 0x10000, THREAD_STACK + (8 << 20) + 0x1000, P)],
        ),
        scan(2 * S, LIBC, LIBC + 0x1b4000, &[(LIBC, LIBC + 0x28000, P | F), (LIBC + 0x40000, LIBC + 0x120000, P | F)]),
        scan(2 * S, STACK, STACK + 0x21000, &[(STACK + 0x1d000, STACK + 0x21000, P)]),
    ]);
    // Allocations, traced from 3 s on: the brk heap holds blocks from
    // before then, unknown until they are freed.
    let site = |id: u32, name: &str| at(3 * S, Source::Ebpf, Body::StackNames { id, names: vec![name.into()] });
    events.extend([
        at(3 * S, Source::Ebpf, Body::HeapTraced { from_start: false }),
        site(1, "Cache::grow()"),
        site(2, "Parser::token()"),
        site(3, "Image::decode()"),
    ]);
    let mut t = 3 * S;
    for k in 0..24u64 {
        t += S / 4;
        let (tid, stack) = (4242 + (k % 3) as u32, 1 + (k % 3) as u32);
        let size = [96, 4000, 640, 3000, 48, 2048][(k % 6) as usize];
        events.push(by(t, tid, Body::Alloc { addr: ARENA + 0x10 + k * 0x1000, size, stack }));
        events.push(by(t, tid, Body::Alloc { addr: HEAP + 0x8000 + k * 0x800, size: size.min(0x7f0), stack }));
    }
    // A block over several pages.
    events.push(by(t, 4244, Body::Alloc { addr: ARENA + 0x19010, size: 0x2ff0, stack: 3 }));
    // Freed blocks of the arena: free memory still in RAM (bloat).
    for k in [2u64, 5, 9, 14] {
        t += S / 4;
        events.push(by(
            t,
            4243,
            Body::Free { addr: ARENA + 0x10 + k * 0x1000, size: None, stack: mlv_core::heap::NO_STACK },
        ));
    }
    // Recent writes: scans that find soft-dirty pages (one second ago, and
    // twenty seconds ago), with the same pages in RAM.
    let d = PageFlags::SOFT_DIRTY;
    events.extend([
        scan(10 * S, ARENA, ARENA + 0x21000, &[(ARENA, ARENA + 0x8000, P | d), (ARENA + 0x8000, ARENA + 0x18000, P)]),
        scan(29 * S, HEAP, HEAP_END, &[(HEAP, HEAP + 16 * K, P | d), (HEAP + 16 * K, HEAP + 64 * K, P), heap_runs[1]]),
    ]);
    // Recent accesses: two rounds of idle page tracking over the heap.
    let accesses = |ts: u64, accessed: Vec<(u64, u64)>| {
        let round =
            mlv_core::AccessRound { start: HEAP, end: HEAP_END, tracked: vec![(HEAP, HEAP + 64 * K)], accessed };
        let body = Body::Accesses(Box::new(round));
        at(ts, Source::PageScan, body)
    };
    events
        .extend([accesses(22 * S, vec![(HEAP + 32 * K, HEAP + 48 * K)]), accesses(29 * S, vec![(HEAP, HEAP + 8 * K)])]);
    // Sharing after a fork: the executable and libc with many, part of the
    // arena with one other (the child), the rest private.
    let sharing = |start: u64, end: u64, runs: Vec<(u64, u64, u8)>| {
        at(29 * S, Source::PageScan, Body::Sharing { start, end, runs })
    };
    events.extend([
        sharing(EXE, EXE + 0x7000, vec![(EXE, EXE + 0x7000, 40)]),
        sharing(
            ARENA,
            ARENA + 0x21000,
            vec![(ARENA, ARENA + 0x8000, 2), (ARENA + 0x8000, ARENA + 0x18000, Sharers::PRIVATE)],
        ),
        sharing(
            LIBC,
            LIBC + 0x1b4000,
            vec![(LIBC, LIBC + 0x28000, Sharers::SHARED), (LIBC + 0x40000, LIBC + 0x120000, Sharers::MANY)],
        ),
    ]);
    events.push(at(
        30 * S,
        Source::ProcPoll,
        Body::Counters(Box::new(Counters {
            rss: 3 << 20,
            rss_anon: 2 << 20,
            rss_file: 1 << 20,
            threads: 3,
            ..Default::default()
        })),
    ));
    events.sort_by_key(|e| e.ts_ns);
    events
}

/// Takes a baseline, then allocates and frees some more, for the diff mode.
fn with_diff(app: &mut App) {
    app.handle_key(KeyEvent::from(KeyCode::Char('d')));
    let mut events = Vec::new();
    for k in 0..6u64 {
        events.push(by(31 * S + k, 4244, Body::Alloc { addr: ARENA + 0x1c010 + k * 0x400, size: 0x300, stack: 3 }));
    }
    for k in [0u64, 3, 7] {
        events.push(by(
            31 * S + 10 + k,
            4242,
            Body::Free { addr: ARENA + 0x10 + k * 0x1000, size: None, stack: mlv_core::heap::NO_STACK },
        ));
    }
    app.ingest(Message::Events(events));
    app.handle_key(KeyEvent::from(KeyCode::Esc));
}

fn color(c: Color) -> String {
    match c {
        Color::Reset => "-".into(),
        Color::Rgb(r, g, b) => format!("#{r:02x}{g:02x}{b:02x}"),
        Color::Indexed(i) => format!("i{i}"),
        other => format!("{other:?}").to_lowercase(),
    }
}

fn style_of(c: &Cell) -> String {
    let mut s = format!("fg={} bg={}", color(c.fg), color(c.bg));
    for (m, name) in [
        (Modifier::BOLD, "bold"),
        (Modifier::DIM, "dim"),
        (Modifier::ITALIC, "italic"),
        (Modifier::UNDERLINED, "underlined"),
        (Modifier::REVERSED, "reversed"),
        (Modifier::CROSSED_OUT, "crossed-out"),
    ] {
        if c.modifier.contains(m) {
            s.push(' ');
            s.push_str(name);
        }
    }
    s
}

/// A hash of a style alone (FNV-1a), whose first four digits are the style's name.
fn hash_of(style: &str) -> String {
    let h = style.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100_0000_01b3));
    format!("{h:016x}")
}

/// One drawn frame: the text of each row, the runs of style names in each
/// row, and what each name stands for.
struct Drawn {
    rows: Vec<String>,
    runs: Vec<Vec<(String, usize)>>,
    names: BTreeMap<String, String>,
}

/// The terminal most snapshots are drawn on.
const TERMINAL: (u16, u16) = (120, 44);

/// Draws the frame in 24-bit color or in 256 colors.
fn draw(app: &mut App, truecolor: bool) -> Drawn {
    draw_on(app, truecolor, TERMINAL)
}

/// Draws the frame on a terminal of `(w, h)` cells.
fn draw_on(app: &mut App, truecolor: bool, (w, h): (u16, u16)) -> Drawn {
    app.truecolor = truecolor;
    let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
    term.draw(|f| ui::draw(f, app)).unwrap();
    let buf = term.backend().buffer();
    let mut names = BTreeMap::new();
    let (mut rows, mut runs) = (Vec::new(), Vec::new());
    for y in 0..h {
        let mut text = String::new();
        let mut line: Vec<(String, usize)> = Vec::new();
        for x in 0..w {
            let cell = &buf[(x, y)];
            text.push_str(cell.symbol());
            let style = style_of(cell);
            let hash = hash_of(&style);
            // Another style of the frame can have the name already: this one is then
            // named by all of its hash.
            let is_free = |name: &&str| names.get(*name).is_none_or(|other| *other == style);
            let name = [&hash[..4], &hash].into_iter().find(is_free).expect("no two styles have one hash").to_string();
            names.insert(name.clone(), style);
            match line.last_mut() {
                Some((n, count)) if *n == name => *count += 1,
                _ => line.push((name, 1)),
            }
        }
        rows.push(text.trim_end().to_string());
        runs.push(line);
    }
    Drawn { rows, runs, names }
}

/// The snapshot of one view in both color depths.
fn snapshot(app: &mut App) -> String {
    snapshot_rows(app, 0..usize::MAX)
}

/// The snapshot of some rows of one view, with the styles they use.
fn snapshot_rows(app: &mut App, keep: std::ops::Range<usize>) -> String {
    snapshot_rows_on(app, keep, TERMINAL)
}

/// [`snapshot_rows`] on a terminal of `size` cells.
fn snapshot_rows_on(app: &mut App, keep: std::ops::Range<usize>, size: (u16, u16)) -> String {
    let Drawn { rows, runs: deep, names: deep_names } = draw_on(app, true, size);
    let Drawn { rows: rows_256, runs: shallow, names: shallow_names } = draw_on(app, false, size);
    assert_eq!(rows, rows_256, "the same text in both color depths");
    let used = |runs: &[Vec<(String, usize)>], n: &String| {
        runs.iter().enumerate().any(|(y, line)| keep.contains(&y) && line.iter().any(|(m, _)| m == n))
    };
    let mut out = String::from("styles, 24-bit:\n");
    for (n, s) in deep_names.iter().filter(|(n, _)| used(&deep, n)) {
        out.push_str(&format!("  {n} {s}\n"));
    }
    out.push_str("styles, 256 colors:\n");
    for (n, s) in shallow_names.iter().filter(|(n, _)| used(&shallow, n)) {
        out.push_str(&format!("  {n} {s}\n"));
    }
    let runs = |line: &[(String, usize)]| line.iter().map(|(n, c)| format!("{n}×{c}")).collect::<Vec<_>>().join(" ");
    for (y, row) in rows.iter().enumerate().filter(|(y, _)| keep.contains(y)) {
        out.push_str(&format!("{y:02}|{row}\n"));
        out.push_str(&format!("  24  {}\n", runs(&deep[y])));
        out.push_str(&format!("  256 {}\n", runs(&shallow[y])));
    }
    out
}

fn check(mode: ColorMode, name: &str) {
    let mut app = process();
    if mode == ColorMode::Diff {
        with_diff(&mut app);
    }
    app.color_mode = mode;
    insta::assert_snapshot!(format!("{name}_overview"), snapshot(&mut app));
    app.grid.fit = false;
    app.grid.bytes_per_cell = 1024;
    app.jump_to(HEAP);
    insta::assert_snapshot!(format!("{name}_heap"), snapshot(&mut app));
}

#[test]
fn kind() {
    check(ColorMode::Kind, "kind");
}

#[test]
fn permissions() {
    check(ColorMode::Perms, "permissions");
}

#[test]
fn object() {
    check(ColorMode::Object, "object");
}

#[test]
fn pages() {
    check(ColorMode::Pages, "pages");
}

#[test]
fn writes() {
    check(ColorMode::Writes, "writes");
}

#[test]
fn accesses() {
    check(ColorMode::Accesses, "accesses");
}

#[test]
fn sharing() {
    check(ColorMode::Sharing, "sharing");
}

#[test]
fn site() {
    check(ColorMode::Site, "site");
}

#[test]
fn thread() {
    check(ColorMode::Thread, "thread");
}

#[test]
fn arena() {
    check(ColorMode::Arena, "arena");
}

#[test]
fn diff() {
    check(ColorMode::Diff, "diff");
}

#[test]
fn age() {
    check(ColorMode::Age, "age");
}

#[test]
fn size() {
    check(ColorMode::Size, "size");
}

/// Flashes and ghosts (`F`): in the brk heap, a block allocated now flashes
/// white, one allocated 0.7 s ago has almost faded, two freed blocks leave
/// ghosts where their cells are now empty, one fresh and one nearly gone; the
/// legend explains both.
#[test]
fn flashes_and_ghosts() {
    let mut app = process();
    app.handle_key(KeyEvent::from(KeyCode::Char('F')));
    let block = |k: u64| HEAP + 0x8000 + k * 0x800;
    app.ingest(Message::Events(vec![
        by(30 * S + S / 5, 4242, Body::Alloc { addr: block(24), size: 0x200, stack: 1 }),
        by(30 * S + S / 5, 4243, Body::Free { addr: block(1), size: None, stack: mlv_core::heap::NO_STACK }),
        by(30 * S + 9 * S / 10, 4243, Body::Free { addr: block(4), size: None, stack: mlv_core::heap::NO_STACK }),
        by(30 * S + 9 * S / 10, 4242, Body::Alloc { addr: block(25), size: 0x200, stack: 2 }),
    ]));
    app.grid.fit = false;
    app.grid.bytes_per_cell = 1024;
    app.jump_to(HEAP);
    insta::assert_snapshot!("flashes_heap", snapshot(&mut app));
}

/// Cells twice as wide and high (`*`), over the same heap: a gap parts them, in
/// which a gray line runs where two mappings meet. All that a cell of the normal
/// size can show follows: bars, flashes and ghosts, `╱╱` and `??`, the frames of the
/// cursor and of the watched cell, and the ends of a selection.
#[test]
fn larger_cells() {
    let mut app = process();
    app.handle_key(KeyEvent::from(KeyCode::Char('F')));
    let block = |k: u64| HEAP + 0x8000 + k * 0x800;
    // Memory right after the heap, whose pages no scan has read yet.
    let unread = Event { ts_ns: 30 * S, ..map(HEAP_END, HEAP_END + 0x1800, "rw-p", 0, None) };
    app.ingest(Message::Events(vec![
        unread,
        by(30 * S + S / 5, 4242, Body::Alloc { addr: block(24), size: 0x200, stack: 1 }),
        by(30 * S + 9 * S / 10, 4243, Body::Free { addr: block(4), size: None, stack: mlv_core::heap::NO_STACK }),
        by(30 * S + 9 * S / 10, 4242, Body::Alloc { addr: block(25), size: 0x200, stack: 2 }),
    ]));
    app.grid.fit = false;
    app.grid.bytes_per_cell = 1024;
    app.jump_to(HEAP + 0x8000);
    draw(&mut app, true);
    for k in ['*', 'j', 'j', 'l', 'w', 'l', 'l', 'v', 'j', 'l', 'l', 'l'] {
        app.handle_key(KeyEvent::from(KeyCode::Char(k)));
    }
    assert_eq!(app.grid.bytes_per_cell, 1024);
    insta::assert_snapshot!("larger_cells", snapshot(&mut app));
}

/// Only the memory in RAM (`U`), by what it is used for: names left of the cells,
/// figures right of them, and above them what they leave out, on a narrow terminal
/// and on a wider one.
#[test]
fn only_what_is_in_ram() {
    for size in [(80, 24), TERMINAL] {
        let mut app = process();
        draw_on(&mut app, true, size);
        app.handle_key(KeyEvent::from(KeyCode::Char('U')));
        app.clear_status();
        let (w, h) = size;
        insta::assert_snapshot!(format!("only_in_ram_{w}x{h}"), snapshot_rows_on(&mut app, 0..usize::MAX, size));
    }
}

/// At 16 bytes a cell, malloc's granule, contours outline each block. The
/// blocks lie as glibc cuts chunks one after another, each block 16 bytes
/// into its chunk, in an arena traced from the program's start: two blocks
/// of one site side by side stay apart, a block whose last 8 bytes share a
/// cell with the next chunk's header ends in a full bar, a block spans two
/// rows, and a freed chunk between two blocks shows as free memory in RAM.
/// The header names the stop, the ruler counts bytes in hex, and the legend
/// names block edges.
#[test]
fn blocks_are_outlined_at_16_bytes_a_cell() {
    let mut app = App::new(target());
    let site = |id: u32, name: &str| at(S, Source::Ebpf, Body::StackNames { id, names: vec![name.into()] });
    let mut events = vec![
        map(ARENA, ARENA + 0x21000, "rw-p", 0, None),
        scan(S, ARENA, ARENA + 0x21000, &[(ARENA, ARENA + 0x21000, P)]),
        at(S, Source::Ebpf, Body::HeapTraced { from_start: true }),
        site(1, "Cache::grow()"),
        site(2, "Parser::token()"),
    ];
    let mut chunk = ARENA + 0x800;
    let sizes = [(24, 1), (24, 1), (32, 1), (100, 2), (64, 1), (200, 2), (40, 1), (40, 1), (1000, 2), (16, 1)];
    let mut addrs = Vec::new();
    for (k, (size, stack)) in sizes.into_iter().enumerate() {
        let addr = chunk + 16;
        events.push(by(2 * S + k as u64, 4242, Body::Alloc { addr, size, stack }));
        addrs.push(addr);
        // glibc's chunk: the request and the size word, rounded up to 16
        // bytes, 32 at least.
        chunk += ((size + 8 + 15) & !15).max(32);
    }
    events.push(by(3 * S, 4242, Body::Free { addr: addrs[4], size: None, stack: mlv_core::heap::NO_STACK }));
    app.ingest(Message::Events(events));
    app.color_mode = ColorMode::Site;
    app.grid.fit = false;
    app.grid.bytes_per_cell = 4096;
    app.jump_to(ARENA + 0x800);
    for _ in 0..4 {
        app.handle_key(KeyEvent::from(KeyCode::Char('+')));
    }
    assert_eq!(app.grid.bytes_per_cell, 16);
    // The run of chunks a few rows below the top of the map.
    draw(&mut app, true);
    app.grid.top_addr = Some(ARENA + 0x600);
    insta::assert_snapshot!("blocks_at_16_bytes", snapshot(&mut app));
}

/// Call stacks with callers for two of the sites, and a cell that holds
/// blocks of two call paths of the same site, for the inspector and the
/// Sites tab.
fn with_call_stacks(app: &mut App) {
    let stack = |id: u32, names: &[&str]| {
        let frames = (0..names.len() as u64).map(|i| EXE + 0x2000 + 0x100 * u64::from(id) + 8 * i).collect();
        [
            by(32 * S, 4242, Body::Stack { id, frames, cut: false }),
            by(32 * S, 4242, Body::StackNames { id, names: names.iter().map(|n| (*n).into()).collect() }),
        ]
    };
    let mut events = Vec::new();
    events.extend(stack(
        1,
        &["operator new(unsigned long)", "Cache::grow()", "Cache::insert(Key const&)", "Loader::run()", "main"],
    ));
    events.extend(stack(4, &["malloc", "Cache::grow()", "Cache::warm()", "main"]));
    for (k, stack) in [4u32, 1, 4].into_iter().enumerate() {
        let addr = ARENA + 0x1e010 + 0x100 * k as u64;
        events.push(by(33 * S + k as u64, 4243, Body::Alloc { addr, size: 0x80, stack }));
    }
    app.ingest(Message::Events(events));
}

#[test]
fn inspector_shows_the_call_stack_of_the_picked_block() {
    let mut app = process();
    with_call_stacks(&mut app);
    app.color_mode = ColorMode::Site;
    app.grid.fit = false;
    app.grid.bytes_per_cell = 1024;
    app.jump_to(ARENA + 0x1e000);
    // The second block of the cell, through the second call path.
    app.handle_key(KeyEvent::from(KeyCode::Char('i')));
    app.handle_key(KeyEvent::from(KeyCode::Esc));
    insta::assert_snapshot!("inspector_call_stack", snapshot(&mut app));
}

#[test]
fn sites_open_into_their_call_paths() {
    use mlv_tui::heapview::{SitesLine, sites_lines};
    let mut app = process();
    with_call_stacks(&mut app);
    app.handle_key(KeyEvent::from(KeyCode::Char('3')));
    let at = sites_lines(app.view().heap(), None, app.sites.sort, None)
        .iter()
        .position(|l| matches!(l, SitesLine::Site(r) if r.name == "Cache::grow()"))
        .unwrap();
    for _ in 0..at {
        app.handle_key(KeyEvent::from(KeyCode::Char('j')));
    }
    app.handle_key(KeyEvent::from(KeyCode::Char('l')));
    app.handle_key(KeyEvent::from(KeyCode::Char('j')));
    app.handle_key(KeyEvent::from(KeyCode::Esc));
    insta::assert_snapshot!("sites_call_paths", snapshot(&mut app));
}

#[test]
fn a_selection_is_marked_beside_its_rows_and_at_its_ends() {
    let mut app = process();
    app.color_mode = ColorMode::Site;
    app.grid.fit = false;
    app.grid.bytes_per_cell = 1024;
    app.jump_to(ARENA + 0x2000);
    app.handle_key(KeyEvent::from(KeyCode::Char('v')));
    for k in ['l', 'l', 'l', 'j', 'j'] {
        app.handle_key(KeyEvent::from(KeyCode::Char(k)));
    }
    assert_eq!(app.selected_range(), Some((ARENA + 0x2000, ARENA + 0x2000 + 2 * 64 * 1024 + 4 * 1024)));
    insta::assert_snapshot!("selection", snapshot(&mut app));
    app.handle_key(KeyEvent::from(KeyCode::Esc));
    assert_eq!(app.selected_range(), None, "Esc ends a selection");
}

/// A program in a steady state after the first 30 seconds, marking the end
/// of each of its phases four times a second for 25 seconds, and a mark of
/// the user's among them.
fn with_marks(app: &mut App) {
    let mut events: Vec<Event> = (0..100u64)
        .map(|k| at(31 * S + k * S / 4, Source::Agent, Body::Mark { label: format!("phase {k} done").into() }))
        .collect();
    events.push(at(43 * S + S / 8, Source::Launcher, Body::Mark { label: "mark 1".into() }));
    events.push(at(
        56 * S,
        Source::ProcPoll,
        Body::Counters(Box::new(Counters { rss: 3 << 20, ..Default::default() })),
    ));
    events.sort_by_key(|e| e.ts_ns);
    app.ingest(Message::Events(events));
}

#[test]
fn the_programs_marks_stay_quiet_on_the_timeline_panel() {
    let mut app = process();
    with_marks(&mut app);
    // The panel: its title, three curves, the marks, its bottom line.
    insta::assert_snapshot!("timeline_panel_marks", snapshot_rows(&mut app, 37..43));
}

#[test]
fn the_full_screen_timeline_zooms_in_until_the_marks_have_names() {
    let mut app = process();
    with_marks(&mut app);
    app.handle_key(KeyEvent::from(KeyCode::Char('t')));
    // Draw once, so that the cursor moves by the columns drawn.
    snapshot(&mut app);
    // From the playhead at the present to the first mark, then five times
    // closer around it: 1.6 seconds across the screen.
    app.handle_key(KeyEvent::from(KeyCode::Char('\'')));
    for _ in 0..5 {
        app.handle_key(KeyEvent::from(KeyCode::Char('+')));
    }
    for _ in 0..3 {
        app.handle_key(KeyEvent::from(KeyCode::Char('l')));
    }
    app.handle_key(KeyEvent::from(KeyCode::Esc));
    assert!(app.time_view.is_none(), "Esc closes the full-screen timeline");
    app.handle_key(KeyEvent::from(KeyCode::Char('t')));
    snapshot(&mut app);
    app.handle_key(KeyEvent::from(KeyCode::Char('\'')));
    for _ in 0..5 {
        app.handle_key(KeyEvent::from(KeyCode::Char('+')));
    }
    for _ in 0..3 {
        app.handle_key(KeyEvent::from(KeyCode::Char('l')));
    }
    insta::assert_snapshot!("timeline_full_screen", snapshot(&mut app));
}

/// Memory contents kept at a mark, in the hex view of a replay two seconds
/// later: the bytes the capture copied, the mark that kept them and how long
/// before the moment shown, and the lines it holds nothing for, saying why.
/// The legend says that the colors are those of the moment shown.
#[test]
fn the_hex_view_of_a_replay_shows_the_contents_kept_at_a_mark() {
    use mlv_core::contents::{Capture, PageCopy};
    use mlv_format::{Header, Player, Reader, Writer, WriterConfig};
    let mut events = process_events();
    // The first page of the arena, ending with text and pointers into the
    // arena; the second page was not in RAM.
    let mut page = vec![0u8; 4096];
    page[0xf60..0xf80].copy_from_slice(b"user=demo; token=ab12cd34ef56...");
    for (k, w) in page[0xf80..0xfa0].chunks_mut(8).enumerate() {
        w.copy_from_slice(&(ARENA + 0x10 + k as u64 * 0x1000).to_le_bytes());
    }
    let mut capture = Capture::new(ARENA, ARENA + 0x2000, "mark 1".into());
    capture.push_copied(ARENA, &page);
    capture.push_missing(ARENA + 0x1000, ARENA + 0x2000, PageCopy::NotInRam);
    capture.stopped_ns = 400_000;
    events.extend([
        at(31 * S, Source::Launcher, Body::Mark { label: "mark 1".into() }),
        at(31 * S, Source::Launcher, Body::Contents(Arc::new(capture))),
        at(33 * S, Source::ProcPoll, Body::Counters(Box::new(Counters { rss: 3 << 20, ..Default::default() }))),
    ]);
    let path = std::env::temp_dir().join(format!("memlive-frames-{}-contents.mlvr", std::process::id()));
    let origin = mlv_format::Origin { tool: "test".into(), ..Default::default() };
    let header = Header { version: mlv_format::file::VERSION, origin, ..Default::default() };
    let mut w = Writer::create(&path, &header, WriterConfig::default()).unwrap();
    for e in events {
        w.push(e).unwrap();
    }
    w.finish().unwrap();
    let mut app = App::new(target()).replaying(Player::new(Reader::open(&path).unwrap()));
    std::fs::remove_file(&path).unwrap();
    let said = draw(&mut app, true).rows.last().cloned().unwrap_or_default();
    assert!(said.contains("this recording has saved memory contents, at 1 mark"), "{said}");
    app.grid.fit = false;
    app.grid.bytes_per_cell = 16;
    app.jump_to(ARENA + 0xf60);
    app.handle_key(KeyEvent::from(KeyCode::Char('x')));
    // The legend says that blocks are colored as at the moment shown.
    let screen = draw(&mut app, true).rows.join("\n");
    assert!(screen.contains("bytes: saved at mark 1, 2.0s earlier"), "{screen}");
    // The hex view: its title, the end of the page copied, and the page
    // that was not.
    insta::assert_snapshot!("hex_contents_kept", snapshot_rows(&mut app, 3..19));
}

/// The memory of a process the hex view reads in the present: `bytes` from
/// `base` on.
struct Memory {
    base: u64,
    bytes: Vec<u8>,
}

impl mlv_core::memory::MemoryReader for Memory {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize, String> {
        let from = addr.checked_sub(self.base).ok_or("not in the test's memory")? as usize;
        let bytes = self.bytes.get(from..from + buf.len()).ok_or("not in the test's memory")?;
        buf.copy_from_slice(bytes);
        Ok(buf.len())
    }
}

/// Records of 32 bytes and their names of 24, of two sites, laid out as
/// glibc lays them out in an arena, with a free chunk between two pairs.
/// Each record points at the record before it and at its name, and holds
/// a weight (a double) and a number.
fn records() -> (App, u64) {
    const BASE: u64 = 0x7f00_4000_0000;
    let mut bytes = vec![0u8; 0x1000];
    let mut put = |addr: u64, data: &[u8]| {
        let at = (addr - BASE) as usize;
        bytes[at..at + data.len()].copy_from_slice(data);
    };
    let site = |id: u32, name: &str| at(S, Source::Ebpf, Body::StackNames { id, names: vec![name.into()] });
    let mut events = vec![
        map(BASE, BASE + 0x21000, "rw-p", 0, None),
        scan(S, BASE, BASE + 0x21000, &[(BASE, BASE + 0x1000, P)]),
        at(S, Source::Ebpf, Body::HeapTraced { from_start: true }),
        site(1, "make_rec"),
        site(2, "make_name"),
    ];
    // glibc's size words: a chunk's size, 1 when the chunk before is in
    // use. A free chunk's size is repeated in the next chunk's first word.
    let (mut chunk, mut prev_rec, mut after_free) = (BASE, 0u64, false);
    for k in 0..4u64 {
        let (rec, name) = (chunk + 0x10, chunk + 0x40);
        put(chunk + 8, &(0x30 | u64::from(!after_free)).to_le_bytes());
        put(rec, &prev_rec.to_le_bytes());
        put(rec + 8, &name.to_le_bytes());
        put(rec + 16, &(k as f64 * 1.5).to_le_bytes());
        put(rec + 24, &k.to_le_bytes());
        put(chunk + 0x38, &0x21u64.to_le_bytes());
        put(name, format!("record number {k}\0").as_bytes());
        events.push(by(2 * S, 4242, Body::Alloc { addr: rec, size: 32, stack: 1 }));
        events.push(by(2 * S, 4242, Body::Alloc { addr: name, size: 24, stack: 2 }));
        (chunk, prev_rec, after_free) = (chunk + 0x50, rec, false);
        if k == 2 {
            put(chunk + 8, &0x31u64.to_le_bytes());
            put(chunk + 0x30, &0x30u64.to_le_bytes());
            (chunk, after_free) = (chunk + 0x30, true);
        }
    }
    // The top chunk, the rest of the mapping.
    put(chunk + 8, &((BASE + 0x21000 - chunk) | 1).to_le_bytes());
    let mut app = App::new(target()).with_memory(Box::new(Memory { base: BASE, bytes }));
    app.ingest(Message::Events(events));
    (app, BASE)
}

/// The hex view of records and names: each byte of a block on its site's
/// color, darkened, the bytes between blocks without one; the words of
/// glibc's chunk headers dimmed, among them the first word of the chunk
/// after the free one; the pointers to the record before and to the name
/// underlined, in their targets' colors; the names' text in their color.
/// The cursor is on the first byte of a record's pointer to its name: the
/// inspector reads the value there as integers, a double and a string,
/// and names the block it points into, as the footer does. `f` goes to
/// that block's first byte, where the inspector reads the name.
#[test]
fn the_hex_view_paints_blocks_behind_their_bytes_and_dims_chunk_headers() {
    let (mut app, base) = records();
    app.color_mode = ColorMode::Site;
    app.grid.fit = false;
    app.grid.bytes_per_cell = 16;
    app.jump_to(base);
    app.handle_key(KeyEvent::from(KeyCode::Char('x')));
    for _ in 0..6 {
        app.handle_key(KeyEvent::from(KeyCode::Char('j')));
    }
    app.handle_key(KeyEvent::from(KeyCode::Char('L')));
    assert_eq!(app.hex.as_ref().map(|h| (h.top, h.cursor)), Some((base, base + 0x68)));
    let screen = draw_on(&mut app, true, (140, 34)).rows.join("\n");
    for said in [
        "make_rec",
        "make_name",
        "dim: glibc's chunk headers",
        "0x7f0040000068 → 0x7f0040000090 24 B make_name +0x0  (f: follow)",
    ] {
        assert!(screen.contains(said), "the screen says {said:?}:\n{screen}");
    }
    insta::assert_snapshot!("hex_records", snapshot_rows_on(&mut app, 3..29, (140, 34)));
    app.handle_key(KeyEvent::from(KeyCode::Char('f')));
    assert_eq!(app.hex.as_ref().map(|h| h.cursor), Some(base + 0x90));
    let screen = draw_on(&mut app, true, (140, 34)).rows.join("\n");
    assert!(screen.contains("string  \"record number 1\""), "{screen}");
}

/// From 120 columns on, the hex view shows all sixteen characters of a row's
/// text beside the inspector: closed up, and from 129 with room between its
/// parts. The line under it drops a value that does not fit, since one cut
/// short reads as another value.
#[test]
fn the_hex_view_shows_its_text_beside_the_inspector_and_no_value_cut_short() {
    let (mut app, base) = records();
    app.grid.fit = false;
    app.grid.bytes_per_cell = 16;
    app.jump_to(base + 0x70);
    app.handle_key(KeyEvent::from(KeyCode::Char('x')));
    let mut screen = |w: u16| draw_on(&mut app, true, (w, 34)).rows;
    for w in [120, 128, 129, 140, 200] {
        let rows = screen(w).join("\n");
        assert!(rows.contains("72 65 63 6f 72 64 20 6e  75 6d 62 65 72 20 31 00"), "{w}: {rows}");
        assert!(rows.contains("record number 1.") && rows.contains(" inspect "), "{w}: {rows}");
    }
    // The word at 0x70 is the double 1.5.
    let values = |rows: Vec<String>| -> Vec<String> {
        let line = rows.iter().find(|r| r.contains("0x7f0040000070: u64")).expect("the line under the bytes");
        let line = line.trim_matches('│').split('│').next().unwrap_or_default();
        line.split("  ").map(|v| v.trim().to_string()).filter(|v| !v.is_empty()).collect()
    };
    let all = values(screen(250));
    let whole =
        ["0x7f0040000070: u64 4609434218613702656", "i64 4609434218613702656", "f64 1.5", "hex 0x3ff8000000000000"];
    assert_eq!(all, whole);
    for w in (50..=130).chain([190, 200, 231]) {
        for value in values(screen(w)) {
            assert!(whole.contains(&value.as_str()), "{w} columns cut a value short: {value:?}");
        }
    }
}

/// A heap walk that read glibc's records: the main arena with a free chunk in
/// the unsorted bin, small and large bins and what malloc_trim(0) would give
/// back, a thread arena, a thread's cache, and malloc's parameters. Of the
/// blocks in the arenas, it found those that tracing knows.
/// Of the memory in the bins of the thread's arena, `large` bytes are in one
/// for large chunks.
fn with_malloc_report(app: &mut App, large: u64) {
    use mlv_core::walk::{BinTally, Chunk, ChunkState, HeapWalk, MallocParams, TrimRange, WalkedArena, WalkedCache};
    let tally = |index, count, bytes, min, max| BinTally { index, count, bytes, min, max };
    let main = WalkedArena {
        heaps: vec![(HEAP, HEAP_END)],
        threads: vec![4242],
        top: HEAP_END - 0x9000,
        top_size: 0x9000,
        system_mem: HEAP_END - HEAP,
        max_system_mem: HEAP_END - HEAP + 0x10000,
        bins: vec![tally(1, 2, 0x5000, 0x1000, 0x4000), tally(3, 5, 240, 48, 48), tally(70, 1, 1424, 1424, 1424)],
        trim: vec![TrimRange { start: HEAP + 0x4000, end: HEAP + 0x8000, resident: 0x3000 }],
        trim_known: true,
        ..WalkedArena::new(LIBC + 0x1e0000, true)
    };
    let thread = WalkedArena {
        heaps: vec![(ARENA, ARENA + 0x21000)],
        threads: vec![4243, 4244],
        top: ARENA + 0x20000,
        top_size: 0x1000,
        system_mem: 0x21000,
        max_system_mem: 0x21000,
        bins: if large > 0 { vec![tally(126, 1, large, large, large)] } else { vec![tally(2, 3, 96, 32, 32)] },
        trim_known: true,
        ..WalkedArena::new(ARENA + 0x30, false)
    };
    let cache =
        WalkedCache { tid: 4242, addr: HEAP + 0x10, bins: vec![tally(0, 7, 224, 32, 32), tally(2, 3, 192, 64, 64)] };
    let params = MallocParams {
        addr: LIBC + 0x1e1000,
        mmap_threshold: 128 << 10,
        dynamic_threshold: true,
        trim_threshold: 128 << 10,
        top_pad: 128 << 10,
        mapped: 2,
        mapped_peak: 3,
        mapped_limit: 65536,
        mapped_bytes: 512 << 10,
        mapped_bytes_peak: 1 << 20,
        arena_test: 8,
        sbrk_base: HEAP,
        tcache_bins: 64,
        tcache_max_bytes: 1041,
        tcache_count: 16,
        ..MallocParams::default()
    };
    let regions = vec![(HEAP, HEAP_END), (ARENA, ARENA + (64 << 20))];
    let blocks = regions.iter().flat_map(|&(start, end)| app.view().heap().overlapping(start, end));
    let chunks = blocks.map(|(addr, block)| {
        let size = (block.size + 8).next_multiple_of(16).max(32);
        Chunk { addr: addr - 16, size, state: ChunkState::InUse }
    });
    let walk = HeapWalk {
        chunks: chunks.collect(),
        regions,
        arenas: vec![thread, main],
        caches: vec![cache],
        params: Some(params),
        glibc: "2.43".into(),
        stopped_ns: 1_500_000,
        ..HeapWalk::default()
    };
    app.ingest(Message::Events(vec![at(31 * S, Source::Walker, Body::HeapWalk(Arc::new(walk)))]));
}

/// The Heap tab: what malloc has from the system in a sentence, the arenas, where
/// the free chunks of the chosen one are, malloc's settings, and what each part
/// is. Without a heap walk, what only a walk tells.
#[test]
fn the_heap_tab_says_what_malloc_has_and_what_is_free() {
    let mut app = process();
    app.handle_key(KeyEvent::from(KeyCode::Char('6')));
    insta::assert_snapshot!("heap_tab_without_a_walk", snapshot_rows(&mut app, 3..24));
    with_malloc_report(&mut app, 0);
    app.clear_status();
    insta::assert_snapshot!("heap_tab", snapshot(&mut app));
    // The second arena's free chunks.
    app.handle_key(KeyEvent::from(KeyCode::Char('j')));
    let Drawn { rows, .. } = draw(&mut app, true);
    assert!(rows.iter().any(|r| r.contains("free chunks of the arena at 0x7f0000000000 · 4.1K ")), "{rows:#?}");
    assert!(rows.iter().any(|r| r.contains("bin of 32B chunks ") && r.contains(" 96B ")), "{rows:#?}");
    // On a narrower terminal, with fewer columns, no value is cut.
    app.handle_key(KeyEvent::from(KeyCode::Char('k')));
    let values = |app: &mut App, w: u16| -> std::collections::BTreeSet<String> {
        let rows = draw_on(app, true, (w, 60)).rows;
        let tables = rows.iter().filter(|r| !r.contains('┌') && !r.contains('└'));
        let tables = tables.filter(|r| r.contains("0x7f") || r.contains("bin ") || r.contains("B×"));
        tables.flat_map(|r| r.split([' ', '│', '█', '…']).map(String::from).collect::<Vec<_>>()).collect()
    };
    let whole = values(&mut app, 300);
    for w in 60..=200 {
        let shown = values(&mut app, w);
        assert!(shown.is_subset(&whole), "cut at {w}: {:?}", shown.difference(&whole).collect::<Vec<_>>());
    }
}

/// The lines around the tables have numbers too, and none is cut short at any
/// width: the titles, malloc's parameters, what the walk found, the line
/// under the Sites tab. A name cut inside a number ends with an ellipsis.
#[test]
fn no_number_around_the_tables_is_cut_short() {
    let mut app = process();
    with_malloc_report(&mut app, 654_541);
    let alloc = |ts, addr, size, stack| by(ts, 101, Body::Alloc { addr, size, stack });
    let free = |ts, addr| by(ts, 101, Body::Free { addr, size: None, stack: mlv_core::heap::NO_STACK });
    // Of one site, a block that stays, one that lives for half a microsecond,
    // one for 16 s, and a hundred between; then frees that nobody saw.
    let (from, base) = (32 * S, ARENA + 0x1_0000);
    let mut events = vec![alloc(from, base, 1 << 20, 2), alloc(from, base + (2 << 20), 64, 2)];
    for (i, lives) in std::iter::once(500).chain([600_000; 100]).enumerate() {
        let ts = from + (i as u64 + 1) * 1_000_000;
        events.extend([alloc(ts, base + (3 << 20), 64, 2), free(ts + lives, base + (3 << 20))]);
    }
    events.extend((0..1234).map(|i| alloc(from + S + i, base + (4 << 20), 64, 1)));
    events.push(free(from + 16 * S, base + (2 << 20)));
    app.ingest(Message::Events(events));

    let numbers = |rows: &[String]| -> BTreeSet<String> {
        let words = rows[3..53].iter().flat_map(|r| r.split([' ', '│', '┐', '(', ')', ',', ':', ';']));
        let number = |word: &&str| word.contains(|c: char| c.is_ascii_digit()) && !word.ends_with('…');
        words.filter(number).map(String::from).collect()
    };
    // Each has a number at the edge of a terminal of 90 columns, or beyond.
    for (keys, after, edge) in [("3", "% temporary", 90), ("6", " at the heap walk (", 90), ("6j", " ms ", 90)] {
        keys.chars().for_each(|key| app.handle_key(KeyEvent::from(KeyCode::Char(key))));
        let rows = draw_on(&mut app, true, (300, 60)).rows;
        let at = rows.iter().find_map(|r| Some(r[..r.find(after)?].chars().count()));
        assert!(at.is_some_and(|at| at >= edge), "{after:?} at {at:?}: {rows:#?}");
        let whole = numbers(&rows);
        for w in 60..=200 {
            let rows = draw_on(&mut app, true, (w, 60)).rows;
            let shown = numbers(&rows);
            assert!(shown.is_subset(&whole), "{:?} at {w}: {rows:#?}", shown.difference(&whole).collect::<Vec<_>>());
        }
    }
    // In Events, a message with numbers all along.
    let text = "lost 1234567 of 98765432 events between 12.345s and 123.456s, 65536 of them in one batch of 1048576 from 17 CPUs, in 4096 batches";
    app.ingest(Message::Events(vec![Event::warning(60 * S, Collector::Poller, text)]));
    app.handle_key(KeyEvent::from(KeyCode::Char('5')));
    for w in 60..=200 {
        let rows = draw_on(&mut app, true, (w, 60)).rows;
        let row = rows.iter().find_map(|r| Some(&r[r.find("lost 1234567")?..])).unwrap_or_else(|| panic!("{rows:#?}"));
        let cut = |word: &&str| word.contains(|c: char| c.is_ascii_digit()) && !word.ends_with('…');
        let shown: Vec<&str> = row.split([' ', ',', '│']).filter(cut).collect();
        assert!(shown.iter().all(|number| text.split([' ', ',']).any(|word| word == *number)), "at {w}: {row}");
    }
}

/// A terminal of 80 by 24, the size many open at, and one of 250 by 70, over
/// a whole screen: the map zoomed into the heap, the Sites tab with a
/// baseline, the hex view, Help and the Heap tab. The narrow one has two lines under the
/// map in place of the inspector, a legend on the map's border, and tables
/// without the columns that do not fit; the wide one has the legend in a
/// column beside the inspector, and no blank column beside the cells.
#[test]
fn narrow_and_wide_terminals() {
    for size in [(80, 24), (250, 70)] {
        let name = |view: &str| format!("{view}_{}x{}", size.0, size.1);
        let mut app = process();
        with_call_stacks(&mut app);
        app.color_mode = ColorMode::Site;
        app.grid.fit = false;
        app.grid.bytes_per_cell = 4096;
        app.jump_to(ARENA);
        insta::assert_snapshot!(name("map"), snapshot_rows_on(&mut app, 0..usize::MAX, size));
        app.handle_key(KeyEvent::from(KeyCode::Char('3')));
        insta::assert_snapshot!(name("sites"), snapshot_rows_on(&mut app, 0..usize::MAX, size));
        app.handle_key(KeyEvent::from(KeyCode::Char('7')));
        insta::assert_snapshot!(name("help"), snapshot_rows_on(&mut app, 0..usize::MAX, size));
        with_malloc_report(&mut app, 0);
        app.clear_status();
        app.handle_key(KeyEvent::from(KeyCode::Char('6')));
        insta::assert_snapshot!(name("heap"), snapshot_rows_on(&mut app, 0..usize::MAX, size));
        let (mut app, base) = records();
        app.grid.fit = false;
        app.grid.bytes_per_cell = 16;
        app.jump_to(base + 0x70);
        draw_on(&mut app, true, size);
        app.handle_key(KeyEvent::from(KeyCode::Char('x')));
        insta::assert_snapshot!(name("hex"), snapshot_rows_on(&mut app, 0..usize::MAX, size));
    }
}
