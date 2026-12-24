//! Measures how long the interface needs to draw one frame of a large
//! process, and how long applying one residency scan to the model takes.
//!
//! Usage: `cargo run --release -p mlv-tui --example render_bench [-- RECORDING]`
//!
//! The model imitates a large, sparse program: one 10 GiB mapping whose first
//! GiB has every other page resident (131 072 separate runs) and whose other 9
//! GiB map the zero page.
//!
//! A second model holds a heap of 311 473 blocks over 256 MiB, of 48 call
//! stacks that share 20 sites, from 8 threads, laid out as glibc cuts
//! chunks: it draws whole frames of 250 × 70 at the overview's granularity,
//! by site and by thread, and at 4 KiB a cell by site. Each cell is drawn as
//! the site or thread with the most bytes in it, counted from the bytes
//! each group of 64 pages holds by stack and by thread where the cell
//! covers whole groups, and from its blocks elsewhere: at the overview, 128
//! KiB a cell, from the blocks. Then the hex view over those blocks, by
//! site, with memory in which every word points into the heap: each byte's
//! block and each pointer's target are colored.
//!
//! A third model holds what a churn leaves, as ingest_bench churns: four
//! threads allocate two million blocks of 16 to 215 bytes, 256 bytes apart,
//! each thread keeping 64 and freeing one as it allocates the next. About
//! 490 MiB then hold 256 live blocks and two million freed ranges, all
//! changed less than a second before the moment shown: whole frames of
//! 200 × 60 with the heap fitted on screen, in the kind mode, with and
//! without flashes, then with flashes at 64 KiB a cell.
//!
//! A fourth holds 4 GiB of heap with 4 million live blocks of 16 bytes to 4
//! KiB, of 48 call stacks and 8 threads taken at random, a freed block
//! before one in four of them, and nearly a fifth of them crossing into the
//! next page: whole frames of 250 × 70 with the heap fitted on screen, in
//! the kind, age, site and thread modes.
//!
//! The first two models and the fourth are drawn once more as a program that runs
//! is, with an event before each frame: as the map, and as the view that shows only
//! the memory in RAM (`U`), which then finds out again what is in RAM.
//!
//! With a recording, such as a minute of the busy testbed
//! (`MLV_HEAP_LOOP=1 heap-workers` under `memlive record`), it then opens the
//! recording as `memlive replay` does and draws whole frames of 250 × 70 in
//! the site mode, on the page with the most live blocks at the recording's
//! end: at 16 B a cell, malloc's granule, and at 4 KiB.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use mlv_core::memory::MemoryReader;
use mlv_core::pages::{PAGE_SIZE, PageFlags, PageRun};
use mlv_core::vma::classify;
use mlv_core::{Body, Event, Message, Perms, Source, Vma};
use mlv_format::{Player, Reader};
use mlv_tui::palette::ColorMode;
use mlv_tui::squares::SquareSize;
use mlv_tui::{App, TargetSummary, ui};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent};

const GIB: u64 = 1 << 30;
const BASE: u64 = 0x7f00_0000_0000;

fn scan_event() -> Event {
    let present = PageFlags(PageFlags::PRESENT);
    let mut runs: Vec<PageRun> = (0..GIB / PAGE_SIZE / 2)
        .map(|i| BASE + 2 * i * PAGE_SIZE)
        .map(|s| PageRun { start: s, end: s + PAGE_SIZE, flags: present })
        .collect();
    runs.push(PageRun {
        start: BASE + GIB,
        end: BASE + 10 * GIB,
        flags: PageFlags(PageFlags::PRESENT | PageFlags::ZERO),
    });
    Event::new(2, Source::PageScan, Body::PageRuns { start: BASE, end: BASE + 10 * GIB, runs })
}

fn main() {
    let perms = Perms::parse("rw-p").unwrap();
    let vma = Vma {
        start: BASE,
        end: BASE + 10 * GIB,
        perms,
        offset: 0,
        dev: (0, 0),
        inode: 0,
        name: None,
        kind: classify(perms, 0, None),
    };
    let mut app = App::new(TargetSummary::default());
    app.truecolor = true;
    app.ingest(Message::Events(vec![Event::new(1, Source::ProcPoll, Body::map(vma))]));

    let scan = scan_event();
    let t = Instant::now();
    const SCANS: u32 = 5;
    for _ in 0..SCANS {
        app.apply_live(scan.clone());
    }
    println!("apply one 10 GiB scan (131 073 runs): {:?}", t.elapsed() / SCANS);

    let mut term = Terminal::new(TestBackend::new(200, 60)).unwrap();
    let cases: [(&str, Option<u64>, bool, bool); 6] = [
        ("fit (whole mapping on screen)", None, false, false),
        ("1 MiB cells", Some(1 << 20), false, false),
        ("64 KiB cells", Some(64 << 10), false, false),
        ("4 KiB cells", Some(4 << 10), false, false),
        ("4 KiB cells, dense", Some(4 << 10), true, false),
        ("4 KiB cells, Hilbert", Some(4 << 10), false, true),
    ];
    for (label, bytes, dense, hilbert) in cases {
        app.grid.fit = bytes.is_none();
        app.grid.bytes_per_cell = bytes.unwrap_or(app.grid.bytes_per_cell);
        app.grid.size = if dense { SquareSize::Dense } else { SquareSize::Normal };
        app.grid.hilbert = hilbert;
        (app.grid.top_line, app.grid.top_addr) = (0, None);
        app.grid.cursor = Some(BASE);
        const FRAMES: u32 = 30;
        term.draw(|f| ui::draw(f, &mut app)).unwrap();
        let t = Instant::now();
        for _ in 0..FRAMES {
            term.draw(|f| ui::draw(f, &mut app)).unwrap();
        }
        let per = t.elapsed() / FRAMES;
        println!("{label:<32} {per:>10.2?} per frame  (~{:.0} fps possible)", 1.0 / per.as_secs_f64());
    }
    app.grid.hilbert = false;
    app.grid.size = SquareSize::Normal;
    both_views("200x60, 131 072 runs", &mut app, &mut term);
    heap_of_blocks();
    churned_heap();
    large_heap();
    if let Some(path) = std::env::args().nth(1) {
        recording(&path);
    }
}

/// Frames of a heap of 311 473 blocks over 256 MiB.
fn heap_of_blocks() {
    const BLOCKS: u64 = 311_473;
    const SPAN: u64 = 256 << 20;
    let perms = Perms::parse("rw-p").unwrap();
    let vma = Vma {
        start: BASE,
        end: BASE + SPAN,
        perms,
        offset: 0,
        dev: (0, 0),
        inode: 0,
        name: None,
        kind: classify(perms, 0, None),
    };
    let present = PageFlags(PageFlags::PRESENT);
    let runs = vec![PageRun { start: BASE, end: BASE + SPAN, flags: present }];
    let mut events = vec![
        Event::new(1, Source::ProcPoll, Body::map(vma)),
        Event::new(1, Source::PageScan, Body::PageRuns { start: BASE, end: BASE + SPAN, runs }),
        Event::new(1, Source::Agent, Body::HeapTraced { from_start: true }),
    ];
    for id in 1..=48u32 {
        let names = vec!["malloc".into(), format!("Site{}::make()", id % 20).into()];
        events.push(Event::new(1, Source::Agent, Body::StackNames { id, names }));
    }
    // Sizes mostly small, some up to 2 KiB and a few up to 8 KiB, with
    // free chunks between blocks, so that the blocks spread over the span.
    let mut rng = 0x2545_f491_4f6c_dd1du64;
    let mut next = |n: u64| {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng % n
    };
    let mut chunk = BASE;
    for i in 0..BLOCKS {
        let size = match next(20) {
            0..=13 => 16 + next(240),
            14..=18 => 256 + next(1792),
            _ => 2048 + next(6144),
        };
        let (tid, stack) = (100 + next(8) as u32, 1 + next(48) as u32);
        let e = Event { ts_ns: 2 + i, tid, src: Source::Agent, body: Body::Alloc { addr: chunk + 16, size, stack } };
        events.push(e);
        chunk += (size + 8).div_ceil(16) * 16 + 16 * next(26);
    }
    assert!(chunk <= BASE + SPAN, "the blocks fit the mapping");
    let mut app = App::new(TargetSummary::default());
    app.truecolor = true;
    app.ingest(Message::Events(events));
    println!(
        "a heap of {} blocks over {} MiB, its last block ending {:.1} MiB in",
        app.view().heap().len(),
        SPAN >> 20,
        (chunk - BASE) as f64 / 1048576.0
    );
    let mut term = Terminal::new(TestBackend::new(250, 70)).unwrap();
    let cases = [
        ("250x70, overview, site mode", None, ColorMode::Site),
        ("250x70, overview, thread mode", None, ColorMode::Thread),
        ("250x70, 4 KiB cells, site mode", Some(PAGE_SIZE), ColorMode::Site),
    ];
    for (label, bytes, mode) in cases {
        app.grid.fit = bytes.is_none();
        app.grid.bytes_per_cell = bytes.unwrap_or(app.grid.bytes_per_cell);
        app.color_mode = mode;
        (app.grid.top_line, app.grid.top_addr) = (0, None);
        app.grid.cursor = Some(BASE);
        const FRAMES: u32 = 30;
        term.draw(|f| ui::draw(f, &mut app)).unwrap();
        let t = Instant::now();
        for _ in 0..FRAMES {
            term.draw(|f| ui::draw(f, &mut app)).unwrap();
        }
        let per = t.elapsed() / FRAMES;
        let cell = mlv_core::units::format_size(app.grid.bytes_per_cell);
        println!("{label:<32} {per:>10.2?} per frame  (~{:.0} fps possible), {cell} a cell", 1.0 / per.as_secs_f64());
    }
    app.memory = Some(Box::new(Pointers { base: BASE, span: SPAN }));
    app.color_mode = ColorMode::Site;
    app.grid.fit = false;
    app.grid.bytes_per_cell = 16;
    app.jump_to(BASE + SPAN / 2);
    app.handle_key(KeyEvent::from(KeyCode::Char('x')));
    assert!(app.hex.is_some(), "the hex view is open");
    const FRAMES: u32 = 30;
    term.draw(|f| ui::draw(f, &mut app)).unwrap();
    let t = Instant::now();
    for _ in 0..FRAMES {
        term.draw(|f| ui::draw(f, &mut app)).unwrap();
    }
    let per = t.elapsed() / FRAMES;
    let label = "250x70, hex view, site mode";
    println!(
        "{label:<32} {per:>10.2?} per frame  (~{:.0} fps possible), every word a pointer",
        1.0 / per.as_secs_f64()
    );
}

/// Draws `FRAMES` frames of `app` on `term` after a first one, and prints
/// the time a frame took.
fn time_frames(label: &str, app: &mut App, term: &mut Terminal<TestBackend>) {
    const FRAMES: u32 = 10;
    term.draw(|f| ui::draw(f, app)).unwrap();
    let t = Instant::now();
    for _ in 0..FRAMES {
        term.draw(|f| ui::draw(f, app)).unwrap();
    }
    let per = t.elapsed() / FRAMES;
    let cell = mlv_core::units::format_size(app.grid.bytes_per_cell);
    println!("{label:<32} {per:>10.2?} per frame  (~{:.0} fps possible), {cell} a cell", 1.0 / per.as_secs_f64());
}

/// Draws the map and the view of the memory in RAM, fitted on the screen, with a scan
/// of one page before each frame, and prints the time that a frame took and the
/// longest took.
fn both_views(label: &str, app: &mut App, term: &mut Terminal<TestBackend>) {
    const FRAMES: u32 = 60;
    app.color_mode = ColorMode::Kind;
    app.grid.fit = true;
    for view in ["the map", "only in RAM"] {
        term.draw(|f| ui::draw(f, app)).unwrap();
        let (mut all, mut longest) = (Duration::ZERO, Duration::ZERO);
        for _ in 0..FRAMES {
            let (start, end) = (BASE, BASE + PAGE_SIZE);
            let runs = vec![PageRun { start, end, flags: PageFlags(PageFlags::PRESENT) }];
            let ts = app.view().last_ts_ns() + 1;
            app.ingest(Message::Events(vec![Event::new(ts, Source::PageScan, Body::PageRuns { start, end, runs })]));
            let t = Instant::now();
            term.draw(|f| ui::draw(f, app)).unwrap();
            let took = t.elapsed();
            (all, longest) = (all + took, longest.max(took));
        }
        let cell = mlv_core::units::format_size(app.grid.bytes_per_cell);
        println!("{label}, {view:<11} {:>10.2?} per frame, the longest {longest:.2?}, {cell} a cell", all / FRAMES);
        app.handle_key(KeyEvent::from(KeyCode::Char('U')));
    }
}

/// Frames of the heap that ingest_bench's churn leaves.
fn churned_heap() {
    let threads = 4u64;
    let pairs = 2_000_000u64;
    let mut events = Vec::with_capacity(2 * pairs as usize + 1);
    events.push(Event::new(0, Source::Agent, Body::HeapTraced { from_start: true }));
    let mut slots = vec![0u64; (threads * 64) as usize];
    let (mut next_addr, mut ts, mut rng) = (0x5555_0000_0000u64, 1_000u64, 0x1234_5678u64);
    for i in 0..pairs {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let t = i % threads;
        let k = (t * 64 + (rng % 64)) as usize;
        ts += 150;
        let tid = t as u32 + 1;
        if slots[k] != 0 {
            let body = Body::Free { addr: slots[k], size: None, stack: mlv_core::heap::NO_STACK };
            events.push(Event { ts_ns: ts, tid, src: Source::Agent, body });
        }
        next_addr += 256;
        slots[k] = next_addr;
        let body = Body::Alloc { addr: next_addr, size: 16 + rng % 200, stack: (rng % 5) as u32 + 1 };
        events.push(Event { ts_ns: ts + 75, tid, src: Source::Agent, body });
    }
    let mut app = App::new(TargetSummary::default());
    app.truecolor = true;
    // Flashes note every change from the start, so that turning them on
    // finds the last second's.
    app.grid.flashes = true;
    for batch in events.chunks(8192) {
        app.ingest(Message::Events(batch.to_vec()));
    }
    let perms = Perms::parse("rw-p").unwrap();
    let (start, end) = (0x5555_0000_0000u64, 0x5555_0000_0000u64 + (pairs << 8) + (1 << 20));
    let vma = Vma { start, end, perms, offset: 0, dev: (0, 0), inode: 0, name: None, kind: classify(perms, 0, None) };
    app.ingest(Message::Events(vec![Event::new(1, Source::ProcPoll, Body::map(vma))]));
    println!(
        "a churned heap of {} live blocks over {} MiB, {} changes in the last second",
        app.view().heap().len(),
        (end - start) >> 20,
        app.flashes.len()
    );
    let mut term = Terminal::new(TestBackend::new(200, 60)).unwrap();
    app.grid.fit = true;
    for on in [false, true] {
        app.grid.flashes = on;
        let label = if on { "200x60, churned, flashes on" } else { "200x60, churned, flashes off" };
        time_frames(label, &mut app, &mut term);
    }
    // Cells of 64 KiB, under which each page's latest change counts.
    app.grid.fit = false;
    app.grid.bytes_per_cell = 64 << 10;
    app.jump_to(start);
    time_frames("200x60, churned, 64 KiB, flashes", &mut app, &mut term);
}

/// Frames of 4 GiB of heap holding 4 million blocks.
fn large_heap() {
    const BLOCKS: u64 = 4_000_000;
    const SPAN: u64 = 4 * GIB;
    let perms = Perms::parse("rw-p").unwrap();
    let vma = Vma {
        start: BASE,
        end: BASE + SPAN,
        perms,
        offset: 0,
        dev: (0, 0),
        inode: 0,
        name: None,
        kind: classify(perms, 0, None),
    };
    let present = PageFlags(PageFlags::PRESENT);
    let runs = vec![PageRun { start: BASE, end: BASE + SPAN, flags: present }];
    let mut events = vec![
        Event::new(1, Source::ProcPoll, Body::map(vma)),
        Event::new(1, Source::PageScan, Body::PageRuns { start: BASE, end: BASE + SPAN, runs }),
        Event::new(1, Source::Agent, Body::HeapTraced { from_start: true }),
    ];
    for id in 1..=48u32 {
        let names = vec!["malloc".into(), format!("Site{}::make()", id % 20).into()];
        events.push(Event::new(1, Source::Agent, Body::StackNames { id, names }));
    }
    let mut app = App::new(TargetSummary::default());
    app.truecolor = true;
    let mut rng = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = |n: u64| {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng % n
    };
    let (mut chunk, mut ts) = (BASE, 2u64);
    let mut crossing = 0u64;
    for _ in 0..BLOCKS {
        let size = match next(20) {
            0..=11 => 16 + next(240),
            12..=17 => 256 + next(1792),
            _ => 2048 + next(2048),
        };
        let (tid, stack) = (100 + next(8) as u32, 1 + next(48) as u32);
        // One block in four has a block before it that is freed at once.
        if next(4) == 0 {
            let addr = chunk + 16;
            let alloc = Body::Alloc { addr, size, stack };
            events.push(Event { ts_ns: ts, tid, src: Source::Agent, body: alloc });
            let free = Body::Free { addr, size: None, stack: mlv_core::heap::NO_STACK };
            events.push(Event { ts_ns: ts + 1, tid, src: Source::Agent, body: free });
            ts += 2;
            chunk += (size + 8).div_ceil(16) * 16;
        }
        let addr = chunk + 16;
        crossing += (addr / PAGE_SIZE != (addr + size - 1) / PAGE_SIZE) as u64;
        events.push(Event { ts_ns: ts, tid, src: Source::Agent, body: Body::Alloc { addr, size, stack } });
        ts += 1;
        chunk += (size + 8).div_ceil(16) * 16 + 16 * next(8);
        if events.len() >= 1 << 16 {
            app.ingest(Message::Events(std::mem::take(&mut events)));
        }
    }
    app.ingest(Message::Events(events));
    assert!(chunk <= BASE + SPAN, "the blocks fit the mapping");
    println!(
        "a heap of {} blocks over {} GiB, {crossing} of them crossing into the next page, its last block ending \
         {:.2} GiB in",
        app.view().heap().len(),
        SPAN / GIB,
        (chunk - BASE) as f64 / GIB as f64
    );
    let mut term = Terminal::new(TestBackend::new(250, 70)).unwrap();
    app.grid.fit = true;
    for (label, mode) in [
        ("250x70, 4 GiB, kind mode", ColorMode::Kind),
        ("250x70, 4 GiB, age mode", ColorMode::Age),
        ("250x70, 4 GiB, site mode", ColorMode::Site),
        ("250x70, 4 GiB, thread mode", ColorMode::Thread),
    ] {
        app.color_mode = mode;
        time_frames(label, &mut app, &mut term);
    }
    both_views("250x70, 4 GiB", &mut app, &mut term);
}

/// Memory in which every word points somewhere into `[base, base + span)`.
struct Pointers {
    base: u64,
    span: u64,
}

impl MemoryReader for Pointers {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize, String> {
        for (i, word) in buf.chunks_mut(8).enumerate() {
            let at = addr + 8 * i as u64;
            let target = self.base + at.wrapping_mul(0x9e37_79b9_7f4a_7c15) % self.span;
            word.copy_from_slice(&target.to_le_bytes()[..word.len()]);
        }
        Ok(buf.len())
    }
}

/// Frames of a recording's heap, at 16 B and 4 KiB a cell.
fn recording(path: &str) {
    let target = TargetSummary { pid: 0, name: "replay".into(), ..TargetSummary::default() };
    let t = Instant::now();
    let reader = Reader::open(path.as_ref()).expect("opening the recording");
    let mut app = App::new(target).replaying(Player::new(reader));
    println!("opened {path} in {:.2?}", t.elapsed());
    app.truecolor = true;
    app.color_mode = ColorMode::Site;
    let mut per_page: HashMap<u64, usize> = HashMap::new();
    for (addr, _) in app.view().heap().allocations() {
        *per_page.entry(addr / PAGE_SIZE).or_default() += 1;
    }
    let (page, blocks) = per_page.into_iter().max_by_key(|&(_, n)| n).expect("a recording with live heap blocks");
    let busiest = page * PAGE_SIZE;
    println!("the busiest page, {busiest:#x}, holds {blocks} live blocks");
    let mut term = Terminal::new(TestBackend::new(250, 70)).unwrap();
    for (label, bytes) in [("250x70, 16 B cells, site mode", 16), ("250x70, 4 KiB cells, site mode", PAGE_SIZE)] {
        app.grid.fit = false;
        app.grid.bytes_per_cell = bytes;
        app.jump_to(busiest);
        const FRAMES: u32 = 30;
        term.draw(|f| ui::draw(f, &mut app)).unwrap();
        let t = Instant::now();
        for _ in 0..FRAMES {
            term.draw(|f| ui::draw(f, &mut app)).unwrap();
        }
        let per = t.elapsed() / FRAMES;
        println!("{label:<32} {per:>10.2?} per frame  (~{:.0} fps possible)", 1.0 / per.as_secs_f64());
    }
}
