//! Measures how long the interface needs to draw one frame of a large
//! process, and how long applying one residency scan to the model takes.
//!
//! Usage: `cargo run --release -p mlv-tui --example render_bench`
//!
//! The model imitates a large, sparse program: one 10 GiB mapping whose first
//! GiB has every other page resident (131 072 separate runs) and whose other 9
//! GiB map the zero page.

use std::time::Instant;

use mlv_core::pages::{PAGE_SIZE, PageFlags, PageRun};
use mlv_core::vma::classify;
use mlv_core::{Body, Event, Message, Perms, Source, Vma};
use mlv_tui::{App, TargetSummary, ui};
use ratatui::Terminal;
use ratatui::backend::TestBackend;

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
        app.grid.dense = dense;
        app.grid.hilbert = hilbert;
        app.grid.top_line = 0;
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
}
