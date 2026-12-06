//! How long opening a recording for replay takes, and a biography in it.
//!
//! `cargo run --release -p mlv-tui --example open_bench -- FILE`
//!
//! Times opening it as `memlive replay` does (the timeline from the
//! recording's summary if it has one), then a decode of every event, what
//! the opening did twice without a summary (once for the timeline, once
//! more applying them for the heap curve), then the biographies of a few
//! blocks live at the end, with the chunks the recording's touches let the
//! scan skip.

use std::time::Instant;

use mlv_format::{Player, Reader};
use mlv_tui::{App, TargetSummary};

fn main() {
    let path = std::env::args().nth(1).expect("usage: open_bench FILE");
    let target = TargetSummary {
        pid: 0,
        name: "replay".into(),
        cmdline: String::new(),
        launched: false,
        residency: String::new(),
        events: String::new(),
        parent: None,
        ..TargetSummary::default()
    };

    let t = Instant::now();
    let reader = Reader::open(path.as_ref()).expect("opening the recording");
    let chunks = reader.chunks().len();
    let summary = reader.reopen().ok().and_then(|mut r| r.summary()).map_or(0, |s| s.len());
    let app = App::new(target).replaying(Player::new(reader));
    let opened = t.elapsed();
    println!(
        "opened in {opened:.2?} ({chunks} chunks, summary of {summary} bytes, timeline of {} buckets)",
        app.timeline.events.len()
    );

    let mut player = Player::new(Reader::open(path.as_ref()).unwrap());
    let t = Instant::now();
    let mut events = 0u64;
    player.for_each_event(|_| events += 1).unwrap();
    println!("decoding all {events} events once: {:.2?}", t.elapsed());

    // Blocks live at the end, spread over the heap.
    let blocks: Vec<(u64, u64)> = {
        let heap = app.view().heap();
        let all: Vec<(u64, u64)> = heap.allocations().map(|(a, al)| (a, al.size.max(1))).collect();
        let step = (all.len() / 5).max(1);
        all.into_iter().step_by(step).take(5).collect()
    };
    for (addr, size) in blocks {
        let mut reader = Reader::open(path.as_ref()).unwrap();
        let t = Instant::now();
        let bio = mlv_format::biography::scan(&mut reader, addr, addr + size, |_| true).unwrap();
        println!(
            "biography of {addr:#x}+{size}: {:.2?}, {} events, {} of {} event chunks skipped",
            t.elapsed(),
            bio.total,
            bio.skipped_chunks,
            reader.chunks().iter().filter(|c| c.kind == mlv_format::ChunkKind::Events).count()
        );
    }
}
