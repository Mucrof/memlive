//! How fast the interface takes in allocation events: `App::ingest`, which
//! applies each event to the live model and observes it for the timeline,
//! against applying the events to a model alone. A churn of 4 threads,
//! each keeping 64 blocks and replacing one per call, as in mlv-core's
//! `apply_bench`. `cargo run --release -p mlv-tui --example ingest_bench`.

use std::time::Instant;

use mlv_core::{Body, Event, Message, Model, Source};
use mlv_tui::{App, TargetSummary, ui};
use ratatui::Terminal;
use ratatui::backend::TestBackend;

fn churn(pairs: u64) -> Vec<Event> {
    let threads = 4u64;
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
            events.push(Event {
                ts_ns: ts,
                tid,
                src: Source::Agent,
                body: Body::Free { addr: slots[k], size: None, stack: mlv_core::heap::NO_STACK },
            });
        }
        next_addr += 256;
        slots[k] = next_addr;
        let body = Body::Alloc { addr: next_addr, size: 16 + rng % 200, stack: (rng % 5) as u32 + 1 };
        events.push(Event { ts_ns: ts + 75, tid, src: Source::Agent, body });
    }
    events
}

fn main() {
    let events = churn(2_000_000);
    let n = events.len();
    for round in 0..3 {
        let mut m = Model::default();
        let start = Instant::now();
        for e in &events {
            m.apply_ref(e);
        }
        let model = start.elapsed().as_secs_f64() * 1e9 / n as f64;
        let mut app = App::new(TargetSummary::default());
        let start = Instant::now();
        for batch in events.chunks(8192) {
            app.ingest(Message::Events(batch.to_vec()));
        }
        let total = start.elapsed().as_secs_f64() * 1e9 / n as f64;
        // Copying the batches is part of the second figure: measure it.
        let start = Instant::now();
        let mut kept = 0;
        for batch in events.chunks(8192) {
            kept += std::hint::black_box(batch.to_vec()).len();
        }
        let copy = start.elapsed().as_secs_f64() * 1e9 / n as f64;
        // With the map's flashes on (`F`), which note every change.
        let mut app = App::new(TargetSummary::default());
        app.grid.flashes = true;
        let start = Instant::now();
        for batch in events.chunks(8192) {
            app.ingest(Message::Events(batch.to_vec()));
        }
        let flashing = start.elapsed().as_secs_f64() * 1e9 / n as f64;
        println!(
            "round {round}: {n} events ({kept}); model alone {model:.0} ns per event, ingest {total:.0} ns \
             ({copy:.0} of which copying the batches), {flashing:.0} ns with flashes ({} ranges kept)",
            app.flashes.len()
        );
        // Drawing the whole heap on one screen, with and without them.
        let perms = mlv_core::Perms::parse("rw-p").unwrap();
        let (start, end) = (0x5555_0000_0000u64, 0x5555_0000_0000u64 + (2_000_000 << 8) + (1 << 20));
        let vma = mlv_core::Vma {
            start,
            end,
            perms,
            offset: 0,
            dev: (0, 0),
            inode: 0,
            name: None,
            kind: mlv_core::VmaKind::Anon,
        };
        app.ingest(Message::Events(vec![Event::new(1, Source::ProcPoll, Body::map(vma))]));
        let mut term = Terminal::new(TestBackend::new(200, 60)).unwrap();
        for on in [false, true] {
            app.grid.flashes = on;
            term.draw(|f| ui::draw(f, &mut app)).unwrap();
            let start = Instant::now();
            for _ in 0..10 {
                term.draw(|f| ui::draw(f, &mut app)).unwrap();
            }
            println!("  a frame of the heap, flashes {}: {:?}", if on { "on" } else { "off" }, start.elapsed() / 10);
        }
    }
}
