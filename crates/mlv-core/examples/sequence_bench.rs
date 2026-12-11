//! How fast the sequencer puts events in order: four collectors deliver
//! batches of 512 events, each in its own order, as the preload agent's
//! rings do, and the window holds 60 ms of a stream of 4 M events per
//! second. Each release goes into the same vector, emptied once checked,
//! as the sequencer's thread hands each message on: keeping all 8 million
//! events (704 MB) would add a third to the time, in page faults and
//! writes. `cargo run --release -p mlv-core --example sequence_bench`.

use std::time::Instant;

use mlv_core::sequencer::{DEFAULT_WINDOW_NS, Sequencer};
use mlv_core::{Body, Event, Source};

fn main() {
    let total = 8_000_000u64;
    let batch = 512u64;
    // 4 M events per second: 250 ns apart, in the stream's own time.
    let gap = 250u64;
    let mut events = Vec::with_capacity(total as usize);
    for i in 0..total / batch {
        let source = i % 4;
        for j in 0..batch {
            // The four sources interleave in time; each batch is in order.
            let ts = 1_000_000 + ((i / 4) * batch + j) * 4 * gap + source * gap;
            let body = if j % 2 == 0 {
                Body::Free { addr: j, size: None, stack: mlv_core::heap::NO_STACK }
            } else {
                Body::Alloc { addr: j, size: 32, stack: 1 }
            };
            events.push(Event::new(ts, Source::Agent, body));
        }
    }
    let mut s = Sequencer::new(DEFAULT_WINDOW_NS);
    let mut out = Vec::new();
    let mut seen = Seen::default();
    let start = Instant::now();
    for (k, e) in events.into_iter().enumerate() {
        // Each batch arrives 1 ms after its newest event was stamped.
        let now = e.ts_ns + 1_000_000;
        s.push(e, now);
        if k as u64 % batch == batch - 1 {
            s.release(now, &mut out);
            seen.take(&mut out);
        }
    }
    s.flush(&mut out);
    seen.take(&mut out);
    let secs = start.elapsed().as_secs_f64();
    assert!(!seen.out_of_order, "released out of order");
    assert_eq!(seen.count, total, "every event released once");
    println!(
        "{} events in {secs:.2} s: {:.0} ns each, {:.1} M events/s",
        seen.count,
        secs * 1e9 / seen.count as f64,
        seen.count as f64 / secs / 1e6
    );
}

/// What the releases gave: how many events, and whether one came before
/// the event released ahead of it.
#[derive(Default)]
struct Seen {
    count: u64,
    last_ns: u64,
    out_of_order: bool,
}

impl Seen {
    /// Takes in what one release put in `out`, and empties it.
    fn take(&mut self, out: &mut Vec<Event>) {
        for e in out.iter() {
            self.out_of_order |= e.ts_ns < self.last_ns;
            self.last_ns = e.ts_ns;
        }
        self.count += out.len() as u64;
        out.clear();
    }
}
