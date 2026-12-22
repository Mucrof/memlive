//! How fast the model applies allocation events: a churn of 4 threads,
//! each keeping 64 blocks and replacing one per call, as a program that
//! allocates in a tight loop does. `cargo run --release -p mlv-core --example
//! apply_bench`.

use std::time::Instant;

use mlv_core::{Body, Event, Model, Source};

fn main() {
    let threads = 4u64;
    let pairs = 2_000_000u64;
    let mut events = Vec::with_capacity(2 * pairs as usize);
    let mut slots = vec![0u64; (threads * 64) as usize];
    let mut next_addr = 0x5555_0000_0000u64;
    let mut free_list: Vec<u64> = Vec::new();
    let mut ts = 1_000u64;
    let mut rng = 0x1234_5678u64;
    for i in 0..pairs {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let t = i % threads;
        let k = (t * 64 + (rng % 64)) as usize;
        ts += 10;
        if slots[k] != 0 {
            events.push(Event {
                ts_ns: ts,
                tid: t as u32 + 1,
                src: Source::Agent,
                body: Body::Free { addr: slots[k], size: None, stack: mlv_core::heap::NO_STACK },
            });
            free_list.push(slots[k]);
        }
        ts += 10;
        // Reuse freed addresses as malloc does.
        let addr = if free_list.len() > 32 {
            free_list.swap_remove((rng as usize >> 8) % free_list.len())
        } else {
            next_addr += 256;
            next_addr
        };
        slots[k] = addr;
        let size = 16 + rng % 200;
        events.push(Event {
            ts_ns: ts,
            tid: t as u32 + 1,
            src: Source::Agent,
            body: Body::Alloc { addr, size, stack: (rng % 5) as u32 + 1 },
        });
    }
    heap_only(&events);
    let mut m = Model::default();
    m.apply(Event::new(0, Source::Agent, Body::HeapTraced { from_start: true }));
    let n = events.len();
    let start = Instant::now();
    for e in events {
        m.apply(e);
    }
    let s = start.elapsed().as_secs_f64();
    println!(
        "{n} events in {s:.2} s: {:.2} M events/s ({:.0} ns each); {} live",
        n as f64 / s / 1e6,
        s * 1e9 / n as f64,
        m.heap().len()
    );
}

#[allow(dead_code)]
fn heap_only(events: &[Event]) {
    let mut h = mlv_core::heap::Heap::default();
    h.restart(0);
    let start = Instant::now();
    for e in events {
        match e.body {
            Body::Alloc { addr, size, stack } => {
                h.alloc(addr, size, e.tid, stack, e.ts_ns);
            }
            Body::Free { addr, size, .. } => h.free(addr, size, e.tid, e.ts_ns),
            _ => {}
        }
    }
    let s = start.elapsed().as_secs_f64();
    println!(
        "heap only: {:.0} ns per event; event is {} bytes",
        s * 1e9 / events.len() as f64,
        std::mem::size_of::<Event>()
    );
}
