//! What the model costs per live heap block (about 50 bytes per block and 16
//! per page touched): blocks packed 64 bytes apart, blocks a page apart, and
//! blocks of 1 MiB, measured as the growth of this process's resident memory.
//! `cargo run --release -p mv-core --example memory_bench [BLOCKS]`.

use mv_core::{Body, Event, Model, Source};

fn rss() -> u64 {
    let statm = std::fs::read_to_string("/proc/self/statm").unwrap_or_default();
    statm.split_whitespace().nth(1).and_then(|p| p.parse::<u64>().ok()).unwrap_or(0) * 4096
}

fn measure(label: &str, blocks: u64, spacing: u64, size: u64) {
    let before = rss();
    let mut m = Model::default();
    m.apply(Event::new(1, Source::Agent, Body::HeapTraced { from_start: true }));
    let base = 0x7f00_0000_0000u64;
    for i in 0..blocks {
        let e = Event {
            ts_ns: 10 + i,
            tid: 1,
            src: Source::Agent,
            body: Body::Alloc { addr: base + i * spacing, size, stack: 1 + (i % 7) as u32 },
        };
        m.apply_ref(&e);
    }
    let grew = rss().saturating_sub(before) as f64;
    let pages = (blocks * size).div_ceil(4096) as f64;
    println!(
        "{label:<28} {blocks:>9} blocks: {:>7.1} B per block, {:>6.1} B per page covered",
        grew / blocks as f64,
        grew / pages
    );
    drop(m);
}

fn main() {
    let n: u64 = std::env::args().nth(1).map_or(1_000_000, |a| a.parse().unwrap());
    measure("packed (64 B apart)", n, 64, 48);
    measure("sparse (a page apart)", n, 4096, 48);
    measure("1 MiB blocks", (n / 100).max(10), 1 << 20, 1 << 20);
}
