//! What the model costs per live heap block (about 50 bytes per block and 16
//! per page touched): blocks packed 64 bytes apart, blocks a page apart, and
//! blocks of 1 MiB, measured as the growth of this process's resident memory.
//! The `stacks` case gives the cost of call stacks' names instead: 50 000
//! stacks of 16 frames, named from 5 000 functions, in the model and in a
//! keyframe. `cargo run --release -p mlv-core --example memory_bench
//! [BLOCKS] [packed|sparse|large|stacks]`.

use std::sync::Arc;

use mlv_core::{Body, Event, Model, Source};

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

/// The names of 50 000 stacks of 16 frames, from 5 000 functions of 40 to
/// 100 characters, as C++ names are: what the names cost the model a stack,
/// as the growth of resident memory once the stacks, named, are named
/// (the names' text is made before, as the symbolizer would hold it), and
/// what they add to a keyframe of the model.
fn stacks() {
    const STACKS: u32 = 50_000;
    const FRAMES: u64 = 16;
    let functions: Vec<Arc<str>> = (0..5_000)
        .map(|i| Arc::from(format!("ns::Type{i}::method{}<{}>(int)", i % 97, "T".repeat(20 + i % 60))))
        .collect();
    // A stack's frames: a few hot functions inside, the rest by its id.
    let names_of = |id: u32| -> Vec<Arc<str>> {
        (0..FRAMES).map(|f| functions[((u64::from(id) * 7919 + f * f * 104_729) % 5_000) as usize].clone()).collect()
    };
    let unnamed = || {
        let mut m = Model::default();
        for id in 1..=STACKS {
            let frames = (0..FRAMES).map(|f| 0x5555_0000_0000 + u64::from(id) * 0x40 + f * 0x1_0000).collect();
            m.apply(Event::new(1, Source::Agent, Body::Stack { id, frames, cut: false }));
        }
        m
    };
    let mut m = unnamed();
    let before = rss();
    for id in 1..=STACKS {
        m.apply(Event::new(2, Source::Agent, Body::StackNames { id, names: names_of(id) }));
    }
    let grew = rss().saturating_sub(before) as f64;
    // Encoded only now: the memory an encoding frees would be reused by
    // the names, and hide their cost.
    let named = postcard::to_stdvec(&m).unwrap().len();
    let unnamed = postcard::to_stdvec(&unnamed()).unwrap().len();
    println!(
        "{STACKS} stacks of {FRAMES} frames, {} names: {:.1} B of names a stack in the model, {:.2} MB of names in a keyframe ({:.1} B a frame)",
        m.heap().stack_names().len(),
        grew / f64::from(STACKS),
        (named - unnamed) as f64 / 1e6,
        (named - unnamed) as f64 / (f64::from(STACKS) * FRAMES as f64),
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let n: u64 = args.get(1).map_or(1_000_000, |a| a.parse().unwrap());
    // Each case runs in a process of its own: memory a case frees stays
    // with this process's allocator, and the next case would reuse it
    // without its resident size growing (which made the sparse case look
    // much cheaper than it is when it followed the packed one).
    match args.get(2).map(String::as_str) {
        Some("packed") => measure("packed (64 B apart)", n, 64, 48),
        Some("sparse") => measure("sparse (a page apart)", n, 4096, 48),
        Some("large") => measure("1 MiB blocks", (n / 100).max(10), 1 << 20, 1 << 20),
        Some("stacks") => stacks(),
        _ => {
            for case in ["packed", "sparse", "large"] {
                let status = std::process::Command::new(&args[0]).args([n.to_string(), case.to_string()]).status();
                assert!(status.is_ok_and(|s| s.success()), "the {case} case failed");
            }
        }
    }
}
