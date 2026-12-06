//! Measures how long parsing and diffing a `/proc/<pid>/maps` snapshot take.
//!
//! Usage:
//! `cargo run --release -p mlv-proc --example parse_bench -- <maps file>`
//!
//! Capture a large maps file first, e.g. `cp /proc/<pid>/maps big-maps.txt`
//! for a process with tens of thousands of mappings.

use std::hint::black_box;
use std::time::Instant;

const ROUNDS: u32 = 20;

fn main() {
    let Some(path) = std::env::args().nth(1) else {
        eprintln!("usage: parse_bench <maps file>");
        std::process::exit(2);
    };
    let text = std::fs::read_to_string(&path).expect("reading the maps file");

    let start = Instant::now();
    let mut count = 0;
    for _ in 0..ROUNDS {
        count = black_box(mlv_proc::parse::parse_maps(&text).expect("parsing")).len();
    }
    let parse = start.elapsed() / ROUNDS;

    let snapshot = mlv_proc::parse::parse_maps(&text).expect("parsing");
    let start = Instant::now();
    for _ in 0..ROUNDS {
        black_box(mlv_core::reconcile::diff_vmas(&snapshot, &snapshot));
    }
    let diff = start.elapsed() / ROUNDS;

    println!("{count} mappings ({} KiB): parse {parse:?}, diff of identical snapshots {diff:?}", text.len() / 1024);
}
