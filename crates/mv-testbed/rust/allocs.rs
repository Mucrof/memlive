//! A Rust program whose global allocator is an allocator crate's, for
//! mviewer's tests: `on-mimalloc` uses the `mimalloc` crate, `on-jemalloc` the
//! `tikv-jemallocator` crate. Each links its allocator into the program, whose
//! allocations then go to it directly, never through malloc.
//!
//! Started with the path of a file to write: it prints "ready" and waits
//! for a line on its input (an empty input goes on at once), allocates at
//! five sites, frees half of each site's blocks, and writes the bytes and
//! blocks each site still holds to the file, as lines `site NAME BYTES
//! BLOCKS`. Then it exits at once, freeing nothing, so that what it holds
//! is what a recording of it ends with.

use std::alloc::{Layout, alloc, alloc_zeroed, dealloc};
use std::io::BufRead;

const ROUNDS: usize = 200;

/// A tree node of 48 bytes: `Box::new`.
struct Node {
    _words: [u64; 6],
}

#[inline(never)]
fn make_node(i: usize) -> Box<Node> {
    Box::new(Node { _words: [i as u64; 6] })
}

/// `Vec::with_capacity`, of 1000 to 1600 bytes.
#[inline(never)]
fn make_buffer(i: usize) -> Vec<u8> {
    Vec::with_capacity(1000 + i % 7 * 100)
}

/// Zeroed memory, as `vec![0; n]` takes it.
#[inline(never)]
fn make_zeroed(i: usize) -> (*mut u8, Layout) {
    let layout = Layout::from_size_align(512 + i % 5 * 64, 8).unwrap();
    // SAFETY: the layout's size is not zero.
    (unsafe { alloc_zeroed(layout) }, layout)
}

/// Aligned to 64 bytes, beyond what malloc gives.
#[inline(never)]
fn make_aligned(i: usize) -> (*mut u8, Layout) {
    let layout = Layout::from_size_align(200 + i % 3 * 8, 64).unwrap();
    // SAFETY: the layout's size is not zero.
    (unsafe { alloc(layout) }, layout)
}

/// A vector grown three times to an exact capacity: reallocations.
#[inline(never)]
fn grow_block(i: usize) -> Vec<u8> {
    let mut v: Vec<u8> = Vec::with_capacity(64);
    for size in [128, 512, 2048 + i % 4 * 256] {
        v.reserve_exact(size);
    }
    v
}

pub fn main() {
    let report = std::env::args().nth(1).expect("usage: on-ALLOCATOR REPORT-FILE");
    println!("ready");
    let mut line = String::new();
    let _ = std::io::stdin().lock().read_line(&mut line);
    let mut nodes: Vec<Option<Box<Node>>> = Vec::with_capacity(ROUNDS);
    let mut buffers: Vec<Option<Vec<u8>>> = Vec::with_capacity(ROUNDS);
    let mut zeroed: Vec<Option<(*mut u8, Layout)>> = Vec::with_capacity(ROUNDS);
    let mut aligned: Vec<Option<(*mut u8, Layout)>> = Vec::with_capacity(ROUNDS);
    let mut grown: Vec<Option<Vec<u8>>> = Vec::with_capacity(ROUNDS);
    for i in 0..ROUNDS {
        nodes.push(Some(make_node(i)));
        buffers.push(Some(make_buffer(i)));
        zeroed.push(Some(make_zeroed(i)));
        aligned.push(Some(make_aligned(i)));
        grown.push(Some(grow_block(i)));
    }
    // Every other block of each site goes.
    for i in (0..ROUNDS).step_by(2) {
        nodes[i] = None;
        buffers[i] = None;
        grown[i] = None;
        for raw in [zeroed[i].take(), aligned[i].take()].into_iter().flatten() {
            // SAFETY: allocated with this layout, freed once.
            unsafe { dealloc(raw.0, raw.1) };
        }
    }
    let sum = |sizes: &mut dyn Iterator<Item = usize>| sizes.fold((0, 0), |(b, n), s| (b + s, n + 1));
    let sites = [
        ("make_node", sum(&mut nodes.iter().flatten().map(|_| size_of::<Node>()))),
        ("make_buffer", sum(&mut buffers.iter().flatten().map(Vec::capacity))),
        ("make_zeroed", sum(&mut zeroed.iter().flatten().map(|r| r.1.size()))),
        ("make_aligned", sum(&mut aligned.iter().flatten().map(|r| r.1.size()))),
        ("grow_block", sum(&mut grown.iter().flatten().map(Vec::capacity))),
    ];
    let text: String = sites.iter().map(|(name, (bytes, blocks))| format!("site {name} {bytes} {blocks}\n")).collect();
    std::fs::write(&report, text).expect("writing the report");
    // What is held stays held: no destructor runs.
    std::process::exit(0);
}
