//! The heap walker reads glibc's records in a program linked statically, which
//! does not say which glibc it carries and keeps its arena in its own data, in a
//! main arena whose memory is not contiguous (brk could not grow, so glibc took
//! mappings instead, or the program moved the break itself), and in blocks
//! mapped on their own between memory that the program mapped. In each, every
//! block the program says it holds must be a chunk in use with the usable size
//! malloc_usable_size gave, no part may be left out, every cached chunk's thread
//! must be known, and a block the program wrote to after it freed it must still
//! be a cached one. The program is the test's child, so no root is needed.
//! Needs gcc, and glibc's static library for the static program; without them
//! the tests say they skip.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdout, Command, Stdio};

use mlv_core::walk::{ChunkState, HeapWalk};
use mlv_testkit::{built, built_part};

/// The program, running: its output after "ready", the blocks it said it holds
/// (address, usable size), those of them that glibc mapped on their own, and the
/// one it wrote to after it freed it.
struct Running {
    child: Child,
    out: BufReader<ChildStdout>,
    blocks: BTreeMap<u64, u64>,
    mapped: BTreeSet<u64>,
    freed: u64,
}

impl Drop for Running {
    fn drop(&mut self) {
        // Closing its input ends it.
        drop(self.child.stdin.take());
        let _ = self.child.wait();
    }
}

/// Starts `program` with `args`, its glibc set by `tunables`, and waits until
/// it has its heap.
fn launch(program: &str, args: &[&str], tunables: &str) -> Running {
    let mut child = Command::new(program)
        .args(args)
        .env("GLIBC_TUNABLES", tunables)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("starting heap-cases");
    let mut out = BufReader::new(child.stdout.take().expect("piped"));
    let (mut blocks, mut mapped, mut freed) = (BTreeMap::new(), BTreeSet::new(), 0);
    let address = |word: &str| u64::from_str_radix(word.trim_start_matches("0x"), 16).expect("an address");
    let mut line = String::new();
    loop {
        line.clear();
        assert!(out.read_line(&mut line).expect("reading heap-cases") > 0, "heap-cases ended before it was ready");
        match line.split_whitespace().collect::<Vec<_>>().as_slice() {
            ["block", addr, usable] => {
                blocks.insert(address(addr), usable.parse().expect("a size"));
            }
            ["mapped", addr] => {
                mapped.insert(address(addr));
            }
            ["freed", addr] => freed = address(addr),
            ["ready"] => break,
            _ => {}
        }
    }
    Running { child, out, blocks, mapped, freed }
}

/// Every block held is a chunk in use of its usable size, and those mapped on
/// their own are the ones the program named; nothing was left out, malloc's
/// parameters were found, every cache has its thread, and the block freed is in
/// one.
fn check(walk: &HeapWalk, running: &Running) {
    let blocks = &running.blocks;
    assert!(walk.skipped.is_empty(), "parts not walked: {:?}", walk.skipped);
    assert!(walk.params.is_some(), "malloc's parameters were not found");
    let chunks: BTreeMap<u64, (u64, ChunkState)> =
        walk.chunks.iter().map(|c| (c.block(), (c.usable(), c.state))).collect();
    for (&addr, &usable) in blocks {
        match chunks.get(&addr) {
            Some(&(u, ChunkState::InUse | ChunkState::Mapped)) => assert_eq!(u, usable, "the block at {addr:#x}"),
            other => panic!("the block at {addr:#x} ({usable} bytes) is {other:?} in the walk"),
        }
    }
    let state = chunks.get(&running.freed).map(|c| c.1);
    assert!(matches!(state, Some(ChunkState::Tcache { .. })), "the block freed: {state:?}");
    let mapped = walk.chunks.iter().filter(|c| c.state == ChunkState::Mapped).map(|c| c.block()).collect();
    assert_eq!(running.mapped, mapped, "the blocks mapped on their own, as the program and the walk say");
    let unknown = walk
        .chunks
        .iter()
        .filter(|c| matches!(c.state, ChunkState::Tcache { tid: 0 } | ChunkState::TcacheStruct { tid: 0 }))
        .count();
    assert_eq!(unknown, 0, "cached chunks whose thread is not known");
    let caches = walk.chunks.iter().filter(|c| matches!(c.state, ChunkState::TcacheStruct { .. })).count();
    assert_eq!(caches, 3, "one cache per thread");
    assert!(walk.chunks.iter().any(|c| matches!(c.state, ChunkState::Tcache { .. })), "no cached chunk");
    assert!(walk.chunks.iter().any(|c| c.state == ChunkState::Binned), "no chunk in a bin");
}

/// Launches `program` with `args`, walks it and checks the walk; returns
/// the walk.
fn walk_case(program: &str, args: &[&str]) -> HeapWalk {
    walk_tuned(program, args, "")
}

/// [`walk_case`], the program's glibc set by `tunables`.
fn walk_tuned(program: &str, args: &[&str], tunables: &str) -> HeapWalk {
    let running = launch(program, args, tunables);
    let (_, walk) = mlv_proc::heapwalk::walk_process(
        running.child.id(),
        mlv_core::walk::WalkBound::Budget,
        mlv_proc::clock::monotonic_ns,
    )
    .expect("walking the heap");
    check(&walk, &running);
    assert_eq!(walk.arenas.len(), 3, "the main arena and two thread arenas");
    walk
}

/// The main arena's parts, when its memory is not contiguous: the brk heap
/// and the mappings glibc took (several of them, a megabyte each), or the parts
/// of a brk heap that the program split.
fn scattered(walk: &HeapWalk) {
    let main = walk.arenas.iter().find(|a| a.main).expect("the main arena");
    assert!(main.heaps.len() > 2, "the main arena's parts: {:x?}", main.heaps);
}

#[test]
fn a_main_arena_that_is_not_contiguous_is_walked() {
    let Some(program) = built!("MLV_HEAP_CASES") else { return };
    scattered(&walk_case(program, &["scattered", "threads"]));
}

#[test]
fn a_brk_heap_that_the_program_split_is_walked() {
    for program in [built_part!("MLV_HEAP_CASES"), built_part!("MLV_HEAP_CASES_STATIC")].into_iter().flatten() {
        scattered(&walk_case(program, &["sbrk", "threads"]));
    }
}

#[test]
fn blocks_mapped_between_memory_of_the_program_are_found() {
    let Some(program) = built!("MLV_HEAP_CASES") else { return };
    let walk = walk_case(program, &["mapped", "threads"]);
    // All ten, unless an arena has room for some: on aarch64, glibc 2.43 enlarges
    // it by 2 MiB at a time.
    let found = walk.chunks.iter().filter(|c| c.state == ChunkState::Mapped).count();
    assert!(found >= 3, "only {found} blocks are mapped on their own");
}

/// From version 2.39, glibc names the memory it maps where it is asked to.
#[test]
fn a_program_whose_glibc_names_its_memory_is_walked() {
    let Some(program) = built!("MLV_HEAP_CASES") else { return };
    walk_tuned(program, &["mapped", "threads"], "glibc.mem.decorate_maps=1");
}

/// From version 2.42, a thread's cache can keep blocks mapped on their own.
#[test]
fn large_blocks_in_a_cache_are_not_in_use() {
    let Some(program) = built!("MLV_HEAP_CASES") else { return };
    walk_tuned(program, &["mapped", "threads"], "glibc.malloc.tcache_max=4000000");
}

#[test]
fn a_static_program_is_walked() {
    let Some(program) = built!("MLV_HEAP_CASES_STATIC") else { return };
    let walk = walk_case(program, &["threads"]);
    let main = walk.arenas.iter().find(|a| a.main).expect("the main arena");
    assert_eq!(main.heaps.len(), 1);
}

#[test]
fn a_static_program_whose_main_arena_is_not_contiguous_is_walked() {
    let Some(program) = built!("MLV_HEAP_CASES_STATIC") else { return };
    scattered(&walk_case(program, &["scattered", "threads"]));
}

/// What a walk says `malloc_trim(0)` would give back is what the program's own
/// call then gives back, its resident bytes before and after: free chunks in
/// the main arena and two thread arenas, holding whole pages after the program
/// freed a run of its blocks, and the tops.
fn trim_case(program: &str) {
    let mut running = launch(program, &["threads"], "");
    let (_, walk) = mlv_proc::heapwalk::walk_process(
        running.child.id(),
        mlv_core::walk::WalkBound::Budget,
        mlv_proc::clock::monotonic_ns,
    )
    .expect("walking the heap");
    check(&walk, &running);
    assert!(walk.arenas.iter().all(|a| a.trim_known), "residency of the ranges not read");
    let estimate: u64 = walk.arenas.iter().map(|a| a.trim_resident()).sum();
    for a in &walk.arenas {
        eprintln!(
            "arena {:#x}{}: top {} bytes, {} trim ranges, {} bytes in RAM",
            a.state,
            if a.main { " (main)" } else { "" },
            a.top_size,
            a.trim.len(),
            a.trim_resident()
        );
    }
    writeln!(running.child.stdin.as_mut().expect("piped"), "trim").expect("asking heap-cases to trim");
    let mut line = String::new();
    while !line.starts_with("trim ") {
        line.clear();
        assert!(running.out.read_line(&mut line).expect("reading heap-cases") > 0, "heap-cases ended");
    }
    let f: Vec<u64> = line.split_whitespace().skip(1).map(|w| w.parse().expect("a number")).collect();
    let released = f[0].saturating_sub(f[1]);
    eprintln!("estimate {estimate} bytes, malloc_trim(0) gave back {released} bytes");
    assert!(estimate > 256 << 10, "the case should give back something: {estimate}");
    assert_eq!(estimate, released, "the estimate against malloc_trim(0)");
}

#[test]
fn the_trim_estimate_is_what_malloc_trim_gives_back() {
    let Some(program) = built!("MLV_HEAP_CASES") else { return };
    trim_case(program);
}

#[test]
fn the_trim_estimate_is_what_malloc_trim_gives_back_in_a_static_program() {
    let Some(program) = built!("MLV_HEAP_CASES_STATIC") else { return };
    trim_case(program);
}
