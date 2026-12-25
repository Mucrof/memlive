//! Attached to a multi-threaded C++ program that has been running untraced,
//! memlive gets a complete map of its heap, with nothing unknown left, within
//! about a second, by walking glibc's records.
//!
//! The program runs its first phase before tracing starts, so every block
//! it holds then is one tracing never saw. After the walk, every block the
//! program says it holds must be a live block of the model, with the size
//! glibc reports for it; every arena must be accounted for; and once the
//! next phase runs traced, no free may name a block memlive does not know.
//!
//! Needs root (ptrace of a process that is not a child, eBPF) and g++;
//! without them the test says it skips and passes. The walk of a heap the
//! program damaged needs only a C compiler.

mod common;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use common::{Pipeline, snapshot};
use mlv_core::heap::WALKED;
use mlv_core::walk::ChunkState;
use mlv_core::{Body, Event, Source};
use mlv_testkit::{Need, built, skip};
use mlv_trace::{TraceConfig, Tracer};

struct Reap(std::process::Child);

impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The tests here measure how long a program stands still, and their
/// programs keep the processors busy (millions of blocks, thousands of
/// threads): side by side, as `cargo test` runs a binary's tests unless
/// told otherwise, one test's program slows another's stop past what that
/// test allows. Each takes this lock first, so that they run one at a time
/// however they are run.
static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Takes [`ONE_AT_A_TIME`]; a test that failed holding it leaves it
/// poisoned, which the next takes as it is.
fn one_at_a_time() -> std::sync::MutexGuard<'static, ()> {
    ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner())
}

/// The blocks the program reports until its next quiet line: address and
/// usable size.
fn blocks_until_quiet(lines: &mpsc::Receiver<String>, phase: i32, mut pump: impl FnMut()) -> BTreeMap<u64, u64> {
    let mut blocks = BTreeMap::new();
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        assert!(Instant::now() < deadline, "phase {phase} never went quiet");
        pump();
        let Ok(line) = lines.try_recv() else { continue };
        let f: Vec<&str> = line.split_whitespace().collect();
        match f.as_slice() {
            ["block", addr, usable] => {
                let addr = u64::from_str_radix(addr.trim_start_matches("0x"), 16).unwrap();
                blocks.insert(addr, usable.parse().unwrap());
            }
            ["quiet", n] => {
                assert_eq!(n.parse::<i32>().unwrap(), phase);
                return blocks;
            }
            _ => {}
        }
    }
}

#[test]
fn a_walk_completes_the_heap_of_a_running_program() {
    let _one = one_at_a_time();
    let Some(heap_workers) = built!("MLV_HEAP_WORKERS") else { return };
    if !common::is_root() {
        return skip(Need::Root, "ptrace and eBPF need root (run the test binary with sudo)");
    }
    let mut child = Reap(
        Command::new(heap_workers)
            .env("MLV_HEAP_BLOCKS", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("starting heap-workers"),
    );
    let pid = child.0.id();
    let mut stdin = child.0.stdin.take().unwrap();
    let (line_tx, lines) = mpsc::channel::<String>();
    let stdout = child.0.stdout.take().unwrap();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let _ = line_tx.send(line);
        }
    });
    let early = lines.recv_timeout(Duration::from_secs(60)).expect("heap-workers stopped talking");
    assert!(early.starts_with("early "));
    // The first phase runs untraced.
    writeln!(stdin, "go").unwrap();
    let untraced = blocks_until_quiet(&lines, 1, || std::thread::sleep(Duration::from_millis(5)));

    // Attach: trace allocations from now on, then walk what was there.
    let attach = Instant::now();
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let tracer = Tracer::start(pid, TraceConfig::default(), tx, None).expect("starting eBPF tracing");
    assert!(tracer.allocator.is_ok(), "{:?}", tracer.allocator);
    let mut p = Pipeline::new();
    p.feed(vec![snapshot(pid)], false);
    let maps = match mlv_proc::target::read_maps(pid).unwrap() {
        mlv_proc::target::MapsRead::Live(m) => m,
        _ => panic!("heap-workers is gone"),
    };
    mlv_proc::heapwalk::check_glibc(pid, &maps).expect("a glibc the walker knows");
    // The walk at attach, within its 100 ms: this heap fits.
    let (ts, walk) =
        mlv_proc::heapwalk::walk_process(pid, mlv_core::walk::WalkBound::Attach, mlv_proc::clock::monotonic_ns)
            .expect("walking the heap");
    let complete = attach.elapsed();
    let count = |f: fn(ChunkState) -> bool| walk.chunks.iter().filter(|c| f(c.state)).count();
    eprintln!(
        "walk: {} chunks ({} in use, {} in tcaches, {} binned), {} arenas, threads stopped {:.1} ms, {} retries; \
         attach to complete map {:.0} ms",
        walk.chunks.len(),
        count(|s| s == ChunkState::InUse),
        count(|s| matches!(s, ChunkState::Tcache { .. })),
        count(|s| s == ChunkState::Binned),
        walk.arenas.len(),
        walk.stopped_ns as f64 / 1e6,
        walk.retries,
        complete.as_secs_f64() * 1e3
    );
    assert!(walk.skipped.is_empty(), "parts not walked: {:?}", walk.skipped);
    assert_eq!(walk.arenas.len(), 5, "the main arena and one per worker");
    assert!(
        count(|s| matches!(s, ChunkState::Tcache { tid: 0 })) == 0,
        "every cached chunk is in the cache of a known thread"
    );
    p.feed(vec![Event::new(ts, Source::Walker, Body::HeapWalk(Arc::new(walk)))], false);
    p.settle(&rx, Duration::from_millis(500));

    let heap = p.model.heap();
    // Nothing is unknown: every arena is accounted for.
    for v in p.model.vmas().filter(|v| p.model.arena_of(v).is_some()) {
        assert!(heap.is_fresh(v.start, v.end), "{:#x}-{:#x} is still unknown", v.start, v.end);
    }
    // Every block the program holds is known, with glibc's usable size.
    for (&addr, &usable) in &untraced {
        let found = heap.at(addr).filter(|(a, _)| *a == addr).map(|(_, al)| (al.size, al.stack));
        assert_eq!(found, Some((usable, WALKED)), "block {addr:#x} of {usable} bytes");
    }
    let summary = heap.last_walk.unwrap();
    assert!(summary.found as usize >= untraced.len());
    assert_eq!((summary.stale, heap.inferred_frees), (0, 0), "the walk found no block tracing thought live");
    // The limit, for the machine memlive is developed on. A virtual machine
    // (the kernel matrix, crates/mlv-testbed/kernel-matrix.sh) starts eBPF
    // tracing far more slowly, its traps costing a nested exit each, and sets
    // its own.
    let limit = std::env::var("MLV_WALK_LIMIT_MS").ok().and_then(|v| v.parse().ok()).unwrap_or(1500);
    assert!(complete < Duration::from_millis(limit), "attach to complete map took {complete:?}");

    // The next phase, traced: it frees blocks of the first one, which the
    // walk found, and must find each of them known.
    writeln!(stdin).unwrap();
    let traced = blocks_until_quiet(&lines, 2, || p.settle(&rx, Duration::from_millis(5)));
    p.settle(&rx, Duration::from_millis(1000));
    let heap = p.model.heap();
    let lost = tracer.stats().lost.load(std::sync::atomic::Ordering::Relaxed);
    eprintln!(
        "phase 2: {} blocks held, {} of them from phase 1; {} live blocks in the model, {} frees, {lost} lost",
        traced.len(),
        traced.keys().filter(|a| untraced.contains_key(a)).count(),
        heap.len(),
        heap.total().frees
    );
    assert_eq!(lost, 0, "events were lost");
    assert_eq!(heap.frees_of_unknown, 0, "a free named a block memlive did not know");
    assert_eq!(heap.inferred_frees, 0, "a free was missed");
    for (&addr, &usable) in &traced {
        let found = heap.at(addr).filter(|(a, _)| *a == addr).map(|(_, al)| al.size);
        assert!(found.is_some_and(|size| size <= usable), "block {addr:#x} of {usable} bytes: {found:?}");
    }
    drop(stdin);
}

/// The lines of a program's output, from a thread of their own.
fn lines_of(child: &mut std::process::Child) -> mpsc::Receiver<String> {
    let (tx, rx) = mpsc::channel::<String>();
    let stdout = child.stdout.take().expect("piped");
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    rx
}

/// The program's next line that starts with `word`, split in words.
fn next_line(lines: &mpsc::Receiver<String>, word: &str) -> Vec<String> {
    loop {
        let line = lines.recv_timeout(Duration::from_secs(60)).unwrap_or_else(|_| panic!("no line {word:?}"));
        if line.split_whitespace().next() == Some(word) {
            return line.split_whitespace().map(str::to_string).collect();
        }
    }
}

/// An address the program printed with `%p`.
fn address(word: &str) -> u64 {
    u64::from_str_radix(word.trim_start_matches("0x"), 16).unwrap_or_else(|_| panic!("an address: {word}"))
}

/// A program that damages its own heap, so that a chunk's size leads back to
/// the chunk before it (a size that wraps around the address space, as 2^64 -
/// 32 does: the walker went from one to the other forever, adding chunks until
/// memory ran out, while the program stood still), in the main arena and in a
/// thread's, is walked within the walk's budget. The walk says where each arena
/// is damaged, keeps the block that lies right before, and walks the third
/// arena whole; the program lives on, and once it puts its heap back, a walk
/// finds every block it holds. It runs with the other tests here, as root, but
/// needs none: the program is its child.
#[test]
fn a_heap_the_program_damaged_is_walked_within_the_budget() {
    let _one = one_at_a_time();
    let Some(heap_cases) = built!("MLV_HEAP_CASES") else { return };
    use mlv_core::walk::WalkBound;
    use mlv_proc::heapwalk::{WALK_BUDGET, walk_process};

    let mut child = Reap(
        Command::new(heap_cases)
            .arg("threads")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("starting heap-cases"),
    );
    let pid = child.0.id();
    let mut stdin = child.0.stdin.take().expect("piped");
    let lines = lines_of(&mut child.0);
    let mut blocks = BTreeMap::new();
    loop {
        let line = lines.recv_timeout(Duration::from_secs(60)).expect("heap-cases stopped talking");
        match line.split_whitespace().collect::<Vec<_>>().as_slice() {
            ["block", addr, usable] => {
                blocks.insert(address(addr), usable.parse::<u64>().expect("a size"));
            }
            ["ready"] => break,
            _ => {}
        }
    }
    writeln!(stdin, "corrupt").expect("asking heap-cases to damage its heap");
    let changed: Vec<u64> = next_line(&lines, "corrupted")[1..].iter().map(|w| address(w)).collect();
    let t0 = Instant::now();
    let (_, walk) =
        walk_process(pid, WalkBound::Budget, mlv_proc::clock::monotonic_ns).expect("walking the damaged heap");
    let took = t0.elapsed();
    eprintln!(
        "damaged heap: walk {:.1} ms, threads stopped {:.1} ms, {} chunks, {} arenas; not walked: {:?}",
        took.as_secs_f64() * 1e3,
        walk.stopped_ns as f64 / 1e6,
        walk.chunks.len(),
        walk.arenas.len(),
        walk.skipped
    );
    assert!(walk.stopped_ns < WALK_BUDGET.as_nanos() as u64, "threads stopped {} ns", walk.stopped_ns);
    assert_eq!(walk.arenas.len(), 3, "the main arena and two thread arenas");
    for at in &changed {
        let damaged = format!("from {at:#x} on: it is damaged there");
        assert!(walk.skipped.iter().any(|s| s.contains(&damaged)), "{damaged:?} not said: {:?}", walk.skipped);
        let last = walk.chunks.iter().find(|c| c.addr + c.size == *at).expect("the chunk before the damage");
        assert_eq!((blocks.get(&last.block()), last.state), (Some(&last.usable()), ChunkState::InUse));
        assert!(walk.arenas.iter().any(|a| a.heaps.iter().any(|h| h.1 == *at)), "what was walked of {at:#x}'s arena");
    }
    assert_eq!(walk.skipped.len(), changed.len(), "the arena not damaged, walked whole: {:?}", walk.skipped);
    // The program lives on, and puts its heap back.
    writeln!(stdin, "restore").expect("asking heap-cases to put its heap back");
    next_line(&lines, "restored");
    assert!(child.0.try_wait().expect("waiting").is_none(), "heap-cases ended");
    let (_, walk) =
        walk_process(pid, WalkBound::Budget, mlv_proc::clock::monotonic_ns).expect("walking the heap put back");
    assert!(walk.skipped.is_empty(), "parts not walked: {:?}", walk.skipped);
    let chunks: BTreeMap<u64, (u64, ChunkState)> =
        walk.chunks.iter().map(|c| (c.block(), (c.usable(), c.state))).collect();
    for (&addr, &usable) in &blocks {
        let chunk = chunks.get(&addr);
        assert_eq!(chunk, Some(&(usable, ChunkState::InUse)), "the block at {addr:#x} ({usable} bytes)");
    }
    // Its malloc works.
    writeln!(stdin, "trim").expect("asking heap-cases to trim");
    next_line(&lines, "trim");
}

/// The walk's budget bounds the whole walk, classifying the chunks read
/// included (an index of every chunk by address, the lists of glibc's bins and
/// caches). A program holding a million blocks in three arenas is walked whole
/// within the default budget, then within budgets far shorter than such a walk
/// takes: each keeps the threads stopped no longer than its budget, letting
/// them go included, names every heap it left out, and finds every block of the
/// heaps it walked. It runs with the other tests here, as root, but needs none:
/// the program is its child.
#[test]
fn a_large_heap_is_walked_within_the_budget_and_says_what_it_left() {
    let _one = one_at_a_time();
    let Some(heap_cases) = built!("MLV_HEAP_CASES") else { return };
    use mlv_core::walk::HeapWalk;
    use mlv_proc::heapwalk::{WALK_BUDGET, check_glibc, walk_process_within};
    use mlv_proc::target::{MapsRead, read_maps};

    let mut child = Reap(
        Command::new(heap_cases)
            .args(["threads", "many=1000000"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("starting heap-cases"),
    );
    let pid = child.0.id();
    // Held open: the program waits on its input.
    let _stdin = child.0.stdin.take().expect("piped");
    let lines = lines_of(&mut child.0);
    let mut blocks = BTreeMap::new();
    loop {
        let line = lines.recv_timeout(Duration::from_secs(120)).expect("heap-cases stopped talking");
        match line.split_whitespace().collect::<Vec<_>>().as_slice() {
            ["block", addr, usable] => {
                blocks.insert(address(addr), usable.parse::<u64>().expect("a size"));
            }
            ["ready"] => break,
            _ => {}
        }
    }
    let Ok(MapsRead::Live(maps)) = read_maps(pid) else { panic!("heap-cases ended") };
    let glibc = check_glibc(pid, &maps).expect("the program's C library");
    let clock = mlv_proc::clock::monotonic_ns;
    // The heaps each walk accounts for, as (main arena, heap).
    let heaps = |walk: &HeapWalk| -> Vec<(bool, (u64, u64))> {
        walk.arenas.iter().flat_map(|a| a.heaps.iter().map(move |&h| (a.main, h))).collect()
    };
    // Every block of the program in the heaps walked is found, in use.
    let exact = |walk: &HeapWalk, what: &str| {
        let found: BTreeMap<u64, (u64, ChunkState)> =
            walk.chunks.iter().map(|c| (c.block(), (c.usable(), c.state))).collect();
        let walked = heaps(walk);
        let mut n = 0;
        for (&addr, &usable) in blocks.iter().filter(|(a, _)| walked.iter().any(|(_, (s, e))| (s..e).contains(a))) {
            assert_eq!(found.get(&addr), Some(&(usable, ChunkState::InUse)), "{what}: the block at {addr:#x}");
            n += 1;
        }
        for c in &walk.chunks {
            assert!(walk.regions.iter().any(|&(s, e)| (s..e).contains(&c.addr)), "{what}: chunk {:#x}", c.addr);
        }
        n
    };
    let t0 = Instant::now();
    let (_, whole) = walk_process_within(pid, &glibc, 50, clock, Some(WALK_BUDGET)).expect("walking the heap");
    eprintln!(
        "{} blocks; whole walk: {:.1} ms, threads stopped {:.1} ms, {} chunks",
        blocks.len(),
        t0.elapsed().as_secs_f64() * 1e3,
        whole.stopped_ns as f64 / 1e6,
        whole.chunks.len()
    );
    assert!(whole.skipped.is_empty(), "parts not walked: {:?}", whole.skipped);
    assert_eq!(whole.arenas.len(), 3, "the main arena and two thread arenas");
    assert_eq!(exact(&whole, "whole"), blocks.len());
    let all = heaps(&whole);
    let mut cut = 0;
    for ms in [10, 25, 50, 100, 200] {
        let budget = Duration::from_millis(ms);
        let (_, walk) = walk_process_within(pid, &glibc, 50, clock, Some(budget)).expect("walking within a budget");
        let found = exact(&walk, &format!("{ms} ms"));
        eprintln!(
            "budget {ms} ms: threads stopped {:.1} ms, {} of {} heaps walked, {found} blocks found; not walked: {:?}",
            walk.stopped_ns as f64 / 1e6,
            heaps(&walk).len(),
            all.len(),
            walk.skipped
        );
        assert!(walk.stopped_ns <= budget.as_nanos() as u64, "budget {ms} ms: threads stopped {} ns", walk.stopped_ns);
        let walked = heaps(&walk);
        // On a slow machine, stopping the threads alone can take longer than the budget. Then
        // nothing is walked, and one line says so of the whole heap.
        let does_not_fit =
            |name: &str| walk.skipped.iter().any(|m| m.starts_with(name) && m.contains(mlv_core::walk::DOES_NOT_FIT));
        let none = walked.is_empty() && does_not_fit("the heap: ");
        for &(main, (start, _)) in all.iter().filter(|h| !walked.contains(h)) {
            let name = if main { "the main arena".to_string() } else { format!("the heap at {start:#x}") };
            assert!(none || does_not_fit(&name), "budget {ms} ms: {name} not walked and not named: {:?}", walk.skipped);
        }
        cut += (walked.len() < all.len()) as u32;
    }
    assert!(cut > 0, "every budget walked the whole heap: the test reaches no budget's end");
    assert!(child.0.try_wait().expect("waiting").is_none(), "heap-cases ended");
}

/// The walker looks for the heaps of thread arenas at every 64 MiB boundary of
/// the program's writable anonymous memory, and reads only the boundaries the
/// program wrote. Reading the others made the kernel map them for the read,
/// building page tables charged to the program for as long as the mapping
/// lives: 4 MiB a walk for a reservation of 64 GiB the program never touched,
/// 272 MiB for 4 TiB. The heaps are still found. It runs with the other tests
/// here, as root, but needs none: the program is its child.
#[test]
fn memory_the_program_reserved_and_never_touched_stays_untouched() {
    let _one = one_at_a_time();
    let Some(heap_cases) = built!("MLV_HEAP_CASES") else { return };
    use mlv_core::walk::WalkBound;
    use mlv_proc::heapwalk::walk_process;

    let mut child = Reap(
        Command::new(heap_cases)
            .args(["threads", "reserve=64"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("starting heap-cases"),
    );
    let pid = child.0.id();
    // Held open: the program waits on its input.
    let _stdin = child.0.stdin.take().expect("piped");
    let lines = lines_of(&mut child.0);
    let reserved = next_line(&lines, "reserved");
    let (start, bytes) = (address(&reserved[1]), reserved[2].parse::<u64>().expect("a size"));
    next_line(&lines, "ready");
    // The program's page tables, in kB.
    let page_tables = || {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).expect("the program's status");
        let line = status.lines().find(|l| l.starts_with("VmPTE:")).expect("VmPTE");
        line.split_whitespace().nth(1).and_then(|n| n.parse::<u64>().ok()).expect("kB")
    };
    let before = page_tables();
    let (_, walk) = walk_process(pid, WalkBound::Budget, mlv_proc::clock::monotonic_ns).expect("walking the heap");
    let after = page_tables();
    eprintln!(
        "{} GiB reserved at {start:#x}: page tables {before} kB before the walk, {after} kB after; {} arenas",
        bytes >> 30,
        walk.arenas.len()
    );
    assert!(walk.skipped.is_empty(), "parts not walked: {:?}", walk.skipped);
    assert_eq!(walk.arenas.len(), 3, "the main arena and two thread arenas");
    assert!(walk.arenas.iter().all(|a| !a.heaps.is_empty()), "an arena's heaps were not found");
    assert!(after <= before + 256, "the walk built {} kB of page tables in the program", after - before);
}

/// Attaching, the walk stops the program for 100 ms at most, the time it takes
/// to stop its threads included. A program whose main arena holds 4 million
/// blocks, far more than such a walk reaches, stands still no longer, as the
/// program itself sees it (a thread of its own notes the longest time between
/// its wakings, 200 µs apart), and the walk names the arena it left out, and
/// why. A walk of the whole heap, as `A` asks for, then finds every block the
/// program holds, with its size, the program stopped as long as that takes,
/// which the walk says; meanwhile the walker's memory grows by 32 bytes a chunk
/// at most. Killed during another such walk, the program is said to have ended,
/// not to have a heap the walk could not read. A heap that fits is walked whole
/// at attach (the first test of this file). It runs with the other tests here,
/// as root, but needs none: the program is its child. The program holds about
/// 0.5 GB of heap, the test a list of its blocks (64 MB) and the walks: the
/// root tests' scope of 1.5 GB holds them.
#[test]
fn a_heap_too_large_for_the_walk_at_attach_is_left_out_and_walked_whole_on_demand() {
    let _one = one_at_a_time();
    let Some(heap_cases) = built!("MLV_HEAP_CASES") else { return };
    use mlv_core::Message;
    use mlv_core::walk::{ATTACH_BUDGET, Chunk, DOES_NOT_FIT, HeapWalk, WalkBound};
    use mlv_proc::heapwalk::HeapWalker;

    const BLOCKS: usize = 4_000_000;
    let mut child = Reap(
        Command::new(heap_cases)
            .args(["tick".to_string(), format!("many={BLOCKS}")])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("starting heap-cases"),
    );
    let pid = child.0.id();
    let mut stdin = child.0.stdin.take().expect("piped");
    let lines = lines_of(&mut child.0);
    // The blocks, address and usable size, in address order: a list, which
    // takes far less memory than a map of 4 million.
    let mut blocks: Vec<(u64, u64)> = Vec::with_capacity(BLOCKS);
    loop {
        let line = lines.recv_timeout(Duration::from_secs(300)).expect("heap-cases stopped talking");
        match line.split_whitespace().collect::<Vec<_>>().as_slice() {
            ["block", addr, usable] => blocks.push((address(addr), usable.parse().expect("a size"))),
            ["ready"] => break,
            _ => {}
        }
    }
    blocks.sort_unstable();
    // The longest time the program stood still since the last time asked.
    let mut stood_still = || {
        writeln!(stdin, "gap").expect("asking heap-cases how long it stood still");
        Duration::from_micros(next_line(&lines, "gap")[1].parse().expect("microseconds"))
    };
    let (tx, rx) = mpsc::sync_channel(4);
    stood_still();
    let walker = HeapWalker::spawn(pid, true, |_| Vec::new(), tx, mlv_proc::clock::monotonic_ns);
    let walk = |what: &str| -> Arc<HeapWalk> {
        match rx.recv_timeout(Duration::from_secs(300)).unwrap_or_else(|_| panic!("{what}: nothing came")) {
            Message::Events(events) => match &events[0].body {
                Body::HeapWalk(walk) => walk.clone(),
                other => panic!("{what}: {other:?}"),
            },
            other => panic!("{what}: {other:?}"),
        }
    };
    let at_attach = walk("the walk at attach");
    let still = stood_still();
    eprintln!(
        "{} blocks; the walk at attach: threads stopped {:.1} ms, the program stood still {:.1} ms at most, {} \
         chunks; not walked: {:?}",
        blocks.len(),
        at_attach.stopped_ns as f64 / 1e6,
        still.as_secs_f64() * 1e3,
        at_attach.chunks.len(),
        at_attach.skipped
    );
    assert!(still <= ATTACH_BUDGET, "the program stood still {still:?} at attach");
    assert!(at_attach.stopped_ns <= ATTACH_BUDGET.as_nanos() as u64, "threads stopped {} ns", at_attach.stopped_ns);
    let why = format!("the main arena: {DOES_NOT_FIT} the 100 ms that memlive may stop the program for");
    assert!(at_attach.skipped.iter().any(|s| s.starts_with(&why)), "{why:?} not said: {:?}", at_attach.skipped);
    assert!(at_attach.arenas.iter().all(|a| a.heaps.is_empty()), "the main arena was not left out");
    // `A`: the whole heap, however long it takes. How much the walker's
    // memory grows meanwhile: this process's peak resident memory, which
    // writing 5 to clear_refs brings down to what it holds now, less that.
    let kb = |field: &str| -> u64 {
        let status = std::fs::read_to_string("/proc/self/status").expect("reading /proc/self/status");
        status.lines().find_map(|l| l.strip_prefix(field)?.trim().strip_suffix(" kB")?.parse().ok()).expect(field)
    };
    std::fs::write("/proc/self/clear_refs", "5").expect("resetting the peak of resident memory");
    let before = kb("VmRSS:");
    walker.requester().send(WalkBound::Whole).expect("asking for a walk of the whole heap");
    let whole = walk("the walk of the whole heap");
    let grew = kb("VmHWM:").saturating_sub(before) * 1024;
    let still = stood_still();
    let in_use: Vec<&Chunk> = whole.chunks.iter().filter(|c| c.state == ChunkState::InUse).collect();
    eprintln!(
        "the walk of the whole heap: threads stopped {:.1} ms, the program stood still {:.1} ms at most, {} chunks, \
         {} in use; the walker's memory grew by {:.1} bytes a chunk at most",
        whole.stopped_ns as f64 / 1e6,
        still.as_secs_f64() * 1e3,
        whole.chunks.len(),
        in_use.len(),
        grew as f64 / whole.chunks.len() as f64
    );
    assert!(whole.skipped.is_empty(), "parts not walked: {:?}", whole.skipped);
    assert!(grew <= 32 * whole.chunks.len() as u64, "the walker's memory grew by {grew} bytes");
    assert!(whole.stopped_ns > ATTACH_BUDGET.as_nanos() as u64, "the whole heap fitted in the walk at attach");
    // The time it says is how long the program stood still.
    let said = Duration::from_nanos(whole.stopped_ns);
    assert!(still.abs_diff(said) < Duration::from_millis(10), "stopped {said:?}, the program stood still {still:?}");
    // Every block the program holds, in use, with its size: both lists are
    // in address order. The walk's other chunks in use are glibc's own
    // (stdout's buffer, the ticking thread's records).
    let mut found = in_use.iter().map(|c| (c.block(), c.usable())).peekable();
    for &(addr, usable) in &blocks {
        while found.next_if(|&(a, _)| a < addr).is_some() {}
        assert_eq!(found.next(), Some((addr, usable)), "the block at {addr:#x} ({usable} bytes)");
    }
    assert!(
        in_use.len() - blocks.len() <= 4,
        "{} chunks in use that the program does not hold",
        in_use.len() - blocks.len()
    );
    assert!(child.0.try_wait().expect("waiting").is_none(), "heap-cases ended");
    // Killed a quarter of the way through a walk of the whole heap, by the time
    // the walk before took: the walk reads part of the heap, then nothing, and
    // must not report "damaged at ADDRESS: unreadable chunk header". The time
    // counts from when the walk stopped the program: on a busy machine it can
    // begin so late that the program would be gone before.
    walker.requester().send(WalkBound::Whole).expect("asking for another walk of the whole heap");
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = format!("/proc/{pid}/status");
    while !std::fs::read_to_string(&status).expect("reading the state of heap-cases").contains("\nState:\tt") {
        assert!(Instant::now() < deadline, "the walk did not stop heap-cases");
        std::thread::sleep(Duration::from_millis(1));
    }
    std::thread::sleep(said / 4);
    child.0.kill().expect("killing heap-cases");
    match rx.recv_timeout(Duration::from_secs(300)).expect("the walk during which heap-cases was killed") {
        Message::Events(events) => match &events[0].body {
            Body::Warning { text, .. } => assert!(text.ends_with("the program ended during the walk"), "{text}"),
            Body::HeapWalk(walk) => panic!(
                "the walk during which heap-cases was killed: {} chunks; not walked: {:?}",
                walk.chunks.len(),
                walk.skipped
            ),
            other => panic!("the walk during which heap-cases was killed: {other:?}"),
        },
        other => panic!("the walk during which heap-cases was killed: {other:?}"),
    }
    drop(walker);
}

/// A heap of many small blocks is walked whole at attach. Following its chunks one by
/// one takes longer than an attach may stop the program, but copying their memory does
/// not, and the copy is walked once the program goes on. The program stands still for
/// 100 ms at most, as it sees it itself. The walk finds the same as one that takes its
/// time in the program's own memory: every chunk with its state, the arenas with their
/// lists and caches, the blocks mapped on their own, and what malloc_trim would give
/// back. The machine can be busy with something else, so an attach is tried a few times.
#[test]
fn a_heap_of_many_small_blocks_is_walked_whole_at_attach() {
    let _one = one_at_a_time();
    let Some(heap_cases) = built!("MLV_HEAP_CASES") else { return };
    use mlv_core::walk::{ATTACH_BUDGET, HeapWalk, WalkBound};
    use mlv_proc::heapwalk::walk_process;

    let mut child = Reap(
        Command::new(heap_cases)
            .args(["tick", "threads", "mapped", "small", "many=2000000"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("starting heap-cases"),
    );
    let pid = child.0.id();
    let mut stdin = child.0.stdin.take().expect("piped");
    let lines = lines_of(&mut child.0);
    next_line(&lines, "ready");
    let mut stood_still = || {
        writeln!(stdin, "gap").expect("asking heap-cases how long it stood still");
        Duration::from_micros(next_line(&lines, "gap")[1].parse().expect("microseconds"))
    };
    let walk = |bound| walk_process(pid, bound, mlv_proc::clock::monotonic_ns).expect("walking the heap").1;
    let whole = walk(WalkBound::Whole);
    assert!(whole.skipped.is_empty(), "parts not walked: {:?}", whole.skipped);
    assert!(whole.chunks.len() > 1_900_000, "{} chunks", whole.chunks.len());
    let ms = |walk: &HeapWalk| walk.stopped_ns as f64 / 1e6;
    let mut tried = 0;
    let at_attach = loop {
        tried += 1;
        stood_still();
        let walk = walk(WalkBound::Attach);
        let still = stood_still();
        eprintln!(
            "threads stopped {:.1} ms, the program stood still {:.1} ms; not walked: {:?}; the whole walk: {:.1} ms",
            ms(&walk),
            still.as_secs_f64() * 1e3,
            walk.skipped,
            ms(&whole)
        );
        assert!(still <= ATTACH_BUDGET, "the program stood still {still:?} at attach");
        if walk.skipped.is_empty() || tried == 5 {
            break walk;
        }
    };
    assert!(at_attach.skipped.is_empty(), "parts not walked: {:?}", at_attach.skipped);
    let but_for_the_stop = |walk: HeapWalk| HeapWalk { stopped_ns: 0, retries: 0, ..walk };
    assert!(but_for_the_stop(at_attach) == but_for_the_stop(whole), "the walks found different heaps");
}

/// The only thread of a program takes no lock in malloc. Stopped in the middle of it, its
/// heap looks damaged, and a block that the kernel has just resized is not found. The
/// walk lets the thread go on for a moment, and finds the whole heap. That holds for a
/// program linked statically too, which has malloc in its own file, and for one that is
/// in malloc at nearly every stop.
#[test]
fn a_program_is_not_walked_in_the_middle_of_malloc() {
    let _one = one_at_a_time();
    use mlv_core::walk::WalkBound;
    use mlv_testkit::programs;

    let (shared, fixed) = (programs::changes_heap(), programs::changes_heap_static());
    let runs = [(shared, None, 40), (fixed, None, 40), (shared, Some("nothing else"), 20)];
    for (path, always, walks) in runs.into_iter().filter_map(|(path, always, walks)| Some((path?, always, walks))) {
        let mut child = Command::new(path);
        let mut child = Reap(child.args(always).stdout(Stdio::piped()).spawn().expect("starting changes-heap"));
        let mut blocks = Vec::new();
        for line in BufReader::new(child.0.stdout.take().expect("piped")).lines() {
            match line.expect("reading what it says").split_whitespace().collect::<Vec<_>>().as_slice() {
                ["block", addr, usable] => blocks.push((address(addr), usable.parse::<u64>().expect("a size"))),
                _ => break,
            }
        }
        assert_eq!(blocks.len(), 100);
        for _ in 0..walks {
            let clock = mlv_proc::clock::monotonic_ns;
            let (_, walk) = mlv_proc::heapwalk::walk_process(child.0.id(), WalkBound::Budget, clock).expect("a walk");
            assert!(walk.skipped.is_empty(), "{path} {always:?}: {:?}", walk.skipped);
            let in_use = |c: &&mlv_core::walk::Chunk| c.state == ChunkState::InUse;
            let found: BTreeMap<u64, u64> =
                walk.chunks.iter().filter(in_use).map(|c| (c.block(), c.usable())).collect();
            assert!(blocks.iter().all(|(at, usable)| found.get(at) == Some(usable)), "{path}: {found:x?}");
            let mapped = walk.chunks.iter().filter(|c| c.state == ChunkState::Mapped).count();
            assert_eq!(mapped, if always.is_some() { 0 } else { 1 }, "{path}");
        }
    }
}

/// The walk at attach keeps the program still 100 ms at most, from its first
/// thread stopped to its last let go, however many threads it has. A program of
/// 1 000 threads that wait for ever, between two threads that note the longest
/// time between their wakings (200 µs apart), is walked as an attach walks it:
/// from the start of the first's longest wait to the end of the second's, the
/// program stood still no longer, and the walk says at least as long, letting
/// the threads go included. The heap, small, is walked whole, and the main
/// thread's cache and arena are found among the threads. A walk that read 16
/// KiB of every thread's storage, twice, and kept every copy would hold the
/// program still about 0.17 s and leave the main arena out. It runs with the
/// other tests here, as root, but needs none: the program is its child.
#[test]
fn a_program_of_many_threads_stands_still_no_longer_than_an_attach_may_stop_it() {
    let _one = one_at_a_time();
    let Some(heap_cases) = built!("MLV_HEAP_CASES") else { return };
    use mlv_core::walk::{ATTACH_BUDGET, WalkBound};
    use mlv_proc::heapwalk::walk_process;

    // Few enough for a slow machine, and still too many for a walk that reads
    // all of their storage. To stop 2 000 threads and let them go took the kernel
    // alone 60 to 128 ms on a virtual machine, which leaves a walk no time.
    const THREADS: usize = 1000;
    let mut child = Reap(
        Command::new(heap_cases)
            .args(["tick".to_string(), format!("idle={THREADS}")])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("starting heap-cases"),
    );
    let pid = child.0.id();
    let mut stdin = child.0.stdin.take().expect("piped");
    let lines = lines_of(&mut child.0);
    next_line(&lines, "ready");
    // How long the program stood still since the last time asked: from the
    // first ticking thread's longest wait to the second's.
    let mut stood_still = || {
        writeln!(stdin, "gap").expect("asking heap-cases how long it stood still");
        Duration::from_micros(next_line(&lines, "gap")[2].parse().expect("microseconds"))
    };
    let threads = std::fs::read_dir(format!("/proc/{pid}/task")).expect("the program's threads").count();
    assert!(threads > THREADS, "{threads} threads");
    stood_still();
    let (_, walk) = walk_process(pid, WalkBound::Attach, mlv_proc::clock::monotonic_ns).expect("walking the heap");
    let still = stood_still();
    let said = Duration::from_nanos(walk.stopped_ns);
    eprintln!(
        "{threads} threads: the walk at attach says the threads stood still {:.1} ms, the program saw {:.1} ms; {} \
         chunks; not walked: {:?}",
        said.as_secs_f64() * 1e3,
        still.as_secs_f64() * 1e3,
        walk.chunks.len(),
        walk.skipped
    );
    assert!(still <= ATTACH_BUDGET, "the program stood still {still:?} at attach");
    assert!(said <= ATTACH_BUDGET, "threads stopped {said:?}");
    // The program wakes 200 µs apart: what it saw is longer than what it
    // stood still by up to that, and a moment to be woken.
    assert!(said + Duration::from_millis(1) >= still, "stopped {said:?}, the program stood still {still:?}");
    assert!(walk.skipped.is_empty(), "parts not walked: {:?}", walk.skipped);
    assert!(walk.caches.iter().any(|c| c.tid == pid), "the main thread's cache: {:?}", walk.caches);
    assert!(walk.arenas.iter().any(|a| a.main && a.threads.contains(&pid)), "the main thread's arena");
    assert!(child.0.try_wait().expect("waiting").is_none(), "heap-cases ended");
}

/// Where stopping a program's threads and letting them go cannot fit in the 100
/// ms of the walk at attach, the stop gives up early enough that letting go of
/// those it stopped still fits, and the walk says why it walked nothing. A
/// program of 8 000 threads that wait for ever is walked as an attach walks it:
/// the walk names its threads as the reason (or, on a machine fast enough,
/// walks the heap), the threads stood still 100 ms at most from the first asked
/// to stop to the last let go, as the walk says, and the first, as it sees it.
/// A stop that gave up only when its time was over would make the walk fail,
/// the threads standing still about 0.2 s. It runs with the other tests here,
/// as root, but needs none: the program is its child.
#[test]
fn a_program_of_too_many_threads_to_stop_at_attach_is_not_walked_and_said_so() {
    let _one = one_at_a_time();
    let Some(heap_cases) = built!("MLV_HEAP_CASES") else { return };
    use mlv_core::walk::{ATTACH_BUDGET, DOES_NOT_FIT, WalkBound};
    use mlv_proc::heapwalk::walk_process;

    const THREADS: usize = 8000;
    let mut child = Reap(
        Command::new(heap_cases)
            .args(["tick".to_string(), format!("idle={THREADS}")])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("starting heap-cases"),
    );
    let pid = child.0.id();
    let mut stdin = child.0.stdin.take().expect("piped");
    let lines = lines_of(&mut child.0);
    next_line(&lines, "ready");
    // How long the first ticking thread stood still at most since the last
    // time asked.
    let mut stood_still = || {
        writeln!(stdin, "gap").expect("asking heap-cases how long it stood still");
        Duration::from_micros(next_line(&lines, "gap")[1].parse().expect("microseconds"))
    };
    stood_still();
    let (_, walk) = walk_process(pid, WalkBound::Attach, mlv_proc::clock::monotonic_ns).expect("walking the heap");
    let still = stood_still();
    let said = Duration::from_nanos(walk.stopped_ns);
    eprintln!(
        "{THREADS} threads: the walk at attach says the threads stood still {:.1} ms, the first saw {:.1} ms; {} \
         chunks; not walked: {:?}",
        said.as_secs_f64() * 1e3,
        still.as_secs_f64() * 1e3,
        walk.chunks.len(),
        walk.skipped
    );
    assert!(said <= ATTACH_BUDGET, "threads stopped {said:?}");
    assert!(still <= ATTACH_BUDGET, "the program stood still {still:?} at attach");
    if !walk.skipped.is_empty() {
        let why = format!("the heap: {DOES_NOT_FIT} the 100 ms that memlive may stop the program for (");
        assert!(walk.skipped.len() == 1 && walk.skipped[0].starts_with(&why), "{:?}", walk.skipped);
        assert!(walk.chunks.is_empty() && walk.arenas.is_empty());
    }
    assert!(child.0.try_wait().expect("waiting").is_none(), "heap-cases ended");
}

/// Every try of the walk at attach counts against its 100 ms. A thread arena
/// whose lock looks held at every try (the program sets its lock word, which no
/// thread then takes: the thread that uses the arena waits for ever), in a
/// program of 100 threads, so that each try stops and lets go of them all: the
/// walk tries again while those tries take half the bound at most, then walks
/// the arenas not locked and names the locked one, and the program stood still
/// 100 ms at most in all, as it sees it and as the walk says. Were each of the
/// walk's 51 tries a stop of its own within 100 ms, the program would stand
/// still several hundred milliseconds in all. It runs with the other tests
/// here, as root, but needs none: the program is its child.
#[test]
fn every_try_of_the_walk_at_attach_counts_against_its_bound() {
    let _one = one_at_a_time();
    let Some(heap_cases) = built!("MLV_HEAP_CASES") else { return };
    use mlv_core::walk::{ATTACH_BUDGET, WalkBound};
    use mlv_proc::heapwalk::walk_process;

    // Few enough that a try takes a few milliseconds. The walk tries again
    // only while the tries so far and the next, counted as long as this one,
    // fit in half the bound: a first try of a quarter of it at most, which
    // stopping 500 threads alone exceeds on a slow machine.
    const THREADS: usize = 100;
    let mut child = Reap(
        Command::new(heap_cases)
            .args(["threads".to_string(), "tick".to_string(), format!("idle={THREADS}")])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("starting heap-cases"),
    );
    let pid = child.0.id();
    let mut stdin = child.0.stdin.take().expect("piped");
    let lines = lines_of(&mut child.0);
    next_line(&lines, "ready");
    writeln!(stdin, "lock").expect("asking heap-cases to lock an arena");
    let locked = address(&next_line(&lines, "locked")[1]);
    // How long the program stood still in all since the last time asked.
    let mut stood_still = || {
        writeln!(stdin, "gap").expect("asking heap-cases how long it stood still");
        Duration::from_micros(next_line(&lines, "gap")[3].parse().expect("microseconds"))
    };
    stood_still();
    let (_, walk) = walk_process(pid, WalkBound::Attach, mlv_proc::clock::monotonic_ns).expect("walking the heap");
    let still = stood_still();
    let said = Duration::from_nanos(walk.stopped_ns);
    eprintln!(
        "{} tries: the walk at attach says the threads stood still {:.1} ms in all, the program saw {:.1} ms; not \
         walked: {:?}",
        walk.retries + 1,
        said.as_secs_f64() * 1e3,
        still.as_secs_f64() * 1e3,
        walk.skipped
    );
    assert!(walk.retries > 0, "the walk did not try again");
    assert!(still <= ATTACH_BUDGET, "the program stood still {still:?} in all");
    assert!(said <= ATTACH_BUDGET, "threads stopped {said:?} in all");
    let why = format!("the arena at {locked:#x}: a thread was using it");
    assert!(walk.skipped.iter().any(|s| s.starts_with(&why)), "{why:?} not said: {:?}", walk.skipped);
    assert_eq!(walk.skipped.len(), 1, "{:?}", walk.skipped);
    writeln!(stdin, "unlock").expect("asking heap-cases to unlock the arena");
    next_line(&lines, "unlocked");
    assert!(child.0.try_wait().expect("waiting").is_none(), "heap-cases ended");
}

/// Looking for the heaps of thread arenas at every 64 MiB boundary, the walk
/// asks the kernel about the page at each, and goes on to the next page the
/// program touched in one question. Asked about a whole mapping, the kernel
/// looked at every page mapped there and listed each run of them, without the
/// walk's clock: 0.55 s and 198 MB for a reservation of 64 GiB the program had
/// read every other page of. A program that reserved 32 GiB and read every
/// other page (the kernel's page of zeros then mapped there) is walked as an
/// attach walks it: it stands still 100 ms at most, as it sees it and as the
/// walk says, its three arenas are found and walked whole, and the walk builds
/// no page tables in it. It runs with the other tests here, as root, but needs
/// none: the program is its child.
#[test]
fn memory_the_program_only_read_is_not_looked_at_page_by_page() {
    let _one = one_at_a_time();
    let Some(heap_cases) = built!("MLV_HEAP_CASES") else { return };
    use mlv_core::walk::{ATTACH_BUDGET, WalkBound};
    use mlv_proc::heapwalk::walk_process;

    let mut child = Reap(
        Command::new(heap_cases)
            .args(["threads", "tick", "reserve=32", "zeros"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("starting heap-cases"),
    );
    let pid = child.0.id();
    let mut stdin = child.0.stdin.take().expect("piped");
    let lines = lines_of(&mut child.0);
    let reserved = next_line(&lines, "reserved");
    let (start, bytes) = (address(&reserved[1]), reserved[2].parse::<u64>().expect("a size"));
    next_line(&lines, "ready");
    // The program's page tables, in kB.
    let page_tables = || {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).expect("the program's status");
        let line = status.lines().find(|l| l.starts_with("VmPTE:")).expect("VmPTE");
        line.split_whitespace().nth(1).and_then(|n| n.parse::<u64>().ok()).expect("kB")
    };
    // The longest time the program stood still since the last time asked.
    let mut stood_still = || {
        writeln!(stdin, "gap").expect("asking heap-cases how long it stood still");
        Duration::from_micros(next_line(&lines, "gap")[1].parse().expect("microseconds"))
    };
    stood_still();
    let before = page_tables();
    let (_, walk) = walk_process(pid, WalkBound::Attach, mlv_proc::clock::monotonic_ns).expect("walking the heap");
    let still = stood_still();
    let after = page_tables();
    let said = Duration::from_nanos(walk.stopped_ns);
    eprintln!(
        "{} GiB reserved at {start:#x}, every other page read: the walk at attach says the threads stood still \
         {:.1} ms, the program saw {:.1} ms; page tables {before} kB before the walk, {after} kB after; {} arenas; \
         not walked: {:?}",
        bytes >> 30,
        said.as_secs_f64() * 1e3,
        still.as_secs_f64() * 1e3,
        walk.arenas.len(),
        walk.skipped
    );
    assert!(still <= ATTACH_BUDGET, "the program stood still {still:?} at attach");
    assert!(said <= ATTACH_BUDGET, "threads stopped {said:?}");
    assert!(walk.skipped.is_empty(), "parts not walked: {:?}", walk.skipped);
    assert_eq!(walk.arenas.len(), 3, "the main arena and two thread arenas");
    assert!(walk.arenas.iter().all(|a| !a.heaps.is_empty()), "an arena's heaps were not found");
    assert!(after <= before + 256, "the walk built {} kB of page tables in the program", after - before);
    assert!(child.0.try_wait().expect("waiting").is_none(), "heap-cases ended");
}
