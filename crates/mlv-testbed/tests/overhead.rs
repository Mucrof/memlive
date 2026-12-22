//! What memlive counts as malloc's overhead and as free memory is what malloc
//! says itself: for blocks of this machine's glibc, and for the arenas of a
//! multi-threaded C++ program, whose records a heap walk reads.
//!
//! The program needs g++ and a memlive built with the agent; otherwise its test
//! says it skips and passes.

mod common;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use common::Pipeline;
use mlv_core::arena::ArenaId;
use mlv_core::chunks::{ALIGNMENT, WORD, chunk_for, fills, taken};
use mlv_core::pages::{PAGE_SIZE, page_ceil};
use mlv_core::walk::{CHUNK_HEADER, ChunkState, WalkBound};
use mlv_testkit::{Need, built, skip};
use mlv_trace::agent::{Agent, AgentConfig};

struct Reap(std::process::Child);

impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Blocks of every size up to a page and more, and some that glibc maps on
/// their own, take what glibc says: a chunk is the block's usable bytes and the
/// size word of the next chunk, and a mapping is whole pages.
#[test]
fn a_block_takes_what_malloc_says() {
    const MAPPED_FROM: u64 = 128 << 10;
    // What malloc adds to the size before a block that it mapped on its own.
    const IS_MMAPPED: u64 = 2;
    // Otherwise glibc raises the limit each time a mapped block is freed, also
    // by the other test.
    // SAFETY: it only sets a number of malloc's.
    assert_eq!(unsafe { libc::mallopt(libc::M_MMAP_THRESHOLD, MAPPED_FROM as i32) }, 1);
    // A block from the limit on still comes from the arena if that much is free
    // there: glibc 2.43 enlarges an arena by 2 MiB at a time on aarch64. No
    // arena of a thread has room for the last one.
    let sizes = (0..=5000).chain([20_000, 100_000, 200_000, 300_000, 1 << 20, 100 << 20]);
    let (mut blocks, mut mapped, mut spare) = (0, 0, 0);
    for size in sizes {
        // SAFETY: the block is this loop's alone, and is asked about before it
        // is freed. Its size is in the word before it.
        let (addr, usable, on_its_own) = unsafe {
            let block = libc::malloc(size as usize);
            assert!(!block.is_null());
            let usable = libc::malloc_usable_size(block) as u64;
            let on_its_own = *block.cast::<u64>().sub(1) & IS_MMAPPED != 0;
            libc::free(block);
            (block as u64, usable, on_its_own)
        };
        assert!(size >= MAPPED_FROM || !on_its_own, "{size} bytes have a mapping of their own");
        if !on_its_own && size >= MAPPED_FROM && addr % PAGE_SIZE == CHUNK_HEADER {
            // It lies by chance where a block with a mapping of its own would.
            continue;
        }
        let takes = if on_its_own { page_ceil(usable + CHUNK_HEADER) - CHUNK_HEADER } else { usable + WORD };
        let expected = taken(addr, size);
        // The rest of a free chunk stays with the block when it is too small to
        // be a chunk.
        let more = takes.checked_sub(expected).unwrap_or_else(|| panic!("{size} bytes take only {takes}"));
        assert!(more == 0 || more == ALIGNMENT, "{size} bytes at {addr:#x} take {takes}, not {expected}");
        blocks += 1;
        mapped += u64::from(on_its_own);
        spare += u64::from(more > 0);
    }
    assert!(mapped > 0);
    assert!(spare * 20 < blocks, "{spare} of {blocks} blocks have 16 bytes to spare");
}

/// The memory that memlive counts as free in each arena is what malloc's
/// records list as free, and a page is drawn full if they list nothing free in
/// it. Two things only the records tell: the cache of a thread, a chunk among
/// the blocks, and the 16 bytes that a block before a free chunk can have to
/// spare.
#[test]
fn what_is_free_in_an_arena_is_what_mallocs_records_list_as_free() {
    let Some(heap_workers) = built!("MLV_HEAP_WORKERS") else { return };
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let agent = Agent::create(&AgentConfig::default()).expect("creating the agent");
    let mut cmd = Command::new(heap_workers);
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped());
    for (k, v) in agent.env() {
        cmd.env(k, v);
    }
    let held = mlv_proc::launch::spawn_held(cmd, agent.fds()).expect("forking heap-workers");
    let pid = held.pid();
    agent.set_target(pid);
    let (tx, rx) = mlv_core::pipeline();
    let _reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    let mut child = Reap(held.release().expect("starting heap-workers"));
    let mut stdin = child.0.stdin.take().unwrap();
    let stdout = child.0.stdout.take().unwrap();
    let (line_tx, lines) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let _ = line_tx.send(line);
        }
    });

    // Two phases: the second frees blocks of the first and fills the gaps.
    let mut p = Pipeline::new();
    writeln!(stdin, "go").unwrap();
    for phase in ["quiet 1", "quiet 2"] {
        let deadline = Instant::now() + Duration::from_secs(120);
        while lines.try_iter().all(|line| line != phase) {
            assert!(Instant::now() < deadline, "heap-workers never came to {phase:?}");
            p.pump(&rx, Duration::from_millis(50));
            p.feed(vec![common::snapshot(pid)], false);
        }
        if phase == "quiet 1" {
            writeln!(stdin).unwrap();
        }
    }
    p.feed(vec![common::snapshot(pid)], false);
    p.settle_agent(&rx, Duration::from_millis(300));
    let (_, walk) = mlv_proc::heapwalk::walk_process(pid, WalkBound::Whole, mlv_proc::clock::monotonic_ns)
        .expect("walking the heap");
    assert!(walk.skipped.is_empty(), "parts not walked: {:?}", walk.skipped);

    let (model, heap) = (&p.model, p.model.heap());
    assert_eq!((model.lost_events(), heap.frees_of_unknown), (0, 0));
    assert!(heap.in_glibc_chunks(), "the blocks lie as glibc puts them");
    let (mut arenas, mut counted, mut by_size_alone) = (0, 0, 0);
    // What of each page the records list as free, and which pages have
    // something in them that only the records tell.
    let (mut free_in_page, mut untold) = (BTreeMap::<u64, u64>::new(), BTreeMap::<u64, u64>::new());
    for vma in model.vmas().filter(|v| !v.perms.is_none()) {
        let Some(id) = model.arena_of(vma) else { continue };
        let used = model.arena_use(vma, id, true);
        if id == ArenaId::OnTheirOwn {
            assert_eq!(used.free, 0, "a block mapped on its own leaves nothing to give out: {used:?}");
            continue;
        }
        let (mut free, mut only_there) = (0, 0);
        for chunk in walk.chunks.iter().filter(|c| (vma.start..vma.end).contains(&c.addr)) {
            let requested = heap.at(chunk.block()).filter(|(addr, _)| *addr == chunk.block()).map(|(_, al)| al.size);
            let (pages, bytes) = match (chunk.state, requested) {
                (state, _) if state.is_free() => (&mut free_in_page, chunk.size),
                (ChunkState::TcacheStruct { .. }, _) => (&mut untold, chunk.size),
                (_, Some(size)) => (&mut untold, chunk.size - chunk_for(size)),
                (_, None) => panic!("malloc's records list a block that memlive does not know: {chunk:?}"),
            };
            if chunk.state.is_free() {
                free += bytes;
            } else {
                only_there += bytes;
            }
            // Counted from where a block starts in its chunk, as cells are.
            let (start, end) = (chunk.block(), chunk.block() + chunk.size);
            for page in (start / PAGE_SIZE..=(end - 1) / PAGE_SIZE).filter(|_| bytes > 0) {
                let part = end.min((page + 1) * PAGE_SIZE) - start.max(page * PAGE_SIZE);
                *pages.entry(page).or_default() += part.min(bytes);
            }
        }
        // The size word after the last chunk is not there: it ends the arena.
        let most = free + only_there;
        assert!((free - WORD..=most).contains(&used.free), "{id:?}: {free} bytes free, not {}", used.free);
        assert_eq!(used.live + used.overhead() + used.free, used.usable);
        (arenas, counted) = (arenas + 1, counted + most);
        by_size_alone += model.arena_use(vma, id, false).free;
    }
    assert_eq!(arenas, 5, "the main arena and one per worker");
    assert!(by_size_alone > counted, "what malloc adds to the blocks would seem to be free");

    let (mut full, mut missed, mut others) = (0, 0, 0);
    let pages = heap.allocations().map(|(addr, _)| addr / PAGE_SIZE).collect::<std::collections::BTreeSet<_>>();
    for page in pages.into_iter().filter(|page| !untold.contains_key(page)) {
        let free = free_in_page.get(&page).copied().unwrap_or(0);
        let drawn_full = fills(heap.summary(page * PAGE_SIZE, (page + 1) * PAGE_SIZE).taken, PAGE_SIZE);
        match free {
            0 if drawn_full => full += 1,
            0 => missed += 1,
            _ if free >= 4 * CHUNK_HEADER => {
                assert!(!drawn_full, "{free} bytes are free in the page at {:#x}", page * PAGE_SIZE);
                others += 1;
            }
            _ => {}
        }
    }
    eprintln!("{full} full pages drawn full and {missed} not, {others} pages with free memory");
    assert!(full > 20 * missed && full > 20 && others > 100);
}
