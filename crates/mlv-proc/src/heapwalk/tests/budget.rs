//! Tests of what ends a walk early or keeps it from being made: its steps
//! or its time running out, its deadline, and the walker dropped as the
//! session ends.

use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::sync_channel;
use std::time::{Duration, Instant};

use mlv_core::walk::{Chunk, ChunkState, WalkBound};

use super::*;
use crate::heapwalk::memory::Window;

/// A walk asked for while the session ends is dropped, not made: the
/// session waits for a walk under way only, not for one of the whole
/// heap asked for just before, which takes seconds. Here the walks fail
/// at once (no such process), and the walker waits to hand each result
/// over: one under way when the walker is dropped, one more asked for.
#[test]
fn a_walk_still_asked_for_when_the_walker_is_dropped_is_not_made() {
    // The walker reads the clock for each walk that failed.
    static FAILED: AtomicU64 = AtomicU64::new(0);
    let (out, results) = sync_channel(0);
    let walker = HeapWalker::spawn(u32::MAX, true, out, || FAILED.fetch_add(1, Ordering::Relaxed));
    results.recv().expect("the walk at the start");
    let requests = walker.requester();
    requests.send(WalkBound::Budget).expect("asking for a walk");
    // Waits until the walker has taken the first: one request waits at
    // most.
    requests.send(WalkBound::Whole).expect("asking for another");
    drop(requests);
    // A request taken is not under way yet: dropped before that, the walker
    // makes neither.
    while FAILED.load(Ordering::Relaxed) < 2 {
        std::thread::yield_now();
    }
    let quitting = walker.quitting.clone();
    let dropping = std::thread::spawn(move || drop(walker));
    while !quitting.load(Ordering::Acquire) {
        std::thread::yield_now();
    }
    results.recv().expect("the walk under way");
    assert!(
        results.recv_timeout(Duration::from_secs(10)).is_err(),
        "the walk asked for before the walker was dropped was made"
    );
    dropping.join().expect("dropping the walker");
}

/// Once the walk's budget has run out, a walk ends where it is and says so,
/// and every walk after it ends at once. Its time running out, the part
/// does not fit in it; its steps running out means damage or a long search.
#[test]
fn a_spent_budget_ends_the_walk_and_says_where() {
    let mem = Fake::default();
    mem.0.borrow_mut().insert(0x1000, vec![0; 0x1000]);
    for p in (0x1000..0x1800).step_by(0x20) {
        header(&mem, p, 0x20, true);
    }
    header(&mem, 0x1800, 0x800, true);
    assert_eq!(chunks(&mut window(&mem), 0x1000, 0x2000, Some(0x1800)).unwrap().len(), 65);
    // Ten steps: the walk ends at the tenth chunk.
    let mut w = Window::new(&mem, Budget::new(far(), 10));
    let e = chunks(&mut w, 0x1000, 0x2000, Some(0x1800)).unwrap_err();
    assert!(e.contains("damaged at 0x1120, or searched too long"), "{e}");
    let e = chunks(&mut w, 0x1800, 0x2000, Some(0x1800)).unwrap_err();
    assert!(e.contains("not walked: the walk's steps had run out, at 0x1120"), "{e}");
    // Past its deadline: the clock is read at the first step.
    let budget = Budget { limit: Some(Duration::from_millis(100)), ..Budget::new(Instant::now(), u64::MAX) };
    let mut w = Window::new(&mem, budget);
    let e = chunks(&mut w, 0x1000, 0x2000, Some(0x1800)).unwrap_err();
    let time = "not walked: it does not fit in the 100 ms the walk may stop the program for";
    assert_eq!(e, format!("{time}: the time ran out at 0x1000"));
    let e = chunks(&mut w, 0x1800, 0x2000, Some(0x1800)).unwrap_err();
    assert_eq!(e, format!("{time}: the time had run out, at 0x1000"));
}

/// Memory whose reads are counted, and take as long as told.
struct Slow {
    mem: Fake,
    takes: Duration,
    reads: Cell<u32>,
}

impl MemoryReader for Slow {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize, String> {
        self.reads.set(self.reads.get() + 1);
        let begun = Instant::now();
        while begun.elapsed() < self.takes {}
        self.mem.read(addr, buf)
    }
}

/// `n` chunks of `size` bytes from `start` on, the last of them the top chunk,
/// in memory that is mapped from there on only.
fn run_of_chunks(start: u64, size: u64, n: u64, takes: Duration) -> Slow {
    let mem = Fake::default();
    mem.0.borrow_mut().insert(start, vec![0; (n * size) as usize]);
    (0..n).for_each(|i| header(&mem, start + i * size, size, true));
    Slow { mem, takes, reads: Cell::new(0) }
}

/// A heap starts anywhere between two boundaries of the window, and nothing can
/// be read from the boundary before it. It is read a window at a time all the
/// same, and not chunk by chunk up to the next boundary.
#[test]
fn a_heap_that_starts_inside_a_window_is_read_a_window_at_a_time() {
    let (start, size, n) = (0x5600_0000_3000, 0x20, 4096);
    let mem = run_of_chunks(start, size, n, Duration::ZERO);
    let mut w = Window::new(&mem, Budget::new(far(), u64::MAX));
    let end = start + n * size;
    assert_eq!(chunks(&mut w, start, end, Some(end - size)).unwrap().len(), n as usize);
    assert!(mem.reads.get() <= 5, "{} reads for two windows of memory", mem.reads.get());
}

/// A walk whose every step reads the program's memory ends soon after its time
/// has run out: the clock is read after each read, not only every so many
/// steps, which would be a thousand reads later. Here each chunk is as large as
/// the window.
#[test]
fn a_walk_that_reads_at_every_step_ends_in_time() {
    let (start, size, n) = (0x5600_0000_0000, WINDOW, 200);
    let mem = run_of_chunks(start, size, n, Duration::from_millis(1));
    // Its steps have half of the time.
    let mut w = Window::new(&mem, Budget::new(Instant::now() + Duration::from_millis(10), u64::MAX));
    let end = start + n * size;
    let e = chunks(&mut w, start, end, Some(end - size)).unwrap_err();
    assert!(e.contains("does not fit"), "{e}");
    assert!(mem.reads.get() <= 6, "{} reads of 1 ms in 5 ms", mem.reads.get());
}

/// Classifying the chunks looks at the clock after a word read on its own too.
#[test]
fn the_clock_is_read_after_a_word_read_on_its_own() {
    let mem = run_of_chunks(0x5600_0000_0000, 0x20, 2, Duration::ZERO);
    let mut w = Window::new(&mem, Budget::new(far(), u64::MAX));
    assert!(!w.budget.late(), "the clock is read at the first unit");
    w.budget.deadline = Instant::now();
    assert!(!w.budget.late(), "and not at the next one");
    assert_eq!(w.word(0x5600_0000_0008), Some(0x20 | 5));
    assert!(w.budget.late());
}

/// The deadline bounds classifying the chunks walked too. Past it before
/// the caches are known, no heap is classified: each is left out and named,
/// with the memory the walk accounted for with it, and the blocks mapped on
/// their own, which need no classifying, are kept.
#[test]
fn a_walk_past_its_deadline_before_classifying_names_every_heap() {
    for scattered in [false, true] {
        let img = heap_image(&L, 5, scattered);
        let glibc = Glibc::with_layout("libc.so.6", L);
        let whole = walk(&img.mem, &img.maps, &img.threads, &glibc, false, far()).unwrap().unwrap();
        // Time to spare for the steps; the deadline passed already.
        let budget = Budget { deadline: Instant::now(), ..Budget::new(far(), u64::MAX) };
        let cut = walk_within(&img.mem, &img.maps, &img.threads, &glibc, &Locked::Wait(&|| true), budget)
            .unwrap()
            .unwrap()
            .finish();
        let mapped: Vec<Chunk> = whole.chunks.iter().filter(|c| c.state == ChunkState::Mapped).copied().collect();
        assert!(!mapped.is_empty());
        assert_eq!(cut.chunks, mapped, "scattered {scattered}");
        for &(s, e) in &cut.regions {
            assert!(whole.regions.contains(&(s, e)));
            assert!(whole.chunks.iter().all(|c| c.state == ChunkState::Mapped || !(s..e).contains(&c.addr)));
        }
        assert!(mapped.iter().all(|c| cut.regions.iter().any(|&(s, e)| (s..e).contains(&c.addr))));
        let heaps: usize = whole.arenas.iter().map(|a| a.heaps.len()).sum();
        assert!(heaps >= 2 && cut.arenas.iter().all(|a| a.heaps.is_empty()));
        let named = "not walked: it does not fit in the time the walk may stop the program for: the time ran out \
                     before its chunks were classified";
        assert_eq!(cut.skipped.iter().filter(|m| m.ends_with(named)).count(), heaps, "{:?}", cut.skipped);
        assert!(cut.arenas.iter().all(|a| a.bins.is_empty() && a.fast.is_empty()) && cut.caches.is_empty());
        let counts = "the heap walk left out some of glibc's bins and caches: not counted: the time the walk may \
                      stop the program for ran out first";
        assert!(cut.left_out().any(|m| m == counts), "{:?}", cut.skipped);
    }
}

/// A walk whose steps run out names each part it had not reached, and each
/// reads as one sentence in the warning that says what the walk left out:
/// the heap it was in, the heaps after it, and the blocks mapped on their
/// own (with the parts of a main arena that is not contiguous, which are
/// found among them).
#[test]
fn a_walk_out_of_steps_names_each_part_it_had_not_reached() {
    for scattered in [false, true] {
        let img = heap_image(&L, 6, scattered);
        let glibc = Glibc::with_layout("libc.so.6", L);
        let budget = Budget::new(far(), 10);
        let cut = walk_within(&img.mem, &img.maps, &img.threads, &glibc, &Locked::Wait(&|| true), budget)
            .unwrap()
            .unwrap()
            .finish();
        let said: Vec<String> = cut.left_out().collect();
        // The steps run out at the tenth chunk of the first heap walked:
        // the main arena's, or the thread arena's when the main arena's
        // parts are looked for among the blocks mapped on their own.
        let h = img.parts[1].0;
        let first = if scattered { h } else { img.parts[0].0 };
        let at = img.chunks.iter().map(|c| c.0).filter(|a| (first..first + IMAGE_BYTES / 2).contains(a)).nth(9);
        let at = at.expect("ten chunks in the heap");
        let gone = format!("not walked: the walk's steps had run out, at {at:#x}");
        let not_reached = match scattered {
            false => format!("the heap walk left out blocks mapped on their own that it had not reached: {gone}"),
            true => format!(
                "the heap walk left out blocks mapped on their own and parts of the main arena that it had not \
                 reached: {gone}"
            ),
        };
        assert!(said.contains(&not_reached), "scattered {scattered}: {said:#?}");
        if !scattered {
            let main = format!(
                "the heap walk left out main arena: damaged at {at:#x}, or searched too long: the walk's steps ran \
                 out there (twice as many as its memory holds chunks)"
            );
            assert_eq!(said, [main, format!("the heap walk left out heap at {h:#x}: {gone}"), not_reached]);
        }
    }
}
