//! Tests of damaged heaps: whatever the program's records hold, a walk
//! ends, soon, and says where the heap is damaged.

use std::cell::RefCell;
use std::time::{Duration, Instant};

use anyhow::Result;
use mlv_core::walk::ChunkState;

use super::*;
use crate::clock::thread_time;
use crate::heapwalk::chunks::{End, walk_chunks, walk_segment};
use crate::heapwalk::code::Code;

/// A size that wraps around the address space would move the walk back, and
/// two such chunks would make a loop that never ends, adding a chunk at
/// every turn. Each step moves forward instead, and the walk says where the
/// heap is damaged.
#[test]
fn a_size_that_wraps_around_ends_the_walk() {
    let mem = Fake::default();
    mem.0.borrow_mut().insert(0x1000, vec![0; 0x1000]);
    // A chunk of 0x20 bytes, then one whose size leads back to it.
    header(&mem, 0x1000, 0x20, true);
    header(&mem, 0x1020, 0x20u64.wrapping_neg(), true);
    let e = chunks(&mut window(&mem), 0x1000, 0x2000, Some(0x1800)).unwrap_err();
    assert!(e.contains("damaged at 0x1020"), "{e}");
    // As the top chunk.
    let e = chunks(&mut window(&mem), 0x1000, 0x2000, Some(0x1020)).unwrap_err();
    assert!(e.contains("damaged at 0x1020"), "{e}");
    // In a part of a main arena that is not contiguous.
    main_header(&mem, 0x1000, 0x20, true);
    main_header(&mem, 0x1020, 0x20u64.wrapping_neg(), true);
    let e = walk_segment(&mut window(&mem), 0x1000, 0x2000, 0x1800).unwrap_err();
    assert!(e.contains("damaged at 0x1020"), "{e}");
    let e = walk_segment(&mut window(&mem), 0x1000, 0x2000, 0x1020).unwrap_err();
    assert!(e.contains("damaged at 0x1020"), "{e}");
    // A word that would end past the top of the address space is none.
    assert_eq!(window(&mem).u64(u64::MAX - 3), None);
}

/// The heaps of a thread arena can link back to one walked already. Each is
/// walked once, rather than again and again.
#[test]
fn heaps_that_link_in_a_loop_are_walked_once() {
    let l = L;
    let (h1, h2) = (0x7f00_0000_0000u64, 0x7f00_0400_0000u64);
    let mem = Fake::default();
    let mut maps = Vec::new();
    for h in [h1, h2] {
        mem.0.borrow_mut().insert(h, vec![0; 0x10000]);
        maps.extend([anon(h, h + 0x10000, "rw-p"), anon(h + 0x10000, h + HEAP_MAX, "---p")]);
    }
    // The arena's state is in the first heap, which links to the
    // second (it should link to none), and the second to the first.
    let st = h1 + l.heap_info;
    for (h, prev) in [(h1, h2), (h2, h1)] {
        for (i, v) in [st, prev, 0x10000, 0x10000, 4096].into_iter().enumerate() {
            mem.put_u64(h + 8 * i as u64, v);
        }
    }
    // The first heap: a block, then the fenceposts; the second: the top
    // chunk.
    let first = (st + l.state_size + CHUNK_HDR).next_multiple_of(16) - CHUNK_HDR;
    let fence = h1 + 0x10000 - 2 * CHUNK_HDR;
    header(&mem, first, fence - first, true);
    header(&mem, fence, CHUNK_HDR, true);
    header(&mem, fence + CHUNK_HDR, 0, true);
    let top = h2 + l.heap_info;
    header(&mem, top, h2 + 0x10000 - top, true);
    state(&mem, &l, st, top, st);
    let walk = walk(&mem, &maps, &[], &Glibc::with_layout("libc.so.6", l), false, far()).unwrap().unwrap();
    assert_eq!(walk.arenas.len(), 1);
    assert_eq!(walk.arenas[0].heaps, vec![(h2, h2 + 0x10000), (h1, h1 + 0x10000)]);
    assert_eq!(walk.skipped.len(), 1, "{:?}", walk.skipped);
    assert!(walk.skipped[0].contains(&format!("damaged at {h2:#x}")), "{:?}", walk.skipped);
}

/// The commonest overflow of the heap, a block written past its end,
/// reaches the top chunk's size when the block borders it; glibc aborts
/// only at the next malloc that takes from the top. A walk in between that
/// took the top chunk as its size says would find a free chunk running far
/// past [heap], and the model would evict every block it knows above it.
/// The walk of the main arena ends there instead, and the blocks the model
/// knows keep their stacks.
#[test]
fn a_top_chunk_whose_size_runs_past_the_heap_is_no_free_memory() {
    use mlv_core::heap::Heap;
    let (b, m) = (0x5600_0000_0000u64, 0x7d00_0000_0000u64);
    for overflow in [false, true] {
        let img = heap_image(&L, 3, false);
        let main = b..b + IMAGE_BYTES / 2;
        let top = img.chunks.iter().find(|(a, s)| *s == ChunkState::Top && main.contains(a)).unwrap().0;
        if overflow {
            img.mem.put_u64(top + 8, 0x4141_4141_4141_4141);
        }
        let glibc = Glibc::with_layout("libc.so.6", L);
        let walk = walk(&img.mem, &img.maps, &img.threads, &glibc, false, far()).unwrap().unwrap();
        // The model knows a block of the thread arena (stack 7), the
        // block mapped on its own (stack 8) and a block the walk does
        // not reach (stack 9, another allocator's).
        let thread = img.chunks.iter().find(|(a, s)| *s == ChunkState::InUse && *a >= 0x7f00_0000_0000).unwrap().0;
        let elsewhere = 0x7e00_0100_0000u64;
        let mut heap = Heap::default();
        heap.alloc(thread + 16, 16, 42, 7, 10);
        heap.alloc(m + 16, 0x1_0000 - 16, 42, 8, 10);
        heap.alloc(elsewhere, 64, 42, 9, 10);
        heap.apply_walk(&walk, 20);
        let stack = |a: u64| heap.at(a).map(|(_, al)| al.stack);
        assert_eq!((stack(thread + 16), stack(m + 16), stack(elsewhere)), (Some(7), Some(8), Some(9)));
        assert_eq!(heap.inferred_frees, 0, "overflow {overflow}");
        let free_bytes = heap.last_walk.map_or(0, |s| s.free_bytes);
        assert!(free_bytes < IMAGE_BYTES, "overflow {overflow}: {free_bytes:#x} bytes free");
        if overflow {
            let damaged = format!("the main arena from {top:#x} on: it is damaged there");
            assert!(walk.skipped.iter().any(|s| s.starts_with(&damaged)), "{:?}", walk.skipped);
            assert!(walk.chunks.iter().all(|c| c.addr != top), "the top chunk");
            assert!(walk.regions.contains(&(b, top)), "{:x?}", walk.regions);
        } else {
            assert!(walk.skipped.is_empty(), "{:?}", walk.skipped);
            assert!(walk.chunks.iter().any(|c| c.addr == top && c.state == ChunkState::Top));
        }
    }
}

/// An older heap of a thread arena ends in the fencepost glibc leaves in
/// its last 32 bytes. A header of size 0 or 16 elsewhere (zeros written
/// past a block over the next one's header, say) is damage, named where it
/// is, rather than the heap's end. Taken for the end, it would leave the
/// chunks after it unwalked and unnamed, and the block before it taken for
/// free.
#[test]
fn a_header_of_size_0_inside_an_older_heap_is_damage() {
    let mem = Fake::default();
    mem.0.borrow_mut().insert(0x1000, vec![0; 0x1000]);
    // Blocks A, B and C, in use, then the fencepost.
    header(&mem, 0x1000, 0x40, true);
    header(&mem, 0x1040, 0x40, true);
    header(&mem, 0x1080, 0xf60, true);
    header(&mem, 0x1fe0, CHUNK_HDR, true);
    header(&mem, 0x1ff0, 0, true);
    let found = |mem: &Fake| {
        chunks(&mut window(mem), 0x1000, 0x2000, None).map(|c| c.iter().map(|r| (r.addr, r.in_use())).collect())
    };
    let whole: Result<Vec<(u64, bool)>, String> = Ok(vec![(0x1000, true), (0x1040, true), (0x1080, true)]);
    assert_eq!(found(&mem), whole);
    // The header of size 0 alone, when there was no room for more.
    header(&mem, 0x1080, 0xf70, true);
    assert_eq!(found(&mem), whole);
    header(&mem, 0x1080, 0xf60, true);
    for field in [0, CHUNK_HDR | PREV_INUSE] {
        mem.put_u64(0x1048, field);
        assert_eq!(
            found(&mem),
            Err(format!("damaged at 0x1040: the chunk's size field {field:#x} is impossible")),
            "B's header {field:#x}"
        );
    }
}

/// The program wrote past the end of a block, over the header of the next: what
/// lies before is walked, since the block written past is what the user looks
/// for, each chunk in its state, though the lists of free ones lead through the
/// rest too. The walk names that block, and leaves out the rest, whose memory
/// it does not account for.
#[test]
fn a_damaged_heap_is_walked_up_to_the_damage() {
    for l in image_layouts() {
        for (seed, part) in [(1, 0), (2, 1), (3, 0), (4, 1)] {
            let img = heap_image(&l, seed, false);
            let (start, end) = img.parts[part];
            let made: Vec<(u64, ChunkState)> =
                img.chunks.iter().filter(|c| (start..end).contains(&c.0)).copied().collect();
            let (before, rest) = made.split_at(made.len() / 2);
            let (at, last) = (rest[0].0, before[before.len() - 1]);
            let last_is_free = img.free.contains(&last.0);
            img.mem.put(at, &[0x41; 16]);
            let glibc = Glibc::with_layout("libc.so.6", l);
            let walk = walk(&img.mem, &img.maps, &img.threads, &glibc, false, far()).unwrap().unwrap();
            let found = walk.chunks.iter().filter(|c| (start..end).contains(&c.addr));
            assert_eq!(found.map(|c| (c.addr, c.state)).collect::<Vec<_>>(), before, "{l:?}, seed {seed}");
            assert!(walk.regions.contains(&(start, at)), "{:x?}", walk.regions);
            let heap = if part == 0 { "the main arena".into() } else { format!("the heap at {start:#x}") };
            let free = if last_is_free { "free " } else { "" };
            let said = format!(
                "{heap} from {at:#x} on: it is damaged there (the chunk's size field 0x4141414141414141 is \
                 impossible), right after the {free}block at {:#x} (",
                last.0 + CHUNK_HDR
            );
            assert!(walk.skipped.iter().any(|s| s.starts_with(&said)), "{said}: {:?}", walk.skipped);
        }
    }
}

/// A heap that the program was just changing can look damaged for that alone. The walk says
/// so where it found the program's only thread in malloc.
#[test]
fn a_heap_that_was_just_being_changed_may_not_be_damaged() {
    let img = heap_image(&L, 1, false);
    let at = img.chunks[img.chunks.len() / 4].0;
    img.mem.put(at, &[0x41; 16]);
    let mut glibc = Glibc::with_layout("libc.so.6", L);
    glibc.code = Code::at(0x1000, 0x2000);
    let left_out = |ip| {
        let threads = [StoppedThread { ip, ..img.threads[0] }];
        let walk = walk(&img.mem, &img.maps, &threads, &glibc, false, far()).unwrap().unwrap();
        walk.skipped.into_iter().find(|part| part.contains(&format!("from {at:#x} on: "))).expect("the damaged part")
    };
    let because = "(the chunk's size field 0x4141414141414141 is impossible)";
    for (ip, or) in [(0x1800, ", or the program was just changing it"), (0x2000, "")] {
        let part = left_out(ip);
        assert!(part.contains(&format!(" on: it is damaged there{or} {because}")), "{part}");
    }
}

/// A size written over with another that glibc could have made leads the walk
/// astray: here a zero byte written past the end of a block, the commonest
/// overflow, makes the next chunk shorter and the block look free. The chunks
/// up to that block are kept, not what the walk took for chunks after it.
#[test]
fn chunks_read_after_a_wrong_size_are_not_kept() {
    let mem = Fake::default();
    mem.0.borrow_mut().insert(0x1000, vec![0; 0x1000]);
    // Blocks A, B and C in use, then the top chunk.
    header(&mem, 0x1000, 0x40, true);
    header(&mem, 0x1040, 0x40, true);
    header(&mem, 0x1080, 0x130, true);
    header(&mem, 0x11b0, 0xe50, true);
    // C's memory from where its header leads then holds what looks like
    // chunks, for a while.
    header(&mem, 0x1180, 0x20, true);
    header(&mem, 0x11a0, 0x7, true);
    let walked = |mem: &Fake| {
        let mut out = Vec::new();
        let end = walk_chunks(&mut window(mem), &mut out, 0x1000, 0x2000, Some(0x11b0));
        (end.unwrap(), out.iter().map(|r| (r.addr, r.in_use())).collect::<Vec<_>>())
    };
    let whole = vec![(0x1000, true), (0x1040, true), (0x1080, true), (0x11b0, false)];
    assert_eq!(walked(&mem), (End::Heap, whole));
    mem.put(0x1088, &[0]);
    let why = "the free chunk before it has 0x40 bytes, not 0x0".to_string();
    assert_eq!(walked(&mem), (End::Damage(0x1080, why), vec![(0x1000, true), (0x1040, true)]));
}

/// A list of free chunks that loops is counted once through, and the walk
/// says where it is damaged.
#[test]
fn a_list_that_loops_is_counted_once() {
    let img = heap_image(&L, 7, false);
    let last = *img.free.last().expect("free chunks");
    img.mem.put_u64(last + 16, last);
    let walk =
        walk(&img.mem, &img.maps, &img.threads, &Glibc::with_layout("libc.so.6", L), false, far()).unwrap().unwrap();
    let unsorted: u32 = walk.arenas.iter().flat_map(|a| &a.bins).filter(|t| t.index == 1).map(|t| t.count).sum();
    assert_eq!(unsorted as usize, img.free.len());
    let said: Vec<String> = walk.left_out().collect();
    let line = format!(
        "the heap walk left out the rest of a list of free chunks: it is damaged at {last:#x}, where the list comes back to \
         the same chunk. The numbers for bins and caches stop there"
    );
    assert_eq!(said, [line]);
}

/// How many images the property below corrupts: `PROPTEST_CASES`, or
/// 1000.
fn cases() -> u32 {
    std::env::var("PROPTEST_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(1000)
}

/// Whatever the program's records hold, a walk of its heap ends, and soon.
/// Images of 1 MiB (see [`heap_image`]) get 1 to 23 corrupted words each:
/// chunks' size fields, the first words of their blocks (the lists' links)
/// or any word, set to any value, to a size that leads back (as 2^64 - 32
/// does), to a size that does not fit, to an address inside the image, to
/// 0, or with one bit flipped; in half of them the main arena's memory is
/// not contiguous, so that its parts are searched for. Each walk must end
/// in under 50 ms of processor time. `PROPTEST_CASES=10000` runs ten thousand of them.
#[test]
fn a_corrupted_heap_is_walked_in_bounded_time() {
    use proptest::prelude::*;
    use proptest::test_runner::{Config, TestRunner};

    let mut runner = TestRunner::new(Config { cases: cases(), failure_persistence: None, ..Config::default() });
    let corruption = (0u8..4, any::<u64>(), 0u8..6, any::<u64>());
    let strategy = (any::<u64>(), 0usize..3, any::<bool>(), prop::collection::vec(corruption, 1..24));
    let times = RefCell::new(Vec::new());
    // Walks that left parts out, and walks that found no arena at all.
    let (partial, failed) = (RefCell::new(0u32), RefCell::new(0u32));
    let result = runner.run(&strategy, |(seed, layout, scattered, bad)| {
        let l = image_layouts()[layout];
        let img = heap_image(&l, seed, scattered);
        let pick = |n: u64, len: usize| (n % len as u64) as usize;
        for &(place, at, how, value) in &bad {
            let addr = match place {
                0 | 1 => img.chunks[pick(at, img.chunks.len())].0 + 8,
                2 => img.chunks[pick(at, img.chunks.len())].0 + 16 + 8 * (at >> 63),
                _ => {
                    let (s, e) = img.parts[pick(at, img.parts.len())];
                    s + (at >> 8) % ((e - s) / 8) * 8
                }
            };
            let old = img.mem.get_u64(addr);
            let new = match how {
                0 => value,
                1 => (value % 64 + 1).wrapping_mul(16).wrapping_neg() | (old & SIZE_BITS),
                2 => ((value % 0x1_0000) * 16) | (old & SIZE_BITS),
                3 => {
                    let (s, e) = img.parts[pick(value, img.parts.len())];
                    s + ((value >> 8) % (e - s)) / 16 * 16
                }
                4 => 0,
                _ => old ^ (1 << (value % 64)),
            };
            img.mem.put_u64(addr, new);
        }
        let glibc = Glibc::with_layout("libc.so.6", l);
        // Not by the clock, or the test would also measure the other programs that run.
        let before = thread_time();
        let walked = walk(&img.mem, &img.maps, &img.threads, &glibc, false, Instant::now() + WALK_BUDGET);
        let took = thread_time() - before;
        times.borrow_mut().push(took);
        prop_assert!(took < Duration::from_millis(50), "the walk took {took:?}");
        match walked {
            Ok(Ok(w)) => {
                prop_assert!(w.chunks.len() as u64 <= 4 * IMAGE_BYTES / MINSIZE, "{} chunks", w.chunks.len());
                *partial.borrow_mut() += !w.skipped.is_empty() as u32;
            }
            _ => *failed.borrow_mut() += 1,
        }
        Ok(())
    });
    let mut times = times.into_inner();
    times.sort_unstable();
    eprintln!(
        "{} corrupted images of 1 MiB ({} walked in part, {} not walked): walks of {:.2?} at the median, {:.2?} \
         at the 99th percentile, {:.2?} at most",
        times.len(),
        partial.into_inner(),
        failed.into_inner(),
        times[times.len() / 2],
        times[times.len() * 99 / 100],
        times[times.len() - 1]
    );
    if let Err(e) = result {
        panic!("{e}");
    }
}
