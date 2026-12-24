//! Tests of the walk in a copy of the program's memory: what the copy has of it, and
//! that the walk finds in it what it finds in the program.

use std::cell::Cell;

use mlv_core::leaks::image::MemoryImage;

use super::budget::Slow;
use super::*;
use crate::heapwalk::copied::{Copied, walk_copied};

/// A copy of `memory`, parts of it with where each begins, as a leak scan makes one:
/// pages that hold nothing but zeros are not in it. Returns the parts too, `[start,
/// end)`.
fn copy_of(memory: &BTreeMap<u64, Vec<u8>>) -> (MemoryImage, Vec<(u64, u64)>) {
    const SIZE: usize = PAGE as usize;
    let whole = memory.iter().map(|(&at, bytes)| (at, at + bytes.len() as u64)).collect();
    let pages = memory.iter().flat_map(|(&at, bytes)| (at..).step_by(SIZE).zip(bytes.chunks(SIZE)));
    let written: Vec<(u64, &[u8])> = pages.filter(|(_, page)| page.iter().any(|&b| b != 0)).collect();
    let mut image = MemoryImage::with_room(written.iter().map(|&(at, page)| (at, at + page.len() as u64)));
    image.room().copy_from_slice(&written.iter().flat_map(|&(_, page)| page).copied().collect::<Vec<u8>>());
    (image, whole)
}

/// Pages that the program did not write read as zeros up to the end of their mapping.
/// Outside the mappings that were copied there is nothing to read.
#[test]
fn a_copy_has_zeros_where_the_program_wrote_nothing() {
    let page = |n: u64| 0x10_0000 + n * PAGE;
    let bytes = |filled: [u8; 4]| filled.iter().flat_map(|&b| vec![b; PAGE as usize]).collect::<Vec<u8>>();
    let memory = BTreeMap::from([(page(0), bytes([0, 7, 0, 0])), (page(8), bytes([0, 0, 0, 9]))]);
    let (image, whole) = copy_of(&memory);
    let copied = Copied::new(&image, &whole);
    let read = |at: u64, len: usize| {
        let mut buf = vec![0xff; len];
        copied.read(at, &mut buf).map(|n| buf[..n].to_vec())
    };
    let zeros_and = |b: u8| [[0; 8], [b; 8]].concat();
    assert_eq!(read(page(1) - 8, 16), Ok(zeros_and(7)));
    assert_eq!(read(page(2) - 8, 16), Ok([[7; 8], [0; 8]].concat()));
    assert_eq!(read(page(11) - 8, 16), Ok(zeros_and(9)));
    for (n, part) in [(0, &memory[&page(0)]), (8, &memory[&page(8)])] {
        assert_eq!(read(page(n), 9 * PAGE as usize).as_ref(), Ok(part), "up to the end of the mapping");
    }
    for at in [0, page(0) - 1, page(4), page(8) - 1, page(12), u64::MAX] {
        assert!(read(at, 16).is_err(), "{at:#x}");
    }
    assert_eq!(copied.written(page(0), page(12)), Some(vec![(page(1), page(2)), (page(11), page(12))]));
    assert_eq!(copied.first_touched(page(0), page(4)), Some(Some((page(1), true))));
    assert_eq!(copied.first_touched(page(2), page(4)), Some(None));
}

/// The walk in a copy finds every chunk, arena and cache that a walk of the program
/// finds, and how much of the memory malloc could give back is in RAM.
#[test]
fn a_walk_of_a_copy_finds_what_one_of_the_program_does() {
    for l in image_layouts() {
        for (seed, scattered) in [(1, false), (2, false), (3, true)] {
            let img = heap_image(&l, seed, scattered);
            let glibc = Glibc::with_layout("libc.so.6", l);
            let (image, whole) = copy_of(&img.mem.0.borrow());
            let mut copied = walk_copied(&image, &whole, &img.maps, &img.threads, &glibc).unwrap();
            let live = walk(&img.mem, &img.maps, &img.threads, &glibc, false, far()).unwrap().unwrap();
            assert!(live.complete() && live.chunks.len() == img.chunks.len(), "{:?}", live.skipped);
            for arena in &mut copied.arenas {
                assert!(std::mem::take(&mut arena.trim_known));
                for r in &mut arena.trim {
                    assert_eq!(std::mem::take(&mut r.resident), r.end - r.start, "each of its pages was written");
                }
            }
            assert!(copied == live, "{l:?}, seed {seed}");
        }
    }
}

/// Where the chunks take longer to follow than their memory to copy, a walk that may do
/// so ends for a copy to be made. One that may not goes on to the end, and so does one
/// of memory that is read fast, unless the machine is busy just then.
#[test]
fn a_walk_ends_where_a_copy_would_be_made_sooner() {
    let Image { mem, maps, threads, .. } = heap_image(&L, 1, false);
    let glibc = Glibc::with_layout("libc.so.6", L);
    let mut mem = Slow { mem, takes: Duration::from_millis(2), reads: Cell::new(0) };
    let walk = |mem: &Slow, or_copy| {
        let budget = Budget { or_copy, ..Budget::new(far(), u64::MAX) };
        let walk = walk_within(mem, &maps, &threads, &glibc, &Locked::Walk, budget).unwrap();
        walk.map(|unfinished| unfinished.walk.skipped)
    };
    let ended = walk(&mem, true);
    assert!(matches!(ended, Err(Busy::Large(bytes)) if bytes == IMAGE_BYTES), "{ended:?}");
    assert_eq!(walk(&mem, false).unwrap(), [""; 0]);
    mem.takes = Duration::ZERO;
    assert!((0..100).any(|_| walk(&mem, true).is_ok()));
}

/// An arena that a thread was changing as the copy was made is left out, and named.
#[test]
fn a_walk_of_a_copy_leaves_a_locked_arena_out() {
    let img = heap_image(&L, 1, false);
    let glibc = Glibc::with_layout("libc.so.6", L);
    let (heap, _) = img.parts[1];
    img.mem.put(heap + L.heap_info, &1i32.to_le_bytes());
    let (image, whole) = copy_of(&img.mem.0.borrow());
    let walk = walk_copied(&image, &whole, &img.maps, &img.threads, &glibc).unwrap();
    let state = format!("the arena at {:#x}: ", heap + L.heap_info);
    assert!(walk.skipped.iter().any(|part| part.starts_with(&state)), "{:?}", walk.skipped);
    assert!(
        walk.chunks.iter().any(|c| c.addr < heap)
            && walk.chunks.iter().all(|c| !(heap..heap + HEAP_MAX).contains(&c.addr))
    );
}
