//! Tests of where the heap is, told without a walk.

use super::*;
use crate::heapwalk::located::locate;

/// Every chunk is in the memory that is named, and so are malloc's records. A mapping
/// that the program made for itself is not.
#[test]
fn the_memory_of_the_heap_is_told_without_a_walk() {
    for l in image_layouts() {
        let mut img = heap_image(&l, 1, false);
        let own = 0x7c00_0000_0000u64;
        img.mem.0.borrow_mut().insert(own, vec![1; PAGE as usize]);
        img.maps.insert(1, anon(own, own + 2 * HEAP_MAX, "rw-p"));
        let glibc = Glibc::with_layout("libc.so.6", l);
        let ranges = locate(&mut window(&img.mem), &img.maps, &glibc).unwrap().all();
        assert!(ranges.is_sorted_by(|a, b| a.1 < b.0), "in address order, apart: {ranges:x?}");
        let holds = |at: u64| ranges.iter().any(|r| (r.0..r.1).contains(&at));
        assert!(img.chunks.iter().all(|chunk| holds(chunk.0)), "{ranges:x?}");
        assert!(holds(img.parts[3].0) && !holds(own), "{ranges:x?}");
    }
}

/// The kernel shows a block and the program's own memory before it as one mapping. The
/// block is found all the same.
#[test]
fn a_block_behind_the_programs_own_memory_is_found() {
    let mut img = heap_image(&L, 1, false);
    let (block, own) = (img.parts[2].0, img.parts[2].0 - 100 * PAGE);
    img.mem.0.borrow_mut().insert(own, vec![1; 100 * PAGE as usize]);
    img.maps.iter_mut().find(|v| v.start == block).unwrap().start = own;
    let glibc = Glibc::with_layout("libc.so.6", L);
    let located = locate(&mut window(&img.mem), &img.maps, &glibc).unwrap();
    assert_eq!(located.mapped.iter().map(|b| b.region).collect::<Vec<_>>(), [img.parts[2]]);
}

/// Nothing is said where a block that malloc counts is not found, where the main arena
/// has its memory in several places, and where the time is up.
#[test]
fn where_the_heap_is_cannot_always_be_told() {
    let glibc = Glibc::with_layout("libc.so.6", L);
    let told = |img: &Image, until| locate(&mut Window::new(&img.mem, Budget::new(until, u64::MAX)), &img.maps, &glibc);
    let img = heap_image(&L, 1, false);
    assert!(told(&img, far()).is_some());
    assert!(told(&img, Instant::now()).is_none(), "out of time");
    // The blocks mapped on their own now, and the most there were.
    for off in [0, 8] {
        img.mem.put(img.parts[3].0 + 0x1000 + L.par_ints as u64 + off, &2i32.to_le_bytes());
    }
    assert!(told(&img, far()).is_none(), "one of two blocks is missing");
    assert!(told(&heap_image(&L, 1, true), far()).is_none(), "in several places");
}
