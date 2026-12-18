//! Tests of the walk over memory that nothing changes any more, a core file's:
//! the heap found without the name the kernel gives it, and arenas whose lock a
//! thread held when the program ended.

use super::*;

/// The image's mappings as a core file has them: the heap without its name.
fn unnamed(img: &Image) -> Vec<Vma> {
    let mut maps = img.maps.clone();
    for v in maps.iter_mut().filter(|v| v.name.as_deref() == Some("[heap]")) {
        *v = anon(v.start, v.end, "rw-p");
    }
    maps
}

/// Where the heap is comes from the main arena's records, whether the C
/// library's version is known or its layout is guessed, and with a heap the
/// kernel shows as two mappings that touch. A main arena that also has memory
/// from elsewhere does not say which part is which.
#[test]
fn the_heap_is_found_by_the_main_arenas_records() {
    for l in image_layouts() {
        let img = heap_image(&l, 3, false);
        let (start, end) = img.parts[0];
        let known = Glibc::with_layout("libc.so.6", l);
        let guessed = Glibc::of_unknown_version("libc.so.6");
        let mut maps = unnamed(&img);
        for glibc in [&known, &guessed] {
            assert_eq!(brk_heap_by_records(&img.mem, &maps, glibc, far()), Some((start, end)), "{l:?}");
        }
        maps.splice(0..1, [anon(start, start + 0x1000, "rw-p"), anon(start + 0x1000, end, "rw-p")]);
        assert_eq!(brk_heap_by_records(&img.mem, &maps, &known, far()), Some((start, end)), "{l:?}, in two parts");
        maps.remove(1);
        assert_eq!(brk_heap_by_records(&img.mem, &maps, &known, far()), None, "{l:?}, its top chunk not there");
        let parts = heap_image(&l, 3, true);
        assert_eq!(brk_heap_by_records(&parts.mem, &unnamed(&parts), &known, far()), None, "{l:?}, in parts");
    }
}

/// A walk with a layout that is guessed says by what, and finds the same.
#[test]
fn a_c_library_that_could_not_be_read_is_told_by_its_records() {
    let img = heap_image(&L, 5, false);
    let glibc = Glibc::of_unknown_version("libc.so.6");
    let walk = walk_for_good(&img.mem, &img.maps, &img.threads, &glibc, u64::MAX).unwrap();
    assert_eq!(walk.glibc, format!("{} by its records", L.versions));
    assert_eq!(walk.chunks.len(), img.chunks.len());
}

/// An arena whose lock a thread holds is left out of a walk of a program that
/// runs on, which can walk it later, but walked in memory that stays as it is:
/// a program that glibc ends for damage it found in the heap holds the lock of
/// the very arena to look at. Only one whose records do not hold together is
/// left out, and named.
#[test]
fn a_locked_arena_is_walked_in_memory_that_stays_as_it_is() {
    for l in image_layouts() {
        let img = heap_image(&l, 4, false);
        let glibc = Glibc::with_layout("libc.so.6", l);
        let whole = walk(&img.mem, &img.maps, &img.threads, &glibc, false, far()).unwrap().unwrap();
        let main = whole.arenas.iter().find(|a| a.main).unwrap().state;
        img.mem.put(main, &1u32.to_le_bytes());
        let running = walk(&img.mem, &img.maps, &img.threads, &glibc, true, far()).unwrap().unwrap();
        assert!(running.chunks.len() < whole.chunks.len() && running.skipped.len() == 1, "{:?}", running.skipped);
        let still = walk_for_good(&img.mem, &img.maps, &img.threads, &glibc, u64::MAX).unwrap();
        assert_eq!((still.chunks, still.skipped), (whole.chunks, Vec::new()), "{l:?}");
        // Its first bin half changed.
        img.mem.put_u64(main + l.state_bins as u64, 0x123);
        let still = walk_for_good(&img.mem, &img.maps, &img.threads, &glibc, u64::MAX).unwrap();
        assert_eq!(still.chunks.len(), running.chunks.len());
        assert_eq!(
            still.skipped,
            [format!("arena at {main:#x}: a thread held its lock and had half changed its records; not walked")]
        );
    }
}

/// A walk goes over as many chunks as it is given, and names what is left.
#[test]
fn a_walk_of_memory_that_stays_is_bounded_in_chunks() {
    let img = heap_image(&L, 6, false);
    let glibc = Glibc::with_layout("libc.so.6", L);
    let walk = walk_for_good(&img.mem, &img.maps, &img.threads, &glibc, 300).unwrap();
    assert!(walk.chunks.len() <= 300, "{} chunks", walk.chunks.len());
    assert!(!walk.skipped.is_empty());
}
