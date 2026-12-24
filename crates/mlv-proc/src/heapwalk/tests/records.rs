//! Tests of finding glibc's records: the layout of a program linked
//! statically, malloc's parameters, the cache's bins, glibc's version,
//! and the search of glibc's data.

use std::time::Instant;

use mlv_core::walk::ChunkState;

use super::*;
use crate::heapwalk::arenas::{parse_par, tcache_bin};
use crate::heapwalk::layout::{GLIBC_2_35, GLIBC_2_43};
use crate::stop::{REGISTER_NAMES, StoppedThread};

/// A program linked statically with glibc 2.35 to 2.41: its arena has
/// 2.42's shape too, but its first chunk, the main thread's cache
/// structure, has 2.35's size, and the walk takes 2.35's layout. The
/// brk heap starts with the thread-local storage, before `sbrk_base`.
#[test]
fn a_static_program_gets_the_layout_its_records_fit() {
    let l = GLIBC_2_35;
    let mem = Fake::default();
    let data = 0x4b_0000u64;
    mem.0.borrow_mut().insert(data, vec![0; 0x2000]);
    let st = data + 0x7c0;
    let h = 0xd9_e000u64;
    mem.0.borrow_mut().insert(h, vec![0; 0x2000]);
    let tc = h + 0xd80;
    let block = tc + l.tcache_struct_chunk;
    let top = block + 0x40;
    main_header(&mem, tc, l.tcache_struct_chunk, true);
    main_header(&mem, block, 0x40, true);
    main_header(&mem, top, h + 0x2000 - top, true);
    // The block is cached: bin 2 of the main thread's cache.
    mem.put_u64(tc + 16 + l.tcache_entries as u64 + 16, block + 16);
    mem.put_u64(block + 16, (block + 16) >> 12);
    mem.put_u64(block + 24, 0x1234_5678_9abc_def0);
    state(&mem, &l, st, top, st);
    par(&mem, &l, data + 0x720, tc);
    // The main thread holds its cache in its thread-local storage.
    let tp = h + 0xd00;
    mem.put_u64(tls_at(tp, 0x40), tc + 16);
    let threads = [StoppedThread { tid: 7, tp, ip: 0, regs: [0; REGISTER_NAMES.len()], signal: 0 }];
    let one = vec![file(data, data + 0x2000, "/prog"), named(anon(h, h + 0x2000, "rw-p"), "[heap]")];
    // The kernel can show the brk heap as two mappings that touch (on
    // arm64 it split one at a 2 MiB boundary): the top chunk lies in the
    // second.
    let split = vec![
        file(data, data + 0x2000, "/prog"),
        named(anon(h, h + 0x1000, "rw-p"), "[heap]"),
        named(anon(h + 0x1000, h + 0x2000, "rw-p"), "[heap]"),
    ];
    for maps in [one, split] {
        let walk = walk(&mem, &maps, &threads, &Glibc::statically_linked("/prog"), false, far()).unwrap().unwrap();
        assert!(walk.skipped.is_empty(), "{:?}", walk.skipped);
        assert_eq!(walk.arenas[0].heaps, vec![(tc, h + 0x2000)]);
        let states: Vec<ChunkState> = walk.chunks.iter().map(|c| c.state).collect();
        assert_eq!(states, vec![ChunkState::TcacheStruct { tid: 7 }, ChunkState::Tcache { tid: 7 }, ChunkState::Top]);
    }
}

/// `mp_` as a program linked statically with glibc 2.43 had it.
#[test]
fn malloc_parameters_are_read() {
    let words: [u64; 18] =
        [0x20000, 0x20000, 0x20000, 8, 0, 3, 0, 0, 0, 0x10000, 0, 0, 0, 0xd9ed80, 0x40, 0x411, 0x10, 0];
    let b: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    // glibc 2.44 has all of it but the last field.
    let size = GLIBC_2_43.par_size;
    assert_eq!((b.len(), size), (144, 136));
    let p = parse_par(&b[..size], &GLIBC_2_43, 0x4b0720).expect("plausible");
    assert_eq!((p.mmap_threshold, p.trim_threshold, p.top_pad), (0x20000, 0x20000, 0x20000));
    assert_eq!((p.mapped, p.mapped_limit, p.dynamic_threshold), (0, 65536, true));
    assert_eq!((p.sbrk_base, p.tcache_bins, p.tcache_max_bytes, p.tcache_count), (0xd9ed80, 64, 0x411, 16));
    // After `realloc` of a block mapped on its own, once it is freed.
    let mut resized = b.clone();
    resized[88..96].copy_from_slice(&16u64.to_le_bytes());
    resized[96..104].copy_from_slice(&0xdc010u64.to_le_bytes());
    let p = parse_par(&resized[..size], &GLIBC_2_43, 0x4b0720).expect("plausible");
    assert_eq!((p.mapped_bytes, p.mapped_bytes_peak), (16, 0xdc010));
    // Read with 2.35's layout, the same bytes do not agree.
    assert!(parse_par(&b[..136], &GLIBC_2_35, 0).is_none());
    assert!(parse_par(&[0; 136], &GLIBC_2_43, 0).is_none(), "zeros are no mp_");
}

#[test]
fn tcache_bins_follow_glibc() {
    assert_eq!(tcache_bin(0x20, L.tcache_bins), Some(0));
    assert_eq!(tcache_bin(0x410, L.tcache_bins), Some(63));
    assert_eq!(tcache_bin(0x420, L.tcache_bins), Some(64));
    assert_eq!(tcache_bin(0x7f0, L.tcache_bins), Some(64));
    assert_eq!(tcache_bin(0x800, L.tcache_bins), Some(65));
    assert_eq!(tcache_bin(0x3f_fff0, L.tcache_bins), Some(75), "up to 4 MiB");
    assert_eq!(tcache_bin(0x40_0000, L.tcache_bins), None);
}

#[test]
fn the_glibc_version_is_read_from_its_banner() {
    let file = b"\0\0GNU C Library (Ubuntu GLIBC 2.43-2ubuntu2.7) stable release version 2.43.\n";
    assert_eq!(glibc_version(file).as_deref(), Some("2.43"));
    assert_eq!(glibc_version(b"nothing"), None);
}

/// Glibc's data is searched for malloc's parameters (and, with no thread
/// arena, for the main arena's state) a window at a time. A program linked
/// statically has its whole .bss there: read whole, all of it would land in
/// memlive's memory, and the program would wait for as long as that takes.
/// Past the walk's time for its steps, the search gives up.
#[test]
fn glibc_data_is_searched_a_window_at_a_time() {
    let img = heap_image(&L, 2, false);
    // A .bss of 64 MiB right after glibc's data.
    let (bss, size) = (0x7f10_0000_2000u64, 64u64 << 20);
    img.mem.0.borrow_mut().insert(bss, vec![0; size as usize]);
    let mut maps = img.maps.clone();
    maps.push(anon(bss, bss + size, "rw-p"));
    let glibc = Glibc::with_layout("libc.so.6", L);
    let piece = WINDOW as usize + L.par_size;
    let walk = walk(&img.mem, &maps, &img.threads, &glibc, false, far()).unwrap().unwrap();
    assert!(walk.skipped.is_empty(), "{:?}", walk.skipped);
    assert!(walk.params.is_some(), "malloc's parameters were not found");
    assert!(img.mem.1.get() <= piece, "{} bytes read at once", img.mem.1.get());
    // The time for the steps spent, the search gives up at once.
    img.mem.1.set(0);
    let budget = Budget { steps_until: Instant::now(), ..Budget::new(far(), u64::MAX) };
    let late =
        walk_within(&img.mem, &maps, &img.threads, &glibc, &Locked::Wait(&|| true), budget).unwrap().unwrap().finish();
    assert!(late.params.is_none(), "malloc's parameters found after the time for steps");
    assert!(img.mem.1.get() <= piece, "{} bytes read at once", img.mem.1.get());
}
