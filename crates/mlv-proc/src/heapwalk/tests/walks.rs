//! Tests of whole walks: a thread arena in each layout, a main arena whose
//! memory is not contiguous, images of a whole heap, and the index of the
//! chunks read.

use mlv_core::walk::ChunkState;

use super::*;
use crate::heapwalk::arenas::TLS_BELOW;
use crate::heapwalk::chunks::{Chunks, Find, IN_USE, Raw, Seg, fingerprint};
use crate::heapwalk::layout::GLIBC_2_43;
use crate::stop::{REGISTER_NAMES, StoppedThread};

/// The index of chunks by address, for a run of chunks close together
/// (bits) and one of chunks far apart, some of them close together (spans
/// searched by halves): every chunk is found at its address, nothing
/// between them, before them or after them, and the spans are no more than
/// the chunks.
#[test]
fn chunks_are_found_by_their_address_close_together_or_far_apart() {
    let mut raws = Vec::new();
    let run = |raws: &mut Vec<Raw>, start: u64, sizes: &mut dyn Iterator<Item = u64>| {
        let (first, mut at) = (raws.len(), start);
        for size in sizes {
            raws.push(Raw::new(at, size, IN_USE, 0, 0));
            at += size;
        }
        Seg { arena: 0, chunks: first..raws.len(), region: (start, at), heap: (start, at), name: String::new() }
    };
    let close = run(&mut raws, 0x10_0000, &mut (0..1000u64).map(|k| 32 + k % 5 * 16));
    let apart = run(&mut raws, 0x100_0000, &mut (0..500u64).map(|k| if k % 50 < 10 { 32 } else { 0x1000 << (k % 7) }));
    // Chunks 512 bytes apart, whose bits and counts would take 6 bytes
    // a chunk.
    let wide = run(&mut raws, 0x1000_0000, &mut (0..300u64).map(|_| 512));
    let segs = [&close, &apart, &wide];
    let index = Chunks::new(&raws, &segs, &mut || false).expect("no deadline");
    assert!(matches!(index.runs[0].2, Find::Bits { .. }) && matches!(index.runs[1].2, Find::Spans { .. }));
    assert!(matches!(index.runs[2].2, Find::Spans { .. }));
    // 4 bytes a chunk at most, and a span's end after each run.
    for s in segs {
        let one = Chunks::new(&raws, &[s], &mut || false).expect("no deadline");
        let bytes = one.bits.len() * 8 + one.before.len() * 4 + one.spans.len() * 4;
        assert!(bytes <= 4 * (s.chunks.len() + 1), "{bytes} bytes for {} chunks", s.chunks.len());
    }
    for (i, r) in raws.iter().enumerate() {
        assert_eq!(index.at(r.addr).map(|(k, c)| (k, c.addr)), Some((i, r.addr)));
        for off in [8, 16, r.size() - 16] {
            assert!(off >= r.size() || index.at(r.addr + off).is_none(), "{:#x} + {off:#x}", r.addr);
        }
    }
    let last = raws.last().expect("chunks");
    for addr in [0, 0x10_0000 - 16, 0x100_0000 - 16, 0x1000_0000 - 16, last.addr + last.size(), u64::MAX - 15] {
        assert!(index.at(addr).is_none(), "{addr:#x}");
    }
}

/// A thread arena of one heap, in layout `l`: the cache structure, a
/// block, a cached chunk, a binned chunk, with fast bins a chunk in
/// one, and the top chunk; thread 42 holds the cache and the arena.
fn walk_a_thread_arena(l: &Layout) {
    let h = 0x7f00_0000_0000u64;
    let mem = Fake::default();
    mem.0.borrow_mut().insert(h, vec![0; 0x10000]);
    let mut maps = vec![anon(h, h + 0x10000, "rw-p"), anon(h + 0x10000, h + HEAP_MAX, "---p")];
    // heap_info: this heap's arena right after it, no previous heap.
    let info: &[u64] = if l.heap_pagesize {
        &[h + l.heap_info, 0, 0x10000, 0x10000, 4096]
    } else {
        &[h + l.heap_info, 0, 0x10000, 0x10000]
    };
    for (i, &v) in info.iter().enumerate() {
        mem.put_u64(h + 8 * i as u64, v);
    }
    // The first chunk's block is 16-aligned after the arena's state.
    let first = (h + l.heap_info + l.state_size + CHUNK_HDR).next_multiple_of(16) - CHUNK_HDR;
    let tc = first;
    let block = tc + l.tcache_struct_chunk;
    let (cached, binned, fast) = (block + 0x40, block + 0x70, block + 0x100);
    let top = if l.state_fastbins.is_some() { fast + 0x30 } else { fast };
    header(&mem, tc, l.tcache_struct_chunk, true);
    header(&mem, block, 0x40, true);
    header(&mem, cached, 0x30, true);
    header(&mem, binned, 0x90, true);
    mem.put_u64(binned + 16, h + l.heap_info + 8); // its list pointers: the unsorted bin
    mem.put_u64(binned + 24, h + l.heap_info + 8);
    if l.state_fastbins.is_some() {
        // A chunk of 0x30 in fast bin 1, the last of its list: it looks
        // in use (the top chunk's lowest bit).
        header(&mem, fast, 0x30, false);
        mem.put_u64(fast, 0x90);
        mem.put_u64(fast + 16, if l.safe_linking { (fast + 16) >> 12 } else { 0 });
        header(&mem, top, h + 0x10000 - top, true);
    } else {
        header(&mem, top, h + 0x10000 - top, false);
        mem.put_u64(top, 0x90); // the free chunk's size, repeated at its end
    }
    state(&mem, l, h + l.heap_info, top, h + l.heap_info);
    if let Some(at) = l.state_fastbins {
        mem.put_u64(h + l.heap_info + at as u64 + 8, fast);
    }
    // The cache: bin 1 (chunks of 0x30) lists the cached chunk.
    let key = if l.key_is_struct { tc + 16 } else { 0x5a5a_1234_9876_a5a5u64 };
    mem.put_u64(tc + 16 + l.tcache_entries as u64 + 8, cached + 16);
    mem.put_u64(cached + 16, if l.safe_linking { (cached + 16) >> 12 } else { 0 }); // last in its chain
    mem.put_u64(cached + 24, key);
    // The block's second word is not the key but has its fingerprint
    // (see `Raw`): read again, it is told from the key.
    let decoy = (1u64..).map(|d| key ^ d).find(|&w| fingerprint(w) == fingerprint(key)).expect("a decoy");
    mem.put_u64(block + 24, decoy);
    // Thread 42 holds its cache 0x40 bytes from its thread pointer, and
    // its arena 0x48 bytes from it.
    let tp = 0x7e00_0000_8000u64;
    mem.0.borrow_mut().insert(if TLS_BELOW { tp - TLS_WINDOW } else { tp }, vec![0; TLS_WINDOW as usize]);
    mem.put_u64(tls_at(tp, 0x40), tc + 16);
    mem.put_u64(tls_at(tp, 0x48), h + l.heap_info);
    let threads = [StoppedThread { tid: 42, tp, ip: 0, regs: [0; REGISTER_NAMES.len()], signal: 0 }];
    // Blocks mapped on their own, in one area (their mappings touch):
    // one whose mapping ends with its chunk, one whose mapping ends 16
    // bytes after it (glibc 2.43), one aligned to 4 KiB by memalign;
    // then pages that hold none.
    let m = 0x7d00_0000_0000u64;
    mem.0.borrow_mut().insert(m, vec![0; 0x40000]);
    maps.insert(0, anon(m, m + 0x40000, "rw-p"));
    mem.put_u64(m + 8, 0x10000 | IS_MMAPPED);
    mem.put_u64(m + 0x10008, 0xfff0 | IS_MMAPPED);
    let aligned = m + 0x20ff0;
    mem.put_u64(aligned, aligned - (m + 0x20000));
    mem.put_u64(aligned + 8, 0xf000 | IS_MMAPPED);
    // The header memalign's first chunk left at the mapping's start.
    mem.put_u64(m + 0x20008, 0xfff0 | IS_MMAPPED);

    let glibc = Glibc::with_layout("libc.so.6", *l);
    let walk = walk(&mem, &maps, &threads, &glibc, false, far()).unwrap().unwrap();
    let mapped: Vec<(u64, u64)> =
        walk.chunks.iter().filter(|c| c.state == ChunkState::Mapped).map(|c| (c.block(), c.usable())).collect();
    assert_eq!(mapped, vec![(m + 16, 0x10000 - 16), (m + 0x10010, 0xfff0 - 8), (aligned + 16, 0xf000 - 8)]);
    let states: Vec<(u64, ChunkState)> =
        walk.chunks.iter().filter(|c| c.state != ChunkState::Mapped).map(|c| (c.addr, c.state)).collect();
    let mut expected = vec![
        (tc, ChunkState::TcacheStruct { tid: 42 }),
        (block, ChunkState::InUse),
        (cached, ChunkState::Tcache { tid: 42 }),
        (binned, ChunkState::Binned),
    ];
    if l.state_fastbins.is_some() {
        expected.push((fast, ChunkState::Binned));
    }
    expected.push((top, ChunkState::Top));
    assert_eq!(states, expected, "{l:?}");
    assert_eq!(
        walk.regions,
        vec![(m, m + 0x10000), (m + 0x10000, m + 0x20000), (m + 0x20000, m + 0x30000), (h, h + HEAP_MAX)]
    );
    assert_eq!(walk.arenas[0].threads, vec![42]);
    assert!(!walk.arenas[0].main);

    // A thread stopped while holding the arena's lock: try again.
    mem.put(h + l.heap_info, &1u32.to_le_bytes());
    assert!(matches!(super::walk(&mem, &maps, &threads, &glibc, false, far()).unwrap(), Err(Busy::Arena(_))));
    let forced = super::walk(&mem, &maps, &threads, &glibc, true, far()).unwrap().unwrap();
    assert!(forced.chunks.iter().all(|c| c.state == ChunkState::Mapped) && forced.skipped.len() == 1);
}

#[test]
fn a_thread_arena_is_walked_and_its_chunks_classified() {
    walk_a_thread_arena(&L);
}

/// Older glibc: fast bins, 64 cache bins, a key that is a random value
/// (2.35) or the address of the cache structure, without safe-linking
/// (2.31).
#[test]
fn older_layouts_walk_their_fast_bins_and_caches() {
    for v in ["2.31", "2.33", "2.35", "2.39", "2.41", "2.42"] {
        walk_a_thread_arena(&layout_for(v).unwrap());
    }
    assert_eq!(layout_for("2.43"), Some(GLIBC_2_43));
    assert_eq!(layout_for("2.44"), Some(GLIBC_2_43));
    assert_eq!(layout_for("2.29"), None);
    assert_eq!(layout_for("2.45"), None, "not known yet");
}

#[test]
fn a_main_arena_that_is_not_contiguous_is_walked_through_its_parts() {
    let l = GLIBC_2_43;
    let mem = Fake::default();
    // glibc's data: the main arena's state, and mp_ saying where the
    // brk heap starts.
    let data = 0x7f10_0000_0000u64;
    mem.0.borrow_mut().insert(data, vec![0; 0x2000]);
    let st = data + 0x100;
    // The brk heap: a block, a free chunk in the unsorted bin, then the
    // two fenceposts glibc left when brk could not grow.
    let h = 0x5600_0000_0000u64;
    mem.0.borrow_mut().insert(h, vec![0; 0x1000]);
    main_header(&mem, h, 0x40, true);
    main_header(&mem, h + 0x40, 0xfa0, true);
    mem.put_u64(h + 0x40 + 16, st + l.state_bins as u64 - 16);
    mem.put_u64(h + 0x40 + 24, st + l.state_bins as u64 - 16);
    main_header(&mem, h + 0xfe0, CHUNK_HDR, false);
    main_header(&mem, h + 0xff0, CHUNK_HDR, true);
    // A mapping glibc took instead: a block, then the top chunk.
    let m = 0x7e00_0010_0000u64;
    mem.0.borrow_mut().insert(m, vec![0; 0x10_0000]);
    main_header(&mem, m, 0x40, true);
    main_header(&mem, m + 0x40, 0x10_0000 - 0x40, true);
    state(&mem, &l, st, m + 0x40, st);
    mem.put(st + 4, &NONCONTIGUOUS.to_le_bytes());
    mem.put_u64(st + l.state_bins as u64, h + 0x40);
    mem.put_u64(st + l.state_bins as u64 + 8, h + 0x40);
    par(&mem, &l, data + 0x1000, h);
    let maps = vec![
        named(anon(h, h + 0x1000, "rw-p"), "[heap]"),
        anon(m, m + 0x10_0000, "rw-p"),
        file(data, data + 0x2000, "libc.so.6"),
    ];
    let walk = walk(&mem, &maps, &[], &Glibc::with_layout("libc.so.6", l), false, far()).unwrap().unwrap();
    assert!(walk.skipped.is_empty(), "{:?}", walk.skipped);
    assert_eq!(walk.arenas[0].heaps, vec![(h, h + 0x1000), (m, m + 0x10_0000)]);
    let states: Vec<(u64, ChunkState)> = walk.chunks.iter().map(|c| (c.addr, c.state)).collect();
    assert_eq!(
        states,
        vec![
            (h, ChunkState::InUse),
            (h + 0x40, ChunkState::Binned),
            (m, ChunkState::InUse),
            (m + 0x40, ChunkState::Top)
        ]
    );
}

/// The images below, whole, walk whole: every chunk is found in the
/// state it was made in, and nothing is left out.
#[test]
fn a_heap_image_is_walked_whole() {
    for (l, scattered) in image_layouts().into_iter().flat_map(|l| [(l, false), (l, true)]) {
        for seed in 1..4 {
            let img = heap_image(&l, seed, scattered);
            let glibc = Glibc::with_layout("libc.so.6", l);
            let walk = walk(&img.mem, &img.maps, &img.threads, &glibc, false, far()).unwrap().unwrap();
            assert!(walk.skipped.is_empty(), "{:?}", walk.skipped);
            let mut found: Vec<(u64, ChunkState)> = walk.chunks.iter().map(|c| (c.addr, c.state)).collect();
            let mut made = img.chunks.clone();
            found.sort_unstable_by_key(|c| c.0);
            made.sort_unstable_by_key(|c| c.0);
            assert_eq!(found, made, "{l:?}, seed {seed}, scattered {scattered}");
            assert!(walk.chunks.is_sorted_by_key(|c| c.addr), "in address order");
            assert_eq!(walk.arenas.iter().find(|a| a.main).map(|a| a.contiguous), Some(!scattered));
            let unsorted: u32 =
                walk.arenas.iter().flat_map(|a| &a.bins).filter(|t| t.index == 1).map(|t| t.count).sum();
            assert_eq!(unsorted as usize, img.free.len());
        }
    }
}

/// glibc names the memory it maps where it is asked to
/// (`glibc.mem.decorate_maps`), and a program can name its own: the walk is the
/// same.
#[test]
fn a_heap_whose_memory_has_names_is_walked_whole() {
    for (l, scattered) in image_layouts().into_iter().flat_map(|l| [(l, false), (l, true)]) {
        let mut img = heap_image(&l, 5, scattered);
        let glibc = Glibc::with_layout("libc.so.6", l);
        let walked = |img: &Image| walk(&img.mem, &img.maps, &img.threads, &glibc, false, far()).unwrap().unwrap();
        let unnamed = walked(&img);
        assert!(unnamed.skipped.is_empty(), "{:?}", unnamed.skipped);
        for v in img.maps.iter_mut().filter(|v| v.name.is_none()) {
            v.name = Some("[anon: glibc: malloc]".into());
        }
        assert_eq!(walked(&img), unnamed, "{l:?}, scattered {scattered}");
    }
}

/// A program can move the break itself: its memory then lies between two parts
/// of the brk heap, the first closed with two fenceposts, or with three where
/// 48 bytes were left of the top chunk. The walk finds each part, wherever the
/// program's memory ends, and passes over what looks like a chunk there. A part
/// it does not find is said.
#[test]
fn a_brk_heap_that_the_program_split_is_walked() {
    let l = GLIBC_2_43;
    let (b, data) = (0x5600_0000_0000u64, 0x7f10_0000_0000u64);
    let mem = Fake::default();
    // What the program keeps in its own memory.
    mem.0.borrow_mut().insert(b, vec![7; 0x2_0000]);
    mem.0.borrow_mut().insert(data, vec![0; 0x2000]);
    let maps = vec![named(anon(b, b + 0x2_0000, "rw-p"), "[heap]"), file(data, data + 0x2000, "libc.so.6")];
    // Parts of a block in use and a free chunk, the last with the top chunk
    // after them.
    let parts = [(b, b + 0x3000), (b + 0x7a30, b + 0x9000), (b + 0x9010, b + 0x2_0000)];
    let (mut made, mut heaps) = (Vec::new(), Vec::new());
    for (n, (start, end)) in parts.into_iter().enumerate() {
        let fenceposts = n as u64 + 2;
        let (free, last) = (start + 0x400, if n == 2 { start + 0xc00 } else { end - fenceposts * CHUNK_HDR });
        mem.put_u64(start, 0);
        main_header(&mem, start, free - start, true);
        main_header(&mem, free, last - free, true);
        mem.put_u64(last, last - free);
        made.extend([(start, ChunkState::InUse), (free, ChunkState::Binned)]);
        if n == 2 {
            main_header(&mem, last, end - last, false);
            made.push((last, ChunkState::Top));
        } else {
            (0..fenceposts).for_each(|i| main_header(&mem, last + i * CHUNK_HDR, CHUNK_HDR, i > 0));
        }
        heaps.push((start, end));
    }
    // Two chunks that lead nowhere, among the program's own.
    let decoy = b + 0x5000;
    mem.put_u64(decoy, 0);
    main_header(&mem, decoy, 0x40, true);
    main_header(&mem, decoy + 0x40, 0x40, true);
    let top = made[made.len() - 1].0;
    state(&mem, &l, data + 0x100, top, data + 0x100);
    mem.put_u64(data + 0x100 + l.state_next as u64 + 24, 0x2_0000);
    par(&mem, &l, data + 0x1000, b);
    let walked = || walk(&mem, &maps, &[], &Glibc::with_layout("libc.so.6", l), false, far()).unwrap().unwrap();
    let walk = walked();
    assert!(walk.skipped.is_empty(), "{:?}", walk.skipped);
    assert_eq!(walk.chunks.iter().map(|c| (c.addr, c.state)).collect::<Vec<_>>(), made);
    assert_eq!((&walk.regions, &walk.arenas[0].heaps), (&heaps, &heaps));
    // The top chunk written over: nothing tells the part that holds it.
    mem.put_u64(top + 8, 0x4141_4141_4141_4141);
    let walk = walked();
    assert_eq!((&walk.regions[..], &walk.arenas[0].heaps[..]), (&heaps[..2], &heaps[..2]));
    let from = parts[1].1;
    let why = "the program moved the break itself (`sbrk`), and memlive did not find where malloc went on";
    assert_eq!(walk.skipped, [format!("the main arena from {from:#x} on: {why}")]);
}

/// `realloc` changes the size of a block mapped on its own, and where its mapping
/// ends. For an aligned block, the header that glibc left at the start of the
/// mapping then still has the size the block was made with.
#[test]
fn an_aligned_block_that_was_resized_is_found() {
    let l = GLIBC_2_43;
    let mut img = heap_image(&l, 5, false);
    let at = 0x7c00_0000_0000u64;
    // Mappings that touch: how many pages each had at first and has now, and
    // the block's alignment.
    let made = [(8, 20, 64), (30, 9, 0x1000), (12, 12, 0x2000)];
    let end = at + made.iter().map(|m| m.1 * PAGE).sum::<u64>();
    img.mem.0.borrow_mut().insert(at, vec![0; (end - at) as usize]);
    img.maps.insert(0, anon(at, end, "rw-p"));
    let mut start = at;
    let mut blocks = Vec::new();
    for (was, now, align) in made {
        img.mem.put_u64(start + 8, (was * PAGE - CHUNK_HDR) | IS_MMAPPED);
        let (before, size) = (align - CHUNK_HDR, now * PAGE - align);
        img.mem.put_u64(start + before, before);
        img.mem.put_u64(start + before + 8, size | IS_MMAPPED);
        blocks.push((start + align, size - 8));
        start += now * PAGE;
    }
    blocks.push((img.parts[2].0 + CHUNK_HDR, 0x1_0000 - CHUNK_HDR));
    // malloc counts them, now and at most so far.
    for off in [0, 8] {
        img.mem.put(img.parts[3].0 + 0x1000 + l.par_ints as u64 + off, &(blocks.len() as i32).to_le_bytes());
    }
    let walk = walk(&img.mem, &img.maps, &img.threads, &Glibc::with_layout("libc.so.6", l), false, far());
    let walk = walk.unwrap().unwrap();
    assert!(walk.skipped.is_empty(), "{:?}", walk.skipped);
    let mapped = walk.chunks.iter().filter(|c| c.state == ChunkState::Mapped);
    assert_eq!(mapped.map(|c| (c.block(), c.usable())).collect::<Vec<_>>(), blocks);
}

/// Blocks mapped on their own with more of the program's memory between them
/// than a walk looks at for the next one: malloc's count says that there are
/// more, and the walk finds them. One of them lies in two mappings, as where the
/// program locked a part of it. How many are missing after that is said.
#[test]
fn blocks_between_memory_of_the_program_are_found_by_mallocs_count() {
    let l = GLIBC_2_43;
    let mut img = heap_image(&l, 7, false);
    let (own, block) = (100 * PAGE, 40 * PAGE);
    let at = 0x7c00_0000_0000u64;
    let end = at + 3 * (own + block);
    img.mem.0.borrow_mut().insert(at, vec![7; (end - at) as usize]);
    let made: Vec<u64> = (0..3).map(|i| at + own + i * (own + block)).collect();
    for &start in &made {
        img.mem.put_u64(start, 0);
        img.mem.put_u64(start + 8, (block - CHUNK_HDR) | IS_MMAPPED);
    }
    let split = made[1] + PAGE;
    img.maps.extend([anon(at, split, "rw-p"), anon(split, end, "rw-p")]);
    img.maps.sort_unstable_by_key(|v| v.start);
    let glibc = Glibc::with_layout("libc.so.6", l);
    let walk_with_count = |n: i32| {
        // Now, and at most so far.
        for off in [0, 8] {
            img.mem.put(img.parts[3].0 + 0x1000 + l.par_ints as u64 + off, &n.to_le_bytes());
        }
        let walk = walk(&img.mem, &img.maps, &img.threads, &glibc, false, far()).unwrap().unwrap();
        assert!(walk.chunks.is_sorted_by_key(|c| c.addr), "in address order");
        let mapped = walk.chunks.iter().filter(|c| c.state == ChunkState::Mapped);
        (mapped.map(|c| (c.addr, c.usable())).collect::<Vec<_>>(), walk.regions, walk.skipped)
    };
    // The image has one more, in an area of its own.
    let mut all: Vec<(u64, u64)> = made.iter().map(|&start| (start, block - CHUNK_HDR - 8)).collect();
    all.push((img.parts[2].0, 0x1_0000 - CHUNK_HDR));
    let (found, regions, skipped) = walk_with_count(4);
    assert_eq!((&found, skipped), (&all, Vec::new()));
    assert!(made.iter().all(|&start| regions.contains(&(start, start + block))), "{regions:x?}");
    let (found, _, skipped) = walk_with_count(6);
    assert_eq!((found, skipped), (all, vec!["2 of 6 separately mapped blocks: memlive did not find them".into()]));
}
