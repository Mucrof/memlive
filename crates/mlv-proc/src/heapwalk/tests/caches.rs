//! Tests of the threads' caches: which chunks they hold, and what is left
//! unknown when a cache or a chunk's key cannot be read.

use anyhow::Result;
use mlv_core::memory::MemoryReader;
use mlv_core::walk::ChunkState;

use super::*;
use crate::heapwalk::arenas::{TLS_BELOW, tcache_bin};
use crate::stop::{REGISTER_NAMES, StoppedThread};

#[test]
fn a_broken_chain_is_reported_not_guessed() {
    let mem = Fake::default();
    mem.0.borrow_mut().insert(0x1000, vec![0; 0x1000]);
    header(&mem, 0x1000, 0x40, true);
    header(&mem, 0x1040, 0x7, true); // garbage
    assert!(chunks(&mut window(&mem), 0x1000, 0x2000, Some(0x1800)).unwrap_err().contains("damaged at 0x1040"));
}

/// A thread's cache structure is read where its storage says it is, in a
/// heap the walk left out too: the chunks it lists in the heaps walked are
/// cached, not in use. If structures were looked for among the chunks
/// walked only, a thread whose heap is left out (damaged, or not reached in
/// time) would lose its structure, and its cached chunks in the main arena
/// would be taken for blocks in use.
#[test]
fn a_cache_whose_structure_lies_in_a_heap_left_out_still_tells_its_chunks() {
    for l in image_layouts() {
        let img = heap_image(&l, 3, false);
        // The thread arena's heap damaged right after the structure: the
        // walk leaves out what follows.
        let (h, tc) = (img.parts[1].0, image_cache(&img, &l));
        img.mem.put_u64(tc - CHUNK_HDR + l.tcache_struct_chunk + 8, 0xffff_ffff_ffff_ffc1);
        let glibc = Glibc::with_layout("libc.so.6", l);
        let walk = walk(&img.mem, &img.maps, &img.threads, &glibc, false, far()).unwrap().unwrap();
        let damaged = format!("the heap at {h:#x} from ");
        assert!(walk.skipped.iter().any(|m| m.starts_with(&damaged)), "{l:?}: {:?}", walk.skipped);
        assert!(!walk.skipped.iter().any(|m| m.contains("cache")), "{l:?}: {:?}", walk.skipped);
        let (b, e) = img.parts[0];
        let mut cached = 0;
        for &(addr, made) in img.chunks.iter().filter(|c| (b..e).contains(&c.0)) {
            let found = walk.chunks.iter().find(|c| c.addr == addr).map(|c| c.state);
            match made {
                // Whose: the chain that lists it may run through the
                // heap left out.
                ChunkState::Tcache { .. } => {
                    assert!(matches!(found, Some(ChunkState::Tcache { .. })), "{l:?}: {addr:#x} {found:?}");
                    cached += 1;
                }
                s => assert_eq!(found, Some(s), "{l:?}: {addr:#x}"),
            }
        }
        assert!(cached > 0, "{l:?}: no chunk of the main arena cached");
        let cache = walk.caches.iter().find(|c| c.addr == tc && c.tid == 42);
        let cache = cache.unwrap_or_else(|| panic!("{l:?}: {:?}", walk.caches));
        // Its numbers count the cached chunks of both heaps, but not the
        // damaged one, whose size is not known.
        let damaged = tc - CHUNK_HDR + l.tcache_struct_chunk;
        let made = |&&(addr, made): &&(u64, ChunkState)| matches!(made, ChunkState::Tcache { .. }) && addr != damaged;
        let counted: u64 = cache.bins.iter().map(|b| b.count as u64).sum();
        assert_eq!(counted, img.chunks.iter().filter(made).count() as u64, "{l:?}");
        assert!(cache.bins.iter().all(|b| b.max < IMAGE_BYTES), "{l:?}: {:?}", cache.bins);
    }
}

/// Where the program lets glibc keep larger blocks (`glibc.malloc.tcache_max`,
/// from 2.42), a thread's cache holds freed blocks that are mapped on their own:
/// they are cached, not in use, and count among what the cache holds.
#[test]
fn a_cache_can_hold_blocks_mapped_on_their_own() {
    let l = GLIBC_2_43;
    let img = heap_image(&l, 3, false);
    // Three blocks in the place of the image's one, the first two cached, of a
    // size that no chunk of its heaps has.
    let (m, size) = (img.parts[2].0, 0x5000);
    let blocks = [m, m + size, m + 2 * size];
    for (i, at) in blocks.into_iter().enumerate() {
        img.mem.put_u64(at + 8, size | IS_MMAPPED);
        if i < 2 {
            let next = if i == 0 { blocks[1] + CHUNK_HDR } else { 0 };
            img.mem.put_u64(at + 16, ((at + 16) >> 12) ^ next);
            img.mem.put_u64(at + 24, 0x5a5a_1234_9876_a5a5);
        }
    }
    let bin = tcache_bin(size, l.tcache_bins).unwrap();
    img.mem.put_u64(image_cache(&img, &l) + l.tcache_entries as u64 + 8 * bin as u64, m + 16);
    let walk = walk(&img.mem, &img.maps, &img.threads, &Glibc::with_layout("libc.so.6", l), false, far());
    let walk = walk.unwrap().unwrap();
    let state = |at: u64| walk.chunks.iter().find(|c| c.addr == at).map(|c| c.state);
    let cached = Some(ChunkState::Tcache { tid: 42 });
    assert_eq!(blocks.map(state), [cached, cached, Some(ChunkState::Mapped)]);
    let tally = walk.caches[0].bins.iter().find(|b| b.index as usize == bin).expect("the list of that size");
    assert_eq!((tally.count, tally.bytes), (2, 2 * size));
}

/// A program can write to a block after it freed it, over the key that marks it
/// as cached. The cache's list still leads to it, and glibc will hand it out
/// again: it is cached. That goes for a list as long as the cache says. In one
/// that is not, something is damaged, and only the key tells.
#[test]
fn a_cached_block_that_was_written_to_is_still_cached() {
    for l in image_layouts() {
        for seed in 1..=4 {
            let img = heap_image(&l, seed, false);
            let mut made = img.chunks.clone();
            made.sort_unstable_by_key(|c| c.0);
            let is_cached = |c: &(u64, ChunkState)| matches!(c.1, ChunkState::Tcache { .. });
            let written: Vec<u64> = made.iter().filter(|c| is_cached(c)).map(|c| c.0).step_by(2).collect();
            for (i, at) in written.iter().enumerate() {
                img.mem.put_u64(at + 24, 0x4141_4141_0000_0000 + i as u64);
            }
            let walked = || {
                let glibc = Glibc::with_layout("libc.so.6", l);
                let walk = walk(&img.mem, &img.maps, &img.threads, &glibc, false, far()).unwrap().unwrap();
                assert!(walk.skipped.is_empty(), "{l:?}: {:?}", walk.skipped);
                walk.chunks.iter().map(|c| (c.addr, c.state)).collect::<Vec<_>>()
            };
            assert_eq!(walked(), made, "{l:?}, seed {seed}");
            let list = |at: u64| tcache_bin(img.mem.get_u64(at + 8) & !SIZE_BITS, l.tcache_bins);
            let odd = list(written[0]);
            img.mem.put(image_cache(&img, &l) + 2 * odd.unwrap() as u64, &100u16.to_le_bytes());
            for c in made.iter_mut().filter(|c| written.contains(&c.0) && list(c.0) == odd) {
                c.1 = ChunkState::InUse;
            }
            assert_eq!(walked(), made, "{l:?}, seed {seed}, one counter wrong");
        }
    }
}

/// A thread's cache that cannot be read (here its first list starts at a
/// chunk of another list's size), when no other cache gives the key that
/// marks cached chunks, leaves every chunk that looks in use and that it
/// could hold unknown: left out of the walk with its memory, which the walk
/// says. Without this, they would be taken for blocks in use, the cached
/// ones among them.
#[test]
fn chunks_a_cache_not_read_could_hold_are_left_unknown() {
    for l in image_layouts() {
        let img = heap_image(&l, 4, false);
        let tc = image_cache(&img, &l);
        img.mem.put_u64(tc + l.tcache_entries as u64, tc);
        let glibc = Glibc::with_layout("libc.so.6", l);
        let walk = walk(&img.mem, &img.maps, &img.threads, &glibc, false, far()).unwrap().unwrap();
        let said: Vec<String> = walk.left_out().collect();
        assert_eq!(said.len(), 1, "{l:?}: {said:?}");
        assert!(said[0].starts_with("the heap walk left out a thread's cache: the cache structure at "), "{said:?}");
        assert!(said[0].ends_with(" chunks could be in it, so memlive left them out too"), "{said:?}");
        let covered = |a: u64| walk.regions.iter().any(|&(s, e)| (s..e).contains(&a));
        let (mut unknown, mut cached) = (0, 0);
        for &(addr, made) in &img.chunks {
            let found = walk.chunks.iter().find(|c| c.addr == addr).map(|c| c.state);
            let size = img.mem.get_u64(addr + 8) & !SIZE_BITS;
            let could = tcache_bin(size, l.tcache_bins).is_some();
            match made {
                ChunkState::InUse | ChunkState::Tcache { .. } if could => {
                    assert_eq!(found, None, "{l:?}: {addr:#x}, made {made:?}");
                    assert!(!covered(addr), "{l:?}: {addr:#x}'s memory taken as known");
                    unknown += 1;
                    cached += matches!(made, ChunkState::Tcache { .. }) as u32;
                }
                s => {
                    assert_eq!(found, Some(s), "{l:?}: {addr:#x}");
                    assert!(covered(addr));
                }
            }
        }
        assert!(cached > 0, "{l:?}: no cached chunk in the image");
        assert!(
            said[0].contains(&format!(" (thread 42). {unknown} chunks could be in it")),
            "{l:?}: {unknown} left unknown: {said:?}"
        );
    }
}

/// A block shaped like a cache structure that no thread's storage names is
/// not taken for one, however its lists look: a program can make any number
/// of them. Taken for one, its lists would be followed, and the chunks in
/// them taken for cached ones. A thread's structure is found through the
/// thread's storage instead, so an empty one, whose lists tell nothing, is
/// still a structure and not a block in use.
#[test]
fn a_block_shaped_like_a_cache_structure_that_no_thread_names_is_not_one() {
    let l = L;
    let h = 0x7f00_0000_0000u64;
    let mem = Fake::default();
    mem.0.borrow_mut().insert(h, vec![0; 0x10000]);
    let maps = vec![anon(h, h + 0x10000, "rw-p"), anon(h + 0x10000, h + HEAP_MAX, "---p")];
    for (i, v) in [h + l.heap_info, 0, 0x10000, 0x10000, 4096].into_iter().enumerate() {
        mem.put_u64(h + 8 * i as u64, v);
    }
    // Thread 42's cache structure, empty; a block shaped like one; a
    // block of 0x30 bytes that the shape lists, its second word a key;
    // the top chunk.
    let tc = (h + l.heap_info + l.state_size + CHUNK_HDR).next_multiple_of(16) - CHUNK_HDR;
    let shape = tc + l.tcache_struct_chunk;
    let block = shape + l.tcache_struct_chunk;
    let top = block + 0x30;
    header(&mem, tc, l.tcache_struct_chunk, true);
    header(&mem, shape, l.tcache_struct_chunk, true);
    header(&mem, block, 0x30, true);
    header(&mem, top, h + 0x10000 - top, true);
    state(&mem, &l, h + l.heap_info, top, h + l.heap_info);
    mem.put_u64(shape + 16 + l.tcache_entries as u64 + 8, block + 16);
    mem.put_u64(block + 16, (block + 16) >> 12);
    mem.put_u64(block + 24, 0x5a5a_1234_9876_a5a5);
    let tp = 0x7e00_0000_8000u64;
    mem.0.borrow_mut().insert(if TLS_BELOW { tp - TLS_WINDOW } else { tp }, vec![0; TLS_WINDOW as usize]);
    mem.put_u64(tls_at(tp, 0x40), tc + 16);
    mem.put_u64(tls_at(tp, 0x48), h + l.heap_info);
    let threads = [StoppedThread { tid: 42, tp, ip: 0, regs: [0; REGISTER_NAMES.len()], signal: 0 }];
    let glibc = Glibc::with_layout("libc.so.6", l);
    let walk = walk(&mem, &maps, &threads, &glibc, false, far()).unwrap().unwrap();
    let states: Vec<(u64, ChunkState)> = walk.chunks.iter().map(|c| (c.addr, c.state)).collect();
    assert_eq!(
        states,
        vec![
            (tc, ChunkState::TcacheStruct { tid: 42 }),
            (shape, ChunkState::InUse),
            (block, ChunkState::InUse),
            (top, ChunkState::Top)
        ]
    );
    assert!(walk.caches.is_empty(), "{:?}", walk.caches);
    assert!(walk.skipped.is_empty(), "{:?}", walk.skipped);
}

/// Memory that fails every read of the word at `at` once a read of
/// the thread-local storage of the thread whose thread pointer is `tp`
/// has come: the walk along the headers, before it, reads the word;
/// classifying the chunks, after it, reads it again.
struct Failing {
    mem: Fake,
    at: u64,
    tp: u64,
    armed: std::cell::Cell<bool>,
}

impl MemoryReader for Failing {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize, String> {
        let span = addr..addr.saturating_add(buf.len() as u64);
        if span.start < self.tp + TLS_WINDOW && self.tp - TLS_WINDOW < span.end {
            self.armed.set(true);
        }
        if self.armed.get() && span.contains(&self.at) {
            return Err("gone".into());
        }
        self.mem.read(addr, buf)
    }
}

/// A cached chunk whose second word, which says it is cached, cannot be
/// read again is left unknown where its list does not tell either, its memory
/// with it, which the walk says. Without this, it would be taken for a block in
/// use.
#[test]
fn a_chunk_whose_key_cannot_be_read_again_is_left_unknown() {
    let img = heap_image(&L, 2, false);
    let (b, e) = img.parts[0];
    let cached = img
        .chunks
        .iter()
        .find(|c| (b..e).contains(&c.0) && matches!(c.1, ChunkState::Tcache { .. }))
        .expect("a cached chunk in the main arena")
        .0;
    // The cache says another length of its list.
    let list = tcache_bin(img.mem.get_u64(cached + 8) & !SIZE_BITS, L.tcache_bins).unwrap();
    img.mem.put(image_cache(&img, &L) + 2 * list as u64, &100u16.to_le_bytes());
    let tp = img.threads[0].tp;
    let mem = Failing { mem: img.mem, at: cached + CHUNK_HDR + 8, tp, armed: std::cell::Cell::new(false) };
    let glibc = Glibc::with_layout("libc.so.6", L);
    let walk = walk(&mem, &img.maps, &img.threads, &glibc, false, far()).unwrap().unwrap();
    assert!(walk.chunks.iter().all(|c| c.addr != cached), "{cached:#x} kept");
    assert!(!walk.regions.iter().any(|&(s, e)| (s..e).contains(&cached)), "its memory taken as known");
    assert!(walk.chunks.iter().any(|c| matches!(c.state, ChunkState::Tcache { .. })), "no chunk cached");
    let said = "the heap walk left out a chunk: memlive could not read whether it is in a thread's cache";
    assert!(walk.left_out().any(|m| m == said), "{:?}", walk.skipped);
}

/// A thread whose storage cannot be read has a cache the walk cannot read
/// either. Where another thread's cache gives the key that marks cached
/// chunks, the key tells the chunks the first could hold: none is left
/// unknown, and the warning says only that whose they are is not known.
#[test]
fn a_cache_not_read_beside_one_that_gives_the_key_leaves_no_chunk_unknown() {
    let mut img = heap_image(&L, 4, false);
    // Thread 43's thread pointer lies in memory the program has not mapped.
    img.threads.push(StoppedThread { tid: 43, tp: 0x7e00_4000_8000, ..img.threads[0] });
    let glibc = Glibc::with_layout("libc.so.6", L);
    let walk = walk(&img.mem, &img.maps, &img.threads, &glibc, false, far()).unwrap().unwrap();
    let said: Vec<String> = walk.left_out().collect();
    let line = "the heap walk left out a thread's cache: memlive could not read the thread's storage (thread 43). \
                memlive knows which chunks are in it, but not which thread they belong to";
    assert_eq!(said, [line]);
    for &(addr, made) in &img.chunks {
        let found = walk.chunks.iter().find(|c| c.addr == addr).map(|c| c.state);
        assert_eq!(found, Some(made), "{addr:#x}");
    }
}
