//! Tests of the heap walker, on memory made for each test or on images of
//! a whole heap, and what they share.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use anyhow::Result;
use mlv_core::memory::MemoryReader;
use mlv_core::vma::Vma;
use mlv_core::walk::ChunkState;

use super::*;
use crate::heapwalk::arenas::{TLS_BELOW, tcache_bin};
use crate::heapwalk::chunks::{End, Raw, walk_chunks};
use crate::heapwalk::layout::GLIBC_2_43;
use crate::heapwalk::memory::Window;
use crate::stop::{REGISTER_NAMES, StoppedThread};

mod budget;
mod caches;
mod copied;
mod damage;
mod located;
mod records;
mod stills;
mod walks;

const L: Layout = GLIBC_2_43;

/// Where a thread-local variable `offset` bytes from the thread pointer
/// `tp` is: below it on x86-64, above it on aarch64 (see [`TLS_BELOW`]).
fn tls_at(tp: u64, offset: u64) -> u64 {
    if TLS_BELOW { tp - offset } else { tp + offset }
}

/// The chunks [`walk_chunks`] reads, up to the heap's end; or where else it
/// ended, and how.
fn chunks(w: &mut Window, start: u64, end: u64, top: Option<u64>) -> Result<Vec<Raw>, String> {
    let mut out = Vec::new();
    match walk_chunks(w, &mut out, start, end, top)? {
        End::Heap => Ok(out),
        End::Break(at) => Err(format!("goes on after {at:#x}")),
        End::Damage(at, why) => Err(format!("damaged at {at:#x}: {why}")),
    }
}

/// A deadline no test reaches.
fn far() -> Instant {
    Instant::now() + Duration::from_secs(3600)
}

/// A window on `mem` whose budget no test spends.
fn window(mem: &Fake) -> Window<'_> {
    Window::new(mem, Budget::new(far(), u64::MAX))
}

/// Memory made of a few byte ranges, and the most bytes read at once.
#[derive(Default)]
struct Fake(RefCell<BTreeMap<u64, Vec<u8>>>, std::cell::Cell<usize>);

impl Fake {
    fn put(&self, addr: u64, bytes: &[u8]) {
        let mut m = self.0.borrow_mut();
        let (&base, buf) = m.range_mut(..=addr).next_back().expect("inside a region");
        let at = (addr - base) as usize;
        buf[at..at + bytes.len()].copy_from_slice(bytes);
    }
    fn put_u64(&self, addr: u64, v: u64) {
        self.put(addr, &v.to_le_bytes());
    }
    fn get_u64(&self, addr: u64) -> u64 {
        let mut b = [0u8; 8];
        assert_eq!(self.read(addr, &mut b), Ok(8), "{addr:#x}");
        u64::from_le_bytes(b)
    }
}

impl MemoryReader for Fake {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize, String> {
        self.1.set(self.1.get().max(buf.len()));
        let m = self.0.borrow();
        let Some((&base, bytes)) = m.range(..=addr).next_back() else { return Err("unmapped".into()) };
        let at = (addr - base) as usize;
        if at >= bytes.len() {
            return Err("unmapped".into());
        }
        let n = buf.len().min(bytes.len() - at);
        buf[..n].copy_from_slice(&bytes[at..at + n]);
        Ok(n)
    }
}

fn anon(start: u64, end: u64, perms: &str) -> Vma {
    let perms = mlv_core::vma::Perms::parse(perms).unwrap();
    Vma {
        start,
        end,
        perms,
        offset: 0,
        dev: (0, 0),
        inode: 0,
        name: None,
        kind: mlv_core::vma::classify(perms, 0, None),
    }
}

/// An arena state at `addr` with empty bins, `top` and `next`.
fn state(mem: &Fake, l: &Layout, addr: u64, top: u64, next: u64) {
    for i in 0..BINS as u64 {
        let me = addr + l.state_bins as u64 + 16 * i - 16;
        mem.put_u64(addr + l.state_bins as u64 + 16 * i, me);
        mem.put_u64(addr + l.state_bins as u64 + 16 * i + 8, me);
    }
    mem.put_u64(addr + l.state_top as u64, top);
    mem.put_u64(addr + l.state_next as u64, next);
}

fn header(mem: &Fake, at: u64, size: u64, prev_in_use: bool) {
    mem.put_u64(at + 8, size | prev_in_use as u64 | 4);
}

/// A file mapping (glibc's data, or a static program's).
fn file(start: u64, end: u64, name: &str) -> Vma {
    let perms = mlv_core::vma::Perms::parse("rw-p").unwrap();
    Vma {
        start,
        end,
        perms,
        offset: 0,
        dev: (8, 1),
        inode: 42,
        name: Some(name.into()),
        kind: mlv_core::vma::classify(perms, 42, Some(name)),
    }
}

fn named(mut v: Vma, name: &str) -> Vma {
    v.name = Some(name.into());
    v
}

/// A chunk header of the main arena: no flag but the previous chunk's.
fn main_header(mem: &Fake, at: u64, size: u64, prev_in_use: bool) {
    mem.put_u64(at + 8, size | prev_in_use as u64);
}

/// `mp_` with glibc's defaults and `sbrk_base`, in layout `l`.
fn par(mem: &Fake, l: &Layout, at: u64, sbrk_base: u64) {
    for (off, v) in [(0, 0x20000u64), (8, 0x20000), (16, 0x20000), (24, 8)] {
        mem.put_u64(at + off, v);
    }
    mem.put(at + l.par_ints as u64 + 4, &65536i32.to_le_bytes());
    let m = (l.par_ints as u64 + 16).next_multiple_of(8);
    for (off, v) in [(16, sbrk_base), (24, 64), (32, 1032), (40, 7)] {
        mem.put_u64(at + m + off, v);
    }
}

/// A generator of numbers for the images below (xorshift).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// The memory of a program whose heap is 1 MiB (see [`heap_image`]).
struct Image {
    mem: Fake,
    maps: Vec<Vma>,
    threads: Vec<StoppedThread>,
    /// Every chunk of the arenas, with the state it was made in.
    chunks: Vec<(u64, ChunkState)>,
    /// The chunks in the unsorted bins.
    free: Vec<u64>,
    /// The image's parts: the two heaps, the block mapped on its own and
    /// glibc's data.
    parts: Vec<(u64, u64)>,
}

/// The bytes of the two heaps of [`heap_image`].
const IMAGE_BYTES: u64 = 1 << 20;

/// A program's heap of 1 MiB in layout `l`, of chunks whose sizes and
/// states are drawn from `seed`: the brk heap of the main arena, of
/// 512 KiB, whose state and malloc's parameters lie in glibc's data;
/// the heap of a thread arena, of 512 KiB, which thread 42 uses, and
/// its cache; and a block mapped on its own. A chunk is in use (its
/// block holds random words), in the unsorted bin of its arena, in the
/// cache, or (in layouts that have them) in a fast bin. With
/// `scattered`, the main arena says that its memory is not contiguous,
/// and its parts are looked for (the brk heap is then its only one).
fn heap_image(l: &Layout, seed: u64, scattered: bool) -> Image {
    const HALF: u64 = IMAGE_BYTES / 2;
    let (b, m, h, data) = (0x5600_0000_0000u64, 0x7d00_0000_0000u64, 0x7f00_0000_0000u64, 0x7f10_0000_0000u64);
    let mut rng = Rng(seed | 1);
    let mem = Fake::default();
    for at in [b, h] {
        let words: Vec<u8> = (0..HALF / 8).flat_map(|_| rng.next().to_le_bytes()).collect();
        mem.0.borrow_mut().insert(at, words);
    }
    mem.0.borrow_mut().insert(m, vec![0; 0x1_0000]);
    mem.0.borrow_mut().insert(data, vec![0; 0x2000]);
    let maps = vec![
        named(anon(b, b + HALF, "rw-p"), "[heap]"),
        anon(m, m + 0x1_0000, "rw-p"),
        anon(h, h + HALF, "rw-p"),
        anon(h + HALF, h + HEAP_MAX, "---p"),
        file(data, data + 0x2000, "libc.so.6"),
    ];
    let (main, thread) = (data + 0x100, h + l.heap_info);
    // The thread arena's heap: its record, the arena's state, then the
    // thread's cache structure.
    let tc = (thread + l.state_size + CHUNK_HDR).next_multiple_of(16) - CHUNK_HDR;
    mem.put(h, &vec![0; (tc + l.tcache_struct_chunk - h) as usize]);
    let info: &[u64] = if l.heap_pagesize { &[thread, 0, HALF, HALF, 4096] } else { &[thread, 0, HALF, HALF] };
    for (i, &v) in info.iter().enumerate() {
        mem.put_u64(h + 8 * i as u64, v);
    }
    header(&mem, tc, l.tcache_struct_chunk, true);
    let key = if l.key_is_struct { tc + 16 } else { 0x5a5a_1234_9876_a5a5u64 };
    let protect = |at: u64, next: u64| if l.safe_linking { (at >> 12) ^ next } else { next };
    // Per cache bin: its first block and how many it holds.
    let mut cache = vec![(0u64, 0u32); l.tcache_bins];
    let mut chunks = vec![(tc, ChunkState::TcacheStruct { tid: 42 })];
    let mut free = Vec::new();
    let arenas = [(main, thread, b, b + HALF, 0), (thread, main, tc + l.tcache_struct_chunk, h + HALF, NON_MAIN_ARENA)];
    for (st, next, mut p, end, flags) in arenas {
        let mut fast = [0u64; FASTBINS];
        let mut unsorted = Vec::new();
        // The size of the chunk before `p`, when it is free.
        let mut before: Option<u64> = None;
        while end - p > 0x2000 {
            let size = if rng.below(8) == 0 { 0x400 + 16 * rng.below(0x1c0) } else { 0x20 + 16 * rng.below(0x3e) };
            mem.put_u64(p + 8, size | flags | before.is_none() as u64);
            if let Some(n) = before.take() {
                mem.put_u64(p, n);
            }
            let bin = tcache_bin(size, l.tcache_bins).filter(|&i| cache[i].1 < 7);
            let state = match (rng.below(10), bin) {
                (0 | 1, _) if mem.get_u64(p + 8) & PREV_INUSE != 0 => {
                    unsorted.push(p);
                    before = Some(size);
                    ChunkState::Binned
                }
                (2 | 3, Some(i)) => {
                    let e = p + CHUNK_HDR;
                    mem.put_u64(e, protect(e, cache[i].0));
                    mem.put_u64(e + 8, key);
                    cache[i] = (e, cache[i].1 + 1);
                    ChunkState::Tcache { tid: 42 }
                }
                (4, _) if l.state_fastbins.is_some() && size <= 0x80 => {
                    let i = (size / 16 - 2) as usize;
                    mem.put_u64(p + CHUNK_HDR, protect(p + CHUNK_HDR, fast[i]));
                    fast[i] = p;
                    ChunkState::Binned
                }
                _ => ChunkState::InUse,
            };
            chunks.push((p, state));
            p += size;
        }
        mem.put_u64(p + 8, (end - p) | flags | before.is_none() as u64);
        if let Some(n) = before {
            mem.put_u64(p, n);
        }
        chunks.push((p, ChunkState::Top));
        state(&mem, l, st, p, next);
        // The memory the arena has from the system, which glibc keeps
        // at least as large as its top chunk.
        mem.put_u64(st + l.state_next as u64 + 24, HALF);
        // The unsorted bin's list, both ways.
        let bin = st + l.state_bins as u64 - 16;
        for (i, &c) in unsorted.iter().enumerate() {
            mem.put_u64(c + 16, unsorted.get(i + 1).copied().unwrap_or(bin));
            mem.put_u64(c + 24, if i == 0 { bin } else { unsorted[i - 1] });
        }
        if let (Some(&first), Some(&last)) = (unsorted.first(), unsorted.last()) {
            mem.put_u64(bin + 16, first);
            mem.put_u64(bin + 24, last);
        }
        if let Some(at) = l.state_fastbins {
            for (i, &head) in fast.iter().enumerate() {
                mem.put_u64(st + at as u64 + 8 * i as u64, head);
            }
        }
        free.extend(unsorted);
    }
    for (i, &(head, holds)) in cache.iter().enumerate() {
        mem.put_u64(tc + 16 + l.tcache_entries as u64 + 8 * i as u64, head);
        // Out of 7, as malloc's parameters say.
        let counter = if l.counts_free_slots { 7 - holds } else { holds };
        mem.put(tc + 16 + 2 * i as u64, &(counter as u16).to_le_bytes());
    }
    par(&mem, l, data + 0x1000, b);
    // The blocks mapped on their own now, and the most there were.
    for off in [0, 8] {
        mem.put(data + 0x1000 + l.par_ints as u64 + off, &1i32.to_le_bytes());
    }
    if scattered {
        mem.put(main + 4, &NONCONTIGUOUS.to_le_bytes());
    }
    mem.put_u64(m + 8, 0x1_0000 | IS_MMAPPED);
    // Thread 42 holds its cache and its arena in its thread-local
    // storage.
    let tp = 0x7e00_0000_8000u64;
    mem.0.borrow_mut().insert(if TLS_BELOW { tp - TLS_WINDOW } else { tp }, vec![0; TLS_WINDOW as usize]);
    mem.put_u64(tls_at(tp, 0x40), tc + 16);
    mem.put_u64(tls_at(tp, 0x48), thread);
    let threads = vec![StoppedThread { tid: 42, tp, ip: 0, regs: [0; REGISTER_NAMES.len()], signal: 0 }];
    chunks.push((m, ChunkState::Mapped));
    let parts = vec![(b, b + HALF), (h, h + HALF), (m, m + 0x1_0000), (data, data + 0x2000)];
    Image { mem, maps, threads, chunks, free, parts }
}

/// The layouts the images are made in: no fast bins (2.43), fast bins
/// and a random key (2.35), and neither safe-linking nor a random key
/// (2.31).
fn image_layouts() -> [Layout; 3] {
    [GLIBC_2_43, layout_for("2.35").unwrap(), layout_for("2.31").unwrap()]
}

/// The block of the cache structure of thread 42 in a heap image (see
/// [`heap_image`]), right after its arena's state.
fn image_cache(img: &Image, l: &Layout) -> u64 {
    let h = img.parts[1].0;
    (h + l.heap_info + l.state_size + CHUNK_HDR).next_multiple_of(16)
}
