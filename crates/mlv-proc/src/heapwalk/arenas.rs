//! Finding malloc's records in the program's memory: the heaps of thread
//! arenas, the ring of arena states, the main arena and malloc's
//! parameters in glibc's data, and each thread's cache through its
//! thread-local storage.

use std::collections::{BTreeMap, HashMap};
use std::time::Instant;

use anyhow::{Context, Result, bail};
use mlv_core::memory::MemoryReader;
use mlv_core::vma::Vma;
use mlv_core::walk::MallocParams;

use crate::heapwalk::chunks::Chunks;
use crate::heapwalk::memory::{Window, read_bytes, word};
use crate::heapwalk::{
    BINS, Busy, CHUNK_HDR, FASTBINS, HEAP_MAX, IS_MMAPPED, Layout, Locked, MINSIZE, NON_MAIN_ARENA, NONCONTIGUOUS,
    PAGE, PREV_INUSE, SIZE_BITS, TCACHE_SMALL_BINS, TLS_WINDOW, WINDOW,
};
use crate::stop::StoppedThread;

/// An arena's state, as read.
pub(super) struct State {
    pub(super) addr: u64,
    pub(super) mutex: u32,
    flags: u32,
    pub(super) top: u64,
    next: u64,
    /// Memory the arena holds from the system, and the most it held.
    pub(super) system_mem: u64,
    pub(super) max_system_mem: u64,
    pub(super) bins: Vec<(u64, u64)>,
    /// The fast bins' first chunks (glibc before 2.43).
    pub(super) fastbins: Vec<u64>,
    bins_at: usize,
}

impl State {
    fn read(mem: &dyn MemoryReader, addr: u64, l: &Layout) -> Option<State> {
        let b = read_bytes(mem, addr, l.state_size as usize)?;
        let bins = (0..BINS).map(|i| (word(&b, l.state_bins + 16 * i), word(&b, l.state_bins + 16 * i + 8))).collect();
        let fastbins =
            l.state_fastbins.map_or_else(Vec::new, |at| (0..FASTBINS).map(|i| word(&b, at + 8 * i)).collect());
        Some(State {
            addr,
            mutex: u32::from_le_bytes(b[0..4].try_into().expect("4 bytes")),
            flags: u32::from_le_bytes(b[4..8].try_into().expect("4 bytes")),
            top: word(&b, l.state_top),
            next: word(&b, l.state_next),
            system_mem: word(&b, l.state_next + 24),
            max_system_mem: word(&b, l.state_next + 32),
            bins,
            fastbins,
            bins_at: l.state_bins,
        })
    }

    /// The address an empty bin `i` (from 0) points to: the place a chunk
    /// header would have if its list pointers were the bin's.
    pub(super) fn bin_self(&self, i: usize) -> u64 {
        self.addr + self.bins_at as u64 + 16 * i as u64 - 16
    }

    /// Whether this arena never had memory: its top is still the place of
    /// its first bin (or not set yet, before malloc's first call).
    pub(super) fn unused(&self) -> bool {
        self.top == self.bin_self(0) || self.top == 0
    }

    /// Whether its memory is one contiguous region: the main arena's is not
    /// once brk could not grow and it took mappings instead.
    pub(super) fn contiguous(&self) -> bool {
        self.flags & NONCONTIGUOUS == 0
    }

    /// Whether this is an arena's state: every bin is empty (both its
    /// links point to the bin itself) or links chunks in `heaps`, and so
    /// does the top chunk (except in an arena never used, whose top is its
    /// first bin). How many bins are empty says nothing: in a busy arena
    /// most small bins hold chunks. A main arena whose memory is not
    /// contiguous also has chunks in other anonymous memory, `anon`.
    fn check(&self, heaps: &[(u64, u64)], anon: &[(u64, u64)]) -> Result<(), String> {
        let inside = |ranges: &[(u64, u64)], p: u64| ranges.iter().any(|&(s, e)| (s..e).contains(&p));
        let chunk = |p: u64| p.is_multiple_of(16) && (inside(heaps, p) || !self.contiguous() && inside(anon, p));
        for (i, &(fd, bk)) in self.bins.iter().enumerate() {
            let me = self.bin_self(i);
            if !(fd == me && bk == me || chunk(fd) && chunk(bk)) {
                return Err(format!("bin {i} links {fd:#x} and {bk:#x} (empty would be {me:#x})"));
            }
        }
        if !chunk(self.top) && self.top != self.bin_self(0) {
            return Err(format!("its top chunk {:#x} is in no heap", self.top));
        }
        Ok(())
    }
}

/// Whether a chunk that starts an arena's memory can be at `at`: a header
/// of a size glibc could have made, of the main arena, saying the (absent)
/// chunk before it is in use.
fn first_chunk(w: &mut Window, at: u64) -> bool {
    at.checked_add(8).and_then(|h| w.u64(h)).is_some_and(|field| {
        let size = field & !SIZE_BITS;
        field & PREV_INUSE != 0
            && field & (IS_MMAPPED | NON_MAIN_ARENA) == 0
            && size >= MINSIZE
            && size.is_multiple_of(16)
    })
}

/// The tcache bin a chunk of `size` bytes goes to, of `bins`.
pub(super) fn tcache_bin(size: u64, bins: usize) -> Option<usize> {
    if size < MINSIZE {
        return None;
    }
    let small = ((size - MINSIZE) / 16) as usize;
    if small < TCACHE_SMALL_BINS {
        return Some(small);
    }
    // Larger chunks: one bin per power of two above the largest small one.
    let max_small = (TCACHE_SMALL_BINS as u64 - 1) * 16 + MINSIZE;
    let i = TCACHE_SMALL_BINS + (size.leading_zeros() as usize).abs_diff(max_small.leading_zeros() as usize);
    (i < bins).then_some(i)
}

/// Whether a chunk of `size` bytes can hold a thread's cache structure:
/// one of the structure's own size, or 16 bytes more, when malloc gave a
/// free chunk whole because splitting it would have left less than the
/// smallest chunk (glibc 2.43 makes the main thread's cache only at its
/// first small request, which a bin may serve).
pub(super) fn struct_sized(size: u64, l: &Layout) -> bool {
    size == l.tcache_struct_chunk || size == l.tcache_struct_chunk + CHUNK_HDR
}

/// A list of free blocks in a thread's cache that is not empty.
pub(super) struct CacheList {
    /// Which of the cache's lists.
    pub(super) bin: usize,
    /// Its first block.
    pub(super) first: u64,
    /// The cache's counter for it: how many blocks it holds or, from glibc 2.42,
    /// how many more it takes.
    counter: u16,
}

impl CacheList {
    /// How many blocks it holds, as the cache says: `None` where `par`, needed
    /// from glibc 2.42, is not known.
    pub(super) fn holds(&self, l: &Layout, par: Option<&MallocParams>) -> Option<u64> {
        match l.counts_free_slots {
            true => par?.tcache_count.checked_sub(self.counter as u64),
            false => Some(self.counter as u64),
        }
    }
}

/// The lists of a thread's cache, and how often each key was found in their
/// first chunks.
type Heads = (Vec<CacheList>, HashMap<u64, u32>);

/// Key words read at most in a walk, from the chunks its caches list first
/// (see [`read_cache`]): one key marks every cached chunk (glibc 2.34 on),
/// or each cache's own, its structure's address (2.29 to 2.33), which a few
/// tell.
const KEY_READS: u32 = 256;

/// The cache structure whose block is at `block`, as a thread's storage
/// names it, wherever it lies, in a heap the walk read or not: a chunk of
/// a structure's size, in use where the walk read it (`chunks`, in the
/// memory read, `walked`); each of its list heads that lies in the memory
/// read starts a chunk of its bin's size that looks in use. A head
/// elsewhere is kept as it is: its chunks are not in the walk, but its key
/// word is read all the same. Returns the lists, and how often each key was
/// found, read at [`KEY_READS`] heads at most across the walk (`key_reads`);
/// `None` when no chunk of a structure's size is there, outside the memory
/// read (the C library's own empty structure, which a thread names while
/// caches are turned off); and why, when a structure there cannot be taken.
/// Each head counts as a unit of the walk's work.
pub(super) fn read_cache(
    w: &mut Window,
    block: u64,
    chunks: &Chunks,
    walked: &dyn Fn(u64) -> bool,
    l: &Layout,
    key_reads: &mut u32,
) -> Result<Option<Heads>, String> {
    let in_walk = walked(block);
    match chunks.get(block.wrapping_sub(CHUNK_HDR)) {
        Some(c) if c.in_use() && struct_sized(c.size(), l) => {}
        _ if in_walk => return Err(format!("there is no cache structure at {block:#x}")),
        _ => {}
    }
    if !block.is_multiple_of(16) {
        return Err(format!("{block:#x} is not the address of a block"));
    }
    let b = read_bytes(w.mem, block - 8, 8 + l.tcache_struct_bytes)
        .ok_or_else(|| format!("memlive could not read the cache structure at {block:#x}"))?;
    if !in_walk && !struct_sized(word(&b, 0) & !SIZE_BITS, l) {
        return Ok(None);
    }
    let mut lists = Vec::new();
    let mut keys: HashMap<u64, u32> = HashMap::new();
    for i in 0..l.tcache_bins {
        let e = word(&b, 8 + l.tcache_entries + 8 * i);
        if e == 0 {
            continue;
        }
        if w.budget.late() {
            return Err("the time ran out while memlive read the cache structure".into());
        }
        match chunks.get(e.wrapping_sub(CHUNK_HDR)) {
            Some(c) if c.in_use() && tcache_bin(c.size(), l.tcache_bins) == Some(i) => {}
            _ if walked(e) => {
                return Err(format!(
                    "the cache structure at {block:#x} lists {e:#x}, which is not a block of that size"
                ));
            }
            _ => {}
        }
        if *key_reads < KEY_READS {
            *key_reads += 1;
            // The chunk keeps only a fingerprint of its block's second word.
            if let Some(key) = w.word(e.wrapping_add(8)) {
                *keys.entry(key).or_default() += 1;
            }
        }
        // The counters, two bytes each, come before the lists.
        let counter = u16::from_le_bytes([b[8 + 2 * i], b[9 + 2 * i]]);
        lists.push(CacheList { bin: i, first: e, counter });
    }
    Ok(Some((lists, keys)))
}

/// Whether the static thread-local blocks lie below the thread pointer, as
/// on x86-64 (the ELF standard's variant II), or above it, after a header
/// of 16 bytes, as on aarch64 (variant I).
pub(super) const TLS_BELOW: bool = mlv_ebpf_common::arch::native::TLS_BELOW_THREAD_POINTER;

/// Where a walk looks at the storage of a thread whose thread pointer is `tp`, `[start,
/// end)`, as far as the mapping goes that holds it (see [`tls_window`]).
pub(super) fn storage(maps: &[Vma], tp: u64) -> Option<(u64, u64)> {
    let v = maps.get(maps.partition_point(|v| if TLS_BELOW { v.end < tp } else { v.end <= tp }))?;
    let (start, end) =
        if TLS_BELOW { (tp.saturating_sub(TLS_WINDOW), tp) } else { (tp, tp.saturating_add(TLS_WINDOW)) };
    Some((start.max(v.start), end.min(v.end))).filter(|(start, end)| start < end)
}

/// The bytes next to a thread pointer `tp` where the static thread-local
/// blocks are (see [`TLS_BELOW`]), at most [`TLS_WINDOW`] of them, cut
/// where the mapping holding them ends if that is nearer: the main
/// thread's storage may end there (a static program's lies at the start of
/// its brk heap, 0x3c0 bytes below the pointer with glibc 2.35 on x86-64).
/// Without the mapping, smaller windows are tried.
fn tls_window(mem: &dyn MemoryReader, maps: &[Vma], tp: u64) -> Option<Vec<u8>> {
    let mapping = maps.iter().find(|v| v.start <= tp && tp <= v.end);
    if TLS_BELOW {
        let window = TLS_WINDOW.min(tp);
        let start = mapping.map_or(tp - window, |v| v.start.max(tp - window));
        std::iter::once(tp - start)
            .chain((0..5).map(|k| TLS_WINDOW >> k))
            .filter(|&w| w > 0 && tp > w)
            .find_map(|w| read_bytes(mem, tp - w, w as usize))
    } else {
        let end = mapping.map_or(tp.saturating_add(TLS_WINDOW), |v| v.end.min(tp.saturating_add(TLS_WINDOW)));
        std::iter::once(end - tp)
            .chain((0..5).map(|k| TLS_WINDOW >> k))
            .filter(|&w| w > 0)
            .find_map(|w| read_bytes(mem, tp, w as usize))
    }
}

/// Threads whose thread-local storage is read whole, [`TLS_WINDOW`] bytes
/// of it, to find where the C library's variables lie (see
/// [`tls_offsets`]): they lie at the same distance from the thread pointer
/// in every thread, so a few threads tell it, and then one word is read
/// from each thread. Reading every thread's whole storage kept a program of 4
/// 000 threads stopped 0.36 s, and the walker held 64 MiB.
const TLS_SAMPLE: usize = 16;

/// Threads read whole at most while a variable has not been found in any:
/// threads that never allocated hold nothing there.
const TLS_SAMPLE_MAX: usize = 256;

/// The distances from the thread pointer (below it or above it, see
/// [`TLS_BELOW`]) at which the most of a few threads hold a word that
/// `targets[k]` takes, for each `k`; among equals, the nearest to the
/// thread pointer, where the C library's variables are. The threads are
/// read in order, the main thread first: [`TLS_SAMPLE`] of them, and more,
/// up to [`TLS_SAMPLE_MAX`], while a target has no vote, until the walk's
/// deadline. Also says how many threads' storage it looked at (the first
/// so many), and how many of those it could not read.
pub(super) fn tls_offsets<const K: usize>(
    w: &mut Window,
    maps: &[Vma],
    threads: &[StoppedThread],
    targets: [&dyn Fn(u64) -> bool; K],
) -> ([Option<u64>; K], usize, usize) {
    let mut votes: [BTreeMap<u64, u32>; K] = std::array::from_fn(|_| BTreeMap::new());
    let (mut looked, mut unreadable) = (0, 0);
    for (n, t) in threads.iter().enumerate() {
        if n >= TLS_SAMPLE_MAX || n >= TLS_SAMPLE && votes.iter().all(|v| !v.is_empty()) || w.budget.late_now() {
            break;
        }
        looked += 1;
        let Some(b) = tls_window(w.mem, maps, t.tp) else {
            unreadable += 1;
            continue;
        };
        for i in (0..b.len() / 8 * 8).step_by(8) {
            let v = word(&b, i);
            if v == 0 {
                continue;
            }
            let offset = if TLS_BELOW { b.len() - i } else { i } as u64;
            for (k, target) in targets.iter().enumerate() {
                if target(v) {
                    *votes[k].entry(offset).or_default() += 1;
                }
            }
        }
    }
    let offsets = votes.map(|v| v.iter().max_by(|a, b| a.1.cmp(b.1).then(b.0.cmp(a.0))).map(|(&offset, _)| offset));
    (offsets, looked, unreadable)
}

/// The words each thread holds at `offsets` from its thread pointer (see
/// [`tls_offsets`]): one read for each thread when they lie close together,
/// until the walk's deadline. The threads read, in order.
pub(super) fn tls_words<const K: usize>(
    w: &mut Window,
    threads: &[StoppedThread],
    offsets: [Option<u64>; K],
) -> Vec<(u32, [Option<u64>; K])> {
    let (lo, hi) = offsets.iter().flatten().fold((u64::MAX, 0), |(l, h), &o| (l.min(o), h.max(o)));
    if lo > hi {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(threads.len());
    for t in threads {
        if w.budget.late_now() {
            break;
        }
        // Where the word `o` bytes from the thread pointer is.
        let at = |o: u64| if TLS_BELOW { t.tp.checked_sub(o) } else { t.tp.checked_add(o) };
        let mut words = [None; K];
        let span = match TLS_BELOW {
            true => at(hi).zip(at(lo)),
            false => at(lo).zip(at(hi)),
        };
        match span
            .filter(|(start, end)| end - start < PAGE)
            .and_then(|(s, e)| Some((s, read_bytes(w.mem, s, (e + 8 - s) as usize)?)))
        {
            Some((start, b)) => {
                for (k, o) in offsets.iter().enumerate() {
                    words[k] = o.and_then(at).map(|a| word(&b, (a - start) as usize));
                }
            }
            None => {
                for (k, o) in offsets.iter().enumerate() {
                    words[k] = o.and_then(at).and_then(|a| read_bytes(w.mem, a, 8)).map(|b| word(&b, 0));
                }
            }
        }
        out.push((t.tid, words));
    }
    out
}

/// The brk heap: its `[heap]` mappings, which the kernel can show as
/// several that touch (as on arm64, where it split one at a 2 MiB boundary), as
/// one range.
pub(super) fn brk_heap(maps: &[Vma]) -> Option<std::ops::Range<u64>> {
    let mut parts = maps.iter().filter(|v| v.name.as_deref() == Some("[heap]"));
    let first = parts.next()?;
    let mut end = first.end;
    for v in parts {
        if v.start != end {
            break;
        }
        end = v.end;
    }
    Some(first.start..end)
}

/// Private writable anonymous memory, the brk heap included: where an
/// arena's chunks can be.
pub(super) fn anonymous_areas(maps: &[Vma]) -> Vec<(u64, u64)> {
    maps.iter()
        .filter(|v| {
            let brk = v.name.as_deref() == Some("[heap]");
            v.perms.write && !v.perms.shared && (v.is_anonymous() || brk)
        })
        .map(|v| (v.start, v.end))
        .collect()
}

/// How far past a 64 MiB boundary the search for the heaps of thread
/// arenas asks the kernel about at most in one question (see
/// [`heap_records`]): the kernel looks at the entry of every page there
/// that has a page table, 262 144 of them at most.
const SEARCH_SLICE: u64 = 16 * HEAP_MAX;

/// The records that may start the heaps of thread arenas: at each 64 MiB
/// boundary of the program's writable anonymous memory that the program
/// wrote, the boundary and the first five words there (see
/// [`heap_records`]).
pub(super) struct HeapRecords {
    records: Vec<(u64, [u64; 5])>,
    /// Where the search stopped when its time ran out, before it was done.
    pub(super) cut: Option<u64>,
}

/// Looks for the records that may start the heaps of thread arenas (see
/// [`HeapRecords`]), until `until`. A heap's mapping may have been merged
/// with an anonymous mapping just below it (a block mapped on its own, a
/// part of a main arena that is not contiguous), so every boundary inside a
/// mapping is looked at; but only one the program wrote, as glibc writes a
/// heap's record when it makes the heap. Reading the others made the
/// kernel map them, with their page tables: 272 MiB charged to a program
/// that reserved 4 TiB and touched none of it. The kernel is asked about the
/// page at each boundary, from which it goes on to the first page the program
/// touched, past boundaries untouched, in one question: asked about a whole
/// mapping, it looked at every page mapped there and listed each run of them,
/// 0.55 s and 198 MB for a reservation of 64 GiB the program had read every
/// other page of. Each question goes [`SEARCH_SLICE`] at most past its
/// boundary, and the clock is read before each.
pub(super) fn heap_records(mem: &dyn MemoryReader, maps: &[Vma], until: Instant) -> HeapRecords {
    let mut records = Vec::new();
    for v in maps.iter().filter(|v| v.is_anonymous() && v.perms.write) {
        let mut at = v.start.next_multiple_of(HEAP_MAX);
        while at < v.end {
            if Instant::now() >= until {
                return HeapRecords { records, cut: Some(at) };
            }
            let to = v.end.min(at.saturating_add(SEARCH_SLICE));
            let written = match mem.first_touched(at, to) {
                // Nothing touched up to `to`, nor its boundaries.
                Some(None) => {
                    at = to.next_multiple_of(HEAP_MAX);
                    continue;
                }
                // Nothing touched up to `p`, nor its boundaries.
                Some(Some((p, _))) if p > at => {
                    at = p.next_multiple_of(HEAP_MAX);
                    continue;
                }
                Some(Some((_, written))) => written,
                None => mem.written(at, at + PAGE).is_none_or(|r| !r.is_empty()),
            };
            if written && let Some(h) = read_bytes(mem, at, 40) {
                records.push((at, std::array::from_fn(|i| word(&h, 8 * i))));
            }
            at += HEAP_MAX;
        }
    }
    HeapRecords { records, cut: None }
}

/// The heaps of thread arenas: start -> (arena, previous heap, size).
pub(super) type Heaps = BTreeMap<u64, (u64, u64, u64)>;

/// A program's arenas, found before their chunks are walked.
pub(super) struct Arenas {
    pub(super) heaps: Heaps,
    /// The arena states along their ring.
    pub(super) states: Vec<State>,
    /// malloc's parameters (`mp_`), when found.
    pub(super) par: Option<MallocParams>,
    /// Why an arena whose lock a thread held is left out.
    pub(super) left_out: &'static str,
}

/// The heaps of thread arenas among the records found, with layout `l`.
fn thread_heaps(found: &HeapRecords, l: &Layout) -> Heaps {
    let mut heaps = Heaps::new();
    for &(at, [ar_ptr, prev, size, mprotect_size, pagesize]) in &found.records {
        let sane = size <= HEAP_MAX
            && size <= mprotect_size
            && (!l.heap_pagesize || pagesize.is_power_of_two())
            && prev % HEAP_MAX == 0;
        if sane && ar_ptr % 16 == 0 && ar_ptr & !(HEAP_MAX - 1) != 0 {
            heaps.insert(at, (ar_ptr, prev, size));
        }
    }
    heaps
}

/// The arena whose state starts the first heap made for it, of any of `heaps`:
/// a way into the ring of arena states.
fn thread_arena(heaps: &Heaps, l: &Layout) -> Option<u64> {
    heaps.values().map(|&(a, _, _)| a).find(|&a| heaps.contains_key(&a.wrapping_sub(l.heap_info)))
}

/// Arenas in a ring at most, above what glibc makes: eight for each processor.
const MAX_ARENAS: usize = 4096;

/// Finds a program's arenas with layout `l`: thread arenas by their heaps,
/// the ring of arena states from one of them or, without, from the main
/// arena found by its shape in `data` (the writable data of the file that
/// holds glibc's malloc), and malloc's parameters in `data`. What becomes of
/// an arena whose lock is held is `locked`'s to say: it makes this return
/// `Busy`, or is taken as it is (and not walked), or is taken as if no one held
/// it.
pub(super) fn find_arenas(
    mem: &dyn MemoryReader,
    w: &mut Window,
    maps: &[Vma],
    data: &[(u64, u64)],
    found: &HeapRecords,
    l: &Layout,
    locked: &Locked,
) -> Result<Result<Arenas, Busy>> {
    let (heaps, states) = match find_states(mem, w, maps, data, found, l, locked)? {
        Ok(found) => found,
        Err(busy) => return Ok(Err(busy)),
    };
    let main = states.iter().find(|s| is_main(s.addr, &heaps, data));
    let par = main.and_then(|m| find_par(w, data, l, m));
    let left_out = match locked {
        Locked::Wait(_) => "a thread was using it at every try",
        Locked::Walk => "a thread was in the middle of changing it",
    };
    Ok(Ok(Arenas { heaps, states, par, left_out }))
}

/// The heaps of a program's thread arenas and its arenas' states along their ring,
/// for [`find_arenas`].
pub(super) fn find_states(
    mem: &dyn MemoryReader,
    w: &mut Window,
    maps: &[Vma],
    data: &[(u64, u64)],
    found: &HeapRecords,
    l: &Layout,
    locked: &Locked,
) -> Result<Result<(Heaps, Vec<State>), Busy>> {
    // Thread arenas: heaps at 64 MiB boundaries starting with a heap_info
    // (see `heap_records`).
    let heaps = thread_heaps(found, l);
    // Where chunks can be: the thread arenas' heaps and the brk heap.
    let mut heap_ranges: Vec<(u64, u64)> = heaps.keys().map(|&h| (h, h + HEAP_MAX)).collect();
    heap_ranges.extend(maps.iter().filter(|v| v.name.as_deref() == Some("[heap]")).map(|v| (v.start, v.end)));
    let anon = anonymous_areas(maps);
    // The ring of arena states, from any thread arena or, without one, the
    // main arena found in glibc's data.
    let first = match thread_arena(&heaps, l) {
        Some(a) => a,
        None => match find_main_arena(mem, data, &heap_ranges, &anon, l, w.budget.steps_until) {
            Scan::Found(a) => a,
            Scan::Whole => bail!("memlive found no arena of glibc's malloc in the program's memory"),
            Scan::Late => {
                bail!("memlive found no arena of glibc's malloc in the program's memory within {}", w.budget.time())
            }
        },
    };
    let mut states: Vec<State> = Vec::new();
    let mut at = first;
    while !states.iter().any(|s| s.addr == at) {
        let mut s = State::read(mem, at, l).with_context(|| format!("no arena state at {at:#x}"))?;
        // A thread stopped while holding the arena's lock may have left it
        // half changed; only an unlocked arena must look right. Its `next`
        // is changed under another lock, only when arenas are created.
        if s.mutex != 0 {
            match locked {
                Locked::Wait(may_wait) if may_wait() => return Ok(Err(Busy::Arena(s.addr))),
                Locked::Wait(_) => {}
                Locked::Walk if s.check(&heap_ranges, &anon).is_ok() => s.mutex = 0,
                Locked::Walk => {}
            }
        } else if let Err(why) = s.check(&heap_ranges, &anon) {
            bail!("the arena state at {at:#x} does not look like one: {why}");
        }
        at = s.next;
        states.push(s);
        if states.len() > MAX_ARENAS {
            bail!("the ring of arenas does not close");
        }
    }
    Ok(Ok((heaps, states)))
}

/// Where the brk heap is in a program whose memory map does not name it, a core
/// file's, `[start, end)`: the mappings from where the main arena's memory
/// starts, which malloc's parameters keep, to its top chunk, if they touch.
/// `None` when the main arena is not found, has no memory, or took some of it
/// from elsewhere since brk could not grow: then its parts cannot be told
/// apart.
pub(super) fn find_brk_heap(
    mem: &dyn MemoryReader,
    w: &mut Window,
    maps: &[Vma],
    data: &[(u64, u64)],
    found: &HeapRecords,
    l: &Layout,
) -> Option<(u64, u64)> {
    let heaps = thread_heaps(found, l);
    // Not knowing which of them is the heap, any private memory may hold a
    // chunk.
    let anon = anonymous_areas(maps);
    let first = match thread_arena(&heaps, l) {
        Some(a) => a,
        None => match find_main_arena(mem, data, &anon, &anon, l, w.budget.steps_until) {
            Scan::Found(a) => a,
            _ => return None,
        },
    };
    let mut at = first;
    let main = (0..MAX_ARENAS).find_map(|i| {
        if i > 0 && at == first {
            return None;
        }
        let s = State::read(mem, at, l)?;
        at = s.next;
        is_main(s.addr, &heaps, data).then_some(s)
    })?;
    if main.unused() || !main.contiguous() || main.mutex == 0 && main.check(&anon, &anon).is_err() {
        return None;
    }
    let start = find_par(w, data, l, &main).map(|p| p.sbrk_base).filter(|&b| b != 0).unwrap_or(main.top);
    let i = anon.partition_point(|&(_, e)| e <= start);
    let &(from, mut to) = anon.get(i).filter(|&&(s, _)| s <= start)?;
    for &(s, e) in &anon[i + 1..] {
        if to > main.top || s != to {
            break;
        }
        to = e;
    }
    (from..to).contains(&main.top).then_some((from, to))
}

/// Whether the arena state at `addr` is the main arena's: it lies in
/// glibc's data (with none known, outside every thread heap). A thread
/// arena's state lies in its first heap.
pub(super) fn is_main(addr: u64, heaps: &Heaps, data: &[(u64, u64)]) -> bool {
    match data {
        [] => !heaps.contains_key(&(addr & !(HEAP_MAX - 1))),
        data => data.iter().any(|&(s, e)| (s..e).contains(&addr)),
    }
}

/// The writable data of the file `name` (its read-write file mappings) and
/// the anonymous mapping right after each (its zero-initialized data):
/// where glibc's arena state and parameters are.
pub(super) fn writable_data(maps: &[Vma], name: &str) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    for (i, v) in maps.iter().enumerate() {
        if v.name.as_deref() == Some(name) && v.perms.write {
            out.push((v.start, v.end));
            if let Some(n) = maps.get(i + 1).filter(|n| n.start == v.end && n.is_anonymous()) {
                out.push((n.start, n.end));
            }
        }
    }
    out
}

/// How a search through glibc's data ended (see [`scan_data`]).
enum Scan<T> {
    Found(T),
    /// The data was searched whole.
    Whole,
    /// The walk's time for its steps ran out first.
    Late,
}

/// Goes through the bytes of `ranges` the program can have written (see
/// [`MemoryReader::written`]: pages never touched hold zeros, in which no
/// record of glibc's is) a piece of [`WINDOW`] bytes at a time, each
/// followed by the `overlap` bytes after it, so that a record of up to
/// `overlap` bytes that starts in the piece is whole in it. `f` gets each
/// piece and its address, and looks at the records starting in its first
/// [`WINDOW`] bytes; it returns what it found, which ends the search.
/// Gives up once `until` has passed: a program's writable data can be gigabytes
/// (a program linked statically has its whole .bss there), and was read whole
/// into memlive's memory, for as long as that took, while the program waited.
fn scan_data<T>(
    mem: &dyn MemoryReader,
    ranges: &[(u64, u64)],
    overlap: usize,
    until: Instant,
    f: &mut dyn FnMut(u64, &[u8]) -> Option<T>,
) -> Scan<T> {
    let mut buf = vec![0u8; WINDOW as usize + overlap];
    for &(start, end) in ranges {
        let parts = mem.written(start & !(PAGE - 1), end.next_multiple_of(PAGE)).unwrap_or_else(|| vec![(start, end)]);
        for (s, e) in parts.into_iter().map(|(s, e)| (s.max(start), e.min(end))).filter(|(s, e)| s < e) {
            let mut at = s;
            while at < e {
                if Instant::now() >= until {
                    return Scan::Late;
                }
                let want = buf.len().min((e - at) as usize);
                let n = mem.read(at, &mut buf[..want]).unwrap_or(0);
                if n == 0 {
                    // An unreadable page: the next one may be readable.
                    at = (at & !(PAGE - 1)) + PAGE;
                    continue;
                }
                if let Some(found) = f(at, &buf[..n]) {
                    return Scan::Found(found);
                }
                at += n.min(WINDOW as usize) as u64;
            }
        }
    }
    Scan::Whole
}

/// The main arena's state, found by its shape in glibc's data: its `next`
/// points to itself (there is no other arena), and its bins and top chunk
/// point into the brk heap or to themselves (see `State::check`). The
/// search ends at `until` (see [`scan_data`]).
fn find_main_arena(
    mem: &dyn MemoryReader,
    data: &[(u64, u64)],
    heaps: &[(u64, u64)],
    anon: &[(u64, u64)],
    l: &Layout,
    until: Instant,
) -> Scan<u64> {
    let next = l.state_next + 8;
    scan_data(mem, data, next, until, &mut |start, b| {
        for at in (0..b.len().min(WINDOW as usize)).step_by(8).take_while(|at| at + next <= b.len()) {
            let addr = start + at as u64;
            if word(b, at + l.state_next) == addr
                && State::read(mem, addr, l).is_some_and(|s| s.check(heaps, anon).is_ok())
            {
                return Some(addr);
            }
        }
        None
    })
}

/// `mp_` read with layout `l` from `b`, if its fields agree with each
/// other: counts and their peaks, a threshold glibc would accept (at most
/// half a thread arena's heap), cache settings within the layout's. The mapped
/// bytes are whole pages, but for 16 bytes that glibc 2.43 counts too many each
/// time it resizes a block it mapped on its own.
pub(super) fn parse_par(b: &[u8], l: &Layout, addr: u64) -> Option<MallocParams> {
    let int = |at: usize| i32::from_le_bytes(b[at..at + 4].try_into().expect("4 bytes"));
    let (n_mmaps, n_mmaps_max, max_n_mmaps, no_dyn) =
        (int(l.par_ints), int(l.par_ints + 4), int(l.par_ints + 8), int(l.par_ints + 12));
    let m = (l.par_ints + 16).next_multiple_of(8);
    let p = MallocParams {
        addr,
        trim_threshold: word(b, 0),
        top_pad: word(b, 8),
        mmap_threshold: word(b, 16),
        arena_test: word(b, 24),
        arena_max: word(b, 32),
        thp_pagesize: if l.par_ints >= 60 { word(b, l.par_ints - 20) } else { 0 },
        mapped: n_mmaps.max(0) as u32,
        mapped_limit: n_mmaps_max.max(0) as u32,
        mapped_peak: max_n_mmaps.max(0) as u32,
        dynamic_threshold: no_dyn == 0,
        mapped_bytes: word(b, m),
        mapped_bytes_peak: word(b, m + 8),
        sbrk_base: word(b, m + 16),
        tcache_bins: word(b, m + 24),
        tcache_max_bytes: word(b, m + 32),
        tcache_count: word(b, m + 40),
    };
    let plausible = n_mmaps >= 0
        && n_mmaps_max >= 0
        && max_n_mmaps >= n_mmaps
        && (no_dyn == 0 || no_dyn == 1)
        && p.mmap_threshold <= HEAP_MAX / 2
        && p.mapped_bytes <= p.mapped_bytes_peak
        && p.mapped_bytes.is_multiple_of(16)
        && p.mapped_bytes_peak.is_multiple_of(16)
        && (1..=l.tcache_bins as u64).contains(&p.tcache_bins)
        && p.tcache_count <= u64::from(u16::MAX)
        && p.arena_test >= 1
        && (p.thp_pagesize == 0 || p.thp_pagesize.is_power_of_two());
    plausible.then_some(p)
}

/// malloc's parameters, `mp_`, found by their shape in `data`, since the
/// variable is not exported: fields that agree with each other (see
/// [`parse_par`]) and a `sbrk_base` where the main arena's memory starts,
/// a plausible first chunk, or nothing while the main arena has no memory.
/// Of several candidates, the nearest to the main arena's state. The search
/// ends when the walk's time for its steps does (see [`scan_data`]), with
/// the best candidate found by then.
fn find_par(w: &mut Window, data: &[(u64, u64)], l: &Layout, main: &State) -> Option<MallocParams> {
    let mut best: Option<MallocParams> = None;
    let (mem, until) = (w.mem, w.budget.steps_until);
    scan_data::<()>(mem, data, l.par_size, until, &mut |start, b| {
        for at in (0..b.len().min(WINDOW as usize)).step_by(8).take_while(|at| at + l.par_size <= b.len()) {
            let Some(p) = parse_par(&b[at..at + l.par_size], l, start + at as u64) else { continue };
            let base = match p.sbrk_base {
                0 => main.unused(),
                b => !main.unused() && b.checked_next_multiple_of(16).is_some_and(|at| first_chunk(w, at)),
            };
            if base && best.is_none_or(|b| p.addr.abs_diff(main.addr) < b.addr.abs_diff(main.addr)) {
                best = Some(p);
            }
        }
        None
    });
    best
}
