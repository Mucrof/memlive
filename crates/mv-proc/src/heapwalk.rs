//! The glibc heap walker ("the attach blind spot"): reads glibc's own records
//! of the heap from the program's memory, while its threads are stopped, and
//! reports every chunk and its state.
//!
//! What this reads is glibc 2.43's malloc, whose layout was checked against
//! its source and a running program. Memory comes in arenas: the main arena,
//! whose state is a variable of the C library and whose memory is the brk heap
//! (`[heap]`), and arenas for other threads, each in heaps of 64 MiB reserved
//! address space (aligned to 64 MiB) that start with a `heap_info` record; the
//! first heap of an arena holds the arena's state right after it. The states
//! are linked in a ring through their `next` field. Each heap is a sequence of
//! chunks, each starting with a header that holds its size and, in its lowest
//! bit, whether the chunk before it is in use. The last chunk of an arena is
//! its top chunk, free memory new chunks are cut from.
//!
//! Free chunks are in one of two places. Those in the arena's bins have the
//! in-use bit of the next chunk cleared. Those in a thread's cache (tcache)
//! still look in use; glibc marks them by writing a process-wide random
//! value (the tcache key) into their second word, which is how the walker
//! tells them, and each thread's cache structure lists them in chains whose
//! links are masked ("safe-linking": each link is XORed with its own
//! address shifted right by 12 bits). glibc 2.43 has no fast bins.
//!
//! The main arena's state is not an exported symbol. With other arenas, the
//! ring leads to it; without, it is found by its shape: an empty bin is a
//! pair of pointers to just before itself, and most bins of a program's
//! arena are empty. Which thread owns which cache structure, and which
//! arena each thread uses, is found in the threads' thread-local storage:
//! glibc keeps both in thread-local variables, at the same offset from each
//! thread's thread pointer, which the walker finds by looking for the
//! known structures there.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::sync::mpsc::{SyncSender, sync_channel};
use std::thread::JoinHandle;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use mv_core::memory::MemoryReader;
use mv_core::vma::Vma;
use mv_core::walk::{Chunk, ChunkState, HeapWalk, WalkedArena};
use mv_core::{Body, Event, Message, Source};

use crate::stop::{Stopped, StoppedThread};

/// Reserved size and alignment of a heap of a thread arena
/// (`HEAP_MAX_SIZE`: twice the largest mmap threshold, 32 MiB).
pub const HEAP_MAX: u64 = 64 << 20;
/// `sizeof (heap_info)`: arena, previous heap, size, mprotected size, page
/// size, padding.
const HEAP_INFO: u64 = 0x30;
/// `sizeof (struct malloc_state)` in glibc 2.43, and its fields.
const STATE_SIZE: u64 = 2112;
const STATE_TOP: usize = 8;
const STATE_BINS: usize = 24;
const STATE_NEXT: usize = 2072;
/// The bins: 127 pairs of list pointers (`NBINS` 128, bin 0 unused).
const BINS: usize = 127;
/// `flags` bit of an arena whose memory is not one contiguous region.
const NONCONTIGUOUS: u32 = 2;
const PREV_INUSE: u64 = 1;
const IS_MMAPPED: u64 = 2;
const SIZE_BITS: u64 = 7;
const CHUNK_HDR: u64 = 16;
const MINSIZE: u64 = 32;
/// The cache structure of a thread: `uint16_t num_slots[76]` and
/// `tcache_entry *entries[76]` (64 bins of one size each, 12 for larger
/// chunks up to 4 MiB), 760 bytes, in a chunk of 0x300.
const TCACHE_BINS: usize = 76;
const TCACHE_SMALL_BINS: usize = 64;
const TCACHE_ENTRIES: usize = 152;
const TCACHE_STRUCT_BYTES: usize = 760;
const TCACHE_STRUCT_CHUNK: u64 = 0x300;
/// How far below a thread's thread pointer its static thread-local storage
/// is searched for glibc's variables.
const TLS_WINDOW: u64 = 16 << 10;
/// Memory is read in windows of this size.
const WINDOW: u64 = 64 << 10;

/// The version of glibc whose layout the walker knows.
pub const GLIBC: &str = "2.43";

/// Why a walk could not be done now, but may succeed if tried again.
#[derive(Debug)]
pub enum Busy {
    /// A thread was stopped while holding the lock of the arena whose state
    /// is at this address, so the arena may be half changed.
    Arena(u64),
}

/// Walks the heap of process `pid`: stops its threads, reads, resumes them.
/// While a stopped thread holds an arena's lock, the threads are resumed
/// for a moment and stopped again, up to `retries` times; after that, the
/// arenas still locked are left out. Returns the time the threads were
/// stopped at (CLOCK_MONOTONIC) and what was found.
pub fn walk_process(pid: u32, retries: u32, clock: fn() -> u64) -> Result<(u64, HeapWalk)> {
    let mut tried = 0;
    loop {
        let stopped = Stopped::all(pid, Duration::from_secs(2))?;
        let ts = clock();
        let crate::target::MapsRead::Live(maps) = crate::target::read_maps(pid)? else {
            bail!("the process has exited");
        };
        let mem = crate::ProcessMemory::new(pid);
        let result = walk(&mem, &maps, stopped.threads(), tried >= retries);
        let stopped_ns = stopped.elapsed().as_nanos() as u64;
        drop(stopped);
        match result {
            Ok(Ok(mut walk)) => {
                walk.stopped_ns = stopped_ns;
                walk.retries = tried;
                return Ok((ts, walk));
            }
            Ok(Err(Busy::Arena(_))) => {
                tried += 1;
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(e) => return Err(e),
        }
    }
}

/// How often a walk starts again while a stopped thread holds an arena's
/// lock, 2 ms apart, before the locked arenas are left out.
const RETRIES: u32 = 50;

/// Walks the heap of a process in a thread of its own: once at the start
/// if asked to, and whenever a request comes through [`HeapWalker::requester`].
/// Each result goes into `out` as a [`Body::HeapWalk`] event stamped with
/// the moment the threads were stopped; a failure, with its reason, as a
/// warning.
pub struct HeapWalker {
    requests: Option<SyncSender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl HeapWalker {
    pub fn spawn(pid: u32, at_start: bool, out: SyncSender<Message>, clock: fn() -> u64) -> HeapWalker {
        // One request waiting at most: asking again during a walk asks for
        // one more, not for many.
        let (tx, rx) = sync_channel::<()>(1);
        if at_start {
            let _ = tx.try_send(());
        }
        let thread = std::thread::Builder::new()
            .name("mv-heapwalk".into())
            .spawn(move || {
                while rx.recv().is_ok() {
                    let message = match walk_once(pid, clock) {
                        Ok((ts, walk)) => {
                            Message::Events(vec![Event::new(ts, Source::Walker, Body::HeapWalk(Arc::new(walk)))])
                        }
                        Err(e) => Message::Warning(format!("the heap could not be walked: {e:#}")),
                    };
                    if out.send(message).is_err() {
                        return;
                    }
                }
            })
            .expect("spawning the heap walker thread");
        HeapWalker { requests: Some(tx), thread: Some(thread) }
    }

    /// Sending on this asks for a walk.
    pub fn requester(&self) -> SyncSender<()> {
        self.requests.clone().expect("present until dropped")
    }
}

impl Drop for HeapWalker {
    /// Waits for a walk under way; the thread ends once every requester is
    /// gone.
    fn drop(&mut self) {
        self.requests.take();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn walk_once(pid: u32, clock: fn() -> u64) -> Result<(u64, HeapWalk)> {
    let crate::target::MapsRead::Live(maps) = crate::target::read_maps(pid)? else {
        bail!("the process has exited");
    };
    check_glibc(pid, &maps)?;
    walk_process(pid, RETRIES, clock)
}

/// Reads memory through a window, so that walking chunk headers one after
/// the other costs one system call per window, not per chunk.
struct Window<'a> {
    mem: &'a dyn MemoryReader,
    base: u64,
    buf: Vec<u8>,
}

impl<'a> Window<'a> {
    fn new(mem: &'a dyn MemoryReader) -> Window<'a> {
        Window { mem, base: 0, buf: Vec::new() }
    }

    fn u64(&mut self, addr: u64) -> Option<u64> {
        if addr < self.base || addr + 8 > self.base + self.buf.len() as u64 {
            self.base = addr & !(WINDOW - 1);
            self.buf.resize(WINDOW as usize, 0);
            let n = self.mem.read(self.base, &mut self.buf).unwrap_or(0);
            self.buf.truncate(n);
            if addr + 8 > self.base + n as u64 {
                // The window ends at a mapping boundary; read what is
                // asked for alone.
                let mut b = [0u8; 8];
                return (self.mem.read(addr, &mut b) == Ok(8)).then(|| u64::from_le_bytes(b));
            }
        }
        let at = (addr - self.base) as usize;
        Some(u64::from_le_bytes(self.buf[at..at + 8].try_into().expect("8 bytes")))
    }

    /// `n` bytes at `addr` (8-aligned), through the window.
    fn bytes(&mut self, addr: u64, n: usize) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(n);
        for at in (addr..addr + n as u64).step_by(8) {
            out.extend_from_slice(&self.u64(at)?.to_le_bytes());
        }
        out.truncate(n);
        Some(out)
    }
}

fn read_bytes(mem: &dyn MemoryReader, addr: u64, n: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; n];
    (mem.read(addr, &mut buf).ok()? == n).then_some(buf)
}

fn word(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("8 bytes"))
}

/// An arena's state, as read.
struct State {
    addr: u64,
    mutex: u32,
    flags: u32,
    top: u64,
    next: u64,
    bins: Vec<(u64, u64)>,
}

impl State {
    fn read(mem: &dyn MemoryReader, addr: u64) -> Option<State> {
        let b = read_bytes(mem, addr, STATE_SIZE as usize)?;
        let bins = (0..BINS).map(|i| (word(&b, STATE_BINS + 16 * i), word(&b, STATE_BINS + 16 * i + 8))).collect();
        Some(State {
            addr,
            mutex: u32::from_le_bytes(b[0..4].try_into().expect("4 bytes")),
            flags: u32::from_le_bytes(b[4..8].try_into().expect("4 bytes")),
            top: word(&b, STATE_TOP),
            next: word(&b, STATE_NEXT),
            bins,
        })
    }

    /// The address an empty bin `i` (from 0) points to: the place a chunk
    /// header would have if its list pointers were the bin's.
    fn bin_self(&self, i: usize) -> u64 {
        self.addr + STATE_BINS as u64 + 16 * i as u64 - 16
    }

    /// Whether this is an arena's state: every bin is empty (both its
    /// links point to the bin itself) or links chunks in `heaps`, and so
    /// does the top chunk (except in an arena never used, whose top is its
    /// first bin). How many bins are empty says nothing: in a busy arena
    /// most small bins hold chunks.
    fn check(&self, heaps: &[(u64, u64)]) -> Result<(), String> {
        let chunk = |p: u64| p.is_multiple_of(16) && heaps.iter().any(|&(s, e)| (s..e).contains(&p));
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

/// A chunk as the header walk sees it, before the caches are known.
#[derive(Clone, Copy, Debug)]
struct Raw {
    addr: u64,
    size: u64,
    /// Whether the chunk is in use as far as the arena knows (the next
    /// chunk's lowest bit); chunks in a thread's cache count as in use.
    in_use: bool,
    top: bool,
    /// The first two words of its block: in a cached chunk, the masked link
    /// to the next one and the tcache key.
    words: [u64; 2],
}

/// Walks the chunks of `[start, end)` from `start`. In the heap holding the
/// arena's top chunk the walk must end exactly at `top`; an older heap of a
/// thread arena ends in a fencepost (a 16-byte chunk and a header of size
/// 0). Returns the chunks, or where the sequence broke.
fn walk_chunks(w: &mut Window, start: u64, end: u64, top: Option<u64>) -> Result<Vec<Raw>, String> {
    let mut out: Vec<Raw> = Vec::new();
    let mut p = start;
    loop {
        let Some(field) = w.u64(p + 8) else { return Err(format!("unreadable chunk header at {p:#x}")) };
        let size = field & !SIZE_BITS;
        if let Some(last) = out.last_mut() {
            last.in_use = field & PREV_INUSE != 0;
        }
        if Some(p) == top {
            if p + size != end {
                return Err(format!("the top chunk at {p:#x} ends at {:#x}, not at {end:#x}", p + size));
            }
            out.push(Raw { addr: p, size, in_use: false, top: true, words: [0; 2] });
            return Ok(out);
        }
        if top.is_none() && (size == CHUNK_HDR || size == 0) {
            // The fencepost at the end of an older heap: a 16-byte chunk
            // and a header of size 0, or the latter alone when there was
            // no room for more.
            return Ok(out);
        }
        if size < MINSIZE || !size.is_multiple_of(16) || p + size > end || field & IS_MMAPPED != 0 {
            return Err(format!("chunk at {p:#x} has an impossible size field {field:#x}"));
        }
        // Read now, while the window holds them: chains of cached chunks
        // jump across the heap, and following them through memory would
        // read a window per link.
        let words = [w.u64(p + CHUNK_HDR).unwrap_or(0), w.u64(p + CHUNK_HDR + 8).unwrap_or(0)];
        out.push(Raw { addr: p, size, in_use: true, top: false, words });
        p += size;
        if p >= end {
            return match top {
                Some(t) => Err(format!("the chunks end at {p:#x} without reaching the top chunk at {t:#x}")),
                None => Ok(out),
            };
        }
    }
}

/// The tcache bin a chunk of `size` bytes goes to.
fn tcache_bin(size: u64) -> Option<usize> {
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
    (i < TCACHE_BINS).then_some(i)
}

/// A thread's cache structure, if the chunk whose block is at `block`
/// holds one: every non-empty list starts at a chunk of its bin's size,
/// which looks in use. Returns the list heads and the key found in them.
fn tcache_heads(w: &mut Window, block: u64, chunks: &HashMap<u64, Raw>) -> Option<(Vec<u64>, HashMap<u64, u32>)> {
    let b = w.bytes(block, TCACHE_STRUCT_BYTES)?;
    let mut heads = Vec::new();
    let mut keys: HashMap<u64, u32> = HashMap::new();
    for i in 0..TCACHE_BINS {
        let e = word(&b, TCACHE_ENTRIES + 8 * i);
        if e == 0 {
            continue;
        }
        let c = chunks.get(&e.wrapping_sub(CHUNK_HDR))?;
        if !c.in_use || tcache_bin(c.size) != Some(i) {
            return None;
        }
        *keys.entry(c.words[1]).or_default() += 1;
        heads.push(e);
    }
    Some((heads, keys))
}

/// The offset below the thread pointer at which most threads hold one of
/// `targets`, and what each thread holds there. Thread-local variables of
/// the C library are at the same offset in every thread.
fn tls_offset(
    mem: &dyn MemoryReader,
    threads: &[StoppedThread],
    targets: &HashSet<u64>,
) -> Option<(u64, HashMap<u32, u64>)> {
    let mut votes: BTreeMap<u64, u32> = BTreeMap::new();
    // Per thread, the bytes just below its thread pointer. The main
    // thread's storage was allocated by the dynamic loader and may start
    // less than the whole window below it: then a smaller window is read.
    let mut tls: HashMap<u32, Vec<u8>> = HashMap::new();
    for t in threads {
        let Some(b) = (0..5)
            .map(|k| TLS_WINDOW >> k)
            .filter(|&w| t.fs_base > w)
            .find_map(|w| read_bytes(mem, t.fs_base - w, w as usize))
        else {
            continue;
        };
        for at in (0..b.len()).step_by(8) {
            if targets.contains(&word(&b, at)) {
                *votes.entry((b.len() - at) as u64).or_default() += 1;
            }
        }
        tls.insert(t.tid, b);
    }
    // The most threads; among equals, the nearest to the thread pointer,
    // where the C library's variables are.
    let (&offset, _) = votes.iter().max_by(|a, b| a.1.cmp(b.1).then(b.0.cmp(a.0)))?;
    let held = tls
        .iter()
        .filter(|(_, b)| b.len() as u64 >= offset)
        .map(|(&tid, b)| (tid, word(b, b.len() - offset as usize)))
        .collect();
    Some((offset, held))
}

/// Finds the libc file mapping and the program's arenas, walks them, and
/// classifies every chunk. `force` walks even arenas whose lock is held
/// (they are then left out and reported); otherwise such an arena makes
/// the walk return `Busy`.
pub fn walk(
    mem: &dyn MemoryReader,
    maps: &[Vma],
    threads: &[StoppedThread],
    force: bool,
) -> Result<Result<HeapWalk, Busy>> {
    let mut out = HeapWalk::default();
    // Thread arenas: heaps at 64 MiB boundaries starting with a heap_info.
    let mut heaps: BTreeMap<u64, (u64, u64, u64)> = BTreeMap::new(); // start -> (arena, prev, size)
    for v in maps.iter().filter(|v| v.start % HEAP_MAX == 0 && v.inode == 0 && v.name.is_none() && v.perms.write) {
        let Some(h) = read_bytes(mem, v.start, 40) else { continue };
        let (ar_ptr, prev, size, mprotect_size, pagesize) =
            (word(&h, 0), word(&h, 8), word(&h, 16), word(&h, 24), word(&h, 32));
        let sane = size <= HEAP_MAX && size <= mprotect_size && pagesize.is_power_of_two() && prev % HEAP_MAX == 0;
        if sane && ar_ptr % 16 == 0 && ar_ptr & !(HEAP_MAX - 1) != 0 {
            heaps.insert(v.start, (ar_ptr, prev, size));
        }
    }
    // The ring of arena states, from any thread arena or, without one, the
    // main arena found in the C library's data.
    let libc = libc_data(maps);
    // Where chunks can be: the thread arenas' heaps and the brk heap.
    let mut heap_ranges: Vec<(u64, u64)> = heaps.keys().map(|&h| (h, h + HEAP_MAX)).collect();
    heap_ranges.extend(maps.iter().filter(|v| v.name.as_deref() == Some("[heap]")).map(|v| (v.start, v.end)));
    let first = heaps.values().map(|&(a, _, _)| a).find(|&a| heaps.contains_key(&(a - HEAP_INFO)));
    let first = match first {
        Some(a) => a,
        None => find_main_arena(mem, &libc, &heap_ranges).context("no glibc arena found in the program's memory")?,
    };
    let mut states: Vec<State> = Vec::new();
    let mut at = first;
    while !states.iter().any(|s| s.addr == at) {
        let s = State::read(mem, at).with_context(|| format!("no arena state at {at:#x}"))?;
        // A thread stopped while holding the arena's lock may have left it
        // half changed; only an unlocked arena must look right. Its `next`
        // is changed under another lock, only when arenas are created.
        if s.mutex != 0 && !force {
            return Ok(Err(Busy::Arena(s.addr)));
        }
        if s.mutex == 0
            && let Err(why) = s.check(&heap_ranges)
        {
            bail!("the arena state at {at:#x} does not look like one: {why}");
        }
        at = s.next;
        states.push(s);
        if states.len() > 4096 {
            bail!("the ring of arenas does not close");
        }
    }
    let heap_vma = maps.iter().find(|v| v.name.as_deref() == Some("[heap]"));
    // Walk every arena's heaps.
    let mut raws: Vec<Raw> = Vec::new();
    let mut w = Window::new(mem);
    for s in &states {
        let main = !heaps.contains_key(&(s.addr & !(HEAP_MAX - 1)));
        let mut arena = WalkedArena { state: s.addr, main, heaps: Vec::new(), threads: Vec::new() };
        if s.mutex != 0 {
            out.skipped.push(format!("arena at {:#x}: a thread held its lock at every try; not walked", s.addr));
            out.arenas.push(arena);
            continue;
        }
        if main {
            if s.flags & NONCONTIGUOUS != 0 {
                out.skipped.push("main arena: its memory is not contiguous (brk failed); not walked".into());
            } else if let Some(v) = heap_vma {
                let top_end = s.top + (w.u64(s.top + 8).unwrap_or(0) & !SIZE_BITS);
                match walk_chunks(&mut w, v.start, top_end, Some(s.top)) {
                    Ok(chunks) if s.top < v.end => {
                        raws.extend(chunks);
                        out.regions.push((v.start, v.end));
                        arena.heaps.push((v.start, v.end));
                    }
                    Ok(_) => out.skipped.push(format!("main arena: its top chunk {:#x} is outside [heap]", s.top)),
                    Err(why) => out.skipped.push(format!("main arena: {why}")),
                }
            }
        } else {
            // From the heap holding the top chunk back to the arena's first.
            let mut h = s.top & !(HEAP_MAX - 1);
            let mut top = Some(s.top);
            while let Some(&(ar_ptr, prev, size)) = heaps.get(&h).filter(|&&(a, _, _)| a == s.addr) {
                let start = if ar_ptr == h + HEAP_INFO { h + HEAP_INFO + STATE_SIZE } else { h + HEAP_INFO };
                match walk_chunks(&mut w, start, h + size, top) {
                    Ok(chunks) => {
                        raws.extend(chunks);
                        out.regions.push((h, h + HEAP_MAX));
                        arena.heaps.push((h, h + size));
                    }
                    Err(why) => out.skipped.push(format!("heap at {h:#x}: {why}")),
                }
                if prev == 0 || prev == h {
                    break;
                }
                (h, top) = (prev, None);
            }
        }
        out.arenas.push(arena);
    }
    let by_addr: HashMap<u64, Raw> = raws.iter().map(|r| (r.addr, *r)).collect();
    // Threads' cache structures, and the key that marks cached chunks.
    let mut structs: HashMap<u64, Vec<u64>> = HashMap::new();
    let mut keys: HashMap<u64, u32> = HashMap::new();
    for r in raws.iter().filter(|r| r.in_use && r.size == TCACHE_STRUCT_CHUNK) {
        if let Some((heads, k)) = tcache_heads(&mut w, r.addr + CHUNK_HDR, &by_addr)
            && !heads.is_empty()
        {
            structs.insert(r.addr + CHUNK_HDR, heads);
            for (key, n) in k {
                *keys.entry(key).or_default() += n;
            }
        }
    }
    let key = keys.into_iter().max_by_key(|&(_, n)| n).map(|(k, _)| k);
    // Which thread owns which structure, and uses which arena.
    let mut owner: HashMap<u64, u32> = HashMap::new();
    let candidates: HashSet<u64> =
        raws.iter().filter(|r| r.in_use && r.size == TCACHE_STRUCT_CHUNK).map(|r| r.addr + CHUNK_HDR).collect();
    let known: HashSet<u64> = structs.keys().copied().collect();
    if let Some((_, held)) = tls_offset(mem, threads, &known) {
        for (tid, block) in held.into_iter().filter(|(_, b)| candidates.contains(b)) {
            owner.insert(block, tid);
        }
    }
    let state_addrs: HashSet<u64> = states.iter().map(|s| s.addr).collect();
    if let Some((_, held)) = tls_offset(mem, threads, &state_addrs) {
        for (tid, state) in held {
            if let Some(a) = out.arenas.iter_mut().find(|a| a.state == state) {
                a.threads.push(tid);
            }
        }
    }
    for a in &mut out.arenas {
        a.threads.sort_unstable();
    }
    // Which cache each cached chunk is in: follow the masked chains.
    let mut cached_by: HashMap<u64, u32> = HashMap::new();
    for (block, heads) in &structs {
        let tid = owner.get(block).copied().unwrap_or(0);
        for &head in heads {
            let mut e = head;
            while let Some(c) = by_addr.get(&e.wrapping_sub(CHUNK_HDR)).filter(|c| c.in_use) {
                if cached_by.insert(c.addr, tid).is_some() {
                    // A loop: only a damaged heap has one.
                    break;
                }
                e = (e >> 12) ^ c.words[0];
            }
        }
    }
    for r in &raws {
        let block = r.addr + CHUNK_HDR;
        let state = if r.top {
            ChunkState::Top
        } else if !r.in_use {
            ChunkState::Binned
        } else if owner.contains_key(&block) || structs.contains_key(&block) {
            ChunkState::TcacheStruct { tid: owner.get(&block).copied().unwrap_or(0) }
        } else if key.is_some() && r.size >= MINSIZE && Some(r.words[1]) == key {
            ChunkState::Tcache { tid: cached_by.get(&r.addr).copied().unwrap_or(0) }
        } else {
            ChunkState::InUse
        };
        out.chunks.push(Chunk { addr: r.addr, size: r.size, state });
    }
    // Blocks too large for an arena, each with a mapping of its own that
    // starts with its header.
    let in_regions = |v: &Vma| out.regions.iter().any(|&(s, e)| v.start < e && v.end > s);
    let mapped: Vec<(u64, u64)> = maps
        .iter()
        .filter(|v| v.inode == 0 && v.name.is_none() && v.perms.write && !v.perms.shared && !in_regions(v))
        .filter_map(|v| {
            let field = w.u64(v.start + 8)?;
            (w.u64(v.start)? == 0 && field & IS_MMAPPED != 0 && field & !SIZE_BITS == v.len())
                .then_some((v.start, v.len()))
        })
        .collect();
    for (start, len) in mapped {
        out.chunks.push(Chunk { addr: start, size: len, state: ChunkState::Mapped });
        out.regions.push((start, start + len));
    }
    out.chunks.sort_unstable_by_key(|c| c.addr);
    out.regions.sort_unstable();
    Ok(Ok(out))
}

/// The C library's writable data: its read-write file mapping and the
/// anonymous mapping right after it (its zero-initialized data).
fn libc_data(maps: &[Vma]) -> Vec<(u64, u64)> {
    let is_libc = |v: &Vma| {
        v.name
            .as_deref()
            .and_then(|n| n.rsplit('/').next())
            .is_some_and(|f| f.starts_with("libc.so") || f.starts_with("libc-"))
    };
    let mut out = Vec::new();
    for (i, v) in maps.iter().enumerate() {
        if is_libc(v) && v.perms.write {
            out.push((v.start, v.end));
            if let Some(n) = maps.get(i + 1).filter(|n| n.start == v.end && n.inode == 0 && n.name.is_none()) {
                out.push((n.start, n.end));
            }
        }
    }
    out
}

/// The main arena's state, found by its shape in the C library's data: its
/// `next` points to itself (there is no other arena), and its bins and top
/// chunk point into the brk heap or to themselves (see `State::check`).
fn find_main_arena(mem: &dyn MemoryReader, libc: &[(u64, u64)], heaps: &[(u64, u64)]) -> Option<u64> {
    for &(start, end) in libc {
        let b = read_bytes(mem, start, (end - start) as usize)?;
        for at in (0..b.len().saturating_sub(STATE_SIZE as usize)).step_by(8) {
            let addr = start + at as u64;
            if word(&b, at + STATE_NEXT) != addr {
                continue;
            }
            if State::read(mem, addr).is_some_and(|s| s.check(heaps).is_ok()) {
                return Some(addr);
            }
        }
    }
    None
}

/// The glibc version of a C library file, from the banner it carries
/// ("... release version 2.43.").
pub fn glibc_version(file: &[u8]) -> Option<String> {
    const NEEDLE: &[u8] = b"release version ";
    let at = file.windows(NEEDLE.len()).position(|w| w == NEEDLE)? + NEEDLE.len();
    let v: String =
        file[at..].iter().take(16).take_while(|c| c.is_ascii_digit() || **c == b'.').map(|&c| c as char).collect();
    Some(v.trim_end_matches('.').to_string()).filter(|v| !v.is_empty())
}

/// Whether the heap of `pid` can be walked: its C library is the glibc this
/// walker knows. Reads the library through the process's root directory,
/// so that a program in a container is checked against its own.
pub fn check_glibc(pid: u32, maps: &[Vma]) -> Result<()> {
    let libc = maps
        .iter()
        .filter_map(|v| v.name.as_deref())
        .find(|n| n.rsplit('/').next().is_some_and(|f| f.starts_with("libc.so") || f.starts_with("libc-")))
        .context("the program has no shared C library (statically linked?); the heap walker reads glibc's")?;
    let file = std::fs::read(format!("/proc/{pid}/root{libc}")).with_context(|| format!("reading {libc}"))?;
    match glibc_version(&file) {
        Some(v) if v == GLIBC => Ok(()),
        Some(v) => bail!("the heap walker knows the malloc of glibc {GLIBC}; this program's C library is glibc {v}"),
        None => bail!("{libc} does not say which glibc it is"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// Memory made of a few byte ranges.
    #[derive(Default)]
    struct Fake(RefCell<BTreeMap<u64, Vec<u8>>>);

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
    }

    impl MemoryReader for Fake {
        fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize, String> {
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
        let perms = mv_core::vma::Perms::parse(perms).unwrap();
        Vma {
            start,
            end,
            perms,
            offset: 0,
            dev: (0, 0),
            inode: 0,
            name: None,
            kind: mv_core::vma::classify(perms, 0, None),
        }
    }

    /// An arena state at `addr` with empty bins, `top` and `next`.
    fn state(mem: &Fake, addr: u64, top: u64, next: u64) {
        for i in 0..BINS as u64 {
            let me = addr + STATE_BINS as u64 + 16 * i - 16;
            mem.put_u64(addr + STATE_BINS as u64 + 16 * i, me);
            mem.put_u64(addr + STATE_BINS as u64 + 16 * i + 8, me);
        }
        mem.put_u64(addr + STATE_TOP as u64, top);
        mem.put_u64(addr + STATE_NEXT as u64, next);
    }

    fn header(mem: &Fake, at: u64, size: u64, prev_in_use: bool) {
        mem.put_u64(at + 8, size | prev_in_use as u64 | 4);
    }

    #[test]
    fn a_thread_arena_is_walked_and_its_chunks_classified() {
        let h = 0x7f00_0000_0000u64;
        let mem = Fake::default();
        mem.0.borrow_mut().insert(h, vec![0; 0x10000]);
        let maps = vec![anon(h, h + 0x10000, "rw-p"), anon(h + 0x10000, h + HEAP_MAX, "---p")];
        // heap_info: this heap's arena right after it, no previous heap.
        for (i, v) in [h + HEAP_INFO, 0, 0x10000, 0x10000, 4096].into_iter().enumerate() {
            mem.put_u64(h + 8 * i as u64, v);
        }
        let first = h + HEAP_INFO + STATE_SIZE;
        // The cache structure, a block, a cached chunk, a binned chunk, top.
        let (tc, block, cached, binned, top) = (first, first + 0x300, first + 0x340, first + 0x370, first + 0x400);
        header(&mem, tc, 0x300, true);
        header(&mem, block, 0x40, true);
        header(&mem, cached, 0x30, true);
        header(&mem, binned, 0x90, true);
        mem.put_u64(binned + 16, h + HEAP_INFO + 8); // its list pointers: the unsorted bin
        mem.put_u64(binned + 24, h + HEAP_INFO + 8);
        header(&mem, top, h + 0x10000 - top, false);
        mem.put_u64(top, 0x90); // the free chunk's size, repeated at its end
        state(&mem, h + HEAP_INFO, top, h + HEAP_INFO);
        // The cache: bin 1 (chunks of 0x30) lists the cached chunk.
        let key = 0x5a5a_1234_9876_a5a5u64;
        mem.put_u64(tc + 16 + TCACHE_ENTRIES as u64 + 8, cached + 16);
        mem.put_u64(cached + 16, (cached + 16) >> 12); // last in its chain
        mem.put_u64(cached + 24, key);
        // Thread 42 holds its cache at 0x40 below its thread pointer, and
        // its arena at 0x48 below.
        let tp = 0x7e00_0000_8000u64;
        mem.0.borrow_mut().insert(tp - TLS_WINDOW, vec![0; TLS_WINDOW as usize]);
        mem.put_u64(tp - 0x40, tc + 16);
        mem.put_u64(tp - 0x48, h + HEAP_INFO);
        let threads = [StoppedThread { tid: 42, fs_base: tp, ip: 0, regs: [0; 16], signal: 0 }];

        let walk = walk(&mem, &maps, &threads, false).unwrap().unwrap();
        let states: Vec<(u64, ChunkState)> = walk.chunks.iter().map(|c| (c.addr, c.state)).collect();
        assert_eq!(
            states,
            vec![
                (tc, ChunkState::TcacheStruct { tid: 42 }),
                (block, ChunkState::InUse),
                (cached, ChunkState::Tcache { tid: 42 }),
                (binned, ChunkState::Binned),
                (top, ChunkState::Top),
            ]
        );
        assert_eq!(walk.regions, vec![(h, h + HEAP_MAX)]);
        assert_eq!(walk.arenas[0].threads, vec![42]);
        assert!(!walk.arenas[0].main);

        // A thread stopped while holding the arena's lock: try again.
        mem.put(h + HEAP_INFO, &1u32.to_le_bytes());
        assert!(matches!(super::walk(&mem, &maps, &threads, false).unwrap(), Err(Busy::Arena(_))));
        let forced = super::walk(&mem, &maps, &threads, true).unwrap().unwrap();
        assert!(forced.chunks.is_empty() && forced.skipped.len() == 1);
    }

    #[test]
    fn a_broken_chain_is_reported_not_guessed() {
        let mem = Fake::default();
        mem.0.borrow_mut().insert(0x1000, vec![0; 0x1000]);
        header(&mem, 0x1000, 0x40, true);
        header(&mem, 0x1040, 0x7, true); // garbage
        let mut w = Window::new(&mem);
        assert!(walk_chunks(&mut w, 0x1000, 0x2000, Some(0x1800)).unwrap_err().contains("0x1040"));
    }

    #[test]
    fn tcache_bins_follow_glibc() {
        assert_eq!(tcache_bin(0x20), Some(0));
        assert_eq!(tcache_bin(0x410), Some(63));
        assert_eq!(tcache_bin(0x420), Some(64));
        assert_eq!(tcache_bin(0x7f0), Some(64));
        assert_eq!(tcache_bin(0x800), Some(65));
        assert_eq!(tcache_bin(0x3f_fff0), Some(75), "up to 4 MiB");
        assert_eq!(tcache_bin(0x40_0000), None);
    }

    #[test]
    fn the_glibc_version_is_read_from_its_banner() {
        let file = b"\0\0GNU C Library (Ubuntu GLIBC 2.43-2ubuntu2.7) stable release version 2.43.\n";
        assert_eq!(glibc_version(file).as_deref(), Some("2.43"));
        assert_eq!(glibc_version(b"nothing"), None);
    }
}
