//! The glibc heap walker ("the attach blind spot"): reads glibc's own records
//! of the heap from the program's memory, while its threads are stopped, and
//! reports every chunk and its state.
//!
//! What this reads is glibc's malloc, in the layouts of the versions in
//! [`layout_for`]: 2.43's was checked against its source and a running
//! program, the older ones against the debug information of the C library of
//! Ubuntu 20.04, 22.04 and 24.04, Debian 13 and Fedora 43, and their programs.
//! Memory comes in arenas: the main arena, whose state is a variable of the C
//! library and whose memory is the brk heap (`[heap]`), and arenas for other
//! threads, each in heaps of 64 MiB reserved address space (aligned to 64 MiB)
//! that start with a `heap_info` record; the first heap of an arena holds the
//! arena's state right after it. The states are linked in a ring through their
//! `next` field. Each heap is a sequence of chunks, each starting with a header
//! that holds its size and, in its lowest bit, whether the chunk before it is
//! in use. The last chunk of an arena is its top chunk, free memory new chunks
//! are cut from.
//!
//! Free chunks are in one of two places. Those in the arena's bins have the
//! in-use bit of the next chunk cleared. Those in a thread's cache (tcache)
//! still look in use; glibc marks them by writing a process-wide random
//! value (the tcache key) into their second word, which is how the walker
//! tells them, and each thread's cache structure lists them in chains whose
//! links are masked ("safe-linking", from glibc 2.32: each link is XORed
//! with its own address shifted right by 12 bits). Before glibc 2.43 an
//! arena also has fast bins: lists of small free chunks that still look in
//! use, read from the arena's state.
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
/// The bins: 127 pairs of list pointers (`NBINS` 128, bin 0 unused).
const BINS: usize = 127;
/// The fast bins of glibc before 2.43 (`NFASTBINS`).
const FASTBINS: usize = 10;
/// `flags` bit of an arena whose memory is not one contiguous region.
const NONCONTIGUOUS: u32 = 2;
const PREV_INUSE: u64 = 1;
const IS_MMAPPED: u64 = 2;
const SIZE_BITS: u64 = 7;
const CHUNK_HDR: u64 = 16;
const MINSIZE: u64 = 32;
/// The tcache's bins of one size each.
const TCACHE_SMALL_BINS: usize = 64;
/// How far below a thread's thread pointer its static thread-local storage
/// is searched for glibc's variables.
const TLS_WINDOW: u64 = 16 << 10;
/// Memory is read in windows of this size.
const WINDOW: u64 = 64 << 10;

/// Where glibc keeps what the walker reads, in one version of its malloc.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    /// `sizeof (heap_info)`: arena, previous heap, size, mprotected size,
    /// then (from glibc 2.35) the page size and padding.
    heap_info: u64,
    /// Whether `heap_info` has the page size (glibc 2.35 and later).
    heap_pagesize: bool,
    /// `sizeof (struct malloc_state)`, and where its fields are.
    state_size: u64,
    state_top: usize,
    state_bins: usize,
    state_next: usize,
    /// Where the fast bins are (glibc before 2.43).
    state_fastbins: Option<usize>,
    /// The thread's cache structure: `uint16_t num_slots[BINS]` then the
    /// list heads, in a chunk of `tcache_struct_chunk` bytes.
    tcache_bins: usize,
    tcache_entries: usize,
    tcache_struct_bytes: usize,
    tcache_struct_chunk: u64,
    /// List links are masked (glibc 2.32 and later).
    safe_linking: bool,
    /// The key that marks a cached chunk is the address of its thread's
    /// cache structure (glibc 2.29 to 2.33), not one random value.
    key_is_struct: bool,
}

/// glibc 2.43: no fast bins, 76 cache bins (64 of one size each, 12 for
/// larger chunks up to 4 MiB).
const GLIBC_2_43: Layout = Layout {
    heap_info: 0x30,
    heap_pagesize: true,
    state_size: 2112,
    state_top: 8,
    state_bins: 24,
    state_next: 2072,
    state_fastbins: None,
    tcache_bins: 76,
    tcache_entries: 152,
    tcache_struct_bytes: 760,
    tcache_struct_chunk: 0x300,
    safe_linking: true,
    key_is_struct: false,
};

/// glibc 2.35 to 2.41: ten fast bins before the top chunk, 64 cache bins,
/// a random key (checked on 2.35, 2.39 and 2.41).
const GLIBC_2_35: Layout = Layout {
    heap_info: 0x30,
    heap_pagesize: true,
    state_size: 2200,
    state_top: 96,
    state_bins: 112,
    state_next: 2160,
    state_fastbins: Some(16),
    tcache_bins: 64,
    tcache_entries: 128,
    tcache_struct_bytes: 640,
    tcache_struct_chunk: 0x290,
    safe_linking: true,
    key_is_struct: false,
};

/// The layout of glibc `version`'s malloc, if the walker knows it: 2.30 to
/// 2.43. 2.32 to 2.34 differ from their neighbours only in fields known
/// from the source (the size of `heap_info`, safe-linking from 2.32, the
/// random key from 2.34); 2.42 has the older arena, with its fast bins,
/// and 2.43's cache of 76 bins (checked on Fedora 43).
pub fn layout_for(version: &str) -> Option<Layout> {
    let (major, minor) = version.split_once('.')?;
    let minor: u32 = minor.split('.').next()?.parse().ok()?;
    if major != "2" {
        return None;
    }
    match minor {
        43 => Some(GLIBC_2_43),
        42 => Some(Layout {
            tcache_bins: GLIBC_2_43.tcache_bins,
            tcache_entries: GLIBC_2_43.tcache_entries,
            tcache_struct_bytes: GLIBC_2_43.tcache_struct_bytes,
            tcache_struct_chunk: GLIBC_2_43.tcache_struct_chunk,
            ..GLIBC_2_35
        }),
        35..=41 => Some(GLIBC_2_35),
        30..=34 => Some(Layout {
            heap_info: 0x20,
            heap_pagesize: false,
            safe_linking: minor >= 32,
            key_is_struct: minor < 34,
            ..GLIBC_2_35
        }),
        _ => None,
    }
}

/// The versions of glibc whose layout the walker knows, as said to users.
pub const GLIBC: &str = "2.30 to 2.43";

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
    let crate::target::MapsRead::Live(maps) = crate::target::read_maps(pid)? else {
        bail!("the process has exited");
    };
    let layout = check_glibc(pid, &maps)?;
    let mut tried = 0;
    loop {
        let stopped = Stopped::all(pid, Duration::from_secs(2))?;
        let ts = clock();
        let crate::target::MapsRead::Live(maps) = crate::target::read_maps(pid)? else {
            bail!("the process has exited");
        };
        let mem = crate::ProcessMemory::new(pid);
        let result = walk(&mem, &maps, stopped.threads(), &layout, tried >= retries);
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
    /// The fast bins' first chunks (glibc before 2.43).
    fastbins: Vec<u64>,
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
            bins,
            fastbins,
            bins_at: l.state_bins,
        })
    }

    /// The address an empty bin `i` (from 0) points to: the place a chunk
    /// header would have if its list pointers were the bin's.
    fn bin_self(&self, i: usize) -> u64 {
        self.addr + self.bins_at as u64 + 16 * i as u64 - 16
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

/// The tcache bin a chunk of `size` bytes goes to, of `bins`.
fn tcache_bin(size: u64, bins: usize) -> Option<usize> {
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

/// A thread's cache structure, if the chunk whose block is at `block`
/// holds one: every non-empty list starts at a chunk of its bin's size,
/// which looks in use. Returns the list heads and the key found in them.
fn tcache_heads(
    w: &mut Window,
    block: u64,
    chunks: &HashMap<u64, Raw>,
    l: &Layout,
) -> Option<(Vec<u64>, HashMap<u64, u32>)> {
    let b = w.bytes(block, l.tcache_struct_bytes)?;
    let mut heads = Vec::new();
    let mut keys: HashMap<u64, u32> = HashMap::new();
    for i in 0..l.tcache_bins {
        let e = word(&b, l.tcache_entries + 8 * i);
        if e == 0 {
            continue;
        }
        let c = chunks.get(&e.wrapping_sub(CHUNK_HDR))?;
        if !c.in_use || tcache_bin(c.size, l.tcache_bins) != Some(i) {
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
    l: &Layout,
    force: bool,
) -> Result<Result<HeapWalk, Busy>> {
    let mut out = HeapWalk::default();
    // Thread arenas: heaps at 64 MiB boundaries starting with a heap_info.
    let mut heaps: BTreeMap<u64, (u64, u64, u64)> = BTreeMap::new(); // start -> (arena, prev, size)
    for v in maps.iter().filter(|v| v.start % HEAP_MAX == 0 && v.inode == 0 && v.name.is_none() && v.perms.write) {
        let Some(h) = read_bytes(mem, v.start, 40) else { continue };
        let (ar_ptr, prev, size, mprotect_size, pagesize) =
            (word(&h, 0), word(&h, 8), word(&h, 16), word(&h, 24), word(&h, 32));
        let sane = size <= HEAP_MAX
            && size <= mprotect_size
            && (!l.heap_pagesize || pagesize.is_power_of_two())
            && prev % HEAP_MAX == 0;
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
    let first = heaps.values().map(|&(a, _, _)| a).find(|&a| heaps.contains_key(&(a - l.heap_info)));
    let first = match first {
        Some(a) => a,
        None => find_main_arena(mem, &libc, &heap_ranges, l).context("no glibc arena found in the program's memory")?,
    };
    let mut states: Vec<State> = Vec::new();
    let mut at = first;
    while !states.iter().any(|s| s.addr == at) {
        let s = State::read(mem, at, l).with_context(|| format!("no arena state at {at:#x}"))?;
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
                // The first heap of an arena holds its state after the
                // heap's record; the first chunk's block is 16-aligned.
                let start = if ar_ptr == h + l.heap_info {
                    (h + l.heap_info + l.state_size + CHUNK_HDR).next_multiple_of(16) - CHUNK_HDR
                } else {
                    h + l.heap_info
                };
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
    for r in raws.iter().filter(|r| r.in_use && r.size == l.tcache_struct_chunk) {
        if let Some((heads, k)) = tcache_heads(&mut w, r.addr + CHUNK_HDR, &by_addr, l)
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
        raws.iter().filter(|r| r.in_use && r.size == l.tcache_struct_chunk).map(|r| r.addr + CHUNK_HDR).collect();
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
                e = if l.safe_linking { (e >> 12) ^ c.words[0] } else { c.words[0] };
            }
        }
    }
    // The fast bins' chunks (glibc before 2.43) look in use too: each list
    // starts in the arena's state and goes on through the chunks' first
    // words, masked like the cache's.
    let mut fast: HashSet<u64> = HashSet::new();
    for s in &states {
        for &head in &s.fastbins {
            let mut p = head;
            while let Some(c) = by_addr.get(&p).filter(|c| c.in_use) {
                if !fast.insert(c.addr) {
                    break;
                }
                let at = c.addr + CHUNK_HDR;
                p = if l.safe_linking { (at >> 12) ^ c.words[0] } else { c.words[0] };
            }
        }
    }
    // The key that marks a cached chunk: one random value, or (glibc 2.29
    // to 2.33) the address of its thread's cache structure.
    let is_key = |k: u64| if l.key_is_struct { structs.contains_key(&k) } else { key == Some(k) };
    for r in &raws {
        let block = r.addr + CHUNK_HDR;
        let state = if r.top {
            ChunkState::Top
        } else if !r.in_use || fast.contains(&r.addr) {
            ChunkState::Binned
        } else if owner.contains_key(&block) || structs.contains_key(&block) {
            ChunkState::TcacheStruct { tid: owner.get(&block).copied().unwrap_or(0) }
        } else if r.size >= MINSIZE && is_key(r.words[1]) {
            ChunkState::Tcache { tid: cached_by.get(&r.addr).copied().unwrap_or(0) }
        } else {
            ChunkState::InUse
        };
        out.chunks.push(Chunk { addr: r.addr, size: r.size, state });
    }
    // Blocks too large for an arena, each in a mapping of its own, which
    // the kernel merges with its neighbours into one area when they touch:
    // each anonymous area outside the arenas is walked block after block
    // from its start. Where a block does not follow, the next is looked for
    // at the following pages, for a while.
    let in_regions = |v: &Vma| out.regions.iter().any(|&(s, e)| v.start < e && v.end > s);
    let areas: Vec<(u64, u64)> = maps
        .iter()
        .filter(|v| v.inode == 0 && v.name.is_none() && v.perms.write && !v.perms.shared && !in_regions(v))
        .map(|v| (v.start, v.end))
        .collect();
    let mut budget = MAPPED_SCAN_PAGES;
    for (start, end) in areas {
        let (mut pos, mut search) = (start, MAPPED_RESYNC_PAGES);
        while pos < end && search > 0 && budget > 0 {
            match mapped_block(&mut w, pos, end) {
                Some((chunk, usable, block_end)) => {
                    out.chunks.push(Chunk { addr: chunk, size: usable + CHUNK_HDR, state: ChunkState::Mapped });
                    out.regions.push((pos, block_end));
                    (pos, search) = (block_end, MAPPED_RESYNC_PAGES);
                }
                None => {
                    pos += PAGE;
                    search -= 1;
                    budget -= 1;
                }
            }
        }
    }
    out.chunks.sort_unstable_by_key(|c| c.addr);
    out.regions.sort_unstable();
    Ok(Ok(out))
}

/// Pages looked at for blocks mapped on their own in one walk, and after
/// the end of a block (or the start of an area) before the area is left:
/// they bound the time the threads stand still in an anonymous area that
/// holds no blocks.
const MAPPED_SCAN_PAGES: u32 = 1 << 16;
const MAPPED_RESYNC_PAGES: u32 = 64;
const PAGE: u64 = 4096;

/// The block mapped on its own whose mapping starts at `pos`, a page that
/// is not past `end`: its chunk, the block's usable size as
/// malloc_usable_size gives it, and where its mapping ends. The chunk is
/// at `pos`, or, for a block aligned beyond 16 bytes (memalign and its
/// relatives), where the block meets the alignment, with its distance from
/// `pos` in its first word. Its mapping ends at a page boundary right
/// after the chunk (the block may use all but the header), or 16 bytes
/// after it, as glibc 2.43 maps them (a next chunk's header, whose first
/// word the block may use, as in an arena).
fn mapped_block(w: &mut Window, pos: u64, end: u64) -> Option<(u64, u64, u64)> {
    let at = |w: &mut Window, chunk: u64| -> Option<(u64, u64, u64)> {
        if chunk + MINSIZE > end || w.u64(chunk)? != chunk - pos {
            return None;
        }
        let field = w.u64(chunk + 8)?;
        let size = field & !SIZE_BITS;
        if field & IS_MMAPPED == 0 || size < MINSIZE || !size.is_multiple_of(16) {
            return None;
        }
        let tight = chunk + size;
        if tight <= end && tight.is_multiple_of(PAGE) {
            Some((chunk, size - CHUNK_HDR, tight))
        } else if tight + CHUNK_HDR <= end && (tight + CHUNK_HDR).is_multiple_of(PAGE) {
            Some((chunk, size - CHUNK_HDR / 2, tight + CHUNK_HDR))
        } else {
            None
        }
    };
    // memalign's chunk lies where the block meets the alignment: at the
    // first multiple of it (less the header) past the mapping's start, or
    // one alignment further (older versions want a minimum chunk before
    // it). glibc made it by mapping a plain chunk first and moving it
    // there, keeping its end, and that first header stays at the start: the
    // aligned chunk is looked for only behind such a header, ending where
    // it does (so a page without a block costs a read or two), and the
    // chunk at the start is taken when there is none.
    let plain = at(w, pos)?;
    let mut align = 32u64;
    while pos + align < plain.2 {
        let chunk = (pos + CHUNK_HDR).next_multiple_of(align) - CHUNK_HDR;
        for chunk in [chunk, chunk + align] {
            if chunk > pos
                && let Some(found) = at(w, chunk)
                && found.2 == plain.2
            {
                return Some(found);
            }
        }
        align *= 2;
    }
    Some(plain)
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
fn find_main_arena(mem: &dyn MemoryReader, libc: &[(u64, u64)], heaps: &[(u64, u64)], l: &Layout) -> Option<u64> {
    for &(start, end) in libc {
        let b = read_bytes(mem, start, (end - start) as usize)?;
        for at in (0..b.len().saturating_sub(l.state_size as usize)).step_by(8) {
            let addr = start + at as u64;
            if word(&b, at + l.state_next) != addr {
                continue;
            }
            if State::read(mem, addr, l).is_some_and(|s| s.check(heaps).is_ok()) {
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

/// The layout of `pid`'s malloc, if its heap can be walked: its C library
/// is a glibc this walker knows. Reads the library through the process's
/// root directory, so that a program in a container is checked against its
/// own.
pub fn check_glibc(pid: u32, maps: &[Vma]) -> Result<Layout> {
    let libc = maps
        .iter()
        .filter_map(|v| v.name.as_deref())
        .find(|n| n.rsplit('/').next().is_some_and(|f| f.starts_with("libc.so") || f.starts_with("libc-")))
        .context("the program has no shared C library (statically linked?); the heap walker reads glibc's")?;
    let file = std::fs::read(format!("/proc/{pid}/root{libc}")).with_context(|| format!("reading {libc}"))?;
    match glibc_version(&file) {
        Some(v) => match layout_for(&v) {
            Some(layout) => Ok(layout),
            None => bail!("the heap walker knows the malloc of glibc {GLIBC}; this program's C library is glibc {v}"),
        },
        None => bail!("{libc} does not say which glibc it is"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const L: Layout = GLIBC_2_43;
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
        // Thread 42 holds its cache at 0x40 below its thread pointer, and
        // its arena at 0x48 below.
        let tp = 0x7e00_0000_8000u64;
        mem.0.borrow_mut().insert(tp - TLS_WINDOW, vec![0; TLS_WINDOW as usize]);
        mem.put_u64(tp - 0x40, tc + 16);
        mem.put_u64(tp - 0x48, h + l.heap_info);
        let threads = [StoppedThread { tid: 42, fs_base: tp, ip: 0, regs: [0; 16], signal: 0 }];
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

        let walk = walk(&mem, &maps, &threads, l, false).unwrap().unwrap();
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
        assert!(matches!(super::walk(&mem, &maps, &threads, l, false).unwrap(), Err(Busy::Arena(_))));
        let forced = super::walk(&mem, &maps, &threads, l, true).unwrap().unwrap();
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
        assert_eq!(layout_for("2.29"), None);
        assert_eq!(layout_for("2.44"), None, "not known yet");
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
}
