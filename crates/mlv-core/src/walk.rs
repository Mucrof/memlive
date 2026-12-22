//! What a walk of glibc's heap found ("the attach blind spot"): every chunk of
//! every arena at one moment, and what state each was in.
//!
//! Tracing sees only what is allocated and freed after it starts. A walk
//! reads the allocator's own records instead, so it also knows the blocks
//! allocated before, and which memory the allocator holds free and where:
//! in a bin of its arena, in the per-thread cache of some thread (glibc's
//! tcache, which keeps recently freed chunks for the thread that freed
//! them), or at the end of an arena (the top chunk, from which new chunks
//! are cut). The walker lives in `mlv-proc`; the model applies its result
//! (`Heap::apply_walk`).

use std::time::Duration;

use serde::{Deserialize, Serialize};

/// How long a walk of the heap may keep the program's threads stopped, the time
/// it takes to stop them included. A heap that does not fit is left out and
/// named in the walk's `skipped`, its message holding [`DOES_NOT_FIT`]; its
/// blocks from before tracing stay unknown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalkBound {
    /// The walk when attaching: [`ATTACH_BUDGET`].
    Attach,
    /// A walk asked for with `W`: [`WALK_BUDGET`].
    Budget,
    /// A walk asked for with `A`: every heap whole, the program stopped for
    /// as long as that takes.
    Whole,
}

impl WalkBound {
    /// How long the walk may keep the program stopped; `None` for as long
    /// as it takes.
    pub fn budget(self) -> Option<Duration> {
        match self {
            WalkBound::Attach => Some(ATTACH_BUDGET),
            WalkBound::Budget => Some(WALK_BUDGET),
            WalkBound::Whole => None,
        }
    }
}

/// How long the walk when attaching may keep the program stopped
/// (chosen by the user): a service stopped longer may fail its health checks.
/// It walks heaps of about half a million chunks in all: the steps along chunks
/// end at half of it, and the heaps they finished are classified in the rest.
pub const ATTACH_BUDGET: Duration = Duration::from_millis(100);

/// How long a walk asked for with `W` may keep the program stopped: past it,
/// every part not walked yet is left out and named, and the threads go on. A
/// heap whose records are damaged ends a walk much sooner, at the first record
/// that cannot be (each walk along chunks is bounded), so this bounds the walk
/// of a very large heap, or a search through memory that looks like chunks.
/// Walks were 8 ms long for 8 850 chunks, and 0.58 s for 4 million.
pub const WALK_BUDGET: Duration = Duration::from_secs(1);

/// What the message of a part left out because the walk's time ran out
/// says, after the part's name: "the main arena: this takes longer than the
/// 100 ms that memlive may stop the program for". The interface then offers
/// a walk of the whole heap.
pub const DOES_NOT_FIT: &str = "this takes longer than";

/// Size of a chunk's header: the previous chunk's size (used only while
/// that chunk is free) and this chunk's size with three flag bits. The
/// block malloc hands out starts right after it.
pub const CHUNK_HEADER: u64 = 16;

/// One chunk: `[addr, addr + size)`, header included.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Chunk {
    pub addr: u64,
    pub size: u64,
    pub state: ChunkState,
}

impl Chunk {
    /// The address malloc returned for it.
    pub fn block(&self) -> u64 {
        self.addr + CHUNK_HEADER
    }

    /// Bytes the program may use in it, as `malloc_usable_size` reports: a
    /// chunk in an arena may also use the first field of the next chunk's
    /// header, which holds a size only while this chunk is free.
    pub fn usable(&self) -> u64 {
        match self.state {
            ChunkState::Mapped => self.size - CHUNK_HEADER,
            _ => self.size - CHUNK_HEADER / 2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ChunkState {
    /// Allocated by the program and not freed.
    InUse,
    /// Allocated by the program, too large for an arena: it has a mapping
    /// of its own.
    Mapped,
    /// Free, in one of the bins of its arena.
    Binned,
    /// Free, in the per-thread cache of thread `tid`; 0 when the walk
    /// could not tell whose.
    Tcache { tid: u32 },
    /// Free: the rest of an arena, from which new chunks are cut.
    Top,
    /// The allocator's own: the per-thread cache structure of thread
    /// `tid` (0 when not known).
    TcacheStruct { tid: u32 },
}

impl ChunkState {
    /// Free as far as the program is concerned.
    pub fn is_free(self) -> bool {
        matches!(self, ChunkState::Binned | ChunkState::Tcache { .. } | ChunkState::Top)
    }

    /// For the inspector: "free in the tcache of thread 7", ...
    pub fn describe(self) -> String {
        match self {
            ChunkState::InUse => "in use".into(),
            ChunkState::Mapped => "in use, mapped separately".into(),
            ChunkState::Binned => "free, in a free list (bin) of its arena".into(),
            ChunkState::Tcache { tid: 0 } => "free, in a thread's cache (tcache)".into(),
            ChunkState::Tcache { tid } => format!("free, in the cache (tcache) of thread {tid}"),
            ChunkState::Top => "free, at the top of its arena".into(),
            ChunkState::TcacheStruct { tid: 0 } => "glibc's per-thread cache of a thread".into(),
            ChunkState::TcacheStruct { tid } => format!("glibc's per-thread cache of thread {tid}"),
        }
    }
}

/// The result of one walk.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeapWalk {
    /// Address ranges the walk accounts for completely, in address order:
    /// an arena's heaps (from their start to their usable end, the arena's
    /// own header included) and the mappings of blocks mapped on their own.
    pub regions: Vec<(u64, u64)>,
    /// Every chunk in `regions`, in address order.
    pub chunks: Vec<Chunk>,
    /// Arenas, by the address of their state in the program's memory.
    pub arenas: Vec<WalkedArena>,
    /// What was found but not walked, and why: shown to the user. Each entry
    /// names the part, then why, as "heap at 0x7f…: damaged at 0x7f…: …",
    /// never as a sentence of its own: the walker's warnings put it after
    /// "the heap walk left out " ([`HeapWalk::left_out`]), and the line that
    /// announces a walk shows the first one alone.
    pub skipped: Vec<String>,
    /// How long the program's threads were stopped.
    pub stopped_ns: u64,
    /// How many times the walk had to start again because a thread was
    /// stopped while it held an arena's lock.
    pub retries: u32,
    /// glibc's version, as its library says it, or for a program linked
    /// statically the versions whose layout its records fit
    /// ("linked statically, 2.35 to 2.41").
    pub glibc: String,
    /// malloc's parameters (`mp_`), when found.
    pub params: Option<MallocParams>,
    /// The threads' caches.
    pub caches: Vec<WalkedCache>,
}

impl HeapWalk {
    /// Whether the walk read the whole heap, so that it heals a degraded
    /// heap: it left nothing out, neither an arena whose lock a thread held nor
    /// a part damaged or beyond its time budget, which `skipped` names.
    pub fn complete(&self) -> bool {
        self.skipped.is_empty()
    }

    /// What the walk left out, and why, as the walker's warnings say it: one
    /// for each part in `skipped`.
    pub fn left_out(&self) -> impl Iterator<Item = String> + '_ {
        self.skipped.iter().map(|part| format!("the heap walk left out {part}"))
    }
}

/// One arena as the walk found it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalkedArena {
    /// Where its state (`struct malloc_state`) is in the program.
    pub state: u64,
    /// The main arena, whose memory is the brk heap (and, when brk could not
    /// grow, mappings it took instead).
    pub main: bool,
    /// Its heaps, `[start, end)`.
    pub heaps: Vec<(u64, u64)>,
    /// Threads whose current arena it is, when known.
    pub threads: Vec<u32>,
    /// Its top chunk: address and size (0 for an arena never used).
    pub top: u64,
    pub top_size: u64,
    /// Memory it holds from the system, and the most it ever held.
    pub system_mem: u64,
    pub max_system_mem: u64,
    /// Whether its memory is one region: the main arena's is not once brk
    /// could not grow and it took mappings instead.
    pub contiguous: bool,
    /// Its bins that hold chunks: the unsorted bin (1), the small bins (2 to
    /// 63) and the large bins (64 to 126), followed along their lists.
    pub bins: Vec<BinTally>,
    /// Its fast bins that hold chunks (glibc before 2.43), from 0.
    pub fast: Vec<BinTally>,
    /// What `malloc_trim(0)` would give back of it: page ranges, in address
    /// order, and their bytes in RAM at the walk.
    pub trim: Vec<TrimRange>,
    /// Whether the residency of `trim` was read.
    pub trim_known: bool,
}

impl WalkedArena {
    pub fn new(state: u64, main: bool) -> WalkedArena {
        WalkedArena {
            state,
            main,
            heaps: Vec::new(),
            threads: Vec::new(),
            top: 0,
            top_size: 0,
            system_mem: 0,
            max_system_mem: 0,
            contiguous: true,
            bins: Vec::new(),
            fast: Vec::new(),
            trim: Vec::new(),
            trim_known: false,
        }
    }

    /// Bytes in RAM that `malloc_trim(0)` would give back.
    pub fn trim_resident(&self) -> u64 {
        self.trim.iter().map(|r| r.resident).sum()
    }

    /// Chunks and bytes in its bins, fast bins included.
    pub fn binned(&self) -> (u64, u64) {
        self.bins.iter().chain(&self.fast).fold((0, 0), |(n, b), t| (n + t.count as u64, b + t.bytes))
    }
}

/// One of glibc's free lists as a walk found it: a bin of an arena, a fast
/// bin, or a bin of a thread's cache.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinTally {
    /// Which bin: for an arena's bins glibc's own number (see
    /// [`bin_index`]); for fast bins and caches, from 0, the bin of the
    /// smallest chunks first.
    pub index: u16,
    pub count: u32,
    pub bytes: u64,
    /// The smallest and the largest chunk in it.
    pub min: u64,
    pub max: u64,
}

impl BinTally {
    pub fn new(index: u16) -> BinTally {
        BinTally { index, min: u64::MAX, ..BinTally::default() }
    }

    pub fn add(&mut self, size: u64) {
        self.count += 1;
        self.bytes += size;
        self.min = self.min.min(size);
        self.max = self.max.max(size);
    }
}

/// A thread's cache (glibc's tcache) as a walk found it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalkedCache {
    /// Its thread, 0 when the walk could not tell.
    pub tid: u32,
    /// Where its structure is.
    pub addr: u64,
    /// Its bins that hold chunks, from 0: chunks of 32 bytes first.
    pub bins: Vec<BinTally>,
}

/// A range `malloc_trim(0)` would give back to the system, and its bytes
/// in RAM at the walk.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrimRange {
    pub start: u64,
    pub end: u64,
    pub resident: u64,
}

/// The bin of an arena that glibc puts a free chunk of `size` bytes in
/// (`bin_index` on 64-bit systems): small bins 2 to 63 hold one size each,
/// 16 bytes apart, up to 1008; large bins 64 to 126 hold ranges that widen
/// by powers of eight. Bin 1, the unsorted bin, holds any size.
pub fn bin_index(size: u64) -> u16 {
    if size < 1024 {
        return (size >> 4) as u16;
    }
    (if size >> 6 <= 48 {
        48 + (size >> 6)
    } else if size >> 9 <= 20 {
        91 + (size >> 9)
    } else if size >> 12 <= 10 {
        110 + (size >> 12)
    } else if size >> 15 <= 4 {
        119 + (size >> 15)
    } else if size >> 18 <= 2 {
        124 + (size >> 18)
    } else {
        126
    }) as u16
}

/// The chunk sizes an arena's bin `index` holds, `[low, high)`: the
/// inverse of [`bin_index`] (`u64::MAX` for no limit).
pub fn bin_sizes(index: u16) -> (u64, u64) {
    let i = u64::from(index);
    match index {
        0 | 1 => (0, u64::MAX),
        2..=63 => (i << 4, (i + 1) << 4),
        64..=96 => ((i - 48) << 6, (i - 47) << 6),
        97..=111 => (((i - 91) << 9).max(3136), (i - 90) << 9),
        112..=119 => (((i - 110) << 12).max(10752), (i - 109) << 12),
        120 => (40960, 65536),
        121..=123 => ((i - 119) << 15, (i - 118) << 15),
        124 | 125 => (((i - 124) << 18).max(163840), (i - 123) << 18),
        _ => (524288, u64::MAX),
    }
}

/// glibc's malloc parameters and statistics, as its variable `mp_` holds
/// them at a walk (`struct malloc_par`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MallocParams {
    /// Where `mp_` is in the program.
    pub addr: u64,
    /// Requests of this size and more get a mapping of their own.
    pub mmap_threshold: u64,
    /// Whether glibc still moves the threshold: when a block mapped on its
    /// own is freed, the threshold rises to its size (up to 32 MiB), and
    /// the trim threshold to twice that. A program that sets either with
    /// `mallopt` or a tunable stops it.
    pub dynamic_threshold: bool,
    /// When free leaves more than this at the top of the main arena, the
    /// top is given back to the system; a thread arena's top only shrinks
    /// when it is at least this large.
    pub trim_threshold: u64,
    /// Extra memory asked of the system whenever an arena grows.
    pub top_pad: u64,
    /// Blocks mapped on their own now, at most so far, and the limit.
    pub mapped: u32,
    pub mapped_peak: u32,
    pub mapped_limit: u32,
    /// Their bytes now and at most so far.
    pub mapped_bytes: u64,
    pub mapped_bytes_peak: u64,
    /// How many arenas glibc makes before it checks the limit, and the
    /// limit (0: eight per processor core).
    pub arena_test: u64,
    pub arena_max: u64,
    /// Where the main arena's memory starts: the first address brk gave it
    /// (or, when brk never could, the first mapping it took instead).
    pub sbrk_base: u64,
    /// The per-thread caches: how many sizes they keep, the largest
    /// request they keep, and how many chunks of each size.
    pub tcache_bins: u64,
    pub tcache_max_bytes: u64,
    pub tcache_count: u64,
    /// The size transparent huge pages have when glibc is asked to use
    /// them (0: it is not).
    pub thp_pagesize: u64,
}

/// What a walk read of glibc's records, without its chunks: what the
/// Malloc tab shows, with what `malloc_trim(0)` would give back. The model
/// keeps the latest walk's.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MallocReport {
    /// When the walk stopped the program's threads.
    pub ts_ns: u64,
    pub glibc: String,
    pub params: Option<MallocParams>,
    pub arenas: Vec<WalkedArena>,
    pub caches: Vec<WalkedCache>,
    /// Blocks mapped on their own the walk found, and their bytes.
    pub mapped: u64,
    pub mapped_bytes: u64,
    pub stopped_ns: u64,
    pub skipped: Vec<String>,
}

impl MallocReport {
    pub fn of(walk: &HeapWalk, ts_ns: u64) -> MallocReport {
        let mapped = walk.chunks.iter().filter(|c| c.state == ChunkState::Mapped);
        MallocReport {
            ts_ns,
            glibc: walk.glibc.clone(),
            params: walk.params,
            arenas: walk.arenas.clone(),
            caches: walk.caches.clone(),
            mapped: mapped.clone().count() as u64,
            mapped_bytes: mapped.fold(0, |sum, c| sum.saturating_add(c.size)),
            stopped_ns: walk.stopped_ns,
            skipped: walk.skipped.clone(),
        }
    }

    /// The bytes in RAM that `malloc_trim(0)` would give back in
    /// `[start, end)`, from the ranges of every arena.
    pub fn trim_resident_in(&self, start: u64, end: u64) -> u64 {
        self.arenas.iter().flat_map(|a| &a.trim).filter(|r| r.start >= start && r.end <= end).map(|r| r.resident).sum()
    }

    /// Whether the residency of every range was read.
    pub fn trim_known(&self) -> bool {
        self.arenas.iter().all(|a| a.trim_known || a.trim.is_empty())
    }
}

/// A short account of a walk, kept by the model for display.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalkSummary {
    pub ts_ns: u64,
    pub chunks: u64,
    pub in_use: u64,
    /// Blocks of the program the walk found that tracing had not seen:
    /// allocated before tracing started. (glibc's per-thread caches, which
    /// glibc allocates for itself without going through malloc, are not
    /// counted.)
    pub found: u64,
    /// Blocks the model held that the walk found free: their free was not
    /// seen (or was still in progress).
    pub stale: u64,
    pub free_bytes: u64,
    pub tcache_chunks: u64,
    pub stopped_ns: u64,
    pub retries: u32,
    pub skipped: u32,
    /// Blocks the walk found in use, in memory tracing did not know whole,
    /// that it could not check against the frees newer than it applied
    /// before it: the heap no longer remembered them all. They are not added,
    /// and their memory is left unknown.
    pub unguarded: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bin_sizes_invert_bin_index() {
        for index in 2..=126u16 {
            let (low, high) = bin_sizes(index);
            assert_eq!(bin_index(low), index, "the smallest chunk of bin {index}");
            if high != u64::MAX {
                assert_eq!(bin_index(high - 16), index, "the largest chunk of bin {index}");
                assert_eq!(bin_index(high), index + 1, "the chunk after bin {index}");
            }
        }
        assert_eq!(bin_index(32), 2);
        assert_eq!(bin_index(1008), 63);
        assert_eq!(bin_index(1024), 64);
        assert_eq!(bin_index(4096), 99, "the first bin malloc_trim looks at");
        assert_eq!(bin_index(1 << 30), 126);
    }
}
