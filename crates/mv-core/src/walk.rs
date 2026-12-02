//! What a walk of glibc's heap found ("the attach blind spot"): every chunk of
//! every arena at one moment, and what state each was in.
//!
//! Tracing sees only what is allocated and freed after it starts. A walk
//! reads the allocator's own records instead, so it also knows the blocks
//! allocated before, and which memory the allocator holds free and where:
//! in a bin of its arena, in the per-thread cache of some thread (glibc's
//! tcache, which keeps recently freed chunks for the thread that freed
//! them), or at the end of an arena (the top chunk, from which new chunks
//! are cut). The walker lives in `mv-proc`; the model applies its result
//! (`Heap::apply_walk`).

use serde::{Deserialize, Serialize};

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
            ChunkState::Mapped => "in use, mapped on its own".into(),
            ChunkState::Binned => "free, in a bin of its arena".into(),
            ChunkState::Tcache { tid: 0 } => "free, in a thread's cache (tcache)".into(),
            ChunkState::Tcache { tid } => format!("free, in the cache (tcache) of thread {tid}"),
            ChunkState::Top => "free, the top of its arena".into(),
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
    /// What was found but not walked, and why: shown to the user.
    pub skipped: Vec<String>,
    /// How long the program's threads were stopped.
    pub stopped_ns: u64,
    /// How many times the walk had to start again because a thread was
    /// stopped while it held an arena's lock.
    pub retries: u32,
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
}
