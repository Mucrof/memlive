//! The glibc heap walker ("the attach blind spot"): reads glibc's own records
//! of the heap from the program's memory, while its threads are stopped, and
//! reports every chunk and its state.
//!
//! What this reads is glibc's malloc, in the layouts of the versions in
//! [`layout_for`]. 2.43's was checked against its source and a running
//! program; the older ones against the debug information of the C library of
//! Ubuntu 20.04, 22.04 and 24.04, Debian 13 and Fedora 43, and their programs.
//!
//! # Arenas, heaps and chunks
//!
//! Memory comes in arenas:
//!
//! - the main arena, whose state is a variable of the C library and whose
//!   memory is the brk heap (`[heap]`);
//! - arenas for other threads, each made of heaps of 64 MiB of reserved
//!   address space (aligned to 64 MiB) that start with a `heap_info`
//!   record. The first heap of an arena holds the arena's state right after
//!   that record.
//!
//! The arenas' states are linked in a ring through their `next` field.
//!
//! Each heap is a sequence of chunks. A chunk starts with a header that
//! holds its size and, in its lowest bit, whether the chunk before it is in
//! use. The last chunk of an arena is its top chunk: free memory that new
//! chunks are cut from.
//!
//! # Free chunks
//!
//! Free chunks are in one of three places:
//!
//! - the arena's bins: the next chunk's in-use bit is cleared;
//! - a thread's cache (tcache): the chunk still looks in use. glibc marks it
//!   by writing a process-wide random value (the tcache key) into its second
//!   word, which is how the walker tells it. Each thread's cache structure
//!   lists these chunks in chains whose links are masked ("safe-linking",
//!   from glibc 2.32: each link is XORed with its own address shifted right
//!   by 12 bits);
//! - before glibc 2.43, the arena's fast bins: lists of small free chunks
//!   that still look in use, read from the arena's state.
//!
//! # Finding the records
//!
//! The main arena's state is not an exported symbol. With other arenas, the
//! ring leads to it. Without, it is found by its shape: an empty bin is a
//! pair of pointers to just before itself, and most bins of a program's
//! arena are empty.
//!
//! Each thread's cache structure, and the arena each thread uses, are found
//! through the threads' thread-local storage. glibc keeps a pointer to each
//! in a thread-local variable, at the same offset from every thread's thread
//! pointer. The walker finds that offset by looking there for words that
//! point at a block of a structure's size and at a known arena's state. A
//! block shaped like a cache structure that no thread names is not taken for
//! one.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use mlv_core::memory::MemoryReader;
use mlv_core::pages::PageFlags;
use mlv_core::vma::Vma;
pub use mlv_core::walk::{ATTACH_BUDGET, WALK_BUDGET};
use mlv_core::walk::{
    BinTally, Chunk, ChunkState, DOES_NOT_FIT, HeapWalk, MallocParams, TrimRange, WalkBound, WalkedArena, WalkedCache,
};
use mlv_core::{Body, Event, Message, Source};

use crate::stop::{Stopped, StoppedThread, TooLong};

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
/// Set in the size field of the chunks of every arena but the main one.
const NON_MAIN_ARENA: u64 = 4;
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
    /// The versions of glibc with this layout, as said to users.
    pub versions: &'static str,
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
    /// `struct malloc_par`, the variable `mp_`: its size, and where its four
    /// `int`s start (`n_mmaps`, `n_mmaps_max`, `max_n_mmaps`,
    /// `no_dyn_threshold`). The fields after them follow 8-aligned:
    /// `mmapped_mem`, `max_mmapped_mem`, `sbrk_base`, then the caches'
    /// settings. Before them, glibc 2.35 added the sizes of huge pages
    /// (`thp_pagesize` 20 bytes before the ints) and 2.43 the mode of
    /// transparent huge pages.
    par_size: usize,
    par_ints: usize,
}

/// glibc 2.43: no fast bins, 76 cache bins (64 of one size each, 12 for
/// larger chunks up to 4 MiB).
const GLIBC_2_43: Layout = Layout {
    versions: "2.43",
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
    par_size: 144,
    par_ints: 68,
};

/// glibc 2.35 to 2.41: ten fast bins before the top chunk, 64 cache bins,
/// a random key (checked on 2.35, 2.39 and 2.41).
const GLIBC_2_35: Layout = Layout {
    versions: "2.35 to 2.41",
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
    par_size: 136,
    par_ints: 60,
};

/// glibc 2.42: the older arena, with its fast bins, and 2.43's cache of 76
/// bins (checked on Fedora 43).
const GLIBC_2_42: Layout = Layout {
    versions: "2.42",
    tcache_bins: GLIBC_2_43.tcache_bins,
    tcache_entries: GLIBC_2_43.tcache_entries,
    tcache_struct_bytes: GLIBC_2_43.tcache_struct_bytes,
    tcache_struct_chunk: GLIBC_2_43.tcache_struct_chunk,
    ..GLIBC_2_35
};

/// glibc 2.30 to 2.34: a `heap_info` without the page size, `mp_` without
/// the huge page fields (checked on 2.31). Safe-linking came with 2.32 and
/// the random key with 2.34; the values here are 2.34's.
const GLIBC_2_30: Layout = Layout {
    versions: "2.30 to 2.34",
    heap_info: 0x20,
    heap_pagesize: false,
    par_size: 112,
    par_ints: 40,
    ..GLIBC_2_35
};

/// The layouts a program linked statically may have, newest first: such a
/// program does not say which glibc it carries.
const STATIC_LAYOUTS: [Layout; 4] = [GLIBC_2_43, GLIBC_2_42, GLIBC_2_35, GLIBC_2_30];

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
        42 => Some(GLIBC_2_42),
        35..=41 => Some(GLIBC_2_35),
        30..=34 => Some(Layout { safe_linking: minor >= 32, key_is_struct: minor < 34, ..GLIBC_2_30 }),
        _ => None,
    }
}

/// The versions of glibc whose layout the walker knows, as said to users.
pub const GLIBC: &str = "2.30 to 2.43";

/// glibc's malloc in a program: the file whose data holds its state, and
/// the layouts it may have.
#[derive(Clone, Debug)]
pub struct Glibc {
    /// The file whose writable data holds malloc's state, as the program's
    /// memory map names it: the C library, or the program itself when it
    /// is linked statically.
    pub file: String,
    /// The version the C library says it is. A program linked statically
    /// does not carry glibc's version: each layout the walker knows is
    /// tried, and the one its records fit is taken.
    pub version: Option<String>,
    layouts: Vec<Layout>,
}

impl Glibc {
    /// A C library of a known layout (tests and tools).
    pub fn with_layout(file: &str, layout: Layout) -> Glibc {
        Glibc { file: file.to_string(), version: None, layouts: vec![layout] }
    }

    /// A program linked statically with glibc, whose layout is not known.
    pub fn statically_linked(file: &str) -> Glibc {
        Glibc { file: file.to_string(), version: None, layouts: STATIC_LAYOUTS.to_vec() }
    }

    fn is_static(&self) -> bool {
        self.layouts.len() > 1
    }
}

/// Why a walk could not be done now, but may succeed if tried again.
#[derive(Debug)]
pub enum Busy {
    /// A thread was stopped while holding the lock of the arena whose state
    /// is at this address, so the arena may be half changed.
    Arena(u64),
}

/// Walks the heap of process `pid` within `bound`: stops its threads, reads,
/// resumes them. While a stopped thread holds an arena's lock, the threads are
/// resumed for a moment and stopped again, up to [`RETRIES`] times, each try
/// counted against the bound; after that, the arenas still locked are left out.
/// Returns the time the threads were stopped at (CLOCK_MONOTONIC) and what was
/// found.
pub fn walk_process(pid: u32, bound: WalkBound, clock: fn() -> u64) -> Result<(u64, HeapWalk)> {
    let crate::target::MapsRead::Live(maps) = crate::target::read_maps(pid)? else {
        bail!("the process has exited");
    };
    let glibc = check_glibc(pid, &maps)?;
    walk_process_within(pid, &glibc, RETRIES, clock, bound.budget())
}

/// [`walk_process`] for a program whose malloc is known already, within
/// `budget`: how long the walk may keep the program's threads still in
/// all, every try included, each from its first thread asked to stop to its
/// last let go; `None` for as long as the walk takes. A heap the walk cannot
/// finish in time is left out and named; when stopping the threads and letting
/// them go would take longer than what is left, or leave no time to walk,
/// nothing is walked, which the walk says. A try that finds an arena's lock
/// held lets the threads go and stops them again 2 ms later, up to `retries`
/// times, and within a budget only while such tries take half of it at most:
/// the try after them walks the arenas not locked and names the others, in the
/// rest (a test lowers the budget to reach its end on a heap it can afford to
/// build).
pub fn walk_process_within(
    pid: u32,
    glibc: &Glibc,
    retries: u32,
    clock: fn() -> u64,
    budget: Option<Duration>,
) -> Result<(u64, HeapWalk)> {
    // How long the program stood still in the tries so far.
    let mut spent = Duration::ZERO;
    let mut tried = 0;
    loop {
        let left = budget.map(|b| b.saturating_sub(spent));
        // The threads must be let go within what is left too: a stop that
        // would take longer gives up, and then nothing is walked, which the
        // walk says.
        let stopped = match Stopped::all(pid, left.unwrap_or(STOP_TIMEOUT)) {
            Ok(stopped) => stopped,
            Err(e) => match e.downcast::<TooLong>() {
                Ok(too_long) if budget.is_some() => {
                    let walk = HeapWalk {
                        skipped: vec![format!(
                            "the heap: {DOES_NOT_FIT} {}: stopping the program's {} threads and letting them go \
                             would take longer",
                            stop_limit(budget),
                            too_long.threads
                        )],
                        stopped_ns: (spent + too_long.stood).as_nanos() as u64,
                        retries: tried,
                        ..HeapWalk::default()
                    };
                    return Ok((clock(), walk));
                }
                Ok(too_long) => return Err(too_long.into()),
                Err(e) => return Err(e),
            },
        };
        let ts = clock();
        // The walk ends where what is left of the budget does, less what
        // letting the threads go is counted to take: from the first thread
        // stopped to the last let go, the program stands still within it.
        let deadline = match left {
            Some(left) => stopped.since() + left.saturating_sub(stopped.let_go_time()),
            None => Instant::now() + UNBOUNDED,
        };
        // Stopping many threads can leave no time to walk.
        if deadline <= Instant::now() {
            let (threads, took, let_go) = (stopped.threads().len(), stopped.elapsed(), stopped.let_go_time());
            let walk = HeapWalk {
                skipped: vec![format!(
                    "the heap: {DOES_NOT_FIT} {}: stopping the program's {threads} threads took {} ms, and letting \
                     them go is counted to take {} ms",
                    stop_limit(budget),
                    took.as_millis(),
                    let_go.as_millis()
                )],
                stopped_ns: (spent + stopped.resume()).as_nanos() as u64,
                retries: tried,
                ..HeapWalk::default()
            };
            return Ok((ts, walk));
        }
        let crate::target::MapsRead::Live(maps) = crate::target::read_maps(pid)? else {
            bail!("the process has exited");
        };
        let mem = crate::ProcessMemory::new(pid);
        // Whether a locked arena is a reason to try again: the tries that
        // find one may take half the budget, this one and the next counted
        // as long as this one is so far, letting the threads go included.
        let may_wait = || {
            tried < retries && budget.is_none_or(|b| spent + (stopped.elapsed() + stopped.let_go_time()) * 2 <= b / 2)
        };
        let mut result = walk_unfinished(&mem, &maps, stopped.threads(), glibc, &may_wait, deadline, budget);
        if let Ok(Ok(unfinished)) = &mut result {
            measure_trim(pid, &mut unfinished.walk, deadline);
        }
        spent += stopped.resume();
        match result {
            // What could not be read of a program that was killed meanwhile
            // is no part of its heap left out: the walk failed.
            Ok(Ok(unfinished)) if !unfinished.walk.complete() && crate::target::is_ending(pid) => {
                bail!("the program ended during the walk")
            }
            Ok(Ok(unfinished)) => {
                // Once the threads go on: it reads nothing of the program.
                let mut walk = unfinished.finish();
                walk.stopped_ns = spent.as_nanos() as u64;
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

/// How long the threads of a walk without a time limit may take to stop
/// and, after the walk, to be let go.
const STOP_TIMEOUT: Duration = Duration::from_secs(2);

/// How far the deadline of a walk without a time limit is, which no walk
/// reaches: at about 0.15 µs a chunk, an hour is 24 billion chunks. Its
/// steps still bound it (see [`SEARCH_STEPS`]).
const UNBOUNDED: Duration = Duration::from_secs(3600);

/// How often a walk starts again while a stopped thread holds an arena's
/// lock, 2 ms apart, before the locked arenas are left out (within a
/// budget, fewer: see [`walk_process_within`]).
const RETRIES: u32 = 50;

/// Reads which pages of the ranges `malloc_trim(0)` would give back are in
/// RAM, while the threads are still stopped, so that the figure is of the same
/// moment as the records. Pages of the kernel's shared zero page cost no RAM
/// and are not counted. Past the walk's `deadline`, what is left stays unknown.
fn measure_trim(pid: u32, walk: &mut HeapWalk, deadline: Instant) {
    let Ok(mut scanner) = crate::pagemap::PageScanner::open(pid) else { return };
    let mut runs = Vec::new();
    for arena in &mut walk.arenas {
        // Past the deadline nothing more is read, and an arena whose heaps
        // were not all classified has no ranges worked out: either way, what
        // malloc_trim would give back of it is not known.
        let mut in_time = Instant::now() < deadline;
        let mut known = in_time;
        for r in &mut arena.trim {
            in_time = in_time && Instant::now() < deadline;
            if !in_time {
                known = false;
                break;
            }
            runs.clear();
            match scanner.scan(r.start, r.end, 0, &mut runs) {
                Ok(_) => {
                    r.resident = runs
                        .iter()
                        .filter(|p| p.flags.has(PageFlags::PRESENT) && !p.flags.has(PageFlags::ZERO))
                        .map(|p| p.end.min(r.end).saturating_sub(p.start.max(r.start)))
                        .sum();
                }
                Err(_) => known = false,
            }
        }
        arena.trim_known = known;
    }
}

/// Walks the heap of a process in a thread of its own: once at the start
/// if asked to, and whenever a request comes through
/// [`HeapWalker::requester`], within the bound it asks for. Each result goes
/// into `out` as a [`Body::HeapWalk`] event stamped with the moment the threads
/// were stopped; a failure, with its reason, as a warning.
pub struct HeapWalker {
    requests: Option<SyncSender<WalkBound>>,
    /// Set when the walker is dropped: a walk still asked for then is not
    /// made.
    quitting: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl HeapWalker {
    /// Starts the walker of `pid`'s heap. With `at_start` it walks at once,
    /// within [`ATTACH_BUDGET`]: attaching, the blocks from before tracing
    /// are found so.
    pub fn spawn(pid: u32, at_start: bool, out: SyncSender<Message>, clock: fn() -> u64) -> HeapWalker {
        // One request waiting at most: asking again during a walk asks for
        // one more, not for many.
        let (tx, rx) = sync_channel::<WalkBound>(1);
        if at_start {
            let _ = tx.try_send(WalkBound::Attach);
        }
        let quitting = Arc::new(AtomicBool::new(false));
        let quit = quitting.clone();
        let thread = std::thread::Builder::new()
            .name("mlv-heapwalk".into())
            .spawn(move || {
                // A walk that panics ends the walker, said as its fault; the
                // heap is still traced, so no layer stops.
                mlv_core::fault::guard_sending(
                    mlv_core::Collector::Walker,
                    mlv_core::Layers::NONE,
                    clock,
                    &out,
                    || {
                        while let Ok(bound) = rx.recv() {
                            // Asked for before the session ended: no one is
                            // left to see it, and the session would wait for it
                            // (a walk of the whole heap takes seconds).
                            if quit.load(Ordering::Acquire) {
                                return;
                            }
                            let message = match walk_process(pid, bound, clock) {
                                Ok((ts, walk)) => Message::Events(vec![Event::new(
                                    ts,
                                    Source::Walker,
                                    Body::HeapWalk(Arc::new(walk)),
                                )]),
                                Err(e) => Message::warning(
                                    clock(),
                                    mlv_core::Collector::Walker,
                                    format!("the heap could not be walked: {e:#}"),
                                ),
                            };
                            if out.send(message).is_err() {
                                return;
                            }
                        }
                    },
                );
            })
            .expect("spawning the heap walker thread");
        HeapWalker { requests: Some(tx), quitting, thread: Some(thread) }
    }

    /// Sending a bound on this asks for a walk within it.
    pub fn requester(&self) -> SyncSender<WalkBound> {
        self.requests.clone().expect("present until dropped")
    }
}

impl Drop for HeapWalker {
    /// Waits for a walk under way; a walk still asked for is dropped, and
    /// the thread ends once every requester is gone.
    fn drop(&mut self) {
        self.quitting.store(true, Ordering::Release);
        self.requests.take();
        if let Some(t) = self.thread.take() {
            mlv_core::fault::join(t);
        }
    }
}

/// Chunk steps a walk may take beyond two passes over the memory chunks
/// can be in, at [`MINSIZE`] bytes a chunk: searches (a static program's
/// first chunk, the parts of a main arena that is not contiguous) walk
/// from several places, and this bounds them as [`WALK_BUDGET`] does, but
/// the same on every machine.
const SEARCH_STEPS: u64 = 1 << 18;

/// Steps between two readings of the clock: a step costs far less than a
/// reading.
const STEPS_PER_CLOCK: u32 = 4096;

/// The share of a walk's time, in percent, that its steps along chunks may
/// take: classifying the chunks they found takes the rest. That took about 0.6
/// times as long as the steps for 4 million chunks, so half leaves it room.
const STEPS_SHARE: u32 = 50;

/// What the walks of one walk of the heap may spend while the program's
/// threads stand still: chunk steps, and time. The steps along chunks end by
/// [`STEPS_SHARE`] of the time; classifying the chunks they found ends by the
/// deadline.
struct Budget {
    /// When the steps along chunks must end.
    steps_until: Instant,
    /// When the walk must end, its chunks classified.
    deadline: Instant,
    steps_left: u64,
    /// Steps, or units of classifying, until the clock is read again.
    until_clock: u32,
    /// Where a walk was when the budget ran out, once it has, and what ran
    /// out.
    spent_at: Option<(u64, Spent)>,
    /// Whether the deadline passed while the chunks were classified.
    late: bool,
    /// How long the walk may keep the program stopped, for its messages
    /// (`None` where only the deadline is known).
    limit: Option<Duration>,
}

/// What ran out of a walk's budget.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Spent {
    /// Its time: what is left does not fit in it.
    Time,
    /// Its steps, which only searches through memory that looks like
    /// chunks, or damaged records, use up (see [`SEARCH_STEPS`]).
    Steps,
}

impl Budget {
    /// A budget until `deadline`, for at most `steps` chunk steps.
    fn new(deadline: Instant, steps: u64) -> Budget {
        let now = Instant::now();
        let steps_until = now + deadline.saturating_duration_since(now) * STEPS_SHARE / 100;
        Budget { steps_until, deadline, steps_left: steps, until_clock: 0, spent_at: None, late: false, limit: None }
    }

    /// The time the walk may keep the program stopped, as its messages say
    /// it: "the 100 ms the walk may stop the program for".
    fn time(&self) -> String {
        stop_limit(self.limit)
    }

    /// Why a part is left out once the budget has run out, after its name:
    /// it does not fit in the walk's time ([`DOES_NOT_FIT`]), or the walk's
    /// steps had run out.
    fn left_out(&self) -> String {
        match self.spent_at {
            Some((_, Spent::Steps)) => "not walked: the walk's steps had run out".into(),
            _ => format!("{DOES_NOT_FIT} {}: the time had run out", self.time()),
        }
    }

    /// What ran out: "the 100 ms the walk may stop the program for", or its
    /// steps.
    fn what_ran_out(&self) -> String {
        match self.spent_at {
            Some((_, Spent::Steps)) => "the walk's steps".into(),
            _ => self.time(),
        }
    }

    /// Whether the deadline has passed, then or before, the clock read now:
    /// for work whose units each cost a system call (a read of the
    /// program's memory), far more than a reading of the clock.
    fn late_now(&mut self) -> bool {
        self.late = self.late || Instant::now() >= self.deadline;
        self.late
    }

    /// Counts a unit of the work that classifies the chunks walked (a chunk
    /// indexed by address, a link of a list followed, a chunk classified):
    /// whether the deadline has passed, then or before. The clock is read
    /// every [`STEPS_PER_CLOCK`] units.
    fn late(&mut self) -> bool {
        if !self.late {
            match self.until_clock.checked_sub(1) {
                Some(n) => self.until_clock = n,
                None => {
                    self.until_clock = STEPS_PER_CLOCK - 1;
                    self.late = Instant::now() >= self.deadline;
                }
            }
        }
        self.late
    }
}

/// How long a walk may keep the program stopped, as its messages say it:
/// "the 100 ms the walk may stop the program for".
fn stop_limit(limit: Option<Duration>) -> String {
    match limit {
        Some(d) if d < Duration::from_secs(1) => format!("the {} ms the walk may stop the program for", d.as_millis()),
        Some(d) => format!("the {} s the walk may stop the program for", d.as_secs_f64()),
        None => "the time the walk may stop the program for".into(),
    }
}

/// Reads memory through a window, so that walking chunk headers one after
/// the other costs one system call per window, not per chunk. It also
/// keeps the walk's [`Budget`].
struct Window<'a> {
    mem: &'a dyn MemoryReader,
    base: u64,
    buf: Vec<u8>,
    budget: Budget,
}

impl<'a> Window<'a> {
    fn new(mem: &'a dyn MemoryReader, budget: Budget) -> Window<'a> {
        Window { mem, base: 0, buf: Vec::new(), budget }
    }

    fn u64(&mut self, addr: u64) -> Option<u64> {
        // A word that would end past the top of the address space is no
        // word: the program's records can hold any address.
        let end = addr.checked_add(8)?;
        if addr < self.base || end > self.base.saturating_add(self.buf.len() as u64) {
            self.base = addr & !(WINDOW - 1);
            self.buf.resize(WINDOW as usize, 0);
            let n = self.mem.read(self.base, &mut self.buf).unwrap_or(0);
            self.buf.truncate(n);
            if end > self.base + n as u64 {
                // The window ends at a mapping boundary; read what is
                // asked for alone.
                let mut b = [0u8; 8];
                return (self.mem.read(addr, &mut b) == Ok(8)).then(|| u64::from_le_bytes(b));
            }
        }
        let at = (addr - self.base) as usize;
        Some(u64::from_le_bytes(self.buf[at..at + 8].try_into().expect("8 bytes")))
    }

    /// The word at `addr`, from the window when it holds it, else read on
    /// its own: for words far apart, where moving the window would read
    /// 64 KiB for each.
    fn word(&self, addr: u64) -> Option<u64> {
        let end = addr.checked_add(8)?;
        if addr >= self.base && end <= self.base.saturating_add(self.buf.len() as u64) {
            let at = (addr - self.base) as usize;
            return Some(u64::from_le_bytes(self.buf[at..at + 8].try_into().expect("8 bytes")));
        }
        let mut b = [0u8; 8];
        (self.mem.read(addr, &mut b) == Ok(8)).then(|| u64::from_le_bytes(b))
    }

    /// Counts one step of a walk along chunks, at `p`: an error once the
    /// walk's budget has run out, here or before. The clock is read at the
    /// first step and every [`STEPS_PER_CLOCK`] steps after it; the steps
    /// end at the budget's share for them, `steps_until`.
    fn step(&mut self, p: u64) -> Result<(), String> {
        let b = &mut self.budget;
        if b.spent_at.is_none() {
            b.steps_left = b.steps_left.saturating_sub(1);
            let late = match b.until_clock.checked_sub(1) {
                Some(n) => {
                    b.until_clock = n;
                    false
                }
                None => {
                    b.until_clock = STEPS_PER_CLOCK - 1;
                    Instant::now() >= b.steps_until
                }
            };
            if late {
                b.spent_at = Some((p, Spent::Time));
            } else if b.steps_left == 0 {
                b.spent_at = Some((p, Spent::Steps));
            }
        }
        match b.spent_at {
            None => Ok(()),
            Some((at, Spent::Time)) if at == p => {
                Err(format!("{DOES_NOT_FIT} {}: the time ran out at {p:#x}", b.time()))
            }
            Some((at, Spent::Steps)) if at == p => Err(format!(
                "damaged at {p:#x}, or searched too long: the walk's steps ran out there (twice as many as its memory \
                 holds chunks)"
            )),
            Some((at, _)) => Err(format!("{}, at {at:#x}", b.left_out())),
        }
    }

    /// Whether the walk's budget has run out.
    fn spent(&self) -> bool {
        self.budget.spent_at.is_some()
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
    /// Memory the arena holds from the system, and the most it held.
    system_mem: u64,
    max_system_mem: u64,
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
            system_mem: word(&b, l.state_next + 24),
            max_system_mem: word(&b, l.state_next + 32),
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

    /// Whether this arena never had memory: its top is still the place of
    /// its first bin (or not set yet, before malloc's first call).
    fn unused(&self) -> bool {
        self.top == self.bin_self(0) || self.top == 0
    }

    /// Whether its memory is one contiguous region: the main arena's is not
    /// once brk could not grow and it took mappings instead.
    fn contiguous(&self) -> bool {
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

/// A chunk as the walk over the headers sees it, before the caches are
/// known: 24 bytes, as many as the [`Chunk`] it becomes in the walk's
/// result, which takes its place in memory once the program's threads go
/// on (see [`Unfinished`]).
#[derive(Clone, Copy, Debug)]
struct Raw {
    addr: u64,
    /// Its size, flags in the low bits a size leaves clear ([`IN_USE`],
    /// [`TOP`]), and in the highest 16 bits a fingerprint of its block's
    /// second word, which in a cached chunk is the tcache key (see
    /// [`fingerprint`]).
    bits: u64,
    /// The first word of its block: in a free or cached chunk, the link to
    /// the next one (masked in a cached chunk).
    link: u64,
}

/// In [`Raw::bits`]: the chunk is in use as far as its arena knows (the
/// next chunk's lowest bit); chunks in a thread's cache or a fast bin
/// count as in use.
const IN_USE: u64 = 1;
/// In [`Raw::bits`]: the top chunk of its arena.
const TOP: u64 = 2;
/// In [`Raw::bits`]: the chunk is in a fast bin, free though it looks in
/// use.
const FAST: u64 = 4;
/// The bits of [`Raw::bits`] that hold the size, whose lowest three bits
/// are the flags of its header (see [`SIZE_BITS`]): below 2^48, which no
/// mapping that holds a heap reaches (see [`chunk_end`]).
const RAW_SIZE: u64 = (1 << 48) - 8;
/// Where the fingerprint starts in [`Raw::bits`].
const FINGERPRINT_AT: u32 = 48;

// The walk's result takes the place of the chunks read (see `Unfinished`).
const _: () = assert!(size_of::<Raw>() == size_of::<Chunk>() && align_of::<Raw>() == align_of::<Chunk>());

/// 16 bits of `word`, mixed from all of its: a chunk keeps them of its
/// block's second word instead of the word, 8 bytes less a chunk. A chunk
/// whose fingerprint is the key's has the word read again, which tells:
/// one chunk in 65 536 of the others has it too.
fn fingerprint(word: u64) -> u64 {
    word.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> FINGERPRINT_AT
}

impl Raw {
    /// The chunk at `addr` of `size` bytes, with `flags`, whose block
    /// starts with the words `link` and `second`.
    fn new(addr: u64, size: u64, flags: u64, link: u64, second: u64) -> Raw {
        Raw { addr, bits: size | flags | fingerprint(second) << FINGERPRINT_AT, link }
    }

    fn size(&self) -> u64 {
        self.bits & RAW_SIZE
    }

    /// Whether the chunk is in use as far as the arena knows.
    fn in_use(&self) -> bool {
        self.bits & IN_USE != 0
    }

    fn set_in_use(&mut self, in_use: bool) {
        self.bits = self.bits & !IN_USE | in_use as u64;
    }

    fn top(&self) -> bool {
        self.bits & TOP != 0
    }

    fn fast(&self) -> bool {
        self.bits & FAST != 0
    }

    /// The fingerprint of its block's second word.
    fn fingerprint(&self) -> u64 {
        self.bits >> FINGERPRINT_AT
    }
}

/// The end of the chunk at `p` whose size field is `field`, if its size is
/// one glibc could have made (at least [`MINSIZE`], a multiple of 16) and it
/// ends by `end`. The sum is checked: the program's records can hold any
/// value, and a size that wrapped around the address space would move the
/// walk back. So each step moves forward by [`MINSIZE`] at least. A size of
/// 2^48 or more is none either: [`Raw`] has no room for it.
fn chunk_end(p: u64, field: u64, end: u64) -> Option<u64> {
    let size = field & !SIZE_BITS;
    if size < MINSIZE || !size.is_multiple_of(16) || size > RAW_SIZE {
        return None;
    }
    p.checked_add(size).filter(|&next| next <= end)
}

/// Walks the chunks of `[start, end)` from `start`, adding them to `out`.
/// In the heap holding the arena's top chunk the walk must end exactly at
/// `top`; an older heap of a thread arena ends in a fencepost in its last
/// 32 bytes (a 16-byte chunk and a header of size 0). Returns where the
/// sequence broke, if it did, `out` then as it was. Each step moves
/// forward (see [`chunk_end`]), so at most (end − start) / MINSIZE chunks
/// are read, and the walk's budget is counted (see [`Window::step`]).
fn walk_chunks(w: &mut Window, out: &mut Vec<Raw>, start: u64, end: u64, top: Option<u64>) -> Result<(), String> {
    let first = out.len();
    let mut walk = || {
        let mut p = start;
        // Chunks of MINSIZE bytes, then the top chunk or a fencepost.
        for _ in 0..=end.saturating_sub(start) / MINSIZE + 1 {
            w.step(p)?;
            let Some(field) = p.checked_add(8).and_then(|h| w.u64(h)) else {
                return Err(format!("unreadable chunk header at {p:#x}"));
            };
            let size = field & !SIZE_BITS;
            if out.len() > first {
                out.last_mut().expect("a chunk of this walk").set_in_use(field & PREV_INUSE != 0);
            }
            if Some(p) == top {
                if p.checked_add(size) != Some(end) || size > RAW_SIZE {
                    return Err(format!(
                        "damaged at {p:#x}: the top chunk's size field {field:#x} does not end at {end:#x}"
                    ));
                }
                out.push(Raw::new(p, size, TOP, 0, 0));
                return Ok(());
            }
            if top.is_none()
                && (size == CHUNK_HDR && p.checked_add(2 * CHUNK_HDR) == Some(end)
                    || size == 0 && p.checked_add(CHUNK_HDR) == Some(end))
            {
                // The fencepost glibc leaves at the end of an older heap when
                // it moves on to a newer one: a 16-byte chunk and a header of
                // size 0 in the heap's last 32 bytes, or the latter alone in
                // its last 16 when there was no room for more. A header of
                // size 0 or 16 anywhere else is damage (zeros written over a
                // header, say): taken for the heap's end, it would leave what
                // follows it unwalked and unnamed, and the chunk before it
                // taken for free.
                return Ok(());
            }
            let Some(next) = chunk_end(p, field, end).filter(|_| field & IS_MMAPPED == 0) else {
                return Err(format!("damaged at {p:#x}: the chunk's size field {field:#x} is impossible"));
            };
            // Read now, while the window holds them: chains of cached chunks
            // jump across the heap, and following them through memory would
            // read a window per link.
            let link = w.u64(p + CHUNK_HDR).unwrap_or(0);
            let second = w.u64(p + CHUNK_HDR + 8).unwrap_or(0);
            out.push(Raw::new(p, size, IN_USE, link, second));
            p = next;
            if p >= end {
                return match top {
                    Some(t) => Err(format!("the chunks end at {p:#x} without reaching the top chunk at {t:#x}")),
                    None => Ok(()),
                };
            }
        }
        Err(format!("damaged at {p:#x}: more chunks than fit between {start:#x} and {end:#x}"))
    };
    let walked = walk();
    if walked.is_err() {
        out.truncate(first);
    }
    walked
}

/// Walks a segment of a main arena whose memory is not contiguous, from
/// `start`: chunks of the main arena (neither mapped on their own nor
/// marked as another arena's, the first with the bit that says the chunk
/// before it is in use) up to the top chunk at `top`, which must end by
/// `end`, or up to the two fenceposts glibc leaves where a segment ends
/// when the arena moves on to memory elsewhere (two headers of 16 bytes,
/// the second saying the first is in use). Returns the chunks and where the
/// segment ends.
fn walk_segment(w: &mut Window, start: u64, end: u64, top: u64) -> Result<(Vec<Raw>, u64), String> {
    let mut out: Vec<Raw> = Vec::new();
    let mut p = start;
    // As in `walk_chunks`: every step moves forward by MINSIZE at least.
    for _ in 0..=end.saturating_sub(start) / MINSIZE + 1 {
        w.step(p)?;
        let Some(field) = p.checked_add(8).and_then(|h| w.u64(h)) else {
            return Err(format!("unreadable chunk header at {p:#x}"));
        };
        let size = field & !SIZE_BITS;
        match out.last_mut() {
            Some(last) => last.set_in_use(field & PREV_INUSE != 0),
            None if field & PREV_INUSE == 0 => return Err(format!("no segment starts at {p:#x}")),
            None => {}
        }
        if field & (IS_MMAPPED | NON_MAIN_ARENA) != 0 {
            return Err(format!("chunk at {p:#x} is not the main arena's"));
        }
        if p == top {
            let Some(next) = chunk_end(p, field, end) else {
                return Err(format!(
                    "damaged at {p:#x}: the top chunk's size field {field:#x} does not fit before {end:#x}"
                ));
            };
            out.push(Raw::new(p, size, TOP, 0, 0));
            return Ok((out, next));
        }
        if size == CHUNK_HDR && !out.is_empty() && p.checked_add(2 * CHUNK_HDR).is_some_and(|e| e <= end) {
            return match w.u64(p + CHUNK_HDR + 8) {
                Some(next) if next == CHUNK_HDR | PREV_INUSE => Ok((out, p + 2 * CHUNK_HDR)),
                _ => Err(format!("a fencepost at {p:#x} without its pair")),
            };
        }
        let Some(next) = chunk_end(p, field, end) else {
            return Err(format!("damaged at {p:#x}: the chunk's size field {field:#x} is impossible"));
        };
        let link = w.u64(p + CHUNK_HDR).unwrap_or(0);
        let second = w.u64(p + CHUNK_HDR + 8).unwrap_or(0);
        out.push(Raw::new(p, size, IN_USE, link, second));
        p = next;
        if p >= end {
            return Err(format!("the chunks from {start:#x} run past {end:#x}"));
        }
    }
    Err(format!("damaged at {p:#x}: more chunks than fit between {start:#x} and {end:#x}"))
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

/// Whether a chunk of `size` bytes can hold a thread's cache structure:
/// one of the structure's own size, or 16 bytes more, when malloc gave a
/// free chunk whole because splitting it would have left less than the
/// smallest chunk (glibc 2.43 makes the main thread's cache only at its
/// first small request, which a bin may serve).
fn struct_sized(size: u64, l: &Layout) -> bool {
    size == l.tcache_struct_chunk || size == l.tcache_struct_chunk + CHUNK_HDR
}

/// The list heads of a thread's cache with their bins, and how often each
/// key was found in their chunks.
type Heads = (Vec<(usize, u64)>, HashMap<u64, u32>);

/// Key words read at most in a walk, from the chunks its caches list first
/// (see [`read_cache`]): one key marks every cached chunk (glibc 2.34 on),
/// or each cache's own, its structure's address (2.29 to 2.33), which a few
/// tell.
const KEY_READS: u32 = 256;

/// How many words of threads' storage that point outside the memory a
/// walk read it follows at most, reading the size field there, to tell
/// whether they can name a cache structure (see [`walk_arenas`]).
const TLS_POINTER_READS: u32 = 1024;

/// The cache structure whose block is at `block`, as a thread's storage
/// names it, wherever it lies, in a heap the walk read or not: a chunk of
/// a structure's size, in use where the walk read it (`chunks`, in the
/// memory read, `walked`); each of its list heads that lies in the memory
/// read starts a chunk of its bin's size that looks in use. A head
/// elsewhere is kept as it is: its chunks are not in the walk, but its key
/// word is read all the same. Returns the list heads with their bins, and
/// how often each key was found, read at [`KEY_READS`] heads at most across
/// the walk (`key_reads`); `None` when no chunk of a structure's size is
/// there, outside the memory read (the C library's own empty structure,
/// which a thread names while caches are turned off); and why, when a
/// structure there cannot be taken. Each head counts as a unit of the
/// walk's work.
fn read_cache(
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
        _ if in_walk => return Err(format!("no cache structure is at {block:#x}")),
        _ => {}
    }
    if !block.is_multiple_of(16) {
        return Err(format!("{block:#x} is no block's address"));
    }
    let b = read_bytes(w.mem, block - 8, 8 + l.tcache_struct_bytes)
        .ok_or_else(|| format!("its cache structure at {block:#x} could not be read"))?;
    if !in_walk && !struct_sized(word(&b, 0) & !SIZE_BITS, l) {
        return Ok(None);
    }
    let mut heads = Vec::new();
    let mut keys: HashMap<u64, u32> = HashMap::new();
    for i in 0..l.tcache_bins {
        let e = word(&b, 8 + l.tcache_entries + 8 * i);
        if e == 0 {
            continue;
        }
        if w.budget.late() {
            return Err("the time ran out while its cache structure was read".into());
        }
        match chunks.get(e.wrapping_sub(CHUNK_HDR)) {
            Some(c) if c.in_use() && tcache_bin(c.size(), l.tcache_bins) == Some(i) => {}
            _ if walked(e) => {
                return Err(format!(
                    "its cache structure at {block:#x} lists {e:#x}, which is no block of its list's size in use"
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
        heads.push((i, e));
    }
    Ok(Some((heads, keys)))
}

/// Whether the static thread-local blocks lie below the thread pointer, as
/// on x86-64 (the ELF standard's variant II), or above it, after a header
/// of 16 bytes, as on aarch64 (variant I).
const TLS_BELOW: bool = cfg!(not(target_arch = "aarch64"));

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
fn tls_offsets<const K: usize>(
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
fn tls_words<const K: usize>(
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
fn brk_heap(maps: &[Vma]) -> Option<std::ops::Range<u64>> {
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
fn anonymous_areas(maps: &[Vma]) -> Vec<(u64, u64)> {
    maps.iter()
        .filter(|v| {
            v.inode == 0
                && v.perms.write
                && !v.perms.shared
                && (v.name.is_none() || v.name.as_deref() == Some("[heap]"))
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
struct HeapRecords {
    records: Vec<(u64, [u64; 5])>,
    /// Where the search stopped when its time ran out, before it was done.
    cut: Option<u64>,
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
fn heap_records(mem: &dyn MemoryReader, maps: &[Vma], until: Instant) -> HeapRecords {
    let mut records = Vec::new();
    for v in maps.iter().filter(|v| v.inode == 0 && v.name.is_none() && v.perms.write) {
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

/// A program's arenas, found before their chunks are walked.
struct Arenas {
    /// The heaps of thread arenas: start -> (arena, previous heap, size).
    heaps: BTreeMap<u64, (u64, u64, u64)>,
    /// The arena states along their ring.
    states: Vec<State>,
    /// malloc's parameters (`mp_`), when found.
    par: Option<MallocParams>,
}

/// Finds a program's arenas with layout `l`: thread arenas by their heaps,
/// the ring of arena states from one of them or, without, from the main
/// arena found by its shape in `data` (the writable data of the file that
/// holds glibc's malloc), and malloc's parameters in `data`. An arena whose
/// lock is held makes this return `Busy` when `may_wait` says so; otherwise
/// it is taken as it is (and not walked).
fn find_arenas(
    mem: &dyn MemoryReader,
    w: &mut Window,
    maps: &[Vma],
    data: &[(u64, u64)],
    found: &HeapRecords,
    l: &Layout,
    may_wait: &dyn Fn() -> bool,
) -> Result<Result<Arenas, Busy>> {
    // Thread arenas: heaps at 64 MiB boundaries starting with a heap_info
    // (see `heap_records`).
    let mut heaps: BTreeMap<u64, (u64, u64, u64)> = BTreeMap::new();
    for &(at, [ar_ptr, prev, size, mprotect_size, pagesize]) in &found.records {
        let sane = size <= HEAP_MAX
            && size <= mprotect_size
            && (!l.heap_pagesize || pagesize.is_power_of_two())
            && prev % HEAP_MAX == 0;
        if sane && ar_ptr % 16 == 0 && ar_ptr & !(HEAP_MAX - 1) != 0 {
            heaps.insert(at, (ar_ptr, prev, size));
        }
    }
    // Where chunks can be: the thread arenas' heaps and the brk heap.
    let mut heap_ranges: Vec<(u64, u64)> = heaps.keys().map(|&h| (h, h + HEAP_MAX)).collect();
    heap_ranges.extend(maps.iter().filter(|v| v.name.as_deref() == Some("[heap]")).map(|v| (v.start, v.end)));
    let anon = anonymous_areas(maps);
    // The ring of arena states, from any thread arena or, without one, the
    // main arena found in glibc's data.
    let first = heaps.values().map(|&(a, _, _)| a).find(|&a| heaps.contains_key(&(a - l.heap_info)));
    let first = match first {
        Some(a) => a,
        None => match find_main_arena(mem, data, &heap_ranges, &anon, l, w.budget.steps_until) {
            Scan::Found(a) => a,
            Scan::Whole => bail!("no glibc arena found in the program's memory"),
            Scan::Late => bail!(
                "no glibc arena found in the program's memory: {} ran out while glibc's data was searched for it",
                w.budget.time()
            ),
        },
    };
    let mut states: Vec<State> = Vec::new();
    let mut at = first;
    while !states.iter().any(|s| s.addr == at) {
        let s = State::read(mem, at, l).with_context(|| format!("no arena state at {at:#x}"))?;
        // A thread stopped while holding the arena's lock may have left it
        // half changed; only an unlocked arena must look right. Its `next`
        // is changed under another lock, only when arenas are created.
        if s.mutex != 0 && may_wait() {
            return Ok(Err(Busy::Arena(s.addr)));
        }
        if s.mutex == 0
            && let Err(why) = s.check(&heap_ranges, &anon)
        {
            bail!("the arena state at {at:#x} does not look like one: {why}");
        }
        at = s.next;
        states.push(s);
        if states.len() > 4096 {
            bail!("the ring of arenas does not close");
        }
    }
    let main = states.iter().find(|s| is_main(s.addr, &heaps, data));
    let par = main.and_then(|m| find_par(w, data, l, m));
    Ok(Ok(Arenas { heaps, states, par }))
}

/// Whether the arena state at `addr` is the main arena's: it lies in
/// glibc's data (with none known, outside every thread heap). A thread
/// arena's state lies in its first heap.
fn is_main(addr: u64, heaps: &BTreeMap<u64, (u64, u64, u64)>, data: &[(u64, u64)]) -> bool {
    match data {
        [] => !heaps.contains_key(&(addr & !(HEAP_MAX - 1))),
        data => data.iter().any(|&(s, e)| (s..e).contains(&addr)),
    }
}

/// The writable data of the file `name` (its read-write file mappings) and
/// the anonymous mapping right after each (its zero-initialized data):
/// where glibc's arena state and parameters are.
fn writable_data(maps: &[Vma], name: &str) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    for (i, v) in maps.iter().enumerate() {
        if v.name.as_deref() == Some(name) && v.perms.write {
            out.push((v.start, v.end));
            if let Some(n) = maps.get(i + 1).filter(|n| n.start == v.end && n.inode == 0 && n.name.is_none()) {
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
/// half a thread arena's heap), mapped bytes in whole pages, cache
/// settings within the layout's.
fn parse_par(b: &[u8], l: &Layout, addr: u64) -> Option<MallocParams> {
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
        && p.mapped_bytes.is_multiple_of(4096)
        && p.mapped_bytes_peak.is_multiple_of(4096)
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

/// How well the records of a program linked statically fit layout `l`
/// (its arenas were found with it): 2 for finding malloc's parameters, 1
/// more when the main arena's first chunk is a thread's cache structure of
/// the layout's size (malloc makes the cache of the thread that calls it
/// first before anything else), or of no layout's size.
fn fit(w: &mut Window, l: &Layout, arenas: &Arenas) -> u32 {
    let mut fit = 0;
    if arenas.par.is_some() {
        fit += 2;
    }
    let first = arenas.par.filter(|p| p.sbrk_base != 0).and_then(|p| p.sbrk_base.checked_next_multiple_of(16));
    match first.and_then(|c| c.checked_add(8)).and_then(|h| w.u64(h)).map(|f| f & !SIZE_BITS) {
        Some(size) if struct_sized(size, l) => fit += 1,
        Some(size) if STATIC_LAYOUTS.iter().any(|o| struct_sized(size, o)) => {}
        _ => fit += 1,
    }
    fit
}

/// The best fit: malloc's parameters and a cache of the layout's size.
const FIT_ALL: u32 = 3;

/// Finds glibc's arenas in the program's memory, walks them, and classifies
/// every chunk. `force` walks even arenas whose lock is held (they are then
/// left out and reported); otherwise such an arena makes the walk return
/// `Busy`. For a program linked statically, each layout the walker knows is
/// tried, and the one its records fit best is walked.
///
/// The walk stops at `deadline`, or after two passes over the memory
/// chunks can be in and [`SEARCH_STEPS`] more: what it had not reached is then
/// left out and named in `skipped`. Its steps along chunks end by
/// [`STEPS_SHARE`] of the time to the deadline, and classifying the chunks they
/// found by the deadline: a heap not classified by then is left out and named
/// too.
pub fn walk(
    mem: &dyn MemoryReader,
    maps: &[Vma],
    threads: &[StoppedThread],
    glibc: &Glibc,
    force: bool,
    deadline: Instant,
) -> Result<Result<HeapWalk, Busy>> {
    Ok(walk_unfinished(mem, maps, threads, glibc, &|| !force, deadline, None)?.map(Unfinished::finish))
}

/// [`walk`], all of it that reads the program's memory: the walk is made
/// into its result after, once the program's threads go on (see
/// [`Unfinished`]). `limit` is how long the walk may keep the program
/// stopped, which its messages say.
fn walk_unfinished(
    mem: &dyn MemoryReader,
    maps: &[Vma],
    threads: &[StoppedThread],
    glibc: &Glibc,
    may_wait: &dyn Fn() -> bool,
    deadline: Instant,
    limit: Option<Duration>,
) -> Result<Result<Unfinished, Busy>> {
    let room = anonymous_areas(maps).iter().fold(0u64, |n, &(s, e)| n.saturating_add((e - s) / MINSIZE));
    let budget = Budget { limit, ..Budget::new(deadline, room.saturating_mul(2).saturating_add(SEARCH_STEPS)) };
    walk_within(mem, maps, threads, glibc, may_wait, budget)
}

/// [`walk_unfinished`] within `budget`.
fn walk_within(
    mem: &dyn MemoryReader,
    maps: &[Vma],
    threads: &[StoppedThread],
    glibc: &Glibc,
    may_wait: &dyn Fn() -> bool,
    budget: Budget,
) -> Result<Result<Unfinished, Busy>> {
    let data = writable_data(maps, &glibc.file);
    let mut w = Window::new(mem, budget);
    let mut chosen: Option<(u32, Layout, Arenas)> = None;
    let mut first_error = None;
    // Once for every layout tried: the records are read whole.
    let found = heap_records(mem, maps, w.budget.steps_until);
    if let Some(cut) = found.cut {
        // A thread arena whose heaps were not found would be left out
        // without a word, and the others' records checked against heaps
        // missing: nothing is walked, which the walk says.
        let mut walk = HeapWalk::default();
        walk.skipped.push(format!(
            "the heap: {DOES_NOT_FIT} {}: the time ran out while the heaps of thread arenas were looked for, at \
             {cut:#x}",
            w.budget.time()
        ));
        if let Some(&l) = glibc.layouts.first() {
            return Ok(Ok(Unfinished::nothing(walk, l)));
        }
    }
    for l in &glibc.layouts {
        match find_arenas(mem, &mut w, maps, &data, &found, l, may_wait) {
            Ok(Err(busy)) => return Ok(Err(busy)),
            Ok(Ok(arenas)) => {
                let fit = if glibc.is_static() { fit(&mut w, l, &arenas) } else { FIT_ALL };
                if chosen.as_ref().is_none_or(|c| fit > c.0) {
                    chosen = Some((fit, *l, arenas));
                }
                if fit == FIT_ALL {
                    break;
                }
            }
            Err(e) => {
                first_error.get_or_insert(e);
            }
        }
    }
    let Some((_, l, arenas)) = chosen else {
        return Err(first_error.unwrap_or_else(|| anyhow!("no glibc arena found in the program's memory")));
    };
    let mut unfinished = walk_arenas(&mut w, maps, &data, threads, l, arenas, glibc.is_static());
    unfinished.walk.glibc = match &glibc.version {
        Some(v) => v.clone(),
        None if glibc.is_static() => format!("linked statically, {}", l.versions),
        None => l.versions.to_string(),
    };
    Ok(Ok(unfinished))
}

/// A heap of an arena to walk: the walk finds them all in the arenas'
/// records first, and walks them in address order after (see
/// [`walk_arenas`]).
struct Planned {
    /// Whose arena it is (an index into the walk's arenas), and its place
    /// among the heaps found, which its arena's list of heaps keeps.
    arena: usize,
    order: usize,
    /// Where its first chunk is, or, for the brk heap of a static program
    /// whose `mp_` was not found, where to look for it: the first place in
    /// `[from, search_end)`, 16 bytes apart, from which the chunks reach
    /// the top chunk.
    start: Option<u64>,
    from: u64,
    search_end: u64,
    /// Where its chunks end, and the arena's top chunk when it holds it
    /// (the walk must end there).
    end: u64,
    top: Option<u64>,
    /// The main arena's brk heap, or the heap of a thread arena at `heap`
    /// whose chunks end at `end`.
    main: bool,
    heap: u64,
}

/// A walk read while the program's threads stood still, not yet made into
/// its result: that reads nothing of the program, and is done once the
/// threads go on. The chunks read then become the result's in the memory they
/// take (see [`Raw`]), so that a walk takes about 24 bytes a chunk, not the 80
/// it took when they were copied.
struct Unfinished {
    walk: HeapWalk,
    /// The chunks of the arenas' heaps, as read, a heap's after the
    /// other's: in address order but for the parts of a main arena that is
    /// not contiguous, and those of heaps that overlap. The first `keep`
    /// are those of the heaps classified in time; `keyed` says which of
    /// them hold the tcache key.
    raws: Vec<Raw>,
    keep: usize,
    keyed: ChunkSet,
    /// Chunks whose state the walk could not tell (see `walk_arenas`): left
    /// out of its result, with their memory, which stays unknown.
    unknown: ChunkSet,
    /// The blocks mapped on their own, in address order.
    mapped: Vec<Chunk>,
    l: Layout,
    /// The blocks holding a thread's cache structure, and the thread owning
    /// each when known.
    structs: HashSet<u64>,
    owner: HashMap<u64, u32>,
    /// The thread whose cache holds each cached chunk, when known.
    cached_by: HashMap<u64, u32>,
}

impl Unfinished {
    /// A walk that walked nothing, which `walk` says why.
    fn nothing(walk: HeapWalk, l: Layout) -> Unfinished {
        Unfinished {
            walk,
            raws: Vec::new(),
            keep: 0,
            keyed: ChunkSet::new(0),
            unknown: ChunkSet::new(0),
            mapped: Vec::new(),
            l,
            structs: HashSet::new(),
            owner: HashMap::new(),
            cached_by: HashMap::new(),
        }
    }

    /// The walk's result: every chunk kept, with its state, in address
    /// order.
    fn finish(self) -> HeapWalk {
        let Unfinished { mut walk, mut raws, keep, keyed, unknown, mapped, l, structs, owner, cached_by } = self;
        raws.truncate(keep);
        // The memory of the chunks left unknown, runs of them joined.
        let mut holes: Vec<(u64, u64)> = Vec::new();
        // In place: a chunk read takes as much memory as the chunk it becomes.
        let mut chunks: Vec<Chunk> = raws
            .into_iter()
            .enumerate()
            .filter(|(i, r)| {
                if !unknown.contains(*i) {
                    return true;
                }
                match holes.last_mut() {
                    Some(last) if last.1 == r.addr => last.1 += r.size(),
                    _ => holes.push((r.addr, r.addr + r.size())),
                }
                false
            })
            .map(|(i, r)| {
                let block = r.addr + CHUNK_HDR;
                let state = if r.top() {
                    ChunkState::Top
                } else if !r.in_use() || r.fast() {
                    ChunkState::Binned
                } else if struct_sized(r.size(), &l) && (owner.contains_key(&block) || structs.contains(&block)) {
                    ChunkState::TcacheStruct { tid: owner.get(&block).copied().unwrap_or(0) }
                } else if keyed.contains(i) {
                    ChunkState::Tcache { tid: cached_by.get(&r.addr).copied().unwrap_or(0) }
                } else {
                    ChunkState::InUse
                };
                Chunk { addr: r.addr, size: r.size(), state }
            })
            .collect();
        merge(&mut chunks, mapped);
        // Heaps that overlap, which only damaged records make, a block that
        // looked mapped on its own inside a part of a scattered main arena
        // found later, or such parts, which lie anywhere.
        if !chunks.is_sorted_by_key(|c| c.addr) {
            chunks.sort_unstable_by_key(|c| c.addr);
        }
        // The room asked for at the start, beyond the chunks found, is given
        // back (in place: no chunk is copied).
        chunks.shrink_to_fit();
        walk.chunks = chunks;
        // The memory of chunks left unknown is not the walk's to account
        // for: it stays as it was.
        if !holes.is_empty() {
            holes.sort_unstable();
            walk.regions = without(&walk.regions, &holes);
        }
        walk
    }
}

/// `regions` less `holes` (in address order, apart), each region's parts
/// where it was.
fn without(regions: &[(u64, u64)], holes: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut out = Vec::with_capacity(regions.len());
    for &(start, end) in regions {
        let mut at = start;
        for &(s, e) in holes[holes.partition_point(|h| h.1 <= start)..].iter().take_while(|h| h.0 < end) {
            if s > at {
                out.push((at, s));
            }
            at = at.max(e);
        }
        if at < end {
            out.push((at, end));
        }
    }
    out
}

/// Adds `mapped` to `chunks`, both in address order, in place: from the
/// end, each of `mapped`, of which there are few, goes after the chunks
/// above it, which move up to make room.
fn merge(chunks: &mut Vec<Chunk>, mapped: Vec<Chunk>) {
    let mut i = chunks.len();
    chunks.extend_from_slice(&mapped);
    let mut k = chunks.len();
    for m in mapped.into_iter().rev() {
        while i > 0 && chunks[i - 1].addr > m.addr {
            (i, k) = (i - 1, k - 1);
            chunks[k] = chunks[i];
        }
        k -= 1;
        chunks[k] = m;
    }
}

/// A main arena whose memory is not contiguous, whose segments are looked
/// for among the anonymous areas.
struct Scattered {
    /// Its index in the walk's arenas.
    arena: usize,
    /// Where its first segment starts (`sbrk_base`, aligned), when known.
    first: Option<u64>,
    top: u64,
    /// Chunks its bins link to first and last: each lies in a segment.
    binned: Vec<u64>,
}

/// Chunks walked in one go: a heap of a thread arena, the main arena's brk
/// heap, or a segment of a main arena that is not contiguous.
struct Seg {
    /// Whose arena it is (an index into the walk's arenas).
    arena: usize,
    /// Its chunks in the walk's list of them.
    chunks: std::ops::Range<usize>,
    /// The memory the walk accounts for with it, and what its arena's
    /// heaps list of it.
    region: (u64, u64),
    heap: (u64, u64),
    /// How the walk's report names it.
    name: String,
}

/// The chunks a walk read, by address. For a run of chunks close together, as a
/// heap of small blocks is, a bit for every 16 bytes says whether a chunk
/// starts there, and a count for every 64 bits how many start before them: an
/// address leads to its chunk in two reads of a map 1/128 the size of the
/// memory, built in one pass. A map of the chunks by address outgrew the
/// processor's caches: it took 0.6 s to build for 4 million chunks. A run whose
/// chunks lie farther apart, where the bits and their counts (12 bytes for 64
/// bits) would take more than 4 bytes a chunk, is cut into spans instead, no
/// more of them than chunks: an address leads to the chunks that start in its
/// span, among which its own is found by halves, as they are in address order.
/// Either takes 4 bytes a chunk at most, where a map took 20 to 40.
struct Chunks<'a> {
    raws: &'a [Raw],
    /// The runs in address order: where the first chunk and the last start,
    /// and how a chunk between is found.
    runs: Vec<(u64, u64, Find)>,
    /// The bits of the runs that have them, and the chunks of the run
    /// before each word of them.
    bits: Vec<u64>,
    before: Vec<u32>,
    /// For each span of the runs cut into spans, the first of the run's
    /// chunks that starts in it or after it; after a run's last span, its
    /// number of chunks.
    spans: Vec<u32>,
}

/// How a chunk of a run is found by its address. The run's first chunk is
/// at `first` in the walk's list.
enum Find {
    /// Through the bits from `word` on.
    Bits { first: usize, word: usize },
    /// Through the spans from `span` on, each `1 << shift` bytes long.
    Spans { first: usize, span: usize, shift: u32 },
}

impl<'a> Chunks<'a> {
    /// The index of the chunks of `segs` (in address order) in `raws`, or
    /// `None` once `late` says the walk's deadline has passed.
    fn new(raws: &'a [Raw], segs: &[&Seg], late: &mut dyn FnMut() -> bool) -> Option<Chunks<'a>> {
        let mut out = Chunks {
            raws,
            runs: Vec::with_capacity(segs.len()),
            bits: Vec::new(),
            before: Vec::new(),
            spans: Vec::new(),
        };
        for s in segs {
            let chunks = &raws[s.chunks.clone()];
            let (Some(first), Some(last)) = (chunks.first(), chunks.last()) else { continue };
            // Chunks are multiples of 16 bytes long (`chunk_end`). A word of
            // bits and its count take 12 bytes.
            let words = (last.addr - first.addr) / (16 * 64) + 1;
            let find = if 3 * words <= chunks.len() as u64 {
                let word = out.bits.len();
                out.bits.resize(word + words as usize, 0);
                for r in chunks {
                    if late() {
                        return None;
                    }
                    let bit = (r.addr - first.addr) / 16;
                    out.bits[word + (bit / 64) as usize] |= 1 << (bit % 64);
                }
                let mut n = 0;
                for w in &out.bits[word..] {
                    out.before.push(n);
                    n += w.count_ones();
                }
                Find::Bits { first: s.chunks.start, word }
            } else {
                // Spans of 1 KiB or more, a power of two, no more of them
                // than chunks.
                let range = last.addr - first.addr;
                let mut shift = 10;
                while (range >> shift) + 1 > chunks.len() as u64 {
                    shift += 1;
                }
                let span = out.spans.len();
                let mut k = 0;
                for g in 0..=range >> shift {
                    if late() {
                        return None;
                    }
                    while k < chunks.len() && (chunks[k].addr - first.addr) >> shift < g {
                        k += 1;
                    }
                    out.spans.push(k as u32);
                }
                out.spans.push(chunks.len() as u32);
                Find::Spans { first: s.chunks.start, span, shift }
            };
            out.runs.push((first.addr, last.addr, find));
        }
        Some(out)
    }

    /// The chunk at `addr`, with its place in the walk's list.
    fn at(&self, addr: u64) -> Option<(usize, &'a Raw)> {
        let (start, last, find) = &self.runs[self.runs.partition_point(|r| r.0 <= addr).checked_sub(1)?];
        if addr > *last {
            return None;
        }
        let i = match find {
            Find::Bits { first, word } => {
                let off = addr - start;
                if !off.is_multiple_of(16) {
                    return None;
                }
                let w = word + (off / 16 / 64) as usize;
                let bit = off / 16 % 64;
                let bits = self.bits[w];
                if bits >> bit & 1 == 0 {
                    return None;
                }
                first + self.before[w] as usize + (bits & ((1 << bit) - 1)).count_ones() as usize
            }
            Find::Spans { first, span, shift } => {
                let g = span + ((addr - start) >> shift) as usize;
                let (lo, hi) = (first + self.spans[g] as usize, first + self.spans[g + 1] as usize);
                lo + self.raws[lo..hi].binary_search_by_key(&addr, |r| r.addr).ok()?
            }
        };
        Some((i, &self.raws[i]))
    }

    /// The chunk at `addr`.
    fn get(&self, addr: u64) -> Option<&'a Raw> {
        self.at(addr).map(|(_, r)| r)
    }
}

/// A set of a walk's chunks, by their place in its list: a bit each.
struct ChunkSet(Vec<u64>);

impl ChunkSet {
    fn new(n: usize) -> ChunkSet {
        ChunkSet(vec![0; n.div_ceil(64)])
    }

    fn contains(&self, i: usize) -> bool {
        self.0[i / 64] & 1 << (i % 64) != 0
    }

    /// The chunks in the set, in order.
    fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        self.0.iter().enumerate().flat_map(|(w, &bits)| {
            let mut left = bits;
            std::iter::from_fn(move || {
                (left != 0).then(|| {
                    let i = left.trailing_zeros() as usize;
                    left &= left - 1;
                    w * 64 + i
                })
            })
        })
    }

    /// Adds chunk `i`: whether it was not in the set yet.
    fn insert(&mut self, i: usize) -> bool {
        let (w, bit) = (i / 64, 1u64 << (i % 64));
        let new = self.0[w] & bit == 0;
        self.0[w] |= bit;
        new
    }
}

/// Walks the chunks of every arena found, then the blocks mapped on their
/// own, and classifies the chunks read: all that reads the program's
/// memory, while its threads stand still. Making the chunks read into the
/// walk's result is left to [`Unfinished::finish`], once they go on.
#[allow(clippy::too_many_arguments)]
fn walk_arenas(
    w: &mut Window,
    maps: &[Vma],
    data: &[(u64, u64)],
    threads: &[StoppedThread],
    mut l: Layout,
    arenas: Arenas,
    is_static: bool,
) -> Unfinished {
    let mut out = HeapWalk::default();
    let Arenas { heaps, states, par } = arenas;
    let heap_vma = brk_heap(maps);
    let sbrk_base = par.map(|p| p.sbrk_base).filter(|&b| b != 0);
    // The heaps to walk, as the arenas' records give them: walked once all
    // are found, in address order, so that the chunks read are in address
    // order too (see `Unfinished`).
    let mut plan: Vec<Planned> = Vec::new();
    let mut scattered: Option<Scattered> = None;
    for s in &states {
        let main = is_main(s.addr, &heaps, data);
        let mut arena = WalkedArena::new(s.addr, main);
        arena.system_mem = s.system_mem;
        arena.max_system_mem = s.max_system_mem;
        arena.contiguous = s.contiguous();
        if !s.unused() && s.mutex == 0 {
            arena.top = s.top;
            arena.top_size = s.top.checked_add(8).and_then(|h| w.u64(h)).map_or(0, |f| f & !SIZE_BITS);
        }
        if s.mutex != 0 {
            out.skipped.push(format!(
                "arena at {:#x}: a thread held its lock at every try the walk had time for; not walked",
                s.addr
            ));
            out.arenas.push(arena);
            continue;
        }
        if main && s.unused() {
            out.arenas.push(arena);
            continue;
        }
        if main && !s.contiguous() {
            // Its segments are found with the blocks mapped on their own,
            // below.
            let binned = s
                .bins
                .iter()
                .enumerate()
                .filter(|&(i, &(fd, _))| fd != s.bin_self(i))
                .flat_map(|(_, &(fd, bk))| [fd, bk]);
            scattered = Some(Scattered {
                arena: out.arenas.len(),
                first: sbrk_base.and_then(|b| b.checked_next_multiple_of(16)),
                top: s.top,
                binned: binned.collect(),
            });
        } else if main {
            match heap_vma.clone().filter(|v| v.contains(&s.top)) {
                Some(v) => {
                    // Where the top chunk ends, as its size field says, when
                    // that is inside [heap] and no more than the memory the
                    // arena has from the system (glibc checks the same
                    // before it takes from the top: "corrupted top size").
                    // Otherwise the field was written over, typically by a
                    // block that ran past its end into the top's header:
                    // the end of [heap] is taken instead, and the walk then
                    // fails at the top chunk, which must end there, rather
                    // than take memory far past the heap for a free chunk.
                    let top_end = s
                        .top
                        .checked_add(arena.top_size)
                        .filter(|&e| e <= v.end && arena.top_size <= s.system_mem)
                        .unwrap_or(v.end);
                    // The first chunk: where `sbrk_base` says, after the
                    // thread-local storage a static program keeps at the
                    // start of its brk heap; without `mp_`, at the heap's
                    // start, or, in a static program, where a walk from it
                    // reaches the top chunk (each walk counted against the
                    // walk's budget).
                    let start = match sbrk_base.filter(|b| v.contains(b)) {
                        Some(b) => Some(b.next_multiple_of(16)),
                        None if !is_static => Some(v.start),
                        None => None,
                    };
                    plan.push(Planned {
                        arena: out.arenas.len(),
                        order: plan.len(),
                        start,
                        from: start.unwrap_or(v.start),
                        search_end: v.start.saturating_add(64 << 10).min(s.top),
                        end: top_end,
                        top: Some(s.top),
                        main: true,
                        heap: v.end,
                    });
                }
                None => out.skipped.push(format!("main arena: its top chunk {:#x} is outside [heap]", s.top)),
            }
        } else {
            // From the heap holding the top chunk back to the arena's first,
            // each heap once: damaged links could make a loop.
            let mut h = s.top & !(HEAP_MAX - 1);
            let mut top = Some(s.top);
            let mut seen: HashSet<u64> = HashSet::new();
            let planned = plan.len();
            while let Some(&(ar_ptr, prev, size)) = heaps.get(&h).filter(|&&(a, _, _)| a == s.addr) {
                if !seen.insert(h) {
                    out.skipped.push(format!(
                        "arena at {:#x}: damaged at {h:#x}: its heaps link back to one walked already",
                        s.addr
                    ));
                    break;
                }
                // The first heap of an arena holds its state after the
                // heap's record; the first chunk's block is 16-aligned.
                let start = if ar_ptr == h + l.heap_info {
                    (h + l.heap_info + l.state_size + CHUNK_HDR).next_multiple_of(16) - CHUNK_HDR
                } else {
                    h + l.heap_info
                };
                plan.push(Planned {
                    arena: out.arenas.len(),
                    order: plan.len(),
                    start: Some(start),
                    from: start,
                    search_end: start,
                    end: h + size,
                    top,
                    main: false,
                    heap: h,
                });
                if prev == 0 || prev == h {
                    break;
                }
                (h, top) = (prev, None);
            }
            if plan.len() == planned {
                out.skipped.push(format!("arena at {:#x}: the heap holding its top chunk was not found", s.addr));
            }
        }
        out.arenas.push(arena);
    }
    // The heaps, in address order, their chunks one after the other in
    // `raws`. Room for as many as their memory can hold is asked for at
    // once, and taken only as the chunks come: growing the list would copy
    // it where the allocator keeps it in its heap rather than in a mapping
    // of its own.
    plan.sort_by_key(|p| p.from);
    let room = plan.iter().fold(0u64, |n, p| n.saturating_add(p.end.saturating_sub(p.from) / MINSIZE + 2));
    let mut raws: Vec<Raw> = Vec::new();
    let _ = raws.try_reserve(usize::try_from(room).unwrap_or(usize::MAX));
    // Which chunks of `raws` each heap or segment holds.
    let mut segs: Vec<Seg> = Vec::new();
    let mut walked_heaps: Vec<(usize, usize, (u64, u64))> = Vec::new();
    for p in &plan {
        let first = raws.len();
        let walked = match p.start {
            Some(start) => walk_chunks(w, &mut raws, start, p.end, p.top).map(|()| start),
            None => {
                let mut found = None;
                for at in (p.from..p.search_end).step_by(16) {
                    if w.spent() {
                        break;
                    }
                    if walk_chunks(w, &mut raws, at, p.end, p.top).is_ok() {
                        found = Some(at);
                        break;
                    }
                }
                found.ok_or_else(|| match w.spent() {
                    true => format!("{} while its first chunk was looked for", w.budget.left_out()),
                    false => "its first chunk was not found".into(),
                })
            }
        };
        let (name, region, heap) = match walked {
            Ok(start) if p.main => ("main arena".to_string(), (start, p.heap), (start, p.heap)),
            Ok(_) => (format!("heap at {:#x}", p.heap), (p.heap, p.heap + HEAP_MAX), (p.heap, p.end)),
            Err(why) if p.main => {
                out.skipped.push(format!("main arena: {why}"));
                continue;
            }
            Err(why) => {
                out.skipped.push(format!("heap at {:#x}: {why}", p.heap));
                continue;
            }
        };
        segs.push(Seg { arena: p.arena, chunks: first..raws.len(), region, heap, name });
        out.regions.push(region);
        walked_heaps.push((p.order, p.arena, heap));
    }
    // Each arena lists its heaps as they were found: a thread arena's from
    // the one holding its top chunk back.
    walked_heaps.sort_unstable_by_key(|h| h.0);
    for (_, arena, heap) in walked_heaps {
        out.arenas[arena].heaps.push(heap);
    }
    let mut mapped: Vec<Chunk> = Vec::new();
    // Anonymous areas outside the arenas walked so far: blocks too large
    // for an arena, each in a mapping of its own, which the kernel merges
    // with its neighbours into one area when they touch, and the segments
    // of a main arena whose memory is not contiguous. Each area is walked
    // block after block from its start; where nothing follows, the next is
    // looked for at the following pages, for a while.
    // What is left of each anonymous mapping once the heaps walked so far
    // are taken out: the kernel merges a thread arena's heap with an
    // anonymous mapping that touches it, a part of the main arena or a
    // block mapped on its own.
    let mut walked = out.regions.clone();
    walked.sort_unstable();
    let mut areas: Vec<(u64, u64)> = Vec::new();
    for v in maps.iter().filter(|v| {
        v.inode == 0
            && v.perms.write
            && !v.perms.shared
            && (v.name.is_none() || scattered.is_some() && v.name.as_deref() == Some("[heap]"))
    }) {
        let mut pos = v.start;
        for &(s, e) in walked.iter().filter(|&&(s, e)| s < v.end && e > v.start) {
            if s > pos {
                areas.push((pos, s));
            }
            pos = pos.max(e);
        }
        if pos < v.end {
            areas.push((pos, v.end));
        }
    }
    let mut segments: Vec<(u64, u64, Vec<Raw>)> = Vec::new();
    if let Some(sc) = &scattered
        && let Some(f) = sc.first
        && let Some(&(_, end)) = areas.iter().find(|&&(s, e)| (s..e).contains(&f))
        && let Ok((chunks, seg_end)) = walk_segment(w, f, end, sc.top)
    {
        segments.push((f, seg_end, chunks));
    }
    let mut pages_left = MAPPED_SCAN_PAGES;
    for &(start, end) in &areas {
        let (mut pos, mut search) = (start, MAPPED_RESYNC_PAGES);
        // Each block found, or page looked at, counts as a step: a program can
        // hold many blocks mapped on their own.
        while pos < end && search > 0 && pages_left > 0 && w.step(pos).is_ok() {
            if let Some(&(_, seg_end, _)) = segments.iter().find(|(s, e, _)| (*s..*e).contains(&pos)) {
                (pos, search) = (seg_end, MAPPED_RESYNC_PAGES);
                continue;
            }
            if let Some((chunk, usable, block_end)) = mapped_block(w, pos, end) {
                mapped.push(Chunk { addr: chunk, size: usable + CHUNK_HDR, state: ChunkState::Mapped });
                out.regions.push((pos, block_end));
                (pos, search) = (block_end, MAPPED_RESYNC_PAGES);
                continue;
            }
            if let Some(sc) = &scattered
                && let Ok((chunks, seg_end)) = walk_segment(w, pos, end, sc.top)
            {
                segments.push((pos, seg_end, chunks));
                (pos, search) = (seg_end, MAPPED_RESYNC_PAGES);
                continue;
            }
            pos = (pos & !(PAGE - 1)) + PAGE;
            search -= 1;
            pages_left -= 1;
        }
    }

    if let Some(sc) = scattered {
        // The segments holding the top chunk and the chunks of the bins,
        // when the scan above did not reach them: each is looked for from
        // below that chunk, down to where its area starts.
        for seed in std::iter::once(sc.top).chain(sc.binned.iter().copied()) {
            if segments.iter().any(|(s, e, _)| (*s..*e).contains(&seed)) {
                continue;
            }
            let Some(&(start, end)) = areas.iter().find(|&&(s, e)| (s..e).contains(&seed)) else { continue };
            if let Some(found) = segment_below(w, start, end, seed, sc.top) {
                segments.retain(|(s, e, _)| *e <= found.0 || *s >= found.1);
                segments.push(found);
            }
        }
        segments.sort_unstable_by_key(|s| s.0);
        let arena = &mut out.arenas[sc.arena];
        for (start, end, chunks) in segments {
            segs.push(Seg {
                arena: sc.arena,
                chunks: raws.len()..raws.len() + chunks.len(),
                region: (start, end),
                heap: (start, end),
                name: format!("main arena, its part at {start:#x}"),
            });
            raws.extend(chunks);
            out.regions.push((start, end));
            arena.heaps.push((start, end));
        }
        if !arena.heaps.iter().any(|&(s, e)| (s..e).contains(&sc.top)) {
            out.skipped.push(format!(
                "main arena: its memory is not contiguous (brk could not grow), and the part holding its top chunk \
                 {:#x} was not found",
                sc.top
            ));
        }
        let lost = sc.binned.iter().filter(|&&c| !arena.heaps.iter().any(|&(s, e)| (s..e).contains(&c))).count();
        if lost > 0 {
            out.skipped.push(format!(
                "main arena: its memory is not contiguous, and {lost} free chunks its bins link to lie in parts not found"
            ));
        }
    }
    if let Some((at, _)) = w.budget.spent_at {
        out.skipped.push(format!(
            "{} ran out at {at:#x}: blocks mapped on their own, and parts of a main arena that is not contiguous, \
             that it had not reached are not walked",
            w.budget.what_ran_out()
        ));
    }
    // The chunks read are classified next, within the same budget. None can be
    // told from a cached one before the caches and the fast bins are known,
    // which takes every chunk: past the deadline before then, none is
    // classified. Past it later, the heaps not classified yet are left out,
    // each named. The clock is read at once: the steps may have taken all their
    // share.
    w.budget.until_clock = 0;
    let mut by_region: Vec<&Seg> = segs.iter().collect();
    by_region.sort_unstable_by_key(|s| s.region.0);
    let by_addr = Chunks::new(&raws, &by_region, &mut || w.budget.late()).unwrap_or(Chunks {
        raws: &raws,
        runs: Vec::new(),
        bits: Vec::new(),
        before: Vec::new(),
        spans: Vec::new(),
    });
    // Threads' cache structures, and the key that marks cached chunks: each
    // thread's structure where its storage says it is, read wherever it
    // lies, in a heap walked or not (a heap left out can hold the cache of
    // a thread whose cached chunks lie in heaps walked). The C library
    // keeps it in a thread-local variable (`tcache`), at the same distance
    // from the thread pointer in every thread, which a few threads tell
    // (see `tls_offsets`), then a read of each thread's. A block shaped
    // like a structure that no thread names is not taken: a program can
    // make any number of them, their lists running anywhere. Which arena each
    // thread uses comes the same way (`thread_arena`).
    let mem = w.mem;
    let anon = anonymous_areas(maps);
    let in_anon = |v: u64| anon.get(anon.partition_point(|&(_, e)| e <= v)).is_some_and(|&(s, _)| s <= v);
    let walked =
        |v: u64| by_region.get(by_region.partition_point(|g| g.region.1 <= v)).is_some_and(|g| g.region.0 <= v);
    // The chunks that could hold one (by the layout as found: the sizes do
    // not change with what the caches tell below).
    let shape = l;
    let candidate = move |r: &Raw| r.in_use() && struct_sized(r.size(), &shape);
    // Whether a word in a thread's storage can name a structure: a block in
    // anonymous memory, at a chunk of a structure's size that looks in use
    // where the walk read it, or whose size field says so elsewhere.
    let pointer_reads = std::cell::Cell::new(0u32);
    let names_struct = |v: u64| {
        v.is_multiple_of(16)
            && in_anon(v)
            && match by_addr.get(v.wrapping_sub(CHUNK_HDR)) {
                Some(r) => candidate(r),
                None if walked(v) => false,
                None => {
                    pointer_reads.set(pointer_reads.get() + 1);
                    pointer_reads.get() <= TLS_POINTER_READS
                        && read_bytes(mem, v - 8, 8).is_some_and(|b| struct_sized(word(&b, 0) & !SIZE_BITS, &shape))
                }
            }
    };
    let arena_of: HashMap<u64, usize> = out.arenas.iter().enumerate().map(|(i, a)| (a.state, i)).collect();
    let ([struct_at, state_at], looked, unreadable) =
        tls_offsets(w, maps, threads, [&names_struct, &|v| arena_of.contains_key(&v)]);
    let mut structs: HashMap<u64, Vec<(usize, u64)>> = HashMap::new();
    let mut owner: HashMap<u64, u32> = HashMap::new();
    let mut keys: HashMap<u64, u32> = HashMap::new();
    let mut key_reads = 0;
    // How many threads have a cache the walk could not read, and why, the
    // first's.
    let (mut unread, mut why): (usize, Option<String>) = (0, None);
    let words = tls_words(w, threads, [struct_at, state_at]);
    for (n, &(tid, [block, state])) in words.iter().enumerate() {
        // A structure is read whole, a system call: the clock is read for
        // each.
        if struct_at.is_some() && w.budget.late_now() {
            unread += words.len() - n;
            why.get_or_insert("the time ran out before it was read".into());
            break;
        }
        if let Some(&i) = state.and_then(|s| arena_of.get(&s)) {
            out.arenas[i].threads.push(tid);
        }
        if struct_at.is_none() {
            continue;
        }
        let failed = match block {
            None => "its storage could not be read".to_string(),
            // No cache yet, or the C library's own, outside the heap.
            Some(b) if b == 0 || !in_anon(b) => continue,
            Some(b) => match read_cache(w, b, &by_addr, &walked, &l, &mut key_reads) {
                Ok(Some((heads, k))) => {
                    for (key, n) in k {
                        *keys.entry(key).or_default() += n;
                    }
                    structs.insert(b, heads);
                    owner.insert(b, tid);
                    continue;
                }
                Ok(None) => continue,
                Err(e) => {
                    // A chunk of a structure's size the thread names is its
                    // structure, though its lists do not hold together.
                    if by_addr.get(b - CHUNK_HDR).is_some_and(candidate) {
                        owner.insert(b, tid);
                    }
                    e
                }
            },
        };
        unread += 1;
        why.get_or_insert(format!("thread {tid}: {failed}"));
    }
    if struct_at.is_some() && words.len() < threads.len() {
        // The threads the deadline left out (then no heap is classified).
        unread += threads.len() - words.len();
        why.get_or_insert("the time ran out before it was read".into());
    } else if struct_at.is_none() && looked - unreadable < threads.len() {
        // No thread looked at has a cache; those not looked at, or whose
        // storage could not be read, may.
        unread += threads.len() - (looked - unreadable);
        why.get_or_insert(match unreadable == looked {
            true => "the threads' storage could not be read".into(),
            false => {
                format!("no cache was found in the storage of the first {looked} threads, which the others may have")
            }
        });
    }
    for a in &mut out.arenas {
        a.threads.sort_unstable();
    }
    let key = keys.into_iter().max_by_key(|&(_, n)| n).map(|(k, _)| k);
    if is_static && l.versions == GLIBC_2_30.versions {
        // glibc 2.30 to 2.34 do not all mask their links or use a random
        // key, and a static program does not say which it is: its caches
        // do.
        l.key_is_struct = key.is_some_and(|k| structs.contains_key(&k));
        if let Some(masked) = masked_links(&structs, &by_addr) {
            l.safe_linking = masked;
        }
    }
    // Which cache each cached chunk is in: follow the masked chains.
    let mut cached_by: HashMap<u64, u32> = HashMap::new();
    for (block, heads) in &structs {
        let tid = owner.get(block).copied().unwrap_or(0);
        for &(_, head) in heads {
            let mut e = head;
            while let Some(c) = by_addr.get(e.wrapping_sub(CHUNK_HDR)).filter(|c| c.in_use()) {
                if w.budget.late() {
                    break;
                }
                if cached_by.insert(c.addr, tid).is_some() {
                    // A loop: only a damaged heap has one.
                    break;
                }
                e = if l.safe_linking { (e >> 12) ^ c.link } else { c.link };
            }
        }
    }
    // The fast bins' chunks (glibc before 2.43) look in use too: each list
    // starts in the arena's state and goes on through the chunks' first
    // words, masked like the cache's.
    let mut fast = ChunkSet::new(raws.len());
    for s in &states {
        for &head in &s.fastbins {
            let mut p = head;
            while let Some((i, c)) = by_addr.at(p).filter(|(_, c)| c.in_use()) {
                if w.budget.late() || !fast.insert(i) {
                    break;
                }
                let at = c.addr + CHUNK_HDR;
                p = if l.safe_linking { (at >> 12) ^ c.link } else { c.link };
            }
        }
    }
    // The key that marks a cached chunk: one random value, or (glibc 2.29
    // to 2.33) the address of its thread's cache structure. A chunk keeps
    // only a fingerprint of the word that would hold it (see `Raw`): where
    // that is the key's, the word is read again.
    let is_key = |k: u64| if l.key_is_struct { structs.contains_key(&k) } else { key == Some(k) };
    let mut prints = vec![0u64; 1 << (64 - FINGERPRINT_AT - 6)];
    let keys: Vec<u64> = match l.key_is_struct {
        true => structs.keys().copied().collect(),
        false => key.into_iter().collect(),
    };
    for k in keys {
        prints[(fingerprint(k) / 64) as usize] |= 1 << (fingerprint(k) % 64);
    }
    // A cache the walk could not read can hold chunks that look in use. The
    // key tells them, though not whose they are, where one key marks every
    // cache's (glibc 2.34 on) and another cache gave it; otherwise each
    // chunk such a cache could hold is left unknown, and the walk says so.
    let unsure = unread > 0 && (l.key_is_struct || key.is_none());
    let could_be_cached = |i: usize, r: &Raw| {
        tcache_bin(r.size(), l.tcache_bins).is_some()
            && !fast.contains(i)
            && !(struct_sized(r.size(), &l) && owner.contains_key(&(r.addr + CHUNK_HDR)))
    };
    let mut unknown = ChunkSet::new(raws.len());
    // How many of the heaps classified hold, for a cache not read, and for
    // a word that could not be read again.
    let (mut unknown_kept, mut unread_kept) = (0, 0);
    // Heap by heap, in the order read, so that the heaps classified in time
    // are the first chunks read, kept, and the others left out.
    let mut keyed = ChunkSet::new(raws.len());
    let mut classified = 0;
    // A word near the last one read again comes through the window, which
    // then holds those after it; one far from it is read alone, 8 bytes
    // instead of a window's 64 KiB.
    let mut near = 0u64;
    if !w.budget.late {
        'segs: for s in &segs {
            let (mut here, mut unread_here) = (0, 0);
            for i in s.chunks.clone() {
                if w.budget.late() {
                    break 'segs;
                }
                let r = &raws[i];
                if r.top() || !r.in_use() {
                    continue;
                }
                let print = r.fingerprint();
                // `None` where the fingerprint is no key's; `Some(None)`
                // where the word could not be read again.
                let word = (prints[(print / 64) as usize] >> (print % 64) & 1 != 0).then(|| {
                    let at = r.addr + CHUNK_HDR + 8;
                    let close = at.wrapping_sub(near) < WINDOW;
                    near = at;
                    if close { w.u64(at) } else { w.word(at) }
                });
                match word {
                    Some(Some(k)) if is_key(k) => {
                        keyed.insert(i);
                    }
                    Some(None) if could_be_cached(i, r) => {
                        unknown.insert(i);
                        unread_here += 1;
                    }
                    _ if unsure && could_be_cached(i, r) => {
                        unknown.insert(i);
                        here += 1;
                    }
                    _ => {}
                }
            }
            unknown_kept += here;
            unread_kept += unread_here;
            classified += 1;
        }
    }
    if unread > 0 && classified > 0 {
        let why = why.unwrap_or_default();
        let (whose, them) = match unread {
            1 => ("a thread's cache was".to_string(), "it"),
            n => (format!("the caches of {n} threads were"), "them"),
        };
        out.skipped.push(match unsure {
            true => format!("{whose} not read ({why}): {unknown_kept} chunks that could be in {them} are left unknown"),
            false => format!(
                "{whose} not read ({why}): the chunks in {them} are told by the key that marks cached chunks, \
                 but not whose they are"
            ),
        });
    }
    match unread_kept {
        0 => {}
        1 => out
            .skipped
            .push("a chunk is left unknown: the word that says whether it is cached could not be read again".into()),
        n => out.skipped.push(format!(
            "{n} chunks are left unknown: the word that says whether each is cached could not be read again"
        )),
    }
    for s in &segs[classified..] {
        out.regions.retain(|&r| r != s.region);
        out.arenas[s.arena].heaps.retain(|&h| h != s.heap);
        out.skipped.push(format!(
            "{}: {DOES_NOT_FIT} {}: the time ran out before its chunks were classified",
            s.name,
            w.budget.time()
        ));
    }
    // What glibc's records hold: each arena's bins along their lists, its fast
    // bins, each thread's cache. A chunk is in one list at most: one met a
    // second time means damaged lists (a loop, or two lists that join), and the
    // list is cut there, so that all of them together take a step a chunk at
    // most.
    let mut listed = ChunkSet::new(raws.len());
    let mut joined: Option<u64> = None;
    let mut list = |i: usize, addr: u64| {
        let first = listed.insert(i);
        if !first {
            joined.get_or_insert(addr);
        }
        first
    };
    for (s, arena) in states.iter().zip(out.arenas.iter_mut()).filter(|(s, _)| s.mutex == 0) {
        for (i, &(fd, _)) in s.bins.iter().enumerate() {
            let mut tally = BinTally::new(i as u16 + 1);
            let mut p = fd;
            while p != s.bin_self(i) && !w.budget.late() {
                // A list that leaves the chunks read (a part not walked)
                // is cut there.
                let Some((_, c)) = by_addr.at(p).filter(|&(i, c)| !c.in_use() && !c.top() && list(i, c.addr)) else {
                    break;
                };
                tally.add(c.size());
                p = c.link;
            }
            if tally.count > 0 {
                arena.bins.push(tally);
            }
        }
        for (j, &head) in s.fastbins.iter().enumerate() {
            let mut tally = BinTally::new(j as u16);
            let mut p = head;
            while !w.budget.late()
                && let Some((_, c)) = by_addr.at(p).filter(|&(i, c)| c.in_use() && list(i, c.addr))
            {
                tally.add(c.size());
                let at = c.addr + CHUNK_HDR;
                p = if l.safe_linking { (at >> 12) ^ c.link } else { c.link };
            }
            if tally.count > 0 {
                arena.fast.push(tally);
            }
        }
    }
    for (&block, heads) in &structs {
        if w.budget.late() {
            break;
        }
        if heads.is_empty() {
            continue;
        }
        let mut bins = Vec::new();
        for &(i, head) in heads {
            let mut tally = BinTally::new(i as u16);
            let mut e = head;
            while !w.budget.late()
                && let Some((_, c)) =
                    by_addr.at(e.wrapping_sub(CHUNK_HDR)).filter(|&(i, c)| c.in_use() && list(i, c.addr))
            {
                tally.add(c.size());
                e = if l.safe_linking { (e >> 12) ^ c.link } else { c.link };
            }
            if tally.count > 0 {
                bins.push(tally);
            }
        }
        bins.sort_unstable_by_key(|b| b.index);
        out.caches.push(WalkedCache { tid: owner.get(&block).copied().unwrap_or(0), addr: block, bins });
    }
    if let Some(at) = joined {
        out.skipped.push(format!(
            "damaged at {at:#x}: a list of free or cached chunks reaches this chunk a second time; the counts of \
             glibc's bins and caches stop there"
        ));
    }
    if w.budget.late {
        out.skipped.push(format!(
            "{} ran out before glibc's bins and caches were all counted: their counts stop there",
            w.budget.time()
        ));
    }
    out.caches.sort_unstable_by_key(|c| (c.tid, c.addr));
    // What malloc_trim(0) would give back.
    let trim = Trim {
        threshold: par.map_or(DEFAULT_TRIM_THRESHOLD, |p| p.trim_threshold),
        brk_page: match par.map_or(0, |p| p.thp_pagesize) {
            0 => PAGE,
            thp => thp,
        },
        heap_info: l.heap_info,
        brk_end: heap_vma.as_ref().map(|v| v.end),
        heaps: &heaps,
    };
    // The index is done with: the fast bins' chunks are flagged in place.
    drop(by_addr);
    for i in fast.iter() {
        raws[i].bits |= FAST;
    }
    let free = |r: &Raw| !r.top() && (!r.in_use() || r.fast());
    for (ai, (s, arena)) in states.iter().zip(out.arenas.iter_mut()).enumerate() {
        if s.mutex != 0 || s.unused() {
            continue;
        }
        let parts = segs[..classified].iter().filter(|g| g.arena == ai).map(|g| &raws[g.chunks.clone()]);
        match trim.ranges(arena.main, parts, &free, &mut || w.budget.late()) {
            Some(ranges) => arena.trim = ranges,
            None => {
                out.skipped.push(format!(
                    "{} ran out before what malloc_trim would give back was worked out",
                    w.budget.time()
                ));
                break;
            }
        }
    }
    out.params = par;
    out.regions.sort_unstable();
    let keep = segs.get(classified).map_or(raws.len(), |s| s.chunks.start);
    let structs = structs.into_keys().collect();
    Unfinished { walk: out, raws, keep, keyed, unknown, mapped, l, structs, owner, cached_by }
}

/// glibc's default trim threshold, used when `mp_` was not found.
const DEFAULT_TRIM_THRESHOLD: u64 = 128 << 10;

/// What `malloc_trim(0)` does, for computing what it would give back from the
/// chunks a walk read.
struct Trim<'a> {
    /// A thread arena's top shrinks only when it is at least this large.
    threshold: u64,
    /// The unit in which brk moves back: a page, or a transparent huge page
    /// when glibc is asked to use them.
    brk_page: u64,
    heap_info: u64,
    /// Where the brk heap ends (the program break, rounded up to a page).
    brk_end: Option<u64>,
    /// The heaps of thread arenas: start -> (arena, previous heap, size).
    heaps: &'a BTreeMap<u64, (u64, u64, u64)>,
}

impl Trim<'_> {
    /// The page ranges `malloc_trim(0)` would give back of one arena, whose
    /// heaps or segments hold `parts` (chunks in address order each),
    /// merged and in address order. As glibc does: the fast bins' chunks
    /// merge with their free neighbours first (`free` says which chunks
    /// are free then); every free chunk then gives back the whole pages
    /// past its first 48 bytes; then the top shrinks: the main arena's by
    /// moving brk back, when brk still ends where the top does, to 33 bytes
    /// (in whole pages); a thread arena's by unmapping its newest heaps
    /// while they hold nothing but the top, then by the end of its top in
    /// whole pages, when the top is at least the trim threshold. `None` once
    /// `late` says the walk's deadline has passed.
    fn ranges<'r>(
        &self,
        main: bool,
        parts: impl Iterator<Item = &'r [Raw]>,
        free: &dyn Fn(&Raw) -> bool,
        late: &mut dyn FnMut() -> bool,
    ) -> Option<Vec<TrimRange>> {
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        let mut top: Option<(u64, u64)> = None;
        // Per thread heap, the free chunk that ends it, before its
        // fenceposts: it becomes the top when a newer heap goes.
        let mut tails: HashMap<u64, u64> = HashMap::new();
        for chunks in parts {
            let mut run: Option<(u64, u64)> = None;
            for r in chunks {
                if late() {
                    return None;
                }
                if free(r) {
                    run = Some(run.map_or((r.addr, r.size()), |(p, n)| (p, n + r.size())));
                } else if r.top() {
                    top = Some(run.take().map_or((r.addr, r.size()), |(p, n)| (p, n + r.size())));
                } else if let Some((p, n)) = run.take() {
                    ranges.extend(free_pages(p, n));
                }
            }
            if let Some((p, n)) = run {
                ranges.extend(free_pages(p, n));
                tails.insert(p & !(HEAP_MAX - 1), n);
            }
        }
        if let Some((mut ts, mut tsz)) = top {
            let end = (ts + tsz).next_multiple_of(PAGE);
            if main {
                let extra = tsz.saturating_sub(MINSIZE + 1) / self.brk_page * self.brk_page;
                if self.brk_end == Some(end) && extra > 0 {
                    ranges.push(((ts + tsz - extra).next_multiple_of(PAGE), end));
                }
            } else {
                let mut h = ts & !(HEAP_MAX - 1);
                // Each heap once at most: damaged links could make a loop.
                let mut left = self.heaps.len();
                while ts == h + self.heap_info && left > 0 {
                    left -= 1;
                    let Some(&(_, prev, size)) = self.heaps.get(&h) else { break };
                    let Some(&(_, _, prev_size)) = self.heaps.get(&prev).filter(|_| prev != 0 && prev != h) else {
                        break;
                    };
                    // The fencepost and the free chunk before it, if any,
                    // become the top, when the older heap has room left.
                    let tail = tails.get(&prev).copied().unwrap_or(0);
                    let new_size = 2 * CHUNK_HDR + tail;
                    if new_size + (HEAP_MAX - prev_size) < MINSIZE + PAGE {
                        break;
                    }
                    ranges.push((h, h + size));
                    (ts, tsz, h) = (prev + prev_size - new_size, new_size, prev);
                }
                let extra = tsz.saturating_sub(MINSIZE + 1) / PAGE * PAGE;
                if tsz >= self.threshold && extra > 0 {
                    ranges.push((ts + tsz - extra, ts + tsz));
                }
            }
        }
        ranges.sort_unstable();
        let mut merged: Vec<TrimRange> = Vec::new();
        for (start, end) in ranges {
            match merged.last_mut() {
                Some(last) if start <= last.end => last.end = last.end.max(end),
                _ => merged.push(TrimRange { start, end, resident: 0 }),
            }
        }
        Some(merged)
    }
}

/// The whole pages `malloc_trim` gives back of a free chunk at `p` of
/// `size` bytes: those past its first 48 bytes (its header and list
/// links), if there is one.
fn free_pages(p: u64, size: u64) -> Option<(u64, u64)> {
    const KEPT: u64 = 48;
    if size <= PAGE - 1 + KEPT {
        return None;
    }
    let first = (p + KEPT).next_multiple_of(PAGE);
    let rest = size - (first - p);
    (rest >= PAGE).then(|| (first, first + rest / PAGE * PAGE))
}

/// Whether the caches' links are masked (safe-linking), as their chains
/// say: each list's first chunk links to a cached chunk, or ends the list,
/// either way or the other. `None` when no chain tells.
fn masked_links(structs: &HashMap<u64, Vec<(usize, u64)>>, by_addr: &Chunks) -> Option<bool> {
    let (mut masked, mut plain) = (0u32, 0u32);
    let cached = |e: u64| by_addr.get(e.wrapping_sub(CHUNK_HDR)).is_some_and(|c| c.in_use());
    for &(_, e) in structs.values().flatten() {
        let Some(c) = by_addr.get(e.wrapping_sub(CHUNK_HDR)) else { continue };
        let link = c.link;
        masked += (link == e >> 12 || cached((e >> 12) ^ link)) as u32;
        plain += (link == 0 || cached(link)) as u32;
    }
    (masked != plain).then_some(masked > plain)
}

/// The segment of a scattered main arena that holds `seed` (a chunk), in
/// the area `[start, end)`: segments start at page boundaries, so the
/// lowest page at or below `seed` from which a walk passes `seed` and ends
/// at the top chunk or at a segment's fenceposts. A walk from a later page
/// that happens to start a chunk succeeds too, which is why the lowest is
/// taken.
fn segment_below(w: &mut Window, start: u64, end: u64, seed: u64, top: u64) -> Option<(u64, u64, Vec<Raw>)> {
    let highest = seed & !(PAGE - 1);
    let lowest = start.max(seed.saturating_sub(HEAP_MAX));
    if highest < lowest {
        return None;
    }
    // From the lowest page up, so that the first walk that succeeds is the
    // one wanted, and the search ends there.
    let first = highest - (highest - lowest) / PAGE * PAGE;
    for pos in (first..=highest).step_by(PAGE as usize) {
        if w.spent() {
            return None;
        }
        if let Ok((chunks, seg_end)) = walk_segment(w, pos, end, top)
            && seed < seg_end
        {
            return Some((pos, seg_end, chunks));
        }
    }
    None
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
    // Sums are checked: a size that wrapped around the address space would end
    // the block before it starts, and the scan would go back.
    let at = |w: &mut Window, chunk: u64| -> Option<(u64, u64, u64)> {
        if chunk.checked_add(MINSIZE)? > end || w.u64(chunk)? != chunk - pos {
            return None;
        }
        let field = w.u64(chunk + 8)?;
        let size = field & !SIZE_BITS;
        if field & IS_MMAPPED == 0 || size < MINSIZE || !size.is_multiple_of(16) {
            return None;
        }
        let tight = chunk.checked_add(size)?;
        let loose = tight.checked_add(CHUNK_HDR)?;
        if tight <= end && tight.is_multiple_of(PAGE) {
            Some((chunk, size - CHUNK_HDR, tight))
        } else if loose <= end && loose.is_multiple_of(PAGE) {
            Some((chunk, size - CHUNK_HDR / 2, loose))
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
    while pos.checked_add(align).is_some_and(|a| a < plain.2) {
        let chunk = (pos + CHUNK_HDR).next_multiple_of(align) - CHUNK_HDR;
        for chunk in [chunk, chunk + align] {
            if chunk > pos
                && let Some(found) = at(w, chunk)
                && found.2 == plain.2
            {
                return Some(found);
            }
        }
        let Some(next) = align.checked_mul(2) else { break };
        align = next;
    }
    Some(plain)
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

/// A message of glibc's malloc, there since glibc 2.29, which every program
/// that links glibc's malloc statically carries.
const MALLOC_MESSAGE: &[u8] = b"malloc(): corrupted top size";

/// Whether `reader` holds `needle`, read in pieces.
fn holds(mut reader: impl Read, needle: &[u8]) -> std::io::Result<bool> {
    let mut buf = vec![0u8; 1 << 20];
    let mut kept = 0;
    loop {
        let n = reader.read(&mut buf[kept..])?;
        if n == 0 {
            return Ok(false);
        }
        let len = kept + n;
        if buf[..len].windows(needle.len()).any(|w| w == needle) {
            return Ok(true);
        }
        // Keep the end, where the needle may begin.
        kept = (needle.len() - 1).min(len);
        buf.copy_within(len - kept..len, 0);
    }
}

/// How `pid`'s malloc can be walked: its C library is a glibc this walker
/// knows, or it is linked statically with glibc's malloc. The C library is
/// read as the very file the program maps (in a container, its own), through
/// `crate::mapped`.
pub fn check_glibc(pid: u32, maps: &[Vma]) -> Result<Glibc> {
    use crate::mapped;
    // Read again as bytes: a path need not be UTF-8.
    let files = mapped::read(pid).with_context(|| format!("reading the mappings of process {pid}"))?;
    if let Some(m) = files.iter().find(|m| m.is_file() && mapped::is_libc(m.file_name())) {
        let libc = m.name();
        if mapped::is_musl(m.file_name()) {
            bail!("the program's C library is musl ({libc}); the heap walker reads glibc's malloc");
        }
        let file = mapped::open(pid, m, mapped::MAX_FILE_BYTES)
            .and_then(|f| f.read())
            .with_context(|| format!("reading {libc}, the program's C library"))?;
        return match glibc_version(&file) {
            Some(v) => match layout_for(&v) {
                Some(layout) => Ok(Glibc { file: libc.into_owned(), version: Some(v), layouts: vec![layout] }),
                None => {
                    bail!("the heap walker knows the malloc of glibc {GLIBC}; this program's C library is glibc {v}")
                }
            },
            None => bail!("{libc} does not say which glibc it is"),
        };
    }
    // No shared C library: a program linked statically carries glibc's
    // malloc itself (a dynamic loader mapped means another C library).
    let loader = maps
        .iter()
        .filter_map(|v| v.name.as_deref())
        .any(|n| n.rsplit('/').next().is_some_and(|f| f.starts_with("ld-")));
    if loader {
        bail!("the program does not use glibc's C library; the heap walker reads glibc's malloc");
    }
    let exe = mapped::open_exe(pid, mapped::MAX_FILE_BYTES)
        .with_context(|| format!("reading the executable of process {pid}"))?;
    let inode = exe.id().1;
    let name = maps
        .iter()
        .find(|v| v.inode == inode && v.name.is_some())
        .and_then(|v| v.name.as_deref())
        .context("the program's own file is not in its memory map")?;
    if !holds(exe.file().take(exe.size()), MALLOC_MESSAGE).with_context(|| format!("reading {name}"))? {
        bail!("the program is linked statically without glibc's malloc; the heap walker reads glibc's malloc");
    }
    Ok(Glibc::statically_linked(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    const L: Layout = GLIBC_2_43;

    /// A walk asked for while the session ends is dropped, not made: the
    /// session waits for a walk under way only, not for one of the whole
    /// heap asked for just before, which takes seconds. Here the walks fail
    /// at once (no such process), and the walker waits to hand each result
    /// over: one under way when the walker is dropped, one more asked for.
    #[test]
    fn a_walk_still_asked_for_when_the_walker_is_dropped_is_not_made() {
        let (out, results) = sync_channel(0);
        let walker = HeapWalker::spawn(u32::MAX, true, out, || 0);
        results.recv().expect("the walk at the start");
        let requests = walker.requester();
        requests.send(WalkBound::Budget).expect("asking for a walk");
        // Waits until the walker has taken the first: one request waits at
        // most.
        requests.send(WalkBound::Whole).expect("asking for another");
        drop(requests);
        let quitting = walker.quitting.clone();
        let dropping = std::thread::spawn(move || drop(walker));
        while !quitting.load(Ordering::Acquire) {
            std::thread::yield_now();
        }
        results.recv().expect("the walk under way");
        assert!(
            results.recv_timeout(Duration::from_secs(10)).is_err(),
            "the walk asked for before the walker was dropped was made"
        );
        dropping.join().expect("dropping the walker");
    }
    use std::cell::RefCell;

    use crate::stop::REGISTER_NAMES;

    /// Where a thread-local variable `offset` bytes from the thread pointer
    /// `tp` is: below it on x86-64, above it on aarch64 (see [`TLS_BELOW`]).
    fn tls_at(tp: u64, offset: u64) -> u64 {
        if TLS_BELOW { tp - offset } else { tp + offset }
    }

    /// The chunks [`walk_chunks`] reads.
    fn chunks(w: &mut Window, start: u64, end: u64, top: Option<u64>) -> Result<Vec<Raw>, String> {
        let mut out = Vec::new();
        walk_chunks(w, &mut out, start, end, top).map(|()| out)
    }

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
        let apart =
            run(&mut raws, 0x100_0000, &mut (0..500u64).map(|k| if k % 50 < 10 { 32 } else { 0x1000 << (k % 7) }));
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
        assert_eq!(layout_for("2.29"), None);
        assert_eq!(layout_for("2.44"), None, "not known yet");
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
            assert_eq!(
                states,
                vec![ChunkState::TcacheStruct { tid: 7 }, ChunkState::Tcache { tid: 7 }, ChunkState::Top]
            );
        }
    }

    /// `mp_` as a program linked statically with glibc 2.43 had it.
    #[test]
    fn malloc_parameters_are_read() {
        let words: [u64; 18] =
            [0x20000, 0x20000, 0x20000, 8, 0, 3, 0, 0, 0, 0x10000, 0, 0, 0, 0xd9ed80, 0x40, 0x411, 0x10, 0];
        let b: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let p = parse_par(&b, &GLIBC_2_43, 0x4b0720).expect("plausible");
        assert_eq!((p.mmap_threshold, p.trim_threshold, p.top_pad), (0x20000, 0x20000, 0x20000));
        assert_eq!((p.mapped, p.mapped_limit, p.dynamic_threshold), (0, 65536, true));
        assert_eq!((p.sbrk_base, p.tcache_bins, p.tcache_max_bytes, p.tcache_count), (0xd9ed80, 64, 0x411, 16));
        // Read with 2.35's layout, the same bytes do not agree.
        assert!(parse_par(&b[..136], &GLIBC_2_35, 0).is_none());
        assert!(parse_par(&[0; 144], &GLIBC_2_43, 0).is_none(), "zeros are no mp_");
    }

    #[test]
    fn a_broken_chain_is_reported_not_guessed() {
        let mem = Fake::default();
        mem.0.borrow_mut().insert(0x1000, vec![0; 0x1000]);
        header(&mem, 0x1000, 0x40, true);
        header(&mem, 0x1040, 0x7, true); // garbage
        assert!(chunks(&mut window(&mem), 0x1000, 0x2000, Some(0x1800)).unwrap_err().contains("damaged at 0x1040"));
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

    /// A size that wraps around the address space would move the walk back, and
    /// two such chunks made a loop that never ended, adding a chunk at every
    /// turn. Each step now moves forward, and the walk says where the heap is
    /// damaged.
    #[test]
    fn a_size_that_wraps_around_ends_the_walk() {
        let mem = Fake::default();
        mem.0.borrow_mut().insert(0x1000, vec![0; 0x1000]);
        // A chunk of 0x20 bytes, then one whose size leads back to it.
        header(&mem, 0x1000, 0x20, true);
        header(&mem, 0x1020, 0x20u64.wrapping_neg(), true);
        let e = chunks(&mut window(&mem), 0x1000, 0x2000, Some(0x1800)).unwrap_err();
        assert!(e.contains("damaged at 0x1020"), "{e}");
        // As the top chunk.
        let e = chunks(&mut window(&mem), 0x1000, 0x2000, Some(0x1020)).unwrap_err();
        assert!(e.contains("damaged at 0x1020"), "{e}");
        // In a part of a main arena that is not contiguous.
        main_header(&mem, 0x1000, 0x20, true);
        main_header(&mem, 0x1020, 0x20u64.wrapping_neg(), true);
        let e = walk_segment(&mut window(&mem), 0x1000, 0x2000, 0x1800).unwrap_err();
        assert!(e.contains("damaged at 0x1020"), "{e}");
        let e = walk_segment(&mut window(&mem), 0x1000, 0x2000, 0x1020).unwrap_err();
        assert!(e.contains("damaged at 0x1020"), "{e}");
        // A word that would end past the top of the address space is none.
        assert_eq!(window(&mem).u64(u64::MAX - 3), None);
    }

    /// Once the walk's budget has run out, a walk ends where it is and says so,
    /// and every walk after it ends at once. Its time running out, the part
    /// does not fit in it; its steps running out means damage or a long search.
    #[test]
    fn a_spent_budget_ends_the_walk_and_says_where() {
        let mem = Fake::default();
        mem.0.borrow_mut().insert(0x1000, vec![0; 0x1000]);
        for p in (0x1000..0x1800).step_by(0x20) {
            header(&mem, p, 0x20, true);
        }
        header(&mem, 0x1800, 0x800, true);
        assert_eq!(chunks(&mut window(&mem), 0x1000, 0x2000, Some(0x1800)).unwrap().len(), 65);
        // Ten steps: the walk ends at the tenth chunk.
        let mut w = Window::new(&mem, Budget::new(far(), 10));
        let e = chunks(&mut w, 0x1000, 0x2000, Some(0x1800)).unwrap_err();
        assert!(e.contains("damaged at 0x1120, or searched too long"), "{e}");
        let e = chunks(&mut w, 0x1800, 0x2000, Some(0x1800)).unwrap_err();
        assert!(e.contains("not walked: the walk's steps had run out, at 0x1120"), "{e}");
        // Past its deadline: the clock is read at the first step.
        let budget = Budget { limit: Some(Duration::from_millis(100)), ..Budget::new(Instant::now(), u64::MAX) };
        let mut w = Window::new(&mem, budget);
        let e = chunks(&mut w, 0x1000, 0x2000, Some(0x1800)).unwrap_err();
        let time = "not walked: it does not fit in the 100 ms the walk may stop the program for";
        assert_eq!(e, format!("{time}: the time ran out at 0x1000"));
        let e = chunks(&mut w, 0x1800, 0x2000, Some(0x1800)).unwrap_err();
        assert_eq!(e, format!("{time}: the time had run out, at 0x1000"));
    }

    /// The heaps of a thread arena that link back to one walked already were
    /// walked again and again; each is walked once.
    #[test]
    fn heaps_that_link_in_a_loop_are_walked_once() {
        let l = L;
        let (h1, h2) = (0x7f00_0000_0000u64, 0x7f00_0400_0000u64);
        let mem = Fake::default();
        let mut maps = Vec::new();
        for h in [h1, h2] {
            mem.0.borrow_mut().insert(h, vec![0; 0x10000]);
            maps.extend([anon(h, h + 0x10000, "rw-p"), anon(h + 0x10000, h + HEAP_MAX, "---p")]);
        }
        // The arena's state is in the first heap, which links to the
        // second (it should link to none), and the second to the first.
        let st = h1 + l.heap_info;
        for (h, prev) in [(h1, h2), (h2, h1)] {
            for (i, v) in [st, prev, 0x10000, 0x10000, 4096].into_iter().enumerate() {
                mem.put_u64(h + 8 * i as u64, v);
            }
        }
        // The first heap: a block, then the fenceposts; the second: the top
        // chunk.
        let first = (st + l.state_size + CHUNK_HDR).next_multiple_of(16) - CHUNK_HDR;
        let fence = h1 + 0x10000 - 2 * CHUNK_HDR;
        header(&mem, first, fence - first, true);
        header(&mem, fence, CHUNK_HDR, true);
        header(&mem, fence + CHUNK_HDR, 0, true);
        let top = h2 + l.heap_info;
        header(&mem, top, h2 + 0x10000 - top, true);
        state(&mem, &l, st, top, st);
        let walk = walk(&mem, &maps, &[], &Glibc::with_layout("libc.so.6", l), false, far()).unwrap().unwrap();
        assert_eq!(walk.arenas.len(), 1);
        assert_eq!(walk.arenas[0].heaps, vec![(h2, h2 + 0x10000), (h1, h1 + 0x10000)]);
        assert_eq!(walk.skipped.len(), 1, "{:?}", walk.skipped);
        assert!(walk.skipped[0].contains(&format!("damaged at {h2:#x}")), "{:?}", walk.skipped);
    }

    /// The commonest overflow of the heap, a block written past its end,
    /// reaches the top chunk's size when the block borders it; glibc aborts
    /// only at the next malloc that takes from the top. A walk in between took
    /// the top chunk as the size said, a free chunk running far past [heap],
    /// and the model then evicted every block it knew above it: the main arena
    /// is left out instead, damaged at its top, and the blocks the model knows
    /// keep their stacks.
    #[test]
    fn a_top_chunk_whose_size_runs_past_the_heap_leaves_the_main_arena_out() {
        use mlv_core::heap::Heap;
        let (b, m) = (0x5600_0000_0000u64, 0x7d00_0000_0000u64);
        for overflow in [false, true] {
            let img = heap_image(&L, 3, false);
            let main = b..b + IMAGE_BYTES / 2;
            let top = img.chunks.iter().find(|(a, s)| *s == ChunkState::Top && main.contains(a)).unwrap().0;
            if overflow {
                img.mem.put_u64(top + 8, 0x4141_4141_4141_4141);
            }
            let glibc = Glibc::with_layout("libc.so.6", L);
            let walk = walk(&img.mem, &img.maps, &img.threads, &glibc, false, far()).unwrap().unwrap();
            // The model knows a block of the thread arena (stack 7), the
            // block mapped on its own (stack 8) and a block the walk does
            // not reach (stack 9, another allocator's).
            let thread = img.chunks.iter().find(|(a, s)| *s == ChunkState::InUse && *a >= 0x7f00_0000_0000).unwrap().0;
            let elsewhere = 0x7e00_0100_0000u64;
            let mut heap = Heap::default();
            heap.alloc(thread + 16, 16, 42, 7, 10);
            heap.alloc(m + 16, 0x1_0000 - 16, 42, 8, 10);
            heap.alloc(elsewhere, 64, 42, 9, 10);
            heap.apply_walk(&walk, 20);
            let stack = |a: u64| heap.at(a).map(|(_, al)| al.stack);
            assert_eq!((stack(thread + 16), stack(m + 16), stack(elsewhere)), (Some(7), Some(8), Some(9)));
            assert_eq!(heap.inferred_frees, 0, "overflow {overflow}");
            let free_bytes = heap.last_walk.map_or(0, |s| s.free_bytes);
            assert!(free_bytes < IMAGE_BYTES, "overflow {overflow}: {free_bytes:#x} bytes free");
            if overflow {
                let damaged = format!("main arena: damaged at {top:#x}");
                assert!(walk.skipped.iter().any(|s| s.starts_with(&damaged)), "{:?}", walk.skipped);
                assert!(walk.chunks.iter().all(|c| !main.contains(&c.addr)), "a chunk of the main arena");
                assert!(walk.regions.iter().all(|r| !main.contains(&r.0)));
            } else {
                assert!(walk.skipped.is_empty(), "{:?}", walk.skipped);
                assert!(walk.chunks.iter().any(|c| c.addr == top && c.state == ChunkState::Top));
            }
        }
    }

    /// An older heap of a thread arena ends in the fencepost glibc leaves in
    /// its last 32 bytes. A header of size 0 or 16 elsewhere (zeros written
    /// past a block over the next one's header, say) is damage, named where it
    /// is, rather than the heap's end: the chunks after it went unwalked and
    /// unnamed, and the block before it was taken for free.
    #[test]
    fn a_header_of_size_0_inside_an_older_heap_is_damage() {
        let mem = Fake::default();
        mem.0.borrow_mut().insert(0x1000, vec![0; 0x1000]);
        // Blocks A, B and C, in use, then the fencepost.
        header(&mem, 0x1000, 0x40, true);
        header(&mem, 0x1040, 0x40, true);
        header(&mem, 0x1080, 0xf60, true);
        header(&mem, 0x1fe0, CHUNK_HDR, true);
        header(&mem, 0x1ff0, 0, true);
        let found = |mem: &Fake| {
            chunks(&mut window(mem), 0x1000, 0x2000, None).map(|c| c.iter().map(|r| (r.addr, r.in_use())).collect())
        };
        let whole: Result<Vec<(u64, bool)>, String> = Ok(vec![(0x1000, true), (0x1040, true), (0x1080, true)]);
        assert_eq!(found(&mem), whole);
        // The header of size 0 alone, when there was no room for more.
        header(&mem, 0x1080, 0xf70, true);
        assert_eq!(found(&mem), whole);
        header(&mem, 0x1080, 0xf60, true);
        for field in [0, CHUNK_HDR | PREV_INUSE] {
            mem.put_u64(0x1048, field);
            assert_eq!(
                found(&mem),
                Err(format!("damaged at 0x1040: the chunk's size field {field:#x} is impossible")),
                "B's header {field:#x}"
            );
        }
    }

    /// Glibc's data is searched for malloc's parameters (and, with no thread
    /// arena, for the main arena's state) a window at a time. A program linked
    /// statically has its whole .bss there, which was read whole into
    /// memlive's memory, for as long as that took, while the program waited;
    /// past the walk's time for its steps, the search gives up.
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
        let late = walk_within(&img.mem, &maps, &img.threads, &glibc, &|| true, budget).unwrap().unwrap().finish();
        assert!(late.params.is_none(), "malloc's parameters found after the time for steps");
        assert!(img.mem.1.get() <= piece, "{} bytes read at once", img.mem.1.get());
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
        let arenas =
            [(main, thread, b, b + HALF, 0), (thread, main, tc + l.tcache_struct_chunk, h + HALF, NON_MAIN_ARENA)];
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
        for (i, &(head, _)) in cache.iter().enumerate() {
            mem.put_u64(tc + 16 + l.tcache_entries as u64 + 8 * i as u64, head);
        }
        par(&mem, l, data + 0x1000, b);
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

    /// The deadline bounds classifying the chunks walked too. Past it before
    /// the caches are known, no heap is classified: each is left out and named,
    /// with the memory the walk accounted for with it, and the blocks mapped on
    /// their own, which need no classifying, are kept.
    #[test]
    fn a_walk_past_its_deadline_before_classifying_names_every_heap() {
        for scattered in [false, true] {
            let img = heap_image(&L, 5, scattered);
            let glibc = Glibc::with_layout("libc.so.6", L);
            let whole = walk(&img.mem, &img.maps, &img.threads, &glibc, false, far()).unwrap().unwrap();
            // Time to spare for the steps; the deadline passed already.
            let budget = Budget { deadline: Instant::now(), ..Budget::new(far(), u64::MAX) };
            let cut =
                walk_within(&img.mem, &img.maps, &img.threads, &glibc, &|| true, budget).unwrap().unwrap().finish();
            let mapped: Vec<Chunk> = whole.chunks.iter().filter(|c| c.state == ChunkState::Mapped).copied().collect();
            assert!(!mapped.is_empty());
            assert_eq!(cut.chunks, mapped, "scattered {scattered}");
            for &(s, e) in &cut.regions {
                assert!(whole.regions.contains(&(s, e)));
                assert!(whole.chunks.iter().all(|c| c.state == ChunkState::Mapped || !(s..e).contains(&c.addr)));
            }
            assert!(mapped.iter().all(|c| cut.regions.iter().any(|&(s, e)| (s..e).contains(&c.addr))));
            let heaps: usize = whole.arenas.iter().map(|a| a.heaps.len()).sum();
            assert!(heaps >= 2 && cut.arenas.iter().all(|a| a.heaps.is_empty()));
            let named = "not walked: it does not fit in the time the walk may stop the program for: the time ran out \
                         before its chunks were classified";
            assert_eq!(cut.skipped.iter().filter(|m| m.ends_with(named)).count(), heaps, "{:?}", cut.skipped);
            assert!(cut.arenas.iter().all(|a| a.bins.is_empty() && a.fast.is_empty()) && cut.caches.is_empty());
            assert!(cut.skipped.iter().any(|m| m.contains("bins and caches were all counted")), "{:?}", cut.skipped);
        }
    }

    /// The block of the cache structure of thread 42 in a heap image (see
    /// [`heap_image`]), right after its arena's state.
    fn image_cache(img: &Image, l: &Layout) -> u64 {
        let h = img.parts[1].0;
        (h + l.heap_info + l.state_size + CHUNK_HDR).next_multiple_of(16)
    }

    /// A thread's cache structure is read where its storage says it is, in a
    /// heap the walk left out too: the chunks it lists in the heaps walked are
    /// cached, not in use. Before, structures were looked for among the chunks
    /// walked only, and with a thread's heap left out (damaged, or not reached
    /// in time), its cached chunks in the main arena were taken for blocks in
    /// use.
    #[test]
    fn a_cache_whose_structure_lies_in_a_heap_left_out_still_tells_its_chunks() {
        for l in image_layouts() {
            let img = heap_image(&l, 3, false);
            // The thread arena's heap damaged right after the structure:
            // the walk leaves it out.
            let (h, tc) = (img.parts[1].0, image_cache(&img, &l));
            img.mem.put_u64(tc - CHUNK_HDR + l.tcache_struct_chunk + 8, 0xffff_ffff_ffff_ffc1);
            let glibc = Glibc::with_layout("libc.so.6", l);
            let walk = walk(&img.mem, &img.maps, &img.threads, &glibc, false, far()).unwrap().unwrap();
            let damaged = format!("heap at {h:#x}: damaged at");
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
            assert!(walk.caches.iter().any(|c| c.addr == tc && c.tid == 42), "{l:?}: {:?}", walk.caches);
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
            let said: Vec<&String> =
                walk.skipped.iter().filter(|m| m.starts_with("a thread's cache was not read")).collect();
            assert_eq!(said.len(), 1, "{l:?}: {:?}", walk.skipped);
            assert!(said[0].contains("thread 42") && said[0].ends_with("could be in it are left unknown"), "{said:?}");
            assert_eq!(walk.skipped.len(), 1, "{l:?}: {:?}", walk.skipped);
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
            assert!(said[0].contains(&format!(": {unknown} chunks")), "{l:?}: {unknown} left unknown: {said:?}");
        }
    }

    /// A block shaped like a cache structure that no thread's storage names is
    /// not taken for one, however its lists look: a program can make any number
    /// of them. Before, every chunk of a structure's size whose lists start at
    /// chunks of their bins' sizes was taken for one, its lists followed, and
    /// the chunks in them taken for cached ones; and the structure of a thread
    /// whose cache was empty for a block in use.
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
    /// read again is left unknown, its memory with it, which the walk says.
    /// Without this, it would be taken for a block in use.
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
        let tp = img.threads[0].tp;
        let mem = Failing { mem: img.mem, at: cached + CHUNK_HDR + 8, tp, armed: std::cell::Cell::new(false) };
        let glibc = Glibc::with_layout("libc.so.6", L);
        let walk = walk(&mem, &img.maps, &img.threads, &glibc, false, far()).unwrap().unwrap();
        assert!(walk.chunks.iter().all(|c| c.addr != cached), "{cached:#x} kept");
        assert!(!walk.regions.iter().any(|&(s, e)| (s..e).contains(&cached)), "its memory taken as known");
        assert!(walk.chunks.iter().any(|c| matches!(c.state, ChunkState::Tcache { .. })), "no chunk cached");
        let said = "a chunk is left unknown: the word that says whether it is cached could not be read again";
        assert!(walk.skipped.iter().any(|m| m == said), "{:?}", walk.skipped);
    }

    /// A list of free chunks that loops is counted once through, and the walk
    /// says where it is damaged.
    #[test]
    fn a_list_that_loops_is_counted_once() {
        let img = heap_image(&L, 7, false);
        let last = *img.free.last().expect("free chunks");
        img.mem.put_u64(last + 16, last);
        let walk = walk(&img.mem, &img.maps, &img.threads, &Glibc::with_layout("libc.so.6", L), false, far())
            .unwrap()
            .unwrap();
        let unsorted: u32 = walk.arenas.iter().flat_map(|a| &a.bins).filter(|t| t.index == 1).map(|t| t.count).sum();
        assert_eq!(unsorted as usize, img.free.len());
        assert_eq!(walk.skipped.len(), 1, "{:?}", walk.skipped);
        assert!(walk.skipped[0].contains(&format!("damaged at {last:#x}")), "{:?}", walk.skipped);
    }

    /// How many images the property below corrupts: `PROPTEST_CASES`, or
    /// 1000.
    fn cases() -> u32 {
        std::env::var("PROPTEST_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(1000)
    }

    /// Whatever the program's records hold, a walk of its heap ends, and soon.
    /// Images of 1 MiB (see [`heap_image`]) get 1 to 23 corrupted words each:
    /// chunks' size fields, the first words of their blocks (the lists' links)
    /// or any word, set to any value, to a size that leads back (as 2^64 - 32
    /// does), to a size that does not fit, to an address inside the image, to
    /// 0, or with one bit flipped; in half of them the main arena's memory is
    /// not contiguous, so that its parts are searched for. Each walk must end
    /// in under 50 ms. `PROPTEST_CASES=10000` runs ten thousand of them.
    #[test]
    fn a_corrupted_heap_is_walked_in_bounded_time() {
        use proptest::prelude::*;
        use proptest::test_runner::{Config, TestRunner};

        let mut runner = TestRunner::new(Config { cases: cases(), failure_persistence: None, ..Config::default() });
        let corruption = (0u8..4, any::<u64>(), 0u8..6, any::<u64>());
        let strategy = (any::<u64>(), 0usize..3, any::<bool>(), prop::collection::vec(corruption, 1..24));
        let times = RefCell::new(Vec::new());
        // Walks that left parts out, and walks that found no arena at all.
        let (partial, failed) = (RefCell::new(0u32), RefCell::new(0u32));
        let result = runner.run(&strategy, |(seed, layout, scattered, bad)| {
            let l = image_layouts()[layout];
            let img = heap_image(&l, seed, scattered);
            let pick = |n: u64, len: usize| (n % len as u64) as usize;
            for &(place, at, how, value) in &bad {
                let addr = match place {
                    0 | 1 => img.chunks[pick(at, img.chunks.len())].0 + 8,
                    2 => img.chunks[pick(at, img.chunks.len())].0 + 16 + 8 * (at >> 63),
                    _ => {
                        let (s, e) = img.parts[pick(at, img.parts.len())];
                        s + (at >> 8) % ((e - s) / 8) * 8
                    }
                };
                let old = img.mem.get_u64(addr);
                let new = match how {
                    0 => value,
                    1 => (value % 64 + 1).wrapping_mul(16).wrapping_neg() | (old & SIZE_BITS),
                    2 => ((value % 0x1_0000) * 16) | (old & SIZE_BITS),
                    3 => {
                        let (s, e) = img.parts[pick(value, img.parts.len())];
                        s + ((value >> 8) % (e - s)) / 16 * 16
                    }
                    4 => 0,
                    _ => old ^ (1 << (value % 64)),
                };
                img.mem.put_u64(addr, new);
            }
            let glibc = Glibc::with_layout("libc.so.6", l);
            let t0 = Instant::now();
            let walked = walk(&img.mem, &img.maps, &img.threads, &glibc, false, t0 + WALK_BUDGET);
            let took = t0.elapsed();
            times.borrow_mut().push(took);
            prop_assert!(took < Duration::from_millis(50), "the walk took {took:?}");
            match walked {
                Ok(Ok(w)) => {
                    prop_assert!(w.chunks.len() as u64 <= 4 * IMAGE_BYTES / MINSIZE, "{} chunks", w.chunks.len());
                    *partial.borrow_mut() += !w.skipped.is_empty() as u32;
                }
                _ => *failed.borrow_mut() += 1,
            }
            Ok(())
        });
        let mut times = times.into_inner();
        times.sort_unstable();
        eprintln!(
            "{} corrupted images of 1 MiB ({} walked in part, {} not walked): walks of {:.2?} at the median, {:.2?} \
             at the 99th percentile, {:.2?} at most",
            times.len(),
            partial.into_inner(),
            failed.into_inner(),
            times[times.len() / 2],
            times[times.len() * 99 / 100],
            times[times.len() - 1]
        );
        if let Err(e) = result {
            panic!("{e}");
        }
    }
}
