//! The glibc heap walker ("the attach blind spot"): reads glibc's own records
//! of the heap from the program's memory, while its threads are stopped, and
//! reports every chunk and its state.
//!
//! What this reads is glibc's malloc, in the layouts of the versions in
//! [`layout_for`]. That of 2.43 and 2.44 was checked against their source and
//! running programs; the older ones against the debug information of the C library of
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
//!   by 12 bits). From 2.42 it can hold blocks mapped on their own too;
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
//!
//! # Modules
//!
//! This module keeps the entry points, the walk's budget and the constants
//! the others share. The rest is in modules by subject:
//!
//! - `layout`: where each glibc version keeps its records, and which glibc a
//!   program has.
//! - `memory`: reading the program's memory a window at a time.
//! - `arenas`: finding the arenas, the brk heap, malloc's parameters and each
//!   thread's cache.
//! - `chunks`: the steps along chunks, and the index of the chunks read.
//! - `classify`: the walk of every arena, and the classification of its
//!   chunks.
//! - `mapped`: the blocks malloc mapped on their own.
//! - `trim`: what `malloc_trim` would give back.
//! - `copied`: walking the heap in a copy of the program's memory.
//! - `located`: in which memory the heap is, told without a walk.
//! - `tries`: stopping the program again where it was changing its heap.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use mlv_core::memory::MemoryReader;
use mlv_core::units::format_size;
use mlv_core::vma::Vma;
pub use mlv_core::walk::{ATTACH_BUDGET, WALK_BUDGET};
use mlv_core::walk::{Chunk, ChunkState, DOES_NOT_FIT, HeapWalk, WalkBound};
use mlv_core::{Body, Event, Message, Source};

use crate::heapwalk::arenas::{
    Arenas, HeapRecords, anonymous_areas, find_arenas, find_brk_heap, find_states, heap_records, struct_sized,
    writable_data,
};
use crate::heapwalk::chunks::{ChunkSet, Raw};
use crate::heapwalk::classify::walk_arenas;
use crate::heapwalk::layout::{FIT_ALL, fit};
use crate::heapwalk::memory::Window;
use crate::heapwalk::tries::RETRIES;
use crate::heapwalk::trim::measure_trim_of;
use crate::stop::{Stopped, StoppedThread, TooLong};

mod arenas;
mod chunks;
mod classify;
mod code;
mod copied;
mod layout;
mod located;
mod mapped;
mod memory;
#[cfg(test)]
mod tests;
mod tries;
mod trim;

use copied::HeapCopy;
pub(crate) use copied::walk_copied;
pub use layout::{GLIBC, Glibc, Layout, check_glibc, glibc_version, layout_for};
pub(crate) use layout::{OTHER_C_LIBRARY, uses_musl};
pub(crate) use located::heap_lies_in;
pub(crate) use tries::Tries;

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

/// Why a walk was not done, but may be later or in another way.
#[derive(Debug)]
pub enum Busy {
    /// A thread was stopped while holding the lock of the arena whose state
    /// is at this address, so the arena may be half changed.
    Arena(u64),
    /// Copying the memory of the arenas, so many bytes, would have been done sooner
    /// than their chunks are followed: the walk should go through a copy (see
    /// [`copied`]).
    Large(u64),
}

impl std::fmt::Display for Busy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Busy::Arena(at) => write!(f, "the arena at {at:#x} is locked"),
            Busy::Large(bytes) => write!(f, "it takes long to walk {}", format_size(*bytes)),
        }
    }
}

/// Walks the heap of process `pid` within `bound`: stops its threads, reads,
/// resumes them. While a stopped thread holds an arena's lock, or is in the middle of
/// malloc without one (see [`code`]), the threads are resumed for a moment and stopped
/// again, up to [`RETRIES`] times, each try counted against the bound (see [`tries`]);
/// after that, the arenas still locked are left out.
/// Returns the time the threads were stopped at (CLOCK_MONOTONIC) and what was
/// found.
pub fn walk_process(pid: u32, bound: WalkBound, clock: fn() -> u64) -> Result<(u64, HeapWalk)> {
    let crate::target::MapsRead::Live(maps) = crate::target::read_maps(pid)? else {
        bail!("the process has exited");
    };
    let glibc = check_glibc(pid, &maps)?;
    walk_process_within(pid, &glibc, RETRIES, clock, bound.budget())
}

/// Why there is no walk of a program that ended after its threads were stopped.
const ENDED: &str = "the program ended during the walk";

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
///
/// Within a budget, a heap of many small blocks is copied rather than walked
/// while the program stands still (see [`copied`]).
pub fn walk_process_within(
    pid: u32,
    glibc: &Glibc,
    retries: u32,
    clock: fn() -> u64,
    budget: Option<Duration>,
) -> Result<(u64, HeapWalk)> {
    let mut tries = Tries::new(budget, retries);
    loop {
        let left = tries.left();
        // The threads must be let go within what is left too: a stop that
        // would take longer gives up, and then nothing is walked, which the
        // walk says.
        let stopped = match Stopped::all(pid, left.unwrap_or(STOP_TIMEOUT)) {
            Ok(stopped) => stopped,
            Err(e) => match e.downcast::<TooLong>() {
                Ok(too_long) if budget.is_some() => {
                    let walk = HeapWalk {
                        skipped: vec![format!(
                            "the heap: {DOES_NOT_FIT} {} (just stopping and continuing its {} threads would take \
                             longer)",
                            stop_limit(budget),
                            too_long.threads
                        )],
                        stopped_ns: (tries.spent() + too_long.stood).as_nanos() as u64,
                        retries: tries.failed(),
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
                    "the heap: {DOES_NOT_FIT} {} (stopping its {threads} threads took {} ms, and continuing them \
                     takes about {} ms)",
                    stop_limit(budget),
                    took.as_millis(),
                    let_go.as_millis()
                )],
                stopped_ns: (tries.spent() + stopped.resume()).as_nanos() as u64,
                retries: tries.failed(),
                ..HeapWalk::default()
            };
            return Ok((ts, walk));
        }
        let crate::target::MapsRead::Live(maps) = crate::target::read_maps(pid)? else { bail!(ENDED) };
        let halfway = is_halfway(stopped.threads(), glibc);
        if halfway && tries.allow_a_cleaner(&stopped) {
            tries.let_go(stopped);
            tries.wait();
            continue;
        }
        let mem = crate::ProcessMemory::new(pid);
        let may_wait = || tries.allow_another(&stopped);
        let locked = Locked::Wait(&may_wait);
        let walk = |or_copy| {
            let budget = Budget { limit: budget, or_copy, ..Budget::new(deadline, steps(&maps)) };
            walk_within(&mem, &maps, stopped.threads(), glibc, &locked, budget)
        };
        // Without a limit, the program waits for the walk rather than memlive take the
        // memory for a copy.
        let mut result = walk(budget.is_some());
        let mut copy = None;
        if let Ok(Err(Busy::Large(bytes))) = result {
            copy = HeapCopy::of(pid, &maps, stopped.threads(), glibc, bytes, deadline)
                .map(|copy| (copy, stopped.threads().to_vec()));
            if copy.is_none() {
                result = walk(false);
            }
        }
        if let Ok(Ok(unfinished)) = &mut result {
            measure_trim_of(pid, unfinished, deadline);
        }
        tries.let_go(stopped);
        // What could not be read of a program that was killed meanwhile is no part of
        // its heap left out, and says nothing about its heap: the walk failed.
        let fell_short = match &result {
            Ok(Ok(unfinished)) => !unfinished.walk.complete(),
            Ok(Err(_)) => false,
            Err(_) => true,
        };
        if fell_short && crate::target::is_ending(pid) {
            bail!(ENDED)
        }
        // The threads go on: what is left to do reads nothing of the program's memory.
        let mut walk = match (copy, result?) {
            (Some((copy, threads)), _) => copy.walk(&maps, &threads, glibc)?,
            (None, Ok(unfinished)) => unfinished.finish(),
            (None, Err(_)) => {
                tries.wait();
                continue;
            }
        };
        if halfway && tries.allow_a_repeat(&walk) {
            tries.wait();
            continue;
        }
        tries.note_in(&mut walk);
        return Ok((ts, walk));
    }
}

/// How long the threads of a walk without a time limit may take to stop
/// and, after the walk, to be let go.
const STOP_TIMEOUT: Duration = Duration::from_secs(2);

/// How far the deadline of a walk without a time limit is, which no walk
/// reaches: at about 0.15 µs a chunk, an hour is 24 billion chunks. Its
/// steps still bound it (see [`SEARCH_STEPS`]).
const UNBOUNDED: Duration = Duration::from_secs(3600);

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
    /// are found so. `others` names the program's allocators that are not
    /// glibc's malloc, whose blocks no walk finds: each walk says that it left
    /// them out. It is asked once the program goes on, since that may take
    /// longer than the walk.
    pub fn spawn(
        pid: u32,
        at_start: bool,
        others: fn(u32) -> Vec<String>,
        out: SyncSender<Message>,
        clock: fn() -> u64,
    ) -> HeapWalker {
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
                                Ok((ts, mut walk)) => {
                                    leave_out_others(&mut walk, &others(pid));
                                    told(ts, walk)
                                }
                                Err(e) => Message::warning(
                                    clock(),
                                    mlv_core::Collector::Walker,
                                    format!("memlive could not walk the heap: {e:#}"),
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

/// Notes in `walk` that it left out what the program's allocators gave it that are
/// not glibc's malloc, and that `others` names.
pub(crate) fn leave_out_others(walk: &mut HeapWalk, others: &[String]) {
    let left_out = |name| format!("what {name} allocated: memlive can only walk the heap of glibc's malloc");
    walk.skipped.extend(others.iter().map(left_out));
}

/// What tells a model of `walk`, for which the program was stopped at `ts`.
pub(crate) fn told(ts: u64, walk: HeapWalk) -> Message {
    Message::Events(vec![Event::new(ts, Source::Walker, Body::HeapWalk(Arc::new(walk)))])
}

/// Chunk steps a walk may take beyond two passes over the memory chunks
/// can be in, at [`MINSIZE`] bytes a chunk: searches (a static program's
/// first chunk, the parts of a main arena that is not contiguous) walk
/// from several places, and this bounds them as [`WALK_BUDGET`] does, but
/// the same on every machine.
const SEARCH_STEPS: u64 = 1 << 18;

/// Steps between two readings of the clock at most: a step costs far less than
/// a reading. A read of the program's memory costs far more, and the clock is
/// read after each.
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
    /// Whether the walk ends where a copy would be made sooner ([`Busy::Large`]).
    or_copy: bool,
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
        Budget {
            steps_until,
            deadline,
            steps_left: steps,
            until_clock: 0,
            spent_at: None,
            late: false,
            limit: None,
            or_copy: false,
        }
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
            Some((_, Spent::Steps)) => "the walk took too many steps".into(),
            _ => format!("{DOES_NOT_FIT} {}", self.time()),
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
    /// every [`STEPS_PER_CLOCK`] units, and after a read of the program's
    /// memory through the walk's window.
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
        Some(d) if d < Duration::from_secs(1) => {
            format!("the {} ms that memlive may stop the program for", d.as_millis())
        }
        Some(d) => format!("the {} s that memlive may stop the program for", d.as_secs_f64()),
        None => "the time that memlive may stop the program for".into(),
    }
}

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
    let locked = Locked::Wait(&|| !force);
    Ok(walk_unfinished(mem, maps, threads, glibc, &locked, deadline, None)?.map(Unfinished::finish))
}

/// [`walk`] over memory that nothing changes any more, a core file's, for as
/// long as it takes but over at most `chunks` chunks: an arena whose lock is
/// held is walked too, since it stays as it is, which is where a program that
/// ended within malloc left it.
pub fn walk_for_good(
    mem: &dyn MemoryReader,
    maps: &[Vma],
    threads: &[StoppedThread],
    glibc: &Glibc,
    chunks: u64,
) -> Result<HeapWalk> {
    let room = steps(maps).min(chunks);
    let budget = Budget::new(Instant::now() + UNBOUNDED, room);
    match walk_within(mem, maps, threads, glibc, &Locked::Walk, budget)? {
        Ok(unfinished) => Ok(unfinished.finish()),
        Err(busy) => bail!("{busy}"),
    }
}

/// Whether one of a program's `threads`, which stand still, was in the middle of malloc
/// and holds no lock that says so (see [`code`]).
pub(crate) fn is_halfway(threads: &[StoppedThread], glibc: &Glibc) -> bool {
    glibc.code.is_run_by(threads)
}

/// Whether a thread of process `pid`, whose threads stand still, holds the lock of an
/// arena, which a walk would leave out. The program has the mappings `maps`. An arena
/// that is not found by `deadline` is not looked at.
pub(crate) fn is_locked(pid: u32, maps: &[Vma], glibc: &Glibc, deadline: Instant) -> bool {
    let mem = crate::ProcessMemory::new(pid);
    let data = writable_data(maps, &glibc.file);
    let mut w = Window::new(&mem, Budget::new(deadline, steps(maps)));
    let found = heap_records(&mem, maps, w.budget.steps_until);
    let mut states = |l| find_states(&mem, &mut w, maps, &data, &found, l, &Locked::Wait(&|| true));
    glibc.layouts.iter().find_map(|l| states(l).ok()).is_some_and(|found| found.is_err())
}

/// Reads the heap of process `pid`, whose `threads` stand still already, until
/// `deadline`. The program has the mappings `maps`, and may stand still for `limit`
/// in all. An arena whose lock a thread holds is left out.
pub(crate) fn walk_stopped(
    pid: u32,
    maps: &[Vma],
    threads: &[StoppedThread],
    glibc: &Glibc,
    deadline: Instant,
    limit: Duration,
) -> Result<Unfinished> {
    let mem = crate::ProcessMemory::new(pid);
    match walk_unfinished(&mem, maps, threads, glibc, &Locked::Wait(&|| false), deadline, Some(limit))? {
        Ok(mut unfinished) => {
            measure_trim_of(pid, &mut unfinished, deadline);
            Ok(unfinished)
        }
        Err(busy) => bail!("{busy}"),
    }
}

/// Where malloc keeps its records outside the heap, `[start, end)`: in the data of the
/// C library, or in that of a program linked statically.
pub(crate) fn records(maps: &[Vma], glibc: &Glibc) -> Vec<(u64, u64)> {
    writable_data(maps, &glibc.file)
}

/// Where the brk heap of a program is whose memory map does not name it, as a
/// core file's does not: `[start, end)`, from glibc's records, looked for until
/// `deadline`. `None` when they do not say.
pub fn brk_heap_by_records(
    mem: &dyn MemoryReader,
    maps: &[Vma],
    glibc: &Glibc,
    deadline: Instant,
) -> Option<(u64, u64)> {
    let data = writable_data(maps, &glibc.file);
    let mut w = Window::new(mem, Budget::new(deadline, steps(maps)));
    let found = heap_records(mem, maps, w.budget.steps_until);
    match found.cut {
        Some(_) => None,
        None => glibc.layouts.iter().find_map(|l| find_brk_heap(mem, &mut w, maps, &data, &found, l)),
    }
}

/// What a walk does with an arena whose lock a stopped thread holds, which
/// may have been changing it.
enum Locked<'a> {
    /// Ends as [`Busy`] when this says so, to try again once the thread has
    /// gone on; otherwise the arena is left out.
    Wait(&'a dyn Fn() -> bool),
    /// Walks it, if its records look whole.
    Walk,
}

/// The steps a walk may take: two passes over the memory chunks can be in, and
/// [`SEARCH_STEPS`] more.
fn steps(maps: &[Vma]) -> u64 {
    let room = anonymous_areas(maps).iter().fold(0u64, |n, &(s, e)| n.saturating_add((e - s) / MINSIZE));
    room.saturating_mul(2).saturating_add(SEARCH_STEPS)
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
    locked: &Locked,
    deadline: Instant,
    limit: Option<Duration>,
) -> Result<Result<Unfinished, Busy>> {
    let budget = Budget { limit, ..Budget::new(deadline, steps(maps)) };
    walk_within(mem, maps, threads, glibc, locked, budget)
}

/// [`walk_unfinished`] within `budget`.
fn walk_within(
    mem: &dyn MemoryReader,
    maps: &[Vma],
    threads: &[StoppedThread],
    glibc: &Glibc,
    locked: &Locked,
    budget: Budget,
) -> Result<Result<Unfinished, Busy>> {
    let data = writable_data(maps, &glibc.file);
    let mut w = Window::new(mem, budget);
    // Once for every layout tried: the records are read whole.
    let found = heap_records(mem, maps, w.budget.steps_until);
    if let Some(cut) = found.cut {
        // A thread arena whose heaps were not found would be left out
        // without a word, and the others' records checked against heaps
        // missing: nothing is walked, which the walk says.
        let mut walk = HeapWalk::default();
        walk.skipped.push(format!(
            "the heap: {DOES_NOT_FIT} {} (memlive got to {cut:#x} in its search for the heaps of thread arenas)",
            w.budget.time()
        ));
        if let Some(&l) = glibc.layouts.first() {
            return Ok(Ok(Unfinished::nothing(walk, l)));
        }
    }
    let (l, arenas) = match choose(&mut w, maps, &data, &found, glibc, locked)? {
        Ok(chosen) => chosen,
        Err(busy) => return Ok(Err(busy)),
    };
    let mut unfinished = match walk_arenas(&mut w, maps, &data, threads, l, arenas, glibc) {
        Ok(unfinished) => unfinished,
        Err(busy) => return Ok(Err(busy)),
    };
    unfinished.walk.glibc = match &glibc.version {
        Some(v) => v.clone(),
        None if glibc.is_static() => format!("linked statically, {}", l.versions),
        None if glibc.is_guessed() => format!("{} by its records", l.versions),
        None => l.versions.to_string(),
    };
    Ok(Ok(unfinished))
}

/// Which of the layouts that the program's malloc can have fits its records best,
/// and the arenas found with it. `data` is where malloc's records are outside the heap,
/// and `found` what may start the heaps of thread arenas.
fn choose(
    w: &mut Window,
    maps: &[Vma],
    data: &[(u64, u64)],
    found: &HeapRecords,
    glibc: &Glibc,
    locked: &Locked,
) -> Result<Result<(Layout, Arenas), Busy>> {
    let mut chosen: Option<(u32, Layout, Arenas)> = None;
    let mut first_error = None;
    for l in &glibc.layouts {
        match find_arenas(w.mem, w, maps, data, found, l, locked) {
            Ok(Err(busy)) => return Ok(Err(busy)),
            Ok(Ok(arenas)) => {
                let fit = if glibc.is_guessed() { fit(w, l, &arenas) } else { FIT_ALL };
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
    match chosen {
        Some((_, l, arenas)) => Ok(Ok((l, arenas))),
        None => {
            Err(first_error
                .unwrap_or_else(|| anyhow!("memlive found no arena of glibc's malloc in the program's memory")))
        }
    }
}

/// A walk read while the program's threads stood still, not yet made into
/// its result: that reads nothing of the program, and is done once the
/// threads go on. The chunks read then become the result's in the memory they
/// take (see [`Raw`]), so that a walk takes about 24 bytes a chunk, not the 80
/// it took when they were copied.
pub(crate) struct Unfinished {
    walk: HeapWalk,
    /// The arenas of `walk` a heap of which is damaged.
    damaged: HashSet<usize>,
    /// The chunks of the arenas' heaps, as read, a heap's after the
    /// other's: in address order but for the parts of a main arena that is
    /// not contiguous, and those of heaps that overlap. The first `keep`
    /// are those of the heaps classified in time; `cached` says which of
    /// them are in a thread's cache.
    raws: Vec<Raw>,
    keep: usize,
    cached: ChunkSet,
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
            damaged: HashSet::new(),
            raws: Vec::new(),
            keep: 0,
            cached: ChunkSet::new(0),
            unknown: ChunkSet::new(0),
            mapped: Vec::new(),
            l,
            structs: HashSet::new(),
            owner: HashMap::new(),
            cached_by: HashMap::new(),
        }
    }

    /// The memory that the walk accounts for, `[start, end)`, in address order.
    pub fn regions(&self) -> &[(u64, u64)] {
        &self.walk.regions
    }

    /// The walk's result: every chunk kept, with its state, in address
    /// order.
    pub fn finish(self) -> HeapWalk {
        let Unfinished { mut walk, mut raws, keep, cached, unknown, mapped, l, structs, owner, cached_by, .. } = self;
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
                } else if cached.contains(i) {
                    ChunkState::Tcache { tid: cached_by.get(&r.addr).copied().unwrap_or(0) }
                } else {
                    ChunkState::InUse
                };
                Chunk { addr: r.addr, size: r.size(), state }
            })
            .collect();
        let state = |c: &Chunk| cached_by.get(&c.addr).map_or(c.state, |&tid| ChunkState::Tcache { tid });
        merge(&mut chunks, mapped.into_iter().map(|c| Chunk { state: state(&c), ..c }).collect());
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

/// The program's private anonymous memory that it can write, where malloc has the blocks
/// that it mapped on their own. With `brk`, the brk heap too. Mappings that touch count
/// as one: the kernel splits that of a block where the program asks for huge pages for
/// a part of it, or locks one in RAM.
fn unwalked(maps: &[Vma], brk: bool) -> Vec<(u64, u64)> {
    let mut areas: Vec<(u64, u64)> = Vec::new();
    let is_brk = |v: &Vma| v.name.as_deref() == Some("[heap]");
    for v in maps.iter().filter(|v| v.perms.write && !v.perms.shared && (v.is_anonymous() || brk && is_brk(v))) {
        match areas.last_mut() {
            Some(last) if last.1 == v.start => last.1 = v.end,
            _ => areas.push((v.start, v.end)),
        }
    }
    areas
}

/// `ranges` in address order, those that touch or overlap as one.
fn joined(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.sort_unstable();
    ranges.dedup_by(|next, last| {
        let touches = next.0 <= last.1;
        if touches {
            last.1 = last.1.max(next.1);
        }
        touches
    });
    ranges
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

const PAGE: u64 = 4096;
