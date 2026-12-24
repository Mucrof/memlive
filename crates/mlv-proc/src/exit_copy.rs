//! Reading a program as it exits: its mappings and counters, and a copy of
//! what it wrote in its memory, for the leak scan at its exit (see
//! `mlv_core::leaks`).
//!
//! A program that runs for milliseconds may start and end between two of the
//! poller's readings of /proc, which tell what the C library maps and how much
//! memory is in RAM.
//!
//! The program waits for the copy, so it is made as fast as it can be, within
//! a budget, and nothing is looked at meanwhile. Its threads are stopped (see
//! `stop`), and pagemap tells which pages of its memory they wrote: only those
//! are read, since reading any other would bring in a page that holds nothing
//! of the program's. A copy that would take longer than the budget is given
//! up, as soon as its size or the speed of its first part tells, and the
//! program goes on: a copy of a part would not tell which blocks the rest
//! points at.

use std::time::Duration;

use mlv_core::Counters;
use mlv_core::leaks::image::{Area, ImageThread, MemoryImage};
use mlv_core::units::format_size;
use mlv_core::vma::Vma;

use crate::stop::{Stopped, StoppedThread, TooLong};
use crate::target::{MapsRead, Pin, read_maps, read_memory_status};
use crate::written::{self, Also, ByThread, PART, Progress, Unknown, enough_memory_for, fill, what_it_wrote};

/// How long a program may stand still at its exit for the copy of its
/// memory, its threads stopped and let go included: as long as a heap walk
/// may keep it as memlive attaches.
pub const EXIT_BUDGET: Duration = mlv_core::walk::ATTACH_BUDGET;

/// The most bytes copied, whatever the machine's speed and memory.
pub(crate) const MAX_COPY_BYTES: u64 = 2 << 30;

/// As [`PART`], where some pages are swapped out: the kernel reads them from
/// the disk, and no clock is read meanwhile.
const SWAPPED_PART: usize = 64 << 10;

/// The thread that exits, as it says itself: which it is, and where the
/// program's frames on its stack begin, with the registers they had. `sp` is 0
/// where it could not tell.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExitingThread {
    pub tid: u32,
    pub sp: u64,
    pub registers: Vec<u64>,
}

/// What was read of a program at its exit.
#[derive(Debug)]
pub struct AtExit {
    /// Its mappings and counters: also of a program whose memory could not be
    /// copied, unless its threads could not be stopped.
    pub state: Option<State>,
    /// The copy, or why there is none, in words that follow "no leak scan: ".
    pub copy: Result<Copied, String>,
}

/// The mappings and counters of a program whose threads stood still while they
/// were read, so that none was in a call that changes them.
#[derive(Debug)]
pub struct State {
    /// When the reading began, and when it was over (CLOCK_MONOTONIC).
    pub started_ns: u64,
    pub read_ns: u64,
    pub vmas: Vec<Vma>,
    pub counters: Option<Counters>,
}

/// A copy made.
#[derive(Debug)]
pub struct Copied {
    /// When the threads were stopped (CLOCK_MONOTONIC).
    pub ts_ns: u64,
    /// How long they stood still.
    pub stopped_ns: u64,
    pub image: MemoryImage,
}

/// Reads process `pid` and copies what it wrote in its memory, its threads
/// stopped for `budget` at most, as its thread `exiting` exits and waits for
/// it. `waits` is asked once the threads stand still: whether it does still
/// wait, and what they hold is so the program's memory at its exit. With
/// `pin`, a program that has ended is neither stopped nor read: its pid may
/// name another process by then.
pub fn read(
    pid: u32,
    pin: Option<&Pin>,
    exiting: &ExitingThread,
    budget: Duration,
    clock: fn() -> u64,
    waits: impl FnOnce() -> bool,
) -> AtExit {
    let mut state = None;
    let copy = copy(pid, pin, exiting, budget, clock, waits, &mut state);
    AtExit { state, copy }
}

/// The copy that [`read`] makes. The mappings and counters go to `state` as
/// soon as they are read, whatever then keeps the memory from being copied.
fn copy(
    pid: u32,
    pin: Option<&Pin>,
    exiting: &ExitingThread,
    budget: Duration,
    clock: fn() -> u64,
    waits: impl FnOnce() -> bool,
    state: &mut Option<State>,
) -> Result<Copied, String> {
    let ended = || pin.is_some_and(Pin::ended).then(|| "the program was killed while it exited".to_string());
    if let Some(why) = ended() {
        return Err(why);
    }
    let stopped = Stopped::all(pid, budget).map_err(|e| match e.downcast_ref::<TooLong>() {
        Some(t) => format!("{}, the longest that memlive may stop it for at its exit", t),
        None => format!("memlive could not stop its threads: {e:#}"),
    })?;
    let ts_ns = clock();
    if !waits() {
        return Err("memlive was too late: the program had already waited as long as it should, and went on".into());
    }
    let deadline = stopped.since() + budget.saturating_sub(stopped.let_go_time());
    let vmas = match read_maps(pid) {
        Ok(MapsRead::Live(maps)) => maps,
        Ok(MapsRead::Gone) => return Err("the program was killed while it exited".into()),
        Err(e) => return Err(format!("{e:#}")),
    };
    let counters = read_memory_status(pid).ok().map(|status| status.counters);
    // What was read by the pid is the program's only if it had not ended.
    if let Some(why) = ended() {
        return Err(why);
    }
    let State { vmas, .. } = state.insert(State { started_ns: ts_ns, read_ns: clock(), vmas, counters });
    let written = what_it_wrote(pid, vmas, Also { swapped: true, ..Also::default() }, deadline).map_err(|e| match e {
        Unknown::TooLarge(size) => format!(
            "searching its {} of mappings for pages with data takes longer than memlive may stop it for at its exit",
            format_size(size)
        ),
        Unknown::Failed(why) => why,
    })?;
    let total = written.bytes();
    let too_large = || {
        format!(
            "copying its {} of memory takes longer than the {} ms that memlive may stop it for at its exit",
            format_size(total),
            budget.as_millis()
        )
    };
    if total > MAX_COPY_BYTES {
        return Err(too_large());
    }
    enough_memory_for(total)?;
    let mut image = MemoryImage::with_room(written.ranges);
    (image.areas, image.guards) = (written.areas, written.guards);
    image.threads = stopped.threads().iter().map(|t| thread(t, exiting, &image.areas)).collect();
    let memory = ByThread(stopped.threads().first().map_or(pid, |t| t.tid));
    let part = if written.swapped.is_empty() { PART } else { SWAPPED_PART };
    let progress = Progress::new(total, Some(deadline));
    fill(&mut image, &memory, part, &progress);
    if !progress.all_read() {
        return Err(too_large());
    }
    if let Some(why) = ended() {
        return Err(why);
    }
    Ok(Copied { ts_ns, stopped_ns: stopped.resume().as_nanos() as u64, image })
}

/// Thread `t` as the scan needs it. Of the one that exits, what it said of
/// its frames holds if it can be: above its stack pointer, on the same stack
/// (the program can write there what it likes).
fn thread(t: &StoppedThread, exiting: &ExitingThread, areas: &[Area]) -> ImageThread {
    let sp = t.sp();
    let known = t.tid == exiting.tid && exiting.sp >= sp && areas.iter().any(|a| a.start <= sp && exiting.sp <= a.end);
    match known {
        true => ImageThread { stack_from: exiting.sp, registers: exiting.registers.clone(), ..written::thread(t) },
        false => written::thread(t),
    }
}
