//! Copying what a program wrote in its memory as it exits, for the leak scan
//! at its exit (see `mlv_core::leaks`).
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

use mlv_core::leaks::image::{Area, ImageThread, MemoryImage};
use mlv_core::units::format_size;

use crate::stop::{Stopped, StoppedThread, TooLong};
use crate::target::{MapsRead, Pin, read_maps};
use crate::written::{Also, ByThread, PART, Progress, Unknown, enough_memory_for, fill, what_it_wrote};

/// How long a program may stand still at its exit for the copy of its
/// memory, its threads stopped and let go included: as long as a heap walk
/// may keep it as memlive attaches.
pub const EXIT_BUDGET: Duration = mlv_core::walk::ATTACH_BUDGET;

/// The most bytes copied, whatever the machine's speed and memory.
pub(crate) const MAX_COPY_BYTES: u64 = 2 << 30;

/// As [`PART`], where some pages are swapped out: the kernel reads them from
/// the disk, and no clock is read meanwhile.
const SWAPPED_PART: usize = 64 << 10;

/// Below the stack pointer, functions may use this much without moving it
/// (the red zone of the x86-64 System V ABI).
const RED_ZONE: u64 = 128;

/// The thread that exits, as it says itself: which it is, and where the
/// program's frames on its stack begin, with the registers they had. `sp` is 0
/// where it could not tell.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExitingThread {
    pub tid: u32,
    pub sp: u64,
    pub registers: Vec<u64>,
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

/// Copies what process `pid` wrote in its memory, its threads stopped for
/// `budget` at most, as its thread `exiting` exits and waits for
/// it. `waits` is asked once the threads stand still: whether it does still
/// wait, and what they hold is so the program's memory at its exit. With
/// `pin`, a program that has ended is neither stopped nor read: its pid may
/// name another process by then. The error says why there is no copy, in
/// words that follow "no leak scan: ".
pub fn copy(
    pid: u32,
    pin: Option<&Pin>,
    exiting: &ExitingThread,
    budget: Duration,
    clock: fn() -> u64,
    waits: impl FnOnce() -> bool,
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
    let maps = match read_maps(pid) {
        Ok(MapsRead::Live(maps)) => maps,
        Ok(MapsRead::Gone) => return Err("the program was killed while it exited".into()),
        Err(e) => return Err(format!("{e:#}")),
    };
    let written = what_it_wrote(pid, &maps, Also { swapped: true, files: false }, deadline).map_err(|e| match e {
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
    let part = if written.swapped > 0 { SWAPPED_PART } else { PART };
    let progress = Progress::new(total, Some(deadline));
    fill(&mut image, &memory, part, &progress);
    if !progress.all_read() {
        return Err(too_large());
    }
    // What was read by the pid is the program's only if it had not ended.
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
    let (stack_from, registers) = match known {
        true => (exiting.sp, exiting.registers.clone()),
        false => (sp.saturating_sub(RED_ZONE), t.regs.to_vec()),
    };
    ImageThread { tid: t.tid, tp: t.tp, stack_from, registers }
}
