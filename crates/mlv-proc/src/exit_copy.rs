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

use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use mlv_core::leaks::image::{Area, AreaKind, ImageThread, MemoryImage, Part};
use mlv_core::pages::{PageFlags, PageRun};
use mlv_core::units::format_size;
use mlv_core::vma::Vma;

use crate::pagemap::{Method, PageScanner};
use crate::stop::{Stopped, StoppedThread, TooLong};
use crate::target::{MapsRead, Pin, read_maps};

/// How long a program may stand still at its exit for the copy of its
/// memory, its threads stopped and let go included: as long as a heap walk
/// may keep it as memlive attaches.
pub const EXIT_BUDGET: Duration = mlv_core::walk::ATTACH_BUDGET;

/// The most bytes copied, whatever the machine's speed and memory.
const MAX_COPY_BYTES: u64 = 2 << 30;

/// The most address space whose pages are looked at one by one, as kernels
/// before 6.7 have memlive do.
const MOST_READ_BYTES: u64 = 16 << 30;

/// Copies up to this size are made without asking how much memory there is.
const SMALL_COPY_BYTES: u64 = 64 << 20;

/// Threads that copy at once, at most: one copies 2 GB a second into memory
/// that memlive touches for the first time, four 6 GB, on the development
/// machine. The program's own threads stand still meanwhile.
const MOST_COPIERS: usize = 4;

/// Memory is copied in parts of this size, the clock read after each.
const PART: usize = 1 << 20;

/// As [`PART`], where some pages are swapped out: the kernel reads them from
/// the disk, and no clock is read meanwhile.
const SWAPPED_PART: usize = 64 << 10;

/// How much is copied before the machine's speed is judged by it.
const FIRST_BYTES: u64 = 16 << 20;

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
    let Written { areas, guards, ranges, swapped } = what_it_wrote(pid, &maps, deadline)?;
    let total: u64 = ranges.iter().map(|r| r.1 - r.0).sum();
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
    if total > SMALL_COPY_BYTES
        && let Some(room) = memory_available().filter(|&room| total > room / 2)
    {
        return Err(format!(
            "a copy of its {} of memory would take more than half of the available memory ({})",
            format_size(total),
            format_size(room)
        ));
    }
    let mut image = MemoryImage::with_room(ranges);
    (image.areas, image.guards) = (areas, guards);
    image.threads = stopped.threads().iter().map(|t| thread(t, exiting, &image.areas)).collect();
    // By the id of a thread that stands still: the program's main thread may
    // have let go of the memory, as when it ended before the others.
    let reader = stopped.threads().first().map_or(pid, |t| t.tid);
    if !fill(&mut image, reader, if swapped { SWAPPED_PART } else { PART }, deadline) {
        return Err(too_large());
    }
    // What was read by the pid is the program's only if it had not ended.
    if let Some(why) = ended() {
        return Err(why);
    }
    Ok(Copied { ts_ns, stopped_ns: stopped.resume().as_nanos() as u64, image })
}

/// Fills `image` with what thread `tid` of the program, and so every other,
/// has in its memory, in parts of `part` bytes; false once it cannot be done
/// by `deadline`.
fn fill(image: &mut MemoryImage, tid: u32, part: usize, deadline: Instant) -> bool {
    let total = image.len();
    in_huge_pages(image.room());
    let parts = image.parts(part);
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let copiers = parts.len().min(cores.div_ceil(2)).min(MOST_COPIERS);
    let parts = Mutex::new(parts.into_iter());
    let (done, late) = (AtomicU64::new(0), AtomicBool::new(false));
    let started = Instant::now();
    let copy = || {
        while !late.load(Ordering::Relaxed) {
            let next = parts.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).next();
            let Some(part) = next else { break };
            let len = part.room.len() as u64;
            read_part(tid, part);
            let done = done.fetch_add(len, Ordering::Relaxed) + len;
            let now = Instant::now();
            // What is left, at the speed so far.
            let rest = (now - started).mul_f64((total - done) as f64 / done as f64);
            if now > deadline || done >= FIRST_BYTES && now + rest > deadline {
                late.store(true, Ordering::Relaxed);
            }
        }
    };
    std::thread::scope(|s| {
        for _ in 1..copiers {
            // One thread less copies more slowly, no worse.
            let _ = std::thread::Builder::new().name("mlv-copy".into()).spawn_scoped(s, copy);
        }
        copy();
    });
    !late.into_inner()
}

/// Asks for huge pages for `room`, which nothing has touched yet: the kernel
/// then gives it 2 MiB at a time, rather than fault 512 times.
fn in_huge_pages(room: &mut [u8]) {
    let page = mlv_core::pages::PAGE_SIZE as usize;
    let skip = room.as_ptr().align_offset(page);
    let Some(len) = room.len().checked_sub(skip).map(|n| n - n % page).filter(|&n| n > 0) else { return };
    // SAFETY: whole pages of `room`, whose contents the advice leaves as they
    // are. Refused, it changes nothing.
    unsafe { libc::madvise(room.as_mut_ptr().add(skip).cast(), len, libc::MADV_HUGEPAGE) };
}

/// Reads a part, in one call where every page can be read; else page by page,
/// those that cannot be left as zeros.
fn read_part(tid: u32, part: Part<'_>) {
    let Part { ranges, room } = part;
    let len = room.len();
    let remote: Vec<libc::iovec> = ranges
        .iter()
        .map(|&(start, end)| libc::iovec { iov_base: start as *mut libc::c_void, iov_len: (end - start) as usize })
        .collect();
    if read_into(tid, &remote, room) == len {
        return;
    }
    let page = mlv_core::pages::PAGE_SIZE as usize;
    let pages = ranges.iter().flat_map(|&(start, end)| (start..end).step_by(page));
    for (at, room) in pages.zip(room.chunks_mut(page)) {
        read_into(tid, &[libc::iovec { iov_base: at as *mut libc::c_void, iov_len: room.len() }], room);
    }
}

/// Reads `remote`, ranges of the memory of thread `tid`, into `room`, one
/// after the other; returns how many bytes were read.
fn read_into(tid: u32, remote: &[libc::iovec], room: &mut [u8]) -> usize {
    let local = libc::iovec { iov_base: room.as_mut_ptr().cast(), iov_len: room.len() };
    // SAFETY: `local` describes `room`, which is valid and writable for its
    // length; the kernel alone interprets `remote`, in the other process.
    let n = unsafe {
        libc::process_vm_readv(tid as libc::pid_t, &local, 1, remote.as_ptr(), remote.len() as libc::c_ulong, 0)
    };
    usize::try_from(n).unwrap_or(0)
}

/// The memory memlive can take without pushing out what is in use, its
/// control groups' limits included, where the kernel says: in a container,
/// taking more has the kernel kill a process of it, the program as likely as
/// memlive.
pub fn memory_available() -> Option<u64> {
    let info = std::fs::read_to_string("/proc/meminfo").ok()?;
    let kib = info.lines().find_map(|l| l.strip_prefix("MemAvailable:"))?.trim().strip_suffix("kB")?;
    let mut available = kib.trim().parse::<u64>().ok()? * 1024;
    // The unified hierarchy: each group up to the root may have a limit.
    let groups = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    let group = groups.lines().find_map(|l| l.strip_prefix("0::/")).unwrap_or_default();
    let root = Path::new("/sys/fs/cgroup");
    for dir in root.join(group).ancestors().take_while(|d| d.starts_with(root)) {
        let read = |file: &str| std::fs::read_to_string(dir.join(file)).ok();
        let number = |file: &str| read(file).and_then(|s| s.trim().parse::<u64>().ok());
        let (Some(max), Some(used)) = (number("memory.max"), number("memory.current")) else { continue };
        // Pages of files can go.
        let files = read("memory.stat")
            .and_then(|s| s.lines().find_map(|l| l.strip_prefix("file ")?.trim().parse::<u64>().ok()))
            .unwrap_or(0);
        available = available.min(max.saturating_sub(used.saturating_sub(files)));
    }
    Some(available)
}

/// What a program can have written.
#[derive(Default)]
struct Written {
    /// The mappings it can have written in.
    areas: Vec<Area>,
    /// The guard pages in them.
    guards: Vec<(u64, u64)>,
    /// The pages of them it can have written: in RAM, or swapped out, but for
    /// the kernel's page of zeros, and, where a file is mapped for the program
    /// alone, for the file's own pages, which it has not written.
    ranges: Vec<(u64, u64)>,
    /// Whether some of them are swapped out.
    swapped: bool,
}

/// Looks for what process `pid`, which has the mappings `maps`, wrote, until
/// `deadline`.
fn what_it_wrote(pid: u32, maps: &[Vma], deadline: Instant) -> Result<Written, String> {
    let mut scanner = PageScanner::open(pid).map_err(|e| format!("{e:#}"))?;
    let mut out = Written::default();
    let mut runs: Vec<PageRun> = Vec::new();
    let mut before: Option<&Vma> = None;
    // What is the program's alone may have been written and then protected, as
    // the dynamic loader does with part of each library's data.
    let its = |v: &Vma| {
        let written = v.perms.read && (v.perms.write || !v.perms.shared);
        written && !v.is_the_agents() && !v.name.as_deref().is_some_and(is_kernels)
    };
    // Before Linux 6.7, the page map takes as long to read as the mappings
    // are large, whatever is in them: 2 ms a GiB.
    let size: u64 = maps.iter().filter(|v| its(v)).map(Vma::len).sum();
    let slow = scanner.method() == Method::Read && size > MOST_READ_BYTES;
    for v in maps {
        let follows = before.replace(v).filter(|b| b.end == v.start);
        if !its(v) {
            continue;
        }
        if slow || Instant::now() > deadline {
            return Err(format!(
                "searching its {} of mappings for pages with data takes longer than memlive may stop it for at its \
                 exit",
                format_size(size)
            ));
        }
        out.areas.push(Area { start: v.start, end: v.end, kind: kind_of(v, follows) });
        runs.clear();
        scanner.scan(v.start, v.end, 0, &mut runs).map_err(|e| format!("memlive could not read its page map: {e}"))?;
        for r in &runs {
            let file = r.flags.has(PageFlags::FILE) && !v.perms.shared;
            let swapped = r.flags.has(PageFlags::SWAPPED);
            let in_ram = r.flags.has(PageFlags::PRESENT) && !r.flags.has(PageFlags::ZERO) && !file;
            if r.flags.has(PageFlags::GUARD) {
                out.guards.push((r.start, r.end));
            } else if swapped || in_ram {
                out.swapped |= swapped;
                match out.ranges.last_mut() {
                    Some(last) if last.1 == r.start => last.1 = r.end,
                    _ => out.ranges.push((r.start, r.end)),
                }
            }
        }
    }
    Ok(out)
}

fn is_kernels(name: &str) -> bool {
    matches!(name, "[vvar]" | "[vvar_vclock]" | "[vsyscall]" | "[vdso]")
}

/// What mapping `v` is to the scan; `follows` is the mapping it lies right
/// after.
fn kind_of(v: &Vma, follows: Option<&Vma>) -> AreaKind {
    let is_libcs = |v: &Vma| {
        let file = v.name.as_deref().and_then(|n| n.rsplit('/').next()).unwrap_or_default();
        v.inode != 0 && crate::mapped::is_libc(file.as_bytes())
    };
    match v.name.as_deref() {
        Some("[heap]") => AreaKind::Brk,
        Some("[stack]") => AreaKind::MainStack,
        _ if is_libcs(v) => AreaKind::CLibrary,
        // Its zero-initialized data comes right after its data.
        None if v.inode == 0 && follows.is_some_and(|f| f.perms.write && is_libcs(f)) => AreaKind::CLibrary,
        None if v.inode == 0 && !v.perms.shared => AreaKind::Anonymous,
        _ => AreaKind::Other,
    }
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
