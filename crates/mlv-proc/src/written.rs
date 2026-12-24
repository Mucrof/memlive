//! What a program wrote in its memory: which pages, and reading them fast
//! while its threads stand still. The scans that look for pointers go through
//! all of it.
//!
//! No other page is read. For one the program never touched the kernel would
//! make a page for the read, and one that is swapped out would come back: the
//! program would have more memory in RAM than before, and keep it. Of shared
//! memory it never touched (the buffers of a database, the memory of a virtual
//! machine) that can be more than the machine has.

use std::ops::ControlFlow;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use mlv_core::leaks::image::{Area, AreaKind, ImageThread, MemoryImage, Part};
use mlv_core::pages::{PAGE_SIZE, PageFlags, PageRun};
use mlv_core::units::format_size;
use mlv_core::vma::Vma;

use crate::limits;
use crate::pagemap::{Method, PATIENCE_WHILE_STOPPED, PageScanner};
use crate::stop::StoppedThread;

/// The most address space whose pages are looked at one by one, as kernels
/// before 6.7 have memlive do.
const MOST_READ_BYTES: u64 = 16 << 30;

/// Threads that read at once, at most: one copies 2 GB a second into memory
/// that memlive touches for the first time, four 6 GB, on the development
/// machine. The program's own threads stand still meanwhile.
const MOST_READERS: usize = 4;

/// Memory is read in parts of this size, the clock read after each.
pub(crate) const PART: usize = 1 << 20;

/// The most ranges that one system call reads (`IOV_MAX`).
const MOST_RANGES: usize = 1024;

/// How much is read before the machine's speed is judged by it.
const FIRST_BYTES: u64 = 16 << 20;

/// Copies up to this size are made without asking how much memory there is.
const SMALL_COPY_BYTES: u64 = 64 << 20;

/// Below the stack pointer, functions may use this much without moving it
/// (the red zone of the x86-64 System V ABI).
const RED_ZONE: u64 = 128;

/// Which pages a scan reads besides those in RAM that the program wrote.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Also<'a> {
    /// Those that are swapped out. The kernel brings them back for it.
    pub swapped: bool,
    /// Where the program maps a file for itself alone and can write there, the
    /// pages it has read and not written, in any of these ranges (`[start, end)`):
    /// they hold what the file does.
    pub files: &'a [(u64, u64)],
}

/// All of the program's memory, for [`Also::files`].
pub(crate) const EVERYWHERE: &[(u64, u64)] = &[(0, u64::MAX)];

/// What a program can have written.
#[derive(Debug, Default)]
pub(crate) struct Written {
    /// The mappings it can have written in.
    pub areas: Vec<Area>,
    /// The guard pages in them.
    pub guards: Vec<(u64, u64)>,
    /// The pages of them to read, in address order and apart.
    pub ranges: Vec<(u64, u64)>,
    /// Those of them that are swapped out, in `ranges` or not, in address order.
    pub swapped: Vec<(u64, u64)>,
    /// Bytes the program can have written whose contents are not known: in a
    /// core file.
    pub unknown: u64,
}

impl Written {
    /// Bytes to read.
    pub fn bytes(&self) -> u64 {
        size(&self.ranges)
    }

    /// The pages to read of one of the mappings.
    pub fn of(&self, a: &Area) -> Vec<(u64, u64)> {
        let first = self.ranges.partition_point(|r| r.1 <= a.start);
        let ranges = self.ranges[first..].iter().take_while(|r| r.0 < a.end);
        ranges.map(|&(start, end)| (start.max(a.start), end.min(a.end))).collect()
    }

    /// Whether any page of the mapping is swapped out.
    pub fn is_swapped(&self, a: &Area) -> bool {
        self.swapped.get(self.swapped.partition_point(|r| r.1 <= a.start)).is_some_and(|r| r.0 < a.end)
    }

    /// Takes in `r`, the next pages of mapping `v` that are all alike.
    fn add(&mut self, v: &Vma, r: &PageRun, also: Also) {
        if r.flags.has(PageFlags::GUARD) {
            self.guards.push((r.start, r.end));
            return;
        }
        let read = if r.flags.has(PageFlags::SWAPPED) {
            self.swapped.push((r.start, r.end));
            also.swapped
        } else {
            let files_own = r.flags.has(PageFlags::FILE) && !v.perms.shared;
            let asked_for = || v.perms.write && also.files.iter().any(|f| f.0 <= r.start && r.end <= f.1);
            r.flags.has(PageFlags::PRESENT) && !r.flags.has(PageFlags::ZERO) && (!files_own || asked_for())
        };
        match self.ranges.last_mut() {
            _ if !read => {}
            Some(last) if last.1 == r.start => last.1 = r.end,
            _ => self.ranges.push((r.start, r.end)),
        }
    }
}

/// The bytes of `ranges`.
pub(crate) fn size(ranges: &[(u64, u64)]) -> u64 {
    ranges.iter().map(|r| r.1 - r.0).sum()
}

/// Why it is not known what a program wrote.
#[derive(Debug)]
pub(crate) enum Unknown {
    /// Looking at so many bytes of mappings takes too long.
    TooLarge(u64),
    Failed(String),
}

/// The mappings that can hold what the program wrote. Memory that is the
/// program's alone may have been written and then protected, as the dynamic
/// loader does with a part of each library's data.
pub(crate) fn its(v: &Vma) -> bool {
    let kernels = |name: &str| matches!(name, "[vvar]" | "[vvar_vclock]" | "[vsyscall]" | "[vdso]");
    v.perms.read && (v.perms.write || !v.perms.shared) && !v.is_the_agents() && !v.name.as_deref().is_some_and(kernels)
}

/// Looks for what process `pid`, which has the mappings `maps`, wrote, until
/// `deadline`. Its threads stand still.
pub(crate) fn what_it_wrote(pid: u32, maps: &[Vma], also: Also, deadline: Instant) -> Result<Written, Unknown> {
    let mut scanner = PageScanner::open(pid).map_err(|e| Unknown::Failed(format!("{e:#}")))?;
    let mut out = Written::default();
    let mut runs: Vec<PageRun> = Vec::new();
    // What is swapped out is read as well if it is asked for.
    let mut patience = if also.swapped { Duration::ZERO } else { PATIENCE_WHILE_STOPPED };
    // Before Linux 6.7, the page map takes as long to read as the mappings
    // are large, whatever is in them: 2 ms a GiB.
    let size: u64 = maps.iter().filter(|v| its(v)).map(Vma::len).sum();
    let slow = scanner.method() == Method::Read && size > MOST_READ_BYTES;
    for (area, v) in areas(maps) {
        if slow || Instant::now() > deadline {
            return Err(Unknown::TooLarge(size));
        }
        out.areas.push(area);
        runs.clear();
        let looked = scanner.scan(v.start, v.end, 0, &mut runs);
        looked.map_err(|e| Unknown::Failed(format!("memlive could not read its page map: {e}")))?;
        scanner.settle(&mut runs, &mut patience);
        runs.iter().for_each(|r| out.add(v, r, also));
    }
    Ok(out)
}

/// The mappings of `maps` that can hold what the program wrote, each with what
/// it is to a scan.
pub(crate) fn areas(maps: &[Vma]) -> impl Iterator<Item = (Area, &Vma)> {
    let mut before: Option<&Vma> = None;
    maps.iter().filter_map(move |v| {
        let follows = before.replace(v).filter(|b| b.end == v.start);
        its(v).then(|| (Area { start: v.start, end: v.end, kind: kind_of(v, follows) }, v))
    })
}

/// What mapping `v` is to the scan; `follows` is the mapping it lies right
/// after.
fn kind_of(v: &Vma, follows: Option<&Vma>) -> AreaKind {
    let is_libcs = |v: &Vma| v.inode != 0 && v.file_name().is_some_and(|file| crate::mapped::is_libc(file.as_bytes()));
    match v.name.as_deref() {
        Some("[heap]") => AreaKind::Brk,
        Some("[stack]") => AreaKind::MainStack,
        _ if is_libcs(v) => AreaKind::CLibrary,
        // Its zero-initialized data comes right after its data.
        _ if v.is_anonymous() && follows.is_some_and(|f| f.perms.write && is_libcs(f)) => AreaKind::CLibrary,
        _ if v.is_anonymous() && !v.perms.shared => AreaKind::Anonymous,
        _ => AreaKind::Other,
    }
}

/// Thread `t` as a scan needs it: its stack is in use from its stack pointer
/// up.
pub(crate) fn thread(t: &StoppedThread) -> ImageThread {
    ImageThread { tid: t.tid, tp: t.tp, stack_from: t.sp().saturating_sub(RED_ZONE), registers: t.regs.to_vec() }
}

/// Reads ranges of a program's memory.
pub(crate) trait Bytes: Sync {
    /// Reads `ranges` into `room`, one after the other. Returns how many bytes
    /// could not be read, for which `room` has zeros.
    fn read_ranges(&self, ranges: &[(u64, u64)], room: &mut [u8]) -> u64;
}

/// The memory of a running program, read by the id of a thread of it that
/// stands still: its main thread may have let go of the memory, as when it
/// ended before the others.
pub(crate) struct ByThread(pub u32);

impl Bytes for ByThread {
    fn read_ranges(&self, ranges: &[(u64, u64)], room: &mut [u8]) -> u64 {
        let (mut rest, mut unread) = (room, 0);
        for some in ranges.chunks(MOST_RANGES) {
            let (here, after) = rest.split_at_mut(size(some) as usize);
            unread += self.read_some(some, here);
            rest = after;
        }
        unread
    }
}

impl ByThread {
    /// Reads up to [`MOST_RANGES`] ranges, as [`Bytes::read_ranges`] does: in one call
    /// where every page can be read; else page by page.
    fn read_some(&self, ranges: &[(u64, u64)], room: &mut [u8]) -> u64 {
        let remote: Vec<libc::iovec> = ranges
            .iter()
            .map(|&(start, end)| libc::iovec { iov_base: start as *mut libc::c_void, iov_len: (end - start) as usize })
            .collect();
        if self.read_into(&remote, room) == room.len() {
            return 0;
        }
        let (mut rest, mut unread) = (room, 0);
        for &(start, end) in ranges {
            let mut at = start;
            while at < end {
                let page_end = (at & !(PAGE_SIZE - 1)) + PAGE_SIZE;
                let (here, after) = rest.split_at_mut((page_end.min(end) - at) as usize);
                let one = [libc::iovec { iov_base: at as *mut libc::c_void, iov_len: here.len() }];
                let read = self.read_into(&one, here);
                here[read..].fill(0);
                unread += (here.len() - read) as u64;
                (rest, at) = (after, page_end);
            }
        }
        unread
    }

    /// Reads `remote`, ranges of the program's memory, into `room`, one after
    /// the other; returns how many bytes were read.
    fn read_into(&self, remote: &[libc::iovec], room: &mut [u8]) -> usize {
        let local = libc::iovec { iov_base: room.as_mut_ptr().cast(), iov_len: room.len() };
        let count = remote.len() as libc::c_ulong;
        // SAFETY: `local` describes `room`, which is valid and writable for
        // its length; the kernel alone interprets `remote`, in the other
        // process.
        let n = unsafe { libc::process_vm_readv(self.0 as libc::pid_t, &local, 1, remote.as_ptr(), count, 0) };
        crate::rest::touched();
        usize::try_from(n).unwrap_or(0)
    }
}

/// Has several threads take `parts`, in their order, each with a reader of its
/// own that `reader` makes. No more are taken once a reader breaks off: those
/// taken by then are read all the same, so that none before them is missing.
pub(crate) fn share<P, R>(parts: Vec<P>, reader: impl Fn() -> R + Sync)
where
    P: Send,
    R: FnMut(P) -> ControlFlow<()>,
{
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let readers = parts.len().min(cores.div_ceil(2)).min(MOST_READERS);
    let (parts, enough) = (Mutex::new(parts.into_iter()), AtomicBool::new(false));
    let read = || {
        let mut read = reader();
        while !enough.load(Ordering::Relaxed) {
            let next = parts.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).next();
            let Some(part) = next else { break };
            if read(part).is_break() {
                enough.store(true, Ordering::Relaxed);
            }
        }
    };
    std::thread::scope(|s| {
        for _ in 1..readers {
            // One thread less reads more slowly, no worse.
            let _ = std::thread::Builder::new().name("mlv-copy".into()).spawn_scoped(s, read);
        }
        read();
    });
}

/// How far a scan got that has to read all of `total` bytes by a deadline.
pub(crate) struct Progress {
    total: u64,
    done: AtomicU64,
    started: Instant,
    deadline: Option<Instant>,
}

impl Progress {
    /// Without a `deadline` it may take as long as it does.
    pub fn new(total: u64, deadline: Option<Instant>) -> Progress {
        Progress { total, done: AtomicU64::new(0), started: Instant::now(), deadline }
    }

    /// So many `bytes` more were read. Whether to go on: not once the deadline
    /// has passed, or cannot be kept at the speed so far.
    pub fn read(&self, bytes: u64) -> ControlFlow<()> {
        let done = self.done.fetch_add(bytes, Ordering::Relaxed) + bytes;
        let Some(deadline) = self.deadline else { return ControlFlow::Continue(()) };
        let now = Instant::now();
        let rest = (now - self.started).mul_f64(self.total.saturating_sub(done) as f64 / done.max(1) as f64);
        let late = now > deadline || done >= FIRST_BYTES && now + rest > deadline;
        if late { ControlFlow::Break(()) } else { ControlFlow::Continue(()) }
    }

    /// Whether everything was read in time: all of it, by the deadline.
    pub fn all_read(&self) -> bool {
        self.done.load(Ordering::Relaxed) >= self.total
            && self.deadline.is_none_or(|deadline| Instant::now() <= deadline)
    }
}

/// Fills `image` with what the program has in `memory`, in parts of `part`
/// bytes, for as long as `progress` says that it can be done in time. Returns
/// how many bytes could not be read.
pub(crate) fn fill(image: &mut MemoryImage, memory: &dyn Bytes, part: usize, progress: &Progress) -> u64 {
    in_huge_pages(image.room());
    let unread = AtomicU64::new(0);
    share(image.parts(part), || {
        |Part { ranges, room }: Part<'_>| {
            unread.fetch_add(memory.read_ranges(&ranges, room), Ordering::Relaxed);
            progress.read(room.len() as u64)
        }
    });
    unread.into_inner()
}

/// Asks for huge pages for `room`, which nothing has touched yet: the kernel
/// then gives it 2 MiB at a time, rather than fault 512 times.
fn in_huge_pages(room: &mut [u8]) {
    let page = PAGE_SIZE as usize;
    let skip = room.as_ptr().align_offset(page);
    let Some(len) = room.len().checked_sub(skip).map(|n| n - n % page).filter(|&n| n > 0) else { return };
    // SAFETY: whole pages of `room`, whose contents the advice leaves as they
    // are. Refused, it changes nothing.
    unsafe { libc::madvise(room.as_mut_ptr().add(skip).cast(), len, libc::MADV_HUGEPAGE) };
}

/// Whether there is memory for a copy of `bytes` of the program's; the error
/// says why not.
pub(crate) fn enough_memory_for(bytes: u64) -> Result<(), String> {
    if bytes <= SMALL_COPY_BYTES {
        return Ok(());
    }
    // In a container, taking more has the kernel kill a process of it, the
    // program as likely as memlive.
    let room = limits::room(std::process::id());
    if bytes > room / 2 {
        return Err(format!(
            "a copy of its {} of memory would take more than half of the available memory ({})",
            format_size(bytes),
            format_size(room)
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::parse_maps;

    const PAGE: u64 = PAGE_SIZE;

    /// The mappings of a program: its data, private and shared memory, and a
    /// library's code.
    fn maps() -> Vec<Vma> {
        parse_maps(
            "10000-20000 rw-p 00000000 08:01 7 /usr/bin/demo\n\
             20000-30000 rw-p 00000000 00:00 0 [heap]\n\
             30000-40000 rw-s 00000000 00:01 9 /dev/zero (deleted)\n\
             40000-50000 r--p 00000000 08:01 8 /usr/lib/demo.so\n",
        )
        .unwrap()
    }

    fn run(start: u64, pages: u64, flags: u8) -> PageRun {
        PageRun { start, end: start + pages * PAGE, flags: PageFlags(flags) }
    }

    fn of(v: &Vma, runs: &[PageRun], also: Also) -> Written {
        let mut out = Written::default();
        runs.iter().for_each(|r| out.add(v, r, also));
        out
    }

    /// Of what a program has mapped, only pages in RAM that hold something of
    /// its own are read. Swapped pages are counted; they are read, and so
    /// brought back, only where that is asked for.
    #[test]
    fn only_what_the_program_wrote_is_read() {
        use PageFlags as F;
        let runs = [
            run(0x20000, 2, F::PRESENT),
            run(0x22000, 1, F::PRESENT | F::HUGE),
            run(0x23000, 1, F::PRESENT | F::ZERO),
            run(0x24000, 3, F::SWAPPED),
            run(0x27000, 1, F::GUARD),
            // Pages that no run tells of were never touched.
            run(0x2a000, 1, F::PRESENT),
        ];
        let heap = &maps()[1];
        let read = of(heap, &runs, Also::default());
        assert_eq!(read.ranges, [(0x20000, 0x23000), (0x2a000, 0x2b000)]);
        assert_eq!((&read.guards[..], read.bytes()), (&[(0x27000, 0x28000)][..], 4 * PAGE));
        assert_eq!(read.swapped, [(0x24000, 0x27000)]);
        let swapped = [(0x20000, 0x24000), (0x26000, 0x27000), (0x27000, 0x30000)]
            .map(|(start, end)| read.is_swapped(&Area { start, end, kind: AreaKind::Brk }));
        assert_eq!(swapped, [false, true, false]);
        let read = of(heap, &runs, Also { swapped: true, ..Also::default() });
        assert_eq!(read.ranges, [(0x20000, 0x23000), (0x24000, 0x27000), (0x2a000, 0x2b000)]);
        assert_eq!(read.swapped, [(0x24000, 0x27000)]);
    }

    /// Pages of a file that the program maps for itself hold what the file
    /// does until it writes them. They are read where asked for, but never
    /// where it cannot write. In shared memory every page may be its own work.
    #[test]
    fn pages_of_files_are_read_where_asked_for() {
        let maps = maps();
        let in_file = |v: &Vma| [run(v.start, 1, PageFlags::PRESENT | PageFlags::FILE)];
        for (v, also_files, never) in [(&maps[0], true, false), (&maps[2], true, true), (&maps[3], false, false)] {
            let read = |files| !of(v, &in_file(v), Also { files, swapped: false }).ranges.is_empty();
            assert_eq!((read(EVERYWHERE), read(&[])), (also_files, never), "{:?}", v.name);
            let (its, others) = ([(v.start, v.end)], [(v.start + PAGE, v.end), (v.end, u64::MAX)]);
            assert_eq!((read(&its), read(&others)), (also_files, never), "{:?}", v.name);
        }
    }

    /// What each mapping is to a scan. The C library's data goes on in the
    /// memory right after its file, also once an upgrade has replaced the file.
    /// Memory without a file is what it is under any name the program gave it.
    #[test]
    fn mappings_are_told_apart() {
        let maps = parse_maps(
            "10000-20000 rw-p 00000000 00:00 0 [heap]\n\
             30000-40000 rw-p 00000000 00:00 0 \n\
             50000-60000 rw-p 00000000 00:00 0 [anon: glibc: malloc arena]\n\
             70000-80000 rw-p 00000000 08:01 8 /usr/lib/libc.so.6\n\
             80000-90000 rw-p 00000000 00:00 0 \n\
             a0000-b0000 rw-s 00000000 00:01 9 /dev/zero (deleted)\n\
             c0000-d0000 rw-p 00000000 08:01 8 /usr/lib/libc-2.31.so (deleted)\n\
             d0000-e0000 rw-p 00000000 00:00 0 \n",
        )
        .unwrap();
        let kinds: Vec<AreaKind> = areas(&maps).map(|(area, _)| area.kind).collect();
        use AreaKind::*;
        assert_eq!(kinds, [Brk, Anonymous, Anonymous, CLibrary, CLibrary, Other, CLibrary, CLibrary]);
    }

    /// Parts are taken in order by several threads, and none before a part
    /// that was read is missing, whichever breaks off.
    #[test]
    fn a_scan_that_breaks_off_leaves_no_gap() {
        for stop_at in [0, 7, 99] {
            let read = Mutex::new(Vec::new());
            share((0..100).collect(), || {
                |part: usize| {
                    read.lock().unwrap().push(part);
                    if part == stop_at { ControlFlow::Break(()) } else { ControlFlow::Continue(()) }
                }
            });
            let mut read = read.into_inner().unwrap();
            read.sort_unstable();
            assert_eq!(read, (0..read.len()).collect::<Vec<_>>());
            assert!(read.len() > stop_at, "{} of {stop_at}", read.len());
        }
    }
}
