//! Reading page residency through `/proc/<pid>/pagemap`.
//!
//! Two methods exist. Since Linux 6.7 the `PAGEMAP_SCAN` ioctl walks the
//! target's page tables and returns *runs* of consecutive pages that share
//! the same state, which is exactly what the model stores and costs almost
//! nothing for untouched memory. Older kernels only offer reading the file
//! itself: eight bytes per page, whatever its state, so scanning a 1 GiB
//! mapping means reading 2 MiB. The scanner uses the ioctl when the kernel
//! supports it and falls back to reading otherwise.
//!
//! Opening pagemap needs only ptrace *read* access, so this works without
//! root for processes of the same user. Without CAP_SYS_ADMIN the kernel hides
//! physical frame numbers, which memlive does not need.
//!
//! # The page of zeros
//!
//! A program that reads memory which it never wrote sees the kernel's page of zeros,
//! the same one each time. That takes no RAM. The ioctl tells such pages. The file
//! does not, and memlive asks the kernel about those that may be one (see
//! [`mark_zeros`]).
//!
//! # Memory nothing uses any more
//!
//! The kernel ties an open page map to the memory the process has at that
//! moment. The program lets go of it as it ends, and as it executes another
//! program, which gets memory of its own. The kernel then gives the pages
//! back, which takes some 100 ms for a GiB on the development machine. Most
//! kernels let a scan look on: it finds fewer and fewer pages and then none,
//! without an error. Newer ones fail it with ESRCH. Reading the file tells on
//! every kernel: it gives no bytes from the moment the memory is let go (see
//! [`PageScanner::in_use`]).
//!
//! # Pages on the move
//!
//! Now and then the kernel moves pages to another place in RAM, to make room for
//! huge ones. Meanwhile, for microseconds as a rule and for some milliseconds at
//! times, the page map says of them what it says of pages that are swapped out.
//! Whoever leaves out memory for that reason asks again first (see
//! [`PageScanner::settle`]).

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use mlv_core::pages::{PAGE_SIZE, PageFlags, PageRun};

use crate::mapped::read_at;

/// The entry that pagemap has for a page of memlive's own memory, a private
/// anonymous one just mapped, after `prepare` did something to it. `None` if there
/// is no page or no entry.
fn entry_of_own_page(prepare: impl FnOnce(*mut libc::c_void)) -> Option<u64> {
    let size = PAGE_SIZE as usize;
    let prot = libc::PROT_READ | libc::PROT_WRITE;
    // SAFETY: a private anonymous page of memlive's own, unmapped below.
    let page = unsafe { libc::mmap(std::ptr::null_mut(), size, prot, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0) };
    if page == libc::MAP_FAILED {
        return None;
    }
    prepare(page);
    let mut entry = [0u8; 8];
    let read = File::open("/proc/self/pagemap").and_then(|f| f.read_exact_at(&mut entry, page as u64 / PAGE_SIZE * 8));
    // SAFETY: the page mapped above, which nothing else uses.
    unsafe { libc::munmap(page, size) };
    read.is_ok().then(|| u64::from_le_bytes(entry))
}

/// Whether the kernel keeps soft-dirty bits, which write heat needs: x86-64
/// kernels may, arm64 ones do not so far. Asked once, of memlive's own memory:
/// a page just mapped and written reads soft-dirty in pagemap where the kernel
/// keeps the bits, and never where it does not.
pub fn soft_dirty_supported() -> bool {
    static SUPPORTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SUPPORTED.get_or_init(|| {
        // SAFETY: the page is mapped, writable and ours.
        let write = |page: *mut libc::c_void| unsafe { std::ptr::write_volatile(page.cast::<u8>(), 1) };
        entry_of_own_page(write).is_some_and(|entry| entry & ENTRY_SOFT_DIRTY != 0)
    })
}

/// Whether the entries of pagemap tell guard pages. Asked once, of memlive's own
/// memory, one page of which is made a guard page.
fn entries_tell_guards() -> bool {
    /// From include/uapi/asm-generic/mman-common.h.
    const MADV_GUARD_INSTALL: libc::c_int = 102;
    static TELL: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *TELL.get_or_init(|| {
        // SAFETY: the page is mapped and ours. A kernel without guard pages refuses
        // the advice, and the entry then has no bit set.
        let guard = |page| _ = unsafe { libc::madvise(page, PAGE_SIZE as usize, MADV_GUARD_INSTALL) };
        entry_of_own_page(guard).is_some_and(|entry| entry & ENTRY_GUARD != 0)
    })
}

/// Bits of an entry of pagemap (Documentation/admin-guide/mm/pagemap.rst).
const ENTRY_SOFT_DIRTY: u64 = 1 << 55;
const ENTRY_GUARD: u64 = 1 << 58;
/// The page is a file's, or shared memory's.
const ENTRY_FILE: u64 = 1 << 61;
/// The page is the page of zeros: memlive's own mark, in a bit that the kernel leaves
/// at 0 (see [`mark_zeros`]).
const ENTRY_ZERO: u64 = 1 << 60;
pub(crate) const PM_PRESENT: u64 = 1 << 63;
/// This process alone maps the page's frame.
pub(crate) const PM_EXCLUSIVE: u64 = 1 << 56;
/// The number of the frame that holds the page, which only CAP_SYS_ADMIN sees.
pub(crate) const PM_PFN: u64 = (1 << 55) - 1;

// Values from include/uapi/linux/fs.h.
const PAGE_IS_FILE: u64 = 1 << 2;
const PAGE_IS_PRESENT: u64 = 1 << 3;
const PAGE_IS_SWAPPED: u64 = 1 << 4;
const PAGE_IS_PFNZERO: u64 = 1 << 5;
const PAGE_IS_HUGE: u64 = 1 << 6;
const PAGE_IS_SOFT_DIRTY: u64 = 1 << 7;
const PAGE_IS_GUARD: u64 = 1 << 8;

/// `_IOWR('f', 16, struct pm_scan_arg)`: direction bits 3 (read and write),
/// a 96-byte argument, type 'f', number 16.
const PAGEMAP_SCAN: libc::c_ulong = (3 << 30) | (96 << 16) | ((b'f' as libc::c_ulong) << 8) | 16;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct PageRegion {
    start: u64,
    end: u64,
    categories: u64,
}

#[repr(C)]
#[derive(Default)]
struct PmScanArg {
    size: u64,
    flags: u64,
    start: u64,
    end: u64,
    walk_end: u64,
    vec: u64,
    vec_len: u64,
    max_pages: u64,
    category_inverted: u64,
    category_mask: u64,
    category_anyof_mask: u64,
    return_mask: u64,
}

/// Pages that matter: anything present or swapped out, and guard pages where
/// the kernel can tell them (see [`method_for`]). Pages in none of these states
/// were never touched, and are left out of the result so that untouched memory
/// costs nothing to report.
const ANY_OF: u64 = PAGE_IS_PRESENT | PAGE_IS_SWAPPED;
/// Categories reported back, besides guard pages. Soft-dirty only while write
/// heat is collected (see [`PageScanner::set_soft_dirty`]): until memlive clears
/// the bits, every page the program ever wrote is soft-dirty, and reporting that
/// would only split otherwise identical runs.
const RETURNED: u64 = PAGE_IS_PRESENT | PAGE_IS_SWAPPED | PAGE_IS_FILE | PAGE_IS_PFNZERO | PAGE_IS_HUGE;

/// How long to wait before the page map is asked again about pages that may be on
/// the move: at first, and at most. Each time it is twice as long.
const FIRST_NAP: Duration = Duration::from_micros(20);
const LAST_NAP: Duration = Duration::from_millis(30);

/// How long [`PageScanner::settle`] may take in all while the program's threads
/// stand still for it.
pub(crate) const PATIENCE_WHILE_STOPPED: Duration = Duration::from_millis(25);

/// Runs are collected this many at a time per ioctl call.
const REGIONS_PER_CALL: usize = 4096;
/// Raw pagemap entries are read this many at a time (512 KiB of entries).
const RAW_ENTRIES_PER_READ: usize = 65536;

fn flags_from_categories(c: u64) -> PageFlags {
    let mut f = 0;
    let mut set = |cat: u64, bit: u8| {
        if c & cat != 0 {
            f |= bit;
        }
    };
    set(PAGE_IS_PRESENT, PageFlags::PRESENT);
    set(PAGE_IS_SWAPPED, PageFlags::SWAPPED);
    set(PAGE_IS_FILE, PageFlags::FILE);
    set(PAGE_IS_PFNZERO, PageFlags::ZERO);
    set(PAGE_IS_HUGE, PageFlags::HUGE);
    set(PAGE_IS_SOFT_DIRTY, PageFlags::SOFT_DIRTY);
    set(PAGE_IS_GUARD, PageFlags::GUARD);
    PageFlags::of(f)
}

/// Marks those of `entries`, of the pages from `start` on, that are the page of zeros
/// ([`ENTRY_ZERO`]). `tid` is a thread that has the memory. Fails if the kernel does
/// not tell.
///
/// An entry leaves open what the page is if it says neither that it is a file's nor
/// that this process alone has it. Memory that was shared by a fork is like that too.
/// `move_pages` moves no page if it is given no place to move it to. It says where
/// each page is, and that the page of zeros is nowhere (EFAULT). The same goes for a
/// device's memory, which is no RAM either. It takes 0.3 µs a page.
fn mark_zeros(tid: u32, start: u64, entries: &mut [[u8; 8]]) -> io::Result<()> {
    /// Pages asked about at once.
    const AT_ONCE: usize = 1024;
    let open = |entry: &[u8; 8]| {
        u64::from_le_bytes(*entry) & (PM_PRESENT | ENTRY_FILE | PM_EXCLUSIVE | ENTRY_GUARD) == PM_PRESENT
    };
    let pages: Vec<usize> = (0..entries.len()).filter(|&i| open(&entries[i])).collect();
    for pages in pages.chunks(AT_ONCE) {
        let addrs: Vec<u64> = pages.iter().map(|&i| start + i as u64 * PAGE_SIZE).collect();
        let mut answers = vec![0i32; pages.len()];
        let nowhere = std::ptr::null::<i32>();
        // SAFETY: the kernel reads as many addresses as it is told, and writes as many
        // answers. It moves nothing.
        let r = unsafe {
            libc::syscall(libc::SYS_move_pages, tid, addrs.len(), addrs.as_ptr(), nowhere, answers.as_mut_ptr(), 0)
        };
        if r != 0 {
            return Err(io::Error::last_os_error());
        }
        for (&i, _) in pages.iter().zip(&answers).filter(|(_, answer)| **answer == -libc::EFAULT) {
            entries[i] = (u64::from_le_bytes(entries[i]) | ENTRY_ZERO).to_le_bytes();
        }
    }
    Ok(())
}

/// Whether memlive can tell the page of zeros from memory that takes RAM on this
/// kernel, by one method or the other.
pub fn tells_zeros() -> bool {
    // The kernel answers for an address without memory too, or not at all.
    scans_quickly() || mark_zeros(std::process::id(), 0, &mut [PM_PRESENT.to_le_bytes()]).is_ok()
}

/// Decodes one raw pagemap entry (Documentation/admin-guide/mm/pagemap.rst):
/// bit 63 present, 62 swapped, 61 file-page or shared-anonymous, 58 guard
/// region, 55 soft-dirty (kept only if `soft_dirty`); and memlive's mark of the page
/// of zeros. Huge pages cannot be recognised this way without root, so the fallback
/// never reports them.
fn flags_from_entry(e: u64, soft_dirty: bool) -> PageFlags {
    let mut f = 0;
    if soft_dirty && e & ENTRY_SOFT_DIRTY != 0 && e & (3 << 62) != 0 {
        f |= PageFlags::SOFT_DIRTY;
    }
    if e & (1 << 63) != 0 {
        f |= PageFlags::PRESENT;
    }
    if e & (1 << 62) != 0 {
        f |= PageFlags::SWAPPED;
    }
    if e & ENTRY_FILE != 0 && f != 0 {
        f |= PageFlags::FILE;
    }
    if e & ENTRY_ZERO != 0 {
        f |= PageFlags::ZERO;
    }
    if e & ENTRY_GUARD != 0 {
        f |= PageFlags::GUARD;
    }
    PageFlags::of(f)
}

/// Appends a run, merging it with the previous one when they touch and
/// share the same flags.
fn push_run(out: &mut Vec<PageRun>, run: PageRun) {
    if let Some(last) = out.last_mut()
        && last.end == run.start
        && last.flags == run.flags
    {
        last.end = run.end;
        return;
    }
    out.push(run);
}

/// Asks with `look` again about the pages of `runs` that seem to be swapped out,
/// until none does or it has asked long enough (see [`PageScanner::settle`]).
fn settle(
    runs: &mut Vec<PageRun>,
    patience: &mut Duration,
    mut look: impl FnMut(u64, u64, &mut Vec<PageRun>) -> io::Result<u64>,
) {
    let swapped = |r: &PageRun| r.flags.has(PageFlags::SWAPPED);
    let (mut nap, mut found) = (FIRST_NAP, Vec::new());
    while nap <= LAST_NAP && nap <= *patience && runs.iter().any(swapped) {
        let began = Instant::now();
        std::thread::sleep(nap);
        for run in std::mem::take(runs) {
            found.clear();
            // Without an answer, what was known stays.
            if swapped(&run) && began.elapsed() < *patience && look(run.start, run.end, &mut found).is_ok() {
                found.drain(..).for_each(|run| push_run(runs, run));
            } else {
                push_run(runs, run);
            }
        }
        *patience = patience.saturating_sub(began.elapsed());
        nap *= 2;
    }
}

/// Opens the page map at `path` for scans with `PAGEMAP_SCAN`. Fails with ESRCH if its process
/// has ended.
///
/// Such a process has no memory, and only newer kernels refuse to open its page map for root.
/// In the older ones that have the ioctl, a scan of it follows a null pointer: the kernel kills
/// the thread that asked, and it stops the whole computer where it is told to stop at its first
/// fault (`kernel.panic_on_oops`). Reading the file is safe everywhere, and gives nothing then.
/// A page map with something to read keeps the memory that it was opened for, so a scan is safe
/// even once the process has ended.
fn open_page_map(path: &Path) -> io::Result<File> {
    let file = File::open(path)?;
    read_entries(&file, 0, &mut [0; 8])?;
    Ok(file)
}

/// Reads the entries of `pagemap` from page `first` on, eight bytes each, of
/// pages below the top of user space. Fails with ESRCH once nothing uses the
/// memory it was opened for.
pub(crate) fn read_entries(pagemap: &File, first: u64, out: &mut [u8]) -> io::Result<usize> {
    match pagemap.read_at(out, first * 8) {
        Ok(0) if !out.is_empty() => Err(io::Error::from_raw_os_error(libc::ESRCH)),
        read => read,
    }
}

/// Reads words from `offset` of `file` on, one of the kernel's files with a word
/// for each page or page frame. `buf` is reused from call to call. Returns how
/// many words there were.
pub(crate) fn read_words(file: &File, buf: &mut Vec<u8>, offset: u64, out: &mut [u64]) -> io::Result<usize> {
    buf.resize(out.len() * 8, 0);
    let words = read_at(file, offset, buf)? / 8;
    for (o, raw) in out.iter_mut().zip(buf[..words * 8].as_chunks::<8>().0) {
        *o = u64::from_le_bytes(*raw);
    }
    Ok(words)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    /// The PAGEMAP_SCAN ioctl (Linux 6.7 and later).
    Scan,
    /// Reading eight bytes per page from the pagemap file.
    Read,
}

impl Method {
    pub fn label(self) -> &'static str {
        match self {
            Method::Scan => "PAGEMAP_SCAN",
            Method::Read => "pagemap read (slow fallback)",
        }
    }
}

/// The method for this kernel, and the category of guard pages if its scans know
/// that. `probe` tries a scan that asks for the category it is given besides the
/// others: a kernel refuses the whole scan if it does not know one of them, and
/// the ioctl is older than guard pages.
///
/// Linux 6.15 tells guard pages in the entries of the file (`entries_tell_guards`)
/// but not in a scan, where they are swapped out. There the file is read.
fn method_for(
    mut probe: impl FnMut(u64) -> io::Result<()>,
    entries_tell_guards: impl FnOnce() -> bool,
) -> io::Result<(Method, u64)> {
    let mut scans = |guards| match probe(guards) {
        Ok(()) => Ok(true),
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOTTY | libc::EINVAL | libc::EOPNOTSUPP)) => Ok(false),
        Err(e) => Err(e),
    };
    Ok(match scans(PAGE_IS_GUARD)? {
        true => (Method::Scan, PAGE_IS_GUARD),
        false if scans(0)? && !entries_tell_guards() => (Method::Scan, 0),
        false => (Method::Read, 0),
    })
}

/// Whether memlive finds the pages in RAM with `PAGEMAP_SCAN` here: a kernel can have
/// it and yet not tell enough by it (see [`method_for`]).
pub fn scans_quickly() -> bool {
    PageScanner::open(std::process::id()).is_ok_and(|scanner| scanner.method() == Method::Scan)
}

/// Where the addresses end that one scan can go over: above all memory that a process
/// can have. `None` where memlive does not scan (see [`Method`]). Asked once.
///
/// The kernel refuses a scan that goes on above the addresses that it gives to
/// programs. Those end at a power of two, which depends on the processor and on how the
/// kernel was built. On x86-64, the last page is left out, and by some kernels the one
/// before it as well.
pub(crate) fn end_of_scans() -> Option<u64> {
    static END: std::sync::OnceLock<Option<u64>> = std::sync::OnceLock::new();
    *END.get_or_init(|| {
        let own = PageScanner::open(std::process::id()).ok();
        let mut scanner = own.filter(|scanner| scanner.method() == Method::Scan)?;
        let mut ends = (32..=57).rev().flat_map(|bits| [0, 1, 2].map(|pages| (1 << bits) - pages * PAGE_SIZE));
        ends.find(|&end| scanner.scan(end - PAGE_SIZE, end, 1, &mut Vec::new()).is_ok())
    })
}

pub struct PageScanner {
    file: File,
    /// A thread that has the memory.
    tid: u32,
    method: Method,
    /// The category of guard pages, or 0 where the kernel does not know it.
    guards: u64,
    regions: Vec<PageRegion>,
    entries: Vec<u8>,
    soft_dirty: bool,
    /// Whether the kernel tells what the page of zeros is, where the file is read: a
    /// kernel built without NUMA does not, nor do many containers let memlive ask.
    zeros_told: bool,
}

impl PageScanner {
    /// Opens the target's pagemap, through a thread that shows its memory
    /// (see [`crate::target::memory_thread`]), and finds out which method
    /// works.
    pub fn open(pid: u32) -> Result<PageScanner> {
        let tid = crate::target::memory_thread(pid);
        let path = crate::target::thread_path(pid, tid, "pagemap");
        let file = open_page_map(&path).with_context(|| format!("cannot open {}", path.display()))?;
        let mut scanner = PageScanner {
            file,
            tid,
            method: Method::Scan,
            guards: 0,
            regions: vec![PageRegion::default(); REGIONS_PER_CALL],
            entries: Vec::new(),
            soft_dirty: false,
            zeros_told: true,
        };
        // Probe with the first page of the address space, which is never
        // mapped: the ioctl succeeds with no runs if the kernel has it.
        let probe = |guards| {
            scanner.guards = guards;
            scanner.scan_ioctl(0, PAGE_SIZE, 0, &mut Vec::new()).map(drop)
        };
        let probed = method_for(probe, entries_tell_guards);
        (scanner.method, scanner.guards) = probed.context("cannot test PAGEMAP_SCAN")?;
        Ok(scanner)
    }

    pub fn method(&self) -> Method {
        self.method
    }

    /// Whether the memory scanned is still in use: if it is, what the scans
    /// until now found is true of it. Takes about 2 µs.
    pub fn in_use(&self) -> bool {
        // Every page below the top of user space has an entry, mapped or not.
        let entry = read_entries(&self.file, 0, &mut [0; 8]);
        !entry.is_err_and(|e| e.raw_os_error() == Some(libc::ESRCH))
    }

    /// The entries of the pages from `start` on, as pagemap has them. Fails with
    /// ESRCH once nothing uses the memory any more.
    pub(crate) fn entries(&self, start: u64, buf: &mut Vec<u8>, out: &mut [u64]) -> io::Result<usize> {
        match read_words(&self.file, buf, start / PAGE_SIZE * 8, out)? {
            0 if !out.is_empty() => Err(io::Error::from_raw_os_error(libc::ESRCH)),
            words => Ok(words),
        }
    }

    /// Uses a specific method, for tests and benchmarks of the fallback.
    pub fn set_method(&mut self, method: Method) {
        self.method = method;
    }

    /// Whether scans report which pages are soft-dirty: written since the
    /// target's soft-dirty bits were last cleared (write heat).
    pub fn set_soft_dirty(&mut self, on: bool) {
        self.soft_dirty = on;
    }

    /// Scans `[start, end)` (page-aligned, below the top of user space),
    /// appending runs to `out`. `PAGEMAP_SCAN` takes several mappings and
    /// the holes between them in one call; reading pagemap costs 8 bytes a
    /// page of a hole too, so a range for it lies inside one mapping (see
    /// [`PageScanner::method`]). Stops early once
    /// `max_pages` pages with some state have been reported (0 means no
    /// limit) and returns the address where the scan stopped, which is `end`
    /// when the whole range was covered. Bounding the work this way bounds
    /// how long the target's memory-map lock is held by one call. Where the
    /// program may end or execute another meanwhile, [`PageScanner::in_use`]
    /// tells whether what was found holds.
    pub fn scan(&mut self, start: u64, end: u64, max_pages: u64, out: &mut Vec<PageRun>) -> io::Result<u64> {
        match self.method {
            Method::Scan => self.scan_ioctl(start, end, max_pages, out),
            Method::Read => self.scan_read(start, end, max_pages, out),
        }
    }

    /// Asks again about the pages of `runs`, which a scan found, that seem to be
    /// swapped out: the kernel may only be moving them. It asks until none does, but
    /// for 40 ms at most and no longer than `patience`, since they may be swapped out
    /// after all. The time that it takes is taken off `patience`.
    pub(crate) fn settle(&mut self, runs: &mut Vec<PageRun>, patience: &mut Duration) {
        settle(runs, patience, |start, end, found| self.scan(start, end, 0, found));
    }

    fn scan_ioctl(&mut self, start: u64, end: u64, max_pages: u64, out: &mut Vec<PageRun>) -> io::Result<u64> {
        let mut pos = start;
        let mut reported = 0u64;
        while pos < end {
            let mut arg = PmScanArg {
                size: std::mem::size_of::<PmScanArg>() as u64,
                start: pos,
                end,
                vec: self.regions.as_mut_ptr() as u64,
                vec_len: self.regions.len() as u64,
                max_pages: if max_pages == 0 { 0 } else { max_pages.saturating_sub(reported).max(1) },
                category_anyof_mask: ANY_OF | self.guards,
                return_mask: RETURNED | self.guards | if self.soft_dirty { PAGE_IS_SOFT_DIRTY } else { 0 },
                ..Default::default()
            };
            // SAFETY: `arg` is a valid pm_scan_arg whose `vec` points to
            // `vec_len` writable page_region structs owned by `self`.
            let n = unsafe { libc::ioctl(self.file.as_raw_fd(), PAGEMAP_SCAN, &mut arg as *mut PmScanArg) };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            let found = &self.regions[..n as usize];
            for r in found {
                reported += (r.end - r.start) / PAGE_SIZE;
                push_run(out, PageRun { start: r.start, end: r.end, flags: flags_from_categories(r.categories) });
            }
            // The kernel collects 512 runs, hands them over and goes on. If it then
            // comes to the end, `walk_end` still says where it handed over the last,
            // which lies before runs that it has found since.
            let walk_end = found.last().map_or(0, |last| last.end).max(arg.walk_end).min(end);
            if walk_end <= pos {
                return Ok(pos);
            }
            pos = walk_end;
            // The kernel stops either because the output array is full (go
            // on) or because max_pages was reached (stop here).
            if max_pages != 0 && reported >= max_pages {
                break;
            }
        }
        Ok(pos)
    }

    fn scan_read(&mut self, start: u64, end: u64, max_pages: u64, out: &mut Vec<PageRun>) -> io::Result<u64> {
        let mut pos = start;
        let mut reported = 0u64;
        while pos < end {
            let pages = ((end - pos) / PAGE_SIZE).min(RAW_ENTRIES_PER_READ as u64) as usize;
            self.entries.resize(pages * 8, 0);
            let n = read_entries(&self.file, pos / PAGE_SIZE, &mut self.entries)?;
            let got = n / 8;
            if got == 0 {
                return Ok(pos);
            }
            let entries = self.entries[..got * 8].as_chunks_mut::<8>().0;
            if self.zeros_told
                && let Err(e) = mark_zeros(self.tid, pos, entries)
            {
                // Once the process has ended, there is nothing to tell.
                self.zeros_told = e.raw_os_error() == Some(libc::ESRCH);
            }
            for (i, raw) in entries.iter().enumerate() {
                let flags = flags_from_entry(u64::from_le_bytes(*raw), self.soft_dirty);
                if !flags.is_empty() {
                    let page = pos + i as u64 * PAGE_SIZE;
                    push_run(out, PageRun { start: page, end: page + PAGE_SIZE, flags });
                    reported += 1;
                }
            }
            pos += got as u64 * PAGE_SIZE;
            if max_pages != 0 && reported >= max_pages {
                break;
            }
        }
        Ok(pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioctl_number_matches_the_kernel_header() {
        // _IOWR('f', 16, struct pm_scan_arg) as computed by the C macros.
        assert_eq!(PAGEMAP_SCAN, 0xc060_6610);
        assert_eq!(std::mem::size_of::<PmScanArg>(), 96);
        assert_eq!(std::mem::size_of::<PageRegion>(), 24);
    }

    /// The page map of a process that has ended is never scanned: in Linux 6.12 the kernel
    /// has a fault there. The process is not reaped yet, so its files in `/proc` still exist.
    #[test]
    fn a_process_that_has_ended_is_not_scanned() {
        let mut child = std::process::Command::new("true").spawn().expect("starting true");
        let pid = child.id();
        // SAFETY: `info` is written by the kernel, and the child stays there to be waited for.
        let ended = unsafe {
            let mut info: libc::siginfo_t = std::mem::zeroed();
            libc::waitid(libc::P_PID, pid, &mut info, libc::WEXITED | libc::WNOWAIT)
        };
        assert_eq!(ended, 0, "{}", io::Error::last_os_error());
        let opened = PageScanner::open(pid).err().expect("a process without memory was scanned");
        let why = opened.root_cause().downcast_ref::<io::Error>().and_then(io::Error::raw_os_error);
        // Such files in `/proc` belong to root.
        let expected = if mlv_testkit::is_root() { libc::ESRCH } else { libc::EACCES };
        assert_eq!(why, Some(expected), "{opened:#}");
        child.wait().expect("waiting for true");
    }

    /// A kernel that has the ioctl, but no category for guard pages, refuses
    /// every scan that asks for them. The others it does.
    #[test]
    fn the_ioctl_is_used_without_a_category_that_the_kernel_does_not_know() {
        let kernel = |refused: &'static [u64], errno: i32| {
            move |guards: u64| match refused.contains(&guards) {
                true => Err(io::Error::from_raw_os_error(errno)),
                false => Ok(()),
            }
        };
        let (none, guards, both) = (&[], &[PAGE_IS_GUARD], &[PAGE_IS_GUARD, 0]);
        assert_eq!(method_for(kernel(none, 0), || true).unwrap(), (Method::Scan, PAGE_IS_GUARD));
        assert_eq!(method_for(kernel(guards, libc::EINVAL), || false).unwrap(), (Method::Scan, 0));
        // It would call them swapped out, and the file has the right word.
        assert_eq!(method_for(kernel(guards, libc::EINVAL), || true).unwrap(), (Method::Read, 0));
        assert_eq!(method_for(kernel(both, libc::ENOTTY), || false).unwrap(), (Method::Read, 0));
        assert!(method_for(kernel(both, libc::EPERM), || false).is_err(), "no scan would work");
    }

    #[test]
    fn decodes_raw_entries() {
        assert_eq!(flags_from_entry(1 << 63, false), PageFlags(PageFlags::PRESENT));
        assert_eq!(flags_from_entry((1 << 63) | (1 << 61), false), PageFlags(PageFlags::PRESENT | PageFlags::FILE));
        assert_eq!(flags_from_entry(1 << 61, false), PageFlags(0), "file bit alone means nothing");
        assert_eq!(flags_from_entry(1 << 62, false), PageFlags(PageFlags::SWAPPED));
        let dirty = (1 << 63) | (1 << 55);
        assert_eq!(flags_from_entry(dirty, false), PageFlags(PageFlags::PRESENT), "only while heat is collected");
        assert_eq!(flags_from_entry(dirty, true), PageFlags(PageFlags::PRESENT | PageFlags::SOFT_DIRTY));
        let zero = PageFlags(PageFlags::PRESENT | PageFlags::ZERO);
        assert_eq!(flags_from_entry((1 << 63) | ENTRY_ZERO, false), zero);
    }

    /// Memory that a program only read is the page of zeros, by both methods, also
    /// where a fork shares the program's other pages: a page of zeros that it wrote
    /// itself is its own.
    #[test]
    fn memory_only_read_is_the_page_of_zeros_by_both_methods() {
        const PART: usize = 700;
        let size = 3 * PART * PAGE_SIZE as usize;
        let (access, flags) = (libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS);
        // SAFETY: a new mapping of this test's own, which is unmapped at its end.
        let mapping = unsafe { libc::mmap(std::ptr::null_mut(), size, access, flags, -1, 0) };
        assert_ne!(mapping, libc::MAP_FAILED);
        let page = |i: usize| mapping.cast::<u8>().wrapping_add(i * PAGE_SIZE as usize);
        for i in 0..PART {
            // SAFETY: inside that mapping. The third part is not touched.
            unsafe {
                page(i).read_volatile();
                page(PART + i).write_volatile(0);
            }
        }
        let found = |pid: u32, method| {
            let mut scanner = PageScanner::open(pid).unwrap();
            scanner.set_method(method);
            let mut runs = Vec::new();
            scanner.scan(mapping as u64, mapping as u64 + size as u64, 0, &mut runs).unwrap();
            assert!(scanner.zeros_told, "the kernel does not tell the page of zeros");
            let count = |zero| {
                let of = |r: &&PageRun| r.flags.has(PageFlags::PRESENT) && r.flags.has(PageFlags::ZERO) == zero;
                runs.iter().filter(of).map(|r| (r.end - r.start) / PAGE_SIZE).sum::<u64>()
            };
            (count(true), count(false))
        };
        let methods = [Method::Read].into_iter().chain(scans_quickly().then_some(Method::Scan));
        let all = (PART as u64, PART as u64);
        for method in methods.clone() {
            assert_eq!(found(std::process::id(), method), all, "{method:?}");
        }
        // SAFETY: the child waits until it is killed.
        let child = unsafe { libc::fork() };
        if child == 0 {
            loop {
                // SAFETY: a plain system call.
                unsafe { libc::pause() };
            }
        }
        let shared: Vec<_> =
            methods.map(|method| (method, [std::process::id(), child as u32].map(|p| found(p, method)))).collect();
        // SAFETY: ends the child made above, then unmaps the mapping made above, which
        // nothing uses any more.
        unsafe {
            libc::kill(child, libc::SIGKILL);
            libc::waitpid(child, std::ptr::null_mut(), 0);
            libc::munmap(mapping, size);
        }
        for (method, found) in shared {
            assert_eq!(found, [all, all], "{method:?}, shared by a fork");
        }
    }

    /// The kernel reports a guard page as swapped out and soft-dirty too, by
    /// both methods.
    #[test]
    fn a_guard_page_is_reported_as_nothing_else() {
        let guard = PageFlags(PageFlags::GUARD);
        assert_eq!(flags_from_entry((1 << 62) | (1 << 58) | (1 << 55), true), guard);
        assert_eq!(flags_from_categories(PAGE_IS_GUARD | PAGE_IS_SWAPPED | PAGE_IS_SOFT_DIRTY), guard);
        assert_eq!(flags_from_categories(PAGE_IS_SWAPPED), PageFlags(PageFlags::SWAPPED));
    }

    /// Every second page of a mapping is one run each, far more than the kernel
    /// collects before it hands them over.
    #[test]
    fn a_scan_finds_each_of_many_runs_once() {
        const ALL: usize = 3000;
        let (size, access) = (ALL * PAGE_SIZE as usize, libc::PROT_READ | libc::PROT_WRITE);
        let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
        // SAFETY: a new mapping of this test's own, which is unmapped at its end.
        let mapping = unsafe { libc::mmap(std::ptr::null_mut(), size, access, flags, -1, 0) };
        assert_ne!(mapping, libc::MAP_FAILED);
        // SAFETY: that mapping. A huge page would be one run.
        unsafe { libc::madvise(mapping, size, libc::MADV_NOHUGEPAGE) };
        for page in (0..ALL).step_by(2) {
            // SAFETY: inside that mapping.
            unsafe { mapping.cast::<u8>().add(page * PAGE_SIZE as usize).write_volatile(1) };
        }
        let (start, end) = (mapping as u64, mapping as u64 + size as u64);
        let mut scanner = PageScanner::open(std::process::id()).unwrap();
        // All at once, in three parts, and with a limit that is reached at the end.
        for most in [0, 700, 1500] {
            let (mut runs, mut at) = (Vec::new(), start);
            while at < end {
                let stopped = scanner.scan(at, end, most, &mut runs).unwrap();
                assert!(stopped > at, "{stopped:x} {at:x}");
                at = stopped;
            }
            let found: Vec<u64> = runs.iter().map(|run| (run.start - start) / PAGE_SIZE).collect();
            assert_eq!(found, (0..ALL as u64).step_by(2).collect::<Vec<u64>>(), "{most} at a time");
        }
        // SAFETY: the mapping made above, which nothing uses any more.
        unsafe { libc::munmap(mapping, size) };
    }

    /// One scan goes over all memory that a process has, from its first mapping to its
    /// stack, and the kernel would let none go on.
    #[test]
    fn a_scan_can_go_over_all_addresses() {
        let Some(end) = end_of_scans() else { return assert!(!scans_quickly()) };
        let mut scanner = PageScanner::open(std::process::id()).unwrap();
        let (own, mut runs, mut at) = (Box::new(1u8), Vec::new(), 0);
        while at < end {
            at = scanner.scan(at, end, 4096, &mut runs).unwrap();
        }
        let on_stack = 1u8;
        for addr in [&raw const *own as u64, &raw const on_stack as u64, end_of_scans as *const () as u64] {
            assert!(runs.iter().any(|run| (run.start..run.end).contains(&addr)), "{addr:#x} below {end:#x}");
        }
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        let ends = maps.lines().map(|line| line.split(['-', ' ']).nth(1).unwrap());
        let last = ends.map(|end| u64::from_str_radix(end, 16).unwrap()).filter(|&end| end < 1 << 63).max();
        assert!(last.is_some_and(|last| last <= end), "{last:x?} below {end:#x}");
        assert!(scanner.scan(0, end + 4 * PAGE_SIZE, 1, &mut Vec::new()).is_err(), "{end:#x}");
    }

    #[test]
    fn merges_adjacent_identical_runs() {
        let p = PageFlags(PageFlags::PRESENT);
        let mut v = Vec::new();
        push_run(&mut v, PageRun { start: 0, end: 4096, flags: p });
        push_run(&mut v, PageRun { start: 4096, end: 8192, flags: p });
        push_run(&mut v, PageRun { start: 8192, end: 12288, flags: PageFlags(PageFlags::SWAPPED) });
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].end, 8192);
    }

    /// A page that the kernel is moving is back after a moment, and only this page is
    /// asked about again. One that is swapped out is not, and is not waited for much
    /// longer. If the page map does not answer, or there is no time, what was known
    /// stays.
    #[test]
    fn what_seems_to_be_swapped_out_is_looked_at_again() {
        let run = |start, end, flags| PageRun { start, end, flags: PageFlags(flags) };
        const HERE: u8 = PageFlags::PRESENT;
        let found = || vec![run(0, 4, HERE), run(4, 5, PageFlags::SWAPPED), run(5, 9, HERE), run(12, 13, HERE)];
        let settled = |back_at: u32, answers: bool, mut patience: Duration| {
            let (mut runs, mut looks) = (found(), 0);
            settle(&mut runs, &mut patience, |start, end, out| {
                assert_eq!((start, end), (4, 5));
                looks += 1;
                if !answers {
                    return Err(io::Error::from_raw_os_error(libc::ESRCH));
                }
                push_run(out, run(start, end, if looks < back_at { PageFlags::SWAPPED } else { HERE }));
                Ok(end)
            });
            (runs, looks, patience)
        };
        let all = Duration::from_secs(10);
        let (runs, looks, left) = settled(3, true, all);
        assert_eq!((runs, looks), (vec![run(0, 9, HERE), run(12, 13, HERE)], 3));
        assert!(left < all);
        for answers in [true, false] {
            let (runs, looks, left) = settled(u32::MAX, answers, all);
            // It naps 11 times, the last time for 20 ms.
            assert_eq!((runs, looks), (found(), 11));
            assert!(left < all);
        }
        assert_eq!(settled(1, true, Duration::ZERO), (found(), 0, Duration::ZERO));
    }
}
