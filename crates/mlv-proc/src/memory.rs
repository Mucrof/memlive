//! Reading the target's memory with `process_vm_readv`.

use std::io;
use std::sync::Mutex;

use mlv_core::memory::MemoryReader;
use mlv_core::pages::{PAGE_SIZE, PageFlags, PageRun};

use crate::pagemap::{Method, PageScanner};
use crate::target;
use crate::written::{ByThread, Bytes};

/// The most pages [`ProcessMemory::written`] looks at in one range through
/// the page map's slow fallback (kernels before 6.7), which reads eight
/// bytes per page: 1 GiB of address space, 2 MiB read.
const WRITTEN_READ_PAGES: u64 = 1 << 18;

/// Reads another process's memory. This needs ptrace *attach* access: with
/// Yama `ptrace_scope=1` (Ubuntu's default) only for our own children or as
/// root. Reading never changes the target's memory, but it is not free of
/// side effects: reading a page that is not resident makes the kernel fault
/// it in (a zero page, a page-cache page, or a swap-in). The hex view
/// therefore only reads pages the residency scan reports as present.
pub struct ProcessMemory {
    pid: u32,
    /// The program's page map, opened the first time [`MemoryReader::written`]
    /// is asked (`None` inside when it could not be).
    pages: Mutex<Option<Option<PageScanner>>>,
    /// The thread read by once the main thread has let go of the memory
    /// (see [`ProcessMemory::read_by_thread`]), with its start time.
    thread: Mutex<Option<(u32, u64)>>,
}

impl ProcessMemory {
    pub fn new(pid: u32) -> ProcessMemory {
        ProcessMemory { pid, pages: Mutex::new(None), thread: Mutex::new(None) }
    }

    /// Reads as [`MemoryReader::read`], with the kernel's error, which
    /// [`explain`] puts in words.
    pub(crate) fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        match read_by(self.pid, addr, buf) {
            Err(e) if e.raw_os_error() == Some(libc::ESRCH) => self.read_by_thread(addr, buf),
            read => read,
        }
    }

    /// What [`PageScanner::scan`] finds in the program's page map, and where it
    /// stopped, if the map can be read by a method that `will_do`. The map is
    /// opened once and kept, until the program executes another and so has
    /// other memory.
    fn scan_pages(
        &self,
        start: u64,
        end: u64,
        max_pages: u64,
        will_do: impl Fn(Method) -> bool,
    ) -> Option<(u64, Vec<PageRun>)> {
        let mut pages = self.pages.lock().unwrap_or_else(|e| e.into_inner());
        for _ in 0..2 {
            let scanner = pages.get_or_insert_with(|| PageScanner::open(self.pid).ok()).as_mut()?;
            if !will_do(scanner.method()) {
                return None;
            }
            let mut runs = Vec::new();
            let stopped = scanner.scan(start, end, max_pages, &mut runs);
            // Memory let go shows no pages, or fails.
            if !runs.is_empty() || scanner.in_use() {
                return stopped.ok().map(|at| (at, runs));
            }
            *pages = None;
        }
        None
    }

    /// Reads by the id of a thread that holds the memory, once the read by
    /// the pid failed as the process had ended or its main thread had let
    /// go of the memory (see [`target::memory_thread`]). An id names its
    /// thread while the thread runs, and may name another process once it
    /// has exited: a read is kept only if the thread has, after it, the
    /// start time it had when chosen (see [`target::thread_started`]).
    /// Another thread is chosen when not, twice at most. The thread chosen
    /// is kept for the reads after.
    fn read_by_thread(&self, addr: u64, buf: &mut [u8]) -> io::Result<usize> {
        let mut kept = self.thread.lock().unwrap_or_else(|e| e.into_inner());
        for _ in 0..3 {
            let (tid, start) = match *kept {
                Some(chosen) => chosen,
                None => match target::memory_thread(self.pid) {
                    tid if tid == self.pid => break,
                    tid => match target::thread_started(self.pid, tid) {
                        Some(start) => (tid, start),
                        None => continue,
                    },
                },
            };
            let read = read_by(tid, addr, buf);
            let gone = read.as_ref().is_err_and(|e| e.raw_os_error() == Some(libc::ESRCH));
            if !gone && target::thread_started(self.pid, tid) == Some(start) {
                *kept = Some((tid, start));
                return read;
            }
            *kept = None;
        }
        Err(io::Error::from_raw_os_error(libc::ESRCH))
    }
}

/// Reads `buf.len()` bytes at `addr` of the memory of the process or
/// thread whose id is `id`, with `process_vm_readv`.
fn read_by(id: u32, addr: u64, buf: &mut [u8]) -> io::Result<usize> {
    let local = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
    let remote = libc::iovec { iov_base: addr as *mut libc::c_void, iov_len: buf.len() };
    // SAFETY: `local` describes `buf`, which is valid and writable for its
    // length; `remote` is only interpreted by the kernel in the target's
    // address space.
    let n = unsafe { libc::process_vm_readv(id as libc::pid_t, &local, 1, &remote, 1, 0) };
    crate::rest::touched();
    if n >= 0 { Ok(n as usize) } else { Err(io::Error::last_os_error()) }
}

/// What an error of reading a program's memory means.
pub(crate) fn explain(err: &io::Error) -> String {
    match err.raw_os_error() {
        Some(libc::EPERM) => {
            "memlive cannot read memory contents. This needs root, or a program that you started with `memlive run`"
                .to_string()
        }
        Some(libc::EFAULT) => "address not readable".to_string(),
        Some(libc::ESRCH) => "the process has exited".to_string(),
        _ => err.to_string(),
    }
}

impl MemoryReader for ProcessMemory {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize, String> {
        self.read_bytes(addr, buf).map_err(|e| explain(&e))
    }

    /// In one system call, at up to 1024 places.
    fn read_each(&self, at: &[u64], buf: &mut [u8]) {
        let each = (buf.len() / at.len().max(1)) as u64;
        let places: Vec<(u64, u64)> = at.iter().map(|&at| (at, at.saturating_add(each))).collect();
        // The thread that reads since the main thread let go of the memory.
        let thread = *self.thread.lock().unwrap_or_else(|e| e.into_inner());
        ByThread(thread.map_or(self.pid, |(tid, _)| tid)).read_ranges(&places, buf);
    }

    /// From the program's page map, which reports pages without touching
    /// them. Through its slow fallback, a range of more than
    /// [`WRITTEN_READ_PAGES`] pages is not looked at (`None`).
    fn written(&self, start: u64, end: u64) -> Option<Vec<(u64, u64)>> {
        let few = end.saturating_sub(start) / PAGE_SIZE <= WRITTEN_READ_PAGES;
        let (stopped, runs) = self.scan_pages(start, end, 0, |method| method == Method::Scan || few)?;
        if stopped < end {
            return None;
        }
        let mut out: Vec<(u64, u64)> = Vec::new();
        for r in runs.into_iter().filter(|r| written(r.flags)) {
            match out.last_mut() {
                Some(last) if last.1 == r.start => last.1 = r.end,
                _ => out.push((r.start, r.end)),
            }
        }
        Some(out)
    }

    /// From the program's page map, through PAGEMAP_SCAN only (kernel 6.7
    /// and later), told to stop at the first page it reports: its slow
    /// fallback reads eight bytes per page up to there.
    fn first_touched(&self, start: u64, end: u64) -> Option<Option<(u64, bool)>> {
        let (stopped, runs) = self.scan_pages(start, end, 1, |method| method == Method::Scan)?;
        match runs.first() {
            Some(r) => Some(Some((r.start.max(start), written(r.flags)))),
            None if stopped >= end => Some(None),
            None => None,
        }
    }
}

/// Whether a page in these states can hold anything but zeros: in RAM,
/// other than the kernel's page of zeros, or swapped out.
fn written(f: PageFlags) -> bool {
    f.has(PageFlags::SWAPPED) || f.has(PageFlags::PRESENT) && !f.has(PageFlags::ZERO)
}
