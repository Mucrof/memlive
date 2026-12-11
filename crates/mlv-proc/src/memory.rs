//! Reading the target's memory with `process_vm_readv`.

use std::io;
use std::sync::Mutex;

use mlv_core::memory::MemoryReader;
use mlv_core::pages::{PAGE_SIZE, PageFlags};

use crate::pagemap::{Method, PageScanner};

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
}

impl ProcessMemory {
    pub fn new(pid: u32) -> ProcessMemory {
        ProcessMemory { pid, pages: Mutex::new(None) }
    }
}

impl MemoryReader for ProcessMemory {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize, String> {
        if buf.is_empty() {
            return Ok(0);
        }
        let local = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
        let remote = libc::iovec { iov_base: addr as *mut libc::c_void, iov_len: buf.len() };
        // SAFETY: `local` describes `buf`, which is valid and writable for
        // its length; `remote` is only interpreted by the kernel in the
        // target's address space.
        let n = unsafe { libc::process_vm_readv(self.pid as libc::pid_t, &local, 1, &remote, 1, 0) };
        crate::rest::touched();
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = io::Error::last_os_error();
        Err(match err.raw_os_error() {
            Some(libc::EPERM) => {
                "memory contents are not readable: this needs root, or starting the program with `memlive run`"
                    .to_string()
            }
            Some(libc::EFAULT) => "address not readable".to_string(),
            Some(libc::ESRCH) => "the process has exited".to_string(),
            _ => err.to_string(),
        })
    }

    /// From the program's page map, which reports pages without touching
    /// them. Through its slow fallback, a range of more than
    /// [`WRITTEN_READ_PAGES`] pages is not looked at (`None`).
    fn written(&self, start: u64, end: u64) -> Option<Vec<(u64, u64)>> {
        let mut pages = self.pages.lock().unwrap_or_else(|e| e.into_inner());
        let scanner = pages.get_or_insert_with(|| PageScanner::open(self.pid).ok()).as_mut()?;
        if scanner.method() == Method::Read && end.saturating_sub(start) / PAGE_SIZE > WRITTEN_READ_PAGES {
            return None;
        }
        let mut runs = Vec::new();
        if scanner.scan(start, end, 0, &mut runs).ok()? < end {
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
        let mut pages = self.pages.lock().unwrap_or_else(|e| e.into_inner());
        let scanner = pages.get_or_insert_with(|| PageScanner::open(self.pid).ok()).as_mut()?;
        if scanner.method() != Method::Scan {
            return None;
        }
        let mut runs = Vec::new();
        let stopped = scanner.scan(start, end, 1, &mut runs).ok()?;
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
