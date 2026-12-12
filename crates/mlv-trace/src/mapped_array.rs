//! Array maps of `u64` that the kernel side writes and the reader polls,
//! read where the kernel maps them into this process's memory.
//!
//! A lookup by system call raises the processor's count of BPF programs
//! running (`bpf_prog_active`) until it returns, and the kernel skips every
//! tracepoint program that fires on that processor meanwhile: it counts a
//! recursion miss for the program and runs nothing. The reader can be
//! preempted in the lookup, and the system calls the program's threads then
//! make on that processor go unseen, their entry, their exit or both. A load
//! from the mapping is no system call. Without it, lookups of the counters
//! every 50 ms lose some of those calls in most runs of the mmap storm in the
//! emulated arm64 machine (`drift`).

use std::os::fd::{AsFd, AsRawFd};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Result, bail};
use aya::maps::{Array, IterableMap, Map, MapData};

/// An array map of `u64` created with `BPF_F_MMAPABLE`, mapped read-only.
pub(crate) struct MappedArray {
    words: *const AtomicU64,
    len: u32,
    bytes: usize,
    /// Keeps the map open while it is mapped.
    _map: Array<MapData, u64>,
}

// SAFETY: the mapping is only read, by atomic loads, and lives as long as
// the value, whichever thread holds it.
unsafe impl Send for MappedArray {}

impl MappedArray {
    pub(crate) fn new(map: Map) -> Result<MappedArray> {
        let array = Array::<_, u64>::try_from(map)?;
        let len = array.len();
        // SAFETY: sysconf has no preconditions.
        let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap_or(4096).max(1);
        let bytes = (len as usize * 8).div_ceil(page) * page;
        let fd = array.map().fd().as_fd().as_raw_fd();
        // SAFETY: a new shared, read-only mapping of the map's values, which
        // the kernel allows for an array created mappable; it replaces
        // nothing, its address being the kernel's choice.
        let p = unsafe { libc::mmap(std::ptr::null_mut(), bytes, libc::PROT_READ, libc::MAP_SHARED, fd, 0) };
        if p == libc::MAP_FAILED {
            bail!("mapping it into memory: {}", std::io::Error::last_os_error());
        }
        Ok(MappedArray { words: p.cast(), len, bytes, _map: array })
    }

    /// The value at `index`, 0 past the end.
    pub(crate) fn get(&self, index: u32) -> u64 {
        if index >= self.len {
            return 0;
        }
        // SAFETY: within the mapping, which lives as long as `self`; the
        // kernel side writes whole aligned words.
        unsafe { (*self.words.add(index as usize)).load(Ordering::Relaxed) }
    }
}

impl Drop for MappedArray {
    fn drop(&mut self) {
        // SAFETY: the mapping `new` made, unmapped once.
        unsafe { libc::munmap(self.words as *mut libc::c_void, self.bytes) };
    }
}
