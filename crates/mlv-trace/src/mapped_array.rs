//! Array maps that the kernel side writes and the user side polls, read where
//! the kernel maps them into this process's memory.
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
use aya::Pod;
use aya::maps::{Array, IterableMap, Map, MapData};

/// An array map created with `BPF_F_MMAPABLE`, mapped read-only. Its values
/// are read as words of 64 bits, of which `V` has one or more.
pub(crate) struct MappedArray<V: Pod = u64> {
    words: *const AtomicU64,
    /// How many words there are.
    len: u32,
    bytes: usize,
    /// Keeps the map open while it is mapped.
    _map: Array<MapData, V>,
}

// SAFETY: the mapping is only read, by atomic loads, and lives as long as
// the value, whichever thread holds it.
unsafe impl<V: Pod> Send for MappedArray<V> {}
// SAFETY: as above.
unsafe impl<V: Pod> Sync for MappedArray<V> {}

impl<V: Pod> MappedArray<V> {
    pub(crate) fn new(map: Map) -> Result<MappedArray<V>> {
        const { assert!(size_of::<V>().is_multiple_of(8), "the kernel rounds a value up to whole words") };
        let array = Array::<_, V>::try_from(map)?;
        let len = array.len() * (size_of::<V>() / 8) as u32;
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

    /// The word at `index`, 0 past the end.
    pub(crate) fn get(&self, index: u32) -> u64 {
        if index >= self.len {
            return 0;
        }
        // SAFETY: within the mapping, which lives as long as `self`; the
        // kernel side writes whole aligned words.
        unsafe { (*self.words.add(index as usize)).load(Ordering::Relaxed) }
    }
}

impl<V: Pod> Drop for MappedArray<V> {
    fn drop(&mut self) {
        // SAFETY: the mapping `new` made, unmapped once.
        unsafe { libc::munmap(self.words as *mut libc::c_void, self.bytes) };
    }
}
