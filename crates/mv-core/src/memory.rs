//! Access to the contents of the target's memory, for the hex view.

/// Reads bytes of the target's memory. Implemented by the live collector
/// (with `process_vm_readv`); later also by recordings that captured a range.
pub trait MemoryReader: Send {
    /// Reads up to `buf.len()` bytes at `addr` and returns how many were
    /// read. Reading stops early at the first unreadable page, so callers
    /// that need byte-exact results should not read across page boundaries.
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize, String>;

    /// The parts of `[start, end)` (whole pages) that can hold anything but
    /// zeros, in address order: pages in RAM, other than the kernel's shared
    /// page of zeros, and pages swapped out. `None` when that is not known.
    /// Reading a page the program never touched makes the kernel map one
    /// for the read, with the page tables that takes, charged to the
    /// program for as long as the mapping lives; asking which pages it
    /// touched faults nothing.
    fn written(&self, start: u64, end: u64) -> Option<Vec<(u64, u64)>> {
        let _ = (start, end);
        None
    }
}
