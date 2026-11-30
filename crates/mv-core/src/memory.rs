//! Access to the contents of the target's memory, for the hex view.

/// Reads bytes of the target's memory. Implemented by the live collector
/// (with `process_vm_readv`); later also by recordings that captured a range.
pub trait MemoryReader: Send {
    /// Reads up to `buf.len()` bytes at `addr` and returns how many were
    /// read. Reading stops early at the first unreadable page, so callers
    /// that need byte-exact results should not read across page boundaries.
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize, String>;
}
