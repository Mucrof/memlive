//! Access to the contents of the target's memory, for the hex view.

/// Reads bytes of the target's memory. Implemented by the live collector
/// (with `process_vm_readv`) and by a remote viewer, which asks the
/// collecting side for the bytes.
pub trait MemoryReader: Send {
    /// Reads up to `buf.len()` bytes at `addr` and returns how many were
    /// read. Reading stops early at the first unreadable page, so callers
    /// that need byte-exact results should not read across page boundaries.
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize, String>;

    /// Reads the same number of bytes at each of `at` into `buf`, one place's
    /// after the other's: zeros for a place where not all can be read.
    fn read_each(&self, at: &[u64], buf: &mut [u8]) {
        let each = buf.len() / at.len().max(1);
        for (&at, part) in at.iter().zip(buf.chunks_exact_mut(each.max(1))) {
            if self.read(at, part) != Ok(each) {
                part.fill(0);
            }
        }
    }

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

    /// The parts of `[start, end)` to read to see every word there that is
    /// not zero: all of it, unless the reader knows where there are none. Not
    /// the same as [`MemoryReader::written`], which of a mapped file leaves out
    /// the pages the program never touched, whatever the file holds there.
    fn worth_reading(&self, start: u64, end: u64) -> Vec<(u64, u64)> {
        vec![(start, end)]
    }

    /// The first page of `[start, end)` (whole pages, in one mapping) that
    /// the program touched: in RAM, the kernel's page of zeros included, or
    /// swapped out; and whether it can hold anything but zeros (as
    /// [`MemoryReader::written`] says). `Some(None)` when it touched none
    /// there, `None` when that is not known. One question to the kernel,
    /// however far that page is: [`MemoryReader::written`] over the same
    /// range has the kernel look at every page mapped there, and lists each
    /// run of them.
    fn first_touched(&self, start: u64, end: u64) -> Option<Option<(u64, bool)>> {
        let _ = (start, end);
        None
    }
}
