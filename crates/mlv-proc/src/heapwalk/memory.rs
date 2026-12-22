//! Reading the program's memory: a window that reads many chunk headers
//! in one system call, and the words read from it.

use std::time::Instant;

use anyhow::Result;
use mlv_core::memory::MemoryReader;
use mlv_core::walk::DOES_NOT_FIT;

use crate::heapwalk::{Budget, STEPS_PER_CLOCK, Spent, WINDOW};

/// Reads memory through a window, so that walking chunk headers one after
/// the other costs one system call per window, not per chunk. It also
/// keeps the walk's [`Budget`].
pub(super) struct Window<'a> {
    pub(super) mem: &'a dyn MemoryReader,
    base: u64,
    buf: Vec<u8>,
    pub(super) budget: Budget,
}

impl<'a> Window<'a> {
    pub(super) fn new(mem: &'a dyn MemoryReader, budget: Budget) -> Window<'a> {
        Window { mem, base: 0, buf: Vec::new(), budget }
    }

    /// The word at `addr`, from the window, which moves there first if it
    /// lies elsewhere.
    pub(super) fn u64(&mut self, addr: u64) -> Option<u64> {
        if !self.holds(addr) {
            // From a boundary on, for the words shortly before this one. A heap
            // starts anywhere between two, and nothing is read from an address
            // that is not mapped: then from the word on. Read on its own, each
            // word up to the next boundary would take two system calls.
            self.move_to(addr & !(WINDOW - 1));
            if !self.holds(addr) {
                self.move_to(addr);
            }
        }
        self.held(addr)
    }

    /// The word at `addr`, from the window when it holds it, else read on
    /// its own: for words far apart, where moving the window would read
    /// 64 KiB for each.
    pub(super) fn word(&mut self, addr: u64) -> Option<u64> {
        if self.holds(addr) {
            return self.held(addr);
        }
        let mut b = [0u8; 8];
        (self.read(addr, &mut b) == 8).then(|| u64::from_le_bytes(b))
    }

    /// The first two words of each of `pages`, zeros where they cannot be read.
    pub(super) fn heads(&mut self, pages: &[u64]) -> Vec<[u64; 2]> {
        self.budget.until_clock = 0;
        let mut heads = vec![0; pages.len() * 16];
        self.mem.read_each(pages, &mut heads);
        heads.as_chunks::<16>().0.iter().map(|b| [word(b, 0), word(b, 8)]).collect()
    }

    /// The parts of `[start, end)` that the program wrote, all of it where that
    /// is not known (see [`MemoryReader::written`]).
    pub(super) fn written(&mut self, start: u64, end: u64) -> Vec<(u64, u64)> {
        self.budget.until_clock = 0;
        self.mem.written(start, end).unwrap_or_else(|| vec![(start, end)])
    }

    /// Whether the word at `addr` is in the window. One that would end past the
    /// top of the address space never is: the program's records can hold any
    /// address.
    fn holds(&self, addr: u64) -> bool {
        let end = self.base.saturating_add(self.buf.len() as u64);
        addr >= self.base && addr.checked_add(8).is_some_and(|word_end| word_end <= end)
    }

    /// The word at `addr`, if the window holds it.
    fn held(&self, addr: u64) -> Option<u64> {
        let at = addr.checked_sub(self.base)? as usize;
        let b = self.buf.get(at..at.checked_add(8)?)?;
        Some(u64::from_le_bytes(b.try_into().expect("8 bytes")))
    }

    /// Moves the window to `base`, as far as memory can be read from there on.
    fn move_to(&mut self, base: u64) {
        let mut buf = std::mem::take(&mut self.buf);
        buf.resize(WINDOW.min(u64::MAX - base) as usize, 0);
        let n = self.read(base, &mut buf);
        buf.truncate(n);
        (self.base, self.buf) = (base, buf);
    }

    /// Reads the program's memory at `addr`, and returns how many bytes it
    /// could. A read takes as long as many steps of a walk, so the next step
    /// looks at the clock: between two readings of it, as many reads as steps
    /// would keep the program stopped far beyond the walk's budget.
    fn read(&mut self, addr: u64, buf: &mut [u8]) -> usize {
        self.budget.until_clock = 0;
        self.mem.read(addr, buf).unwrap_or(0)
    }

    /// Counts one step of a walk along chunks, at `p`: an error once the
    /// walk's budget has run out, here or before. The clock is read at the
    /// first step, after each read of the program's memory, and every
    /// [`STEPS_PER_CLOCK`] steps; the steps end at the budget's share for
    /// them, `steps_until`.
    pub(super) fn step(&mut self, p: u64) -> Result<(), String> {
        let b = &mut self.budget;
        if b.spent_at.is_none() {
            b.steps_left = b.steps_left.saturating_sub(1);
            let late = match b.until_clock.checked_sub(1) {
                Some(n) => {
                    b.until_clock = n;
                    false
                }
                None => {
                    b.until_clock = STEPS_PER_CLOCK - 1;
                    Instant::now() >= b.steps_until
                }
            };
            if late {
                b.spent_at = Some((p, Spent::Time));
            } else if b.steps_left == 0 {
                b.spent_at = Some((p, Spent::Steps));
            }
        }
        match b.spent_at {
            None => Ok(()),
            Some((at, Spent::Time)) if at == p => Err(format!("{DOES_NOT_FIT} {} (memlive got to {p:#x})", b.time())),
            Some((at, Spent::Steps)) if at == p => Err(format!(
                "it is damaged at {p:#x} (memlive gave up there after twice as many steps as there can be chunks)"
            )),
            Some((at, _)) => Err(format!("{} (memlive got to {at:#x})", b.left_out())),
        }
    }

    /// Whether the walk's budget has run out.
    pub(super) fn spent(&self) -> bool {
        self.budget.spent_at.is_some()
    }
}

pub(super) fn read_bytes(mem: &dyn MemoryReader, addr: u64, n: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; n];
    (mem.read(addr, &mut buf).ok()? == n).then_some(buf)
}

pub(super) fn word(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("8 bytes"))
}
