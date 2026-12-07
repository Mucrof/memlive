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

    pub(super) fn u64(&mut self, addr: u64) -> Option<u64> {
        // A word that would end past the top of the address space is no
        // word: the program's records can hold any address.
        let end = addr.checked_add(8)?;
        if addr < self.base || end > self.base.saturating_add(self.buf.len() as u64) {
            self.base = addr & !(WINDOW - 1);
            self.buf.resize(WINDOW as usize, 0);
            let n = self.mem.read(self.base, &mut self.buf).unwrap_or(0);
            self.buf.truncate(n);
            if end > self.base + n as u64 {
                // The window ends at a mapping boundary; read what is
                // asked for alone.
                let mut b = [0u8; 8];
                return (self.mem.read(addr, &mut b) == Ok(8)).then(|| u64::from_le_bytes(b));
            }
        }
        let at = (addr - self.base) as usize;
        Some(u64::from_le_bytes(self.buf[at..at + 8].try_into().expect("8 bytes")))
    }

    /// The word at `addr`, from the window when it holds it, else read on
    /// its own: for words far apart, where moving the window would read
    /// 64 KiB for each.
    pub(super) fn word(&self, addr: u64) -> Option<u64> {
        let end = addr.checked_add(8)?;
        if addr >= self.base && end <= self.base.saturating_add(self.buf.len() as u64) {
            let at = (addr - self.base) as usize;
            return Some(u64::from_le_bytes(self.buf[at..at + 8].try_into().expect("8 bytes")));
        }
        let mut b = [0u8; 8];
        (self.mem.read(addr, &mut b) == Ok(8)).then(|| u64::from_le_bytes(b))
    }

    /// Counts one step of a walk along chunks, at `p`: an error once the
    /// walk's budget has run out, here or before. The clock is read at the
    /// first step and every [`STEPS_PER_CLOCK`] steps after it; the steps
    /// end at the budget's share for them, `steps_until`.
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
            Some((at, Spent::Time)) if at == p => {
                Err(format!("{DOES_NOT_FIT} {}: the time ran out at {p:#x}", b.time()))
            }
            Some((at, Spent::Steps)) if at == p => Err(format!(
                "damaged at {p:#x}, or searched too long: the walk's steps ran out there (twice as many as its memory \
                 holds chunks)"
            )),
            Some((at, _)) => Err(format!("{}, at {at:#x}", b.left_out())),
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
