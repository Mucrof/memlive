//! The times in the records of the preload agent.
//!
//! The agent stamps each record with the monotonic clock that its process has.
//! That is memlive's clock too, unless the process is in another time namespace,
//! as in a container that was saved and restored: its clock went on from where it
//! was, and can be days ahead of the machine's.
//!
//! The program can write to the rings, so a record can hold any time at all. An
//! event of the far future would be held back until then, and one of long ago
//! would come before the start of the session.

use std::cell::{Cell, RefCell};

use mlv_core::heap::FastMap;
use mlv_ebpf_common::agent::RecordHeader;
use mlv_proc::clock::ahead_of_ours;

/// Of how many processes at most the clocks are kept: a record can name any
/// process.
const MOST_PROCESSES: usize = 4096;

/// Puts the times of records on memlive's clock, and between the making of the
/// rings and now.
pub(crate) struct Times {
    clock: fn() -> u64,
    /// When the rings were made.
    from: u64,
    /// What the clock showed last.
    now: Cell<u64>,
    /// How far the clock of each process that wrote a record is ahead of
    /// memlive's, in nanoseconds; and the process asked for last.
    ahead: RefCell<FastMap<u32, i64>>,
    last: Cell<Option<(u32, i64)>>,
    /// The place in each ring of the last record of a start that was seen there.
    starts: RefCell<FastMap<u32, u64>>,
}

impl Times {
    pub fn new(clock: fn() -> u64, from: u64) -> Times {
        let (now, last) = (Cell::new(from), Cell::new(None));
        Times { clock, from, now, ahead: RefCell::default(), last, starts: RefCell::default() }
    }

    /// Corrects the times of `h`, a record that is in its ring already.
    #[inline]
    pub fn correct(&self, h: &mut RecordHeader) {
        let ahead = self.ahead(h.pid);
        for time in [&mut h.entry_ns, &mut h.ts_ns] {
            let at = time.saturating_sub_signed(ahead);
            // The records read together are mostly older than the first look at
            // the clock.
            if at > self.now.get() {
                self.now.set((self.clock)().max(self.from));
            }
            *time = at.clamp(self.from, self.now.get());
        }
    }

    /// The record at the place `at` in ring `ring` says that process `pid` has
    /// just started, or executed another program: it can be in another time
    /// namespace since. The kernel is asked once for each such record. Until the
    /// record's turn comes, it is seen again with each record of the other rings.
    /// Asking each time would take more than 20 s for the 16 384 starts that a
    /// program can write into 256 rings.
    pub fn started(&self, pid: u32, ring: u32, at: u64) {
        if self.starts.borrow_mut().insert(ring, at) != Some(at) {
            self.ahead.borrow_mut().remove(&pid);
            self.last.set(None);
        }
    }

    /// Ring `ring` starts over, for another thread.
    pub fn starts_over(&self, ring: u32) {
        self.starts.borrow_mut().remove(&ring);
    }

    fn ahead(&self, pid: u32) -> i64 {
        if let Some((last, ahead)) = self.last.get()
            && last == pid
        {
            return ahead;
        }
        let mut known = self.ahead.borrow_mut();
        if known.len() >= MOST_PROCESSES {
            known.clear();
        }
        let ahead = *known.entry(pid).or_insert_with(|| ahead_of_ours(pid));
        self.last.set(Some((pid, ahead)));
        ahead
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The clock shows 1000, and the rings were made at 100.
    fn times() -> Times {
        Times::new(|| 1000, 100)
    }

    fn corrected(times: &Times, pid: u32, entry_ns: u64, ts_ns: u64) -> (u64, u64) {
        let mut h = RecordHeader { pid, entry_ns, ts_ns, ..RecordHeader::default() };
        times.correct(&mut h);
        (h.entry_ns, h.ts_ns)
    }

    #[test]
    fn times_stay_between_the_making_of_the_rings_and_now() {
        let (times, own) = (times(), std::process::id());
        assert_eq!(corrected(&times, own, 500, 501), (500, 501));
        assert_eq!(corrected(&times, own, 1000, 1001), (1000, 1000));
        assert_eq!(corrected(&times, own, 99, 700), (100, 700));
        assert_eq!(corrected(&times, own, 0, u64::MAX), (100, 1000));
    }

    #[test]
    fn times_of_another_clock_are_put_on_memlives() {
        let times = times();
        times.ahead.borrow_mut().extend([(7, 5000), (8, -300)]);
        assert_eq!(corrected(&times, 7, 5500, 5501), (500, 501));
        assert_eq!(corrected(&times, 8, 200, 201), (500, 501));
        assert_eq!(corrected(&times, 7, 5500, 5501), (500, 501), "with another process between");
        // Another process has the pid now, or none.
        times.started(7, 0, 64);
        assert_eq!(corrected(&times, 7, 500, 501), (500, 501));
    }

    /// The record of a start that waits for its turn is seen many times.
    #[test]
    fn the_clock_of_a_process_is_asked_for_once_with_each_start() {
        let times = times();
        let known = |ahead| times.ahead.borrow_mut().insert(7, ahead);
        times.started(7, 3, 0);
        known(5000);
        times.started(7, 3, 0);
        assert_eq!(corrected(&times, 7, 5500, 5501), (500, 501), "asked for again");
        for start in [(4, 0), (3, 64)] {
            times.started(7, start.0, start.1);
            assert_eq!(known(5000), None, "not asked for with the start at {start:?}");
        }
        // Its next thread writes its start to the same place.
        times.starts_over(3);
        times.started(7, 3, 64);
        assert_eq!(known(5000), None, "not asked for with the start in a ring used again");
    }

    /// However many processes the records name, few are kept.
    #[test]
    fn a_program_that_names_many_processes_leaves_the_table_small() {
        let times = times();
        for pid in 0..3 * MOST_PROCESSES as u32 {
            corrected(&times, 5_000_000 + pid, 500, 501);
        }
        assert!(times.ahead.borrow().len() <= MOST_PROCESSES);
    }
}
