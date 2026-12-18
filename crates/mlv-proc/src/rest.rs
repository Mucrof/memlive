//! A program at rest: while nothing that changes its pages moves, the reads
//! that only look for such changes rest too (residency's rounds, the
//! poller's smaps).
//!
//! A program's pages change as it runs, which moves its processor time; as
//! the kernel reclaims or swaps them, which the resident and swapped lines of
//! its status count; as the kernel collapses or splits its huge pages, which
//! the system's huge page events in /proc/vmstat count; and as memlive reads
//! or writes its memory (the hex view, searches, pointer scans, captures),
//! which memlive counts ([`touched`]). These are the signs ([`Signs`]).
//!
//! What the program does itself, and memory the kernel reclaims, show at
//! once. What another process does to a program that does not run may show
//! up to [`WHOLE_EVERY`] late, when a program at rest is still read whole:
//! reading memory the program never touched maps zero pages there, which no
//! count shows; and the proportional sizes of the pages it shares, in smaps,
//! change as other processes map and unmap them. So may what the kernel
//! changes without counting it, such as pages merged by KSM.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use mlv_core::Counters;

use crate::target;

/// How often a program at rest is still read whole: what only such a read
/// sees (see the module) shows this late at most.
pub const WHOLE_EVERY: Duration = Duration::from_secs(10);

/// The system's huge page events that change a program's pages without it
/// running: khugepaged's collapses, and splits.
const HUGE_PAGE_EVENTS: [&str; 5] =
    ["thp_collapse_alloc", "thp_split_page", "thp_split_pmd", "thp_split_pud", "thp_migration_split"];

/// memlive's reads and writes of programs' memory so far (see [`touched`]).
static TOUCHED: AtomicU64 = AtomicU64::new(0);

/// Counts a read or write of a program's memory by memlive, once it is
/// done: a read of a page not present maps it, the zero page where the
/// program never wrote, which no other sign shows. Any program's: a sign
/// for every program memlive watches.
pub fn touched() {
    TOUCHED.fetch_add(1, Ordering::Release);
}

/// What moves as a program's pages may change (see the module), read at one
/// moment, before the read it decides on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Signs {
    cpu: Option<u64>,
    /// Its resident and swapped counts, and its pages of hugetlbfs.
    status: Option<(Counters, u64)>,
    huge_pages: Option<u64>,
    touched: u64,
}

impl Signs {
    /// The signs of a program whose processor time `cpu` and status
    /// `status` were read already, as the poller reads them. With `cpu`
    /// moved since `last`, the others are not read: they would not change
    /// what the signs say.
    pub fn with(cpu: Option<u64>, status: Option<&crate::parse::Status>, last: Option<&Signs>) -> Signs {
        let touched = TOUCHED.load(Ordering::Acquire);
        if cpu.is_none() || last.is_none_or(|l| l.cpu != cpu) {
            return Signs { cpu, touched, ..Signs::default() };
        }
        Signs { cpu, status: status.map(|s| (s.counters, s.hugetlb)), huge_pages: huge_page_events(), touched }
    }

    /// The signs of process `pid` now, the others as for [`Signs::with`].
    pub fn read(pid: u32, last: Option<&Signs>) -> Signs {
        let cpu = target::cpu_time(pid);
        if cpu.is_none() || last.is_none_or(|l| l.cpu != cpu) {
            return Signs::with(cpu, None, last);
        }
        Signs::with(cpu, target::read_memory_status(pid).ok().as_ref(), last)
    }

    /// The program's processor time.
    pub fn cpu(&self) -> Option<u64> {
        self.cpu
    }

    /// Whether nothing moved from `earlier` to these: every sign read in
    /// both, and the same.
    pub fn still_since(&self, earlier: &Signs) -> bool {
        self.cpu.is_some() && self.status.is_some() && self.huge_pages.is_some() && self == earlier
    }
}

/// The system's [`HUGE_PAGE_EVENTS`] so far, all together.
fn huge_page_events() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/vmstat").ok()?;
    let events = text.lines().filter_map(|line| {
        let (key, count) = line.split_once(' ')?;
        HUGE_PAGE_EVENTS.contains(&key).then(|| count.parse::<u64>().ok()).flatten()
    });
    Some(events.sum())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Signs read twice of a program that sleeps are the same; each sign
    /// moved alone tells.
    #[test]
    fn each_sign_tells_alone() {
        let mut child = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let pid = child.id();
        let mut first = Signs::read(pid, None);
        // Until the program has slept a while its time moves.
        for _ in 0..100 {
            std::thread::sleep(Duration::from_millis(20));
            let next = Signs::read(pid, Some(&first));
            if next.still_since(&first) {
                break;
            }
            first = next;
        }
        let still = Signs::read(pid, Some(&first));
        assert!(still.still_since(&first), "{first:?} then {still:?}");
        let moved = [
            Signs { cpu: still.cpu.map(|c| c + 1), ..still.clone() },
            Signs {
                status: still.status.map(|(c, h)| (Counters { rss_file: c.rss_file + 4096, ..c }, h)),
                ..still.clone()
            },
            Signs { status: still.status.map(|(c, h)| (c, h + (2 << 20))), ..still.clone() },
            Signs { huge_pages: still.huge_pages.map(|n| n + 1), ..still.clone() },
            Signs { touched: still.touched + 1, ..still.clone() },
            Signs { status: None, ..still.clone() },
        ];
        for m in moved {
            assert!(!m.still_since(&still) && !still.still_since(&m), "{m:?}");
        }
        child.kill().unwrap();
        child.wait().unwrap();
    }

    /// While the processor time moves, nothing else is read.
    #[test]
    fn signs_of_a_program_that_ran_are_its_time_alone() {
        let last = Signs { cpu: Some(1), ..Signs::default() };
        let signs = Signs::with(Some(2), None, Some(&last));
        assert_eq!((signs.status, signs.huge_pages), (None, None));
        assert!(!signs.still_since(&last));
    }
}
