//! The single clock every event is stamped with, and the one that says how long a
//! thread of memlive's ran.

use std::path::PathBuf;
use std::time::Duration;

/// CLOCK_MONOTONIC in nanoseconds. eBPF stamps its events with the same
/// clock (`bpf_ktime_get_ns`), and so does the preload agent
/// (`clock_gettime(CLOCK_MONOTONIC)` in the target, see [`ahead_of_ours`]), so
/// events from eBPF, the agent and /proc polling fall on one timeline.
pub fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `ts` is a valid, writable timespec.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

/// The processor time that this thread has had. Time that it waited for a processor
/// is not in it.
pub(crate) fn thread_time() -> Duration {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `ts` is a valid, writable timespec.
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
    Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
}

/// How many nanoseconds more the monotonic clock of process `pid` shows than
/// memlive's: 0, unless one of the two is in another time namespace, and 0 if the
/// kernel does not tell.
pub fn ahead_of_ours(pid: u32) -> i64 {
    let namespace = |who: &str, which: &str| std::fs::read_link(format!("/proc/{who}/ns/{which}")).ok();
    let theirs = namespace(&pid.to_string(), "time");
    if theirs.is_none() || theirs == namespace("self", "time") {
        return 0;
    }
    // The file tells of the namespace that a process's children will be in: as a
    // rule its own.
    let offset = |who: &str| {
        let own: Option<PathBuf> = namespace(who, "time");
        let told = own == namespace(who, "time_for_children");
        told.then(|| monotonic_offset(&std::fs::read_to_string(format!("/proc/{who}/timens_offsets")).ok()?)).flatten()
    };
    offset(&pid.to_string()).unwrap_or(0).saturating_sub(offset("self").unwrap_or(0))
}

/// The offset of the monotonic clock in the text of `/proc/<pid>/timens_offsets`:
/// a line for each clock, with its name, seconds and nanoseconds.
fn monotonic_offset(text: &str) -> Option<i64> {
    let mut words = text.lines().find_map(|line| line.strip_prefix("monotonic"))?.split_whitespace();
    let (seconds, nanoseconds): (i64, i64) = (words.next()?.parse().ok()?, words.next()?.parse().ok()?);
    seconds.checked_mul(1_000_000_000)?.checked_add(nanoseconds)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_offset_of_a_time_namespace_is_read() {
        let text = |monotonic: &str| format!("monotonic  {monotonic}\nboottime            7         0\n");
        assert_eq!(monotonic_offset(&text("         0         0")), Some(0));
        assert_eq!(monotonic_offset(&text("   1000 250000000")), Some(1_000_250_000_000));
        assert_eq!(monotonic_offset(&text("      -500         1")), Some(-499_999_999_999));
        assert_eq!(monotonic_offset(&text("9223372036854775807 0")), None);
        assert_eq!(monotonic_offset("boottime 0 0\n"), None);
    }

    /// memlive's own clock, and that of a process that is gone.
    #[test]
    fn a_process_in_the_same_namespace_is_not_ahead() {
        assert_eq!(ahead_of_ours(std::process::id()), 0);
        assert_eq!(ahead_of_ours(u32::MAX), 0);
    }
}
