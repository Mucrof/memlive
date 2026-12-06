//! The single clock every event is stamped with.

/// CLOCK_MONOTONIC in nanoseconds. This is the same clock as the kernel's
/// `bpf_ktime_get_ns` and as `clock_gettime(CLOCK_MONOTONIC)` in the target,
/// which is what will let events from eBPF, the preload agent and /proc
/// polling be merged on one timeline in later milestones.
pub fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `ts` is a valid, writable timespec.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}
