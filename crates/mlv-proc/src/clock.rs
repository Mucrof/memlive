//! The single clock every event is stamped with.

/// CLOCK_MONOTONIC in nanoseconds. eBPF stamps its events with the same
/// clock (`bpf_ktime_get_ns`), and so does the preload agent
/// (`clock_gettime(CLOCK_MONOTONIC)` in the target), so events from eBPF,
/// the agent and /proc polling fall on one timeline.
pub fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `ts` is a valid, writable timespec.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}
