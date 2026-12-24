//! Runs of memlive's programs that the kernel skipped.
//!
//! The kernel runs no tracepoint or kprobe program on a processor while
//! another eBPF program runs there, or while a system call uses an eBPF map
//! there: a lookup, an update or a delete (`bpf_prog_active`). A system call
//! preempted in that stretch leaves the processor so until it runs again:
//! the threads that run there meanwhile go untraced. The kernel counts each
//! run it skips in the program's statistics, which
//! `/proc/<pid>/fdinfo/<fd>` shows as `recursion_misses`. The line exists
//! from Linux 5.12, but tracepoint and kprobe programs count their skips
//! there only from 6.7: before, nothing tells them ([`are_counted`]), which Help
//! says. Uprobes are not skipped so, and the heap's calls are never lost this way.
//!
//! # What a skipped run loses
//!
//! - The entry or the return of a system call that changes the address
//!   space. With one of them skipped, a call is lost between entry and
//!   return (`Loss::EbpfState`). With both, nothing is counted, and the
//!   change is missing until a comparison with /proc finds it, which counts
//!   drift.
//! - A thread's start or end, an exec, an exit status, or a mark of the
//!   out-of-memory killer.
//! - Nothing lasting, for the programs of `RESTATED`.
//!
//! # Who causes them
//!
//! memlive's reader looks nothing up while it traces (see `mapped_array`).
//! It still updates its maps now and then, and state mode reads the live
//! blocks every second, a lookup for each. Another process may use eBPF
//! maps at any time.
//!
//! # Why a warning
//!
//! The programs run for every process and leave the calls of the others
//! alone. A skipped run is not told apart, so it may be any process's: the
//! reader can only warn that the program's changes may be missing, not count
//! a loss. The counts are read rarely (`EVERY`), each a read of procfs,
//! which uses no map.

use std::os::fd::{AsFd, AsRawFd};
use std::time::Duration;

use aya::Ebpf;
use aya::programs::Program;

use crate::btf::KernelOffsets;

/// How often the counts are read, and once more as the reader ends.
pub(crate) const EVERY: Duration = Duration::from_secs(5);

/// The programs whose skipped run loses nothing lasting. The next run
/// reports again what they report: a thread's stack pointer, which is
/// sampled anyway, or a memory counter, which polling reads too. A thread's
/// name, `task_rename`'s, is corrected by the next comparison with /proc.
const RESTATED: &[&str] = &["sched_switch", "rss_stat", "task_rename"];

/// The warning, given each time the count has grown: the ledger keeps it
/// as one message, with how often it came and when it came last.
pub const SKIPPED: &str = "the kernel sometimes did not run memlive's eBPF programs, because another eBPF program \
                           was running or a system call was using an eBPF map on the same processor. Changes to \
                           mappings and threads can be missing until the next comparison with /proc";

/// The warning in state mode, whose reading of the live blocks uses a map
/// so.
pub const SKIPPED_STATE: &str = "the kernel sometimes did not run memlive's eBPF programs, because another eBPF \
                                 program was running or a system call was using an eBPF map on the same processor \
                                 (with --alloc state, memlive itself does that every second). Changes to mappings \
                                 and threads can be missing until the next comparison with /proc";

/// Whether the kernel counts the runs that it skips of tracepoint and kprobe programs. The
/// change that made it do so also put such a count into what it says of a probe. Some
/// distributions have both in older kernels, so the version alone does not tell.
pub fn are_counted() -> bool {
    KernelOffsets::kernel().link_missed != u32::MAX
}

/// The runs the kernel skipped of the programs whose runs report changes.
pub(crate) struct Skips {
    /// Each such program's file in fdinfo. The reader owns the programs, so
    /// the descriptors these name stay theirs for as long as it reads.
    files: Vec<String>,
    /// The sum when last read.
    seen: u64,
}

impl Skips {
    /// The tracepoint and kprobe programs of `ebpf` that are loaded, except
    /// those of [`RESTATED`].
    pub(crate) fn new(ebpf: &Ebpf) -> Skips {
        let files = ebpf
            .programs()
            .filter(|(name, p)| matches!(p, Program::TracePoint(_) | Program::KProbe(_)) && !RESTATED.contains(name))
            .filter_map(|(_, p)| p.fd().ok())
            .map(|fd| format!("/proc/self/fdinfo/{}", fd.as_fd().as_raw_fd()))
            .collect();
        Skips { files, seen: 0 }
    }

    /// The runs skipped since the last call.
    pub(crate) fn read(&mut self) -> u64 {
        let total: u64 =
            self.files.iter().filter_map(|f| std::fs::read_to_string(f).ok()).filter_map(|t| misses(&t)).sum();
        // A file that could not be read lowers the sum for once: what it
        // counted is not counted again when it can be.
        let new = total.saturating_sub(self.seen);
        self.seen = self.seen.max(total);
        new
    }
}

/// The skipped runs a program's fdinfo `text` gives.
fn misses(text: &str) -> Option<u64> {
    text.lines().find_map(|l| l.strip_prefix("recursion_misses:")).and_then(|v| v.trim().parse().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_count_is_read_from_its_line() {
        let text = "pos:\t0\nflags:\t02000002\nprog_type:\t5\nrun_time_ns:\t0\nrun_cnt:\t0\nrecursion_misses:\t17\n\
                    verified_insns:\t27\n";
        assert_eq!(misses(text), Some(17));
        // A kernel before 5.12 has no such line.
        assert_eq!(misses("pos:\t0\nprog_type:\t5\n"), None);
    }

    /// Only what was added since the last reading counts, and a program
    /// whose file could not be read once is not counted twice.
    #[test]
    fn each_skipped_run_counts_once() {
        let dir = std::env::temp_dir().join(format!("mlv-skips-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (a, b) = (dir.join("a"), dir.join("b"));
        let write = |path: &std::path::Path, n: u64| {
            std::fs::write(path, format!("prog_type:\t5\nrecursion_misses:\t{n}\n")).unwrap()
        };
        write(&a, 3);
        write(&b, 4);
        let mut s = Skips { files: vec![a.display().to_string(), b.display().to_string()], seen: 0 };
        assert_eq!(s.read(), 7);
        assert_eq!(s.read(), 0);
        std::fs::remove_file(&b).unwrap();
        write(&a, 5);
        assert_eq!(s.read(), 0);
        write(&b, 4);
        assert_eq!(s.read(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
