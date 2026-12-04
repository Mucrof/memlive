//! How the target ends. A process mviewer did not start ends without telling it
//! how: only its parent gets the status from `wait`. As root, these programs
//! tell the user side the status each of the target's threads exits with, the
//! last one's being the process's, and whether the out-of-memory killer chose
//! it, which no status tells apart from `kill -9`.

use aya_ebpf::macros::{kprobe, tracepoint};
use aya_ebpf::programs::{ProbeContext, TracePointContext};
use mv_ebpf_common::{kind, lost};

use crate::{TARGETS, config, emit, field, simple, tracked};

/// `do_exit(code)`, which every thread runs as it ends: `code` is the
/// status as `wait` reports it, the same in every thread once one of them
/// ended the whole process (`exit_group`, or a fatal signal). The
/// `sched_process_exit` tracepoint, which says which thread is the last,
/// carries no status.
#[kprobe]
pub fn exit_code(ctx: ProbeContext) -> u32 {
    let Some((tid, tgid, _)) = tracked() else { return 0 };
    let code: u64 = ctx.arg(0).unwrap_or(0);
    emit(&simple(kind::EXIT_CODE, tid, tgid, [tid as u64, code & 0xffff_ffff, 0, 0, 0, 0]), lost::RING_THREADS);
    0
}

/// `oom:mark_victim`: the out-of-memory killer chose a process and has
/// sent it SIGKILL, or found one ending already (an exit or a fatal signal
/// under way), which it marks without a kill: the user side counts the
/// mark only for an end by SIGKILL. It runs in the task that ran out of
/// memory, anywhere on the system, so the victim is looked up by the pid
/// the tracepoint names: the thread the killer took the memory map from,
/// the process's leader unless that one has exited already, or the task
/// that ran out of memory itself when it is ending. TARGETS knows a
/// process by its leader's pid: another thread's mark is missed, and its
/// end reads as a plain SIGKILL.
#[tracepoint]
pub fn oom_victim(ctx: TracePointContext) -> u32 {
    let Some(cfg) = config() else { return 0 };
    let victim: i32 = field(&ctx, cfg.oom_victim_pid);
    // SAFETY: reading a map of plain integers.
    if victim <= 0 || unsafe { TARGETS.get(&(victim as u32)) }.is_none() {
        return 0;
    }
    let victim = victim as u32;
    emit(&simple(kind::OOM_VICTIM, victim, victim, [victim as u64, 0, 0, 0, 0, 0]), lost::RING_THREADS);
    0
}
