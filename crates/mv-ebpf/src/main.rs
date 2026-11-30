//! mviewer's eBPF programs: they run inside the kernel, at tracepoints, and
//! report what the target process does to its address space and threads.
//!
//! Every program first checks that the current task belongs to the target:
//! its thread group id must be in `TARGETS`. That check is a single hash
//! lookup, so the programs cost other processes almost nothing.
//!
//! System calls are traced in two halves. At entry the arguments and the
//! time are stashed in `STASH`, keyed by thread id. At exit, if the call
//! succeeded, one record with both times, the arguments and the result is
//! written to the `EVENTS` ring buffer. The user side stamps removals with
//! the entry time and creations with the exit time (the effect-timestamp
//! rule). A failed call produces nothing, so no cancellation is ever needed.
#![no_std]
#![no_main]

use aya_ebpf::helpers::generated::{bpf_get_current_task_btf, bpf_task_pt_regs};
use aya_ebpf::helpers::{bpf_get_current_pid_tgid, bpf_ktime_get_ns, bpf_probe_read_kernel, bpf_probe_read_user};
use aya_ebpf::macros::{map, tracepoint};
use aya_ebpf::maps::{Array, HashMap, LruHashMap, PerCpuArray, RingBuf};
use aya_ebpf::programs::TracePointContext;
use mv_ebpf_common::{Config, Record, kind, role, rss};

/// Thread group ids being watched, with their [`role`].
#[map]
static TARGETS: HashMap<u32, u32> = HashMap::with_max_entries(1024, 0);

/// System call arguments between entry and exit, per thread.
#[map]
static STASH: LruHashMap<u32, Stash> = LruHashMap::with_max_entries(16384, 0);

/// When each thread's stack pointer was last sampled.
#[map]
static LAST_SP: LruHashMap<u32, u64> = LruHashMap::with_max_entries(16384, 0);

/// Records for the user side. The loader may resize it.
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(8 << 20, 0);

/// Records that did not fit in `EVENTS`.
#[map]
static LOST: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

/// The target's memory counters, latest values (see `mv_ebpf_common::rss`).
/// They change on almost every page fault, far too often to send each
/// change; the user side reads them a few times per second instead.
#[map]
static RSS: Array<u64> = Array::with_max_entries(rss::SLOTS, 0);

#[map]
static CONFIG: Array<Config> = Array::with_max_entries(1, 0);

#[derive(Clone, Copy)]
#[repr(C)]
struct Stash {
    kind: u32,
    _pad: u32,
    entry_ns: u64,
    args: [u64; 6],
}

const CLONE_VM: u64 = 0x100;
const CLONE_THREAD: u64 = 0x10000;
/// Offset of the first system call argument in a `syscalls:sys_enter_*`
/// record, and of the result in `sys_exit_*`. This layout is part of the
/// kernel's tracing ABI and the same on every architecture.
const SYSCALL_ARGS: usize = 16;

fn config() -> Option<&'static Config> {
    CONFIG.get(0)
}

/// The current task's thread id and process id, if it belongs to the target.
#[inline(always)]
fn tracked() -> Option<(u32, u32, u32)> {
    let id = bpf_get_current_pid_tgid();
    let (tgid, tid) = ((id >> 32) as u32, id as u32);
    // SAFETY: reading a value of a map of plain integers.
    let role = unsafe { TARGETS.get(&tgid) }?;
    Some((tid, tgid, *role))
}

/// Waking the reader for every record would cost an interrupt-time wakeup
/// per traced system call, and the reader would handle records one by one.
/// Instead records are written silently and the reader collects them every
/// few milliseconds, unless this much is already waiting.
const WAKE_ABOVE_BYTES: u64 = 1 << 20;
const BPF_RB_NO_WAKEUP: u64 = 1;
const BPF_RB_FORCE_WAKEUP: u64 = 2;
const BPF_RB_AVAIL_DATA: u64 = 0;

#[inline(always)]
fn emit(r: &Record) {
    let flags = if EVENTS.query(BPF_RB_AVAIL_DATA) > WAKE_ABOVE_BYTES { BPF_RB_FORCE_WAKEUP } else { BPF_RB_NO_WAKEUP };
    if EVENTS.output(r, flags).is_err()
        && let Some(n) = LOST.get_ptr_mut(0)
    {
        // SAFETY: a per-CPU slot, so nothing else writes it concurrently.
        unsafe { *n += 1 };
    }
}

#[inline(always)]
fn arg(ctx: &TracePointContext, i: usize) -> u64 {
    // SAFETY: syscall tracepoint records hold six 8-byte arguments.
    unsafe { ctx.read_at::<u64>(SYSCALL_ARGS + 8 * i).unwrap_or(0) }
}

#[inline(always)]
fn enter(ctx: &TracePointContext, kind: u32, nargs: usize) {
    let Some((tid, _, _)) = tracked() else { return };
    let mut s = Stash { kind, _pad: 0, entry_ns: unsafe { bpf_ktime_get_ns() }, args: [0; 6] };
    let mut i = 0;
    while i < nargs && i < 6 {
        s.args[i] = arg(ctx, i);
        i += 1;
    }
    let _ = STASH.insert(&tid, &s, 0);
}

#[inline(always)]
fn exit(ctx: &TracePointContext, kind: u32) {
    let Some((tid, tgid, _)) = tracked() else { return };
    // SAFETY: reading a stash written by `enter` for this thread.
    let Some(s) = (unsafe { STASH.get(&tid) }).copied() else { return };
    let _ = STASH.remove(&tid);
    if s.kind != kind {
        return;
    }
    // SAFETY: the result follows the common header in sys_exit records.
    let ret: i64 = unsafe { ctx.read_at(SYSCALL_ARGS).unwrap_or(-1) };
    // Errors are -4095..-1. Everything else (an address, a tid, 0) is success.
    if (-4095..0).contains(&ret) {
        return;
    }
    let r = Record {
        kind,
        tid,
        tgid,
        _pad: 0,
        entry_ns: s.entry_ns,
        ts_ns: unsafe { bpf_ktime_get_ns() },
        args: s.args,
        ret,
    };
    emit(&r);
}

macro_rules! syscall {
    ($enter:ident, $exit:ident, $kind:expr, $nargs:expr) => {
        #[tracepoint]
        pub fn $enter(ctx: TracePointContext) -> u32 {
            enter(&ctx, $kind, $nargs);
            0
        }
        #[tracepoint]
        pub fn $exit(ctx: TracePointContext) -> u32 {
            exit(&ctx, $kind);
            0
        }
    };
}

syscall!(enter_mmap, exit_mmap, kind::MMAP, 6);
syscall!(enter_munmap, exit_munmap, kind::MUNMAP, 2);
syscall!(enter_mremap, exit_mremap, kind::MREMAP, 5);
syscall!(enter_mprotect, exit_mprotect, kind::MPROTECT, 3);
syscall!(enter_pkey_mprotect, exit_pkey_mprotect, kind::MPROTECT, 3);
syscall!(enter_brk, exit_brk, kind::BRK, 1);
syscall!(enter_clone, exit_clone, kind::CLONE, 5);

#[tracepoint]
pub fn enter_madvise(ctx: TracePointContext) -> u32 {
    // Only advice that throws pages away changes what mviewer shows:
    // MADV_DONTNEED (4), MADV_REMOVE (9), MADV_DONTNEED_LOCKED (24).
    // MADV_FREE only lets the kernel reclaim the pages later.
    if matches!(arg(&ctx, 2), 4 | 9 | 24) {
        enter(&ctx, kind::MADVISE, 3);
    }
    0
}

#[tracepoint]
pub fn exit_madvise(ctx: TracePointContext) -> u32 {
    exit(&ctx, kind::MADVISE);
    0
}

#[tracepoint]
pub fn enter_clone3(ctx: TracePointContext) -> u32 {
    let Some((tid, _, _)) = tracked() else { return 0 };
    // clone3 takes a pointer to `struct clone_args` in user memory: flags
    // at offset 0, stack at 40, stack_size at 48, tls at 56.
    let uargs = arg(&ctx, 0) as *const u64;
    // SAFETY: reading user memory through the helper, which fails safely.
    let read = |i: usize| unsafe { bpf_probe_read_user(uargs.wrapping_add(i)).unwrap_or(0) };
    let mut s = Stash { kind: kind::CLONE3, _pad: 0, entry_ns: unsafe { bpf_ktime_get_ns() }, args: [0; 6] };
    s.args[0] = read(0);
    s.args[1] = read(5);
    s.args[2] = read(6);
    s.args[3] = read(7);
    let _ = STASH.insert(&tid, &s, 0);
    0
}

#[tracepoint]
pub fn exit_clone3(ctx: TracePointContext) -> u32 {
    exit(&ctx, kind::CLONE3);
    0
}

#[inline(always)]
fn field<T: Copy + Default>(ctx: &TracePointContext, offset: u32) -> T {
    if offset == u32::MAX {
        return T::default();
    }
    // SAFETY: the offset comes from the tracepoint's format description.
    unsafe { ctx.read_at::<T>(offset as usize).unwrap_or_default() }
}

#[inline(always)]
fn comm(ctx: &TracePointContext, offset: u32) -> [u64; 2] {
    [field(ctx, offset), if offset == u32::MAX { 0 } else { field(ctx, offset + 8) }]
}

#[inline(always)]
fn simple(kind: u32, tid: u32, tgid: u32, args: [u64; 6]) -> Record {
    Record { kind, tid, tgid, _pad: 0, entry_ns: 0, ts_ns: unsafe { bpf_ktime_get_ns() }, args, ret: 0 }
}

#[tracepoint]
pub fn task_newtask(ctx: TracePointContext) -> u32 {
    // Runs in the parent, which must belong to the target.
    let Some((tid, tgid, _)) = tracked() else { return 0 };
    let Some(cfg) = config() else { return 0 };
    let child: i32 = field(&ctx, cfg.newtask_pid);
    let flags: u64 = field(&ctx, cfg.newtask_flags);
    if flags & CLONE_THREAD == 0 {
        if flags & CLONE_VM == 0 {
            // A forked process has an address space of its own.
            return 0;
        }
        // Not a thread, but it shares the target's memory: its mmaps land
        // in our address space until it executes a program or exits.
        let _ = TARGETS.insert(&(child as u32), &role::SHARES_MEMORY, 0);
    }
    let [c0, c1] = comm(&ctx, cfg.newtask_comm);
    emit(&simple(kind::TASK_NEW, tid, tgid, [child as u64, flags, c0, c1, 0, 0]));
    0
}

#[tracepoint]
pub fn sched_process_exit(ctx: TracePointContext) -> u32 {
    let Some((tid, tgid, role)) = tracked() else { return 0 };
    let Some(cfg) = config() else { return 0 };
    let group_dead: u8 = field(&ctx, cfg.exit_group_dead);
    if role == role::SHARES_MEMORY && (group_dead != 0 || tid == tgid) {
        let _ = TARGETS.remove(&tgid);
    }
    let _ = LAST_SP.remove(&tid);
    emit(&simple(kind::TASK_EXIT, tid, tgid, [tid as u64, group_dead as u64, 0, 0, 0, 0]));
    0
}

#[tracepoint]
pub fn sched_process_exec(_ctx: TracePointContext) -> u32 {
    let Some((tid, tgid, role)) = tracked() else { return 0 };
    let shared = role == role::SHARES_MEMORY;
    if shared {
        // It has its own, new address space now.
        let _ = TARGETS.remove(&tgid);
    }
    emit(&simple(kind::EXEC, tid, tgid, [tid as u64, shared as u64, 0, 0, 0, 0]));
    0
}

#[tracepoint]
pub fn task_rename(ctx: TracePointContext) -> u32 {
    // The writer must belong to the target (threads usually rename
    // themselves, or each other through /proc/self/task/<tid>/comm).
    let Some((tid, tgid, _)) = tracked() else { return 0 };
    let Some(cfg) = config() else { return 0 };
    let renamed: i32 = field(&ctx, cfg.rename_pid);
    let [c0, c1] = comm(&ctx, cfg.rename_newcomm);
    emit(&simple(kind::TASK_RENAME, tid, tgid, [renamed as u64, c0, c1, 0, 0, 0]));
    0
}

#[tracepoint]
pub fn sched_switch(_ctx: TracePointContext) -> u32 {
    // At sched_switch the current task is the one being switched out.
    let Some((tid, tgid, _)) = tracked() else { return 0 };
    let Some(cfg) = config() else { return 0 };
    if cfg.pt_regs_sp == u32::MAX {
        return 0;
    }
    let now = unsafe { bpf_ktime_get_ns() };
    // SAFETY: reading a map of plain integers.
    if let Some(last) = unsafe { LAST_SP.get(&tid) }
        && now.saturating_sub(*last) < cfg.sp_interval_ns
    {
        return 0;
    }
    let _ = LAST_SP.insert(&tid, &now, 0);
    // The user registers saved when the thread entered the kernel.
    // SAFETY: helpers that return the current task and its saved registers.
    let regs = unsafe { bpf_task_pt_regs(bpf_get_current_task_btf()) } as *const u8;
    if regs.is_null() {
        return 0;
    }
    // SAFETY: reading kernel memory through the helper, which fails safely.
    let sp: u64 =
        unsafe { bpf_probe_read_kernel(regs.wrapping_add(cfg.pt_regs_sp as usize) as *const u64) }.unwrap_or(0);
    if sp != 0 {
        let mut r = simple(kind::STACK_POINTER, tid, tgid, [sp, 0, 0, 0, 0, 0]);
        r.ts_ns = now;
        emit(&r);
    }
    0
}

#[tracepoint]
pub fn rss_stat(ctx: TracePointContext) -> u32 {
    let Some(cfg) = config() else { return 0 };
    // `curr` says the counters belong to the current task's process; other
    // updates (reclaim by kswapd, for example) are picked up by polling.
    let curr: u32 = field(&ctx, cfg.rss_curr);
    if curr == 0 || tracked().is_none() {
        return 0;
    }
    let member: i32 = field(&ctx, cfg.rss_member);
    let size: i64 = field(&ctx, cfg.rss_size);
    if !(0..rss::UPDATES as i32).contains(&member) {
        return 0;
    }
    if let Some(slot) = RSS.get_ptr_mut(member as u32) {
        // SAFETY: an array slot; concurrent writers can only race to store
        // equally recent values.
        unsafe { *slot = size.max(0) as u64 };
    }
    if let Some(n) = RSS.get_ptr_mut(rss::UPDATES) {
        // SAFETY: as above; a lost increment only delays the next read.
        unsafe { *n += 1 };
    }
    0
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
