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

use aya_ebpf::EbpfContext;
use aya_ebpf::helpers::generated::{bpf_get_current_task_btf, bpf_get_stack, bpf_task_pt_regs};
use aya_ebpf::helpers::{bpf_get_current_pid_tgid, bpf_ktime_get_ns, bpf_probe_read_kernel, bpf_probe_read_user};
use aya_ebpf::macros::{map, tracepoint, uprobe, uretprobe};
use aya_ebpf::maps::{Array, HashMap, LruHashMap, PerCpuArray, RingBuf};
use aya_ebpf::programs::{ProbeContext, RetProbeContext, TracePointContext};
use mv_ebpf_common::{
    ALLOC_FRAMES, AllocRecord, Config, FLAG_IN_ALLOCATOR, LIVE_FRAMES, LiveBlock, Record, func, kind, role, rss,
};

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
    flags: u32,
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
    let mut s = Stash { kind, flags: in_allocator(tid), entry_ns: unsafe { bpf_ktime_get_ns() }, args: [0; 6] };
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
        flags: s.flags,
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
    let mut s = Stash { kind: kind::CLONE3, flags: 0, entry_ns: unsafe { bpf_ktime_get_ns() }, args: [0; 6] };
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
    Record { kind, tid, tgid, flags: 0, entry_ns: 0, ts_ns: unsafe { bpf_ktime_get_ns() }, args, ret: 0 }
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

// ----- allocations ----------------------------------------

/// Per-thread state of an allocation call in progress. glibc calls itself
/// (realloc(NULL, n) calls malloc, realloc(p, 0) calls free), so a depth
/// counts nested calls and only the outermost one is reported.
#[derive(Clone, Copy)]
#[repr(C)]
struct AllocState {
    depth: u32,
    func: u32,
    entry_ns: u64,
    args: [u64; 3],
}

#[map]
static ALLOC_STATE: LruHashMap<u32, AllocState> = LruHashMap::with_max_entries(16384, 0);

/// Live blocks in state mode. Not preallocated (flag 1, BPF_F_NO_PREALLOC),
/// so it costs nothing in the default event mode. The loader sets its size.
#[map]
static LIVE: HashMap<u64, LiveBlock> = HashMap::with_max_entries(1 << 20, 1);

const BPF_F_USER_STACK: u64 = 1 << 8;

/// [`FLAG_IN_ALLOCATOR`] if the thread is inside an allocation function.
#[inline(always)]
fn in_allocator(tid: u32) -> u32 {
    // SAFETY: reading a map value of plain integers.
    match unsafe { ALLOC_STATE.get(&tid) } {
        Some(st) if st.depth > 0 => FLAG_IN_ALLOCATOR,
        _ => 0,
    }
}

#[inline(always)]
fn alloc_enter(ctx: &ProbeContext, f: u32, nargs: usize) {
    let Some((tid, _, _)) = tracked() else { return };
    if let Some(st) = ALLOC_STATE.get_ptr_mut(&tid) {
        // SAFETY: this thread's own entry; nothing else writes it.
        unsafe {
            if (*st).depth > 0 {
                (*st).depth += 1;
                return;
            }
        }
    }
    let arg = |i: usize| if i < nargs { ctx.arg::<u64>(i).unwrap_or(0) } else { 0 };
    let st = AllocState { depth: 1, func: f, entry_ns: unsafe { bpf_ktime_get_ns() }, args: [arg(0), arg(1), arg(2)] };
    let _ = ALLOC_STATE.insert(&tid, &st, 0);
}

macro_rules! alloc_entry {
    ($name:ident, $func:expr, $nargs:expr) => {
        #[uprobe]
        pub fn $name(ctx: ProbeContext) -> u32 {
            alloc_enter(&ctx, $func, $nargs);
            0
        }
    };
}

alloc_entry!(malloc_enter, func::MALLOC, 1);
alloc_entry!(calloc_enter, func::CALLOC, 2);
alloc_entry!(realloc_enter, func::REALLOC, 2);
alloc_entry!(reallocarray_enter, func::REALLOCARRAY, 3);
alloc_entry!(aligned_alloc_enter, func::ALIGNED_ALLOC, 2);
alloc_entry!(memalign_enter, func::MEMALIGN, 2);
alloc_entry!(posix_memalign_enter, func::POSIX_MEMALIGN, 3);
alloc_entry!(valloc_enter, func::VALLOC, 1);
alloc_entry!(pvalloc_enter, func::PVALLOC, 1);

/// Requested size and the block's address, from the arguments and result.
#[inline(always)]
fn size_and_addr(st: &AllocState, ret: u64) -> (u64, u64) {
    let a = st.args;
    match st.func {
        func::CALLOC => (a[0].wrapping_mul(a[1]), ret),
        func::REALLOC => (a[1], ret),
        func::REALLOCARRAY => (a[1].wrapping_mul(a[2]), ret),
        func::ALIGNED_ALLOC | func::MEMALIGN => (a[1], ret),
        func::POSIX_MEMALIGN => {
            // Returns 0 on success and stores the block through `a[0]`.
            let addr = if ret == 0 { unsafe { bpf_probe_read_user(a[0] as *const u64).unwrap_or(0) } } else { 0 };
            (a[2], addr)
        }
        _ => (a[0], ret),
    }
}

/// Attached to the return of every allocation function.
#[uretprobe]
pub fn alloc_return(ctx: RetProbeContext) -> u32 {
    let Some((tid, tgid, _)) = tracked() else { return 0 };
    let Some(st) = ALLOC_STATE.get_ptr_mut(&tid) else { return 0 };
    // SAFETY: this thread's own entry.
    let st = unsafe {
        if (*st).depth == 0 {
            return 0;
        }
        (*st).depth -= 1;
        if (*st).depth > 0 {
            return 0;
        }
        *st
    };
    let ret: u64 = ctx.ret();
    let (size, addr) = size_and_addr(&st, ret);
    let realloc = matches!(st.func, func::REALLOC | func::REALLOCARRAY);
    if addr == 0 && !(realloc && size == 0) {
        // Failed (realloc(p, 0) returning NULL is a free, not a failure).
        return 0;
    }
    let Some(cfg) = config() else { return 0 };
    if !realloc && size < cfg.min_alloc {
        return 0;
    }
    let now = unsafe { bpf_ktime_get_ns() };
    if cfg.alloc_state_mode != 0 {
        if realloc && st.args[0] != 0 {
            let _ = LIVE.remove(&st.args[0]);
        }
        if addr != 0 {
            let mut b = LiveBlock { size, ts_ns: now, tid, nframes: 0, frames: [0; LIVE_FRAMES] };
            // SAFETY: the helper writes at most the given number of bytes.
            let n = unsafe {
                bpf_get_stack(ctx.as_ptr(), b.frames.as_mut_ptr().cast(), (8 * LIVE_FRAMES) as u32, BPF_F_USER_STACK)
            };
            b.nframes = if n > 0 { (n / 8) as u32 } else { 0 };
            let _ = LIVE.insert(&addr, &b, 0);
        }
        return 0;
    }
    let flags = if EVENTS.query(BPF_RB_AVAIL_DATA) > WAKE_ABOVE_BYTES { BPF_RB_FORCE_WAKEUP } else { BPF_RB_NO_WAKEUP };
    let Some(mut entry) = EVENTS.reserve::<AllocRecord>(0) else {
        if let Some(n) = LOST.get_ptr_mut(0) {
            // SAFETY: a per-CPU slot.
            unsafe { *n += 1 };
        }
        return 0;
    };
    let r = entry.as_mut_ptr();
    // SAFETY: `r` points to a reserved, writable record in the ring.
    unsafe {
        (*r).kind = kind::ALLOC;
        (*r).tid = tid;
        (*r).tgid = tgid;
        (*r).func = st.func;
        (*r).entry_ns = st.entry_ns;
        (*r).ts_ns = now;
        (*r).args = st.args;
        (*r).ret = addr;
        (*r)._pad = 0;
        // At the return the frame pointer chain starts in the caller, so the
        // first frame is the call site itself.
        let n =
            bpf_get_stack(ctx.as_ptr(), (*r).frames.as_mut_ptr().cast(), (8 * ALLOC_FRAMES) as u32, BPF_F_USER_STACK);
        (*r).nframes = if n > 0 { (n / 8) as u32 } else { 0 };
    }
    entry.submit(flags);
    0
}

#[inline(always)]
fn free_enter(ptr: u64, given: u64) {
    let Some((tid, tgid, _)) = tracked() else { return };
    if ptr == 0 || in_allocator(tid) != 0 {
        return;
    }
    let Some(cfg) = config() else { return };
    if cfg.alloc_state_mode != 0 {
        let _ = LIVE.remove(&ptr);
        return;
    }
    // glibc's chunk header: the size of the chunk, with flags in the low
    // three bits. The freeing thread still owns the chunk, so it is stable.
    // SAFETY: reading user memory through the helper, which fails safely.
    let header: u64 = unsafe { bpf_probe_read_user((ptr - 8) as *const u64).unwrap_or(0) };
    if cfg.min_alloc > 0 && (header & !7) < cfg.min_alloc {
        return;
    }
    let now = unsafe { bpf_ktime_get_ns() };
    let mut r = simple(kind::FREE, tid, tgid, [ptr, header, given, 0, 0, 0]);
    r.entry_ns = now;
    r.ts_ns = now;
    emit(&r);
}

#[uprobe]
pub fn free_entry(ctx: ProbeContext) -> u32 {
    free_enter(ctx.arg::<u64>(0).unwrap_or(0), 0);
    0
}

#[uprobe]
pub fn free_sized_entry(ctx: ProbeContext) -> u32 {
    free_enter(ctx.arg::<u64>(0).unwrap_or(0), ctx.arg::<u64>(1).unwrap_or(0));
    0
}

#[uprobe]
pub fn free_aligned_sized_entry(ctx: ProbeContext) -> u32 {
    free_enter(ctx.arg::<u64>(0).unwrap_or(0), ctx.arg::<u64>(2).unwrap_or(0));
    0
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
