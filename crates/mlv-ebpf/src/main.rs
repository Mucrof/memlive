//! memlive's eBPF programs: they run inside the kernel, at tracepoints, and
//! report what the target process does to its address space and threads.
//!
//! # Filtering
//!
//! Every program first checks that the current task belongs to the target:
//! its thread group id must be in `TARGETS`. That check is a single hash
//! lookup, so the programs cost other processes almost nothing.
//!
//! The exception is `sched_process_exit`, which first removes the exiting
//! thread's entries from the maps kept by thread, for every thread that exits
//! on the machine. It cannot wait for the check: a process sharing the target's
//! memory leaves `TARGETS` at its first thread's exit, or as it executes a
//! program when children are not followed, while threads of its own that
//! hold entries may still run.
//!
//! # System calls
//!
//! System calls are traced in two halves:
//!
//! - at entry, the arguments and the time are stashed in `STASH`, keyed by
//!   thread id;
//! - at exit, if the call succeeded, one record with both times, the
//!   arguments and the result is written to the `EVENTS` ring buffer, with
//!   the thread's user call stack for the calls that change the address
//!   space.
//!
//! In between, a call that changes the address space is also in `CALLS`, for
//! the user side: /proc shows what it does before its record tells it.
//!
//! The user side stamps removals with the entry time and creations with the
//! exit time (the effect-timestamp rule). A failed call produces nothing, so
//! no cancellation is ever needed. A call that changes the address space is
//! told also if its entry was not seen, as one in progress when tracing
//! started: its arguments are still in the registers that the kernel saved.
//!
//! # Allocations: a small stack
//!
//! The uprobe programs (allocations) keep their stack under 64 bytes. From
//! that size on, the kernel runs a program on a per-CPU private stack. A
//! uprobe program is preemptible and not guarded against a second run on the
//! same CPU, so it would share that stack with any other thread that enters
//! it there, which crashed the kernel once. So these programs write their
//! records in place in the ring buffer and fill map values in place rather
//! than build them on the stack, and a test in mlv-trace (`bpf_stack`) checks
//! the compiled programs.
//!
//! # Machines
//!
//! The programs read the registers the kernel saved for a thread, whose
//! layout is the machine's. `bpf_target_arch`, which mlv-trace's build sets
//! to the machine memlive is built for, picks the code for x86-64 or for
//! aarch64, and the facts from `mlv_ebpf_common::arch`. A build for any
//! other machine fails here.
#![no_std]
#![no_main]
// The 64-bit atomic add of the loss counters (see `count_lost`).
#![feature(core_intrinsics)]
#![allow(internal_features)]

use aya_ebpf::EbpfContext;
use aya_ebpf::helpers::generated::{
    bpf_get_current_task, bpf_get_current_task_btf, bpf_get_stack, bpf_probe_read_user as gen_read_user,
    bpf_probe_write_user, bpf_task_pt_regs,
};
use aya_ebpf::helpers::{
    bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_ktime_get_ns, bpf_probe_read_kernel, bpf_probe_read_user,
    bpf_probe_read_user_str_bytes,
};
use aya_ebpf::macros::{kprobe, map, tracepoint, uprobe, uretprobe};
use aya_ebpf::maps::{Array, HashMap, LruHashMap, PerCpuArray, RingBuf};
use aya_ebpf::programs::{ProbeContext, RetProbeContext, TracePointContext};
use core::intrinsics::{AtomicOrdering, atomic_xadd};
use core::ptr::{addr_of, addr_of_mut};
use mlv_ebpf_common::{
    ALLOC_WALK, AllocRecord, AllocWindowRecord, CallSlot, Config, FLAG_IN_ALLOCATOR, FRAMELESS_ENTRIES, LIVE_WALK,
    LiveBlock, MAP_WINDOW_WORDS, MapRecord, MapWindowRecord, NoteRecord, PROBED_RETURNS, Record, WINDOW_WORDS, calls,
    entered, func, kind, lost, role, rss,
};

mod exits;

#[cfg(not(any(bpf_target_arch = "x86_64", bpf_target_arch = "aarch64")))]
compile_error!("memlive's eBPF programs read the saved registers of x86-64 and aarch64 only");

/// Thread group ids being watched, with their [`role`].
#[map]
static TARGETS: HashMap<u32, u32> = HashMap::with_max_entries(1024, 0);

/// System call arguments between entry and exit, per thread.
#[map]
static STASH: LruHashMap<u32, Stash> = LruHashMap::with_max_entries(16384, 0);

/// The system calls in progress that change the address space (see
/// `mlv_ebpf_common::CallSlot`). The user side maps the array into its
/// memory and reads it there (`BPF_F_MMAPABLE`).
#[map]
static CALLS: Array<CallSlot> = Array::with_max_entries(calls::SLOTS, BPF_F_MMAPABLE);

/// When each thread's stack pointer was last sampled.
#[map]
static LAST_SP: LruHashMap<u32, u64> = LruHashMap::with_max_entries(16384, 0);

/// Records for the user side. The loader may resize it.
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(8 << 20, 0);

/// Losses by kind, and the time of the latest of each (see
/// `mlv_ebpf_common::lost`). One array for every CPU, which the user side
/// maps into its memory and reads there (`BPF_F_MMAPABLE`).
#[map]
static LOST: Array<u64> = Array::with_max_entries(2 * lost::SLOTS, BPF_F_MMAPABLE);

/// What each thread of the watched processes was seen entering since
/// tracing started, and its allocation calls without a state
/// (`mlv_ebpf_common::entered`): a return without its call's state from a
/// thread not marked so was in flight when tracing started, rather than
/// lost. Not preallocated (flag 1); a thread's entry goes when it exits.
#[map]
static ENTERED: HashMap<u32, u64> = HashMap::with_max_entries(1 << 16, 1);

/// The target's memory counters, latest values (see `mlv_ebpf_common::rss`).
/// They change on almost every page fault, far too often to send each
/// change; the user side reads them a few times per second instead, where
/// it maps the array into its memory (`BPF_F_MMAPABLE`).
#[map]
static RSS: Array<u64> = Array::with_max_entries(rss::SLOTS, BPF_F_MMAPABLE);

/// An array map the user side can map into its memory. It reads the
/// counters there rather than by a system call: a lookup by system call
/// raises the processor's count of BPF programs running until it returns,
/// and the kernel skips every tracepoint program on that processor
/// meanwhile, also while the reader is preempted in the lookup.
const BPF_F_MMAPABLE: u32 = 1 << 10;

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
/// Records ask for the ring buffer's own rule instead (no flag): the kernel
/// wakes the reader for a record only if the reader had read everything
/// before it. While records come, the reader keeps the last one it read
/// (mlv-trace's `ring`), so that no record wakes it, and reads every few
/// milliseconds; once two rounds in a row find nothing, it gives back every
/// record and sleeps, and the next record wakes it. Every record wakes it
/// once this much is waiting, and a program's start wakes it at once (see
/// `sched_process_exec`).
const WAKE_ABOVE_BYTES: u64 = 1 << 20;
const BPF_RB_WAKE_IF_CAUGHT_UP: u64 = 0;
const BPF_RB_FORCE_WAKEUP: u64 = 2;
const BPF_RB_AVAIL_DATA: u64 = 0;
const BPF_RB_RING_SIZE: u64 = 1;

/// Whether submitting a record should wake the reader.
#[inline(always)]
fn wake_flags() -> u64 {
    if EVENTS.query(BPF_RB_AVAIL_DATA) > WAKE_ABOVE_BYTES { BPF_RB_FORCE_WAKEUP } else { BPF_RB_WAKE_IF_CAUGHT_UP }
}

/// A record of nothing ([`kind::WAKE`]).
#[repr(C)]
struct Wake {
    kind: u32,
    tid: u32,
    tgid: u32,
    _pad: u32,
}

/// Wakes the reader if it sleeps until a record comes, for a change that
/// writes no record. The reader sleeps only with every record given back,
/// the ring empty: a record waiting has woken it already. One that gave
/// every record back a moment ago may not be seen to have here; it reads
/// the counters again once every program running then has ended (see
/// mlv-trace's `grace`).
#[inline(always)]
fn wake_reader(tid: u32, tgid: u32) {
    if EVENTS.query(BPF_RB_AVAIL_DATA) != 0 {
        return;
    }
    let Some(mut entry) = EVENTS.reserve::<Wake>(0) else { return };
    let w = entry.as_mut_ptr();
    // SAFETY: `w` points to a reserved, writable record in the ring.
    unsafe {
        (*w).kind = kind::WAKE;
        (*w).tid = tid;
        (*w).tgid = tgid;
        (*w)._pad = 0;
    }
    entry.submit(BPF_RB_WAKE_IF_CAUGHT_UP);
}

/// Counts a loss of the kind `slot` (see `mlv_ebpf_common::lost`), with its
/// time.
#[inline(always)]
fn count_lost(slot: u32) {
    if let Some(n) = LOST.get_ptr_mut(slot) {
        // SAFETY: a slot of the map, which programs on every CPU add to at
        // once: the add is atomic. Its result is not used, so the BPF
        // target's plain atomic add does it, which every kernel with BPF
        // ring buffers has.
        unsafe { atomic_xadd::<u64, u64, { AtomicOrdering::Relaxed }>(n, 1) };
    }
    if let Some(t) = LOST.get_ptr_mut(lost::SLOTS + slot) {
        // SAFETY: as above. Programs that race store two times a moment
        // apart.
        unsafe { *t = bpf_ktime_get_ns() };
    }
}

/// Marks the current thread as seen entering `what` (see `ENTERED`), and
/// gives its entry, if there was room for one.
#[inline(always)]
fn mark_entered(tid: u32, what: u32) -> Option<*mut u64> {
    let what = what as u64;
    match ENTERED.get_ptr_mut(&tid) {
        Some(v) => {
            // SAFETY: this thread's own entry; only the thread itself writes
            // it, and its exit removes it.
            unsafe {
                if *v & what == 0 {
                    *v |= what;
                }
            }
            Some(v)
        }
        None => {
            if ENTERED.insert(&tid, &what, 0).is_err() {
                count_lost(lost::UNMARKED);
                return None;
            }
            ENTERED.get_ptr_mut(&tid)
        }
    }
}

/// The bits of `ENTERED` that count a thread's allocation calls in progress
/// without a state (see `entered::STATELESS_SHIFT`).
const STATELESS: u64 = (entered::STATELESS_MAX as u64) << entered::STATELESS_SHIFT;

/// The bits of `ENTERED` below the stack pointer it keeps
/// (`entered::STATELESS_SP_SHIFT`).
const BELOW_SP: u64 = (1 << entered::STATELESS_SP_SHIFT) - 1;

/// The stack pointer `sp` as `ENTERED` keeps it: 8-byte aligned, from bit
/// `entered::STATELESS_SP_SHIFT`.
#[inline(always)]
fn sp_bits(sp: u64) -> u64 {
    (sp >> 3) << entered::STATELESS_SP_SHIFT
}

/// An allocation call of thread `tid` enters without a state, with the
/// saved registers `regs`: one deeper in the thread's calls without one
/// (see `stateless_return`). The outermost keeps its stack pointer, at which
/// a call it tail-called enters too (see `entered_inside`), and if it is an
/// operator new (`slot`), where its return address is (`NEW_SLOT`). Not
/// inlined, as `returned_stateless`.
#[inline(never)]
fn entered_stateless(tid: u32, regs: *const u8, slot: bool) {
    let Some(v) = ENTERED.get_ptr_mut(&tid) else { return };
    // SAFETY: this thread's own entry; only the thread itself writes it, and
    // its exit removes it.
    unsafe {
        let depth = (*v & STATELESS) >> entered::STATELESS_SHIFT;
        if depth == 0 {
            let sp = sp_bits(stack_pointer(regs));
            *v = (*v & BELOW_SP & !(entered::REPORTED as u64)) | (1 << entered::STATELESS_SHIFT) | sp;
            if slot {
                let pending = return_slot(regs);
                if pending.0 != 0 {
                    let _ = NEW_SLOT.insert(&tid, &[pending.0, pending.1], 0);
                }
            }
        } else if depth < entered::STATELESS_MAX as u64 {
            *v = (*v & !STATELESS) | ((depth + 1) << entered::STATELESS_SHIFT);
        }
    }
}

/// The outermost allocation call of thread `tid` that keeps a state enters
/// inside calls without one, with the saved registers `regs`. A call they
/// tail-called reports the block they return, at its own return (or counts
/// the record lost): none of them is then lost. A tail call enters at the
/// stack pointer of its caller's entry, and any other call below it: that
/// one reports only its own part (glibc's realloc calls malloc when its arena
/// has no room, and frees the old block itself). Not inlined, as
/// `returned_stateless`.
#[inline(never)]
fn entered_inside(tid: u32, regs: *const u8) {
    let Some(v) = ENTERED.get_ptr_mut(&tid) else { return };
    let sp = stack_pointer(regs);
    // SAFETY: this thread's own entry.
    unsafe {
        if sp != 0 && *v & STATELESS != 0 && *v & !BELOW_SP == sp_bits(sp) {
            *v |= entered::REPORTED as u64;
        }
    }
}

/// The return of an allocation call that has no state, of thread `tid`: the
/// slot that counts it lost, or `None` when it is not the outermost of the
/// thread's calls without one, or when a call it tail-called reported its
/// block.
#[inline(always)]
fn stateless_return(tid: u32) -> Option<u32> {
    let Some(v) = ENTERED.get_ptr_mut(&tid) else { return Some(lost::FLIGHT_HEAP) };
    // SAFETY: this thread's own entry; only the thread itself writes it, and
    // its exit removes it.
    unsafe {
        let depth = (*v & STATELESS) >> entered::STATELESS_SHIFT;
        if depth == 0 {
            // A call in flight when tracing started, one past the depth
            // counted, or one an exception unwound past (`exception_raised`).
            return Some(if *v & entered::ALLOC as u64 == 0 { lost::FLIGHT_HEAP } else { lost::STATE_HEAP });
        }
        *v = (*v & !STATELESS) | ((depth - 1) << entered::STATELESS_SHIFT);
        if depth > 1 {
            return None;
        }
        let reported = *v & entered::REPORTED as u64 != 0;
        *v &= BELOW_SP & !(entered::REPORTED as u64);
        let _ = NEW_SLOT.remove(&tid);
        if reported { None } else { Some(lost::STATE_HEAP) }
    }
}

/// Whether the current thread was seen entering `what` since tracing
/// started.
#[inline(always)]
fn has_entered(tid: u32, what: u32) -> bool {
    // SAFETY: reading a map of plain integers.
    unsafe { ENTERED.get(&tid) }.is_some_and(|v| *v & what as u64 != 0)
}

/// The slot that counts a lost system call of `kind`: of threads for a
/// clone, of the address space otherwise; `in_flight` if the thread was not
/// seen entering one since tracing started.
#[inline(always)]
fn syscall_slot(kind: u32, in_flight: bool) -> u32 {
    match (matches!(kind, kind::CLONE | kind::CLONE3), in_flight) {
        (true, false) => lost::STATE_THREADS,
        (true, true) => lost::FLIGHT_THREADS,
        (false, false) => lost::STATE_MAPS,
        (false, true) => lost::FLIGHT_MAPS,
    }
}

/// Tells the translator that thread `tid` returned `ret` from an allocation
/// call whose state was lost (`kind::ALLOC_LOST`), so that the free of its
/// block is not taken for a repeat of the thread's previous free, nor of the
/// previous free of another thread that freed the block it returned.
/// Nothing is counted when the ring has no room for it: the call itself is
/// counted.
#[inline(always)]
fn allocation_lost(tid: u32, tgid: u32, ret: u64) {
    let Some(mut entry) = EVENTS.reserve::<Record>(0) else { return };
    let r = entry.as_mut_ptr();
    // SAFETY: `r` points to a reserved, writable record in the ring.
    unsafe {
        (*r).kind = kind::ALLOC_LOST;
        (*r).tid = tid;
        (*r).tgid = tgid;
        (*r).flags = 0;
        (*r).entry_ns = 0;
        (*r).ts_ns = bpf_ktime_get_ns();
        (*r).args = [0; 6];
        (*r).ret = ret as i64;
    }
    entry.submit(wake_flags());
}

/// Writes `r` to the ring, or counts it lost in `slot`.
#[inline(always)]
fn emit(r: &Record, slot: u32) {
    if EVENTS.output(r, wake_flags()).is_err() {
        count_lost(slot);
    }
}

/// Writes a record of threads, counted where the loss of its kind belongs
/// (`lost::thread_ring`) when the ring has no room.
#[inline(always)]
fn emit_thread(r: &Record) {
    emit(r, lost::thread_ring(r.kind));
}

/// As [`emit_thread`], waking the reader at once.
#[inline(always)]
fn emit_thread_now(r: &Record) {
    if EVENTS.output(r, BPF_RB_FORCE_WAKEUP).is_err() {
        count_lost(lost::thread_ring(r.kind));
    }
}

/// Who the program the current task runs is, as an exec record says it:
/// the address of its vDSO and its executable's inode, 0 for a part not
/// known. They are read from the task's address space (`task->mm`), which
/// an exec has just made for the new program, at the offsets the loader
/// found in the kernel's description of its types (`u32::MAX` where it
/// found none).
#[inline(always)]
fn program_identity() -> [u64; 2] {
    let Some(cfg) = config() else { return [0, 0] };
    // SAFETY: the helper has no preconditions. Its result is used only as
    // an address for reads through `bpf_probe_read_kernel`.
    let task = unsafe { bpf_get_current_task() };
    let mm = kernel_word(task, cfg.task_mm);
    let vdso = kernel_word(mm, cfg.mm_vdso);
    let exe = kernel_word(mm, cfg.mm_exe_file);
    let inode = kernel_word(exe, cfg.file_inode);
    [vdso, kernel_word(inode, cfg.inode_ino)]
}

/// The 8 bytes at `offset` into the kernel object at `base`: 0 if either is
/// unknown, or if the read fails.
#[inline(always)]
fn kernel_word(base: u64, offset: u32) -> u64 {
    if base == 0 || offset == u32::MAX {
        return 0;
    }
    // SAFETY: reading kernel memory through the helper, which fails safely.
    unsafe { bpf_probe_read_kernel((base + offset as u64) as *const u64) }.unwrap_or(0)
}

#[inline(always)]
fn arg(ctx: &TracePointContext, i: usize) -> u64 {
    // SAFETY: syscall tracepoint records hold six 8-byte arguments.
    unsafe { ctx.read_at::<u64>(SYSCALL_ARGS + 8 * i).unwrap_or(0) }
}

/// Whether calls of `kind` change what is mapped, or how.
#[inline(always)]
const fn changes_mappings(kind: u32) -> bool {
    matches!(kind, kind::MMAP | kind::MUNMAP | kind::MREMAP | kind::MPROTECT | kind::BRK | kind::SHMAT | kind::SHMDT)
}

/// The slots of `CALLS` where a call of thread `tid` may be, one by one.
#[inline(always)]
fn call_slot(tid: u32, try_: u32) -> Option<*mut CallSlot> {
    CALLS.get_ptr_mut(tid.wrapping_add(try_) % calls::SLOTS)
}

/// Keeps the call that the current thread enters in `CALLS`, and gives its
/// slot. Two threads that find the same slot free at the same instant both
/// take it, and one call is not told: a comparison with /proc may then take
/// what that call did for a change it missed. It is rare enough to do
/// without an atomic exchange, which Linux has from 5.12 only.
#[inline(always)]
fn note_call(s: &Stash, tid: u32, tgid: u32, role: u32) -> Option<*mut CallSlot> {
    let thread = (tgid as u64) << 32 | tid as u64;
    let mut i = 0;
    while i < calls::TRIES {
        let slot = call_slot(tid, i)?;
        // SAFETY: a slot of the map, whose fields are plain integers that
        // are read and written whole. The thread goes last: a reader that
        // sees it sees the call.
        unsafe {
            let owner = addr_of!((*slot).thread).read_volatile();
            if owner == 0 || owner == thread {
                addr_of_mut!((*slot).thread).write_volatile(0);
                addr_of_mut!((*slot).kind).write_volatile(s.kind);
                addr_of_mut!((*slot).role).write_volatile(role);
                addr_of_mut!((*slot).entry_ns).write_volatile(0);
                let mut a = 0;
                while a < 5 {
                    addr_of_mut!((*slot).args[a]).write_volatile(s.args[a]);
                    a += 1;
                }
                addr_of_mut!((*slot).thread).write_volatile(thread);
                return Some(slot);
            }
        }
        i += 1;
    }
    None
}

/// Takes the call of thread `tid` out of `CALLS`, if it has one there.
#[inline(always)]
fn forget_call(tid: u32) {
    let mut i = 0;
    while i < calls::TRIES {
        let Some(slot) = call_slot(tid, i) else { return };
        // SAFETY: as in `note_call`. Only the thread itself writes a slot
        // it has.
        unsafe {
            if addr_of!((*slot).thread).read_volatile() as u32 == tid {
                addr_of_mut!((*slot).thread).write_volatile(0);
                return;
            }
        }
        i += 1;
    }
}

#[inline(always)]
fn enter(ctx: &TracePointContext, kind: u32, nargs: usize) {
    let Some((tid, tgid, role)) = tracked() else { return };
    mark_entered(tid, entered::SYSCALL);
    let mut s = Stash { kind, flags: in_allocator(tid), entry_ns: 0, args: [0; 6] };
    let mut i = 0;
    while i < nargs && i < 6 {
        s.args[i] = arg(ctx, i);
        i += 1;
    }
    // Noted before it is timed: a call stamped before some moment is in
    // `CALLS` at that moment, or has returned.
    let noted = if changes_mappings(kind) { note_call(&s, tid, tgid, role) } else { None };
    s.entry_ns = unsafe { bpf_ktime_get_ns() };
    if let Some(slot) = noted {
        // SAFETY: the slot this thread has just taken.
        unsafe { addr_of_mut!((*slot).entry_ns).write_volatile(s.entry_ns) };
    }
    let _ = STASH.insert(&tid, &s, 0);
}

#[inline(always)]
fn exit(ctx: &TracePointContext, kind: u32) {
    let Some((tid, tgid, _)) = tracked() else { return };
    tell_call(ctx, kind, tid, tgid);
    // Once its record is in the ring: at any moment, the one or the other
    // tells the call.
    if changes_mappings(kind) {
        forget_call(tid);
    }
}

#[cfg(bpf_target_arch = "x86_64")]
const PT_REGS_ARGUMENTS: [u32; 6] = mlv_ebpf_common::arch::x86_64::PT_REGS_ARGUMENTS;
#[cfg(bpf_target_arch = "aarch64")]
const PT_REGS_ARGUMENTS: [u32; 6] = mlv_ebpf_common::arch::aarch64::PT_REGS_ARGUMENTS;

/// Argument `i` of the system call that the current thread returns from,
/// among the registers the kernel saved as the thread entered it.
#[inline(always)]
fn saved_arg(i: usize) -> Option<u64> {
    // SAFETY: helpers that return the current task and its saved registers.
    let regs = unsafe { bpf_task_pt_regs(bpf_get_current_task_btf()) } as *const u8;
    if regs.is_null() {
        return None;
    }
    let at = regs.wrapping_add(PT_REGS_ARGUMENTS[i] as usize) as *const u64;
    // SAFETY: reading kernel memory through the helper, which fails safely.
    unsafe { bpf_probe_read_kernel(at) }.ok()
}

#[inline(always)]
fn saved_args() -> Option<[u64; 6]> {
    Some([saved_arg(0)?, saved_arg(1)?, saved_arg(2)?, saved_arg(3)?, saved_arg(4)?, saved_arg(5)?])
}

/// Whether madvise throws pages away at once with `advice`, which alone
/// changes what memlive shows: MADV_DONTNEED (4), MADV_REMOVE (9),
/// MADV_DONTNEED_LOCKED (24). MADV_FREE only lets the kernel reclaim the
/// pages later.
#[inline(always)]
fn discards(advice: u64) -> bool {
    matches!(advice, 4 | 9 | 24)
}

/// Writes the record of a call that returns, unless it failed or what it
/// was asked is not known.
#[inline(always)]
fn tell_call(ctx: &TracePointContext, kind: u32, tid: u32, tgid: u32) {
    // SAFETY: the result follows the common header in sys_exit records.
    let ret: i64 = unsafe { ctx.read_at(SYSCALL_ARGS).unwrap_or(-1) };
    // Errors are -4095..-1. Everything else (an address, a tid, 0) is success.
    let failed = (-4095..0).contains(&ret);
    // SAFETY: reading a stash written by `enter` for this thread.
    let stash = (unsafe { STASH.get(&tid) }).copied();
    if stash.is_some() {
        let _ = STASH.remove(&tid);
    }
    let s = match stash {
        Some(s) if s.kind == kind => s,
        other => {
            // Another call's state: that call's exit was never seen, and
            // the call is lost.
            if let Some(s) = other {
                count_lost(syscall_slot(s.kind, false));
            }
            // No state for this call. A failed call changed nothing, and a
            // clone's child returns from a call it never entered.
            let clone = matches!(kind, kind::CLONE | kind::CLONE3);
            if failed || clone && ret == 0 {
                return;
            }
            // Only some advice of madvise is told, and stashed.
            if kind == kind::MADVISE && !saved_arg(2).is_some_and(discards) {
                return;
            }
            let args = if clone { None } else { saved_args() };
            let Some(mut args) = args else {
                count_lost(syscall_slot(kind, !has_entered(tid, entered::SYSCALL)));
                return;
            };
            if kind == kind::SHMAT {
                // The size goes there, and `segment_size` writes it into a
                // state only: the register read holds no argument of shmat.
                args[3] = 0;
            }
            Stash { kind, flags: in_allocator(tid), entry_ns: 0, args }
        }
    };
    if failed {
        return;
    }
    let ts_ns = unsafe { bpf_ktime_get_ns() };
    // Not seen entering, it counts as entered now: what it removed was there
    // when tracing started, if not since, and the memory is seldom mapped
    // again before the call that gave it back has returned.
    let entry_ns = if s.entry_ns == 0 { ts_ns } else { s.entry_ns };
    if matches!(kind, kind::CLONE | kind::CLONE3) {
        let r = Record { kind, tid, tgid, flags: s.flags, entry_ns, ts_ns, args: s.args, ret };
        emit_thread(&r);
        return;
    }
    // A change of the address space, with the stack of the code that made
    // it, written in place in the ring.
    // SAFETY (of both closures): `m` points to a reserved, writable record in
    // the ring.
    let fill = |m: *mut MapRecord| unsafe {
        (*m).r.kind = kind;
        (*m).r.tid = tid;
        (*m).r.tgid = tgid;
        (*m).r.flags = s.flags;
        (*m).r.entry_ns = entry_ns;
        (*m).r.ts_ns = ts_ns;
        (*m).r.args = s.args;
        (*m).r.ret = ret;
        fill_stack(ctx, m);
    };
    if EVENTS.query(BPF_RB_AVAIL_DATA) < EVENTS.query(BPF_RB_RING_SIZE) / 4
        && let Some(mut entry) = EVENTS.reserve::<MapWindowRecord>(0)
    {
        let w = entry.as_mut_ptr();
        // SAFETY: as above, of the larger record.
        unsafe {
            fill(addr_of_mut!((*w).m));
            fill_window(w);
        }
        entry.submit(wake_flags());
        return;
    }
    let Some(mut entry) = EVENTS.reserve::<MapRecord>(0) else {
        count_lost(lost::RING_MAPS);
        return;
    };
    fill(entry.as_mut_ptr());
    entry.submit(wake_flags());
}

/// Fills what the record `m` of a system call that returns says of the thread's
/// stack: the kernel's walk by frame pointers, and the registers that the reader's
/// own walk starts from.
///
/// # Safety
///
/// `m` points to a reserved, writable record in the ring.
#[inline(always)]
unsafe fn fill_stack(ctx: &TracePointContext, m: *mut MapRecord) {
    // SAFETY: the caller's. The helpers read the registers that the kernel saved
    // and user memory, fail safely, and write at most the given number of bytes.
    unsafe {
        let n = bpf_get_stack(ctx.as_ptr(), (*m).frames.as_mut_ptr().cast(), (8 * ALLOC_WALK) as u32, BPF_F_USER_STACK);
        (*m).nframes = if n > 0 { (n / 8) as u32 } else { 0 };
        (*m)._pad = 0;
        let regs = bpf_task_pt_regs(bpf_get_current_task_btf()) as *const u8;
        let known = !regs.is_null();
        (*m).sp = if known { stack_pointer(regs) } else { 0 };
        (*m).bp = if known { frame_pointer(regs) } else { 0 };
        (*m).link = if known { link(regs, (*m).sp) } else { 0 };
    }
}

/// The return address of a function that keeps no frame of its own, if the thread
/// with the saved registers `regs` is in one (see `MapRecord::link`): at the stack
/// pointer, `sp`, where the call put it.
#[cfg(bpf_target_arch = "x86_64")]
#[inline(always)]
fn link(_regs: *const u8, sp: u64) -> u64 {
    // SAFETY: reading user memory through the helper, which fails safely.
    if sp == 0 { 0 } else { unsafe { bpf_probe_read_user(sp as *const u64) }.unwrap_or(0) }
}

/// Where aarch64's `struct pt_regs` holds the link register x30, which
/// holds a function's return address from its entry until it saves it.
#[cfg(bpf_target_arch = "aarch64")]
const PT_REGS_LR: usize = mlv_ebpf_common::arch::aarch64::PT_REGS_LINK_REGISTER as usize;

/// As on x86-64, but the call left it in the link register.
#[cfg(bpf_target_arch = "aarch64")]
#[inline(always)]
fn link(regs: *const u8, _sp: u64) -> u64 {
    // SAFETY: reading kernel memory through the helper, which fails safely.
    unsafe { bpf_probe_read_kernel(regs.wrapping_add(PT_REGS_LR) as *const u64) }.unwrap_or(0)
}

/// Bytes of a page, on machines with larger ones a part of it.
const PAGE: u64 = 4096;

/// Fills what `w` has besides its record of the call: the stack from the stack
/// pointer on, as far as it goes, and the return addresses that the kernel
/// replaced there.
///
/// # Safety
///
/// `w` points to a reserved, writable record in the ring, whose stack pointer is
/// filled in.
#[inline(always)]
unsafe fn fill_window(w: *mut MapWindowRecord) {
    const WINDOW: u64 = 8 * MAP_WINDOW_WORDS as u64;
    // SAFETY: the caller's. The helpers fail safely, and write at most the given
    // number of bytes, zeros where they fail.
    unsafe {
        let sp = (*w).m.sp;
        // The stack may end before the window does, or a part of it not be in RAM:
        // always at the start of a page. To look there costs less than a copy that
        // fails.
        let readable = |above: u64| bpf_probe_read_user((sp + above) as *const u64).is_ok();
        let next_page = PAGE - sp % PAGE;
        let bytes = if sp == 0 {
            0
        } else if !readable(next_page) {
            next_page
        } else if next_page < WINDOW - PAGE && !readable(next_page + PAGE) {
            next_page + PAGE
        } else {
            WINDOW
        };
        let copied = gen_read_user(addr_of_mut!((*w).window).cast(), bytes as u32, sp as *const _) == 0;
        (*w).words = if copied { bytes / 8 } else { 0 };
        let cfg = config();
        let offset = |of: fn(&Config) -> u32| cfg.map_or(u32::MAX, of);
        let mut call = kernel_word(bpf_get_current_task(), offset(|c| c.task_utask));
        call = kernel_word(call, offset(|c| c.utask_returns));
        for i in 0..PROBED_RETURNS {
            (*w).probed[i][0] = kernel_word(call, offset(|c| c.return_stack));
            (*w).probed[i][1] = kernel_word(call, offset(|c| c.return_address));
            call = kernel_word(call, offset(|c| c.return_next));
        }
    }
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
syscall!(enter_shmat, exit_shmat, kind::SHMAT, 3);
syscall!(enter_shmdt, exit_shmdt, kind::SHMDT, 1);

/// `shm_mmap(file, vma)`, which the kernel calls as `shmat` maps a System V
/// segment, and for nothing else: the mapping's bounds are set by then. Its
/// size goes into the state of the thread's `shmat`, as its fourth
/// argument, since the call's own arguments do not hold it. The user side
/// would otherwise read it from /proc, where a segment detached by then is
/// gone.
#[kprobe]
pub fn segment_size(ctx: ProbeContext) -> u32 {
    let Some((tid, _, _)) = tracked() else { return 0 };
    let Some(cfg) = config() else { return 0 };
    let vma: u64 = ctx.arg(1).unwrap_or(0);
    let (start, end) = (kernel_word(vma, cfg.vma_start), kernel_word(vma, cfg.vma_end));
    let Some(s) = STASH.get_ptr_mut(&tid) else { return 0 };
    // SAFETY: the state of the current thread, which only that thread writes.
    unsafe {
        if (*s).kind == kind::SHMAT && end > start {
            (*s).args[3] = end - start;
        }
    }
    0
}

#[tracepoint]
pub fn enter_madvise(ctx: TracePointContext) -> u32 {
    if discards(arg(&ctx, 2)) {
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
    mark_entered(tid, entered::SYSCALL);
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
    // Runs in the parent, which must belong to the target, before the
    // child runs: a child added to `TARGETS` here is watched from its
    // first instruction.
    let Some((tid, tgid, parent)) = tracked() else { return 0 };
    let Some(cfg) = config() else { return 0 };
    let child: i32 = field(&ctx, cfg.newtask_pid);
    let flags: u64 = field(&ctx, cfg.newtask_flags);
    if flags & CLONE_THREAD == 0 && flags & CLONE_VM != 0 {
        // Not a thread, but it shares its parent's memory: its mmaps land
        // in that address space until it executes a program or exits.
        let shares = if matches!(parent, role::FORKED | role::SHARES_FORKED) {
            role::SHARES_FORKED
        } else {
            role::SHARES_MEMORY
        };
        // Its changes to the target's memory would be missed.
        if TARGETS.insert(&(child as u32), &shares, 0).is_err() {
            count_lost(lost::STATE_MAPS);
        }
    } else if flags & CLONE_THREAD == 0 && cfg.follow_forks != 0 {
        // A forked process, with an address space of its own: watched when
        // children are followed, reported as a child in any case.
        if TARGETS.insert(&(child as u32), &role::FORKED, 0).is_err() {
            count_lost(lost::CHILDREN);
        }
    }
    let [c0, c1] = comm(&ctx, cfg.newtask_comm);
    emit_thread(&simple(kind::TASK_NEW, tid, tgid, [child as u64, flags, c0, c1, 0, 0]));
    0
}

#[tracepoint]
pub fn sched_process_exit(ctx: TracePointContext) -> u32 {
    // A thread's entries go with it, also when its process is no longer
    // watched, as a child memlive does not follow, or one sharing the
    // target's memory whose first thread ended first: a plain hash map
    // keeps an entry until it is removed.
    let tid = bpf_get_current_pid_tgid() as u32;
    let _ = LAST_SP.remove(&tid);
    let _ = LIVE_SCRATCH.remove(&tid);
    let _ = ENTERED.remove(&tid);
    let _ = STASH.remove(&tid);
    // Still there only if the kernel skipped the program at its return.
    forget_call(tid);
    let _ = ALLOC_STATE.remove(&tid);
    let _ = NEW_SLOT.remove(&tid);
    let _ = PUT_BACK.remove(&tid);
    let Some((tid, tgid, role)) = tracked() else { return 0 };
    let Some(cfg) = config() else { return 0 };
    let group_dead: u8 = field(&ctx, cfg.exit_group_dead);
    let shares = matches!(role, role::SHARES_MEMORY | role::SHARES_FORKED);
    // A process goes with its last thread, the target too: once its parent
    // has reaped it, its pid may name another process, which is not to be
    // traced in its place. Where the tracepoint does not say which thread is
    // the last, the target stays one until the tracer stops.
    let ended = group_dead != 0 && matches!(role, role::TARGET | role::FORKED);
    if (shares && (group_dead != 0 || tid == tgid)) || ended {
        let _ = TARGETS.remove(&tgid);
    }
    emit_thread(&simple(kind::TASK_EXIT, tid, tgid, [tid as u64, group_dead as u64, 0, 0, 0, 0]));
    0
}

#[tracepoint]
pub fn sched_process_exec(_ctx: TracePointContext) -> u32 {
    let Some((tid, tgid, role)) = tracked() else { return 0 };
    let shared = matches!(role, role::SHARES_MEMORY | role::SHARES_FORKED);
    if shared {
        // It has its own, new address space now: a child process, watched
        // from here on when children are followed.
        if config().is_some_and(|c| c.follow_forks != 0) {
            if TARGETS.insert(&tgid, &role::FORKED, 0).is_err() {
                count_lost(lost::CHILDREN);
            }
        } else {
            let _ = TARGETS.remove(&tgid);
        }
    }
    // The name of the program it now runs.
    let name = bpf_get_current_comm().unwrap_or_default();
    let c0 = u64::from_le_bytes([name[0], name[1], name[2], name[3], name[4], name[5], name[6], name[7]]);
    let c1 = u64::from_le_bytes([name[8], name[9], name[10], name[11], name[12], name[13], name[14], name[15]]);
    // Who the program is, and the reader woken at once: the user side reads
    // the program's mappings to name its call stacks, as soon as it learns
    // of the start. The identity tells those mappings from the next
    // program's, should this one execute another first.
    let [vdso, inode] = program_identity();
    emit_thread_now(&simple(kind::EXEC, tid, tgid, [tid as u64, shared as u64, c0, c1, vdso, inode]));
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
    emit_thread(&simple(kind::TASK_RENAME, tid, tgid, [renamed as u64, c0, c1, 0, 0, 0]));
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
        emit_thread(&r);
    }
    0
}

#[tracepoint]
pub fn rss_stat(ctx: TracePointContext) -> u32 {
    let Some(cfg) = config() else { return 0 };
    // `curr` says the counters belong to the current task's process; other
    // updates (reclaim by kswapd, for example) are picked up by polling.
    // Only the target's address space has its counters here; a child's
    // come from polling its /proc files.
    let curr: u32 = field(&ctx, cfg.rss_curr);
    if curr == 0 {
        return 0;
    }
    let Some((tid, tgid, role::TARGET | role::SHARES_MEMORY)) = tracked() else { return 0 };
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
    wake_reader(tid, tgid);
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
    /// For a C++ operator new whose return is probed: where its return
    /// address is on the stack (the stack pointer at its entry), else 0;
    /// and that return address, before the kernel replaced it with its
    /// return trampoline (see `exception_raised`).
    ret_slot: u64,
    ret_addr: u64,
}

/// The allocation calls in progress, by thread: an entry is made at the
/// entry of a thread's outermost call and removed at its return, or at the
/// thread's exit for a call that never returned. An exception that unwinds
/// through a call gives its state up (`exception_raised`): the thread's
/// entry stays then, at depth 0, until its next call takes it again or the
/// thread exits. A plain hash map, not an LRU one: a full LRU map makes
/// room for an insert by taking another thread's element and reusing it at
/// once, while that thread's programs may still hold it, and two threads
/// then share one state, which hides frees and allocations without counting
/// them. Here an element is only used by its own thread. A call that finds
/// the map full keeps no state, and is counted lost at its return.
#[map]
static ALLOC_STATE: HashMap<u32, AllocState> = HashMap::with_max_entries(16384, 0);

/// Live blocks in state mode. Not preallocated (flag 1, BPF_F_NO_PREALLOC),
/// so it costs nothing in the default event mode. The loader sets its size.
#[map]
static LIVE: HashMap<u64, LiveBlock> = HashMap::with_max_entries(1 << 20, 1);

/// State mode: the block that each processor's latest free was of, and the thread that
/// freed it. The first free of a thread comes twice: glibc sets up a cache for the
/// thread and then starts `free` over, with its probe. `LIVE` no longer has the block
/// then, and only this tells it from one that `LIVE` never had.
#[map]
static JUST_FREED: PerCpuArray<[u64; 2]> = PerCpuArray::with_max_entries(1, 0);

/// State mode: each thread's new live block, built here and then copied
/// whole into `LIVE`, which the user side reads at any moment. A map update
/// links a complete copy, so readers never see a block half written, as
/// they could if it were filled in place in `LIVE`; and built on the stack
/// it would take the program over the private-stack limit. Only the thread
/// itself uses its entry, removed when it exits. Not preallocated (flag 1),
/// so it costs nothing in event mode.
#[map]
static LIVE_SCRATCH: HashMap<u32, LiveBlock> = HashMap::with_max_entries(16384, 1);

/// Zeroed values, never written: the uprobe programs insert a copy of one
/// into `ALLOC_STATE` or `LIVE_SCRATCH` and fill it in place, rather than
/// build the value on their stack.
#[map]
static ZERO_STATE: Array<AllocState> = Array::with_max_entries(1, 0);

/// A zeroed `PutBack`, never written, as `ZERO_STATE`, for `PUT_BACK`.
#[map]
static ZERO_PUT_BACK: Array<PutBack> = Array::with_max_entries(1, 0);

/// Return addresses inside allocator functions that keep no frame pointer
/// (C++'s operators new in a library built without frame pointers), each
/// with how far above the stack pointer the function keeps its own return
/// address there. The frame pointer chain goes from such a function to its
/// caller's caller, losing the code that allocated; the user side fills
/// this from the library's call frame information, and `alloc_return`
/// reads the missing return address.
#[map]
static FRAMELESS: HashMap<u64, u32> = HashMap::with_max_entries(FRAMELESS_ENTRIES, 0);
#[map]
static ZERO_BLOCK: Array<LiveBlock> = Array::with_max_entries(1, 0);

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
    alloc_enter_with(ctx, f, nargs, false);
}

/// As `alloc_enter`, keeping with `slot` where the call's return address is
/// (the stack pointer at the entry) and its value: this runs before the
/// kernel replaces it to probe the return.
#[inline(always)]
fn alloc_enter_with(ctx: &ProbeContext, f: u32, nargs: usize, slot: bool) {
    let Some((tid, _, _)) = tracked() else { return };
    let marks = mark_entered(tid, entered::ALLOC);
    let st = match ALLOC_STATE.get_ptr_mut(&tid) {
        Some(st) => {
            // SAFETY: this thread's own entry; nothing else writes it.
            unsafe {
                // A call inside the pending one is nested. One at or above
                // the pending operator's return address means that its frame
                // is gone (an exception or a longjmp left it): this call is
                // the outermost.
                let gone = (*st).ret_slot != 0 && stack_pointer(ctx.as_ptr() as *const u8) >= (*st).ret_slot;
                if (*st).depth > 0 && !gone {
                    (*st).depth += 1;
                    return;
                }
            }
            st
        }
        None => {
            // A state that cannot be made is counted at the return, which
            // finds none: each lost call is counted once.
            let Some(zero) = ZERO_STATE.get(0) else { return };
            if ALLOC_STATE.insert(&tid, zero, 0).is_err() {
                entered_stateless(tid, ctx.as_ptr() as *const u8, slot);
                return;
            }
            let Some(st) = ALLOC_STATE.get_ptr_mut(&tid) else { return };
            st
        }
    };
    // SAFETY: this thread's own `ENTERED` entry.
    if marks.is_some_and(|v| unsafe { *v } & STATELESS != 0) {
        entered_inside(tid, ctx.as_ptr() as *const u8);
    }
    let arg = |i: usize| if i < nargs { ctx.arg::<u64>(i).unwrap_or(0) } else { 0 };
    let (ret_slot, ret_addr) = if slot { return_slot(ctx.as_ptr() as *const u8) } else { (0, 0) };
    // SAFETY: as above.
    unsafe {
        (*st).depth = 1;
        (*st).func = f;
        (*st).entry_ns = bpf_ktime_get_ns();
        (*st).args[0] = arg(0);
        (*st).args[1] = arg(1);
        (*st).args[2] = arg(2);
        (*st).ret_slot = ret_slot;
        (*st).ret_addr = ret_addr;
    }
}

/// The stack pointer in the saved registers `regs`, 0 if unknown.
#[inline(always)]
fn stack_pointer(regs: *const u8) -> u64 {
    config().map_or(0, |cfg| saved_register(regs, cfg.pt_regs_sp))
}

/// The frame pointer in the saved registers `regs`, 0 if unknown.
#[inline(always)]
fn frame_pointer(regs: *const u8) -> u64 {
    config().map_or(0, |cfg| saved_register(regs, cfg.pt_regs_bp))
}

/// The register at `offset` in the saved registers `regs`, 0 if unknown.
#[inline(always)]
fn saved_register(regs: *const u8, offset: u32) -> u64 {
    if offset == u32::MAX {
        return 0;
    }
    // SAFETY: reading the saved registers through the helper, which fails
    // safely.
    unsafe { bpf_probe_read_kernel(regs.wrapping_add(offset as usize) as *const u64) }.unwrap_or(0)
}

/// At a function's entry: where its return address is, and the address.
#[cfg(bpf_target_arch = "x86_64")]
#[inline(always)]
fn return_slot(regs: *const u8) -> (u64, u64) {
    let sp = stack_pointer(regs);
    if sp == 0 {
        return (0, 0);
    }
    // SAFETY: reading user memory through the helper, which fails safely.
    match unsafe { bpf_probe_read_user(sp as *const u64) } {
        Ok(ret) => (sp, ret),
        Err(_) => (0, 0),
    }
}

/// At a function's entry on aarch64: the stack pointer, below which the
/// function will save its return address, and the address, still in the link
/// register.
#[cfg(bpf_target_arch = "aarch64")]
#[inline(always)]
fn return_slot(regs: *const u8) -> (u64, u64) {
    let sp = stack_pointer(regs);
    if sp == 0 {
        return (0, 0);
    }
    // SAFETY: reading the saved registers through the helper, which fails
    // safely.
    match unsafe { bpf_probe_read_kernel(regs.wrapping_add(PT_REGS_LR) as *const u64) } {
        Ok(ret) => (sp, ret),
        Err(_) => (0, 0),
    }
}

/// The C++ operators new of a malloc library, whose returns are probed
/// (entry, as `malloc_enter`, keeping where the return address is).
#[uprobe]
pub fn operator_new_enter(ctx: ProbeContext) -> u32 {
    alloc_enter_with(&ctx, func::MALLOC, 1, true);
    0
}

/// The page of each process that holds the kernel's return trampoline for
/// uprobes (`[uprobes]` in its maps), `[start, end)`, as the user side
/// finds it.
#[map]
static XOL: HashMap<u32, [u64; 2]> = HashMap::with_max_entries(1024, 0);

/// Each thread's outermost operator new in progress that has no state (the
/// table of calls in progress was full at its entry): where its return
/// address is, and the address (see `return_slot`), which the kernel's
/// trampoline replaces all the same, and which `exception_raised` puts back.
/// Not preallocated (flag 1): it holds only those calls, which have one
/// thread each; its entries are as many as `ENTERED`'s, without which a call
/// keeps none.
#[map]
static NEW_SLOT: HashMap<u32, [u64; 2]> = HashMap::with_max_entries(1 << 16, 1);

/// On `_Unwind_RaiseException`, through which every C++ exception starts to
/// unwind. To probe a function's return the kernel replaces its return address
/// on the stack with a trampoline of its own, which has no unwind information:
/// an exception thrown inside an operator new whose return is probed
/// (std::bad_alloc) would stop there and end the program in std::terminate. The
/// return address goes back where it was, so that the exception unwinds through
/// the operator as it would without memlive, and the allocation is given up.
/// The operator's state says where it is, or `NEW_SLOT` when the table had no
/// room for its state. It is written only while the operator's frame is still
/// on the stack (above the stack pointer) and only over the trampoline's
/// address, nothing else. An exception caught inside the operator has the
/// trampoline put back (`exception_caught`).
#[uprobe]
pub fn exception_raised(ctx: ProbeContext) -> u32 {
    let Some((tid, _, _)) = tracked() else { return 0 };
    let mut stateless = 0;
    if let Some(v) = ENTERED.get_ptr_mut(&tid) {
        // The calls without a state it unwinds through never return: none
        // is open any more. One it does not leave returns at depth 0, and
        // counts then, as each did without the depth.
        // SAFETY: this thread's own entry.
        unsafe {
            stateless = (*v & STATELESS) >> entered::STATELESS_SHIFT;
            *v &= (entered::SYSCALL | entered::ALLOC) as u64;
        }
    }
    let regs = ctx.as_ptr() as *const u8;
    // SAFETY: a lookup in a map of plain integers.
    if let Some(&[slot, ret]) = unsafe { NEW_SLOT.get(&tid) } {
        let _ = NEW_SLOT.remove(&tid);
        let at = put_back(regs, slot, ret);
        if at != 0 && stateless == 1 {
            note_put_back(ctx.arg::<u64>(0).unwrap_or(0), at | TAKE_UP_STATELESS, slot, ret);
        }
    }
    let Some(st) = ALLOC_STATE.get_ptr_mut(&tid) else { return 0 };
    // SAFETY: this thread's own entry; nothing else writes it.
    let (slot, ret, depth) = unsafe {
        if (*st).depth == 0 {
            return 0;
        }
        let pending = ((*st).ret_slot, (*st).ret_addr, (*st).depth);
        (*st).depth = 0;
        (*st).ret_slot = 0;
        pending
    };
    let at = put_back(regs, slot, ret);
    if at != 0 && depth == 1 {
        note_put_back(ctx.arg::<u64>(0).unwrap_or(0), at | TAKE_UP_STATE, slot, ret);
    }
    0
}

/// Flags in the low bits of where `put_back` wrote, which is 8-byte
/// aligned. The trampoline's address it wrote over was the first of the
/// trampoline page, which `exception_caught` puts back: the one place the
/// kernel puts it.
const TRAMPOLINE_FIRST: u64 = 1;
/// How `exception_caught` takes up an operator again whose return address
/// `exception_raised` put back: by its state in `ALLOC_STATE`, or as a call
/// without one (`NEW_SLOT`). Only the outermost of the thread's calls, open
/// alone: of several, the catch would not tell which ones the exception
/// left.
const TAKE_UP_STATE: u64 = 2;
const TAKE_UP_STATELESS: u64 = 4;
const PUT_FLAGS: u64 = TRAMPOLINE_FIRST | TAKE_UP_STATE | TAKE_UP_STATELESS;

/// A return address `exception_raised` put back in place of the kernel's
/// trampoline, until the exception is caught (see `exception_caught`).
#[repr(C)]
struct PutBack {
    /// The exception, as `_Unwind_RaiseException` and `__cxa_begin_catch`
    /// are given it.
    exception: u64,
    /// Where the trampoline's address was, with `TRAMPOLINE_FIRST` and
    /// `TAKE_UP_STATE` or `TAKE_UP_STATELESS` in its low bits.
    at: u64,
    /// The operator's return slot and address, as its entry kept them (see
    /// `return_slot`), and as `NEW_SLOT` keeps them.
    slot_ret: [u64; 2],
}

/// Each thread's return address put back by the exception it is raising
/// (see `PutBack`). Not preallocated (flag 1), as `NEW_SLOT`.
#[map]
static PUT_BACK: HashMap<u32, PutBack> = HashMap::with_max_entries(1 << 16, 1);

/// Puts the return address `ret` of a call back where it was, at `slot` (see
/// `return_slot`), in place of the kernel's trampoline, while the call's frame
/// is still above the stack pointer in the saved registers `regs`, for
/// `exception_raised`. Returns where it wrote, with `TRAMPOLINE_FIRST` as
/// `trampoline_slot` sets it, or 0 if it wrote nothing. Not inlined: it runs
/// for each of two calls.
#[inline(never)]
fn put_back(regs: *const u8, slot: u64, ret: u64) -> u64 {
    if slot == 0 {
        return 0;
    }
    let sp = stack_pointer(regs);
    if sp == 0 || sp >= slot {
        return 0;
    }
    let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    // SAFETY: a lookup in a map of plain integers.
    let Some(xol) = (unsafe { XOL.get(&tgid) }) else { return 0 };
    let found = trampoline_slot(slot, sp, xol[0], xol[1]);
    let at = found & !TRAMPOLINE_FIRST;
    // SAFETY: `at` is this thread's own stack, in a frame that is still
    // live, and holds the kernel's trampoline address, which this puts back
    // as it was: the helper fails safely.
    if at == 0 || unsafe { bpf_probe_write_user(at as *mut _, &ret as *const u64 as *const _, 8) } != 0 {
        return 0;
    }
    found
}

/// Notes in `PUT_BACK` the return address `put_back` put back (`at`, its
/// result with the flags of `PutBack::at`) of the operator whose return
/// slot and address were `slot` and `ret`, for the catch of `exception`.
/// Not inlined, as `put_back`: apart, each keeps a small stack.
#[inline(never)]
fn note_put_back(exception: u64, at: u64, slot: u64, ret: u64) {
    let tid = bpf_get_current_pid_tgid() as u32;
    let Some(zero) = ZERO_PUT_BACK.get(0) else { return };
    if PUT_BACK.insert(&tid, zero, 0).is_err() {
        return;
    }
    let Some(put) = PUT_BACK.get_ptr_mut(&tid) else { return };
    // SAFETY: this thread's own entry, just made; only the thread itself
    // uses it.
    unsafe {
        (*put).exception = exception;
        (*put).at = at;
        (*put).slot_ret = [slot, ret];
    }
}

/// On `__cxa_begin_catch`, which every C++ catch calls first. An exception
/// can be caught inside the operator new whose return address
/// `exception_raised` put back: a new handler that throws and catches an
/// exception of its own, or an allocator that catches what its new handler
/// threw. The operator then goes on, and may return a block, which its
/// return would neither report nor count lost without the kernel's
/// trampoline. So the trampoline's address goes back where it was, while the
/// operator's frame is still live and the word there still holds the return
/// address put back, and the call is taken up again (see `take_up`): its
/// return reports the block, and another exception it lets out finds the
/// return address to put back.
#[uprobe]
pub fn exception_caught(ctx: ProbeContext) -> u32 {
    let Some((tid, _, _)) = tracked() else { return 0 };
    let Some(put) = PUT_BACK.get_ptr(&tid) else { return 0 };
    // SAFETY: this thread's own entry; only the thread itself uses it.
    if ctx.arg::<u64>(0) != Some(unsafe { (*put).exception }) {
        // Another exception, thrown and caught while this one unwinds.
        return 0;
    }
    caught_inside(tid, ctx.as_ptr() as *const u8, put);
    let _ = PUT_BACK.remove(&tid);
    0
}

/// For `exception_caught`, with the saved registers `regs` of the catch:
/// puts the trampoline back over the return address `put` tells of, and
/// takes the operator up again, if the catch is inside it. Not inlined: the
/// program's stack stays small.
#[inline(never)]
fn caught_inside(tid: u32, regs: *const u8, put: *const PutBack) {
    // SAFETY: `put` is this thread's own `PUT_BACK` entry.
    let (flags, ret) = unsafe { ((*put).at, (*put).slot_ret[1]) };
    let at = flags & !PUT_FLAGS;
    let sp = stack_pointer(regs);
    if flags & TRAMPOLINE_FIRST == 0 || sp == 0 || sp >= at {
        // Caught outside the operator, whose frame is gone, or the
        // trampoline's address is not known for sure.
        return;
    }
    let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    // SAFETY: a lookup in a map of plain integers.
    let Some(xol) = (unsafe { XOL.get(&tgid) }) else { return };
    // SAFETY: reading user memory through the helper, which fails safely.
    if unsafe { bpf_probe_read_user(at as *const u64) } != Ok(ret) || !take_up(tid, put) {
        return;
    }
    // SAFETY: `at` is this thread's own stack, in the operator's frame, which
    // is still live, and holds the return address this puts the kernel's
    // trampoline over again, as it was before the exception: the kernel
    // still keeps the call's return, which it drops only for frames gone.
    // The helper fails safely.
    if unsafe { bpf_probe_write_user(at as *mut _, &xol[0] as *const u64 as *const _, 8) } != 0 {
        give_up(tid);
    }
}

/// Takes thread `tid`'s operator `put` tells of up again, as at its entry,
/// before its trampoline goes back: by its state, if nothing took that over
/// since the exception gave it up, else as a call without one. False if
/// neither can be done.
#[inline(always)]
fn take_up(tid: u32, put: *const PutBack) -> bool {
    // SAFETY: `put` is this thread's own `PUT_BACK` entry.
    if unsafe { (*put).at } & TAKE_UP_STATE != 0
        && let Some(st) = ALLOC_STATE.get_ptr_mut(&tid)
    {
        // SAFETY: this thread's own entries; nothing else writes them.
        unsafe {
            if (*st).depth != 0 {
                return false;
            }
            if (*st).ret_slot == 0 {
                (*st).depth = 1;
                (*st).ret_slot = (*put).slot_ret[0];
                (*st).ret_addr = (*put).slot_ret[1];
                return true;
            }
        }
    }
    let Some(v) = ENTERED.get_ptr_mut(&tid) else { return false };
    // SAFETY: this thread's own entries.
    unsafe {
        if *v & STATELESS != 0 || NEW_SLOT.insert(&tid, &(*put).slot_ret, 0).is_err() {
            return false;
        }
        *v = (*v & BELOW_SP & !(entered::REPORTED as u64))
            | (1 << entered::STATELESS_SHIFT)
            | sp_bits((*put).slot_ret[0]);
    }
    true
}

/// Undoes `take_up` when the trampoline could not go back: the operator
/// then returns past its probe, its block neither reported nor counted.
#[inline(always)]
fn give_up(tid: u32) {
    if NEW_SLOT.remove(&tid).is_ok() {
        if let Some(v) = ENTERED.get_ptr_mut(&tid) {
            // SAFETY: this thread's own entry.
            unsafe { *v &= (entered::SYSCALL | entered::ALLOC) as u64 };
        }
    } else if let Some(st) = ALLOC_STATE.get_ptr_mut(&tid) {
        // SAFETY: this thread's own entry.
        unsafe {
            (*st).depth = 0;
            (*st).ret_slot = 0;
        }
    }
}

/// Where the stack holds the kernel's trampoline address, which lies in
/// `[start, end)`, for a probed operator whose return address was at
/// `slot` at its entry, with `TRAMPOLINE_FIRST` if the address is `start`;
/// 0 if nowhere. On x86-64, that slot.
#[cfg(bpf_target_arch = "x86_64")]
#[inline(always)]
fn trampoline_slot(slot: u64, _sp: u64, start: u64, end: u64) -> u64 {
    // SAFETY: reading user memory through the helper, which fails safely.
    let Ok(now) = (unsafe { bpf_probe_read_user(slot as *const u64) }) else { return 0 };
    if now < start || now >= end {
        return 0;
    }
    slot | if now == start { TRAMPOLINE_FIRST } else { 0 }
}

/// On aarch64 the return address was in the link register at the entry, and
/// `slot` is the stack pointer then: the operator saved the register, holding
/// the trampoline's address, in its frame record below that. The nearest word
/// below `slot` that holds the address, still above the stack pointer `sp`, at
/// most 256 bytes down, with `TRAMPOLINE_FIRST` as above.
#[cfg(bpf_target_arch = "aarch64")]
#[inline(always)]
fn trampoline_slot(slot: u64, sp: u64, start: u64, end: u64) -> u64 {
    for k in 1..=32u64 {
        let at = slot.wrapping_sub(8 * k);
        if at < sp {
            return 0;
        }
        // SAFETY: reading user memory through the helper, which fails
        // safely.
        let Ok(now) = (unsafe { bpf_probe_read_user(at as *const u64) }) else { return 0 };
        if now >= start && now < end {
            return at | if now == start { TRAMPOLINE_FIRST } else { 0 };
        }
    }
    0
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

/// Requested size and the block's address, from the call's state and its
/// result. Reads the state's fields where needed: a copy would sit on the
/// stack.
#[inline(always)]
fn size_and_addr(st: *const AllocState, ret: u64) -> (u64, u64) {
    // SAFETY: the calling thread's own `ALLOC_STATE` entry.
    let a = |i: usize| unsafe { (*st).args[i] };
    match unsafe { (*st).func } {
        func::CALLOC => (a(0).wrapping_mul(a(1)), ret),
        func::REALLOC => (a(1), ret),
        func::REALLOCARRAY => {
            // Of a product that does not fit, nothing is allocated, also
            // where what is left of it is 0 (which frees the block). It
            // fits if the two numbers have 64 leading zeros together. With
            // fewer it is 2 to the 63rd at least, which no allocator gives.
            // The compiler makes other checks, by a division too, a
            // multiplication of 128 bits, which eBPF does not have.
            let (n, size) = (a(1), a(2));
            let fits = n.leading_zeros() + size.leading_zeros() >= 64;
            (if fits { n.wrapping_mul(size) } else { u64::MAX }, ret)
        }
        func::ALIGNED_ALLOC | func::MEMALIGN => (a(1), ret),
        func::POSIX_MEMALIGN => {
            // Returns 0 on success and stores the block through `a[0]`.
            let addr = if ret == 0 { unsafe { bpf_probe_read_user(a(0) as *const u64).unwrap_or(0) } } else { 0 };
            (a(2), addr)
        }
        _ => (a(0), ret),
    }
}

/// The return of thread `tid`'s allocation call that has no state, which
/// returned `ret`: counted lost once per call of the program (see
/// `stateless_return`), and told to the translator. Not inlined: the kernel
/// sizes a subprogram's stack apart from its caller's, and `alloc_return`'s
/// own is at the size from which it would move to a private stack.
#[inline(never)]
fn returned_stateless(tid: u32, tgid: u32, ret: u64) {
    if let Some(slot) = stateless_return(tid) {
        count_lost(slot);
    }
    allocation_lost(tid, tgid, ret);
}

/// Attached to the return of every allocation function.
#[uretprobe]
pub fn alloc_return(ctx: RetProbeContext) -> u32 {
    let Some((tid, tgid, _)) = tracked() else { return 0 };
    let Some(st) = ALLOC_STATE.get_ptr_mut(&tid) else {
        // The call has no state: the table was full at its entry, or the
        // call was in flight when tracing started, which a thread never
        // seen entering one shows.
        returned_stateless(tid, tgid, ctx.ret());
        return 0;
    };
    // SAFETY: this thread's own entry; nothing else writes it.
    unsafe {
        if (*st).depth == 0 {
            // A return no entry accounts for: its state was given up (see
            // `exception_raised`) or made again since.
            count_lost(lost::STATE_HEAP);
            allocation_lost(tid, tgid, ctx.ret());
            return 0;
        }
        (*st).depth -= 1;
        if (*st).depth > 0 {
            return 0;
        }
    }
    report_allocation(&ctx, tid, st);
    // The outermost call returned: its entry goes, so that the table holds
    // the calls in progress, and the entries exceptions left at depth 0.
    let _ = ALLOC_STATE.remove(&tid);
    0
}

/// Reports the allocation whose outermost call returns, from its state
/// `st` and its result: a record, or in state mode a block of `LIVE`.
#[inline(always)]
fn report_allocation(ctx: &RetProbeContext, tid: u32, st: *const AllocState) {
    let (size, addr) = size_and_addr(st, ctx.ret());
    // SAFETY: the calling thread's own `ALLOC_STATE` entry.
    let realloc = matches!(unsafe { (*st).func }, func::REALLOC | func::REALLOCARRAY);
    if addr == 0 && !(realloc && size == 0) {
        // Failed (realloc(p, 0) returning NULL is a free, not a failure).
        return;
    }
    let Some(cfg) = config() else { return };
    if !realloc && size < cfg.min_alloc {
        return;
    }
    if cfg.alloc_state_mode != 0 {
        // A block made too small by a realloc is no longer kept.
        let addr = if size < cfg.min_alloc { 0 } else { addr };
        live_update(ctx, tid, st, addr, size, realloc);
        return;
    }
    if cfg.stack_window != 0 {
        let Some(mut entry) = EVENTS.reserve::<AllocWindowRecord>(0) else {
            count_lost(lost::RING_HEAP);
            return;
        };
        let w = entry.as_mut_ptr();
        let regs = ctx.as_ptr() as *const u8;
        // SAFETY: `w` points to a reserved, writable record in the ring;
        // the helpers read the saved registers and user memory, fail
        // safely, and write at most the given number of bytes (zeros on a
        // failure) into the record, never onto this program's stack.
        unsafe {
            fill_alloc(ctx, st, addr, &mut (*w).a);
            (*w).bp = frame_pointer(regs);
            let sp = stack_pointer(regs);
            (*w).sp = sp;
            let window = (*w).window.as_mut_ptr().cast();
            if sp == 0 || gen_read_user(window, (8 * WINDOW_WORDS) as u32, sp as *const _) != 0 {
                (*w).window[0] = 0;
            }
        }
        entry.submit(wake_flags());
        return;
    }
    let Some(mut entry) = EVENTS.reserve::<AllocRecord>(0) else {
        count_lost(lost::RING_HEAP);
        return;
    };
    let r = entry.as_mut_ptr();
    // SAFETY: `r` points to a reserved, writable record in the ring.
    unsafe { fill_alloc(ctx, st, addr, r) };
    entry.submit(wake_flags());
}

/// Fills the record `r` of the allocation that returns `addr`, as
/// `alloc_return` sends it.
#[inline(always)]
unsafe fn fill_alloc(ctx: &RetProbeContext, st: *const AllocState, addr: u64, r: *mut AllocRecord) {
    // SAFETY: the caller's: `r` is a reserved record in the ring, and `st`
    // this thread's own entry.
    unsafe {
        let id = bpf_get_current_pid_tgid();
        (*r).kind = kind::ALLOC;
        (*r).tid = id as u32;
        (*r).tgid = (id >> 32) as u32;
        (*r).func = (*st).func;
        (*r).entry_ns = (*st).entry_ns;
        (*r).ts_ns = bpf_ktime_get_ns();
        (*r).args[0] = (*st).args[0];
        (*r).args[1] = (*st).args[1];
        (*r).args[2] = (*st).args[2];
        (*r).ret = addr;
        (*r)._pad = 0;
        // At the return the frame pointer chain starts in the caller, so the
        // first frame is the call site itself.
        let n = bpf_get_stack(ctx.as_ptr(), (*r).frames.as_mut_ptr().cast(), (8 * ALLOC_WALK) as u32, BPF_F_USER_STACK);
        (*r).nframes = if n > 0 { (n / 8) as u32 } else { 0 };
        (*r).caller = if n > 0 { frameless_caller(ctx, (*r).frames[0]) } else { 0 };
    }
}

/// At the return of an allocation function into `ip`: if `ip` is inside an
/// allocator function that keeps no frame pointer (`FRAMELESS`), that
/// function's own return address, read where it keeps it above the stack
/// pointer; else 0.
#[inline(always)]
fn frameless_caller(ctx: &RetProbeContext, ip: u64) -> u64 {
    // SAFETY: a lookup in a map whose values are plain numbers.
    let Some(&above) = (unsafe { FRAMELESS.get(&ip) }) else { return 0 };
    let Some(cfg) = config() else { return 0 };
    if cfg.pt_regs_sp == u32::MAX {
        return 0;
    }
    let regs = ctx.as_ptr() as *const u8;
    // SAFETY: reading the saved registers and user memory through the
    // helpers, which fail safely.
    let sp: u64 =
        unsafe { bpf_probe_read_kernel(regs.wrapping_add(cfg.pt_regs_sp as usize) as *const u64) }.unwrap_or(0);
    if sp == 0 {
        return 0;
    }
    unsafe { bpf_probe_read_user(sp.wrapping_add(above as u64) as *const u64) }.unwrap_or(0)
}

/// State mode: whether this thread's free of the block at `ptr` is the one that this
/// processor saw last, come again (see [`JUST_FREED`]).
#[inline(always)]
fn comes_twice(ptr: u64) -> bool {
    let Some(latest) = JUST_FREED.get_ptr_mut(0) else { return false };
    let thread = bpf_get_current_pid_tgid();
    // SAFETY: this processor's own entry. Another thread that runs here in between can
    // only make two frees look different.
    unsafe {
        let same = (*latest)[0] == thread && (*latest)[1] == ptr;
        (*latest)[0] = thread;
        (*latest)[1] = ptr;
        same
    }
}

/// State mode: whether a block that a realloc gave up, and that `LIVE` does not have, can
/// be one from before tracing started that is large enough to be told of. `LIVE` does not
/// have the blocks that were too small either. One that the realloc made small (`small`)
/// most likely was small before.
#[inline(always)]
fn may_be_older(small: bool) -> bool {
    let Some(cfg) = config() else { return false };
    cfg.min_alloc == 0 || (cfg.from_start == 0 && !small)
}

/// State mode: forgets the block a realloc replaced and records the new
/// one in `LIVE`, if there is one (`addr` 0: there is none, or, with a `size`, it is
/// too small). A block that cannot be recorded counts as lost.
#[inline(always)]
fn live_update(ctx: &RetProbeContext, tid: u32, st: *const AllocState, addr: u64, size: u64, realloc: bool) {
    if realloc {
        // SAFETY: the calling thread's own `ALLOC_STATE` entry.
        let old = unsafe { &(*st).args[0] };
        if *old != 0 && LIVE.remove(old).is_err() && may_be_older(addr == 0 && size != 0) {
            // SAFETY: as above. The time is read only here, so that the program does not
            // have to keep it on its stack.
            tell_free(*old, 0, 0, true, unsafe { (*st).entry_ns });
        }
    }
    if addr == 0 {
        return;
    }
    let b = match LIVE_SCRATCH.get_ptr_mut(&tid) {
        Some(b) => b,
        None => {
            let Some(zero) = ZERO_BLOCK.get(0) else { return };
            let _ = LIVE_SCRATCH.insert(&tid, zero, 0);
            let Some(b) = LIVE_SCRATCH.get_ptr_mut(&tid) else {
                count_lost(lost::LIVE);
                return;
            };
            b
        }
    };
    // SAFETY: this thread's own scratch entry; the helper writes at most
    // the given number of bytes.
    unsafe {
        (*b).size = size;
        (*b).ts_ns = bpf_ktime_get_ns();
        (*b).tid = tid;
        let n = bpf_get_stack(ctx.as_ptr(), (*b).frames.as_mut_ptr().cast(), (8 * LIVE_WALK) as u32, BPF_F_USER_STACK);
        (*b).nframes = if n > 0 { (n / 8) as u32 } else { 0 };
        (*b).caller = if n > 0 { frameless_caller(ctx, (*b).frames[0]) } else { 0 };
        if LIVE.insert(&addr, &*b, 0).is_err() {
            count_lost(lost::LIVE);
        }
    }
}

#[inline(always)]
fn free_enter(ptr: u64, given: u64) {
    let Some((tid, _, _)) = tracked() else { return };
    if ptr == 0 || in_allocator(tid) != 0 {
        return;
    }
    let Some(cfg) = config() else { return };
    let state_mode = cfg.alloc_state_mode != 0;
    if state_mode {
        // The reader finds in `LIVE` that a block is gone. One from before tracing
        // started was never there, so its free is told.
        let again = comes_twice(ptr);
        if LIVE.remove(&ptr).is_ok() || again {
            return;
        }
    }
    // glibc's chunk header: the size of the chunk, with flags in the low
    // three bits. The freeing thread still owns the chunk, so it is stable.
    // SAFETY: reading user memory through the helper, which fails safely.
    let header: u64 = unsafe { bpf_probe_read_user((ptr - 8) as *const u64).unwrap_or(0) };
    // The most the block can hold, 0 if not known: a header on a page that
    // is swapped out cannot be read here.
    let size = if cfg.glibc_headers != 0 { header & !7 } else { given };
    // A block that is not in `LIVE` was too small for it, if every block was seen allocated.
    let unknown_is_small = state_mode && cfg.from_start != 0;
    if size < cfg.min_alloc && (size != 0 || unknown_is_small) {
        return;
    }
    tell_free(ptr, header, given, false, unsafe { bpf_ktime_get_ns() });
}

/// Sends the record of a free of `ptr` at `now` by this thread: with the word before the
/// block, `header`, and the size that the call gave, each 0 if it is not known; and whether
/// a realloc gave the block up (`moved`).
#[inline(always)]
fn tell_free(ptr: u64, header: u64, given: u64, moved: bool, now: u64) {
    let Some(mut entry) = EVENTS.reserve::<Record>(0) else {
        count_lost(lost::RING_HEAP);
        return;
    };
    let r = entry.as_mut_ptr();
    let id = bpf_get_current_pid_tgid();
    // SAFETY: `r` points to a reserved, writable record in the ring.
    unsafe {
        (*r).kind = kind::FREE;
        (*r).tid = id as u32;
        (*r).tgid = (id >> 32) as u32;
        (*r).flags = 0;
        (*r).entry_ns = now;
        (*r).ts_ns = now;
        (*r).args[0] = ptr;
        (*r).args[1] = header;
        (*r).args[2] = given;
        (*r).args[3] = moved as u64;
        (*r).args[4] = 0;
        (*r).args[5] = 0;
        (*r).ret = 0;
    }
    entry.submit(wake_flags());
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

// ----- the annotation API's USDT probes ------------------------

/// Writes an annotation: the probe site in `include/memlive.h` puts the
/// text's address, the block and its size in the first three argument
/// registers. The text is copied straight into the ring, so the program
/// keeps nothing on its stack (see `bpf_stack` in mlv-trace).
#[inline(always)]
fn note(ctx: &ProbeContext, k: u32) {
    let Some((tid, tgid, _)) = tracked() else { return };
    let Some(mut entry) = EVENTS.reserve::<NoteRecord>(0) else {
        count_lost(lost::RING_HEAP);
        return;
    };
    let r = entry.as_mut_ptr();
    let text: u64 = ctx.arg(0).unwrap_or(0);
    // SAFETY: `r` points to a reserved, writable record in the ring; the
    // text is read through the helper, which fails safely.
    unsafe {
        (*r).kind = k;
        (*r).tid = tid;
        (*r).tgid = tgid;
        (*r)._pad = 0;
        (*r).ts_ns = bpf_ktime_get_ns();
        (*r).ptr = ctx.arg(1).unwrap_or(0);
        (*r).size = ctx.arg(2).unwrap_or(0);
        (*r).text[0] = 0;
        let _ = bpf_probe_read_user_str_bytes(text as *const u8, &mut (*r).text);
    }
    entry.submit(wake_flags());
}

#[uprobe]
pub fn usdt_pool_alloc(ctx: ProbeContext) -> u32 {
    note(&ctx, kind::POOL_ALLOC);
    0
}

#[uprobe]
pub fn usdt_pool_free(ctx: ProbeContext) -> u32 {
    note(&ctx, kind::POOL_FREE);
    0
}

#[uprobe]
pub fn usdt_mark(ctx: ProbeContext) -> u32 {
    note(&ctx, kind::MARK);
    0
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
