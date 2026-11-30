//! What mviewer's eBPF programs and their loader exchange.
//!
//! This crate is compiled twice: for the BPF target, as part of the
//! programs that run in the kernel (`mv-ebpf`), and for the host, as part of
//! the loader (`mv-trace`, with the `user` feature). Everything here is
//! plain `#[repr(C)]` data, so both sides agree on the layout byte for byte.
#![no_std]

/// Kinds of [`Record`].
pub mod kind {
    /// `mmap`: args are addr, len, prot, flags, fd, offset; `ret` is the address.
    pub const MMAP: u32 = 1;
    /// `munmap`: args are addr, len.
    pub const MUNMAP: u32 = 2;
    /// `mremap`: args are old addr, old len, new len, flags, new addr; `ret` is the new address.
    pub const MREMAP: u32 = 3;
    /// `mprotect` or `pkey_mprotect`: args are addr, len, prot.
    pub const MPROTECT: u32 = 4;
    /// `brk`: arg is the requested break; `ret` is the resulting break.
    pub const BRK: u32 = 5;
    /// `madvise` with an advice that discards pages: args are addr, len, advice.
    pub const MADVISE: u32 = 6;
    /// `clone3`: args are flags, stack, stack size, tls; `ret` is the child's tid.
    pub const CLONE3: u32 = 7;
    /// `clone`: args are flags, new stack pointer, tls; `ret` is the child's tid.
    pub const CLONE: u32 = 8;
    /// A task was created (`task:task_newtask`): args are tid, clone flags,
    /// and the name in args 2 and 3 (16 bytes).
    pub const TASK_NEW: u32 = 9;
    /// A task exited (`sched:sched_process_exit`): args are tid, and 1 if
    /// it was the last thread of its process.
    pub const TASK_EXIT: u32 = 10;
    /// A task was renamed (`task:task_rename`): args are tid, then the new
    /// name in args 1 and 2.
    pub const TASK_RENAME: u32 = 11;
    /// A task executed a new program (`sched:sched_process_exec`): args are
    /// the tid, and 1 if the task was a process sharing the target's memory
    /// (it now has its own).
    pub const EXEC: u32 = 12;
    /// A thread was switched off its CPU: arg 0 is its user stack pointer.
    pub const STACK_POINTER: u32 = 13;
    /// An allocation function returned: an [`super::AllocRecord`].
    pub const ALLOC: u32 = 20;
    /// free, free_sized or free_aligned_sized was entered: args are the
    /// pointer, the 8 bytes before it (glibc's chunk header, which holds the
    /// chunk size), and the size given to free_sized (0 if none).
    pub const FREE: u32 = 21;
}

/// Allocation functions, in [`AllocRecord::func`].
pub mod func {
    /// malloc(size)
    pub const MALLOC: u32 = 1;
    /// calloc(count, size)
    pub const CALLOC: u32 = 2;
    /// realloc(ptr, size)
    pub const REALLOC: u32 = 3;
    /// reallocarray(ptr, count, size)
    pub const REALLOCARRAY: u32 = 4;
    /// aligned_alloc(alignment, size)
    pub const ALIGNED_ALLOC: u32 = 5;
    /// memalign(alignment, size)
    pub const MEMALIGN: u32 = 6;
    /// posix_memalign(&ptr, alignment, size): the block is returned through
    /// the first argument.
    pub const POSIX_MEMALIGN: u32 = 7;
    /// valloc(size)
    pub const VALLOC: u32 = 8;
    /// pvalloc(size)
    pub const PVALLOC: u32 = 9;
}

/// Frames of user stack captured per allocation. The site of an allocation
/// is normally within the first few (malloc's caller, maybe operator new
/// and a container's growth function, then the code that wanted memory).
pub const ALLOC_FRAMES: usize = 16;

/// Bit in [`Record::flags`]: the system call was made while the thread was
/// inside an allocation function, so the mapping belongs to the allocator.
pub const FLAG_IN_ALLOCATOR: u32 = 1;

/// One allocation, written by the return probe of the outermost allocation
/// call of a thread.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct AllocRecord {
    pub kind: u32,
    pub tid: u32,
    pub tgid: u32,
    /// Which function ([`func`]).
    pub func: u32,
    pub entry_ns: u64,
    pub ts_ns: u64,
    /// The function's first three arguments.
    pub args: [u64; 3],
    /// The return value: the block's address (or, for posix_memalign, the
    /// address it stored).
    pub ret: u64,
    /// How many of `frames` are valid.
    pub nframes: u32,
    pub _pad: u32,
    /// Return addresses, innermost first, starting in malloc's caller.
    pub frames: [u64; ALLOC_FRAMES],
}

/// A live block in state mode (`LIVE` map, keyed by address).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct LiveBlock {
    pub size: u64,
    pub ts_ns: u64,
    pub tid: u32,
    pub nframes: u32,
    pub frames: [u64; LIVE_FRAMES],
}

/// Frames kept per live block in state mode, where memory is per block.
pub const LIVE_FRAMES: usize = 8;

/// One traced operation, written by the kernel side into the ring buffer.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Record {
    pub kind: u32,
    /// Thread that performed it.
    pub tid: u32,
    /// Its process (thread group).
    pub tgid: u32,
    /// See [`FLAG_IN_ALLOCATOR`].
    pub flags: u32,
    /// CLOCK_MONOTONIC when the system call was entered (0 for tracepoints
    /// that are not system calls).
    pub entry_ns: u64,
    /// CLOCK_MONOTONIC when the operation completed.
    pub ts_ns: u64,
    pub args: [u64; 6],
    /// System call result.
    pub ret: i64,
}

/// Index into the `RSS` array map of each of the kernel's per-process
/// memory counters (`enum mm_counter`), as reported by `kmem:rss_stat`.
pub mod rss {
    pub const FILE: u32 = 0;
    pub const ANON: u32 = 1;
    pub const SWAP: u32 = 2;
    pub const SHMEM: u32 = 3;
    /// Number of counter updates seen so far, to notice a change cheaply.
    pub const UPDATES: u32 = 4;
    pub const SLOTS: u32 = 5;
}

/// Roles in the `TARGETS` map.
pub mod role {
    /// The process being watched.
    pub const TARGET: u32 = 1;
    /// A process sharing its address space (created with `CLONE_VM` but
    /// without `CLONE_THREAD`, as `vfork` and `posix_spawn` do), until it
    /// executes a program or exits.
    pub const SHARES_MEMORY: u32 = 2;
}

/// Settings the loader fills in before attaching the programs. Field
/// offsets of tracepoints other than system calls change between kernel
/// versions, so they are read from tracefs at load time instead of being
/// compiled in. An offset of `u32::MAX` means the field does not exist.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub newtask_pid: u32,
    pub newtask_comm: u32,
    pub newtask_flags: u32,
    pub rename_pid: u32,
    pub rename_newcomm: u32,
    pub exit_group_dead: u32,
    pub rss_curr: u32,
    pub rss_member: u32,
    pub rss_size: u32,
    /// Offset of the stack pointer in `struct pt_regs` (architecture ABI).
    pub pt_regs_sp: u32,
    /// Minimum time between two stack-pointer samples of one thread.
    pub sp_interval_ns: u64,
    /// Allocations smaller than this are not reported (0: all).
    pub min_alloc: u64,
    /// 0: report every allocation and free; 1: state mode, only keep the
    /// live blocks in the `LIVE` map, which the user side reads.
    pub alloc_state_mode: u32,
    pub _pad: u32,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            newtask_pid: u32::MAX,
            newtask_comm: u32::MAX,
            newtask_flags: u32::MAX,
            rename_pid: u32::MAX,
            rename_newcomm: u32::MAX,
            exit_group_dead: u32::MAX,
            rss_curr: u32::MAX,
            rss_member: u32::MAX,
            rss_size: u32::MAX,
            pt_regs_sp: u32::MAX,
            sp_interval_ns: 50_000_000,
            min_alloc: 0,
            alloc_state_mode: 0,
            _pad: 0,
        }
    }
}

#[cfg(feature = "user")]
mod user {
    // SAFETY: both types are `#[repr(C)]`, `Copy`, contain only integers
    // and have no padding the kernel could leave uninitialised (the explicit
    // `_pad` field takes the only gap).
    unsafe impl aya::Pod for super::Record {}
    unsafe impl aya::Pod for super::Config {}
    unsafe impl aya::Pod for super::AllocRecord {}
    unsafe impl aya::Pod for super::LiveBlock {}
}
