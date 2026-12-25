//! What memlive's tracers (its eBPF programs and its preload agent) and
//! the collector exchange, and the facts of each machine they run on
//! ([`arch`]).
//!
//! This crate is compiled for the BPF target, as part of the programs that
//! run in the kernel (`mlv-ebpf`), and for the host: in the loader
//! (`mlv-trace`, with the `user` feature), the agent, the collectors and the
//! model. The records are plain `#[repr(C)]` data, so both sides agree on
//! the layout byte for byte.
#![no_std]

pub mod arch;
pub mod python;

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
    /// From the preload agent, which sees only the program's own calls (the
    /// allocator moves the break too), arg 1 is the break before the call.
    pub const BRK: u32 = 5;
    /// `madvise` with an advice that discards pages: args are addr, len, advice.
    pub const MADVISE: u32 = 6;
    /// `clone3`: args are flags, stack, stack size, tls; `ret` is the child's tid.
    pub const CLONE3: u32 = 7;
    /// `clone`: args are flags, new stack pointer, tls; `ret` is the child's tid.
    pub const CLONE: u32 = 8;
    /// A task was created (`task:task_newtask`): args are tid, clone flags,
    /// and the name in args 2 and 3 (16 bytes). Without `CLONE_THREAD`
    /// and `CLONE_VM`, it is a forked child process.
    pub const TASK_NEW: u32 = 9;
    /// A task exited (`sched:sched_process_exit`): args are tid, and 1 if
    /// it was the last thread of its process.
    pub const TASK_EXIT: u32 = 10;
    /// A task was renamed (`task:task_rename`): args are tid, then the new
    /// name in args 1 and 2.
    pub const TASK_RENAME: u32 = 11;
    /// A task executed a new program (`sched:sched_process_exec`): args are
    /// the tid, 1 if the task was a process sharing the target's memory
    /// (it now has its own: a child process), the name of the program in
    /// args 2 and 3 (16 bytes), and who the program is: the address of its
    /// vDSO in arg 4 and its executable's inode in arg 5, each 0 when not
    /// known (see [`super::Config::task_mm`]).
    pub const EXEC: u32 = 12;
    /// A thread was switched off its CPU: arg 0 is its user stack pointer.
    pub const STACK_POINTER: u32 = 13;
    /// `shmat`, which attaches a System V shared memory segment: args are
    /// the segment's id, the address asked for and the flags, then the size
    /// it was mapped with, which the call's arguments do not hold (0 when not
    /// known); `ret` is the address it was attached at.
    pub const SHMAT: u32 = 14;
    /// `shmdt`, which detaches the segment attached at its arg 0.
    pub const SHMDT: u32 = 15;
    /// An allocation function returned: an [`super::AllocRecord`].
    pub const ALLOC: u32 = 20;
    /// free, free_sized or free_aligned_sized was entered: args are the
    /// pointer, the 8 bytes before it (glibc's chunk header, which holds the
    /// chunk size), and the size given to free_sized (0 if none).
    pub const FREE: u32 = 21;
    /// Annotation API (preload agent only): a program allocated a block of
    /// its own pool. Args are the block and its size; the pool's name
    /// follows the frames (see `agent::RecordHeader::payload`).
    pub const POOL_ALLOC: u32 = 22;
    /// A program freed a block of its own pool: arg is the block, the
    /// pool's name follows the frames.
    pub const POOL_FREE: u32 = 23;
    /// A program marked a moment: its label follows the (absent) frames.
    pub const MARK: u32 = 24;
    /// A process forked (preload agent only, when children are followed):
    /// args are the child's pid, the parent's pid and the thread that
    /// called fork in the parent; the name follows. It is the child's first
    /// record, stamped when the parent was about to fork. If the program made
    /// the child without the C library, the agent did not see it: `func` is 1
    /// then, and the stamp is that of the child's first call.
    pub const FORK: u32 = 25;
    /// A process started a program with the agent loaded (preload agent
    /// only): args are its pid, its parent's and the address of the
    /// program's vDSO (`AT_SYSINFO_EHDR`), and `ret` is the inode of its
    /// executable, 0 when unknown; the name follows. The target's first is
    /// its start; another means that a followed process executed a program,
    /// or that a child started one of its own.
    pub const IMAGE: u32 = 26;
    /// An allocation function returned without the state of its entry
    /// (eBPF only): the call is counted lost, and this record tells the
    /// translator that an allocation of the thread came between its last free
    /// and its next, which is then no repeat. No args; `ret` is what the call
    /// returned: the block's address, but for posix_memalign, which returns 0
    /// or an error number.
    pub const ALLOC_LOST: u32 = 27;
    /// A part of what the code of a Python function is, which the agent gave a
    /// number (preload agent only; see [`super::python`]): args are the number,
    /// where the part begins and how many bytes there are in all. The part
    /// follows, without frames. The thread that met the function first writes
    /// it, before any record that has the number in its stack is written.
    pub const PYTHON_CODE: u32 = 28;
    /// A thread of the target ends (a kprobe on `do_exit`): args are the tid
    /// and the status it exits with, as `wait` reports it; the last thread's is
    /// the process's.
    pub const EXIT_CODE: u32 = 30;
    /// The out-of-memory killer marked a process as its victim
    /// (`oom:mark_victim`): it killed it with SIGKILL, or found it ending
    /// already. Arg is the pid of one of its threads, which the user side tells
    /// the target's by. Written by the task that ran out of memory, for any
    /// process, with that pid as its tid and tgid.
    pub const OOM_VICTIM: u32 = 31;
    /// A record of nothing but its kind, thread and process, which wakes
    /// memlive's reader while it sleeps until a record comes, for a change
    /// that writes no record: the target's memory counters (`rss_stat`).
    pub const WAKE: u32 = 32;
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

/// Frames of user stack kept per allocation. The site of an allocation
/// is normally within the first few (malloc's caller, maybe operator new
/// and a container's growth function, then the code that wanted memory).
pub const ALLOC_FRAMES: usize = 16;

/// Frames of user stack the kernel walks per allocation: those kept and one
/// more. A walk that fills them all went past [`ALLOC_FRAMES`], so the
/// reader keeps [`ALLOC_FRAMES`] and marks the stack as cut.
pub const ALLOC_WALK: usize = ALLOC_FRAMES + 1;

/// Entries of the `FRAMELESS` map: return addresses inside allocator
/// functions that keep no frame pointer, each with how far above the stack
/// pointer the function keeps its own return address (see `caller` in
/// [`AllocRecord`]). C++'s eight operators new take a few hundred.
pub const FRAMELESS_ENTRIES: u32 = 4096;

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
    /// When malloc's caller is an allocator function that keeps no frame
    /// pointer (one the user side put in `FRAMELESS`, such as C++'s
    /// operator new in a library built without frame pointers), that
    /// function's own return address, which the frame pointer chain skips:
    /// it belongs right after the first frame. Otherwise 0.
    pub caller: u64,
    /// Return addresses, innermost first, starting in malloc's caller: the
    /// frames kept and one more (see [`ALLOC_WALK`]).
    pub frames: [u64; ALLOC_WALK],
}

/// Words of stack an [`AllocWindowRecord`] carries.
pub const WINDOW_WORDS: usize = 32;

/// An allocation with the stack above the stack pointer at malloc's return
/// and the frame pointer register, for the reader to unwind frames that
/// keep no frame pointer with their call frame information: sent instead of an
/// [`AllocRecord`] when functions of the target keep none
/// (`Config::stack_window`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct AllocWindowRecord {
    pub a: AllocRecord,
    pub bp: u64,
    /// The stack pointer, 0 if it is not known: where the window starts.
    pub sp: u64,
    pub window: [u64; WINDOW_WORDS],
}

/// Bytes of a pool's name or a mark's label kept in a [`NoteRecord`].
pub const NOTE_TEXT: usize = 64;

/// An annotation a program made through its USDT probes (`include/memlive.h`):
/// a block of its own pool allocated ([`kind::POOL_ALLOC`]) or freed
/// ([`kind::POOL_FREE`]), or a mark ([`kind::MARK`]). Written by the probes'
/// uprobes when memlive attaches, where the preload agent is not there to
/// receive the same calls.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct NoteRecord {
    pub kind: u32,
    pub tid: u32,
    pub tgid: u32,
    pub _pad: u32,
    pub ts_ns: u64,
    /// The block, for pool records.
    pub ptr: u64,
    /// The block's size, for allocations.
    pub size: u64,
    /// The pool's name or the mark's label, ending with a zero byte.
    pub text: [u8; NOTE_TEXT],
}

/// A live block in state mode (`LIVE` map, keyed by address).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct LiveBlock {
    pub size: u64,
    pub ts_ns: u64,
    pub tid: u32,
    pub nframes: u32,
    /// As [`AllocRecord::caller`].
    pub caller: u64,
    /// The frames kept and one more (see [`LIVE_WALK`]).
    pub frames: [u64; LIVE_WALK],
}

/// Frames kept per live block in state mode, where memory is per block.
pub const LIVE_FRAMES: usize = 8;

/// Frames walked per live block: those kept and one more, which says that
/// the stack was cut (as [`ALLOC_WALK`]).
pub const LIVE_WALK: usize = LIVE_FRAMES + 1;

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

/// A system call that changed the address space (a [`Record`] of kind
/// [`kind::MMAP`], [`kind::MUNMAP`], [`kind::MREMAP`], [`kind::MPROTECT`],
/// [`kind::BRK`], [`kind::MADVISE`], [`kind::SHMAT`] or [`kind::SHMDT`])
/// with the user call stack of the thread that made it, as the kernel walks it
/// by frame pointers. The reader finds out how far that walk holds, and walks
/// the stack of a [`MapWindowRecord`] itself.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct MapRecord {
    pub r: Record,
    /// The thread's stack pointer and frame pointer registers as it made the call,
    /// 0 if they are not known.
    pub sp: u64,
    pub bp: u64,
    /// The return address of a function that keeps no frame of its own, as many
    /// that make a system call do: the word at the stack pointer on x86-64, the
    /// link register on aarch64. In any other function, the same place holds
    /// something else.
    pub link: u64,
    /// How many of `frames` are valid.
    pub nframes: u32,
    pub _pad: u32,
    /// Return addresses, innermost first: the first is the instruction
    /// after the system call, in the function that made it. The frames
    /// kept and one more (see [`ALLOC_WALK`]).
    pub frames: [u64; ALLOC_WALK],
}

/// Words of stack a [`MapWindowRecord`] carries at most. A call of malloc's comes
/// from deeper than one of the program's own.
pub const MAP_WINDOW_WORDS: usize = 1024;

/// Functions with a probe on their return that a [`MapWindowRecord`] tells of.
pub const PROBED_RETURNS: usize = 8;

/// A [`MapRecord`] with what the reader needs to walk the thread's stack itself,
/// by the call frame information of the program's files. Such a record is large:
/// while the ring fills up faster than it is read, a [`MapRecord`] is sent alone.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct MapWindowRecord {
    pub m: MapRecord,
    /// Of the calls in progress of functions with a probe on their return, the
    /// innermost first: the stack pointer as each was entered, and its return
    /// address, which the kernel replaced on the stack with that of its own
    /// trampoline. Zeros after the last.
    pub probed: [[u64; 2]; PROBED_RETURNS],
    /// How many words of `window` are valid.
    pub words: u64,
    /// The stack, from the stack pointer on.
    pub window: [u64; MAP_WINDOW_WORDS],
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

/// Entries of the `CALLS` array map, a [`CallSlot`] each.
pub mod calls {
    /// More than the threads of a program that are ever in such a call at
    /// once, so that two seldom want the same slot.
    pub const SLOTS: u32 = 4096;
    /// How many slots a thread looks at for a free one, from the one its id
    /// names on.
    pub const TRIES: u32 = 4;
}

/// A system call in progress that changes the address space, kept from its
/// entry to its return: nothing else tells the user side of a call before
/// it has returned.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct CallSlot {
    /// The thread in the call: its process's id in the upper half and its own
    /// in the lower, 0 while the slot is free. It is written last, and
    /// cleared first.
    pub thread: u64,
    /// Which call ([`kind`]).
    pub kind: u32,
    /// The process's [`role`].
    pub role: u32,
    /// When the thread entered it, 0 for the instant until that is known.
    pub entry_ns: u64,
    /// The first of [`Record::args`].
    pub args: [u64; 5],
}

/// Slots of the `LOST` array map, one per kind of loss: slot `k` counts
/// losses of that kind, and slot `SLOTS + k` holds the time of the latest
/// (`bpf_ktime_get_ns`). A call is counted once, where it ends.
pub mod lost {
    /// A record of the address space did not fit in the ring buffer.
    pub const RING_MAPS: u32 = 0;
    /// A record of threads whose loss can leave the model with a thread
    /// that is not there, which no comparison with /proc finds: a thread's
    /// start or end, or an exec (see [`thread_ring`]).
    pub const RING_THREADS: u32 = 1;
    /// A record of the heap: an allocation, a free, an annotation.
    pub const RING_HEAP: u32 = 2;
    /// A system call that changes the address space lost its state
    /// (`STASH`) between its entry and its exit; also a process sharing the
    /// target's memory the programs had no room to watch (`TARGETS`).
    pub const STATE_MAPS: u32 = 3;
    /// A clone lost its state between its entry and its exit.
    pub const STATE_THREADS: u32 = 4;
    /// An allocation call of the program had no state at its return: the
    /// table of calls in progress (`ALLOC_STATE`) was full at its entry; or
    /// it returned at depth 0, its state given up when an exception unwound
    /// through it (`exception_raised`), or made again by a later call since.
    /// A call the allocator makes inside one without a state counts with it,
    /// once, at the outer one's return; and nothing counts when a call it
    /// tail-called kept its state and reported the block (see
    /// [`super::entered::STATELESS_SHIFT`]).
    pub const STATE_HEAP: u32 = 5;
    /// A system call of the address space in flight when tracing started:
    /// its exit came from a thread not yet seen entering one (`ENTERED`), and
    /// the arguments it was entered with could not be read any more.
    pub const FLIGHT_MAPS: u32 = 6;
    /// A clone in flight when tracing started.
    pub const FLIGHT_THREADS: u32 = 7;
    /// An allocation call in flight when tracing started.
    pub const FLIGHT_HEAP: u32 = 8;
    /// State mode: a block the table of live blocks had no room for.
    pub const LIVE: u32 = 9;
    /// A child process the programs had no room to watch (`TARGETS` full).
    pub const CHILDREN: u32 = 10;
    /// A call of a thread `ENTERED` had no room to mark.
    pub const UNMARKED: u32 = 11;
    /// A record of a thread's details, whose loss the next comparison with
    /// /proc or the next record corrects: a new name, a stack pointer, the
    /// stack a clone gave a thread (see [`thread_ring`]).
    pub const RING_THREAD_DETAILS: u32 = 12;
    pub const SLOTS: u32 = 13;

    /// The slot that counts a record of threads of `kind` that did not fit
    /// in the ring. The threads, once degraded, heal at the next comparison
    /// with /proc only if they lost nothing that comparison cannot find: the
    /// poller tells what changed since its own last list, so a thread that
    /// started and ended between two, its end lost, would stay in the model;
    /// and a process that shared the target's memory, which the poller never
    /// lists, would stay a thread after it executed a program, its exec lost.
    /// Those count in [`RING_THREADS`], and so does a kind not named here,
    /// whose loss then keeps the threads degraded until it is named; the
    /// details, in [`RING_THREAD_DETAILS`].
    pub const fn thread_ring(kind: u32) -> u32 {
        use crate::kind;
        match kind {
            kind::TASK_RENAME | kind::STACK_POINTER | kind::CLONE | kind::CLONE3 => RING_THREAD_DETAILS,
            _ => RING_THREADS,
        }
    }
}

/// Bits of the `ENTERED` map's value: what a thread was seen entering since
/// tracing started, to tell a call in flight then from a call whose state
/// was lost (see [`lost`]); and the thread's allocation calls in progress
/// without a state.
pub mod entered {
    /// A system call the programs trace.
    pub const SYSCALL: u32 = 1;
    /// An allocation function.
    pub const ALLOC: u32 = 2;
    /// While the thread is in allocation calls without a state: the
    /// outermost tail-called one that keeps a state, whose return reports the
    /// block they return.
    pub const REPORTED: u32 = 4;
    /// While the thread is in allocation calls without a state: where the
    /// stack pointer at the outermost one's entry starts, shifted right by 3
    /// (stack pointers are 8-byte aligned). A call it tail-called enters at
    /// the same. 48 bits, for addresses below 2^51.
    pub const STATELESS_SP_SHIFT: u32 = 16;
    /// Where the count of the thread's allocation calls in progress without a
    /// state starts, at most [`STATELESS_MAX`]. The allocator calls itself
    /// (glibc's reallocarray calls realloc, whose realloc of nothing calls
    /// malloc), and each probed call keeps a state of its own: when the
    /// table is full, one call of the program would count as lost once for
    /// each. With the count, only the return that closes the outermost one
    /// counts (`lost::STATE_HEAP`).
    pub const STATELESS_SHIFT: u32 = 8;
    /// The most calls without a state counted in depth. glibc nests at most
    /// three probed calls, and the kernel's repeat of a probe's entry can
    /// double each. Deeper calls are not counted in depth, so their returns
    /// close the outermost early: the later ones count as well, as each did
    /// without the count. That over-counts and never hides a loss.
    pub const STATELESS_MAX: u32 = 15;
}

/// Roles in the `TARGETS` map.
pub mod role {
    /// The process being watched.
    pub const TARGET: u32 = 1;
    /// A process sharing its address space (created with `CLONE_VM` but
    /// without `CLONE_THREAD`, as `vfork` and `posix_spawn` do), until it
    /// executes a program or exits.
    pub const SHARES_MEMORY: u32 = 2;
    /// A child process followed from its fork: a process of its own, with its
    /// own address space, watched by the same tracer as the target. Also a
    /// process that shared memory and then executed a program, while children
    /// are followed.
    pub const FORKED: u32 = 3;
    /// A process sharing the address space of a [`FORKED`] one, as
    /// [`SHARES_MEMORY`] does the target's.
    pub const SHARES_FORKED: u32 = 4;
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
    /// Offset of the frame pointer in `struct pt_regs`.
    pub pt_regs_bp: u32,
    /// 1: allocation records carry a window of the stack (see
    /// [`AllocWindowRecord`]), because functions of the target keep no frame
    /// pointer: some of its executable's, or a C++ library's operators new.
    pub stack_window: u32,
    /// Minimum time between two stack-pointer samples of one thread.
    pub sp_interval_ns: u64,
    /// Allocations of blocks smaller than this are not reported, nor frees
    /// known to be of such blocks (0: all are). What else the kernel side
    /// cannot tell is reported, and left to the reader, which knows the
    /// blocks it was told of: every realloc, and a free whose block's size
    /// is not known. In state mode, `LIVE` has the blocks, and only the end of
    /// one that it does not have is reported, if it may have been large enough.
    pub min_alloc: u64,
    /// 0: report every allocation and free; 1: state mode, only keep the
    /// live blocks in the `LIVE` map, which the user side reads.
    pub alloc_state_mode: u32,
    /// 1: watch the target's child processes from their fork, each as a
    /// [`role::FORKED`] process.
    pub follow_forks: u32,
    /// Offset of the victim's pid in `oom:mark_victim`.
    pub oom_victim_pid: u32,
    /// Offset of `mm` in `struct task_struct`, the task's address space.
    /// With the four offsets after it, it leads from the task that executed
    /// a program to who the program is, which an exec record carries.
    /// These are offsets in the kernel's structures, which change with its
    /// version and configuration: the loader reads them from the types the
    /// kernel describes (BTF).
    pub task_mm: u32,
    /// Offset of `exe_file` in `struct mm_struct`, its executable.
    pub mm_exe_file: u32,
    /// Offset of `context.vdso` in `struct mm_struct`, where the vDSO is.
    pub mm_vdso: u32,
    /// Offset of `f_inode` in `struct file`.
    pub file_inode: u32,
    /// Offset of `i_ino` in `struct inode`, the inode's number.
    pub inode_ino: u32,
    /// Offsets of `vm_start` and `vm_end` in `struct vm_area_struct`, the
    /// bounds of a mapping: of a System V segment as `shmat` maps it.
    pub vma_start: u32,
    pub vma_end: u32,
    /// Offset of `utask` in `struct task_struct`, where the kernel keeps what it
    /// knows of the task's probes. With the four offsets after it, it leads to the
    /// return addresses that the kernel replaced (see
    /// [`MapWindowRecord::probed`]).
    pub task_utask: u32,
    /// Offset of `return_instances` in `struct uprobe_task`, the innermost.
    pub utask_returns: u32,
    /// Offsets in `struct return_instance`: of `stack`, the stack pointer as the
    /// function was entered; of `orig_ret_vaddr`, its return address; and of
    /// `next`, that of the call around it.
    pub return_stack: u32,
    pub return_address: u32,
    pub return_next: u32,
    /// 1: the word before each block traced is glibc's chunk header, which
    /// gives the block's size. Other allocators keep none.
    pub glibc_headers: u32,
    /// 1: memlive traces the program from its start. A block that `LIVE` does not
    /// have was then smaller than `min_alloc`, or is gone already. 0: it can also be
    /// one from before.
    pub from_start: u32,
    /// Offsets of `uprobes_state.xol_area` in `struct mm_struct` and of `vaddr` in
    /// `struct xol_area`, the page that the kernel maps for its probes: at its start
    /// is the code whose address the kernel puts in place of return addresses.
    pub mm_xol: u32,
    pub xol_address: u32,
    /// 1: wake the reader as soon as a child process that is watched is created. It
    /// has to open perf events for the process then (see mlv-trace's `inherit`).
    pub wake_at_forks: u32,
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
            pt_regs_bp: u32::MAX,
            stack_window: 0,
            sp_interval_ns: 50_000_000,
            min_alloc: 0,
            alloc_state_mode: 0,
            follow_forks: 0,
            oom_victim_pid: u32::MAX,
            task_mm: u32::MAX,
            mm_exe_file: u32::MAX,
            mm_vdso: u32::MAX,
            file_inode: u32::MAX,
            inode_ino: u32::MAX,
            vma_start: u32::MAX,
            vma_end: u32::MAX,
            task_utask: u32::MAX,
            utask_returns: u32::MAX,
            return_stack: u32::MAX,
            return_address: u32::MAX,
            return_next: u32::MAX,
            glibc_headers: 0,
            from_start: 0,
            mm_xol: u32::MAX,
            xol_address: u32::MAX,
            wake_at_forks: 0,
        }
    }
}

#[cfg(feature = "user")]
mod user {
    // SAFETY: these types are `#[repr(C)]`, `Copy`, contain only integers
    // and have no padding the kernel could leave uninitialised (explicit
    // `_pad` fields take the gaps).
    unsafe impl aya::Pod for super::Record {}
    unsafe impl aya::Pod for super::Config {}
    unsafe impl aya::Pod for super::AllocRecord {}
    unsafe impl aya::Pod for super::AllocWindowRecord {}
    unsafe impl aya::Pod for super::LiveBlock {}
    unsafe impl aya::Pod for super::MapRecord {}
    unsafe impl aya::Pod for super::MapWindowRecord {}
    unsafe impl aya::Pod for super::CallSlot {}
}

/// The shared memory between the preload agent (`mlv-agent`, loaded into a
/// launched program with LD_PRELOAD) and memlive.
///
/// memlive creates a memory file (memfd) and tells the program where it is
/// ([`Place`](agent::Place)). The file holds a [`Header`](agent::Header), the
/// header of each ring ([`RingHeader`](agent::RingHeader)), and then the bytes
/// of the rings ([`Layout`](agent::Layout)): the shared fallback ring's, and
/// those of [`Header::slots`](agent::Header::slots) per-thread rings. The first
/// rings are large and the others small: a program's first threads get room for
/// bursts, and thousands of threads still fit in a few hundred MiB. The program
/// maps the bytes of a ring only once a thread takes it.
///
/// A thread claims a ring of its own on its first allocator call and gives
/// it back when it exits. Only that thread writes into the ring and only
/// memlive reads it, so the ring needs no lock: the writer advances `head`
/// after writing a record, the reader advances `tail` after reading it.
/// Threads beyond the number of rings, threads that are exiting, and calls
/// made from a signal handler while the thread was already in the agent
/// share the fallback ring, under a spin lock.
///
/// Records are a [`RecordHeader`](agent::RecordHeader) followed by
/// `nframes` return addresses, written contiguously modulo the ring size,
/// each starting at a multiple of 8 bytes. `head` and `tail` count bytes
/// since the ring was last reset, so `head - tail` is what is waiting.
#[cfg(not(target_arch = "bpf"))]
pub mod agent {
    use core::sync::atomic::{AtomicU32, AtomicU64};

    pub const MAGIC: u64 = u64::from_le_bytes(*b"mlvagent");
    /// Changes whenever the layout below changes: an agent of another
    /// memlive build stays inactive rather than misreading the memory.
    ///
    /// - 2: the calls that change the address space.
    /// - 3: the process of each ring and record, for children followed from
    ///   their fork.
    /// - 5: the window of the stack after the frames of an allocation or a
    ///   free.
    /// - 6: the header's `detached` word.
    /// - 7: the windows taken out again, the agent walking stacks with the
    ///   call frame information itself ([`FLAG_UNWIND`]).
    /// - 8: the state of a ring two writers wrote ([`RING_BROKEN`]).
    /// - 9: the agent stops by itself when memlive is silent ([`SILENT`]),
    ///   with the header's summary of what was lost then, and counts the
    ///   slots it could not redirect past a seal ([`Header::skipped_slots`]).
    /// - 10: the magic word of the program's new name, `mlvagent`.
    /// - 11: 73 words of frames and text a record (32 before), for up to 64
    ///   frames kept and the frame more that tells a cut stack.
    /// - 12: the record of a program's start says who the program is: its
    ///   vDSO's address and its executable's inode ([`super::kind::IMAGE`]).
    /// - 13: a writer that waits for room sleeps on its ring's
    ///   [`RingHeader::waiting`], which the reader wakes.
    /// - 14: rings of two sizes, the large ones first ([`Layout`]), and where
    ///   a thread looks for a free one ([`Header::free_hint`]).
    /// - 15: the reader says it sleeps until woken ([`Header::sleeping`]),
    ///   and the first record written since wakes it.
    /// - 16: the reader says how far it has handled each ring
    ///   ([`RingHeader::handled`]), which a program waits for at its exit.
    /// - 17: the places where a program asks, at its exit, for its memory to
    ///   be copied ([`ExitPlace`]), and the thread of memlive's it waits for
    ///   there ([`Header::keeper`]).
    /// - 18: the rings' headers side by side, and their data after all of them,
    ///   so that a program maps only the data that it uses ([`Layout`]); how
    ///   many records the reader has read ([`RingHeader::read`]); and the
    ///   file of the agent's library ([`Header::library`]), with the profiles that
    ///   keep programs from opening it ([`Header::confined`]).
    /// - 19: the functions of a Python program in its call stacks
    ///   ([`super::python`]), with records of what they are
    ///   ([`super::kind::PYTHON_CODE`]) and a counter for their numbers
    ///   ([`Header::python_codes`]).
    pub const VERSION: u32 = 19;

    /// Environment variable that tells the agent where the memory file is: a
    /// [`Place`], a colon, and the agent's library as LD_PRELOAD names it.
    pub const ENV: &str = "MEMLIVE_AGENT";

    /// Where a program finds the memory file.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Place {
        /// Which file it is: its device and its inode. Any other file under the
        /// numbers below is the program's own, or another process's.
        pub dev: u64,
        pub ino: u64,
        /// The number under which the program inherits a descriptor of it.
        pub inherited: i32,
        /// memlive's process, and the number of its own descriptor there.
        pub pid: i32,
        pub fd: i32,
    }

    impl Place {
        /// Reads a place, as its `Display` writes it, and the colon after it.
        /// Returns what follows as well.
        pub fn read(text: &[u8]) -> Option<(Place, &[u8])> {
            let mut numbers = [0u64; 5];
            let mut rest = text;
            for n in &mut numbers {
                let mut digits = 0;
                loop {
                    let (&c, after) = rest.split_first()?;
                    rest = after;
                    match c {
                        b'0'..=b'9' => *n = n.checked_mul(10)?.checked_add((c - b'0') as u64)?,
                        b':' if digits > 0 => break,
                        _ => return None,
                    }
                    digits += 1;
                }
            }
            let [dev, ino, inherited, pid, fd] = numbers;
            let number = |n: u64| i32::try_from(n).ok();
            Some((Place { dev, ino, inherited: number(inherited)?, pid: number(pid)?, fd: number(fd)? }, rest))
        }
    }

    impl core::fmt::Display for Place {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            let Place { dev, ino, inherited, pid, fd } = self;
            write!(f, "{dev}:{ino}:{inherited}:{pid}:{fd}")
        }
    }

    /// Option for AddressSanitizer, in ASAN_OPTIONS. The runtime that it links
    /// into a program ends that program if another library was loaded first, as
    /// the agent is in every program that the target starts. With this option it
    /// goes on. People write 0 for `no`: so memlive's is told from the user's own when
    /// the agent takes it out again.
    pub const ASAN_OPTION: &str = "verify_asan_link_order=no";

    /// Bit in [`Header::flags`]: when a ring is full, drop the record (and
    /// count it) instead of waiting for memlive to make room.
    pub const FLAG_DROP_WHEN_FULL: u32 = 1;

    /// Bit in [`Header::flags`]: report the program's calls that change its
    /// address space (`mmap`, `munmap`, `mprotect`, `mremap`, `madvise`,
    /// `brk`, `sbrk`). Set when eBPF does not trace the system calls, which it
    /// does for every caller.
    pub const FLAG_TRACE_MAPPINGS: u32 = 2;

    /// Bit in [`Header::flags`]: the target's child processes are followed. A
    /// forked child goes on recording, in rings of its own, and a descendant
    /// that starts a program with the agent records too; otherwise only the
    /// target records.
    pub const FLAG_FOLLOW_FORKS: u32 = 4;

    /// Bit in [`Header::flags`]: walk stacks with the call frame
    /// information (`.eh_frame`) of the code on them, in the agent, instead
    /// of frame pointers alone: exact for programs built without frame
    /// pointers too, for tens of nanoseconds more per call.
    pub const FLAG_UNWIND: u32 = 8;

    /// Bit in [`Header::flags`]: record the call stack of every free too,
    /// as of every allocation, so that a double free can be shown with the
    /// stacks of both frees.
    pub const FLAG_FREE_STACKS: u32 = 16;

    /// Values of [`Header::detached`] other than 0 (recording): memlive
    /// left, and set the word; or the agent stopped by itself, memlive's
    /// heartbeat having stood still for [`SILENT_NS`].
    pub const DETACHED: u32 = 1;
    pub const SILENT: u32 = 2;

    /// How long memlive's heartbeat may stand still before the agent stops
    /// by itself: memlive is gone (killed, or its terminal closed) or
    /// stopped. The calls then pass straight on, and the rings' pages go
    /// back to the system.
    pub const SILENT_NS: u64 = 5_000_000_000;

    /// Values of [`RingHeader::state`].
    pub const RING_FREE: u32 = 0;
    pub const RING_OWNED: u32 = 1;
    /// Its thread exited: memlive frees the ring once it has read it all.
    pub const RING_RETIRED: u32 = 2;
    /// Two writers wrote it: the program itself, or a child that shares its
    /// parent's rings, since the agent could not notice that it is one. The writer
    /// that sees the ring's head moved by another stops the ring and takes a new
    /// one; memlive reads nothing more from it, counts what it holds as lost, and
    /// never gives it out again.
    pub const RING_BROKEN: u32 = 3;

    /// Values of [`ExitPlace::state`]: the process has not asked yet.
    pub const EXIT_READY: u32 = 0;
    /// Its exiting thread waits for memlive to copy its memory.
    pub const EXIT_ASKED: u32 = 1;
    /// memlive has seen the request, and stops the threads for the copy.
    pub const EXIT_TAKEN: u32 = 2;
    /// memlive is done with the process, which goes on: it has the copy, or
    /// made none.
    pub const EXIT_DONE: u32 = 3;
    /// The process went on without having been copied: it had waited for
    /// [`EXIT_WAIT_NS`], or memlive stood still as it came to its exit.
    pub const EXIT_LEFT: u32 = 4;

    /// How many processes can ask at their exit at once: as many as memlive
    /// follows.
    pub const EXIT_PLACES: usize = 16;

    /// How long a process waits at its exit for its memory to be copied, at
    /// most. memlive takes a tenth of a second for it, its threads stopped;
    /// the rest is for memlive to come to it, on a busy machine or after
    /// another process. A memlive that has ended is not waited for (see
    /// [`Header::keeper`]).
    pub const EXIT_WAIT_NS: u64 = 250_000_000;

    /// Most frames of a call stack memlive keeps through the agent
    /// (`--frames`).
    pub const MOST_FRAMES: usize = 64;

    /// Longest pool name or mark label recorded, in bytes.
    pub const MAX_TEXT: usize = 64;

    /// Words a record holds after its header: the most frames kept, the one
    /// more the agent walks to tell a stack that went deeper (see
    /// [`Header::max_frames`]), and an annotation's text, which takes the
    /// room of frames after the last one.
    pub const MAX_FRAMES: usize = MOST_FRAMES + 1 + MAX_TEXT / 8;

    #[repr(C)]
    pub struct Header {
        // Written by memlive before the program starts.
        pub magic: u64,
        pub version: u32,
        /// Number of per-thread rings.
        pub slots: u32,
        /// Bytes of data in each of the first [`Header::large_rings`]
        /// per-thread rings (a power of two).
        pub ring_bytes: u32,
        /// Bytes of data in the fallback ring (a power of two).
        pub fallback_bytes: u32,
        /// The launched process. Its descendants, which inherit the
        /// environment, record only with [`FLAG_FOLLOW_FORKS`].
        pub target_pid: u32,
        pub flags: u32,
        /// Frames the agent walks per call (at most [`MAX_FRAMES`]): one
        /// more than memlive keeps, so that a stack that has that frame is
        /// known to go deeper, and is marked as cut.
        pub max_frames: u32,
        /// Calls between two measurements of the agent's own cost.
        pub sample_every: u32,
        /// Set by memlive when it leaves: every agent reads it before
        /// recording a call and, once it is set, passes calls on without
        /// recording them. An agent loaded into a running program has its slots
        /// written back too, but one preloaded into a program that program
        /// executed cannot. An agent that stopped by itself sets it to
        /// [`SILENT`].
        pub detached: AtomicU32,

        // Written by the agent.
        /// How many program images have started the agent, in every
        /// process. A process that executes a new program starts it again,
        /// and its rings from before are given back (see
        /// [`super::kind::IMAGE`]).
        pub images: AtomicU32,
        /// The cost of one clock reading, measured by the agent at start,
        /// to be taken out of its cost measurements.
        pub clock_ns: AtomicU64,
        /// Highest ring index claimed so far, plus one.
        pub slots_used: AtomicU32,
        /// Spin lock of the fallback ring.
        pub fallback_lock: AtomicU32,

        /// Bumped by a thread whose ring has become half full, which then
        /// wakes memlive's reader if it sleeps on this word (a futex).
        pub wake: AtomicU32,

        // Written by memlive and by the agent.
        /// Set by memlive's reader when it sleeps until a record comes: the
        /// thread that writes the next record clears it and wakes the reader
        /// (see [`Header::wake`]). A thread reads it after each record,
        /// without a fence: the reader waits for a grace period of the
        /// kernel's (`membarrier`) after setting it, and before it looks at
        /// the rings a last time, so that it sees the record, or the thread
        /// sees the word set.
        pub sleeping: AtomicU32,

        // Written by memlive.
        /// When memlive last looked at the rings. A thread waits for room
        /// only while this is recent, so that the program does not hang if
        /// memlive is gone; and the agent stops by itself once it has stood
        /// still for [`SILENT_NS`].
        pub heartbeat_ns: AtomicU64,

        // Written by the agent when it stops by itself, for a memlive that
        // comes back, before it sets `detached` to `SILENT`.
        /// When it stopped, by the program's clock.
        pub stopped_ns: AtomicU64,
        /// Records written into the rings and never read, which went with
        /// their pages.
        pub unread: AtomicU64,
        /// The rings' counts of records dropped for want of room
        /// ([`RingHeader::lost`]), summed over the rings in use then: the
        /// counters went with the pages too.
        pub ring_lost: AtomicU64,

        // Written by an agent loaded into a running program.
        /// Global-offset-table slots, words of data and symbols the agent
        /// could not point at itself, in pages that cannot be written: calls
        /// through them are not traced. How many there are now, set after
        /// each pass over the loaded objects (falling when the program closes
        /// a library that held some); memlive reports a rise as a loss.
        pub skipped_slots: AtomicU32,
        /// Global-offset-table slots of the functions the agent takes over
        /// bound to another definition of the function than the program's
        /// (an allocator of a library's own, opened with `RTLD_DEEPBIND`, or
        /// the C library of another namespace), which they keep: calls
        /// through them are not traced. How many there are now, set after
        /// each pass as `skipped_slots` is; memlive warns of a rise. It lies
        /// where the header had padding, so that an agent or a memlive
        /// from before it leaves it 0 or reads nothing.
        pub foreign_slots: AtomicU32,

        // Written by memlive before the program starts.
        /// How many per-thread rings, the first ones, hold
        /// [`Header::ring_bytes`]; the others hold
        /// [`Header::small_ring_bytes`] (see [`Layout`]).
        pub large_rings: u32,
        /// Bytes of data in each per-thread ring after the large ones (a
        /// power of two).
        pub small_ring_bytes: u32,

        // Written by the agent and by memlive.
        /// Where a thread starts looking for a free ring: no ring before it
        /// was free when it was last moved. A thread that claims the ring
        /// there moves it past; memlive moves it back when it frees a ring
        /// below. Only a hint, which keeps a claim from reading every ring
        /// taken before it: a thread that finds no free ring from there
        /// looks from the first.
        pub free_hint: AtomicU32,

        // For a process that exits (see [`ExitPlace`]).
        /// The thread of memlive's that copies the memory of processes that
        /// exit, by its id, with the bit the kernel calls `FUTEX_WAITERS`
        /// while a process waits: a futex, which that thread clears the bit
        /// of and wakes once it is done with a process. It is a robust one:
        /// when that thread ends, however memlive ends, the kernel puts
        /// `FUTEX_OWNER_DIED` in its place and wakes the process, which then
        /// goes on at once. 0 when memlive copies nothing.
        pub keeper: AtomicU32,
        /// Bumped by a process that asks, which then wakes that thread,
        /// asleep on this word (a futex).
        pub exit_wake: AtomicU32,

        // Written by the agents of all the processes.
        /// The last number given to the code of a Python function (see
        /// [`super::python`]). No two have the same, in whatever process.
        pub python_codes: AtomicU32,

        // For a process that exits.
        pub exits: [ExitPlace; EXIT_PLACES],

        // Written by memlive before the program starts.
        /// The file of the agent's library. A program that executes another
        /// tells from it whether that one finds the library by its path, and
        /// gives it a descriptor if not.
        pub library: LibraryFile,
        /// The same library in memory, for programs that may not open the file.
        /// All zeros without one.
        pub library_copy: LibraryFile,
        /// The version of glibc that the library needs: 34 for 2.34. A program
        /// in another root can have an older one, and would not start with it.
        pub library_glibc: u32,
        /// How many bytes of `confined` are in use; `u32::MAX` if there is no room
        /// for all of them, and any program can be confined.
        pub confined_len: u32,
        /// The profiles of AppArmor that confine their programs, each with a zero
        /// after its name. Those programs may not open the library, and get the copy.
        /// A program in a sandbox cannot always read the kernel's list itself.
        pub confined: [u8; CONFINED_BYTES],
    }

    /// Room for some 150 profiles. Ubuntu has 94 that confine programs. The header is
    /// not to be larger than a page.
    pub const CONFINED_BYTES: usize = 1792;

    /// A file with the agent's library: its device, its inode, and the number of
    /// memlive's own descriptor of it.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct LibraryFile {
        pub dev: u64,
        pub ino: u64,
        pub fd: i32,
        pub _pad: u32,
    }

    /// Where a process asks, at its exit, for its memory to be copied, from
    /// which memlive tells its leaks. memlive gives a place to each process
    /// it follows and would copy; a process that finds none goes on at once.
    /// The process writes what its exiting thread knows, then
    /// [`EXIT_ASKED`], and waits until the state is [`EXIT_DONE`].
    #[repr(C)]
    pub struct ExitPlace {
        /// The process the place is for; 0 when it is free (memlive).
        pub pid: AtomicU32,
        pub state: AtomicU32,
        /// The thread that exits.
        pub tid: AtomicU32,
        pub _pad: u32,
        /// Where that thread's frames that are the program's begin: the
        /// stack pointer as `exit` was called, or as `main` was once it
        /// returned. Below are the frames of `exit` itself, over what calls
        /// that have returned left. 0 when the agent could not tell.
        pub sp: AtomicU64,
        /// The registers those frames had then that a call keeps (see
        /// `arch::native::DWARF_CALLEE_SAVED`), where `sp` is known.
        pub regs: [AtomicU64; EXIT_REGISTERS],
        pub _pad2: u64,
    }

    /// Room for the registers a call keeps, on either machine.
    pub const EXIT_REGISTERS: usize = 12;

    /// The control block of a ring. Fields written by the reader and by the
    /// writer are on separate cache lines.
    #[repr(C, align(64))]
    pub struct RingHeader {
        /// Bytes written so far (writer).
        pub head: AtomicU64,
        pub state: AtomicU32,
        /// The thread that owns the ring.
        pub tid: AtomicU32,
        /// Allocator calls made by the owning threads. Each wrote a record, or
        /// is counted in `lost`.
        pub calls: AtomicU64,
        /// Records that could not be written (full ring with the drop policy).
        pub lost: AtomicU64,
        /// Calls measured, one in `sample_every`, and their total cost. Left
        /// out are those that were interrupted, and each thread's first, which
        /// adds only its share to the total.
        pub sampled: AtomicU64,
        pub sampled_ns: AtomicU64,
        /// Time spent waiting for room.
        pub blocked_ns: AtomicU64,
        /// The process of the owning thread.
        pub pid: AtomicU32,
        pub _writer_pad: u32,
        /// Bytes read so far (reader).
        pub tail: AtomicU64,
        /// Set to 1 by the writer when it finds the ring full, and waited on
        /// (a futex); the reader sets it back to 0, and wakes the writer, once
        /// it has moved the tail. A program that waits for `handled` at its
        /// exit waits on it too.
        pub waiting: AtomicU32,
        pub _reader_pad0: u32,
        /// Bytes handled so far (reader): the records before it are not only
        /// read, as the tail says, but turned into events, and the mappings of
        /// a program whose start record is among them were read then. The
        /// tail moves before a record is handled, since handling it can read
        /// other rings.
        pub handled: AtomicU64,
        /// Records read so far (reader). An agent that stops by itself tells from
        /// it how many were never read: it cannot count those in the ring, whose
        /// data another process may have mapped, and not this one.
        pub read: AtomicU64,
        pub _reader_pad: [u32; 8],
    }

    /// Size of [`Header`], rounded up so that rings start on a cache line.
    pub const HEADER_BYTES: usize = core::mem::size_of::<Header>().next_multiple_of(64);
    pub const RING_HEADER_BYTES: usize = core::mem::size_of::<RingHeader>();

    /// One call. `kind` is [`super::kind::ALLOC`] (with `func` from
    /// [`super::func`]), [`super::kind::FREE`], one of the annotations, a
    /// thread's start or exit, or a call that changed the address space.
    /// Those take the eBPF records' arguments, packed into three: `mmap`
    /// has its length, its flags in the low and its descriptor in the high
    /// 32 bits of the second, and its offset, with the protection in `func`
    /// and the address in `ret`; `mremap` its old address, old length and
    /// new length, with the new address in `ret`; `brk` the requested and
    /// the previous break, with the new one in `ret`; the others as eBPF.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default)]
    pub struct RecordHeader {
        /// Bytes of the whole record, frames included.
        pub len: u16,
        pub kind: u8,
        pub func: u8,
        pub tid: u32,
        /// When the call was entered (frees and reallocs: the release).
        pub entry_ns: u64,
        /// When the call returned (the block exists from then on).
        pub ts_ns: u64,
        /// For allocations, the function's arguments; for frees, the
        /// pointer, the 8 bytes before it (glibc's chunk header) and 0.
        pub args: [u64; 3],
        pub ret: u64,
        pub nframes: u16,
        /// Bytes after the frames: text for annotations and names (a pool's
        /// name, a mark's label), padded to a multiple of 8 in the record;
        /// frames and text together fit in [`MAX_FRAMES`] words.
        pub payload: u16,
        /// The process of the thread that made the call: the threads of
        /// several processes share the fallback ring.
        pub pid: u32,
    }

    pub const RECORD_HEADER_BYTES: usize = core::mem::size_of::<RecordHeader>();

    /// Where the rings lie in the memory file, and what each holds: the
    /// header's sizes, as memlive set them. Ring `slots` is the fallback ring.
    ///
    /// The rings' headers follow the file's own, side by side. A program maps
    /// them all. Their data follows, first the fallback ring's, then that of the
    /// large rings and of the small ones. A program maps it in chunks, each when
    /// one of its threads gets a ring there: there are rings for thousands of
    /// threads, and most programs have a few.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Layout {
        /// Per-thread rings.
        pub slots: u32,
        /// How many of them, the first ones, hold `ring_bytes`.
        pub large_rings: u32,
        pub ring_bytes: u32,
        /// What each per-thread ring after the large ones holds.
        pub small_ring_bytes: u32,
        pub fallback_bytes: u32,
    }

    /// The largest page of memory a machine may have. The data begins, and is
    /// mapped, at multiples of it.
    const LARGEST_PAGE: usize = 64 << 10;

    /// Most chunks that the data is mapped in.
    pub const MOST_CHUNKS: usize = 512;

    impl Layout {
        /// Where the [`RingHeader`] of ring `i` is, in every layout.
        pub const fn header(i: u32) -> usize {
            HEADER_BYTES + i as usize * RING_HEADER_BYTES
        }

        /// Where the data of the rings begins, and their headers have ended.
        pub const fn data_start(&self) -> usize {
            Layout::header(self.slots + 1).next_multiple_of(LARGEST_PAGE)
        }

        /// Where the data of ring `i` begins.
        pub const fn data(&self, i: u32) -> usize {
            self.data_start() + if i == self.slots { 0 } else { self.after_data_start(i) }
        }

        /// Bytes of data in ring `i`.
        pub const fn size(&self, i: u32) -> u32 {
            if i == self.slots {
                self.fallback_bytes
            } else if i < self.large_rings {
                self.ring_bytes
            } else {
                self.small_ring_bytes
            }
        }

        /// Where the data of per-thread ring `i` begins, after
        /// [`Layout::data_start`]: at a multiple of its size, so that no ring
        /// lies in two chunks.
        const fn after_data_start(&self, i: u32) -> usize {
            let large = if i < self.large_rings { i } else { self.large_rings } as usize;
            let first = (self.fallback_bytes as usize).next_multiple_of(self.ring_bytes as usize);
            let end = first + large * self.ring_bytes as usize;
            if i < self.large_rings {
                return end;
            }
            let small = self.small_ring_bytes as usize;
            end.next_multiple_of(small) + (i as usize - large) * small
        }

        /// Bytes of data that a program maps at once: a power of two, as large as
        /// the largest ring at least.
        pub const fn chunk_bytes(&self) -> usize {
            let sizes = [self.fallback_bytes, self.ring_bytes, self.small_ring_bytes];
            let mut chunk = LARGEST_PAGE;
            let mut i = 0;
            while i < sizes.len() {
                if sizes[i] as usize > chunk {
                    chunk = sizes[i] as usize;
                }
                i += 1;
            }
            while self.after_data_start(self.slots) > chunk * MOST_CHUNKS {
                chunk *= 2;
            }
            chunk
        }

        /// Size of the whole memory file, whose last chunk is a whole one.
        pub const fn total_bytes(&self) -> usize {
            self.data_start() + self.after_data_start(self.slots).next_multiple_of(self.chunk_bytes())
        }
    }

    const _: () = assert!(core::mem::size_of::<Header>() <= HEADER_BYTES);
    // One page: the mapping that stays once the rings are given back.
    const _: () = assert!(HEADER_BYTES <= 4096);
    const _: () = assert!(RING_HEADER_BYTES == 128);
    const _: () = assert!(RECORD_HEADER_BYTES == 64);
}
