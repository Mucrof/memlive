//! The preload agent: reports every allocation and free of a program that
//! memlive launched, its threads, and, when eBPF does not trace them, its
//! calls that change its address space.
//!
//! `memlive run` starts the program with this library in LD_PRELOAD. The
//! dynamic loader then resolves the program's calls to malloc, free and
//! their relatives to the functions below instead of the C library's. Each
//! one calls the next definition of the same function, which is the C
//! library's or that of a malloc library the program uses (module `next`), and
//! writes a record of the call into shared memory that memlive reads. A malloc
//! library's C++ operators new and delete, which do not call malloc, are stood
//! in for too (module `cxx`).
//!
//! The rules for code in here, which runs inside every allocation of the
//! program:
//!
//! - never allocate, and never call anything that might (no `std`
//!   collections, formatting or panics with messages);
//! - keep per-thread state in constant-initialized thread-locals, which
//!   need no allocation when a thread first touches them;
//! - a call that arrives while the same thread is already inside the agent
//!   comes from a signal handler: it goes to the shared fallback ring
//!   with a lock that is only tried, never waited for, so it cannot
//!   deadlock;
//! - after `fork`, the child stops recording, or with children followed
//!   takes rings of its own: it would otherwise write into the parent's;
//! - stacks are walked through frame pointers, or with the call frame
//!   information of the code on them (module `unwind`), and only as far up as
//!   the stack can be read (module `reach`), so a frame the walk cannot follow
//!   ends the stack but never makes a bad memory access.
//!
//! The effect-timestamp rule decides when each call is stamped: a free before
//! the block is released, an allocation after it exists, and a realloc at both
//! ends.
#![allow(clippy::missing_safety_doc, unsafe_op_in_unsafe_fn)]

use core::cell::Cell;
use core::ffi::{c_char, c_int, c_void};
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use mlv_ebpf_common::agent::{
    FLAG_DROP_WHEN_FULL, FLAG_FOLLOW_FORKS, FLAG_FREE_STACKS, FLAG_TRACE_MAPPINGS, FLAG_UNWIND, HEADER_BYTES, Header,
    Layout, MAGIC, MAX_FRAMES, MAX_TEXT, RECORD_HEADER_BYTES, RING_BROKEN, RING_FREE, RING_OWNED, RING_RETIRED,
    RecordHeader, RingHeader, SILENT, SILENT_NS, VERSION,
};
use mlv_ebpf_common::arch::native::strip_signature;
use mlv_ebpf_common::{func, kind};

mod cfi;
mod cxx;
mod environment;
mod exec;
mod exit;
mod got;
mod next;
mod object;
mod python;
mod reach;
mod rings;
mod unwind;

unsafe extern "C" {
    fn __libc_malloc(size: usize) -> *mut c_void;
    fn __libc_free(ptr: *mut c_void);
    fn __libc_calloc(count: usize, size: usize) -> *mut c_void;
    fn __libc_realloc(ptr: *mut c_void, size: usize) -> *mut c_void;
    fn __libc_memalign(alignment: usize, size: usize) -> *mut c_void;
    fn __libc_valloc(size: usize) -> *mut c_void;
    fn __libc_pvalloc(size: usize) -> *mut c_void;
    /// sbrk under its second name, which the C library exports.
    fn __sbrk(increment: libc::intptr_t) -> *mut c_void;
    /// The stack pointer when the program started: the top of the main
    /// thread's stack, as far as its frames go. Defined by the dynamic loader.
    static __libc_stack_end: *mut c_void;
}

// ----- global state ----------------------------------------------------------

const UNINIT: u8 = 0;
const STARTING: u8 = 1;
const ACTIVE: u8 = 2;
/// Not recording: not the launched process, no shared memory, or a child
/// after fork.
const OFF: u8 = 3;
/// Not recording any more: memlive left, or its heartbeat stood still. One
/// thread stops the agent (`STOPPING`), calls passing straight on from then;
/// once it is done (`INERT`), the pages of the shared memory are given back,
/// and nothing touches them again. Only memlive attaching again starts it
/// anew: a program the agent was loaded into keeps the library, which `dlopen`
/// then gives back (see [`memlive_agent_attach`]).
const STOPPING: u8 = 4;
const INERT: u8 = 5;

static STATE: AtomicU8 = AtomicU8::new(UNINIT);
/// The shared memory (module `rings`).
static RINGS: rings::Rings = rings::Rings::none();

/// The dynamic loader's code (start and end), set when the agent is loaded
/// into a running program; 0 otherwise. See [`from_loader`].
static LOADER_START: AtomicUsize = AtomicUsize::new(0);
static LOADER_END: AtomicUsize = AtomicUsize::new(0);

/// Whether the wrapper whose frame is `fp` was called by the dynamic
/// loader itself: such a call goes straight to the next function, unrecorded
/// and before the agent's thread-local storage is touched. The loader
/// allocates through pointers of its own (`__rtld_malloc` and the like),
/// found at the program's start by a lookup that, in an executable with
/// canonical PLT entries (a non-PIE one that takes `malloc`'s address, as
/// python3), gives the executable's PLT stub, which jumps through the
/// executable's slot, which the agent points at itself. A thread's first
/// touch of the agent's thread-local storage, which is dynamic since the
/// agent is loaded late, has the loader allocate the thread's block of it
/// that way: without this the loader called the agent, which touched the
/// storage the loader was making, and so on until the stack ran out. Only
/// when loaded into a running program: preloaded, the agent's storage is
/// static, and the loader's calls, which reach the agent from the
/// program's start, stay recorded as before. Loaded late, the agent so sees
/// in such a program what it sees in a position-independent one, whose
/// loader's calls never reach it. Asked first, before anything that could
/// take a lock or touch the storage: the loader may hold its lock of the
/// thread-local storage around such a call.
#[inline(always)]
unsafe fn from_loader(fp: usize) -> bool {
    let end = LOADER_END.load(Ordering::Relaxed);
    if end == 0 {
        return false;
    }
    // The wrapper's frame record: its caller's frame pointer, then its
    // return address.
    let ret = strip_signature(*((fp + 8) as *const u64)) as usize;
    (LOADER_START.load(Ordering::Relaxed)..end).contains(&ret)
}

/// A number in a page that holds nothing else. On 64-bit ARM a page can have 64 KiB.
#[cfg_attr(not(target_arch = "aarch64"), repr(align(4096)))]
#[cfg_attr(target_arch = "aarch64", repr(align(65536)))]
struct OwnPage(AtomicU32);

impl core::ops::Deref for OwnPage {
    type Target = AtomicU32;

    fn deref(&self) -> &AtomicU32 {
        &self.0
    }
}

/// What memlive asked for in the header, and our process id. Written before
/// `STATE` becomes `ACTIVE`, read only after.
static MAX_FRAMES_NOW: AtomicU32 = AtomicU32::new(0);
static SAMPLE_EVERY: AtomicU32 = AtomicU32::new(0);
static DROP_WHEN_FULL: AtomicU32 = AtomicU32::new(0);
static TRACE_MAPPINGS: AtomicU32 = AtomicU32::new(0);
static FOLLOW_FORKS: AtomicU32 = AtomicU32::new(0);
/// Whether frees carry their call stack (FLAG_FREE_STACKS).
static FREE_STACKS: AtomicU32 = AtomicU32::new(0);
/// This process's id. It is 0 in a child until [`go_on_in_child`] has run there: the
/// kernel clears the page in the copy of the memory that a child gets
/// (`MADV_WIPEONFORK`).
static PID: OwnPage = OwnPage(AtomicU32::new(0));
/// The same, but until then a child has its parent's here.
static COPIED_PID: AtomicU32 = AtomicU32::new(0);
/// Whether the thread-specific keys and the fork handlers are made: once
/// for the library's life, however many sessions it has.
static KEYS_MADE: AtomicBool = AtomicBool::new(false);
static CLOCK_NS: AtomicU32 = AtomicU32::new(0);
/// The thread-specific key whose destructor gives a thread's ring back.
static KEY: AtomicU32 = AtomicU32::new(0);
/// The thread-specific key whose destructor says that a thread started
/// through [`pthread_create`] exits (`u32::MAX` until made).
static EXIT_KEY: AtomicU32 = AtomicU32::new(u32::MAX);
/// memlive's heartbeat as last seen, and when (by this process's clock) it
/// was seen to move (see [`check_heartbeat`]).
static BEAT_SEEN: AtomicU64 = AtomicU64::new(0);
static BEAT_MOVED_NS: AtomicU64 = AtomicU64::new(0);
/// The heartbeat that a thread has found late (see [`late_beat`]).
static BEAT_LATE: AtomicU64 = AtomicU64::new(0);

/// Where the process's first record lies, the one that says it started a
/// program or was forked, which memlive reads the program's mappings for
/// (see [`hold_for_reader`]): the ring's index ([`NO_FIRST_RECORD`] until
/// written), the ring's head just past the record, and the thread and the
/// process that wrote it.
static FIRST_RECORD_RING: AtomicU32 = AtomicU32::new(NO_FIRST_RECORD);
static FIRST_RECORD_END: AtomicU64 = AtomicU64::new(0);
static FIRST_RECORD_TID: AtomicU32 = AtomicU32::new(0);
static FIRST_RECORD_PID: AtomicU32 = AtomicU32::new(0);
const NO_FIRST_RECORD: u32 = u32::MAX;

/// `ThreadState::ring` before the thread has a ring.
const NO_RING_YET: u32 = 0;
/// `ThreadState::ring` when the thread uses the fallback ring (no ring was
/// free, or the thread is exiting).
const FALLBACK: u32 = u32::MAX;

struct ThreadState {
    /// Index of the thread's ring plus one, or one of the values above.
    ring: Cell<u32>,
    /// The session that `ring` belongs to ([`rings::Rings::session`]): the
    /// thread claims a new ring in a later one.
    session: Cell<u32>,
    /// Where the data of the thread's ring is, and how many bytes it takes.
    data: Cell<*mut u8>,
    size: Cell<u32>,
    tid: Cell<u32>,
    /// Inside the agent right now: a call arriving now comes from a signal
    /// handler.
    busy: Cell<bool>,
    /// The thread's own stack, for walking frames.
    own_stack: reach::OwnStack,
    /// Calls left until the next cost measurement; 0 before the first call.
    countdown: Cell<u32>,
    /// When the thread was about to fork, for the child's first record.
    fork_ns: Cell<u64>,
    /// The tail of the thread's ring as last read: the reader only moves
    /// it forward, so the room it shows is there at least, and the tail,
    /// on the reader's cache line, is read again only when that room runs
    /// out. 0 (never more than the true tail) after a ring is claimed.
    tail_seen: Cell<u64>,
    /// The head of the thread's ring after its last record: if it moved
    /// since, another writer wrote the ring.
    head_seen: Cell<u64>,
    /// Inside a malloc library's operator new or delete, which the agent
    /// records itself (module `cxx`): the calls it makes are not the
    /// program's.
    in_operator: Cell<bool>,
}

thread_local! {
    static THREAD: ThreadState = const {
        ThreadState {
            ring: Cell::new(NO_RING_YET),
            session: Cell::new(0),
            data: Cell::new(core::ptr::null_mut()),
            size: Cell::new(0),
            tid: Cell::new(0),
            busy: Cell::new(false),
            own_stack: reach::OwnStack::unknown(),
            countdown: Cell::new(0),
            fork_ns: Cell::new(0),
            tail_seen: Cell::new(0),
            head_seen: Cell::new(0),
            in_operator: Cell::new(false),
        }
    };
}

/// The header of the shared memory. Only once the agent has started.
#[inline(always)]
fn header() -> &'static Header {
    RINGS.header()
}

fn now() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: plain vDSO call with a valid out-pointer.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

/// Keeps the program's `errno` as it is now until it is dropped.
///
/// The agent runs inside calls that leave `errno` alone, such as free, and
/// inside calls whose `errno` the program reads next, such as a malloc that
/// fails. Its own system calls can set it: a wait for room in a ring times
/// out, for one. Each function that makes such calls holds one of these. None
/// is made by a call that only writes a record.
struct KeepErrno(c_int);

impl KeepErrno {
    fn new() -> KeepErrno {
        // SAFETY: the calling thread's own errno.
        KeepErrno(unsafe { *libc::__errno_location() })
    }
}

impl Drop for KeepErrno {
    fn drop(&mut self) {
        // SAFETY: the same thread's errno.
        unsafe { *libc::__errno_location() = self.0 };
    }
}

// ----- starting --------------------------------------------------------------

/// Whether calls are recorded, starting the agent on the first call.
#[inline(always)]
fn active() -> bool {
    match STATE.load(Ordering::Acquire) {
        // Once memlive has left, calls pass on unrecorded, and the agent
        // stops.
        ACTIVE => {
            (header().detached.load(Ordering::Relaxed) == 0 || left())
                && (PID.load(Ordering::Relaxed) != 0 || first_call_in_child())
        }
        UNINIT => start(),
        _ => false,
    }
}

/// memlive has left: the agent stops (see [`stop`]). Returns false.
#[cold]
fn left() -> bool {
    // SAFETY: the agent was active, so the shared memory is mapped.
    unsafe { stop(false) };
    false
}

/// The first call in a child where the agent's fork handler has not run. It never
/// does if the program made the child with a system call of its own, as `bwrap`
/// does, or with `_Fork`. After `fork`, another library's handler can allocate
/// before the agent's runs. The child has a copy of its parent's state, so its
/// calls would be recorded as the parent's. Returns whether the child is recorded.
///
/// The environment stays as it is: `setenv` can make this call while it works on it.
/// So do the descriptors, which the child can share with its parent (`CLONE_FILES`).
#[cold]
fn first_call_in_child() -> bool {
    let _errno = KeepErrno::new();
    // SAFETY: a plain system call.
    go_on_in_child(unsafe { libc::getpid() } as u32);
    STATE.load(Ordering::Acquire) == ACTIVE
}

/// Starts the agent when the library is loaded, before the program's own
/// code runs. Allocations made earlier (by the dynamic loader and the C
/// library's start-up, after the loader switches to the real malloc) start
/// it through [`active`] instead.
extern "C" fn on_load() {
    // SAFETY: runs once, when the library is loaded.
    unsafe {
        next::look_up();
        find_real_functions();
        exec::look_up();
    }
    if active() {
        // SAFETY: the program has no other thread yet.
        unsafe { python::look_up(false) };
    }
}

/// Whether stacks are walked with the call frame information (FLAG_UNWIND,
/// module `unwind`) rather than by frame pointers alone.
static UNWIND: AtomicU32 = AtomicU32::new(0);

#[used]
#[unsafe(link_section = ".init_array")]
static ON_LOAD: extern "C" fn() = on_load;

/// Runs as the process exits through `exit`, or a return from `main`:
/// with the destructors of the loaded objects, after the exit handlers the
/// program registered. The process is held until memlive has handled its
/// first record ([`hold_for_reader`]), by which memlive knows it, and then
/// while memlive copies its memory ([`exit::hold_for_copy`]).
extern "C" fn on_exit() {
    // SAFETY: called by the C library as the process exits.
    unsafe {
        hold_for_reader();
        exit::hold_for_copy();
    }
}

#[used]
#[unsafe(link_section = ".fini_array")]
static ON_EXIT: extern "C" fn() = on_exit;

/// Ends the process without its exit handlers, [`on_exit`] among them. Children that
/// a program forks for a moment's work end so: the subshells of dash, and what
/// Python's `multiprocessing` starts. memlive follows a child only if the kernel says
/// whose child it is, and once its parent has reaped it, the kernel no longer does. So
/// the process is held here too, until memlive has handled its first record. In a
/// child that has its parent's memory (`vfork`), that is its parent's.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _exit(status: c_int) -> ! {
    hold_for_reader();
    if let Some(f) = real(EXIT) {
        // SAFETY: the C library's _exit has this signature.
        core::mem::transmute::<usize, unsafe extern "C" fn(c_int) -> !>(f)(status)
    }
    loop {
        libc::syscall(libc::SYS_exit_group, status);
    }
}

/// Another name of [`_exit`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _Exit(status: c_int) -> ! {
    _exit(status)
}

/// Waits, as the process exits, until memlive has handled its first record
/// ([`RingHeader::handled`]). memlive reads the program's mappings as it
/// handles that record, and names the program's stacks from them, also
/// after the program has ended. A program that ends a few milliseconds
/// after it started can otherwise be gone before memlive's reader, on a
/// busy machine, comes to the record: its mappings go with it, and its
/// stacks are named by their addresses alone. A program that ran longer
/// waits for nothing, memlive having handled the record long before.
///
/// It waits as a thread waits for room in a full ring: while the agent
/// records, memlive is attached and its heartbeat moved in the last
/// [`MEMLIVE_THERE_NS`]; and on the ring's `waiting` word, which the reader
/// clears and wakes once it has handled what it read. A ring given back
/// since was read whole. A process that ends by a signal or by executing
/// another program is not held.
unsafe fn hold_for_reader() {
    if STATE.load(Ordering::Acquire) != ACTIVE {
        return;
    }
    let index = FIRST_RECORD_RING.load(Ordering::Acquire);
    let pid = PID.load(Ordering::Relaxed);
    if index == NO_FIRST_RECORD || FIRST_RECORD_PID.load(Ordering::Relaxed) != pid {
        return;
    }
    let (end, tid) = (FIRST_RECORD_END.load(Ordering::Relaxed), FIRST_RECORD_TID.load(Ordering::Relaxed));
    let fallback = index == RINGS.slots();
    let r = RINGS.ring(index);
    let mut woken = false;
    while STATE.load(Ordering::Acquire) == ACTIVE && header().detached.load(Ordering::Relaxed) == 0 {
        let given_back = !fallback
            && (r.pid.load(Ordering::Relaxed) != pid
                || r.tid.load(Ordering::Relaxed) != tid
                || !matches!(r.state.load(Ordering::Acquire), RING_OWNED | RING_RETIRED));
        if given_back {
            break;
        }
        // The word is set before `handled` is read, and the reader reads
        // the word after it moves `handled`, each with a full fence between,
        // as for room (see [`wait_for_room`]).
        r.waiting.store(1, Ordering::Relaxed);
        core::sync::atomic::fence(Ordering::SeqCst);
        if r.handled.load(Ordering::Acquire) >= end
            || beat_still_ns(header().heartbeat_ns.load(Ordering::Relaxed), now()) >= MEMLIVE_THERE_NS
            || exit::memlive_ended()
        {
            break;
        }
        // Once, in case the reader went back to sleep since the record.
        if !woken {
            wake_reader();
            woken = true;
        }
        let ts = libc::timespec { tv_sec: 0, tv_nsec: ROOM_WAIT_NS as libc::c_long };
        // SAFETY: a futex wait on a valid, aligned word of the shared
        // mapping, with a valid timespec. An early return (a signal, the
        // word changed) is harmless: the loop looks again.
        libc::syscall(libc::SYS_futex, r.waiting.as_ptr(), libc::FUTEX_WAIT, 1, &ts);
    }
    after_writing();
}

#[cold]
fn start() -> bool {
    if STATE.compare_exchange(UNINIT, STARTING, Ordering::Acquire, Ordering::Relaxed).is_err() {
        // Another thread is starting the agent: this call goes unrecorded.
        // Programs make their first allocation before starting threads, so
        // this does not happen in practice.
        return STATE.load(Ordering::Acquire) == ACTIVE;
    }
    let _errno = KeepErrno::new();
    // SAFETY: runs once, before anything is recorded.
    let ok = unsafe { setup() };
    STATE.store(if ok { ACTIVE } else { OFF }, Ordering::Release);
    ok
}

/// Sets the agent up as memlive says in the environment. A program that is not
/// recorded is left as it is without memlive.
unsafe fn setup() -> bool {
    let Some((place, _)) = environment::place() else { return false };
    let recorded = match environment::open(&place) {
        Some(fd) => {
            let recorded = setup_fd(fd, false);
            environment::settle(&place, fd, recorded);
            if recorded {
                environment::started();
            }
            recorded
        }
        None => false,
    };
    if !recorded {
        environment::leave(false);
    }
    recorded
}

/// Sets the agent up from the memory file `fd`, which memlive initialized. In a
/// `running` program, or in one that was just started with the agent.
unsafe fn setup_fd(fd: c_int, running: bool) -> bool {
    // Look at the header read-only first: most programs that inherited the
    // environment are not recorded.
    let peek = sys_mmap(core::ptr::null_mut(), HEADER_BYTES, libc::PROT_READ, libc::MAP_SHARED, fd, 0);
    if peek == libc::MAP_FAILED {
        return false;
    }
    let h = &*(peek as *const Header);
    let (magic, version, target) = (h.magic, h.version, h.target_pid);
    let layout = Layout {
        slots: h.slots,
        large_rings: h.large_rings,
        ring_bytes: h.ring_bytes,
        small_ring_bytes: h.small_ring_bytes,
        fallback_bytes: h.fallback_bytes,
    };
    let (flags, frames, sample_every) = (h.flags, h.max_frames, h.sample_every);
    let (left, beat) = (h.detached.load(Ordering::Relaxed), h.heartbeat_ns.load(Ordering::Relaxed));
    sys_munmap(peek, HEADER_BYTES);
    if magic != MAGIC || version != VERSION {
        return false;
    }
    // memlive has left, or an agent of these rings stopped by itself: a
    // program started since is not recorded.
    if left != 0 {
        return false;
    }
    let pid = libc::getpid() as u32;
    // A descendant of the launched program, which inherited its environment:
    // it is not watched.
    if pid != target && flags & FLAG_FOLLOW_FORKS == 0 {
        return false;
    }
    if ![layout.ring_bytes, layout.small_ring_bytes, layout.fallback_bytes].iter().all(|b| b.is_power_of_two()) {
        return false;
    }
    if !RINGS.begin(fd, layout, running) {
        return false;
    }
    MAX_FRAMES_NOW.store(frames.min(MAX_FRAMES as u32), Ordering::Relaxed);
    SAMPLE_EVERY.store(sample_every.max(1), Ordering::Relaxed);
    DROP_WHEN_FULL.store(flags & FLAG_DROP_WHEN_FULL, Ordering::Relaxed);
    TRACE_MAPPINGS.store(flags & FLAG_TRACE_MAPPINGS, Ordering::Relaxed);
    FOLLOW_FORKS.store(flags & FLAG_FOLLOW_FORKS, Ordering::Relaxed);
    FREE_STACKS.store(flags & FLAG_FREE_STACKS, Ordering::Relaxed);
    UNWIND.store((flags & FLAG_UNWIND != 0 && unwind::init()) as u32, Ordering::Relaxed);
    let (page, size) = (&raw const PID as u64, size_of::<OwnPage>() as u64);
    sys(libc::SYS_madvise, [page, size, libc::MADV_WIPEONFORK as u64, 0, 0, 0]);
    PID.store(pid, Ordering::Relaxed);
    COPIED_PID.store(pid, Ordering::Relaxed);
    // memlive's silence is counted from now.
    BEAT_MOVED_NS.store(now(), Ordering::Relaxed);
    BEAT_SEEN.store(beat, Ordering::Release);

    // Made once, for every session: a key made again would leave the
    // earlier one's value in each thread (and keys run out), and fork
    // handlers registered again would run again in each child.
    if !KEYS_MADE.load(Ordering::Relaxed) {
        // The key that says when a thread exits is made first: glibc calls
        // the destructors of a thread's keys in the order of the keys, and
        // a thread must still own its ring to say that it exits.
        let mut exit_key: libc::pthread_key_t = 0;
        if libc::pthread_key_create(&mut exit_key, Some(thread_exiting)) == 0 {
            EXIT_KEY.store(exit_key, Ordering::Relaxed);
        }
        let mut key: libc::pthread_key_t = 0;
        if libc::pthread_key_create(&mut key, Some(thread_exit)) != 0 {
            return false;
        }
        KEY.store(key, Ordering::Relaxed);
        libc::pthread_atfork(Some(before_fork), Some(after_fork_in_parent), Some(after_fork_in_child));
        KEYS_MADE.store(true, Ordering::Relaxed);
    }

    // The cost of reading the clock, to take out of cost measurements.
    let t0 = now();
    for _ in 0..31 {
        now();
    }
    let clock = (now() - t0) / 32;
    CLOCK_NS.store(clock as u32, Ordering::Relaxed);

    let h = header();
    h.clock_ns.store(clock, Ordering::Relaxed);
    h.images.fetch_add(1, Ordering::AcqRel);
    // The fallback ring's lock, if a thread of the program this process ran
    // before held it when the process executed this one: every such thread
    // is gone, and the one that executed took the process's id, which is
    // this thread's now (and this thread holds nothing yet).
    let lock = &h.fallback_lock;
    let holder = lock.load(Ordering::Acquire);
    if holder != 0 && (holder == pid || thread_gone(holder)) {
        let _ = lock.compare_exchange(holder, 0, Ordering::Release, Ordering::Relaxed);
    }
    // If this process recorded before it executed this program, its rings
    // hold what the previous program wrote, and the threads that owned
    // them are gone: they go back to memlive, which frees them once read.
    // The rings past the highest ever claimed were never this process's:
    // they are not read, so that the pages of their headers stay unmade.
    for i in 0..h.slots_used.load(Ordering::Acquire).min(layout.slots) {
        let r = RINGS.ring(i);
        if r.pid.load(Ordering::Relaxed) == pid && r.state.load(Ordering::Acquire) == RING_OWNED {
            r.state.store(RING_RETIRED, Ordering::Release);
        }
    }
    // Say that this process starts a program: the target's start, a
    // followed process that executed another program, or a child that
    // started one of its own. The record says who the program is, which
    // tells memlive's readings of its mappings from readings of a program
    // it executes later. memlive is woken to read them at once: a program
    // that executes another soon after its start would otherwise leave no
    // reading of its own.
    let _ = THREAD.try_with(|t| {
        know_thread(t);
        let ts = now();
        let parent = libc::getppid() as u64;
        let vdso = libc::getauxval(libc::AT_SYSINFO_EHDR);
        let mut rec = new_record(kind::IMAGE, 0, [pid as u64, parent, vdso]);
        (rec.h.entry_ns, rec.h.ts_ns) = (ts, ts);
        rec.h.ret = exe_inode();
        with_name(&mut rec, 0);
        write_now(t, &mut rec);
        note_first_record(t);
    });
    wake_reader();
    true
}

/// The inode of the program's executable, 0 if it cannot be known (no
/// /proc in the program's view). Asked of the kernel with a system call
/// and a buffer on the stack: nothing allocates.
unsafe fn exe_inode() -> u64 {
    let mut st: libc::stat = core::mem::zeroed();
    // newfstatat: aarch64 has no stat.
    let r = libc::syscall(libc::SYS_newfstatat, libc::AT_FDCWD, c"/proc/self/exe".as_ptr(), &mut st, 0);
    if r == 0 { st.st_ino } else { 0 }
}

/// Puts the calling thread's name after `frames` frames of `rec`, and sets
/// the record's length.
unsafe fn with_name(rec: &mut Local, frames: usize) {
    let mut name = [0u8; 16];
    libc::prctl(libc::PR_GET_NAME, name.as_mut_ptr());
    let n = name.iter().position(|&c| c == 0).unwrap_or(16);
    core::ptr::copy_nonoverlapping(name.as_ptr(), rec.frames.as_mut_ptr().add(frames) as *mut u8, n);
    rec.h.nframes = frames as u16;
    rec.h.payload = n as u16;
    rec.h.len = (RECORD_HEADER_BYTES + frames * 8 + n.next_multiple_of(8)) as u16;
}

/// Writes a record of the agent's own (a process starting, a thread
/// exiting) from thread `t`, outside any call of the program.
unsafe fn write_now(t: &ThreadState, rec: &mut Local) {
    t.busy.set(true);
    let call = Call { t, sample_start: 0, first: false };
    let ts = rec.h.ts_ns;
    call.finish(rec, ts, ts, 1);
}

/// Notes where the process's first record, which thread `t` has just
/// written, lies (see [`FIRST_RECORD_RING`]). The ring's head is past it,
/// and in the shared fallback ring maybe past other processes' records
/// too: waiting for those as well costs no more than a round of the reader.
unsafe fn note_first_record(t: &ThreadState) {
    let index = match t.ring.get() {
        NO_RING_YET => return,
        FALLBACK => RINGS.slots(),
        ring => ring - 1,
    };
    FIRST_RECORD_END.store(RINGS.ring(index).head.load(Ordering::Relaxed), Ordering::Relaxed);
    FIRST_RECORD_TID.store(t.tid.get(), Ordering::Relaxed);
    FIRST_RECORD_PID.store(PID.load(Ordering::Relaxed), Ordering::Relaxed);
    FIRST_RECORD_RING.store(index, Ordering::Release);
}

/// Wakes memlive's reader, which may be sleeping on the `wake` word (a
/// futex in shared memory, hence not process-private).
fn wake_reader() {
    let _errno = KeepErrno::new();
    let wake = &header().wake;
    wake.fetch_add(1, Ordering::Release);
    // SAFETY: a futex wake on a valid, aligned word of the shared mapping.
    unsafe { libc::syscall(libc::SYS_futex, wake.as_ptr(), libc::FUTEX_WAKE, 1) };
}

/// How long a thread waits for room in a full ring before it looks at
/// memlive's heartbeat again, unless the reader wakes it first.
const ROOM_WAIT_NS: i64 = 50_000_000;

/// How recently memlive's heartbeat must have moved for a thread to wait
/// for memlive's reader: longer than the reader sleeps between rounds at
/// most (half a second), shorter than the agent waits before it stops by
/// itself ([`SILENT_NS`]).
const MEMLIVE_THERE_NS: u64 = 1_000_000_000;

/// Waits until memlive's reader has moved ring `r`'s tail from `tail`, or
/// for [`ROOM_WAIT_NS`]: on the ring's `waiting` word, a futex in the shared
/// memory, which the reader clears and wakes once it has made room. A thread
/// that napped and looked instead would wake thousands of times a second,
/// and thousands of such threads would take the processors that memlive's
/// reader needs to make the room.
///
/// The word is set before the tail is read again, and the reader reads the
/// word after it moves the tail, each with a full fence between: the reader
/// sees the word set, or this thread sees the tail moved. The wait is the
/// system call itself: glibc's wrappers of waits are cancellation points, and
/// a thread cancelled while it waits for room would die inside malloc or
/// free, with the block leaked or recorded as freed and not freed.
fn wait_for_room(r: &RingHeader, tail: u64) {
    r.waiting.store(1, Ordering::Relaxed);
    core::sync::atomic::fence(Ordering::SeqCst);
    if r.tail.load(Ordering::Relaxed) != tail {
        return;
    }
    let ts = libc::timespec { tv_sec: 0, tv_nsec: ROOM_WAIT_NS as libc::c_long };
    let _errno = KeepErrno::new();
    // SAFETY: a futex wait on a valid, aligned word of the shared mapping,
    // with a valid timespec. An early return (a signal, the word changed) is
    // harmless: the caller looks again.
    unsafe { libc::syscall(libc::SYS_futex, r.waiting.as_ptr(), libc::FUTEX_WAIT, 1, &ts) };
}

/// Before a fork: remembers when, for the child's first record.
extern "C" fn before_fork() {
    let _ = THREAD.try_with(|t| t.fork_ns.set(now()));
}

/// After a fork, in the parent: a child that it makes in another way later is not
/// to take the time for its own.
extern "C" fn after_fork_in_parent() {
    let _ = THREAD.try_with(|t| t.fork_ns.set(0));
}

/// In a forked child, before the program goes on in it. A child that is not recorded
/// goes on without memlive's variables and descriptors.
extern "C" fn after_fork_in_child() {
    // SAFETY: a plain system call.
    let pid = unsafe { libc::getpid() } as u32;
    // The child's first call can have come before this, and has used up the time then.
    // The id alone does not tell: in a new pid namespace a child can have its
    // parent's, and a kernel before 4.14 does not clear it.
    let forked = THREAD.try_with(|t| t.fork_ns.get() != 0).unwrap_or(false);
    if forked || PID.load(Ordering::Relaxed) != pid {
        go_on_in_child(pid);
    }
    if STATE.load(Ordering::Acquire) != ACTIVE {
        let _ = THREAD.try_with(|t| t.fork_ns.set(0));
        // SAFETY: the child has no other thread, and descriptors of its own.
        unsafe {
            environment::close_kept();
            environment::leave(true);
        }
    }
}

/// Goes on in the child `pid`, in its fork handler or at its first call (see
/// [`first_call_in_child`]). The child has one thread, the one that called fork, with
/// a copy of that thread's state, which points at the parent's ring. Without children
/// followed, the child stops recording. With them, it goes on as a process of its
/// own: the thread gets a ring of its own on its next call, its id and the top of
/// its stack are those of the child's main thread, threads that other threads of
/// the parent were starting do not exist here, and the child's first record says
/// that it was forked, and when.
fn go_on_in_child(pid: u32) {
    let state = STATE.load(Ordering::Acquire);
    if state != ACTIVE || FOLLOW_FORKS.load(Ordering::Relaxed) == 0 {
        // An agent that stopped stays so (or, being stopped by
        // another thread of the parent, which does not exist here, passes
        // calls on as it does meanwhile).
        if !matches!(state, STOPPING | INERT) {
            STATE.store(OFF, Ordering::Release);
        }
        return;
    }
    PID.store(pid, Ordering::Relaxed);
    // A program can have memory that a child does not get (`MADV_DONTFORK`).
    python::unmapped();
    let parent = COPIED_PID.swap(pid, Ordering::Relaxed);
    for slot in &START_USED {
        slot.store(0, Ordering::Relaxed);
    }
    let _ = THREAD.try_with(|t| {
        let forking_tid = t.tid.get();
        t.ring.set(NO_RING_YET);
        t.busy.set(false);
        t.tid.set(pid);
        // SAFETY: reads registers and the stack bounds of this thread.
        t.own_stack.ends_at(unsafe { stack_top_after_fork() });
        // SAFETY: the agent's own key; the ring it named is the parent's.
        unsafe { libc::pthread_setspecific(KEY.load(Ordering::Relaxed), core::ptr::null()) };
        // A child that this one makes has another time.
        let (ts, unknown) = match t.fork_ns.replace(0) {
            0 => (now(), 1),
            t => (t, 0),
        };
        let mut rec = new_record(kind::FORK, unknown, [pid as u64, parent as u64, forking_tid as u64]);
        (rec.h.entry_ns, rec.h.ts_ns) = (ts, ts);
        // SAFETY: the agent is active and this thread is not inside it.
        unsafe {
            with_name(&mut rec, 0);
            write_now(t, &mut rec);
            note_first_record(t);
        }
    });
}

/// The top of the calling thread's stack in a forked child, whose main
/// thread is whichever thread of the parent called fork: a thread made by
/// glibc has its descriptor at the top of its stack mapping, the parent's
/// main thread its stack where the program started.
unsafe fn stack_top_after_fork() -> usize {
    let tcb = thread_pointer();
    let sp = stack_pointer();
    if tcb > sp && tcb - sp < 1 << 30 {
        return tcb;
    }
    let end = __libc_stack_end as usize;
    if end > sp && end - sp < 1 << 30 { end } else { 0 }
}

/// Destructor of the exit key, set for the threads started through
/// [`pthread_create`]: says that the thread exits. It runs after the program's
/// thread-local destructors and before the ring's key gives the ring back,
/// whether the thread returned or called `pthread_exit`.
extern "C" fn thread_exiting(_: *mut c_void) {
    if !active() {
        return;
    }
    let _ = THREAD.try_with(|t| {
        let Some(call) = begin(t) else { return };
        // SAFETY: the agent is active, and this thread is not inside it.
        unsafe {
            know_thread(t);
            let ts = now();
            let mut rec = new_record(kind::TASK_EXIT, 0, [t.tid.get() as u64, 0, 0]);
            (rec.h.entry_ns, rec.h.ts_ns, rec.h.len) = (ts, ts, RECORD_HEADER_BYTES as u16);
            call.finish(&mut rec, ts, ts, 1);
        }
    });
}

/// Destructor of the thread-specific key: the thread is exiting. Its ring
/// goes back to memlive, which frees it once read; frees made by later
/// destructors go to the fallback ring.
extern "C" fn thread_exit(value: *mut c_void) {
    let index = value as usize;
    if index == 0 || !active() {
        return;
    }
    // A ring claimed in an earlier session (the agent was attached again
    // since, to other rings) is not this one's to give back.
    let current =
        THREAD.try_with(|t| t.session.get() == RINGS.session() && t.ring.get() as usize == index).unwrap_or(false);
    if !current {
        return;
    }
    // SAFETY: the value was set from a valid ring index plus one.
    let ring = unsafe { RINGS.ring(index as u32 - 1) };
    // A ring two writers wrote stays stopped.
    let _ = ring.state.compare_exchange(RING_OWNED, RING_RETIRED, Ordering::Release, Ordering::Relaxed);
    after_writing();
    let _ = THREAD.try_with(|t| t.ring.set(FALLBACK));
}

// ----- rings -----------------------------------------------------------------

/// Gives the calling thread a ring: the first free one from the header's hint,
/// so that a thread that starts while thousands of others hold rings does not
/// look at all of theirs first. The thread uses the fallback ring if none is
/// free, or if the program cannot map the data of the one that is: it has
/// reached a limit on its addresses, say.
unsafe fn claim(t: &ThreadState) {
    let _errno = KeepErrno::new();
    t.session.set(RINGS.session());
    t.tail_seen.set(0);
    t.ring.set(FALLBACK);
    let slots = RINGS.slots();
    let hint = &header().free_hint;
    let from = hint.load(Ordering::Relaxed).min(slots);
    for i in (from..slots).chain(0..from) {
        let r = RINGS.ring(i);
        if r.state.load(Ordering::Relaxed) == RING_FREE
            && r.state.compare_exchange(RING_FREE, RING_OWNED, Ordering::Acquire, Ordering::Relaxed).is_ok()
        {
            let Some(data) = RINGS.data(i) else {
                r.state.store(RING_FREE, Ordering::Release);
                return;
            };
            // Past this ring, unless memlive freed one below meanwhile, or
            // another thread moved it.
            let _ = hint.compare_exchange(from, i + 1, Ordering::Relaxed, Ordering::Relaxed);
            r.tid.store(t.tid.get(), Ordering::Relaxed);
            r.pid.store(PID.load(Ordering::Relaxed), Ordering::Relaxed);
            header().slots_used.fetch_max(i + 1, Ordering::Relaxed);
            // Have the ring given back when the thread exits. Keys below 32
            // live inside glibc's thread descriptor: this does not allocate.
            libc::pthread_setspecific(KEY.load(Ordering::Relaxed), (i as usize + 1) as *const c_void);
            t.data.set(data);
            t.size.set(RINGS.size(i));
            t.ring.set(i + 1);
            return;
        }
    }
}

/// A record and its stack, laid out as it is written; a name or a label
/// takes the room of frames after the last one. It is built on the stack of
/// the program's thread that made the call: 648 bytes there, besides the
/// walk's own.
#[repr(C)]
struct Local {
    h: RecordHeader,
    frames: [u64; MAX_FRAMES],
}

const _: () = assert!(size_of::<Local>() == 648);

/// Copies `rec` into ring `r` of session `session`, whose data is the `size`
/// bytes at `data`, waiting for room or dropping it according to the policy.
/// Returns how long it waited, and whether it was written.
///
/// A record that waited is stamped again when it is written. What it
/// reports reaches other threads only when the call returns: a block
/// allocated is handed on, a block freed is given out again, only after
/// that (frees are recorded before the block is released). So the later
/// time is as true as the earlier, and it keeps each ring in time order
/// with the others: the reader cannot see a record that waits for room,
/// and would otherwise send newer events of other threads before it. Only
/// a reallocated block's release keeps its time, the call's entry: it
/// happened inside the call, before the record could be written; and so do
/// changes of the address space, which are all written after their system
/// call (a late one is then put in order by the model's guarded apply).
///
/// `tail_seen` is the writer's copy of the ring's tail, for a ring only
/// its thread writes; the fallback ring, shared, reads the tail each time.
unsafe fn write(
    r: &RingHeader,
    data: *mut u8,
    size: u32,
    session: u32,
    rec: &mut Local,
    tail_seen: Option<&Cell<u64>>,
) -> (u64, bool) {
    let len = rec.h.len as u64;
    let size = size as u64;
    let head = r.head.load(Ordering::Relaxed);
    let mut waited_since = 0u64;
    if let Some(seen) = tail_seen
        && head - seen.get() + len <= size
    {
        let used = head - seen.get();
        if used < size / 2 && used + len >= size / 2 {
            wake_reader();
        }
        publish(r, data, size, head, len, rec);
        return (0, true);
    }
    loop {
        let tail = r.tail.load(Ordering::Acquire);
        if let Some(seen) = tail_seen {
            seen.set(tail);
        }
        let used = head - tail;
        if used + len <= size {
            if used < size / 2 && used + len >= size / 2 {
                wake_reader();
            }
            break;
        }
        // Full. Wait while memlive is reading (its heartbeat moved in the
        // last second, by this process's clock: see [`beat_still_ns`]),
        // unless told to drop, or the agent stops; the heartbeat still for
        // [`SILENT_NS`], the agent stops here, as [`check_heartbeat`] would,
        // this record counted lost first. The reader was woken when the
        // ring passed half full; it is woken again once per wait, in case
        // it went back to sleep, but not per dropped record: a system call
        // per call would cost more than the call.
        let beat = header().heartbeat_ns.load(Ordering::Relaxed);
        let t = now();
        let still = beat_still_ns(beat, t);
        // memlive left and attached again meanwhile: this ring is another
        // thread's by now, and never has room for a head of the old one.
        if RINGS.session() != session {
            return (if waited_since != 0 { t - waited_since } else { 0 }, false);
        }
        if DROP_WHEN_FULL.load(Ordering::Relaxed) != 0
            || still >= MEMLIVE_THERE_NS
            || STATE.load(Ordering::Relaxed) != ACTIVE
        {
            r.lost.fetch_add(1, Ordering::Relaxed);
            let waited = if waited_since != 0 { t - waited_since } else { 0 };
            r.blocked_ns.fetch_add(waited, Ordering::Relaxed);
            if still > SILENT_NS {
                stop(true);
            }
            return (waited, false);
        }
        if waited_since == 0 {
            wake_reader();
            waited_since = t;
        }
        wait_for_room(r, tail);
    }
    let waited = if waited_since != 0 {
        let t = now();
        stamp_again(rec, t);
        t - waited_since
    } else {
        0
    };
    if waited != 0 {
        r.blocked_ns.fetch_add(waited, Ordering::Relaxed);
    }
    publish(r, data, size, head, len, rec);
    (waited, true)
}

/// Stamps a record that waited for room until `t` (see [`write()`]).
fn stamp_again(rec: &mut Local, t: u64) {
    // A change of the address space is written after the system call:
    // memory it released may already be another thread's, so it keeps
    // the times it happened at.
    if changes_mappings(rec.h.kind as u32) {
        return;
    }
    rec.h.ts_ns = t;
    if rec.h.kind != kind::ALLOC as u8 || rec.h.func != func::REALLOC as u8 {
        rec.h.entry_ns = t;
    }
}

/// Copies the record into the ring at `head`, where there is room for it,
/// and then moves the head past it, which hands it to the reader; and wakes
/// the reader if it sleeps until a record comes.
#[inline(always)]
unsafe fn publish(r: &RingHeader, data: *mut u8, size: u64, head: u64, len: u64, rec: &Local) {
    let at = (head & (size - 1)) as usize;
    let first = (len as usize).min(size as usize - at);
    let src = rec as *const Local as *const u8;
    core::ptr::copy_nonoverlapping(src, data.add(at), first);
    if first < len as usize {
        core::ptr::copy_nonoverlapping(src.add(first), data, len as usize - first);
    }
    r.head.store(head + len, Ordering::Release);
    wake_sleeping_reader();
}

/// Wakes memlive's reader if it sleeps until a record comes
/// ([`Header::sleeping`]): the thread that clears the word wakes it. The
/// word is read after the head moved but without a fence, which would cost
/// every record: the grace period the reader waits for before it sleeps
/// orders the two in its stead.
#[inline(always)]
fn wake_sleeping_reader() {
    // The compiler keeps the program's order; the processor need not.
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
    let sleeping = &header().sleeping;
    if sleeping.load(Ordering::Relaxed) != 0 && sleeping.swap(0, Ordering::AcqRel) != 0 {
        wake_reader();
    }
}

/// Whether thread `tid` is gone: no such thread, or one that exited and
/// waits to be reaped (a killed child's main thread stays a zombie until
/// its parent reaps it, and `tkill` still finds it). Reads its state from
/// /proc with system calls and a buffer on the stack: nothing allocates.
unsafe fn thread_gone(tid: u32) -> bool {
    let _errno = KeepErrno::new();
    if libc::syscall(libc::SYS_tkill, tid as libc::c_long, 0) == -1 {
        return *libc::__errno_location() == libc::ESRCH;
    }
    // "/proc/<tid>/stat"
    let mut path = [0u8; 32];
    path[..6].copy_from_slice(b"/proc/");
    let mut digits = [0u8; 10];
    let (mut n, mut v) = (0, tid);
    loop {
        digits[n] = b'0' + (v % 10) as u8;
        n += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    for i in 0..n {
        path[6 + i] = digits[n - 1 - i];
    }
    path[6 + n..6 + n + 5].copy_from_slice(b"/stat");
    // openat: aarch64 has no open.
    let fd = libc::syscall(libc::SYS_openat, libc::AT_FDCWD, path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) as c_int;
    if fd < 0 {
        return *libc::__errno_location() == libc::ENOENT;
    }
    let mut buf = [0u8; 256];
    let got = libc::syscall(libc::SYS_read, fd, buf.as_mut_ptr(), buf.len()) as isize;
    libc::syscall(libc::SYS_close, fd);
    // The state follows the name, which is in parentheses and may hold
    // any byte: after the last ") ".
    let text = &buf[..got.max(0) as usize];
    let Some(close) = text.iter().rposition(|&b| b == b')') else { return false };
    matches!(text.get(close + 2), Some(b'Z' | b'X'))
}

/// Writes into the shared fallback ring. `wait_for_lock` is false for calls
/// from a signal handler, which must not wait for a lock that the
/// interrupted code may hold.
///
/// The lock holds the id of the thread that has it. Processes that follow
/// forks share the rings, so its holder can die with it held: when another
/// thread executes a program (which ends every other thread of the
/// process), or when a child is killed. A thread that has waited a while
/// checks whether the holder still exists, and takes the lock over if not.
unsafe fn write_fallback(rec: &mut Local, wait_for_lock: bool) -> (u64, bool) {
    let lock = &header().fallback_lock;
    let session = RINGS.session();
    let r = RINGS.ring(RINGS.slots());
    let Some(data) = RINGS.data(RINGS.slots()) else {
        r.lost.fetch_add(1, Ordering::Relaxed);
        return (0, false);
    };
    let me = rec.h.tid.max(1);
    let mut spins = 0u32;
    while let Err(holder) = lock.compare_exchange_weak(0, me, Ordering::Acquire, Ordering::Relaxed) {
        if !wait_for_lock {
            r.lost.fetch_add(1, Ordering::Relaxed);
            return (0, false);
        }
        spins = spins.wrapping_add(1);
        if spins > 100 {
            if spins.is_multiple_of(1024)
                && holder != 0
                && holder != me
                && thread_gone(holder)
                && lock.compare_exchange(holder, me, Ordering::Acquire, Ordering::Relaxed).is_ok()
            {
                break;
            }
            libc::sched_yield();
        } else {
            core::hint::spin_loop();
        }
    }
    let written = write(r, data, RINGS.size(RINGS.slots()), session, rec, None);
    lock.store(0, Ordering::Release);
    written
}

// ----- stacks ----------------------------------------------------------------

// The registers below are the machine's: a frame record holds the caller's
// frame pointer and then the return address on both x86-64 (rbp) and aarch64
// (x29).

#[inline(always)]
fn frame_pointer() -> usize {
    let fp: usize;
    // SAFETY: reads a register.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("mov {}, rbp", out(reg) fp, options(nomem, nostack, preserves_flags))
    };
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("mov {}, x29", out(reg) fp, options(nomem, nostack, preserves_flags))
    };
    fp
}

#[inline(always)]
fn stack_pointer() -> usize {
    let sp: usize;
    // SAFETY: reads a register.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("mov {}, rsp", out(reg) sp, options(nomem, nostack, preserves_flags))
    };
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("mov {}, sp", out(reg) sp, options(nomem, nostack, preserves_flags))
    };
    sp
}

/// The thread pointer: on x86-64 `%fs:0`, which glibc points at the
/// thread's descriptor, at the top of the thread's stack mapping; on
/// aarch64 `tpidr_el0`, which points just past that descriptor. Either is
/// above every frame of the thread's stack.
#[inline(always)]
fn thread_pointer() -> usize {
    let tp: usize;
    // SAFETY: reads the thread pointer, which glibc set.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("mov {}, fs:0", out(reg) tp, options(nostack, preserves_flags, readonly))
    };
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("mrs {}, tpidr_el0", out(reg) tp, options(nomem, nostack, preserves_flags))
    };
    tp
}

/// The highest address of the calling thread's stack that frames can be
/// in. For the main thread (`main`), where the program started; for threads
/// made by glibc, the thread descriptor, which glibc puts at the top of the
/// thread's stack mapping (see [`thread_pointer`]).
unsafe fn stack_top(main: bool) -> usize {
    if main { __libc_stack_end as usize } else { thread_pointer() }
}

/// Return addresses, innermost first, from the frame at `fp` (the hook's
/// own frame, so the first one is in the hook's caller). Every frame read
/// lies above the current stack pointer and as far up as the stack can be
/// read, so a chain broken by code without frame pointers just ends.
#[inline(always)]
unsafe fn walk(mut fp: usize, own: &reach::OwnStack, out: &mut [u64; MAX_FRAMES], max: usize) -> u32 {
    // The hook's own frame is always valid: its return address is the call site.
    out[0] = strip_signature(*((fp + 8) as *const u64));
    let stack = own.from(stack_pointer(), fp + 8);
    let mut n = 1;
    while n < max {
        let Some(next) = stack.word(fp as u64) else { break };
        let Some(ret) = stack.word(next.wrapping_add(8)).map(strip_signature) else { break };
        // Each frame lies above the one it called.
        if next as usize <= fp || ret == 0 {
            break;
        }
        fp = next as usize;
        out[n] = ret;
        n += 1;
    }
    n as u32
}

/// The stack of the hook whose frame is at `fp`, called by thread `t`, into the
/// frames of `rec`, at most `max`. Returns how many.
///
/// With the call frame information when asked to (FLAG_UNWIND, module `unwind`),
/// which also finds the frames of code built without frame pointers, from the
/// hook's return address on; by frame pointers otherwise, or when that walk could
/// not reach the hook. In a Python program, the program's own functions take the place
/// of the interpreter's, where they are known (module `python`).
#[inline(always)]
unsafe fn stack(fp: usize, t: &ThreadState, rec: &mut Local, max: usize) -> u32 {
    if max == 0 {
        return 0;
    }
    if python::found() {
        let n = python::stack(fp, t, rec, max);
        if n != 0 {
            return n;
        }
    }
    if UNWIND.load(Ordering::Relaxed) != 0 {
        let n = unwind::walk(fp, &t.own_stack, &mut rec.frames, max);
        if n != 0 {
            return n as u32;
        }
    }
    walk(fp, &t.own_stack, &mut rec.frames, max)
}

// ----- recording ---------------------------------------------------------------

/// One call being recorded.
struct Call<'a> {
    t: &'a ThreadState,
    /// Whether this call's cost is measured, and when it started.
    sample_start: u64,
    /// Whether it is its thread's first.
    first: bool,
}

/// Starts recording a call on this thread, or returns `None` if it is not
/// recorded (agent inactive) or is nested in another (a signal handler).
#[inline(always)]
fn begin(t: &ThreadState) -> Option<Call<'_>> {
    if t.busy.get() {
        return None;
    }
    t.busy.set(true);
    let c = t.countdown.get();
    let sample_start = if c <= 1 {
        t.countdown.set(SAMPLE_EVERY.load(Ordering::Relaxed));
        now()
    } else {
        t.countdown.set(c - 1);
        0
    };
    Some(Call { t, sample_start, first: c == 0 })
}

/// What became of a record (see [`put`]).
struct Put {
    /// The ring that it was for.
    ring: &'static RingHeader,
    /// How long it waited for room there.
    waited: u64,
    /// Whether it is there. It is not if it was dropped for want of room.
    written: bool,
}

/// Writes a record of thread `t`, which is inside the agent, into the thread's ring.
/// None if the thread is not recorded any more.
#[inline(always)]
unsafe fn put(t: &ThreadState, rec: &mut Local) -> Option<Put> {
    rec.h.tid = t.tid.get();
    rec.h.pid = PID.load(Ordering::Relaxed);
    let ring = t.ring.get();
    let session = RINGS.session();
    if ring == NO_RING_YET || t.session.get() != session {
        claim(t);
    } else if ring != FALLBACK {
        let r = RINGS.ring(ring - 1);
        if r.head.load(Ordering::Relaxed) != t.head_seen.get() || r.state.load(Ordering::Relaxed) != RING_OWNED {
            if !another_writer(t, ring - 1) {
                return None;
            }
            rec.h.tid = t.tid.get();
            rec.h.pid = PID.load(Ordering::Relaxed);
        }
    }
    if t.ring.get() == FALLBACK {
        let r = RINGS.ring(RINGS.slots());
        let (waited, written) = write_fallback(rec, true);
        r.calls.fetch_add(1, Ordering::Relaxed);
        return Some(Put { ring: r, waited, written });
    }
    let r = RINGS.ring(t.ring.get() - 1);
    let (waited, written) = write(r, t.data.get(), t.size.get(), session, rec, Some(&t.tail_seen));
    // Only this thread writes its ring's counter: no locked add.
    r.calls.store(r.calls.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
    t.head_seen.set(r.head.load(Ordering::Relaxed));
    Some(Put { ring: r, waited, written })
}

impl Call<'_> {
    /// Writes the record. `before`/`after` bracket the real call (0 when
    /// not taken), `clocks` is how many clock readings the call needs
    /// without measurement.
    #[inline(always)]
    unsafe fn finish(self, rec: &mut Local, before: u64, after: u64, clocks: u64) {
        let t = self.t;
        let Some(Put { ring: r, waited, .. }) = put(t, rec) else {
            t.busy.set(false);
            after_writing();
            return;
        };
        if self.sample_start != 0 {
            // memlive's heartbeat is looked at as calls are measured (one in
            // `sample_every`), read before the clock (see check_heartbeat).
            let beat = header().heartbeat_ns.load(Ordering::Relaxed);
            let end = now();
            // Time in the agent: before the real call and after it, less the
            // measurement's own clock readings (about one per interval),
            // plus the readings an unmeasured call makes. Waiting for room
            // is counted apart.
            let clock = CLOCK_NS.load(Ordering::Relaxed) as u64;
            let spent = (before.max(self.sample_start) - self.sample_start) + (end - after.min(end));
            let spent = spent.saturating_sub(waited);
            let cost = (spent + clocks * clock).saturating_sub(2 * clock);
            let (sampled, cost) = measured(cost, self.first, SAMPLE_EVERY.load(Ordering::Relaxed));
            r.sampled.fetch_add(sampled, Ordering::Relaxed);
            r.sampled_ns.fetch_add(cost, Ordering::Relaxed);
            check_heartbeat(beat, end);
        }
        t.busy.set(false);
        after_writing();
    }
}

/// A call measured at this much was interrupted: nothing that the agent does
/// takes as long, and another thread that the kernel lets run does.
const INTERRUPTED_NS: u64 = 500_000;

/// What a call measured at `cost` adds to the calls that the mean cost is of,
/// and to their total.
///
/// It stands for the `every` calls of its thread up to it. A thread's first
/// stands for itself alone, and costs far more than those after it, which find
/// ready what it sets up: it adds its share to the total, and is not counted. One
/// that was interrupted tells the other thread's time, and adds nothing.
fn measured(cost: u64, first: bool, every: u32) -> (u64, u64) {
    if cost >= INTERRUPTED_NS {
        (0, 0)
    } else if first {
        (0, cost / u64::from(every.max(1)))
    } else {
        (1, cost)
    }
}

/// Looks at memlive's heartbeat `beat`, read at time `now` or just before.
/// memlive's reader moves it at every round; if it stood still for
/// [`SILENT_NS`], memlive is gone (killed, or its terminal closed) or stopped,
/// and the agent stops by itself.
#[inline(always)]
unsafe fn check_heartbeat(beat: u64, now: u64) {
    if beat_still_ns(beat, now) > SILENT_NS {
        stop(true);
    }
}

/// How long memlive's heartbeat `beat`, read at time `now` or just before,
/// has stood still by this process's clock: 0 if it moved since the agent
/// last saw it. Its value, a time on memlive's clock, is compared only with
/// what the agent saw of it before, never with the agent's clock, which in
/// another time namespace may be offset from memlive's: compared with it,
/// a program whose clock is behind would have its threads wait for room in
/// a full ring for as long as the clocks are apart once memlive is gone.
/// The time is stored before the value: a thread
/// that sees the value sees when it moved, or later.
#[inline(always)]
fn beat_still_ns(beat: u64, now: u64) -> u64 {
    if beat != BEAT_SEEN.load(Ordering::Acquire) {
        BEAT_MOVED_NS.store(now, Ordering::Relaxed);
        BEAT_SEEN.store(beat, Ordering::Release);
        return 0;
    }
    let still = now.saturating_sub(BEAT_MOVED_NS.load(Ordering::Relaxed));
    if still < BEAT_LATE_NS { still } else { late_beat(beat, now, still) }
}

/// From when on memlive's heartbeat is late: longer than the reader sleeps
/// between rounds at most (half a second). Shorter than [`MEMLIVE_THERE_NS`] by
/// more than [`ROOM_WAIT_NS`], so that a thread that waits for room looks in
/// between.
const BEAT_LATE_NS: u64 = 900_000_000;

/// What [`beat_still_ns`] says of a heartbeat that is late.
///
/// Ctrl-Z in a terminal stops memlive and the program that it started, and a
/// container that is frozen stops both too. When both go on, the program's threads
/// may run first, and memlive needs a moment. So a silence that no thread has seen
/// grow counts as one that is late only now: it says as much of this process as of
/// memlive.
#[cold]
fn late_beat(beat: u64, now: u64, still: u64) -> u64 {
    if BEAT_LATE.load(Ordering::Acquire) != beat {
        if still >= MEMLIVE_THERE_NS {
            BEAT_MOVED_NS.store(now.saturating_sub(BEAT_LATE_NS), Ordering::Relaxed);
        }
        // Stored last: a thread that sees it sees the time that counts.
        BEAT_LATE.store(beat, Ordering::Release);
    }
    now.saturating_sub(BEAT_MOVED_NS.load(Ordering::Relaxed))
}

/// Another writer moved the head of the calling thread's ring `index`, or
/// stopped the ring: the program wrote there itself, or a child did in which the
/// kernel could not clear [`PID`], and so the agent did not notice it. The ring
/// stops: memlive counts what it holds as lost and never gives it out again. Such a
/// child, which `getpid` tells apart, stops recording now, or goes on as a process of
/// its own with a ring of its own (see [`go_on_in_child`]);
/// otherwise the thread takes a new ring. Returns whether the call is still
/// recorded.
#[cold]
unsafe fn another_writer(t: &ThreadState, index: u32) -> bool {
    RINGS.ring(index).state.store(RING_BROKEN, Ordering::Release);
    let pid = libc::getpid() as u32;
    if pid != PID.load(Ordering::Relaxed) {
        go_on_in_child(pid);
        t.busy.set(true);
        return STATE.load(Ordering::Acquire) == ACTIVE && t.ring.get() != NO_RING_YET;
    }
    claim(t);
    true
}

/// Learns the thread's id and stack bounds on its first recorded call.
#[inline(always)]
unsafe fn know_thread(t: &ThreadState) {
    if t.tid.get() == 0 {
        let tid = libc::syscall(libc::SYS_gettid) as u32;
        t.tid.set(tid);
        t.own_stack.ends_at(stack_top(tid == PID.load(Ordering::Relaxed)));
    }
}

/// Records a call made from a signal handler while the thread was inside
/// the agent, through the fallback ring and without stack.
#[cold]
unsafe fn record_nested(mut rec: Local) {
    rec.h.tid = libc::syscall(libc::SYS_gettid) as u32;
    rec.h.pid = PID.load(Ordering::Relaxed);
    rec.h.nframes = 0;
    rec.h.len = RECORD_HEADER_BYTES as u16;
    write_fallback(&mut rec, false);
    RINGS.ring(RINGS.slots()).calls.fetch_add(1, Ordering::Relaxed);
    after_writing();
}

fn new_record(kind_: u32, func_: u32, args: [u64; 3]) -> Local {
    Local {
        h: RecordHeader { len: 0, kind: kind_ as u8, func: func_ as u8, args, ..Default::default() },
        frames: [0; MAX_FRAMES],
    }
}

/// An allocation function: `real` makes the call and returns the block.
#[inline(always)]
unsafe fn allocation(fp: usize, f: u32, args: [u64; 3], real: impl FnOnce() -> *mut c_void) -> *mut c_void {
    if from_loader(fp) || !active() {
        return real();
    }
    THREAD.with(|t| {
        if t.in_operator.get() {
            return real();
        }
        let Some(call) = begin(t) else {
            let ret = real();
            let mut rec = new_record(kind::ALLOC, f, args);
            rec.h.ret = ret as u64;
            rec.h.ts_ns = now();
            rec.h.entry_ns = rec.h.ts_ns;
            record_nested(rec);
            return ret;
        };
        let realloc = f == func::REALLOC;
        let before = if realloc || call.sample_start != 0 { now() } else { 0 };
        let ret = real();
        let after = now();
        let mut rec = new_record(kind::ALLOC, f, args);
        rec.h.entry_ns = if realloc { before } else { after };
        rec.h.ts_ns = after;
        rec.h.ret = ret as u64;
        know_thread(t);
        let max = MAX_FRAMES_NOW.load(Ordering::Relaxed) as usize;
        rec.h.nframes = stack(fp, t, &mut rec, max) as u16;
        rec.h.len = (RECORD_HEADER_BYTES + rec.h.nframes as usize * 8) as u16;
        call.finish(&mut rec, before, after, if realloc { 2 } else { 1 });
        ret
    })
}

/// A posix_memalign-style call: the block comes back through `out`.
#[inline(always)]
unsafe fn allocation_out(fp: usize, args: [u64; 3], out: *mut *mut c_void, real: impl FnOnce() -> c_int) -> c_int {
    let mut status = 0;
    allocation(fp, func::POSIX_MEMALIGN, args, || {
        status = real();
        if status == 0 { *out } else { core::ptr::null_mut() }
    });
    status
}

// ----- the interposed functions ----------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "C" fn malloc(size: usize) -> *mut c_void {
    let fp = frame_pointer();
    allocation(fp, func::MALLOC, [size as u64, 0, 0], || next::malloc(size))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn calloc(count: usize, size: usize) -> *mut c_void {
    let fp = frame_pointer();
    allocation(fp, func::CALLOC, [count as u64, size as u64, 0], || next::calloc(count, size))
}

/// reallocarray, which glibc implements by calling realloc through the
/// dynamic linker, arrives here too.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn realloc(ptr: *mut c_void, size: usize) -> *mut c_void {
    let fp = frame_pointer();
    allocation(fp, func::REALLOC, [ptr as u64, size as u64, 0], || {
        let before = if python::found() && !ptr.is_null() { chunk_header(ptr) } else { 0 };
        let p = next::realloc(ptr, size);
        // The mapping has moved with the block, or lost its end.
        if has_own_mapping(before) && (p != ptr || chunk_header(p) < before) {
            python::unmapped();
        }
        p
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn memalign(alignment: usize, size: usize) -> *mut c_void {
    let fp = frame_pointer();
    allocation(fp, func::MEMALIGN, [alignment as u64, size as u64, 0], || next::memalign(alignment, size))
}

/// A call that cannot succeed is not recorded.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aligned_alloc(alignment: usize, size: usize) -> *mut c_void {
    let fp = frame_pointer();
    if !alignment.is_power_of_two() {
        *libc::__errno_location() = libc::EINVAL;
        return core::ptr::null_mut();
    }
    allocation(fp, func::ALIGNED_ALLOC, [alignment as u64, size as u64, 0], || next::aligned_alloc(alignment, size))
}

/// A call that cannot succeed is not recorded.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn posix_memalign(out: *mut *mut c_void, alignment: usize, size: usize) -> c_int {
    let fp = frame_pointer();
    let word = core::mem::size_of::<*mut c_void>();
    if !alignment.is_multiple_of(word) || !(alignment / word).is_power_of_two() {
        return libc::EINVAL;
    }
    allocation_out(fp, [out as u64, alignment as u64, size as u64], out, || next::posix_memalign(out, alignment, size))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn valloc(size: usize) -> *mut c_void {
    let fp = frame_pointer();
    allocation(fp, func::VALLOC, [size as u64, 0, 0], || next::valloc(size))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pvalloc(size: usize) -> *mut c_void {
    let fp = frame_pointer();
    allocation(fp, func::PVALLOC, [size as u64, 0, 0], || next::pvalloc(size))
}

/// free_sized and free_aligned_sized (glibc 2.43) call free through the
/// dynamic linker, so they arrive here too.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn free(ptr: *mut c_void) {
    let fp = frame_pointer();
    free_from(fp, ptr);
}

/// `free`, called by the function whose frame pointer is `fp`.
#[inline(always)]
unsafe fn free_from(fp: usize, ptr: *mut c_void) {
    if ptr.is_null() || from_loader(fp) || !active() {
        return next::free(ptr);
    }
    // It must be read before the block is released.
    let chunk = chunk_header(ptr);
    THREAD.with(|t| {
        if !t.in_operator.get() {
            record_free(t, fp, ptr, chunk);
        }
    });
    next::free(ptr);
    if has_own_mapping(chunk) {
        python::unmapped();
    }
}

/// The word before the block at `ptr`, which holds its size. Only the C library's blocks
/// have it: 0 for another allocator's, where that word may not even be mapped.
#[inline(always)]
unsafe fn chunk_header(ptr: *mut c_void) -> u64 {
    if next::glibc() { *(ptr as *const u64).sub(1) } else { 0 }
}

/// Whether the C library made a mapping only for the block with this header, as it does for
/// large blocks. The mapping goes with the block.
#[inline(always)]
fn has_own_mapping(chunk: u64) -> bool {
    const IS_MMAPPED: u64 = 2;
    chunk & IS_MMAPPED != 0
}

/// Records the free of `ptr`, called by the function whose frame pointer is
/// `fp`: with its call stack when asked to (FLAG_FREE_STACKS). `chunk` is the
/// C library's header before the block, or 0. The record is written before the
/// block is released: until then no other thread can be given its address, so
/// the free is in its ring before that thread's allocation is in another.
unsafe fn record_free(t: &ThreadState, fp: usize, ptr: *mut c_void, chunk: u64) {
    let Some(call) = begin(t) else {
        let mut rec = new_record(kind::FREE, 0, [ptr as u64, chunk, 0]);
        rec.h.entry_ns = now();
        rec.h.ts_ns = rec.h.entry_ns;
        record_nested(rec);
        return;
    };
    know_thread(t);
    let at = now();
    let mut rec = new_record(kind::FREE, 0, [ptr as u64, chunk, 0]);
    rec.h.entry_ns = at;
    rec.h.ts_ns = at;
    let stacks = FREE_STACKS.load(Ordering::Relaxed) != 0;
    if stacks {
        let max = MAX_FRAMES_NOW.load(Ordering::Relaxed) as usize;
        rec.h.nframes = stack(fp, t, &mut rec, max) as u16;
    }
    rec.h.len = (RECORD_HEADER_BYTES + rec.h.nframes as usize * 8) as u16;
    call.finish(&mut rec, at, at, 1);
}

// ----- the annotation API ---------------------------------------

/// A program built with `include/memlive.h` reports blocks of its own
/// pools, and moments, through these functions. It declares them as weak
/// references, which the dynamic loader binds to the agent when the agent
/// is preloaded and leaves null otherwise: without memlive the program runs
/// unchanged, at the cost of a test of a null pointer per call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memlive_pool_alloc(pool: *const c_char, ptr: *const c_void, size: usize) {
    let fp = frame_pointer();
    annotate(fp, kind::POOL_ALLOC, pool, [ptr as u64, size as u64, 0], true);
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn memlive_pool_free(pool: *const c_char, ptr: *const c_void) {
    let fp = frame_pointer();
    annotate(fp, kind::POOL_FREE, pool, [ptr as u64, 0, 0], false);
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn memlive_mark(label: *const c_char) {
    let fp = frame_pointer();
    annotate(fp, kind::MARK, label, [0; 3], false);
}

/// Records an annotation: its arguments, the stack if `stack`, and `text`
/// (a pool's name, a mark's label; at most [`MAX_TEXT`] bytes) after the
/// frames.
#[inline(always)]
unsafe fn annotate(fp: usize, k: u32, text: *const c_char, args: [u64; 3], stack: bool) {
    if !active() {
        return;
    }
    THREAD.with(|t| {
        // Called from a signal handler inside the agent: left out.
        let Some(call) = begin(t) else { return };
        know_thread(t);
        let ts = now();
        let mut rec = new_record(k, 0, args);
        rec.h.entry_ns = ts;
        rec.h.ts_ns = ts;
        let max = (MAX_FRAMES_NOW.load(Ordering::Relaxed) as usize).min(MAX_FRAMES - MAX_TEXT / 8);
        rec.h.nframes = if stack { self::stack(fp, t, &mut rec, max) as u16 } else { 0 };
        let mut n = 0;
        if !text.is_null() {
            while n < MAX_TEXT && *text.add(n) != 0 {
                n += 1;
            }
        }
        let at = rec.h.nframes as usize;
        // c_char is signed on x86-64 and unsigned on aarch64.
        core::ptr::copy_nonoverlapping(text.cast::<u8>(), rec.frames.as_mut_ptr().add(at) as *mut u8, n);
        rec.h.payload = n as u16;
        rec.h.len = (RECORD_HEADER_BYTES + at * 8 + n.next_multiple_of(8)) as u16;
        call.finish(&mut rec, ts, ts, 1);
    })
}

// ----- threads ----------------------------------------------------

/// Threads being started: the start routine and argument the program gave
/// `pthread_create`, until the new thread reads them. Fixed slots, so that
/// starting a thread allocates nothing the program did not ask for.
const STARTS: usize = 256;
static START_USED: [AtomicU8; STARTS] = [const { AtomicU8::new(0) }; STARTS];
static START_FN: [AtomicUsize; STARTS] = [const { AtomicUsize::new(0) }; STARTS];
static START_ARG: [AtomicUsize; STARTS] = [const { AtomicUsize::new(0) }; STARTS];

/// The C library's `pthread_create`, found once.
static REAL_PTHREAD_CREATE: AtomicUsize = AtomicUsize::new(0);

type StartRoutine = extern "C" fn(*mut c_void) -> *mut c_void;
type PthreadCreate =
    unsafe extern "C" fn(*mut libc::pthread_t, *const libc::pthread_attr_t, StartRoutine, *mut c_void) -> c_int;

unsafe fn real_pthread_create() -> Option<PthreadCreate> {
    let mut f = REAL_PTHREAD_CREATE.load(Ordering::Acquire);
    if f == 0 {
        // The next definition after this library's: the C library's.
        f = libc::dlsym(libc::RTLD_NEXT, c"pthread_create".as_ptr()) as usize;
        REAL_PTHREAD_CREATE.store(f, Ordering::Release);
    }
    // SAFETY: the C library's pthread_create has this signature.
    (f != 0).then(|| core::mem::transmute::<usize, PthreadCreate>(f))
}

/// A free slot for a thread being started, if any.
fn claim_start() -> Option<usize> {
    (0..STARTS).find(|&i| START_USED[i].compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed).is_ok())
}

/// The program starts a thread: it starts in [`started`], which says so and
/// then calls what the program asked for. With no free slot (256 threads
/// starting at once), the thread starts as asked, unreported: polling /proc
/// still sees it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pthread_create(
    thread: *mut libc::pthread_t,
    attr: *const libc::pthread_attr_t,
    start: StartRoutine,
    arg: *mut c_void,
) -> c_int {
    let Some(real) = real_pthread_create() else { return libc::EAGAIN };
    if !active() || EXIT_KEY.load(Ordering::Relaxed) == u32::MAX {
        return real(thread, attr, start, arg);
    }
    let Some(slot) = claim_start() else { return real(thread, attr, start, arg) };
    START_FN[slot].store(start as usize, Ordering::Relaxed);
    START_ARG[slot].store(arg as usize, Ordering::Relaxed);
    // The slot's contents are published to the new thread by the release
    // store below's pairing with its acquire load, after pthread_create's
    // own synchronization with the thread it starts.
    START_USED[slot].store(2, Ordering::Release);
    let r = real(thread, attr, started, slot as *mut c_void);
    if r != 0 {
        START_USED[slot].store(0, Ordering::Release);
    }
    r
}

/// Where the threads the program starts begin: reads the program's start
/// routine from the slot, says that the thread started (with its name,
/// inherited from the thread that started it until the program renames
/// it), has its exit said, and runs the routine.
extern "C" fn started(slot: *mut c_void) -> *mut c_void {
    let slot = slot as usize;
    while START_USED[slot].load(Ordering::Acquire) != 2 {
        core::hint::spin_loop();
    }
    // Taken out: the argument is often a block, which a leak scan would find
    // a pointer to here once the thread is done with it.
    let (start, arg) = (START_FN[slot].load(Ordering::Relaxed), START_ARG[slot].swap(0, Ordering::Relaxed));
    START_USED[slot].store(0, Ordering::Release);
    // SAFETY: stored from a StartRoutine by pthread_create above.
    let start = unsafe { core::mem::transmute::<usize, StartRoutine>(start) };
    // SAFETY: the agent's own key, with a value that only marks the thread.
    unsafe { libc::pthread_setspecific(EXIT_KEY.load(Ordering::Relaxed), core::ptr::dangling::<c_void>()) };
    if active() {
        let _ = THREAD.try_with(|t| {
            let Some(call) = begin(t) else { return };
            // SAFETY: the agent is active and the thread not inside it.
            unsafe {
                know_thread(t);
                let ts = now();
                let mut rec = new_record(kind::TASK_NEW, 0, [t.tid.get() as u64, 0, 0]);
                (rec.h.entry_ns, rec.h.ts_ns) = (ts, ts);
                with_name(&mut rec, 0);
                call.finish(&mut rec, ts, ts, 1);
            }
        });
    }
    start(arg as *mut c_void)
}

// ----- the address space ----------------------------------------

/// Whether `k` is one of the calls that change the address space.
fn changes_mappings(k: u32) -> bool {
    matches!(k, kind::MMAP | kind::MUNMAP | kind::MREMAP | kind::MPROTECT | kind::BRK | kind::MADVISE)
}

/// The functions wrapped below as the next library defines them (the C
/// library's, unless another preloaded library wraps them too), found when
/// the agent is loaded, in this order. Calls that change the address space
/// and arrive before then (from libraries started earlier) make the system
/// call directly, which is all the C library's versions do on x86-64;
/// `brk` goes through `__sbrk`, which keeps the C library's record of the
/// break up to date. `dlclose` too, or on its first call if it was not
/// found then.
const REAL_NAMES: [&core::ffi::CStr; 10] = [
    c"mmap",
    c"munmap",
    c"mprotect",
    c"pkey_mprotect",
    c"mremap",
    c"madvise",
    c"brk",
    c"dlclose",
    c"mlockall",
    c"_exit",
];
const MMAP: usize = 0;
const MUNMAP: usize = 1;
const MPROTECT: usize = 2;
const PKEY_MPROTECT: usize = 3;
const MREMAP: usize = 4;
const MADVISE: usize = 5;
const BRK: usize = 6;
const DLCLOSE: usize = 7;
const MLOCKALL: usize = 8;
const EXIT: usize = 9;
static REAL: [AtomicUsize; REAL_NAMES.len()] = [const { AtomicUsize::new(0) }; REAL_NAMES.len()];

unsafe fn find_real_functions() {
    for (i, name) in REAL_NAMES.iter().enumerate() {
        REAL[i].store(libc::dlsym(libc::RTLD_NEXT, name.as_ptr()) as usize, Ordering::Release);
    }
}

fn real(i: usize) -> Option<usize> {
    Some(REAL[i].load(Ordering::Acquire)).filter(|&f| f != 0)
}

/// A system call with up to six arguments, each passed as a whole register
/// (the kernel reads 64 bits of each; a 32-bit value would leave the upper
/// half undefined).
unsafe fn sys(nr: libc::c_long, a: [u64; 6]) -> libc::c_long {
    libc::syscall(nr, a[0], a[1], a[2], a[3], a[4], a[5])
}

/// mmap, without passing through the wrapper below (the agent's own).
unsafe fn sys_mmap(addr: *mut c_void, len: usize, prot: c_int, flags: c_int, fd: c_int, off: i64) -> *mut c_void {
    let a = [addr as u64, len as u64, prot as u64, flags as u64, fd as i64 as u64, off as u64];
    sys(libc::SYS_mmap, a) as *mut c_void
}

/// Memory of the agent's own, all zeros: a private mapping of a memory file named
/// after the agent, so that memlive counts it as its own, not the program's (as
/// it does the rings). The kernel would end a program whose limit of the size of
/// a file is smaller (SIGXFSZ): its memory has no file, and counts as the
/// program's. Null if there is none.
unsafe fn own_memory(name: &core::ffi::CStr, len: usize) -> *mut c_void {
    let mut limit: libc::rlimit = core::mem::zeroed();
    let fd = if libc::getrlimit(libc::RLIMIT_FSIZE, &mut limit) == 0 && limit.rlim_cur >= len as libc::rlim_t {
        libc::syscall(libc::SYS_memfd_create, name.as_ptr(), libc::MFD_CLOEXEC) as c_int
    } else {
        -1
    };
    let mut memory = libc::MAP_FAILED;
    let prot = libc::PROT_READ | libc::PROT_WRITE;
    if fd >= 0 {
        if libc::ftruncate(fd, len as libc::off_t) == 0 {
            memory = sys_mmap(core::ptr::null_mut(), len, prot, libc::MAP_PRIVATE, fd, 0);
        }
        libc::close(fd);
    }
    if memory == libc::MAP_FAILED {
        memory = sys_mmap(core::ptr::null_mut(), len, prot, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0);
    }
    if memory == libc::MAP_FAILED { core::ptr::null_mut() } else { memory }
}

unsafe fn sys_munmap(addr: *mut c_void, len: usize) -> c_int {
    sys(libc::SYS_munmap, [addr as u64, len as u64, 0, 0, 0, 0]) as c_int
}

/// Whether the program's changes of its address space are reported now.
///
/// They never are by an agent that was loaded into the running program, which memlive only
/// does where it traces them itself. A call must not find out there that memlive is gone:
/// an allocator can hold its locks while it unmaps, and detaching takes the loader's.
#[inline(always)]
fn mappings_traced() -> bool {
    !got::attached() && active() && TRACE_MAPPINGS.load(Ordering::Relaxed) != 0
}

/// Records a change of the address space that succeeded, made by the
/// wrapper whose frame is `fp`: entered at `entry_ns`, with `func` and
/// `args` packed as `RecordHeader` describes.
#[inline(always)]
unsafe fn mapping_call(fp: usize, k: u32, func_: u8, args: [u64; 3], ret: u64, entry_ns: u64) {
    let _ = THREAD.try_with(|t| {
        let ts = now();
        let mut rec = new_record(k, func_ as u32, args);
        (rec.h.entry_ns, rec.h.ts_ns, rec.h.ret) = (entry_ns, ts, ret);
        let Some(call) = begin(t) else {
            record_nested(rec);
            return;
        };
        know_thread(t);
        let max = MAX_FRAMES_NOW.load(Ordering::Relaxed) as usize;
        rec.h.nframes = stack(fp, t, &mut rec, max) as u16;
        rec.h.len = (RECORD_HEADER_BYTES + rec.h.nframes as usize * 8) as u16;
        call.finish(&mut rec, ts, ts, 2);
    });
}

type MmapFn = unsafe extern "C" fn(*mut c_void, usize, c_int, c_int, c_int, libc::off_t) -> *mut c_void;
type RangeFn = unsafe extern "C" fn(*mut c_void, usize) -> c_int;
type ProtectFn = unsafe extern "C" fn(*mut c_void, usize, c_int) -> c_int;
type PkeyProtectFn = unsafe extern "C" fn(*mut c_void, usize, c_int, c_int) -> c_int;
type MremapFn = unsafe extern "C" fn(*mut c_void, usize, usize, c_int, ...) -> *mut c_void;
type BrkFn = unsafe extern "C" fn(*mut c_void) -> c_int;
type LockFn = unsafe extern "C" fn(c_int) -> c_int;

#[inline(always)]
unsafe fn mmap_impl(
    fp: usize,
    addr: *mut c_void,
    len: usize,
    prot: c_int,
    flags: c_int,
    fd: c_int,
    offset: libc::off_t,
) -> *mut c_void {
    let call = || {
        let p = match real(MMAP) {
            // SAFETY: the C library's mmap has this signature.
            Some(f) => core::mem::transmute::<usize, MmapFn>(f)(addr, len, prot, flags, fd, offset),
            None => sys_mmap(addr, len, prot, flags, fd, offset),
        };
        // In the place of what was there.
        if flags & libc::MAP_FIXED != 0 {
            python::unmapped();
        }
        p
    };
    if !mappings_traced() {
        return call();
    }
    let entry = now();
    let p = call();
    if p != libc::MAP_FAILED {
        let packed = flags as u32 as u64 | (fd as u32 as u64) << 32;
        mapping_call(fp, kind::MMAP, prot as u8, [len as u64, packed, offset as u64], p as u64, entry);
    }
    p
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn mmap(
    addr: *mut c_void,
    len: usize,
    prot: c_int,
    flags: c_int,
    fd: c_int,
    offset: libc::off_t,
) -> *mut c_void {
    let fp = frame_pointer();
    mmap_impl(fp, addr, len, prot, flags, fd, offset)
}

/// The same function under its other name, for programs built with
/// 64-bit file offsets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mmap64(
    addr: *mut c_void,
    len: usize,
    prot: c_int,
    flags: c_int,
    fd: c_int,
    offset: libc::off_t,
) -> *mut c_void {
    let fp = frame_pointer();
    mmap_impl(fp, addr, len, prot, flags, fd, offset)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn munmap(addr: *mut c_void, len: usize) -> c_int {
    let fp = frame_pointer();
    let call = || {
        let r = match real(MUNMAP) {
            // SAFETY: the C library's munmap has this signature.
            Some(f) => core::mem::transmute::<usize, RangeFn>(f)(addr, len),
            None => sys_munmap(addr, len),
        };
        python::unmapped();
        r
    };
    if !mappings_traced() {
        return call();
    }
    let entry = now();
    let r = call();
    if r == 0 {
        mapping_call(fp, kind::MUNMAP, 0, [addr as u64, len as u64, 0], 0, entry);
    }
    r
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn mprotect(addr: *mut c_void, len: usize, prot: c_int) -> c_int {
    let fp = frame_pointer();
    let call = || {
        let r = match real(MPROTECT) {
            // SAFETY: the C library's mprotect has this signature.
            Some(f) => core::mem::transmute::<usize, ProtectFn>(f)(addr, len, prot),
            None => sys(libc::SYS_mprotect, [addr as u64, len as u64, prot as u64, 0, 0, 0]) as c_int,
        };
        if prot & libc::PROT_READ == 0 {
            python::unmapped();
        }
        r
    };
    if !mappings_traced() {
        return call();
    }
    let entry = now();
    let r = call();
    if r == 0 {
        mapping_call(fp, kind::MPROTECT, 0, [addr as u64, len as u64, prot as u64], 0, entry);
    }
    r
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pkey_mprotect(addr: *mut c_void, len: usize, prot: c_int, pkey: c_int) -> c_int {
    let fp = frame_pointer();
    let call = || {
        let r = match real(PKEY_MPROTECT) {
            // SAFETY: the C library's pkey_mprotect has this signature.
            Some(f) => core::mem::transmute::<usize, PkeyProtectFn>(f)(addr, len, prot, pkey),
            None => sys(libc::SYS_pkey_mprotect, [addr as u64, len as u64, prot as u64, pkey as u64, 0, 0]) as c_int,
        };
        // The key can forbid what `prot` allows.
        python::unmapped();
        r
    };
    if !mappings_traced() {
        return call();
    }
    let entry = now();
    let r = call();
    if r == 0 {
        mapping_call(fp, kind::MPROTECT, 0, [addr as u64, len as u64, prot as u64], 0, entry);
    }
    r
}

/// mremap takes a fifth argument, the new address, only with
/// `MREMAP_FIXED` or `MREMAP_DONTUNMAP` in its flags; it is declared with
/// `...` for that. On x86-64 a variable argument travels in the same
/// register as a fixed one, so the wrapper takes it as fixed, and passes
/// it on only when the flags say it was given.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mremap(
    old: *mut c_void,
    old_len: usize,
    new_len: usize,
    flags: c_int,
    new_addr: *mut c_void,
) -> *mut c_void {
    let fp = frame_pointer();
    let new_addr =
        if flags & (libc::MREMAP_FIXED | libc::MREMAP_DONTUNMAP) != 0 { new_addr } else { core::ptr::null_mut() };
    let call = || {
        let p = match real(MREMAP) {
            // SAFETY: the C library's mremap has this signature.
            Some(f) => core::mem::transmute::<usize, MremapFn>(f)(old, old_len, new_len, flags, new_addr),
            None => {
                let a = [old as u64, old_len as u64, new_len as u64, flags as u64, new_addr as u64, 0];
                sys(libc::SYS_mremap, a) as *mut c_void
            }
        };
        python::unmapped();
        p
    };
    if !mappings_traced() {
        return call();
    }
    let entry = now();
    let p = call();
    if p != libc::MAP_FAILED {
        mapping_call(fp, kind::MREMAP, 0, [old as u64, old_len as u64, new_len as u64], p as u64, entry);
    }
    p
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn madvise(addr: *mut c_void, len: usize, advice: c_int) -> c_int {
    let fp = frame_pointer();
    let call = || {
        let r = match real(MADVISE) {
            // SAFETY: the C library's madvise has this signature.
            Some(f) => core::mem::transmute::<usize, ProtectFn>(f)(addr, len, advice),
            None => sys(libc::SYS_madvise, [addr as u64, len as u64, advice as u64, 0, 0, 0]) as c_int,
        };
        // From MADV_GUARD_INSTALL on, the pages cannot be read.
        if advice == 102 {
            python::unmapped();
        }
        r
    };
    // Only advice that throws pages away changes what memlive shows:
    // MADV_DONTNEED, MADV_REMOVE, MADV_DONTNEED_LOCKED (as in eBPF).
    if !matches!(advice, 4 | 9 | 24) || !mappings_traced() {
        return call();
    }
    let entry = now();
    let r = call();
    if r == 0 {
        mapping_call(fp, kind::MADVISE, 0, [addr as u64, len as u64, advice as u64], 0, entry);
    }
    r
}

/// The program sets its break itself (the allocator moves it too, through
/// the C library's own `__sbrk`, which is not wrapped): the record says
/// where it was.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn brk(addr: *mut c_void) -> c_int {
    let fp = frame_pointer();
    let traced = mappings_traced();
    let before = if traced { __sbrk(0) as u64 } else { 0 };
    let entry = if traced { now() } else { 0 };
    let r = match real(BRK) {
        // SAFETY: the C library's brk has this signature.
        Some(f) => core::mem::transmute::<usize, BrkFn>(f)(addr),
        None => {
            let now = __sbrk(0) as isize;
            if __sbrk((addr as isize).wrapping_sub(now)) as isize == -1 { -1 } else { 0 }
        }
    };
    if traced && r == 0 {
        mapping_call(fp, kind::BRK, 0, [addr as u64, before, 0], addr as u64, entry);
    }
    r
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sbrk(increment: libc::intptr_t) -> *mut c_void {
    let fp = frame_pointer();
    if increment == 0 || !mappings_traced() {
        return __sbrk(increment);
    }
    let entry = now();
    let old = __sbrk(increment);
    if old as isize != -1 {
        let new = (old as u64).wrapping_add(increment as u64);
        mapping_call(fp, kind::BRK, 0, [new, old as u64, 0], new, entry);
    }
    old
}

/// mlockall: with its own memory, the program locks what the agent has mapped
/// of the rings. The agent unlocks that again (see module `rings`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mlockall(flags: c_int) -> c_int {
    let r = match real(MLOCKALL) {
        // SAFETY: the C library's mlockall has this signature.
        Some(f) => core::mem::transmute::<usize, LockFn>(f)(flags),
        None => sys(libc::SYS_mlockall, [flags as u64, 0, 0, 0, 0, 0]) as c_int,
    };
    if r == 0 && flags & libc::MCL_CURRENT != 0 && RINGS.mapped() {
        let _errno = KeepErrno::new();
        RINGS.unlock();
        // The kernel has made the rings' pages, which an agent that has stopped
        // had given back.
        released_meanwhile();
    }
    r
}

// ----- libraries closed ----------------------------------------------------------

/// dlclose: the rules that module `unwind` keeps for a library's code
/// would describe whatever is loaded at its addresses later, so they are
/// forgotten once a library is closed. The C library's dlclose is found
/// when the agent is loaded (or now, if a library closed earlier); loaded
/// into a running program, the agent takes the program's slots of dlclose
/// too (module `got`), and passes the calls on to what they were bound to
/// ([`look_up_in_program`]).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dlclose(handle: *mut c_void) -> c_int {
    let next = match real(DLCLOSE) {
        Some(f) => f,
        None => {
            let f = libc::dlsym(libc::RTLD_NEXT, c"dlclose".as_ptr()) as usize;
            REAL[DLCLOSE].store(f, Ordering::Release);
            f
        }
    };
    // Loaded into a running program, the agent points the C library's own
    // symbol at this function: found only then, it would call itself.
    if next == 0 || next == dlclose as unsafe extern "C" fn(*mut c_void) -> c_int as usize {
        return -1;
    }
    let next: unsafe extern "C" fn(*mut c_void) -> c_int = core::mem::transmute(next);
    let ret = next(handle);
    unwind::forget();
    python::unmapped();
    ret
}

/// Loaded into a running program, the agent passes the program's calls of
/// these functions on to the definitions they were bound to, found as
/// `next::look_up_in_program` finds the malloc family's. `RTLD_NEXT` from a
/// library opened late would give the C library's, past a library that
/// interposes one, whose own bookkeeping would then miss every call the program
/// made through the agent. Called before the program's calls can reach the
/// agent, and before it points any symbol at itself.
unsafe fn look_up_in_program() {
    for i in [MUNMAP, MPROTECT, DLCLOSE, MLOCKALL] {
        let f = got::definition(REAL_NAMES[i]);
        if f != 0 {
            REAL[i].store(f, Ordering::Release);
        }
    }
}

// ----- loaded into a running program -------------------

/// memlive, as root, loaded the agent into the running program and calls
/// this from one of its threads: the agent is set up from the memory file
/// of its rings, which the program made and memlive initialized, and the
/// program's global offset tables are pointed at it. `told` says where that
/// file is, and the library, for the programs that this one executes, as
/// [`environment::place`] reads it. `now` is the time by memlive's clock. Returns
/// how many slots were written, -1 if the agent could not start, -2 if it runs for
/// another memlive, or -3 if another thread is just stopping it.
///
/// The library may have been loaded before, by a memlive that detached
/// or died since: it stays in the program, and `dlopen` of the path it was opened
/// by gives it back, stopped (`INERT`). It starts anew then, a new session to
/// the new rings. It can also not have stopped yet: it finds out that memlive is
/// gone at the program's next call, and the program made none ([`stop_if_left`]).
///
/// It may also be the one that the program was started with. Every call of the
/// program's allocator arrives here then, and the functions that the agent stands
/// in for are the ones it knows from the start. Only the slots of `dlopen` and
/// `dlsym` are to be written, whose wrappers in a running program are others.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memlive_agent_attach(told: *const c_char, now: u64) -> c_int {
    stop_if_left(now);
    // Loaded with dlopen, the agent found no descriptor in the
    // environment and stayed off; or it stopped, in an earlier session.
    if STATE.compare_exchange(OFF, STARTING, Ordering::Acquire, Ordering::Relaxed).is_err()
        && STATE.compare_exchange(UNINIT, STARTING, Ordering::Acquire, Ordering::Relaxed).is_err()
        && STATE.compare_exchange(INERT, STARTING, Ordering::Acquire, Ordering::Relaxed).is_err()
    {
        return if STATE.load(Ordering::Acquire) == STOPPING { -3 } else { -2 };
    }
    let (start, end) = got::loader_code();
    LOADER_START.store(start, Ordering::Relaxed);
    LOADER_END.store(end, Ordering::Relaxed);
    let preloaded = got::preloaded();
    if !preloaded {
        next::look_up_in_program();
        cxx::look_up_in_program();
        look_up_in_program();
        exec::look_up_in_program();
    }
    let ok = environment::attached(told).is_some_and(|place| setup_fd(place.inherited, true));
    if ok {
        python::look_up(!preloaded);
    }
    STATE.store(if ok { ACTIVE } else { OFF }, Ordering::Release);
    if !ok {
        environment::forget_kept();
        return -1;
    }
    let slots = got::attach() + preloaded as usize;
    if slots == 0 {
        // No slot taken (all sealed, say): memlive gives the load up and
        // closes the memory files, so the agent stops now, and leaves their
        // descriptors alone. Left started, libraries opened later would bind to
        // it, and every later load would find it started and fail.
        environment::forget_kept();
        stop(false);
    }
    slots as c_int
}

/// Stops the agent if it records for a memlive that is gone, by the time `now` of
/// the memlive that attaches. The heartbeat is a time of the same clock.
unsafe fn stop_if_left(now: u64) {
    if STATE.load(Ordering::Acquire) != ACTIVE {
        return;
    }
    // Nobody records a child that has made no call since its parent made it, with a
    // system call.
    if PID.load(Ordering::Relaxed) == 0 && !first_call_in_child() {
        return;
    }
    let h = header();
    if h.detached.load(Ordering::Relaxed) != 0 {
        stop(false);
    } else if exit::memlive_ended() || now.saturating_sub(h.heartbeat_ns.load(Ordering::Relaxed)) > SILENT_NS {
        stop(true);
    }
}

/// memlive detaches: the program's slots get their old values back, and no
/// call reaches the agent any more; it stays loaded, since a thread may
/// still be inside it, but gives the rings' pages back (see [`stop`]).
/// Returns how many slots were restored (none if the agent had stopped
/// already, by itself).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memlive_agent_detach() -> c_int {
    stop(false) as c_int
}

// ----- stopping ----------------------------------------

/// Stops the agent, until memlive attaches again (see
/// [`memlive_agent_attach`]): memlive left (it set `detached`), or, when
/// `silent`, its heartbeat stood still for [`SILENT_NS`]. One thread does
/// it, and calls pass straight on from the moment it starts. Loaded into
/// the running program, the agent writes the program's slots back, so that
/// calls no longer reach it at all; preloaded, it passes them on (see
/// [`active`]). Stopped by itself, it leaves in the header what was lost,
/// for a memlive that comes back (see [`summarize`]). Then it gives the
/// pages of the shared memory back. Returns how many slots were written
/// back.
#[cold]
unsafe fn stop(silent: bool) -> usize {
    let _errno = KeepErrno::new();
    if STATE.compare_exchange(ACTIVE, STOPPING, Ordering::AcqRel, Ordering::Acquire).is_err() {
        // Stopped already, or being stopped by another thread: this one's
        // access to the shared memory may have brought a page back.
        released_meanwhile();
        return 0;
    }
    let restored = if got::attached() { got::detach() } else { 0 };
    environment::close_kept();
    if silent {
        summarize();
    }
    let session = RINGS.session();
    STATE.store(INERT, Ordering::Release);
    RINGS.release(session);
    restored
}

/// Leaves in the header, for a memlive that comes back, what goes with the
/// rings' pages: how many records were written and never read, and the rings'
/// counts of records dropped for want of room; then says that the agent stopped
/// by itself. A call in progress in another thread at this moment may add a
/// record that is not counted (at most one per thread).
#[cold]
unsafe fn summarize() {
    let h = header();
    let slots = RINGS.slots();
    let used = h.slots_used.load(Ordering::Acquire).min(slots);
    let (mut unread, mut lost) = (0u64, 0u64);
    for i in (0..used).chain(core::iter::once(slots)) {
        let r = RINGS.ring(i);
        if i < slots && r.state.load(Ordering::Acquire) == RING_FREE {
            continue;
        }
        let dropped = r.lost.load(Ordering::Relaxed);
        let written = r.calls.load(Ordering::Relaxed).saturating_sub(dropped);
        lost += dropped;
        unread += written.saturating_sub(r.read.load(Ordering::Relaxed));
    }
    h.stopped_ns.store(now(), Ordering::Relaxed);
    h.unread.store(unread, Ordering::Relaxed);
    h.ring_lost.store(lost, Ordering::Relaxed);
    let _ = h.detached.compare_exchange(0, SILENT, Ordering::Release, Ordering::Relaxed);
}

/// After a call's last access to the shared memory: if the agent stopped
/// meanwhile, that access may have brought back a page the stop gave back,
/// which goes back again. The stop clears the page tables before the pages
/// go: an access that found its page gone faulted, and so sees the stop;
/// one that found it there wrote into the page that went.
#[inline(always)]
fn after_writing() {
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
    if STATE.load(Ordering::Relaxed) != ACTIVE {
        // SAFETY: an agent that stopped has its shared memory mapped.
        unsafe { released_meanwhile() };
    }
}

/// See [`after_writing`]: while another thread still stops the agent, that
/// thread gives the pages back after this access.
#[cold]
unsafe fn released_meanwhile() {
    let _errno = KeepErrno::new();
    // The session first: if memlive attaches from here on, it is over.
    let session = RINGS.session();
    core::sync::atomic::fence(Ordering::SeqCst);
    if STATE.load(Ordering::Acquire) == INERT {
        RINGS.release(session);
    }
}

/// Whether the agent records, for a memlive that is there.
fn recording() -> bool {
    STATE.load(Ordering::Acquire) == ACTIVE && header().detached.load(Ordering::Relaxed) == 0 && !exit::memlive_ended()
}

/// Sets in the shared header how many slots, words of data and symbols the
/// agent could not point at itself, in pages that cannot be written: calls
/// through them stay with the program's own functions, untraced, and memlive
/// reports a rise as a loss. Called from `got` while the memory is mapped.
pub(crate) fn set_skipped_slots(n: u32) {
    if RINGS.mapped() {
        header().skipped_slots.store(n, Ordering::Relaxed);
    }
}

/// Sets in the shared header how many slots of the functions the agent
/// takes over are bound to another definition than the program's, which
/// they keep: calls through them are not traced, and memlive warns of a
/// rise. Called from `got` while the memory is mapped.
pub(crate) fn set_foreign_slots(n: u32) {
    if RINGS.mapped() {
        header().foreign_slots.store(n, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The mean of the calls measured is that of all calls, the thread's first
    /// among them, which costs many times as much; and no other thread's time
    /// comes into it.
    #[test]
    fn the_calls_measured_tell_what_all_of_them_cost() {
        let (first, calls, each) = (8000, 640, 250);
        let mut counted = measured(first, true, 64);
        for cost in [each; 10].into_iter().chain([3_000_000]) {
            let (sampled, ns) = measured(cost, false, 64);
            counted = (counted.0 + sampled, counted.1 + ns);
        }
        assert_eq!(counted.0, calls / 64);
        assert_eq!(counted.1 / counted.0, (first + calls * each) / (1 + calls));
    }

    #[test]
    fn a_thread_is_gone_when_it_does_not_exist_or_waits_to_be_reaped() {
        // SAFETY: plain system calls; the child only exits.
        unsafe {
            let me = libc::syscall(libc::SYS_gettid) as u32;
            assert!(!thread_gone(me), "this thread lives");
            assert!(thread_gone(0x3fff_fff0), "no such thread");
            let child = libc::fork();
            if child == 0 {
                libc::_exit(0);
            }
            // Exited and not reaped: a zombie, which tkill still finds.
            let mut zombie = false;
            for _ in 0..200 {
                if thread_gone(child as u32) {
                    zombie = true;
                    break;
                }
                libc::usleep(5000);
            }
            assert!(zombie, "the exited child counts as gone before it is reaped");
            libc::waitpid(child, core::ptr::null_mut(), 0);
            assert!(thread_gone(child as u32), "reaped: no such thread");
        }
    }
}
