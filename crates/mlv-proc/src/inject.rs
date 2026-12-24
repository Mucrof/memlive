//! Calls made by a thread of a running program, for loading the preload
//! agent into it, on x86-64 and aarch64.
//!
//! # How a call is made
//!
//! One thread is stopped with ptrace (`PTRACE_SEIZE`, then
//! `PTRACE_INTERRUPT`). The others go on, so that locks they hold are
//! released as they run. memlive then:
//!
//! 1. saves the thread's registers;
//! 2. sets them for a call of a function whose return address is a parking
//!    stub (pushed on x86-64, in the link register x30 on aarch64);
//! 3. lets the thread run.
//!
//! The stub lives in a page memlive has the program map. It saves the
//! call's result in a slot, then blocks the thread in a `ppoll` (no
//! processor spent) on the read end of a pipe whose only write end memlive
//! holds. memlive sees the thread there and reads the result from the slot.
//!
//! A thread stopped inside a system call must not have that call restarted
//! by the kernel on the way into the function. On x86-64 memlive sets
//! `orig_rax` to -1; on aarch64 the kernel has already rewound the thread to
//! the system call's instruction, with its first argument back in x0,
//! before the stop.
//!
//! # How the thread gets its state back
//!
//! memlive puts it back through ptrace, once it is done with the thread. The
//! thread first takes the stub's way out: it closes its end of the pipe and
//! unmaps the stub's page with libc's `munmap`. memlive stops it as that call
//! ends, and gives it its general, floating-point and vector registers and its
//! signal mask as they were. The kernel then goes on with the system call that
//! the thread was stopped in, as after any other stop:
//!
//! - It remembers a wait with a time limit (`nanosleep`, `poll`, `futex`) in the
//!   thread's `restart_block`, and goes on with it for the time that is left
//!   (`restart_syscall`).
//! - It makes any other call again, or ends it with EINTR if a signal handler
//!   runs first that does not restart calls.
//!
//! Nothing may delete the `restart_block` meanwhile: the wait would end at once,
//! with EINTR. The end of a signal handler deletes it (`rt_sigreturn`), and
//! another wait with a time limit replaces it. The stub's `ppoll` has no limit.
//! A function that memlive calls can wait with one (some malloc libraries do,
//! for their locks). If memlive sees that, the thread's own wait starts again
//! with all of its time.
//!
//! # When memlive dies
//!
//! The thread then puts its state back itself. The stub takes its way out when
//! its pipe hangs up, which happens when memlive's end is closed: by the kernel,
//! when memlive dies, or by memlive, after a call that did not return in time.
//! `munmap` returns into `rt_sigreturn` (the C library's on x86-64, the vDSO's on
//! aarch64). The stack pointer is then at a signal frame that memlive wrote below
//! the thread's stack pointer when it stopped it: the frame a signal handler
//! returns through, holding the thread's registers and its signal mask. The
//! system call that the thread was stopped in is made again (on x86-64 the frame
//! holds it rewound to its instruction, as the kernel rewinds a call it
//! restarts). A wait with a time limit starts with all of its time, since
//! `rt_sigreturn` has deleted what was left. One that had been stopped before
//! ends with EINTR: the thread's registers don't tell its number any more.
//!
//! So an injection leaves the program alive even if memlive dies while a
//! thread's registers are hijacked. The thread, resumed by the kernel once its
//! tracer is gone, runs into the stub (or is already in it), and finds the pipe
//! hung up. It neither faults at address 0 and dies of SIGSEGV, nor stays parked
//! for ever with its signals blocked.
//!
//! One gap remains. The bootstrap `mmap` of the page returns to libc's
//! `pause` (the one call whose result is read from the maps, not a
//! register), and the pipe is made by the next two calls. If memlive dies
//! within that millisecond, the thread stays parked for ever, its signals
//! blocked.
//!
//! # Signals
//!
//! While its registers are hijacked, the thread has every catchable signal
//! blocked, so no handler of the program's runs on borrowed registers. Two
//! kinds are left open:
//!
//! - signals a fault raises: blocked, the kernel would unblock them itself
//!   and reset the program's handler on the way;
//! - once the pipe is in place, the C library's SIGSETXID. `setuid` has
//!   every thread take it to change its credentials, and waits for each;
//!   its handler only makes that system call.
//!
//! # Safe points
//!
//! `dlopen` allocates and takes the dynamic loader's lock, so a thread
//! stopped inside malloc, or holding that lock, would wait for itself for
//! ever. [`Thread::at_safe_point`] accepts a thread only if:
//!
//! - it is blocked in a system call that waits ([`WAITS`]: reads, writes,
//!   polls, sleeps, waits for a lock). malloc's internal functions make such a call only
//!   to wait for an arena's lock, in a function the caller lists to avoid;
//! - its stack can be walked frame by frame to the outermost frame, as the
//!   code's call frame information says ([`FrameRule`], which the caller
//!   reads from the program's files), with no return address into code it
//!   must avoid, nor into a signal handler's return (past which lies the
//!   code the handler interrupted);
//! - it has [`STACK_ROOM`] free below its stack pointer, for the loader's
//!   own frames.
//!
//! # Calls that do not return
//!
//! A call that does not return within ten seconds is not given up: its
//! frames may hold a lock (the loader's, an arena's) that every other
//! thread would then wait for, for ever. The thread is let go inside the
//! call, its signals still blocked, and parks in the stub when the call
//! returns; memlive says the program may be wedged. No other call is made
//! through that thread, since one would take it out of the call.
//!
//! A call that faults cannot go on: the thread gets its own registers back,
//! and memlive says the same.
//!
//! # The thread that traces
//!
//! Only the thread of memlive that attached to a thread may let it go, and
//! it can let go only a thread that is stopped. So every stop for calls is
//! made on a thread of memlive's own, made for it ([`on_tracer_thread`]),
//! which ends after it. When it ends, the kernel lets go of every thread it
//! still traces:
//!
//! - a thread that did not stop in time (one in an uninterruptible wait,
//!   such as the parent of a `vfork` waiting for its child): the interrupt
//!   still pending is dropped, so the thread does not stop once its wait
//!   ends. Traced by a thread that lived on, it would stop then, and stay
//!   stopped as long as that thread lived;
//! - a thread that died under the trace (the program killed during the
//!   calls, say). The kernel keeps such a thread as a zombie for its tracer,
//!   and until then the program's parent cannot reap the program. When the
//!   tracer ends, the kernel releases the thread, or gives the program's
//!   main thread back to its parent with its exit status.
//!
//! # Stopped programs
//!
//! A program stopped by job control (SIGSTOP, or Ctrl-Z in its terminal) is
//! left alone ([`JobStopped`]): calls would have to run in one of its
//! threads, out of that stop. A thread of it, attached with `PTRACE_SEIZE`,
//! reports the stop as a ptrace stop of its own, into which the interrupt
//! memlive asked for merges. Resuming the thread from there (`PTRACE_CONT`)
//! would set it running, out of the stop, and no other stop would come;
//! letting it go (`PTRACE_DETACH`) leaves it stopped. A stop that comes
//! while a call runs holds the thread as the interrupt's would; the thread
//! runs the calls out of it, and goes back into it when it is let go.

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};

use crate::mapped;
use crate::stop::{Refusal, thread_state, traced_by, wait_lock};
use crate::waits::{End, Waits};

/// An argument of a remote call: a number, or bytes copied below the
/// thread's stack, whose address is passed.
pub enum Arg<'a> {
    Int(u64),
    Bytes(&'a [u8]),
}

/// The parking stub (see the module documentation): a page in the
/// program, mapped and written while the first call is made, that every
/// injected call returns into.
#[derive(Clone, Copy)]
struct Park {
    /// The page, readable, writable and executable.
    page: u64,
    /// Where the stub saves a call's result; read after the call parks.
    slot: u64,
    /// The stub's wait, past the instruction that saves the result: a
    /// program counter in `loop_start..loop_end` is in it, so the call has
    /// returned and the slot already holds the result (a counter still at
    /// the save instruction does not, so it is not counted as parked).
    loop_start: u64,
    loop_end: u64,
    /// The stub's way out: it unmaps the page with libc's `munmap`, which
    /// returns into the code of `rt_sigreturn`, the page being gone by then.
    exit: u64,
    /// The stub's system call, its number and up to five arguments in the
    /// registers of a call's: for the calls that must not go through the C
    /// library's functions, some of which act on a pending cancellation of
    /// the thread.
    syscall: u64,
}

/// The parking page: the stub's code ([`regs::stub`]) up to [`SLOT`](page::SLOT),
/// then its data at these offsets.
mod page {
    /// Where the stub saves a call's result.
    pub const SLOT: usize = 192;
    /// The stub's `struct pollfd`: the pipe's read end (-1 before the pipe
    /// is made, which waits for ever), no event asked for, and those the
    /// kernel returns (a hang-up, or a descriptor closed).
    pub const PFD: usize = 200;
    /// Where `pipe2` puts the pipe's two descriptors.
    pub const FDS: usize = 208;
    /// `munmap`'s arguments on the way out: the page's address and length.
    pub const PAGE: usize = 216;
    pub const LEN: usize = 224;
    /// The signal frame's address, below the thread's stack pointer.
    pub const FRAME: usize = 232;
    /// libc's `munmap`.
    pub const MUNMAP: usize = 240;
    /// The code of `rt_sigreturn`, where `munmap` returns to (on aarch64,
    /// through the link register; on x86-64 the frame's first word holds
    /// it).
    pub const SIGRETURN: usize = 248;
    /// The end of the data.
    pub const END: usize = 256;
}

/// How the function at an address keeps its frame, as its call frame
/// information (`.eh_frame`) says: what [`Thread::at_safe_point`] walks a
/// stack by. The canonical frame address is the stack pointer before the
/// call into the function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameRule {
    /// No frame pointer: the canonical frame address is the stack pointer
    /// plus `cfa`; the return address is at the canonical frame address
    /// plus `ra`, and the caller's frame pointer, if the function saved
    /// it, at the canonical frame address plus `fp`.
    Frameless { cfa: i64, ra: i64, fp: Option<i64> },
    /// As `Frameless`, the return address still in the link register
    /// (aarch64).
    LinkRegister { cfa: i64, fp: Option<i64> },
    /// The function keeps a frame pointer, which points at the frame record
    /// it saved (its caller's frame pointer, then its return address); the
    /// canonical frame address is the frame pointer plus `cfa`.
    Framed { cfa: i64 },
    /// The outermost frame: a program's start, or a thread's.
    Outermost,
    /// No call frame information for the address.
    Unknown,
}

/// The most frames [`Thread::at_safe_point`] walks.
const MAX_FRAMES: usize = 512;

/// A thread of another process, stopped under ptrace for calls. Its
/// process's memory is read and written by the thread's own id, which names
/// it while memlive traces it (a traced thread that exits waits for its
/// tracer). The pid reads nothing once the main thread has exited while
/// others run on (see [`crate::target::memory_thread`]).
pub struct Thread {
    pid: u32,
    tid: u32,
    saved: regs::Regs,
    /// The thread's blocked-signal mask before [`Thread::prepare`] blocked
    /// signals ([`BLOCKED`]) for the hijack, put back when it is let go;
    /// `masked` says whether it was changed.
    mask: u64,
    masked: bool,
    /// Whether the kernel remembers the wait that the thread was stopped in,
    /// with the time that is left of it (see the module documentation).
    remembered: bool,
    /// When the thread's wait ends, if it is one that memlive gives the time
    /// that is left.
    end: Option<End>,
    /// The stub, once [`Thread::prepare`] has made it.
    park: Option<Park>,
    /// The thread's floating-point and vector registers as it stopped, read
    /// by [`Thread::prepare`]: put back with its general registers.
    vectors: Option<Vectors>,
    /// Where the thread's `errno` is, and what it was as the thread stopped,
    /// read by [`Thread::prepare`]. The calls change it, and the program may
    /// look at it once the system call it was in is over.
    errno: Option<(u64, u32)>,
    /// memlive's end of the pipe the stub waits on: closing it sends a
    /// parked thread out of the stub.
    hangup: Option<OwnedFd>,
    /// False once a call did not return as expected (a fault, or a
    /// timeout): the page is then left in place rather than unmapped
    /// through a thread whose state is in doubt.
    healthy: bool,
    /// Set once a call has not returned in time: the thread is left inside
    /// it, not given its own registers back (see the module documentation).
    stranded: bool,
    /// Set as memlive first sets the thread's registers, for a call: only
    /// from then on are they put back through ptrace if need be, `saved`
    /// holding them since the stop. Before then `saved` holds zeros, and a
    /// stop that failed before the registers were read must not put those
    /// back, should the thread have stopped meanwhile: on x86-64 the kernel
    /// writes the instruction pointer, 0, before it refuses the zero
    /// segment registers, and the thread, let go, dies of SIGSEGV (seen by
    /// writing zeros into a stopped thread; the race itself, under a
    /// millisecond wide, was not met).
    borrowed: bool,
    /// Test-only (set by [`pause_after_first_call`]): the first call made
    /// through [`Thread::call`], once it has parked, hangs with the
    /// thread's registers still hijacked, so that a test can kill memlive at
    /// that moment, or the program, which ends the hang.
    pause_test: bool,
    /// Calls made through [`Thread::call`] so far.
    calls: u32,
    /// Whether the thread is running (let go with `PTRACE_CONT`) rather
    /// than stopped: its registers may be set only while it is stopped, so
    /// a method that lets it run stops it again before it returns, and
    /// `Drop` stops it if one did not.
    running: bool,
    /// Holds `stop::WAIT_LOCK` while the thread is stopped: the poller must
    /// not wait meanwhile (see `stop`).
    _lock: std::sync::MutexGuard<'static, ()>,
}

/// See [`pause_after_first_call`].
static PAUSE_AFTER_FIRST_CALL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// For tests only: from now on, the first call made through a thread
/// stopped later hangs once parked in the stub, its registers still
/// hijacked, until the thread ends: so that a test can kill memlive at
/// that moment and see the program get its thread back, or kill the
/// program and see its parent reap it while memlive goes on. Never set by
/// memlive itself, nor by an environment variable, which would let anyone
/// who starts memlive hang every injection it makes.
#[doc(hidden)]
pub fn pause_after_first_call() {
    PAUSE_AFTER_FIRST_CALL.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// How long an injected call may run before it is left to finish by itself
/// (see the module documentation), in milliseconds: ten seconds, or what a
/// test set with [`call_deadline`].
static CALL_DEADLINE_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(10_000);

/// For tests only: from now on, an injected call that has not returned
/// within `limit`, rather than ten seconds, is left to finish by itself,
/// so that a test can have one do so without waiting ten seconds. Never
/// set by memlive itself.
#[doc(hidden)]
pub fn call_deadline(limit: Duration) {
    CALL_DEADLINE_MS.store(limit.as_millis().max(1) as u64, std::sync::atomic::Ordering::Relaxed);
}

/// Bytes of the thread's stack left alone below its stack pointer: the red
/// zone (128 bytes) and room to spare.
const BELOW_STACK: u64 = 4096;

/// Bytes below the thread's stack pointer kept for the signal frame, with
/// [`BELOW_STACK`] above it: the general registers, and the floating-point
/// and vector ones (on x86-64 up to AMX's 11 KiB). The calls' stack starts
/// below.
const FRAME_ROOM: u64 = 16 * 1024;

/// Stack that must be mapped below the stack pointer of the thread chosen
/// for calls: `dlopen` and the agent's entry point run on it, and `dlopen`
/// alone can use tens of kilobytes.
pub const STACK_ROOM: u64 = 64 * 1024;

thread_local! {
    /// Set on a thread made by [`on_tracer_thread`], the only kind that
    /// stops a thread for calls.
    static TRACER: Cell<bool> = const { Cell::new(false) };
    /// The threads this thread could not let go (see `let_go`), as
    /// `(pid, tid)`: the kernel lets go of them when it ends.
    static HELD: RefCell<Vec<(u32, u32)>> = const { RefCell::new(Vec::new()) };
}

/// Runs `work`, which stops threads for calls ([`Thread::stop`]), on a
/// thread of memlive's own made for it, and returns what it returned once
/// that thread has ended and the kernel has let go of every thread it still
/// traced (see the module documentation). The join returns as soon as the
/// thread has cleared its id, which the kernel does before it lets go of
/// those threads: they are watched until it has, for at most 100 ms. That
/// wait holds `stop::WAIT_LOCK`, so that the poller does not take the stop
/// of one, were it to stop meanwhile, for the program's exit. Fails if the
/// thread cannot be made, or if `work` panicked; a thread it had stopped was
/// let go as it unwound.
pub fn on_tracer_thread<T: Send>(work: impl FnOnce() -> T + Send) -> Result<T> {
    std::thread::scope(|s| {
        let tracer = std::thread::Builder::new()
            .name("mlv-inject".into())
            .spawn_scoped(s, move || {
                TRACER.set(true);
                let out = work();
                // SAFETY: gettid has no preconditions.
                (out, unsafe { libc::gettid() } as u32, HELD.take())
            })
            .context("cannot start a thread to make calls into the program")?;
        let (out, tracer, held) =
            tracer.join().map_err(|_| anyhow!("the thread that made calls into the program panicked"))?;
        let _lock = wait_lock();
        let deadline = Instant::now() + Duration::from_millis(100);
        for (pid, tid) in held {
            while traced_by(pid, tid) == Some(tracer) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_micros(20));
            }
        }
        Ok(out)
    })
}

/// Why no thread of a program is stopped for calls: the program is stopped
/// by job control (SIGSTOP, or Ctrl-Z in its terminal), and is left so (see
/// the module documentation).
#[derive(Debug)]
pub struct JobStopped;

impl std::fmt::Display for JobStopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the program is stopped (by SIGSTOP, or by Ctrl-Z in its terminal), and memlive would have to run one of \
             its threads"
        )
    }
}

impl std::error::Error for JobStopped {}

/// What a traced thread stopped for (see [`Thread::wait`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stop {
    /// The stop `PTRACE_INTERRUPT` asked for.
    Interrupt,
    /// A job-control stop of the program (see the module documentation).
    Job,
    /// The thread enters a system call, or leaves it: asked for with
    /// `PTRACE_SYSCALL` (see [`Thread::leave_by_stub`]).
    SystemCall,
    /// A signal on its way to the thread, delivered as it goes on.
    Signal(i32),
}

impl Stop {
    /// The stop that `si`, read with `PTRACE_GETSIGINFO`, describes. A
    /// thread attached with `PTRACE_SEIZE` reports the interrupt and a
    /// job-control stop as event stops (`PTRACE_EVENT_STOP` in the code's
    /// second byte): with SIGTRAP for the interrupt, with the signal that
    /// stopped the program for a job-control stop. A system call has the code
    /// that `PTRACE_O_TRACESYSGOOD` gives it.
    fn of(si: &libc::siginfo_t) -> Stop {
        if si.si_signo == libc::SIGTRAP && si.si_code == libc::SIGTRAP | 0x80 {
            Stop::SystemCall
        } else if (si.si_code >> 8) != libc::PTRACE_EVENT_STOP {
            Stop::Signal(si.si_signo)
        } else if si.si_signo == libc::SIGTRAP {
            Stop::Interrupt
        } else {
            Stop::Job
        }
    }
}

impl Thread {
    /// Stops thread `tid` of process `pid` (root, or memlive its ancestor),
    /// waiting at most `limit` for it to stop. Only on a thread made by
    /// [`on_tracer_thread`]: the thread that stops another is the only one
    /// that can let it go. Fails with [`JobStopped`] for a program stopped by
    /// job control, left stopped; and for a thread the kernel would not let
    /// memlive trace, says why (see `stop::Refusal`).
    pub fn stop(pid: u32, tid: u32, limit: Duration) -> Result<Thread> {
        if !TRACER.get() {
            bail!("a thread of the program is stopped for calls only from a thread of memlive's own made for them");
        }
        // Not a process given the pid of one that ended (see
        // `target::Pin::guard`).
        if let Some(why) = crate::target::unstoppable(pid) {
            bail!("{why}");
        }
        // 'T': stopped by job control ('t' is a stop for a tracer).
        if thread_state(pid, tid) == Some('T') {
            return Err(JobStopped.into());
        }
        Thread::seize(pid, tid, limit)
    }

    /// Attaches to thread `tid` of process `pid` and waits at most `limit`
    /// for the stop asked for (see [`Thread::stop`]).
    fn seize(pid: u32, tid: u32, limit: Duration) -> Result<Thread> {
        let lock = wait_lock();
        let asleep = thread_state(pid, tid) == Some('S');
        let waits = Waits::of(pid, &[tid]);
        let t = tid as libc::pid_t;
        // SAFETY: plain ptrace requests on a thread id; results checked.
        unsafe {
            if libc::ptrace(libc::PTRACE_SEIZE, t, 0, 0) != 0 {
                let e = std::io::Error::last_os_error();
                match e.raw_os_error() {
                    Some(libc::ESRCH) => bail!("thread {tid} of the program ended"),
                    // Not only a lack of permission.
                    Some(libc::EPERM) => bail!("{}", Refusal::of(pid, tid)),
                    _ => bail!("cannot trace thread {tid}: {e}"),
                }
            }
            if libc::ptrace(libc::PTRACE_INTERRUPT, t, 0, 0) != 0 {
                let e = std::io::Error::last_os_error();
                let_go(pid, tid);
                bail!("cannot stop thread {tid}: {e}");
            }
        }
        let mut thread = Thread {
            pid,
            tid,
            saved: regs::zero(),
            mask: 0,
            masked: false,
            remembered: false,
            end: None,
            park: None,
            vectors: None,
            errno: None,
            hangup: None,
            healthy: true,
            stranded: false,
            borrowed: false,
            pause_test: PAUSE_AFTER_FIRST_CALL.load(std::sync::atomic::Ordering::Relaxed),
            calls: 0,
            running: false,
            _lock: lock,
        };
        thread.wait_stop(limit)?;
        thread.saved = regs::own(tid).with_context(|| format!("cannot read the registers of thread {tid}"))?;
        // A thread that was about to make a call looks as one that waited in it
        // on aarch64. It did not sleep, and the kernel remembers nothing of it.
        thread.remembered = (asleep || cfg!(target_arch = "x86_64")) && thread.wait_remembered(&thread.saved);
        thread.end = waits.end(pid, tid);
        // Asked again with the thread held: had the process ended before it
        // was stopped, it may be another process's, let go at once as
        // `thread` is dropped.
        if let Some(why) = crate::target::unstoppable(pid) {
            bail!("{why}");
        }
        Ok(thread)
    }

    /// Whether the thread's stack has [`STACK_ROOM`] mapped below its stack
    /// pointer, past the signal frame's room, so the injected calls have
    /// room to run. A thread without it is passed over for another. The maps
    /// are read as bytes: a path in them need not be UTF-8.
    pub fn has_stack_room(&self) -> bool {
        let sp = regs::sp(&self.saved);
        self.stack().is_some_and(|(lo, _)| sp - lo >= STACK_ROOM + FRAME_ROOM)
    }

    /// The mapping that holds the thread's stack pointer: (start, end).
    fn stack(&self) -> Option<(u64, u64)> {
        let sp = regs::sp(&self.saved);
        let maps = std::fs::read(format!("/proc/{}/task/{}/maps", self.pid, self.tid)).ok()?;
        mapped::parse(&maps).iter().find(|m| (m.start..m.end).contains(&sp)).map(|m| (m.start, m.end))
    }

    /// Makes the parking stub (see the module documentation), ready for
    /// [`Thread::call`], with the signal frame the thread's state comes
    /// back from and the pipe whose hang-up sends it there, and blocks
    /// signals ([`BLOCKED`]) on the thread while its registers are
    /// hijacked. Called once, after the thread is stopped.
    pub fn prepare(&mut self, code: &Code) -> Result<()> {
        let &Code { mmap, munmap, pause, errno_location, sigreturn } = code;
        if !self.has_stack_room() {
            bail!("the thread's stack has less than {} bytes free", STACK_ROOM + FRAME_ROOM);
        }
        // The frame for a thread that memlive's death leaves alone, below the
        // red zone, the calls' stack below it: the thread's registers set to
        // make its system call again, its floating-point and vector registers,
        // and its signal mask.
        let mask = get_sigmask(self.tid).context("cannot read the thread's signal mask")?;
        let vectors = vectors::get(self.tid).context("cannot read the thread's floating-point registers")?;
        let sp = regs::sp(&self.saved);
        let resume = regs::resume(&self.saved);
        let frame = (sp - BELOW_STACK - regs::frame_len(&vectors) as u64) & !63;
        if frame < sp - FRAME_ROOM {
            bail!("the thread's floating-point registers take more than the {FRAME_ROOM} bytes kept for them");
        }
        let bytes = regs::frame(&resume, mask, &vectors, frame, sigreturn);
        self.write(frame, &bytes).context("cannot write the signal frame")?;
        self.vectors = Some(vectors);
        // One readable, writable and executable page, its return the libc
        // `pause`; its address is read from the maps, not a register
        // (`pause` would clobber it).
        let len = 4096u64;
        let prot = (libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC) as u64;
        let flags = (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u64;
        let before = self.rwx_pages();
        // No signal handler of the program's runs on the borrowed
        // registers. Blocked just before they are borrowed: memlive dying
        // in between would leave the thread running its own code with its
        // signals blocked. SIGSETXID too until the pipe is in place: its
        // handler returning into `pause` would return from it to nowhere.
        if !set_sigmask(self.tid, mask | BLOCKED | sig_bit(SIGSETXID)) {
            bail!("cannot block the thread's signals: {}", std::io::Error::last_os_error());
        }
        (self.mask, self.masked) = (mask, true);
        self.launch(
            mmap,
            &[Arg::Int(0), Arg::Int(len), Arg::Int(prot), Arg::Int(flags), Arg::Int(u64::MAX), Arg::Int(0)],
            pause,
        )?;
        let page = self.await_new_page(&before, Duration::from_secs(2))?;
        self.interrupt()?;
        let stub = regs::stub();
        let mut image = stub.code;
        image.resize(page::END, 0);
        let mut put = |at: usize, v: u64| image[at..at + 8].copy_from_slice(&v.to_ne_bytes());
        // fd -1, events 0, revents 0.
        put(page::PFD, u32::MAX as u64);
        put(page::PAGE, page);
        put(page::LEN, len);
        put(page::FRAME, frame);
        put(page::MUNMAP, munmap);
        put(page::SIGRETURN, sigreturn);
        self.write_code(page, &image).context("cannot write the parking stub")?;
        let at = |off: usize| page + off as u64;
        self.park = Some(Park {
            page,
            slot: at(page::SLOT),
            loop_start: at(stub.loop_start),
            loop_end: at(stub.loop_end),
            exit: at(stub.exit),
            syscall: at(stub.syscall),
        });
        self.make_pipe().context("cannot create the pipe the parked thread waits on")?;
        // A child the program forks gets no copy of the page.
        self.system_call(libc::SYS_madvise, &[page, len, libc::MADV_DONTFORK as u64]).context("madvise")?;
        // The stub takes the thread back by itself from here: SIGSETXID is
        // let in.
        if !set_sigmask(self.tid, mask | BLOCKED) {
            bail!("cannot let SIGSETXID in: {}", std::io::Error::last_os_error());
        }
        // Nothing has changed errno so far: the stub makes its system calls
        // itself.
        let at = self.run_call(errno_location, &[]).context("cannot find the thread's errno")?;
        let [value, _] = self.read_words(at).context("cannot read the thread's errno")?;
        self.errno = Some((at, value as u32));
        Ok(())
    }

    /// Makes the pipe the stub waits on: `pipe2` in the program, its read
    /// end given to the stub, its write end taken into memlive
    /// (`pidfd_getfd`) and closed in the program. Close-on-exec, so that a
    /// program the target executes does not inherit it.
    fn make_pipe(&mut self) -> Result<()> {
        let park = self.park.ok_or_else(|| anyhow!("the thread was not prepared for calls"))?;
        let fds = park.page + page::FDS as u64;
        self.system_call(libc::SYS_pipe2, &[fds, libc::O_CLOEXEC as u64]).context("pipe2")?;
        let [both, _] = self.read_words(fds).ok_or_else(|| anyhow!("could not read the pipe's descriptors"))?;
        let (read_end, write_end) = (both as u32 as i32, (both >> 32) as u32 as i32);
        // The stub's descriptor first: it closes it on its way out, made
        // or not.
        self.write(park.page + page::PFD as u64, &(read_end as u32 as u64).to_ne_bytes())?;
        let copy = copy_fd(self.pid, self.tid, write_end);
        self.system_call(libc::SYS_close, &[write_end as u64]).context("cannot close the pipe's write end")?;
        self.hangup = Some(copy?);
        Ok(())
    }

    /// Makes system call `nr` with `args` in the thread, through the stub's
    /// own instruction (see [`Park::syscall`]): what it returned, or the
    /// error the kernel gave.
    fn system_call(&mut self, nr: i64, args: &[u64]) -> Result<u64> {
        let park = self.park.ok_or_else(|| anyhow!("the thread was not prepared for calls"))?;
        let mut all = vec![Arg::Int(nr as u64)];
        all.extend(args.iter().map(|&a| Arg::Int(a)));
        let r = self.run_call(park.syscall, &all)? as i64;
        if (-4095..0).contains(&r) {
            bail!("{}", std::io::Error::from_raw_os_error(-r as i32));
        }
        Ok(r as u64)
    }

    /// The start addresses of the program's readable, writable and
    /// executable anonymous mappings: the parking page is one, told from
    /// those there before it by the difference. The maps are read as bytes,
    /// as in [`Thread::has_stack_room`].
    fn rwx_pages(&self) -> BTreeSet<u64> {
        let maps = mapped::read(self.pid).unwrap_or_default();
        // Anonymous: no pathname after the inode.
        maps.iter().filter(|m| &m.perms == b"rwxp" && m.path.is_empty()).map(|m| m.start).collect()
    }

    /// Waits for one new readable, writable and executable page to appear
    /// since `before` (the bootstrap `mmap` returning), at most `limit`;
    /// the single new page, or an error if none or several appear.
    fn await_new_page(&self, before: &BTreeSet<u64>, limit: Duration) -> Result<u64> {
        let start = Instant::now();
        loop {
            let now: Vec<u64> = self.rwx_pages().difference(before).copied().collect();
            match now.as_slice() {
                [page] => return Ok(*page),
                [] if start.elapsed() < limit => std::thread::sleep(Duration::from_millis(1)),
                [] => bail!("the program's mapping of the parking page did not appear"),
                _ => bail!("several new executable mappings appeared; cannot tell the parking page"),
            }
        }
    }

    pub fn tid(&self) -> u32 {
        self.tid
    }

    /// Waits until the thread is in the stop `PTRACE_INTERRUPT` asked for,
    /// delivering a signal that comes meanwhile. Fails with [`JobStopped`]
    /// if the program is stopped by job control: the thread is left in that
    /// stop, which letting it go keeps (see the module documentation).
    fn wait_stop(&mut self, limit: Duration) -> Result<()> {
        let start = std::time::Instant::now();
        loop {
            match self.wait(limit.saturating_sub(start.elapsed()))? {
                // No stop at a system call was asked for.
                Stop::Interrupt | Stop::SystemCall => return Ok(()),
                Stop::Job => return Err(JobStopped.into()),
                // A signal on its way to the thread: delivered, as it would
                // have been without memlive; the thread goes on to the
                // stop. The kernel stops a traced thread also for a signal that
                // the program ignores, and that ends no call without memlive.
                Stop::Signal(signal) => {
                    regs::own(self.tid);
                    // SAFETY: the thread is in a ptrace stop.
                    unsafe { libc::ptrace(libc::PTRACE_CONT, self.tid as libc::pid_t, 0, signal as libc::c_long) };
                }
            }
        }
    }

    /// The next stop of the thread, within `limit`, and what it stopped
    /// for. Only stops are collected (`waitid` with `WSTOPPED`): an exit
    /// status, which belongs to whoever started the program, never is, as
    /// in `stop`.
    fn wait(&self, limit: Duration) -> Result<Stop> {
        /// A thread that runs stops within microseconds, and the program waits
        /// for it to go on. So memlive looks again without a pause at first.
        const NO_PAUSE: Duration = Duration::from_micros(200);
        let start = std::time::Instant::now();
        let tid = self.tid;
        loop {
            // SAFETY: plain data, filled by waitid.
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            // SAFETY: a valid out-parameter; stopped threads only.
            let r = unsafe {
                libc::waitid(libc::P_PID, tid as libc::id_t, &mut info, libc::WSTOPPED | libc::WNOHANG | libc::__WALL)
            };
            // SAFETY: si_pid is valid for the CLD_* codes waitid reports.
            if r == 0 && unsafe { info.si_pid() } != 0 {
                // SAFETY: plain data, filled by the request below.
                let mut si: libc::siginfo_t = unsafe { std::mem::zeroed() };
                // SAFETY: the thread is in a ptrace stop; a valid out-parameter.
                let got = unsafe {
                    libc::ptrace(libc::PTRACE_GETSIGINFO, tid as libc::pid_t, 0, &mut si as *mut libc::siginfo_t)
                };
                if got == 0 {
                    return Ok(Stop::of(&si));
                }
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::ESRCH) {
                    bail!("thread {tid} ended");
                }
                // The kernel gives the information for every stop of a
                // thread attached with `PTRACE_SEIZE`. Without it, the stop
                // is taken for a job-control one: the thread is then never
                // set running out of it.
                return Ok(Stop::Job);
            }
            if r != 0 {
                bail!("waiting for thread {tid}: {}", std::io::Error::last_os_error());
            }
            if start.elapsed() < NO_PAUSE {
                std::thread::yield_now();
                continue;
            }
            if !std::path::Path::new(&format!("/proc/{}/task/{tid}", self.pid)).exists() {
                bail!("thread {tid} ended");
            }
            if start.elapsed() >= limit {
                bail!("thread {tid} did not stop");
            }
            std::thread::sleep(Duration::from_micros(100));
        }
    }

    /// Whether the thread is blocked in a system call of [`WAITS`], and none of
    /// its frames is in the code ranges `avoid` (start, end) nor returns into a
    /// signal handler's return (`rt_sigreturn`). A thread in malloc's internal
    /// functions, which malloc and free reach by a jump that leaves no return
    /// address into them, holds an arena's lock that `dlopen` would wait for;
    /// they make no system call of [`WAITS`] but the wait for such a lock,
    /// inside `__lll_lock_wait_private`, which the caller avoids. A signal
    /// handler's frame hides the code it interrupted, malloc's included.
    ///
    /// The frames are walked by the call frame information that `rule`
    /// gives for each address (the instruction pointer's, then the call
    /// before each return address), so code built without frame pointers
    /// is walked as well, up to the outermost frame; a thread whose stack
    /// cannot be walked there (code without call frame information, a frame
    /// outside the stack) is refused, which costs a thread, never a hang.
    pub fn at_safe_point(&self, avoid: &[(u64, u64)], mut rule: impl FnMut(u64) -> FrameRule) -> bool {
        if !self.syscall().is_some_and(|nr| WAITS.contains(&nr)) {
            return false;
        }
        let inside = |a: u64| avoid.iter().any(|&(s, e)| (s..e).contains(&a));
        let r = &self.saved;
        let Some((_, end)) = self.stack() else { return false };
        let (mut sp, mut fp) = (regs::sp(r), regs::fp(r));
        // The address a frame is at: the instruction pointer for the first,
        // then the call before each return address.
        let mut at = regs::pc(r);
        for depth in 0..MAX_FRAMES {
            if inside(at) {
                return false;
            }
            let read = |a: Option<u64>| a.and_then(|a| self.read_words(a)).map(|[w, _]| w);
            // The return address, the frame's canonical address (the stack
            // pointer at the call), and whether the return address is in a
            // register rather than on the stack.
            let (ret, cfa, in_register) = match rule(at) {
                FrameRule::Outermost => return true,
                FrameRule::Unknown => return false,
                FrameRule::Frameless { cfa, ra, fp: saved } => {
                    let Some(cfa) = sp.checked_add_signed(cfa) else { return false };
                    if let Some(o) = saved {
                        let Some(v) = read(cfa.checked_add_signed(o)) else { return false };
                        fp = v;
                    }
                    let Some(ret) = read(cfa.checked_add_signed(ra)) else { return false };
                    (ret, cfa, false)
                }
                // Only the first frame's link register is known.
                FrameRule::LinkRegister { cfa, fp: saved } => {
                    let (Some(lr), Some(cfa), 0) = (regs::lr(r), sp.checked_add_signed(cfa), depth) else {
                        return false;
                    };
                    if let Some(o) = saved {
                        let Some(v) = read(cfa.checked_add_signed(o)) else { return false };
                        fp = v;
                    }
                    (lr, cfa, true)
                }
                FrameRule::Framed { cfa } => {
                    if fp < sp || fp & 7 != 0 {
                        return false;
                    }
                    let (Some([next, ret]), Some(cfa)) = (self.read_words(fp), fp.checked_add_signed(cfa)) else {
                        return false;
                    };
                    fp = next;
                    (ret, cfa, false)
                }
            };
            // Each frame lies above the one it called, within the stack. A
            // function that keeps its return address in the link register
            // and has not moved the stack pointer, as aarch64's wrappers of
            // system calls do, has its frame where the stack pointer is.
            if cfa < sp || (cfa == sp && !in_register) || cfa > end {
                return false;
            }
            let ret = mlv_ebpf_common::arch::native::strip_signature(ret);
            // A zero return address ends the stack, as a thread's start
            // leaves it.
            if ret == 0 {
                return true;
            }
            if self.is_signal_return(ret) {
                return false;
            }
            (sp, at) = (cfa, ret - 1);
        }
        false
    }

    /// Whether the code at `ret` is a signal handler's return: the
    /// `rt_sigreturn` trampoline the handler was called to return into, the
    /// C library's on x86-64 (`__restore_rt`), the vDSO's on aarch64.
    fn is_signal_return(&self, ret: u64) -> bool {
        self.read_words(ret).is_some_and(|w| {
            let bytes: Vec<u8> = w.iter().flat_map(|x| x.to_ne_bytes()).collect();
            bytes.starts_with(SIGNAL_RETURN)
        })
    }

    /// The system call the thread was stopped in or had just made, if any.
    /// On x86-64 `orig_rax`, which the kernel keeps from a system call's
    /// entry to its return and sets to -1 for a stop from user code. On
    /// aarch64 the number is in x8, the instruction at the program counter
    /// the `svc` (rewound to it to restart the call) or the one before it.
    fn syscall(&self) -> Option<i64> {
        #[cfg(target_arch = "x86_64")]
        {
            let nr = self.saved.orig_rax as i64;
            (nr >= 0).then_some(nr)
        }
        #[cfg(target_arch = "aarch64")]
        {
            let pc = regs::pc(&self.saved);
            let [word, _] = self.read_words(pc.checked_sub(4)?)?;
            let (before, at) = (word as u32, (word >> 32) as u32);
            (before == regs::SVC || at == regs::SVC).then_some(self.saved.x[8] as i64)
        }
    }

    /// Whether the kernel remembers the wait that the thread, stopped with
    /// registers `r`, was in (see the module documentation).
    fn wait_remembered(&self, r: &regs::Regs) -> bool {
        #[cfg(target_arch = "x86_64")]
        let rewound = true;
        // The kernel has rewound the thread to the call's instruction.
        #[cfg(target_arch = "aarch64")]
        let rewound = self.read_words(regs::pc(r)).is_some_and(|[w, _]| w as u32 == regs::SVC);
        rewound && regs::remembered(r)
    }

    fn read_words(&self, at: u64) -> Option<[u64; 2]> {
        let mut out = [0u64; 2];
        let local = libc::iovec { iov_base: out.as_mut_ptr().cast(), iov_len: 16 };
        let remote = libc::iovec { iov_base: at as *mut libc::c_void, iov_len: 16 };
        // SAFETY: reads 16 bytes of the other process into `out`.
        let n = unsafe { libc::process_vm_readv(self.tid as libc::pid_t, &local, 1, &remote, 1, 0) };
        crate::rest::touched();
        (n == 16).then_some(out)
    }

    /// Reads a string of at most `max` bytes at `at` in the process.
    pub fn read_string(&self, at: u64, max: usize) -> String {
        let mut out = vec![0u8; max];
        let local = libc::iovec { iov_base: out.as_mut_ptr().cast(), iov_len: max };
        let remote = libc::iovec { iov_base: at as *mut libc::c_void, iov_len: max };
        // SAFETY: reads up to `max` bytes of the other process into `out`.
        let n = unsafe { libc::process_vm_readv(self.tid as libc::pid_t, &local, 1, &remote, 1, 0) };
        crate::rest::touched();
        out.truncate(n.max(0) as usize);
        let end = out.iter().position(|&b| b == 0).unwrap_or(out.len());
        String::from_utf8_lossy(&out[..end]).into_owned()
    }

    fn write(&self, at: u64, data: &[u8]) -> Result<()> {
        let local = libc::iovec { iov_base: data.as_ptr() as *mut libc::c_void, iov_len: data.len() };
        let remote = libc::iovec { iov_base: at as *mut libc::c_void, iov_len: data.len() };
        // SAFETY: writes `data` into the other process, below its stack.
        let n = unsafe { libc::process_vm_writev(self.tid as libc::pid_t, &local, 1, &remote, 1, 0) };
        crate::rest::touched();
        if n != data.len() as isize {
            bail!("cannot write into process {}: {}", self.pid, std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// Writes code into the process a word at a time through
    /// `PTRACE_POKEDATA`, not `process_vm_writev`: the kernel's ptrace
    /// write brings the processor's instruction cache in step with the
    /// code written into an executable page (`copy_to_user_page`, which a
    /// 64-bit ARM processor needs), and `process_vm_writev` does not.
    /// `code` is a whole number of words.
    fn write_code(&self, at: u64, code: &[u8]) -> Result<()> {
        for (i, chunk) in code.chunks(8).enumerate() {
            let mut word = [0u8; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            let (addr, word) = (at + 8 * i as u64, u64::from_ne_bytes(word));
            // SAFETY: the thread is in a ptrace stop; writes one word of
            // the parking page.
            let r = unsafe {
                libc::ptrace(
                    libc::PTRACE_POKEDATA,
                    self.tid as libc::pid_t,
                    addr as *mut libc::c_void,
                    word as *mut libc::c_void,
                )
            };
            crate::rest::touched();
            if r != 0 {
                bail!("cannot write into process {}: {}", self.pid, std::io::Error::last_os_error());
            }
        }
        Ok(())
    }

    /// Calls the function at `func` with up to six arguments in the
    /// thread, and returns what it returned. The call returns into the
    /// parking stub (see the module documentation), where memlive reads the
    /// result; the thread stays parked there until the next call, or until
    /// it is let go. [`Thread::prepare`] must have run.
    pub fn call(&mut self, func: u64, args: &[Arg]) -> Result<u64> {
        let park = self.park.ok_or_else(|| anyhow!("the thread was not prepared for calls"))?;
        let result = self.run_call(func, args)?;
        self.calls += 1;
        // Test-only: hang with the thread parked in the stub, its registers
        // hijacked, so that a test can kill memlive at that moment and see
        // that the program gets its thread back; or kill the program, which
        // ends the hang, and see that its parent can reap it while memlive
        // goes on.
        if self.pause_test && self.calls == 1 {
            eprintln!("mlv-inject: a call is parked in the stub at {:#x} in thread {}", park.page, self.tid);
            while !ended(self.pid, self.tid) {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        Ok(result)
    }

    /// Runs one call into the stub (see [`Thread::call`]).
    fn run_call(&mut self, func: u64, args: &[Arg]) -> Result<u64> {
        let park = self.park.ok_or_else(|| anyhow!("the thread was not prepared for calls"))?;
        self.launch(func, args, park.page)?;
        self.run_until_parked(&park).inspect_err(|_| {
            // The thread is left stopped but hijacked (its state is in
            // doubt). After a fault `Drop` gives it its own registers back;
            // after a timeout it lets it go inside the call (see the module
            // documentation).
            self.healthy = false;
        })
    }

    /// Sets the thread's registers for a call of `func` with `args` and the
    /// return address `ret`, and lets it run. Does not wait.
    ///
    /// Refused once a call has not returned in time: the thread is inside
    /// it, which it must be left to finish (see the module documentation),
    /// and a new call would take it out of it, its frames abandoned with
    /// what they hold: closing the agent's memory files through the thread
    /// after its `dlopen` had not returned in time would leave the dynamic
    /// loader's lock held for ever, and every later `dlopen` of the
    /// program's waiting for it. Refused
    /// too after a call that did not return as it should (a fault), the
    /// thread's state being in doubt.
    fn launch(&mut self, func: u64, args: &[Arg], ret: u64) -> Result<()> {
        self.set_call(func, args, ret)?;
        // SAFETY: the thread is stopped under our ptrace.
        unsafe { libc::ptrace(libc::PTRACE_CONT, self.tid as libc::pid_t, 0, 0) };
        self.running = true;
        Ok(())
    }

    /// Sets the thread's registers as [`Thread::launch`] does, the thread left
    /// stopped.
    fn set_call(&mut self, func: u64, args: &[Arg], ret: u64) -> Result<()> {
        if self.stranded {
            bail!(
                "thread {} is still inside a call that did not return in time: no other call is made through it",
                self.tid
            );
        }
        if !self.healthy {
            bail!("a call through thread {} did not return as it should: no other call is made through it", self.tid);
        }
        if args.len() > 6 {
            bail!("at most six arguments");
        }
        let mut r = self.saved;
        // Bytes go below the room kept for the signal frame, the call's
        // stack below them, aligned to 16 bytes at the call, with `ret` as
        // the return address.
        let mut sp = (regs::sp(&self.saved) - FRAME_ROOM) & !15;
        let mut values = [0u64; 6];
        for (v, a) in values.iter_mut().zip(args) {
            *v = match a {
                Arg::Int(n) => *n,
                Arg::Bytes(b) => {
                    sp = (sp - b.len() as u64) & !15;
                    self.write(sp, b)?;
                    sp
                }
            };
        }
        if regs::PUSHES_RETURN {
            sp -= 8;
            self.write(sp, &ret.to_ne_bytes())?;
        }
        regs::set_call(&mut r, func, values, sp, ret);
        // Before the request: one the kernel refuses may have set some of
        // the registers already.
        self.borrowed = true;
        if !regs::set(self.tid, &r) {
            bail!("cannot set the registers of thread {}", self.tid);
        }
        Ok(())
    }

    /// Runs the thread until it returns into the parking stub (a program
    /// counter in its wait, `loop_start..loop_end`), reading the result
    /// from `slot`; or at most ten seconds ([`CALL_DEADLINE_MS`]). On a
    /// timeout the thread is left stopped inside the call, for `Drop` to let
    /// go there.
    fn run_until_parked(&mut self, park: &Park) -> Result<u64> {
        let tid = self.tid as libc::pid_t;
        let limit = Duration::from_millis(CALL_DEADLINE_MS.load(std::sync::atomic::Ordering::Relaxed));
        let deadline = Instant::now() + limit;
        loop {
            // A little time to make progress, then a look.
            std::thread::sleep(Duration::from_micros(200));
            self.interrupt()?;
            let now = regs::get(self.tid).context("cannot read the registers during the call")?;
            let pc = regs::pc(&now);
            if (park.loop_start..park.loop_end).contains(&pc) {
                let [result, _] =
                    self.read_words(park.slot).ok_or_else(|| anyhow!("could not read the call's result"))?;
                return Ok(result);
            }
            // The call waits with a time limit: the kernel remembers this wait
            // now, and has forgotten the thread's own.
            if self.wait_remembered(&now) {
                self.remembered = false;
            }
            if Instant::now() >= deadline {
                self.stranded = true;
                bail!(
                    "a call into the program did not return within {} s. Thread {} is still finishing it, and the \
                     program may hang until then",
                    limit.as_secs_f64(),
                    self.tid
                );
            }
            // SAFETY: the thread is stopped under our ptrace.
            unsafe { libc::ptrace(libc::PTRACE_CONT, tid, 0, 0) };
            self.running = true;
        }
    }

    /// Stops the running thread (`PTRACE_INTERRUPT`) and waits for the
    /// group-stop it asks for. A fault in the hijacked thread, never
    /// expected, ends it with an error, its signal dropped: it is the
    /// call's, not the program's. Another signal the thread takes on the
    /// way is delivered at once, as it would have been without memlive: the C
    /// library's SIGSETXID, or a fault's signal sent by another process
    /// (whose handler then runs on the hijacked registers, and returns to
    /// them).
    fn interrupt(&mut self) -> Result<()> {
        // SAFETY: the thread is under our ptrace.
        unsafe { libc::ptrace(libc::PTRACE_INTERRUPT, self.tid as libc::pid_t, 0, 0) };
        self.interrupted()
    }

    /// Waits for the stop that was asked for (see [`Thread::interrupt`]).
    fn interrupted(&mut self) -> Result<()> {
        loop {
            let sig = match self.wait(Duration::from_secs(10))? {
                // A job-control stop holds the thread as well: the
                // interrupt merges into it (see the module documentation). No
                // stop at a system call was asked for.
                Stop::Interrupt | Stop::Job | Stop::SystemCall => {
                    self.running = false;
                    return Ok(());
                }
                Stop::Signal(sig) => sig,
            };
            if sig != 0 && is_fault(self.tid, sig) {
                self.running = false;
                let pc = regs::get(self.tid).map(|r| regs::pc(&r)).unwrap_or(0);
                bail!(
                    "a call into the program failed with signal {sig} at {pc:#x}. The program may hang if it held a \
                     lock there"
                );
            }
            // SAFETY: the thread is in a ptrace stop.
            unsafe { libc::ptrace(libc::PTRACE_CONT, self.tid as libc::pid_t, 0, sig as libc::c_long) };
        }
    }

    /// Gives the thread its own state back through ptrace, as far as it was
    /// changed. The registers are those that it stopped with, for a kernel that
    /// is about to go on with the system call the thread was in (see the module
    /// documentation).
    ///
    /// The mask comes before the registers: with its registers back and its
    /// signals blocked, a thread that memlive's death leaves alone would never
    /// let them in again. `at_frame` says that the thread is about to take the
    /// frame. If the kernel does not take the vector registers, the frame puts
    /// all of the state back.
    fn restore(&self, at_frame: bool) {
        if self.masked {
            set_sigmask(self.tid, self.mask);
        }
        let taken = self.vectors.as_ref().is_none_or(|v| vectors::set(self.tid, v));
        if at_frame && !taken {
            return;
        }
        // Only once a call has set them: until then they are the thread's own,
        // and `saved` may not hold them yet.
        if self.borrowed {
            regs::set(self.tid, &regs::going_on(&self.saved, self.remembered));
        }
        if let Some(end) = &self.end {
            end.give(self.tid);
        }
    }

    /// Sends the thread out of the stub: it closes the pipe's read end and
    /// unmaps the page. Holds it where it can get its own state back, before it
    /// takes the frame (see the module documentation). False if the thread is
    /// not there within two seconds, or faults.
    fn leave_by_stub(&mut self, park: &Park) -> bool {
        let tid = self.tid as libc::pid_t;
        // SAFETY: the thread is stopped under our ptrace.
        let told = unsafe { libc::ptrace(libc::PTRACE_SETOPTIONS, tid, 0, libc::PTRACE_O_TRACESYSGOOD) } == 0;
        if !told || self.set_call(park.exit, &[], park.exit).is_err() {
            return false;
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        // From one stop at a system call to the next, up to the end of the
        // page's `munmap`.
        let (mut unmaps, mut signal) = (false, 0);
        loop {
            // SAFETY: the thread is in a ptrace stop.
            unsafe { libc::ptrace(libc::PTRACE_SYSCALL, tid, 0, signal as libc::c_long) };
            self.running = true;
            signal = 0;
            let Ok(stop) = self.wait(deadline.saturating_duration_since(Instant::now())) else { return false };
            self.running = false;
            match stop {
                Stop::SystemCall if unmaps => break,
                Stop::SystemCall => {
                    let entered = regs::get(self.tid).map(|now| regs::entered(&now));
                    unmaps = entered == Some((libc::SYS_munmap, park.page));
                }
                Stop::Signal(sig) if is_fault(self.tid, sig) => return false,
                Stop::Signal(sig) => signal = sig,
                Stop::Interrupt | Stop::Job => {}
            }
        }
        // The kernel makes a call again where it looks for signals, on the way
        // back to the program. An interrupt asked for now stops the thread
        // there.
        // SAFETY: the thread is in a ptrace stop.
        unsafe {
            libc::ptrace(libc::PTRACE_INTERRUPT, tid, 0, 0);
            libc::ptrace(libc::PTRACE_CONT, tid, 0, 0);
        }
        self.running = true;
        self.interrupted().is_ok()
    }
}

/// The registers, as each machine has them.
#[cfg(target_arch = "x86_64")]
mod regs {
    pub type Regs = libc::user_regs_struct;

    /// Whether a call's return address goes on the stack.
    pub const PUSHES_RETURN: bool = true;

    pub fn zero() -> Regs {
        // SAFETY: plain integers, for which zero is valid.
        unsafe { std::mem::zeroed() }
    }

    pub fn get(tid: u32) -> Option<Regs> {
        // SAFETY: plain data, filled by the request below.
        let mut r: Regs = unsafe { std::mem::zeroed() };
        // SAFETY: the thread is stopped under our ptrace; a valid out-parameter.
        let ok = unsafe { libc::ptrace(libc::PTRACE_GETREGS, tid as libc::pid_t, 0, &mut r as *mut Regs) } == 0;
        ok.then_some(r)
    }

    /// The registers of a thread stopped in the program's own code. A system
    /// call that the stop ended is made again once the thread goes on.
    pub fn own(tid: u32) -> Option<Regs> {
        let mut r = get(tid)?;
        crate::interrupted::make_again(tid, &mut r);
        Some(r)
    }

    pub fn set(tid: u32, r: &Regs) -> bool {
        // SAFETY: the thread is stopped under our ptrace; a full set of
        // registers.
        unsafe { libc::ptrace(libc::PTRACE_SETREGS, tid as libc::pid_t, 0, r as *const Regs) == 0 }
    }

    pub fn pc(r: &Regs) -> u64 {
        r.rip
    }

    pub fn sp(r: &Regs) -> u64 {
        r.rsp
    }

    pub fn fp(r: &Regs) -> u64 {
        r.rbp
    }

    pub fn lr(_: &Regs) -> Option<u64> {
        None
    }

    /// `r` set for a call of `func` with `args`, the stack at `sp`, which holds
    /// the return address (`_ret`, pushed by the caller); not in a system call
    /// any more, and with the direction flag clear, as the calling convention
    /// has a function entered: a thread stopped in a system call its own code
    /// made between `std` and `cld` would otherwise run the calls' string
    /// instructions backwards. The frame puts the thread's own flag back.
    pub fn set_call(r: &mut Regs, func: u64, args: [u64; 6], sp: u64, _ret: u64) {
        (r.rdi, r.rsi, r.rdx, r.rcx, r.r8, r.r9) = (args[0], args[1], args[2], args[3], args[4], args[5]);
        (r.rsp, r.rip, r.rax, r.orig_rax) = (sp, func, 0, u64::MAX);
        r.eflags &= !DIRECTION_FLAG;
    }

    /// The direction flag's bit in `eflags`.
    pub const DIRECTION_FLAG: u64 = 1 << 10;

    /// The parking stub (see the module documentation), position
    /// independent, its data at the offsets of [`super::page`]: it saves the
    /// call's result (in `rax`) to the slot, then waits in `ppoll` on its
    /// descriptor until the kernel returns an event (a hang-up, or the
    /// descriptor closed); then, on its way out, closes the descriptor and
    /// unmaps its page with libc's `munmap`, the stack pointer at the
    /// signal frame, whose first word `munmap` returns into: the code of
    /// `rt_sigreturn`. Then its own
    /// system call: the number in `rdi`, the arguments in the next five
    /// registers of a call, returning as a call does.
    pub fn stub() -> super::Stub {
        use super::page::*;
        let mut c: Vec<u8> = Vec::new();
        // An instruction addressing `target` relative to the next one:
        // `head`, a 32-bit displacement, then `tail`.
        let rip = |c: &mut Vec<u8>, head: &[u8], target: usize, tail: &[u8]| {
            c.extend_from_slice(head);
            let at = c.len();
            c.extend_from_slice(&[0; 4]);
            c.extend_from_slice(tail);
            let disp = target as i64 - c.len() as i64;
            c[at..at + 4].copy_from_slice(&(disp as i32).to_le_bytes());
        };
        rip(&mut c, &[0x48, 0x89, 0x05], SLOT, &[]); // mov [rip + SLOT], rax
        let loop_start = c.len();
        rip(&mut c, &[0x48, 0x8d, 0x3d], PFD, &[]); // lea rdi, [rip + PFD]
        c.extend_from_slice(&[0xbe, 1, 0, 0, 0]); // mov esi, 1          (one descriptor)
        c.extend_from_slice(&[0x31, 0xd2]); // xor edx, edx                (no timeout)
        c.extend_from_slice(&[0x45, 0x31, 0xd2]); // xor r10d, r10d        (no mask)
        c.extend_from_slice(&[0x41, 0xb8, 8, 0, 0, 0]); // mov r8d, 8      (the mask's size)
        c.extend_from_slice(&[0xb8, 0x0f, 0x01, 0, 0]); // mov eax, 271    (SYS_ppoll)
        c.extend_from_slice(&[0x0f, 0x05]); // syscall
        rip(&mut c, &[0x66, 0x83, 0x3d], PFD + 6, &[0]); // cmp word [rip + PFD + 6], 0 (revents)
        let back = loop_start as i64 - (c.len() as i64 + 2);
        c.extend_from_slice(&[0x74, back as i8 as u8]); // je loop
        let loop_end = c.len();
        let exit = c.len();
        rip(&mut c, &[0x8b, 0x3d], PFD, &[]); // mov edi, [rip + PFD]     (the descriptor)
        c.extend_from_slice(&[0xb8, 3, 0, 0, 0]); // mov eax, 3           (SYS_close)
        c.extend_from_slice(&[0x0f, 0x05]); // syscall
        rip(&mut c, &[0x48, 0x8b, 0x3d], PAGE, &[]); // mov rdi, [rip + PAGE]
        rip(&mut c, &[0x48, 0x8b, 0x35], LEN, &[]); // mov rsi, [rip + LEN]
        rip(&mut c, &[0x48, 0x8b, 0x25], FRAME, &[]); // mov rsp, [rip + FRAME]
        rip(&mut c, &[0xff, 0x25], MUNMAP, &[]); // jmp [rip + MUNMAP]
        let syscall = c.len();
        c.extend_from_slice(&[
            0x48, 0x89, 0xf8, // mov rax, rdi
            0x48, 0x89, 0xf7, // mov rdi, rsi
            0x48, 0x89, 0xd6, // mov rsi, rdx
            0x48, 0x89, 0xca, // mov rdx, rcx
            0x4d, 0x89, 0xc2, // mov r10, r8
            0x4d, 0x89, 0xc8, // mov r8, r9
            0x0f, 0x05, // syscall
            0xc3, // ret
        ]);
        assert!(c.len() <= SLOT);
        c.resize(SLOT, 0xcc);
        super::Stub { code: c, loop_start, loop_end, exit, syscall }
    }

    /// The system call that a thread enters, and its first argument.
    pub fn entered(r: &Regs) -> (i64, u64) {
        (r.orig_rax as i64, r.rdi)
    }

    /// Whether the kernel remembers the wait that a thread stopped in, by the
    /// result it left there: `ERESTART_RESTARTBLOCK`.
    pub fn remembered(r: &Regs) -> bool {
        r.orig_rax as i64 >= 0 && r.rax as i64 == -516
    }

    /// The registers with which a thread that stopped with `saved` goes on from
    /// a stop in which the kernel looks for signals: its own, by which the kernel
    /// then makes the system call again, ends it with `EINTR` for a handler that
    /// does not restart calls, or goes on with the wait that it remembers. One
    /// that it has forgotten (`remembered` is false) is made again from its start.
    pub fn going_on(saved: &Regs, remembered: bool) -> Regs {
        if self::remembered(saved) && !remembered { resume(saved) } else { *saved }
    }

    /// The registers the thread resumes with from the frame: its own, but
    /// a system call that the stop interrupted, and that the kernel would
    /// make again, rewound to its instruction with its number back in
    /// `rax`, as the kernel does it (`rt_sigreturn` makes nothing again).
    /// One the kernel would go on with through `restart_syscall` is made
    /// again from its start.
    pub fn resume(saved: &Regs) -> Regs {
        // ERESTARTSYS, ERESTARTNOINTR, ERESTARTNOHAND, ERESTART_RESTARTBLOCK.
        const RESTARTS: [i64; 4] = [-512, -513, -514, -516];
        let mut r = *saved;
        if (r.orig_rax as i64) >= 0 && RESTARTS.contains(&(r.rax as i64)) {
            (r.rax, r.rip) = (r.orig_rax, r.rip - 2);
        }
        r
    }

    /// The signal frame's bytes before its floating-point state: the
    /// kernel's `struct rt_sigframe` (the return address, the `ucontext`,
    /// the `siginfo`), 440 bytes, the state 64-byte aligned after it.
    const HEAD: usize = 448;

    /// The length of the frame for vector state `v`.
    pub fn frame_len(v: &super::Vectors) -> usize {
        HEAD + v.bytes.len() + 4
    }

    /// The signal frame at `at` (64-byte aligned) from which `rt_sigreturn`
    /// puts back registers `r`, signal mask `mask` and floating-point state
    /// `v`: the kernel's `struct rt_sigframe`, its first word the return
    /// address `sigreturn`. Its alternate signal stack is left zero, which
    /// the kernel refuses (the size is too small), so the thread's own is
    /// kept.
    pub fn frame(r: &Regs, mask: u64, v: &super::Vectors, at: u64, sigreturn: u64) -> Vec<u8> {
        let mut f = vec![0u8; HEAD];
        let mut put = |off: usize, value: u64| f[off..off + 8].copy_from_slice(&value.to_ne_bytes());
        put(0, sigreturn);
        // uc_flags: the segment register ss is in the frame and put back as
        // it is (UC_SIGCONTEXT_SS, UC_STRICT_RESTORE_SS).
        put(8, 0x2 | 0x4);
        // The `sigcontext` after uc_link and uc_stack.
        let sc = 48;
        let general = [
            r.r8, r.r9, r.r10, r.r11, r.r12, r.r13, r.r14, r.r15, r.rdi, r.rsi, r.rbp, r.rbx, r.rdx, r.rax, r.rcx,
            r.rsp, r.rip, r.eflags,
        ];
        for (i, value) in general.into_iter().enumerate() {
            put(sc + 8 * i, value);
        }
        put(sc + 144, (r.cs & 0xffff) | (r.gs & 0xffff) << 16 | (r.fs & 0xffff) << 32 | (r.ss & 0xffff) << 48);
        put(sc + 184, at + HEAD as u64);
        // uc_sigmask, after the sigcontext's 256 bytes.
        put(sc + 256, mask);
        f.extend_from_slice(&state(v));
        f
    }

    /// The floating-point state as a signal frame holds it. The whole
    /// extended state (`NT_X86_XSTATE`, laid out as the processor's XSAVE
    /// writes it) is cut after the last component in use (those the XSAVE
    /// header's first word names, placed as CPUID leaf 13 says), so that
    /// its size is within the thread's; the bytes the kernel reads it by
    /// are written (`struct _fpx_sw_bytes` at 464: a magic number, the size
    /// with the closing magic number, the features to put back, all the
    /// processor has enabled (XCR0), and the size), and the closing magic
    /// number after it. A legacy image (x87 and SSE alone, on a processor
    /// without XSAVE) goes as it is.
    fn state(v: &super::Vectors) -> Vec<u8> {
        let mut s = v.bytes.clone();
        if v.note != super::vectors::NT_X86_XSTATE || s.len() < 576 {
            return s;
        }
        let word = |s: &[u8], at: usize| u64::from_ne_bytes(s[at..at + 8].try_into().unwrap());
        let used = word(&s, 512);
        let mut size = 576;
        for i in 2..63 {
            if used & 1 << i != 0 {
                let c = core::arch::x86_64::__cpuid_count(0xd, i);
                size = size.max((c.ebx + c.eax) as usize);
            }
        }
        s.truncate(size.min(s.len()));
        let size = s.len() as u32;
        let xcr0 = {
            let (lo, hi): (u32, u32);
            // SAFETY: reads XCR0, which the kernel enables wherever it hands
            // out the extended state.
            unsafe {
                core::arch::asm!("xgetbv", in("ecx") 0, out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags))
            };
            (hi as u64) << 32 | lo as u64
        };
        s[464..512].fill(0);
        s[464..468].copy_from_slice(&0x4650_5853u32.to_ne_bytes());
        s[468..472].copy_from_slice(&(size + 4).to_ne_bytes());
        s[472..480].copy_from_slice(&xcr0.to_ne_bytes());
        s[480..484].copy_from_slice(&size.to_ne_bytes());
        s.extend_from_slice(&0x4650_5845u32.to_ne_bytes());
        s
    }
}

/// The registers, as each machine has them: on aarch64 the kernel's
/// `user_pt_regs` (x0 to x30, sp, pc, pstate) through `PTRACE_GETREGSET`.
#[cfg(target_arch = "aarch64")]
mod regs {
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct Regs {
        pub x: [u64; 31],
        pub sp: u64,
        pub pc: u64,
        pub pstate: u64,
    }

    /// Whether a call's return address goes on the stack: in x30 here.
    pub const PUSHES_RETURN: bool = false;

    pub fn zero() -> Regs {
        Regs::default()
    }

    pub fn get(tid: u32) -> Option<Regs> {
        let mut r = Regs::default();
        let mut iov = libc::iovec { iov_base: (&mut r as *mut Regs).cast(), iov_len: size_of::<Regs>() };
        // SAFETY: the thread is stopped under our ptrace; the vector names
        // a buffer of its length.
        let ok = unsafe {
            libc::ptrace(libc::PTRACE_GETREGSET, tid as libc::pid_t, libc::NT_PRSTATUS, &mut iov as *mut libc::iovec)
        } == 0;
        ok.then_some(r)
    }

    /// The registers of a thread stopped in the program's own code.
    pub fn own(tid: u32) -> Option<Regs> {
        get(tid)
    }

    pub fn set(tid: u32, r: &Regs) -> bool {
        let mut iov = libc::iovec { iov_base: (r as *const Regs).cast_mut().cast(), iov_len: size_of::<Regs>() };
        // SAFETY: as above.
        unsafe {
            libc::ptrace(libc::PTRACE_SETREGSET, tid as libc::pid_t, libc::NT_PRSTATUS, &mut iov as *mut libc::iovec)
                == 0
        }
    }

    pub fn pc(r: &Regs) -> u64 {
        r.pc
    }

    pub fn sp(r: &Regs) -> u64 {
        r.sp
    }

    pub fn fp(r: &Regs) -> u64 {
        r.x[29]
    }

    pub fn lr(r: &Regs) -> Option<u64> {
        Some(r.x[30])
    }

    /// `r` set for a call of `func` with `args`, the stack at `sp`, and the
    /// return address `ret` in the link register.
    pub fn set_call(r: &mut Regs, func: u64, args: [u64; 6], sp: u64, ret: u64) {
        r.x[..6].copy_from_slice(&args);
        (r.x[30], r.sp, r.pc) = (ret, sp, func);
    }

    /// The parking stub (see the module documentation), position
    /// independent, its data at the offsets of [`super::page`]: as on
    /// x86-64, the result is in `x0`, `munmap` returns through the link
    /// register into the code of `rt_sigreturn`, and the stub's own system
    /// call takes the number in `x0` and the arguments in the next five.
    pub fn stub() -> super::Stub {
        use super::page::*;
        let mut w: Vec<u32> = Vec::new();
        let here = |w: &Vec<u32>| (w.len() * 4) as i64;
        // adr Xd, target; ldr Xt, target (a literal, 64 bits).
        let adr = |at: i64, target: usize, rd: u32| {
            let off = (target as i64 - at) as u32;
            0x1000_0000 | (off & 3) << 29 | ((off >> 2) & 0x7ffff) << 5 | rd
        };
        let ldr =
            |at: i64, target: usize, rt: u32| 0x5800_0000 | (((target as i64 - at) / 4) as u32 & 0x7ffff) << 5 | rt;
        let movz = |rd: u32, imm: u32| 0xd280_0000 | imm << 5 | rd;
        let mov = |rd: u32, rm: u32| 0xaa00_03e0 | rm << 16 | rd;
        w.push(adr(here(&w), SLOT, 16)); // adr x16, slot
        w.push(0xf900_0000 | 16 << 5); // str x0, [x16]
        let loop_start = w.len() * 4;
        w.push(adr(here(&w), PFD, 0)); // adr x0, pfd
        w.push(movz(1, 1)); // one descriptor
        w.push(movz(2, 0)); // no timeout
        w.push(movz(3, 0)); // no mask
        w.push(movz(4, 8)); // the mask's size
        w.push(movz(8, 73)); // SYS_ppoll
        w.push(0xd400_0001); // svc #0
        w.push(adr(here(&w), PFD, 16)); // adr x16, pfd
        w.push(0x7940_0000 | 3 << 10 | 16 << 5 | 17); // ldrh w17, [x16, #6] (revents)
        let back = ((loop_start as i64 - here(&w)) / 4) as u32 & 0x7ffff;
        w.push(0x3400_0000 | back << 5 | 17); // cbz w17, loop
        let loop_end = w.len() * 4;
        let exit = loop_end;
        w.push(adr(here(&w), PFD, 16)); // adr x16, pfd
        w.push(0xb940_0000 | 16 << 5); // ldr w0, [x16] (the descriptor)
        w.push(movz(8, 57)); // SYS_close
        w.push(0xd400_0001); // svc #0
        w.push(ldr(here(&w), PAGE, 0)); // ldr x0, page
        w.push(ldr(here(&w), LEN, 1)); // ldr x1, len
        w.push(ldr(here(&w), FRAME, 16)); // ldr x16, frame
        w.push(0x9100_021f); // mov sp, x16
        w.push(ldr(here(&w), SIGRETURN, 30)); // ldr x30, sigreturn
        w.push(ldr(here(&w), MUNMAP, 16)); // ldr x16, munmap
        w.push(0xd61f_0200); // br x16
        let syscall = w.len() * 4;
        for (rd, rm) in [(8, 0), (0, 1), (1, 2), (2, 3), (3, 4), (4, 5)] {
            w.push(mov(rd, rm));
        }
        w.push(0xd400_0001); // svc #0
        w.push(0xd65f_03c0); // ret
        let mut c: Vec<u8> = w.iter().flat_map(|x| x.to_le_bytes()).collect();
        assert!(c.len() <= SLOT);
        c.resize(SLOT, 0);
        super::Stub { code: c, loop_start, loop_end, exit, syscall }
    }

    /// The instruction of a system call: `svc #0`.
    pub const SVC: u32 = 0xd400_0001;

    /// The system call that a thread enters, and its first argument.
    pub fn entered(r: &Regs) -> (i64, u64) {
        (r.x[8] as i64, r.x[0])
    }

    /// Whether the kernel remembers the wait that a thread stopped in, rewound
    /// to its instruction. The call's result is lost here, so its number and its
    /// arguments tell: a wait until a point in time, or without a limit, is made
    /// again.
    pub fn remembered(r: &Regs) -> bool {
        let futex = r.x[1] as i32 & !(libc::FUTEX_PRIVATE_FLAG | libc::FUTEX_CLOCK_REALTIME);
        match r.x[8] as i64 {
            libc::SYS_restart_syscall | libc::SYS_nanosleep => true,
            libc::SYS_clock_nanosleep => r.x[1] as i32 & libc::TIMER_ABSTIME == 0,
            libc::SYS_futex => matches!(futex, libc::FUTEX_WAIT | libc::FUTEX_WAIT_BITSET) && r.x[3] != 0,
            _ => false,
        }
    }

    /// The registers with which a thread that stopped with `saved` goes on: its
    /// own. For a wait that the kernel remembers, the number of the call is that
    /// of `restart_syscall`, as the kernel sets it after a stop. It makes a call
    /// again even for a signal handler that does not restart calls: the call's
    /// result, by which the kernel tells, is lost.
    pub fn going_on(saved: &Regs, remembered: bool) -> Regs {
        let mut r = *saved;
        if remembered {
            r.x[8] = libc::SYS_restart_syscall as u64;
        }
        r
    }

    /// The registers the thread resumes with from the frame: its own, as
    /// it stopped (the kernel had already rewound a system call it makes
    /// again to its instruction, its first argument back in `x0`).
    pub fn resume(saved: &Regs) -> Regs {
        *saved
    }

    /// The signal frame's length: the kernel's `struct rt_sigframe`
    /// (`siginfo`, then the `ucontext`, its `sigcontext` ending in 4096
    /// bytes of records).
    pub fn frame_len(_: &super::Vectors) -> usize {
        4688
    }

    /// The signal frame at `at` (16-byte aligned) from which `rt_sigreturn`
    /// puts back registers `r`, signal mask `mask` and the FP/SIMD
    /// registers `v` (`NT_PRFPREG`: the 32 vector registers, then FPSR and
    /// FPCR), as one record, closed by an empty one. The alternate signal
    /// stack is left zero, as on x86-64.
    pub fn frame(r: &Regs, mask: u64, v: &super::Vectors, _at: u64, _sigreturn: u64) -> Vec<u8> {
        let mut f = vec![0u8; 4688];
        let uc = 128;
        f[uc + 40..uc + 48].copy_from_slice(&mask.to_ne_bytes());
        let sc = uc + 176;
        for (i, value) in r.x.iter().chain([r.sp, r.pc, r.pstate].iter()).enumerate() {
            f[sc + 8 + 8 * i..sc + 16 + 8 * i].copy_from_slice(&value.to_ne_bytes());
        }
        let rec = sc + 288;
        f[rec..rec + 4].copy_from_slice(&0x4650_8001u32.to_ne_bytes());
        f[rec + 4..rec + 8].copy_from_slice(&528u32.to_ne_bytes());
        if v.note == libc::NT_PRFPREG as usize && v.bytes.len() >= 520 {
            f[rec + 8..rec + 16].copy_from_slice(&v.bytes[512..520]);
            f[rec + 16..rec + 528].copy_from_slice(&v.bytes[..512]);
        }
        f
    }
}

impl Drop for Thread {
    /// Lets the thread go on with its own state (see the module
    /// documentation). Prepared, it leaves the stub first. After a fault, a way
    /// out that did not bring it back, or a stop before the stub was made, it
    /// gets its state back where it is, and the page, if any, is left in place.
    /// A call that did not return in time is let go inside, to park and leave by
    /// itself once memlive's end of the pipe is closed. A thread that cannot be
    /// let go (it died meanwhile) is left to the kernel, which lets go of it when
    /// this thread ends (see `let_go`).
    fn drop(&mut self) {
        if self.stranded {
            self.hangup = None;
            let_go(self.pid, self.tid);
            return;
        }
        // Its registers may be set only while it is stopped.
        if self.running {
            let _ = self.interrupt();
        }
        if let Some((at, value)) = self.errno {
            let _ = self.write(at, &value.to_ne_bytes());
        }
        let left = self.healthy && self.park.is_some_and(|park| self.leave_by_stub(&park));
        self.hangup = None;
        self.restore(left);
        let_go(self.pid, self.tid);
    }
}

/// Lets thread `tid` of process `pid`, traced by this thread, go
/// (`PTRACE_DETACH`), which the kernel allows only for a stopped thread. One
/// that is not stopped (its stop did not come in time), or that died under
/// the trace (the program killed during an injection, say), is kept in
/// [`HELD`]: the kernel lets go of it when this thread ends (see the module
/// documentation).
fn let_go(pid: u32, tid: u32) {
    // SAFETY: a plain ptrace request on a thread id.
    if unsafe { libc::ptrace(libc::PTRACE_DETACH, tid as libc::pid_t, 0, 0) } != 0 {
        HELD.with_borrow_mut(|held| held.push((pid, tid)));
    }
}

/// Whether thread `tid` of process `pid` has ended: gone, or a zombie.
fn ended(pid: u32, tid: u32) -> bool {
    let Ok(stat) = std::fs::read(format!("/proc/{pid}/task/{tid}/stat")) else {
        return true;
    };
    // The state follows the name, which is in parentheses and may hold any
    // byte, a parenthesis too.
    let state = stat.iter().rposition(|&b| b == b')').and_then(|i| stat[i + 1..].trim_ascii_start().first().copied());
    matches!(state, Some(b'Z' | b'X') | None)
}

/// The parking stub's code ([`regs::stub`]) and the offsets in it of its
/// wait (`loop_start..loop_end`), its way out and its system call.
struct Stub {
    code: Vec<u8>,
    loop_start: usize,
    loop_end: usize,
    exit: usize,
    syscall: usize,
}

/// Where the program has the code that a thread is prepared for calls with
/// ([`Thread::prepare`]): functions of its C library, and that of
/// `rt_sigreturn`.
#[derive(Clone, Copy, Debug)]
pub struct Code {
    pub mmap: u64,
    pub munmap: u64,
    pub pause: u64,
    /// `__errno_location`, which gives the address of a thread's `errno`.
    pub errno_location: u64,
    /// See [`signal_return`].
    pub sigreturn: u64,
}

/// The code of `rt_sigreturn`, the system call a signal handler returns
/// through: the C library's `__restore_rt` on x86-64 (`mov rax, 15;
/// syscall`), the vDSO's `__kernel_rt_sigreturn` on aarch64 (`mov x8,
/// #139; svc #0`).
#[cfg(target_arch = "x86_64")]
const SIGNAL_RETURN: &[u8] = &[0x48, 0xc7, 0xc0, 0x0f, 0x00, 0x00, 0x00, 0x0f, 0x05];
#[cfg(target_arch = "aarch64")]
const SIGNAL_RETURN: &[u8] = &[0x68, 0x11, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4];

/// Where process `pid` has the code of `rt_sigreturn` ([`SIGNAL_RETURN`]),
/// found by its bytes in the vDSO's code, then the C library's (some
/// megabytes read, before any thread is stopped). The maps are read as
/// bytes, as in [`Thread::has_stack_room`].
pub fn signal_return(pid: u32) -> Option<u64> {
    let maps = mapped::read(pid).ok()?;
    for want in [&b"[vdso]"[..], b"libc.so"] {
        for m in &maps {
            let file = m.path.rsplit(|&b| b == b'/').next().unwrap_or_default();
            if !m.perms.contains(&b'x') || !(m.path == want || file.starts_with(want)) {
                continue;
            }
            let (lo, hi) = (m.start, m.end);
            let mut code = vec![0u8; (hi - lo).min(16 << 20) as usize];
            // Through a thread that holds the memory, if the main one has
            // let go of it.
            let n = mlv_core::memory::MemoryReader::read(&crate::ProcessMemory::new(pid), lo, &mut code).unwrap_or(0);
            code.truncate(n);
            if let Some(i) = code.windows(SIGNAL_RETURN.len()).position(|w| w == SIGNAL_RETURN) {
                return Some(lo + i as u64);
            }
        }
    }
    None
}

/// A copy in this process of descriptor `fd` of process `pid`
/// (`pidfd_getfd`, which takes the right to trace it), close-on-exec.
/// Through thread `tid`, a thread of the process memlive holds stopped,
/// where the kernel names threads by pidfd (`PIDFD_THREAD`, Linux 6.9):
/// a main thread that exited while others run on has let go of the
/// descriptors they share, and a pidfd of the pid finds none then.
pub fn copy_fd(pid: u32, tid: u32, fd: i32) -> Result<OwnedFd> {
    /// `PIDFD_THREAD`: the pidfd names the thread, not its process.
    const PIDFD_THREAD: libc::c_long = libc::O_EXCL as libc::c_long;
    // SAFETY: plain system calls; results checked, descriptors owned.
    unsafe {
        let mut pidfd = libc::syscall(libc::SYS_pidfd_open, tid as libc::c_long, PIDFD_THREAD) as i32;
        // Kernels before 6.9 refuse the flag.
        if pidfd < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL) {
            pidfd = libc::syscall(libc::SYS_pidfd_open, pid as libc::c_long, 0) as i32;
        }
        if pidfd < 0 {
            return Err(std::io::Error::last_os_error()).context("pidfd_open");
        }
        let pidfd = OwnedFd::from_raw_fd(pidfd);
        let copy =
            libc::syscall(libc::SYS_pidfd_getfd, pidfd.as_raw_fd() as libc::c_long, fd as libc::c_long, 0) as i32;
        if copy < 0 {
            return Err(std::io::Error::last_os_error()).context("pidfd_getfd");
        }
        Ok(OwnedFd::from_raw_fd(copy))
    }
}

/// A thread's floating-point and vector registers, as the kernel hands
/// them out through `PTRACE_GETREGSET` (see [`vectors::get`]): the type of
/// the register set (an ELF note type) and its bytes.
struct Vectors {
    note: usize,
    bytes: Vec<u8>,
}

/// Reading a thread's [`Vectors`], and putting them back.
mod vectors {
    use super::Vectors;

    /// The extended state's register set on x86-64.
    #[cfg(target_arch = "x86_64")]
    pub const NT_X86_XSTATE: usize = 0x202;

    /// Register set `note` of thread `tid`, read into a buffer of `len`
    /// bytes, which the kernel shortens to what it wrote.
    fn read(tid: u32, note: usize, len: usize) -> Option<Vectors> {
        let mut bytes = vec![0u8; len];
        let mut iov = libc::iovec { iov_base: bytes.as_mut_ptr().cast(), iov_len: len };
        // SAFETY: the thread is stopped under our ptrace; the vector names
        // a buffer of its length.
        let r = unsafe { libc::ptrace(libc::PTRACE_GETREGSET, tid as libc::pid_t, note, &mut iov as *mut libc::iovec) };
        if r != 0 {
            return None;
        }
        bytes.truncate(iov.iov_len);
        Some(Vectors { note, bytes })
    }

    /// Puts `v` back into thread `tid` as it was read (the kernel takes the
    /// extended state back only whole); whether the kernel took it.
    pub fn set(tid: u32, v: &Vectors) -> bool {
        let mut bytes = v.bytes.clone();
        let mut iov = libc::iovec { iov_base: bytes.as_mut_ptr().cast(), iov_len: bytes.len() };
        // SAFETY: the thread is stopped under our ptrace; the vector names
        // a buffer of its length.
        unsafe { libc::ptrace(libc::PTRACE_SETREGSET, tid as libc::pid_t, v.note, &mut iov as *mut libc::iovec) == 0 }
    }

    /// The registers of thread `tid`: the whole extended state, laid out as
    /// the processor's XSAVE writes it (`NT_X86_XSTATE`: x87, SSE, AVX and
    /// every later extension the processor and the kernel enable), or where
    /// the processor has no XSAVE the x87 and SSE ones (`NT_PRFPREG`, 512
    /// bytes).
    #[cfg(target_arch = "x86_64")]
    pub fn get(tid: u32) -> Option<Vectors> {
        read(tid, NT_X86_XSTATE, 64 << 10).or_else(|| read(tid, libc::NT_PRFPREG as usize, 512))
    }

    /// The FP/SIMD registers of thread `tid` (`NT_PRFPREG`: the 32 vector
    /// registers, FPSR and FPCR). A thread stopped in a system call has no
    /// SVE state beyond them: the kernel drops it at the call.
    #[cfg(target_arch = "aarch64")]
    pub fn get(tid: u32) -> Option<Vectors> {
        read(tid, libc::NT_PRFPREG as usize, 528).filter(|v| v.bytes.len() >= 520)
    }
}

/// The signals a fault raises: SIGILL, SIGTRAP, SIGBUS, SIGFPE, SIGSEGV
/// and SIGSYS.
const FAULTS: u64 = sig_bit(libc::SIGILL)
    | sig_bit(libc::SIGTRAP)
    | sig_bit(libc::SIGBUS)
    | sig_bit(libc::SIGFPE)
    | sig_bit(libc::SIGSEGV)
    | sig_bit(libc::SIGSYS);

/// The C library's signal with which `setuid` and its kin have every
/// thread of the process change its credentials, waiting until each has
/// (`SIGSETXID`, the second real-time signal): its handler only makes that
/// system call.
const SIGSETXID: i32 = 33;

/// The signals blocked on the thread while its registers are hijacked: every
/// catchable one but those of [`FAULTS`] and [`SIGSETXID`]. Blocking a fault's
/// would not hold it back, since the kernel unblocks a fault's signal to
/// deliver it, but in doing so it resets the program's handler for it to the
/// default; left unblocked, a fault in a call stops the thread for memlive,
/// the program's handler untouched. SIGSETXID blocked, a `setuid` in another
/// thread waited for the hijacked thread; it is blocked until the stub's pipe
/// is in place (see [`Thread::prepare`]).
const BLOCKED: u64 = !(FAULTS | sig_bit(SIGSETXID));

/// The system calls a thread may be blocked in to be chosen for the calls
/// (see [`Thread::at_safe_point`]): those that wait, for input, for room to
/// write, for time, for a child, or for a lock of the program's (`futex`) or on
/// a file. A program whose threads all wait in another call is traced with
/// uprobes, which cost it many times more.
#[cfg(target_arch = "x86_64")]
pub const WAITS: [i64; 44] = [
    libc::SYS_read,
    libc::SYS_readv,
    libc::SYS_pread64,
    libc::SYS_preadv,
    libc::SYS_recvfrom,
    libc::SYS_recvmsg,
    libc::SYS_recvmmsg,
    libc::SYS_poll,
    libc::SYS_ppoll,
    libc::SYS_select,
    libc::SYS_pselect6,
    libc::SYS_epoll_wait,
    libc::SYS_epoll_pwait,
    libc::SYS_epoll_pwait2,
    libc::SYS_nanosleep,
    libc::SYS_clock_nanosleep,
    libc::SYS_restart_syscall,
    libc::SYS_pause,
    libc::SYS_rt_sigsuspend,
    libc::SYS_rt_sigtimedwait,
    libc::SYS_wait4,
    libc::SYS_waitid,
    libc::SYS_accept,
    libc::SYS_accept4,
    libc::SYS_futex,
    libc::SYS_msgrcv,
    libc::SYS_semtimedop,
    libc::SYS_mq_timedreceive,
    libc::SYS_io_getevents,
    libc::SYS_io_uring_enter,
    libc::SYS_write,
    libc::SYS_writev,
    libc::SYS_sendto,
    libc::SYS_sendmsg,
    libc::SYS_sendmmsg,
    libc::SYS_sendfile,
    libc::SYS_splice,
    libc::SYS_connect,
    libc::SYS_flock,
    libc::SYS_fcntl,
    libc::SYS_futex_waitv,
    libc::SYS_semop,
    libc::SYS_msgsnd,
    libc::SYS_mq_timedsend,
];
#[cfg(target_arch = "aarch64")]
pub const WAITS: [i64; 40] = [
    libc::SYS_read,
    libc::SYS_readv,
    libc::SYS_pread64,
    libc::SYS_preadv,
    libc::SYS_recvfrom,
    libc::SYS_recvmsg,
    libc::SYS_recvmmsg,
    libc::SYS_ppoll,
    libc::SYS_pselect6,
    libc::SYS_epoll_pwait,
    libc::SYS_epoll_pwait2,
    libc::SYS_nanosleep,
    libc::SYS_clock_nanosleep,
    libc::SYS_restart_syscall,
    libc::SYS_rt_sigsuspend,
    libc::SYS_rt_sigtimedwait,
    libc::SYS_wait4,
    libc::SYS_waitid,
    libc::SYS_accept,
    libc::SYS_accept4,
    libc::SYS_futex,
    libc::SYS_msgrcv,
    libc::SYS_semtimedop,
    libc::SYS_mq_timedreceive,
    libc::SYS_io_getevents,
    libc::SYS_io_uring_enter,
    libc::SYS_write,
    libc::SYS_writev,
    libc::SYS_sendto,
    libc::SYS_sendmsg,
    libc::SYS_sendmmsg,
    libc::SYS_sendfile,
    libc::SYS_splice,
    libc::SYS_connect,
    libc::SYS_flock,
    libc::SYS_fcntl,
    libc::SYS_futex_waitv,
    libc::SYS_semop,
    libc::SYS_msgsnd,
    libc::SYS_mq_timedsend,
];

/// Signal `sig`'s bit in the kernel's set (`sig` from 1 to 64).
const fn sig_bit(sig: i32) -> u64 {
    1 << (sig - 1)
}

/// Whether signal `sig`, for which thread `tid` stopped, is a fault: one of
/// [`FAULTS`] raised by the kernel (a positive `si_code`), not sent by a
/// process. One whose origin cannot be read counts as a fault.
fn is_fault(tid: u32, sig: i32) -> bool {
    if !(1..=64).contains(&sig) || FAULTS & sig_bit(sig) == 0 {
        return false;
    }
    // SAFETY: plain data, filled by the request below.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // SAFETY: the thread is in a signal-delivery stop under our ptrace; a
    // valid out-parameter.
    let r = unsafe { libc::ptrace(libc::PTRACE_GETSIGINFO, tid as libc::pid_t, 0, &mut info as *mut libc::siginfo_t) };
    r != 0 || info.si_code > 0
}

/// The thread's blocked-signal mask (`PTRACE_GETSIGMASK`): the kernel's
/// 64-bit set.
fn get_sigmask(tid: u32) -> Result<u64> {
    let mut mask = 0u64;
    // SAFETY: a stopped thread under our ptrace; `addr` is the set's size
    // and `data` a buffer of it.
    let r = unsafe { libc::ptrace(libc::PTRACE_GETSIGMASK, tid as libc::pid_t, 8usize, &mut mask as *mut u64) };
    if r != 0 {
        bail!("{}", std::io::Error::last_os_error());
    }
    Ok(mask)
}

/// Sets the thread's blocked-signal mask (`PTRACE_SETSIGMASK`); the kernel
/// keeps SIGKILL and SIGSTOP deliverable whatever the mask says. Whether it
/// was set.
fn set_sigmask(tid: u32, mask: u64) -> bool {
    // SAFETY: as in `get_sigmask`.
    unsafe { libc::ptrace(libc::PTRACE_SETSIGMASK, tid as libc::pid_t, 8usize, &mask as *const u64) == 0 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mlv_testkit::{Need, skip};

    /// A child of the test, which may be traced: it sleeps until dropped.
    struct Sleeper(std::process::Child);

    impl Drop for Sleeper {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// How long the tests wait for a thread to stop.
    const LIMIT: Duration = Duration::from_secs(2);

    /// A thread is stopped for calls only from a thread made for them: the
    /// thread that stops another is the only one that can let it go, and
    /// one that lives on would keep a thread it could not let go traced.
    #[test]
    fn a_thread_is_stopped_for_calls_only_from_a_tracer_thread() {
        let child = Sleeper(std::process::Command::new("sleep").arg("30").spawn().expect("starting sleep"));
        let pid = child.0.id();
        let Err(e) = Thread::stop(pid, pid, LIMIT) else { panic!("stopped from the test's own thread") };
        assert!(format!("{e:#}").contains("from a thread of memlive's own"), "{e:#}");
        assert_eq!(traced_by(pid, pid), Some(0), "the child is traced");
    }

    /// A program stopped by job control (here a child of the test, stopped
    /// with SIGSTOP) is refused, and stays stopped and untraced: whether its
    /// stop is seen before it is attached to, or reported once attached, as
    /// when the stop comes in between. Resumed from that report, the thread
    /// would run on, out of the stop.
    #[test]
    fn a_program_stopped_by_job_control_is_refused_and_stays_stopped() {
        let child = Sleeper(std::process::Command::new("sleep").arg("30").spawn().expect("starting sleep"));
        let pid = child.0.id();
        // SAFETY: a plain system call, to a child of the test.
        unsafe { libc::kill(pid as libc::pid_t, libc::SIGSTOP) };
        let state = || thread_state(pid, pid);
        let deadline = Instant::now() + Duration::from_secs(10);
        while state() != Some('T') {
            assert!(Instant::now() < deadline, "the child did not stop");
            std::thread::sleep(Duration::from_millis(5));
        }
        let refused = |e: anyhow::Error| e.is::<JobStopped>();
        let first = on_tracer_thread(|| Thread::stop(pid, pid, LIMIT).map(|t| t.tid())).unwrap();
        assert!(first.is_err_and(refused), "seen before attaching");
        let attached = on_tracer_thread(|| Thread::seize(pid, pid, LIMIT).map(|t| t.tid())).unwrap();
        assert!(attached.is_err_and(refused), "reported once attached");
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(state(), Some('T'), "the child runs");
        assert_eq!(traced_by(pid, pid), Some(0), "the child is traced");
        // SAFETY: a plain system call, to a child of the test.
        unsafe { libc::kill(pid as libc::pid_t, libc::SIGCONT) };
    }

    /// A thread that does not stop in time, here one waiting for its own
    /// child started with CLONE_VFORK, which the kernel stops only once
    /// that wait ends: once the thread that tried to stop it has ended, its
    /// wait ends with it neither stopped nor traced. Traced by a thread that
    /// lived on, it would stop as its wait ended, and stay stopped.
    #[test]
    fn a_thread_that_does_not_stop_in_time_is_let_go_when_its_tracer_ends() {
        use crate::stop::tests::{child_in_vfork, until};
        let child = child_in_vfork(Duration::from_millis(500));
        let result = on_tracer_thread(|| Thread::stop(child.0, child.0, Duration::from_millis(50)).map(|t| t.tid()));
        let text = format!("{:#}", result.unwrap().expect_err("a thread in a wait nothing interrupts was stopped"));
        assert!(text.contains("did not stop"), "{text}");
        until("the wait for the grandchild ends", || thread_state(child.0, child.0) != Some('D'));
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(thread_state(child.0, child.0), Some('S'), "the thread goes on");
        assert_eq!(traced_by(child.0, child.0), Some(0), "the thread is traced still");
    }

    /// `getpid` called in another process returns that process's id, and
    /// the process goes on afterwards; its stack, inside the C library's
    /// sleep, is not at a safe point when that code is to be avoided.
    #[test]
    fn a_call_in_another_process_returns_its_result() {
        // A child can be traced by its parent where ptrace_scope is 1.
        let mut child = Sleeper(std::process::Command::new("sleep").arg("30").spawn().expect("starting sleep"));
        let pid = child.0.id();
        // Until it sleeps ("S" in its stat): an emulated processor can still
        // be loading its libraries after 50 ms, outside the C library.
        let asleep = || {
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
            stat.rsplit_once(") ").is_some_and(|(_, rest)| rest.starts_with('S'))
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !asleep() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let getpid = libc::getpid as unsafe extern "C" fn() -> libc::pid_t as usize as u64;
        // The child's C library is this process's, at another address.
        let (Some(ours), Some(theirs)) = (base_of(std::process::id(), "libc.so"), base_of(pid, "libc.so")) else {
            return skip(Need::Platform, "no C library is named libc.so in the maps");
        };
        let sigreturn = signal_return(pid).expect("the code of rt_sigreturn in the child");
        let made = on_tracer_thread(|| {
            let mut t = match Thread::stop(pid, pid, LIMIT) {
                Ok(t) => t,
                Err(e) => return Err(format!("{e:#}")),
            };
            // The parking trampoline needs the program's mmap, pause and
            // munmap (its libc is this process's, at another address).
            let remote = |f: u64| f - ours + theirs;
            let code = c_library_code(remote, sigreturn);
            t.prepare(&code).expect("preparing the thread for calls");
            let got = t.call(getpid - ours + theirs, &[]).expect("calling getpid");
            assert_eq!(got, pid as u64);
            // A call that fails, and sets errno.
            let errno = t.call(code.errno_location, &[]).expect("calling __errno_location");
            let before = errno_at(pid, errno);
            let close = remote(libc::close as unsafe extern "C" fn(_) -> _ as usize as u64);
            assert_eq!(t.call(close, &[Arg::Int(9999)]).expect("calling close") as i32, -1);
            assert_eq!(errno_at(pid, errno), libc::EBADF);
            assert_ne!(before, libc::EBADF, "nothing to put back");
            let libc_text = text_of(pid, "libc.so").expect("the C library's code");
            assert!(
                !t.at_safe_point(&[libc_text], |_| FrameRule::Outermost),
                "sleeping inside the C library, yet safe"
            );
            Ok((t.park.expect("the stub").page, errno, before))
        })
        .expect("the thread that made the calls");
        let (page, errno, before) = match made {
            Ok(made) => made,
            Err(e) => return skip(Need::Ptrace, format!("the test could not stop its child: {e}")),
        };
        // Back in its sleep, the stub's page gone.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !asleep() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(child.0.try_wait().unwrap().is_none(), "the child did not go on");
        assert!(asleep(), "the child is not back in its sleep");
        let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
        assert!(!maps.lines().any(|l| l.starts_with(&format!("{page:x}-"))), "the stub's page is still mapped");
        assert_eq!(errno_at(pid, errno), before, "the child has the errno of a call made for memlive");
    }

    /// The `errno` at address `at` of process `pid`.
    fn errno_at(pid: u32, at: u64) -> i32 {
        let mut value = [0u8; 4];
        let read = mlv_core::memory::MemoryReader::read(&crate::ProcessMemory::new(pid), at, &mut value);
        assert_eq!(read.expect("reading errno"), 4);
        i32::from_ne_bytes(value)
    }

    /// The code of this process's C library that a thread is prepared with,
    /// `remote` giving where another process has it.
    fn c_library_code(remote: impl Fn(u64) -> u64, sigreturn: u64) -> Code {
        Code {
            mmap: remote(libc::mmap as unsafe extern "C" fn(_, _, _, _, _, _) -> _ as usize as u64),
            munmap: remote(libc::munmap as unsafe extern "C" fn(_, _) -> _ as usize as u64),
            pause: remote(libc::pause as unsafe extern "C" fn() -> _ as usize as u64),
            errno_location: remote(libc::__errno_location as unsafe extern "C" fn() -> _ as usize as u64),
            sigreturn,
        }
    }

    /// The environment does not hang an injection: this test program, run again
    /// with `MLV_INJECT_PAUSE` set, makes its call in another process and ends.
    /// Only a test sets the pause, with [`pause_after_first_call`]: the
    /// testbed's stand-in calls it when it sees the variable, which this
    /// library never reads.
    #[test]
    fn the_environment_does_not_pause_an_injection() {
        let mut run = std::process::Command::new(std::env::current_exe().expect("this test program"))
            .args(["--exact", "inject::tests::a_call_in_another_process_returns_its_result", "--test-threads=1"])
            .env("MLV_INJECT_PAUSE", "1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("running this test program again");
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        let status = loop {
            if let Some(status) = run.try_wait().expect("waiting for the test program") {
                break status;
            }
            if std::time::Instant::now() >= deadline {
                let _ = run.kill();
                let _ = run.wait();
                panic!("with MLV_INJECT_PAUSE set, the call did not return within 30 s");
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        assert!(status.success(), "the call made with MLV_INJECT_PAUSE set failed: {status}");
    }

    /// A child of the test killed while its main thread is stopped keeps
    /// its exit status for its parent. The thread dies under the trace and
    /// cannot be let go; when the thread that traced it ends, the kernel
    /// gives it back to its parent, whose wait reaps it with its status.
    #[test]
    fn a_child_killed_while_stopped_keeps_its_exit_status_for_its_parent() {
        use std::os::unix::process::ExitStatusExt;
        let mut child = Sleeper(std::process::Command::new("sleep").arg("30").spawn().expect("starting sleep"));
        let pid = child.0.id();
        let stopped = on_tracer_thread(|| match Thread::stop(pid, pid, LIMIT) {
            Ok(t) => {
                // SAFETY: a plain system call, to a child of the test.
                unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
                drop(t);
                Ok(())
            }
            Err(e) => Err(format!("{e:#}")),
        })
        .expect("the thread that stopped the child");
        if let Err(e) = stopped {
            return skip(Need::Ptrace, format!("the test could not stop its child: {e}"));
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let status = loop {
            match child.0.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if std::time::Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
                other => panic!("the parent could not reap its child: {other:?}"),
            }
        };
        assert_eq!(status.signal(), Some(libc::SIGKILL), "the parent saw {status}");
    }

    /// The parking stub, run in this process: entered as a call returning
    /// into it enters it, the result in the register calls return it in,
    /// it keeps the result in its slot and then blocks on its pipe,
    /// spending no processor time; once the pipe's write end is closed, it
    /// unmaps its page and puts back the state a signal frame holds: here
    /// that of a landing function of the test's, with an argument, a vector
    /// register and a signal mask. It runs this machine's own bytes and
    /// traces nothing, so the 64-bit ARM stub and frame are checked too
    /// under a user-mode emulator (`qemu-aarch64`), which cannot trace.
    #[test]
    fn the_parking_stub_keeps_the_result_blocks_and_puts_the_state_back() {
        use std::os::unix::fs::FileExt;
        use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
        static TID: AtomicI32 = AtomicI32::new(0);
        // What the landing function found.
        static LANDED: AtomicBool = AtomicBool::new(false);
        static ARG: AtomicU64 = AtomicU64::new(0);
        static LOW: AtomicU64 = AtomicU64::new(0);
        static HIGH: AtomicU64 = AtomicU64::new(0);
        static MASK: AtomicU64 = AtomicU64::new(0);

        /// Where the frame lands: the argument register, vector register 1
        /// in two halves, handed to `landed`.
        #[cfg(target_arch = "x86_64")]
        #[unsafe(naked)]
        extern "C" fn landing() -> ! {
            core::arch::naked_asm!(
                "movq rsi, xmm1",
                "pshufd xmm1, xmm1, 0xee",
                "movq rdx, xmm1",
                "and rsp, -16",
                "call {landed}",
                "ud2",
                landed = sym landed,
            )
        }
        #[cfg(target_arch = "aarch64")]
        #[unsafe(naked)]
        extern "C" fn landing() -> ! {
            core::arch::naked_asm!("fmov x1, d1", "mov x2, v1.d[1]", "bl {landed}", "brk #0", landed = sym landed)
        }

        /// Keeps what the frame put back, then waits for ever: there is no
        /// caller to return to.
        extern "C" fn landed(arg: u64, low: u64, high: u64) -> ! {
            // SAFETY: plain data, filled by the call below.
            let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
            // SAFETY: reads this thread's signal mask into `set`.
            unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &mut set) };
            // SAFETY: signals 1 to 64 are the first word of the set.
            MASK.store(unsafe { *(&set as *const libc::sigset_t as *const u64) }, Ordering::Relaxed);
            ARG.store(arg, Ordering::Relaxed);
            LOW.store(low, Ordering::Relaxed);
            HIGH.store(high, Ordering::Relaxed);
            LANDED.store(true, Ordering::Release);
            loop {
                // SAFETY: plain system call.
                unsafe { libc::pause() };
            }
        }

        let map = |len: usize, prot: i32| -> usize {
            // SAFETY: a new private mapping of our own.
            let p =
                unsafe { libc::mmap(std::ptr::null_mut(), len, prot, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0) };
            assert_ne!(p, libc::MAP_FAILED);
            p as usize
        };
        let rwx = libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC;
        let (page, trampoline) = (map(4096, rwx), map(4096, rwx));
        // The landing's stack, then the frame.
        let area = map(64 << 10, libc::PROT_READ | libc::PROT_WRITE);
        let (stack, frame) = ((area + (16 << 10)) as u64, (area + (24 << 10)) as u64);
        let mut fds = [0i32; 2];
        // SAFETY: a valid array of two descriptors.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        let pattern = [0x0123_4567_89ab_cdef_u64, 0xfedc_ba98_7654_3210];
        let mask = sig_bit(libc::SIGUSR2) | sig_bit(libc::SIGWINCH);
        let bytes = regs::frame(
            &landing_regs(landing as extern "C" fn() -> ! as usize as u64, stack, 7),
            mask,
            &vectors_with(pattern),
            frame,
            trampoline as u64,
        );
        let stub = regs::stub();
        assert!(stub.loop_start < stub.loop_end && stub.loop_end <= stub.exit && stub.syscall < page::SLOT);
        let mut image = stub.code;
        assert_eq!(image.len(), page::SLOT);
        image.resize(page::END, 0);
        let mut put = |at: usize, v: u64| image[at..at + 8].copy_from_slice(&v.to_ne_bytes());
        put(page::PFD, fds[0] as u32 as u64);
        put(page::PAGE, page as u64);
        put(page::LEN, 4096);
        put(page::FRAME, frame);
        put(page::MUNMAP, libc::munmap as unsafe extern "C" fn(_, _) -> _ as usize as u64);
        put(page::SIGRETURN, trampoline as u64);
        // SAFETY: the three mappings are ours, and long enough.
        unsafe {
            std::ptr::copy_nonoverlapping(image.as_ptr(), page as *mut u8, image.len());
            std::ptr::copy_nonoverlapping(SIGNAL_RETURN.as_ptr(), trampoline as *mut u8, SIGNAL_RETURN.len());
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), frame as *mut u8, bytes.len());
        }
        #[cfg(target_arch = "aarch64")]
        {
            unsafe extern "C" {
                fn __clear_cache(start: *mut libc::c_char, end: *mut libc::c_char);
            }
            // SAFETY: the instruction cache brought in step with the code
            // just written (libgcc's).
            unsafe {
                __clear_cache(page as *mut libc::c_char, (page + image.len()) as *mut libc::c_char);
                __clear_cache(trampoline as *mut libc::c_char, (trampoline + 16) as *mut libc::c_char);
            }
        }
        // Never returns: the thread lands in `landed`, and stays there
        // until the tests end.
        std::thread::spawn(move || {
            // SAFETY: plain system call.
            TID.store(unsafe { libc::gettid() }, Ordering::Release);
            // SAFETY: the stub writes its slot, waits, then unmaps its page
            // and puts back the frame's state, which lands in `landing`.
            unsafe { enter(page as u64, 42) }
        });
        let slot = (page + page::SLOT) as *const u64;
        let deadline = Instant::now() + Duration::from_secs(10);
        // SAFETY: the slot is in our page, mapped until the pipe hangs up;
        // the stub writes it once.
        while unsafe { std::ptr::read_volatile(slot) } != 42 {
            assert!(Instant::now() < deadline, "the stub did not keep the result");
            std::thread::sleep(Duration::from_millis(1));
        }
        // Blocked, not spinning: its user and system time in clock ticks.
        let tid = TID.load(Ordering::Acquire);
        let ticks = || -> u64 {
            let stat = std::fs::read_to_string(format!("/proc/self/task/{tid}/stat")).expect("the thread's stat");
            let fields: Vec<&str> = stat.rsplit_once(") ").expect("stat").1.split_whitespace().collect();
            fields[11].parse::<u64>().unwrap() + fields[12].parse::<u64>().unwrap()
        };
        let before = ticks();
        std::thread::sleep(Duration::from_millis(300));
        let spent = ticks() - before;
        assert!(spent <= 5, "the parked thread spent {spent} clock ticks in 300 ms");
        assert!(!LANDED.load(Ordering::Acquire), "the stub left before its pipe hung up");
        // The pipe hangs up: the way out.
        // SAFETY: closes our own descriptor.
        unsafe { libc::close(fds[1]) };
        while !LANDED.load(Ordering::Acquire) {
            assert!(Instant::now() < deadline + Duration::from_secs(10), "the stub did not put the frame's state back");
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(ARG.load(Ordering::Relaxed), 7, "the argument register");
        assert_eq!([LOW.load(Ordering::Relaxed), HIGH.load(Ordering::Relaxed)], pattern, "vector register 1");
        assert_eq!(MASK.load(Ordering::Relaxed), mask, "the signal mask");
        // The tests share one process, so another one may have got memory at
        // the page's address since: what is there is compared.
        let mut there = vec![0; page::SLOT];
        let read = std::fs::File::open("/proc/self/mem").expect("our memory").read_exact_at(&mut there, page as u64);
        assert!(read.is_err() || there != image[..page::SLOT], "the stub's page is still mapped");
    }

    /// Registers that start `landing` with `arg`, the stack at `sp`.
    #[cfg(target_arch = "x86_64")]
    fn landing_regs(landing: u64, sp: u64, arg: u64) -> regs::Regs {
        let (cs, ss): (u16, u16);
        // SAFETY: reads this thread's code and stack segment selectors.
        unsafe {
            core::arch::asm!("mov {0:x}, cs", "mov {1:x}, ss", out(reg) cs, out(reg) ss, options(nomem, nostack, preserves_flags))
        };
        let mut r = regs::zero();
        (r.rip, r.rsp, r.rdi, r.cs, r.ss, r.eflags) = (landing, sp, arg, cs as u64, ss as u64, 0x202);
        r
    }
    #[cfg(target_arch = "aarch64")]
    fn landing_regs(landing: u64, sp: u64, arg: u64) -> regs::Regs {
        let mut r = regs::zero();
        (r.pc, r.sp, r.x[0]) = (landing, sp, arg);
        r
    }

    /// This thread's floating-point state as the kernel hands it out (on
    /// x86-64 the processor's XSAVE image, its SSE state marked in use),
    /// vector register 1 set to `pattern`.
    #[cfg(target_arch = "x86_64")]
    fn vectors_with(pattern: [u64; 2]) -> Vectors {
        let size = core::arch::x86_64::__cpuid_count(0xd, 0).ebx as usize;
        let layout = std::alloc::Layout::from_size_align(size, 64).unwrap();
        // SAFETY: a zeroed buffer of the size XSAVE writes for every
        // feature enabled, 64-byte aligned as it requires; freed below.
        let bytes = unsafe {
            let buf = std::alloc::alloc_zeroed(layout);
            assert!(!buf.is_null());
            core::arch::asm!("xsave64 [{b}]", b = in(reg) buf, in("eax") u32::MAX, in("edx") u32::MAX, options(nostack));
            let bytes = std::slice::from_raw_parts(buf, size).to_vec();
            std::alloc::dealloc(buf, layout);
            bytes
        };
        let mut v = Vectors { note: vectors::NT_X86_XSTATE, bytes };
        v.bytes[176..184].copy_from_slice(&pattern[0].to_ne_bytes());
        v.bytes[184..192].copy_from_slice(&pattern[1].to_ne_bytes());
        v.bytes[512] |= 2;
        v
    }
    #[cfg(target_arch = "aarch64")]
    fn vectors_with(pattern: [u64; 2]) -> Vectors {
        let mut bytes = vec![0u8; 528];
        bytes[16..24].copy_from_slice(&pattern[0].to_ne_bytes());
        bytes[24..32].copy_from_slice(&pattern[1].to_ne_bytes());
        Vectors { note: libc::NT_PRFPREG as usize, bytes }
    }

    /// Jumps to `stub` with `result` in the register calls return their
    /// result in, as a call of the program that returns into it does.
    unsafe fn enter(stub: u64, result: u64) -> ! {
        // SAFETY: as the caller.
        #[cfg(target_arch = "x86_64")]
        unsafe {
            core::arch::asm!("jmp {s}", s = in(reg) stub, in("rax") result, options(noreturn))
        }
        // SAFETY: as the caller.
        #[cfg(target_arch = "aarch64")]
        unsafe {
            core::arch::asm!("br {s}", s = in(reg) stub, in("x0") result, options(noreturn))
        }
    }

    /// How a child of the test waits, with a limit of the time that it waits.
    #[derive(Clone, Copy, Debug)]
    enum Wait {
        /// `nanosleep`, not told where to write the time that is left.
        Sleep,
        SleepAndRest,
        /// `clock_nanosleep`, until a point in time.
        SleepUntil,
        Poll,
        Ppoll,
        Select,
        Futex,
        /// `futex`, until a point in time, as `pthread_cond_timedwait` waits.
        FutexUntil,
        /// `epoll_wait`, which the kernel ends at a stop: memlive has it made again
        /// with the time that is left.
        #[cfg(target_arch = "x86_64")]
        Epoll,
        /// `sigtimedwait`, as `epoll_wait`, with a limit in the program's memory.
        #[cfg(target_arch = "x86_64")]
        Signal,
    }

    impl Wait {
        const ALL: &[Wait] = &[
            Wait::Sleep,
            Wait::SleepAndRest,
            Wait::SleepUntil,
            Wait::Poll,
            Wait::Ppoll,
            Wait::Select,
            Wait::Futex,
            Wait::FutexUntil,
            #[cfg(target_arch = "x86_64")]
            Wait::Epoll,
            #[cfg(target_arch = "x86_64")]
            Wait::Signal,
        ];

        /// Waits for `time`, with system calls alone. Whether the wait says that
        /// the time is over.
        fn over(self, time: Duration) -> bool {
            use std::ptr::{null, null_mut};
            let spec =
                |t: Duration| libc::timespec { tv_sec: t.as_secs() as _, tv_nsec: t.subsec_nanos() as libc::c_long };
            let limit = spec(time);
            let until = spec(Duration::from_nanos(crate::clock::monotonic_ns()) + time);
            let futex = |op: i32, t: &libc::timespec| {
                let word = 0u32;
                // SAFETY: a wait for a word of this function's, with a valid
                // limit; `errno` is this thread's.
                unsafe {
                    let op = op | libc::FUTEX_PRIVATE_FLAG;
                    let any = libc::FUTEX_BITSET_MATCH_ANY;
                    libc::syscall(libc::SYS_futex, &word, op, 0, t as *const libc::timespec, 0usize, any) == -1
                        && *libc::__errno_location() == libc::ETIMEDOUT
                }
            };
            // SAFETY: calls that only wait, with valid pointers or none.
            unsafe {
                match self {
                    Wait::Sleep => libc::nanosleep(&limit, null_mut()) == 0,
                    Wait::SleepAndRest => {
                        let mut rest = limit;
                        libc::nanosleep(&limit, &mut rest) == 0
                    }
                    Wait::SleepUntil => {
                        let clock = libc::CLOCK_MONOTONIC;
                        libc::clock_nanosleep(clock, libc::TIMER_ABSTIME, &until, null_mut()) == 0
                    }
                    Wait::Poll => libc::poll(null_mut(), 0, time.as_millis() as i32) == 0,
                    Wait::Ppoll => libc::ppoll(null_mut(), 0, &limit, null()) == 0,
                    Wait::Select => {
                        let (tv_sec, tv_usec) = (limit.tv_sec, limit.tv_nsec / 1000);
                        let mut limit = libc::timeval { tv_sec, tv_usec };
                        libc::select(0, null_mut(), null_mut(), null_mut(), &mut limit) == 0
                    }
                    Wait::Futex => futex(libc::FUTEX_WAIT, &limit),
                    Wait::FutexUntil => futex(libc::FUTEX_WAIT_BITSET, &until),
                    #[cfg(target_arch = "x86_64")]
                    Wait::Epoll => {
                        let mut event = libc::epoll_event { events: 0, u64: 0 };
                        libc::epoll_wait(libc::epoll_create1(0), &mut event, 1, time.as_millis() as i32) == 0
                    }
                    #[cfg(target_arch = "x86_64")]
                    Wait::Signal => {
                        let mut set: libc::sigset_t = std::mem::zeroed();
                        libc::sigaddset(&mut set, libc::SIGUSR2);
                        libc::sigtimedwait(&set, null_mut(), &limit) == -1 && *libc::__errno_location() == libc::EAGAIN
                    }
                }
            }
        }
    }

    /// A wait with a time limit lasts as long as it would without memlive:
    /// through calls made by the waiting thread, a stop without calls as the heap
    /// walk makes it, and calls again. Each child of the test waits in one way,
    /// and tells by its exit status how the wait ended. A wait that the calls
    /// made start again with all of its time ends too late. One that the kernel
    /// has forgotten ends too early, with EINTR.
    #[test]
    fn a_wait_goes_on_for_the_time_that_is_left_after_the_calls() {
        // All times are longer on the emulated arm64 machine, which takes a quarter
        // of a second for each stop with calls: the waits have to last until the
        // last stop.
        let scale = std::env::var("MLV_STORM_SCALE").ok().and_then(|s| s.parse::<u32>().ok()).unwrap_or(1).max(1);
        let time = Duration::from_millis(2000) * scale;
        // A wait started again at the first calls is later than this.
        let late = Duration::from_millis(400) * scale;
        let sigreturn = signal_return(std::process::id()).expect("the code of rt_sigreturn in the test");
        // Forks: the C library is where it is in this process.
        let code = c_library_code(|f| f, sigreturn);
        let getpid = libc::getpid as unsafe extern "C" fn() -> libc::pid_t as usize as u64;
        let children = Vec::from_iter(Wait::ALL.iter().map(|&wait| {
            // SAFETY: the child makes system calls alone, then ends.
            let child = unsafe { libc::fork() };
            if child == 0 {
                let from = Instant::now();
                let over = wait.over(time);
                let took = from.elapsed();
                let status = match () {
                    () if !over => 1,
                    () if took < time => 2,
                    () if took > time + late => 3,
                    () => 0,
                };
                // SAFETY: ends the child at once, without the exit functions of
                // the test.
                unsafe { libc::_exit(status) };
            }
            assert!(child > 0, "fork failed: {}", std::io::Error::last_os_error());
            (wait, Holder(child))
        }));
        let started = Instant::now();
        for (at_ms, calls) in [(500, true), (800, false), (1100, true)] {
            std::thread::sleep((Duration::from_millis(at_ms) * scale).saturating_sub(started.elapsed()));
            for (wait, child) in &children {
                let pid = child.0 as u32;
                assert_eq!(thread_state(pid, pid), Some('S'), "{wait:?} does not wait at {at_ms} ms");
                let stopped = on_tracer_thread(|| {
                    let mut t = Thread::stop(pid, pid, LIMIT).map_err(|e| format!("{e:#}"))?;
                    if calls {
                        t.prepare(&code).expect("preparing the thread for calls");
                        assert_eq!(t.call(getpid, &[]).expect("calling getpid"), pid as u64);
                    }
                    Ok::<(), String>(())
                });
                if let Err(e) = stopped.expect("the thread that made the calls") {
                    return skip(Need::Ptrace, format!("the test could not stop its child: {e}"));
                }
            }
        }
        for (wait, child) in &children {
            let status = loop {
                if let Some(status) = child.ended() {
                    break status;
                }
                assert!(started.elapsed() < Duration::from_secs(20), "{wait:?} does not end");
                std::thread::sleep(Duration::from_millis(5));
            };
            let how = ["", "it ended with an error", "it ended early", "it ended late"];
            assert_eq!(status, 0, "{wait:?}: {}", how.get(status as usize).unwrap_or(&"the child died"));
        }
    }

    /// A child of the test, a fork of it: killed when dropped.
    struct Holder(libc::pid_t);

    impl Holder {
        /// The status that the child ended with, if it has. It stays a zombie,
        /// so that its pid is not another's when it is dropped.
        fn ended(&self) -> Option<i32> {
            // SAFETY: plain data, filled by waitid.
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            let options = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
            // SAFETY: a valid out-parameter; waitid sets what is read then.
            unsafe {
                let r = libc::waitid(libc::P_PID, self.0 as libc::id_t, &mut info, options);
                (r == 0 && info.si_pid() != 0).then(|| info.si_status())
            }
        }
    }

    impl Drop for Holder {
        fn drop(&mut self) {
            // SAFETY: plain system calls on the test's own child.
            unsafe {
                libc::kill(self.0, libc::SIGKILL);
                libc::waitpid(self.0, std::ptr::null_mut(), 0);
            }
        }
    }

    /// What [`hold`] keeps in the low half of each SSE register.
    #[cfg(target_arch = "x86_64")]
    const PATTERN: u64 = 0x5a5a_1234_9876_a5a5;

    /// Puts [`PATTERN`] into `xmm0` to `xmm15`, sets the direction flag and
    /// waits in `pause` for ever, in code of its own: a thread stopped in a
    /// system call with values in its vector registers and the flag set.
    #[cfg(target_arch = "x86_64")]
    #[unsafe(naked)]
    extern "C" fn hold() -> ! {
        core::arch::naked_asm!(
            "mov rax, 0x5a5a12349876a5a5",
            "movq xmm0, rax",
            "movq xmm1, rax",
            "movq xmm2, rax",
            "movq xmm3, rax",
            "movq xmm4, rax",
            "movq xmm5, rax",
            "movq xmm6, rax",
            "movq xmm7, rax",
            "movq xmm8, rax",
            "movq xmm9, rax",
            "movq xmm10, rax",
            "movq xmm11, rax",
            "movq xmm12, rax",
            "movq xmm13, rax",
            "movq xmm14, rax",
            "movq xmm15, rax",
            "std",
            "2:",
            "mov eax, 34",
            "syscall",
            "jmp 2b",
        )
    }

    /// Returns the flags register it is called with.
    #[cfg(target_arch = "x86_64")]
    #[unsafe(naked)]
    extern "C" fn flags() -> u64 {
        core::arch::naked_asm!("pushfq", "pop rax", "ret")
    }

    /// Zeroes `xmm0` to `xmm15`, then faults (an undefined instruction).
    #[cfg(target_arch = "x86_64")]
    #[unsafe(naked)]
    extern "C" fn clobber_and_fault() -> ! {
        core::arch::naked_asm!(
            "pxor xmm0, xmm0",
            "pxor xmm1, xmm1",
            "pxor xmm2, xmm2",
            "pxor xmm3, xmm3",
            "pxor xmm4, xmm4",
            "pxor xmm5, xmm5",
            "pxor xmm6, xmm6",
            "pxor xmm7, xmm7",
            "pxor xmm8, xmm8",
            "pxor xmm9, xmm9",
            "pxor xmm10, xmm10",
            "pxor xmm11, xmm11",
            "pxor xmm12, xmm12",
            "pxor xmm13, xmm13",
            "pxor xmm14, xmm14",
            "pxor xmm15, xmm15",
            "ud2",
        )
    }

    /// The calls run with the direction flag clear, as the calling convention
    /// has a function entered, whatever the thread's; and a call that faults,
    /// after it changed the vector registers, leaves the thread its own back,
    /// the flag and the vector registers with the general ones. The thread, a
    /// child of the test's, waits in `pause` in code of its own with the flag
    /// set and a pattern in its SSE registers ([`hold`]).
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn calls_run_with_the_direction_flag_clear_and_a_fault_puts_the_vectors_back() {
        use regs::DIRECTION_FLAG;
        // SAFETY: the child runs `hold` alone, which makes system calls and
        // touches nothing of the state the test's other threads left.
        let child = unsafe { libc::fork() };
        if child == 0 {
            hold();
        }
        assert!(child > 0, "fork failed: {}", std::io::Error::last_os_error());
        let _holder = Holder(child);
        let pid = child as u32;
        let asleep = || {
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
            stat.rsplit_once(") ").is_some_and(|(_, rest)| rest.starts_with('S'))
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !asleep() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let sigreturn = signal_return(pid).expect("the code of rt_sigreturn in the child");
        let stopped = on_tracer_thread(|| {
            let mut t = match Thread::stop(pid, pid, LIMIT) {
                Ok(t) => t,
                Err(e) => return Err(format!("{e:#}")),
            };
            assert_ne!(t.saved.eflags & DIRECTION_FLAG, 0, "the child waits with the direction flag clear");
            // A fork: the C library is where it is in this process.
            t.prepare(&c_library_code(|f| f, sigreturn)).expect("preparing the thread for calls");
            let probe = flags as extern "C" fn() -> u64 as usize as u64;
            let seen = t.call(probe, &[]).expect("calling the probe");
            assert_eq!(seen & DIRECTION_FLAG, 0, "the call ran with the direction flag set");
            let fault = clobber_and_fault as extern "C" fn() -> ! as usize as u64;
            assert!(t.call(fault, &[]).is_err(), "the faulting call returned");
            drop(t);
            // Back in its `pause`, with its own registers.
            std::thread::sleep(Duration::from_millis(100));
            let t = Thread::stop(pid, pid, LIMIT).expect("stopping the child again");
            assert_ne!(t.saved.eflags & DIRECTION_FLAG, 0, "the direction flag was not put back");
            let v = vectors::get(pid).expect("reading the child's vector registers");
            // The SSE registers, sixteen bytes each from byte 160 of the
            // layout of FXSAVE, which XSAVE's starts with.
            for i in 0..16 {
                let at = 160 + 16 * i;
                let low = u64::from_ne_bytes(v.bytes[at..at + 8].try_into().unwrap());
                assert_eq!(low, PATTERN, "xmm{i} was not put back");
            }
            Ok(())
        })
        .expect("the thread that made the calls");
        if let Err(e) = stopped {
            skip(Need::Ptrace, format!("the test could not stop its child: {e}"));
        }
    }

    /// Waits in `pause` for ever, in code of its own, with the address it is
    /// called with on top of its stack: the return address of its frame,
    /// for a walk told that the frame keeps it there.
    #[cfg(target_arch = "x86_64")]
    #[unsafe(naked)]
    extern "C" fn wait_returning_to(_ret: u64) -> ! {
        core::arch::naked_asm!("push rdi", "2:", "mov eax, 34", "syscall", "jmp 2b")
    }

    /// A walk that meets a return into a signal handler's return
    /// (`rt_sigreturn`) refuses the thread: past it lies the code the signal
    /// interrupted, malloc's as well as any. The thread, a child of the test,
    /// waits in `pause` with the C library's `rt_sigreturn` as its return
    /// address, and the walk is told so; with another return address, the
    /// same walk accepts it. A real signal frame is described by an
    /// expression the walk does not follow, which ends it as well: this test
    /// checks the return alone.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn a_return_into_a_signal_handlers_return_ends_the_walk() {
        let sigreturn = signal_return(std::process::id()).expect("the code of rt_sigreturn in the test");
        let code = wait_returning_to as extern "C" fn(u64) -> ! as usize as u64;
        let ordinary = flags as extern "C" fn() -> u64 as usize as u64;
        // The waiting function keeps its return address on top of its
        // stack; the code it returns to is the outermost frame.
        let rule = |at: u64| {
            if (code..code + 16).contains(&at) {
                FrameRule::Frameless { cfa: 8, ra: -8, fp: None }
            } else {
                FrameRule::Outermost
            }
        };
        for (ret, safe) in [(sigreturn, false), (ordinary, true)] {
            // SAFETY: the child runs `wait_returning_to` alone, which makes
            // system calls only.
            let child = unsafe { libc::fork() };
            if child == 0 {
                wait_returning_to(ret);
            }
            assert!(child > 0, "fork failed: {}", std::io::Error::last_os_error());
            let _holder = Holder(child);
            let pid = child as u32;
            let deadline = Instant::now() + Duration::from_secs(10);
            while thread_state(pid, pid) != Some('S') {
                assert!(Instant::now() < deadline, "the child does not wait");
                std::thread::sleep(Duration::from_millis(5));
            }
            let walked = on_tracer_thread(|| Thread::stop(pid, pid, LIMIT).map(|t| t.at_safe_point(&[], rule)))
                .expect("the thread that stopped the child")
                .expect("stopping the child");
            assert_eq!(walked, safe, "returning to {ret:#x} ({})", if safe { "ordinary code" } else { "rt_sigreturn" });
        }
    }

    /// Where the first mapping of a file whose name starts with `name` starts.
    fn base_of(pid: u32, name: &str) -> Option<u64> {
        let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).ok()?;
        maps.lines().find_map(|l| {
            let file = l.split_whitespace().nth(5)?;
            file.rsplit('/').next()?.starts_with(name).then(|| u64::from_str_radix(l.split('-').next()?, 16).ok())?
        })
    }

    /// The executable mapping of a file whose name starts with `name`.
    fn text_of(pid: u32, name: &str) -> Option<(u64, u64)> {
        let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).ok()?;
        maps.lines().find_map(|l| {
            let mut f = l.split_whitespace();
            let (range, perms) = (f.next()?, f.next()?);
            let file = f.nth(3)?;
            if !perms.contains('x') || !file.rsplit('/').next()?.starts_with(name) {
                return None;
            }
            let (s, e) = range.split_once('-')?;
            Some((u64::from_str_radix(s, 16).ok()?, u64::from_str_radix(e, 16).ok()?))
        })
    }
}
