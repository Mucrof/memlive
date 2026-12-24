//! Stopping every thread of a process for a moment, so that the heap walker
//! reads the allocator's records while nothing changes them.
//!
//! The threads are stopped with ptrace: `PTRACE_SEIZE` attaches without
//! stopping, `PTRACE_INTERRUPT` then stops the thread. Neither the program
//! nor its parent can tell, unlike with `SIGSTOP`, which a shell takes for
//! a job being stopped from the terminal. ptrace needs the same permission
//! as reading the program's memory: root, or a program memlive launched.
//! The kernel refuses with the error of a lack of permission (EPERM) for
//! two more reasons, which `Refusal` tells apart: a thread that has
//! exited, and a thread that has a tracer already.
//!
//! Each stop is made by a thread of memlive's own, its tracer (see
//! `Tracer`), which lets the threads go when told to and then ends: only
//! the thread that attached to a thread may let it go, and when it ends,
//! the kernel lets go of every thread it still traces.
//!
//! The stops are collected with `waitid` for stopped threads only, which
//! never collects an exit status: that of a launched program belongs to
//! the poller, which reaps it. In turn the poller must not wait while
//! threads are stopped, because a plain wait for a child also reports the
//! ptrace stops of its threads to any thread of memlive; both take
//! [`WAIT_LOCK`].

use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};

use crate::waits::{End, Waits};

/// What letting the threads of a stop go is counted to take at least,
/// whatever their number: a thread of memlive's ends with it, and what a
/// walk read is freed before they go.
const LET_GO_FIXED: Duration = Duration::from_millis(5);

/// What each system call that lets a stopped thread go is counted to take:
/// twice what one took on the development machine. A thread seen stopped takes
/// one, which lets it go and wakes it; a thread interrupted but not seen
/// stopped yet takes two, the first asking whether it has stopped since, and
/// for which signal.
const LET_GO_PER_CALL: Duration = Duration::from_micros(8);

/// How many of the stop's system calls the one that lets a stopped thread go
/// counts for, on a machine slower than the one measured: it wakes the thread.
/// Of the five that stop a thread only the interrupt does, and waking is what
/// takes long where processors are slow to reach each other. On a virtual
/// machine the call took as long as 2.4 of those five, and 3.2 at worst, which
/// [`LET_GO_FIXED`] makes up for.
const LET_GO_CALLS: f64 = 3.0;

/// How long letting `threads` threads seen stopped go is counted to take,
/// when stopping them took `stopping` (see [`let_go_estimate`]).
fn let_go_time(threads: usize, stopping: Duration) -> Duration {
    let_go_estimate(threads, 0, stopping)
}

/// How long letting go of `seen` threads seen stopped and `unseen` threads
/// interrupted but not seen stopped is counted to take, when stopping them
/// took `stopping` so far: [`LET_GO_FIXED`], and [`LET_GO_PER_CALL`] for
/// each system call it takes or, on a machine slower than the one
/// measured, what the stop's own calls tell, if more. Those were five for a
/// thread seen stopped (attach, interrupt, wait, registers, signal), of which
/// letting it go counts for [`LET_GO_CALLS`]; and two for one not (attach,
/// interrupt), where the two calls that let it go count for four.
fn let_go_estimate(seen: usize, unseen: usize, stopping: Duration) -> Duration {
    let calls = seen as f64 + 2.0 * unseen as f64;
    let stop_calls = 5.0 * seen as f64 + 2.0 * unseen as f64;
    let as_stop_calls = LET_GO_CALLS * seen as f64 + 4.0 * unseen as f64;
    let measured = if stop_calls > 0.0 { stopping.mul_f64(as_stop_calls / stop_calls) } else { Duration::ZERO };
    LET_GO_FIXED + LET_GO_PER_CALL.mul_f64(calls).max(measured)
}

/// Why a stop gave up: stopping the program's threads and letting them go
/// would have taken longer than it was allowed. The threads stopped by then
/// went on at once.
#[derive(Debug)]
pub struct TooLong {
    /// The program's threads, as last listed.
    pub threads: usize,
    /// How long they were allowed to stand still.
    pub limit: Duration,
    /// How long those stopped stood still all the same: from the first
    /// asked to stop to the last let go.
    pub stood: Duration,
}

impl std::fmt::Display for TooLong {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "stopping and continuing the program's {} threads would take longer than {} ms",
            self.threads,
            self.limit.as_millis()
        )
    }
}

impl std::error::Error for TooLong {}

/// Held while threads of a program are stopped by ptrace, and by whoever
/// waits for the exit of a launched program.
pub static WAIT_LOCK: Mutex<()> = Mutex::new(());

/// Takes [`WAIT_LOCK`], also after a thread panicked while holding it (the
/// lock protects no data).
pub fn wait_lock() -> MutexGuard<'static, ()> {
    WAIT_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A thread held stopped.
#[derive(Clone, Copy, Debug)]
pub struct StoppedThread {
    pub tid: u32,
    /// Its thread pointer (on x86-64 the base of the `fs` segment, on
    /// aarch64 `tpidr_el0`), from which its thread-local variables are
    /// found.
    pub tp: u64,
    pub ip: u64,
    /// The general registers, in the order of [`REGISTER_NAMES`], the stack
    /// pointer among them.
    pub regs: [u64; REGISTER_NAMES.len()],
    /// A signal that arrived for it while it was being stopped, to deliver
    /// when it resumes.
    pub(crate) signal: i32,
}

/// Names of [`StoppedThread::regs`].
pub use mlv_ebpf_common::arch::native::REGISTER_NAMES;

impl StoppedThread {
    pub fn sp(&self) -> u64 {
        self.regs[mlv_ebpf_common::arch::native::STACK_POINTER]
    }
}

/// Every thread of a process, stopped until this is dropped.
pub struct Stopped {
    pid: u32,
    threads: Vec<StoppedThread>,
    /// When the first thread was asked to stop, and how long stopping them
    /// all took.
    since: Instant,
    stopping: Duration,
    tracer: Tracer,
    _guard: MutexGuard<'static, ()>,
}

impl Stopped {
    /// Stops every thread of `pid`, including threads created while doing
    /// so, so that they can all be let go within `limit` of the first being
    /// asked to stop (see [`let_go_time`]). Fails if the process cannot be
    /// traced, saying why (see `Refusal`), if it has exited, if the pin that
    /// guards its pid says it has ended (see [`crate::target::unstoppable`]:
    /// asked before the first thread is stopped and once all are), if a
    /// thread did not stop in time, or with [`TooLong`] if stopping one more
    /// thread would leave too little time to let them go; the threads
    /// stopped then go on at once. A thread that exits in the meantime is left out, and
    /// so is one that had exited: the main thread of a program stays a
    /// zombie while its other threads run on.
    pub fn all(pid: u32, limit: Duration) -> Result<Stopped> {
        let guard = wait_lock();
        let (sent, stopped) = sync_channel(1);
        let (go, until_go) = sync_channel(1);
        let thread = std::thread::Builder::new()
            .name("mlv-stop".into())
            .spawn(move || trace(pid, limit, sent, until_go))
            .context("cannot start a thread to stop the program's threads")?;
        let mut tracer = Tracer { go: Some(go), thread: Some(thread) };
        match stopped.recv() {
            Ok((since, Ok(threads))) => {
                Ok(Stopped { pid, threads, since, stopping: since.elapsed(), tracer, _guard: guard })
            }
            Ok((since, Err(mut e))) => {
                let let_go = tracer.end(pid);
                if let Some(too_long) = e.downcast_mut::<TooLong>() {
                    too_long.stood = let_go.map_or_else(|| since.elapsed(), |t| t.saturating_duration_since(since));
                }
                Err(e)
            }
            Err(_) => {
                tracer.end(pid);
                Err(anyhow!("the thread that stops the program's threads ended"))
            }
        }
    }

    pub fn threads(&self) -> &[StoppedThread] {
        &self.threads
    }

    /// How long the program has been stopped: since its first thread was
    /// asked to stop.
    pub fn elapsed(&self) -> Duration {
        self.since.elapsed()
    }

    /// When the first thread was asked to stop.
    pub fn since(&self) -> Instant {
        self.since
    }

    /// How long letting the threads go is counted to take (see
    /// [`let_go_time`]): what a walk keeps of its time for it.
    pub fn let_go_time(&self) -> Duration {
        let_go_time(self.threads.len(), self.stopping)
    }

    /// Lets the threads go, and returns how long the program stood still:
    /// from its first thread asked to stop to its last let go.
    pub fn resume(mut self) -> Duration {
        match self.tracer.end(self.pid) {
            Some(last) => last.saturating_duration_since(self.since),
            None => self.since.elapsed(),
        }
    }
}

impl Drop for Stopped {
    fn drop(&mut self) {
        self.tracer.end(self.pid);
    }
}

/// The thread of memlive's that stops a program's threads, and lets them
/// go when told to. It is a thread of its own for each stop, which ends
/// with it: only the thread that attached to a thread may let it go, and
/// when it ends, the kernel lets go of every thread it still traces. Among
/// those, a thread interrupted that had not stopped by the deadline, one in
/// an uninterruptible wait, say: it would stop once the wait ended, and
/// stay stopped until its tracer let it go; and a thread that exited while
/// traced, which stays a zombie, and keeps its process from being reaped,
/// until its tracer waits for it.
struct Tracer {
    /// Dropped to let the threads go.
    go: Option<SyncSender<()>>,
    thread: Option<JoinHandle<Ended>>,
}

/// What the tracer returns when it ends: its own thread id, the threads it
/// could not let go, which the kernel lets go once it ends, and when it had
/// let the others go.
struct Ended {
    tracer: u32,
    held: Vec<u32>,
    let_go: Instant,
}

impl Tracer {
    /// Lets the threads go, and waits until the kernel has let go of those
    /// that the tracer could not, once it ended: a wait of a moment, which
    /// keeps the poller from taking the stop of such a thread, were it to
    /// stop meanwhile, for the program's exit (see [`WAIT_LOCK`]). The
    /// kernel lets go of them all at once (`exit_ptrace`, under one lock),
    /// so one seen let go tells for all: a program can have thousands.
    /// Returns when the tracer had let the threads go, the first time.
    fn end(&mut self, pid: u32) -> Option<Instant> {
        self.go.take();
        let Some(Ok(Ended { tracer, held, let_go })) = self.thread.take().map(|t| t.join()) else { return None };
        let deadline = Instant::now() + Duration::from_millis(100);
        for tid in held {
            loop {
                match traced_by(pid, tid) {
                    Some(t) if t == tracer && Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_micros(20))
                    }
                    Some(t) if t != tracer => return Some(let_go),
                    // It has exited, or the wait is over: the next.
                    _ => break,
                }
            }
        }
        Some(let_go)
    }
}

/// What the tracer of a stop does (see [`Tracer`]): it stops every thread
/// of `pid` so that they can be let go within `limit` of the first being asked
/// to stop, sends when that was, and the threads, or why it could not stop
/// them, and waits until told to let them go, or not if it could not; lets
/// them go, each with the signal it stopped for, if any; and says what it could
/// not let go, and when it was done.
fn trace(
    pid: u32,
    limit: Duration,
    sent: SyncSender<(Instant, Result<Vec<StoppedThread>>)>,
    go: Receiver<()>,
) -> Ended {
    // The program does not stand still for this look.
    let waits = Waits::of(pid, &task_ids(pid).unwrap_or_default());
    let since = Instant::now();
    let (mut attached, mut threads) = (Vec::new(), Vec::new());
    let result = stop_threads(pid, since, limit, &mut attached, &mut threads);
    let (stopped, stopping) = (result.is_ok(), since.elapsed());
    // The signal each thread seen stopped stopped for, by thread id: a
    // program can have thousands of threads, and each is looked up.
    let signals: HashMap<u32, i32> = threads.iter().map(|t| (t.tid, t.signal)).collect();
    let _ = sent.send((since, result.map(|()| threads)));
    // While the caller does what the program was stopped for, and as many as
    // there is time for.
    let time = |_: &&u32| since.elapsed() + let_go_time(signals.len(), stopping) < limit;
    let ends: HashMap<u32, End> =
        signals.keys().take_while(time).filter_map(|&tid| Some((tid, waits.end(pid, tid)?))).collect();
    if stopped {
        // A message, or the sender dropped.
        let _ = go.recv();
    }
    let mut held = Vec::new();
    for tid in attached {
        // A thread interrupted that had not been seen stopped may have
        // stopped since.
        let signal = match signals.get(&tid) {
            Some(&signal) => Some(signal),
            None => stop_signal(tid).inspect(|_| {
                read_registers(tid);
            }),
        };
        if let Some(end) = ends.get(&tid) {
            end.give(tid);
        }
        // SAFETY: detaching resumes the thread, delivering `signal` if one
        // arrived while it was stopped. One that is not stopped, or has
        // exited, cannot be let go (ESRCH): the kernel does once this
        // thread ends.
        let let_go = signal.is_some_and(|signal| unsafe {
            libc::ptrace(libc::PTRACE_DETACH, tid as libc::pid_t, 0, signal as libc::c_long) == 0
        });
        if !let_go {
            held.push(tid);
        }
    }
    let let_go = Instant::now();
    // SAFETY: gettid has no preconditions.
    Ended { tracer: unsafe { libc::gettid() } as u32, held, let_go }
}

/// Stops every thread of `pid` so that they can be let go within `limit`
/// of `since` (see [`Stopped::all`]): the threads attached go into
/// `attached`, those seen stopped into `threads`. The threads are looked up
/// by id in sets: a program can have thousands of them.
fn stop_threads(
    pid: u32,
    since: Instant,
    limit: Duration,
    attached: &mut Vec<u32>,
    threads: &mut Vec<StoppedThread>,
) -> Result<()> {
    // Whether `n` threads attached, `seen` of them seen stopped, could
    // still all be let go in time.
    let fits = |n: usize, seen: usize| {
        let stopping = since.elapsed();
        stopping + let_go_estimate(seen, n - seen, stopping) <= limit
    };
    // Not a process given the pid of one that ended (see
    // `target::Pin::guard`).
    if let Some(why) = crate::target::unstoppable(pid) {
        bail!("{why}");
    }
    // A wait of theirs would end too early: their calls have other numbers than those
    // that `interrupted` knows.
    if crate::mapped::runs_32_bits(pid) {
        bail!("this is a 32-bit program, and memlive can only stop 64-bit ones");
    }
    // The threads attached, those seen stopped, and those found to have
    // exited, which are not tried again.
    let (mut tried, mut seen): (HashSet<u32>, HashSet<u32>) = (HashSet::new(), HashSet::new());
    // A thread that was not stopped yet may create another: list the
    // threads again until no new one appears.
    loop {
        let mut new = 0;
        let tids = task_ids(pid)?;
        let listed = tids.len();
        for tid in tids {
            if tried.contains(&tid) {
                continue;
            }
            if !fits(attached.len() + 1, seen.len()) {
                return Err(TooLong { threads: listed.max(attached.len() + 1), limit, stood: Duration::ZERO }.into());
            }
            // SAFETY: plain ptrace requests on a thread id.
            if unsafe { libc::ptrace(libc::PTRACE_SEIZE, tid as libc::pid_t, 0, 0) } != 0 {
                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    // It exited.
                    Some(libc::ESRCH) => continue,
                    // Not only a lack of permission.
                    Some(libc::EPERM) => match Refusal::of(pid, tid) {
                        Refusal::Exited => {
                            tried.insert(tid);
                            continue;
                        }
                        refusal => bail!("{refusal}"),
                    },
                    _ => bail!("stopping thread {tid}: {err}"),
                }
            }
            attached.push(tid);
            tried.insert(tid);
            // SAFETY: as above.
            unsafe { libc::ptrace(libc::PTRACE_INTERRUPT, tid as libc::pid_t, 0, 0) };
            new += 1;
        }
        if new == 0 {
            break;
        }
        let n = attached.len();
        let waiting: Vec<u32> = attached.iter().copied().filter(|t| !seen.contains(t)).collect();
        for tid in waiting {
            let n_seen = seen.len();
            if let Some(t) = wait_stopped(pid, tid, &|| fits(n, n_seen))? {
                threads.push(t);
            }
            seen.insert(tid);
        }
    }
    // Every thread had exited, or did meanwhile: the process is a zombie
    // that its parent has not reaped yet, or it is ending.
    if threads.is_empty() {
        bail!("the process has exited");
    }
    // Asked again with the threads held: had the process ended before
    // they were stopped, they may be another process's, let go at once as
    // `trace` is told they could not be stopped.
    if let Some(why) = crate::target::unstoppable(pid) {
        bail!("{why}");
    }
    Ok(())
}

/// The threads of `pid`.
fn task_ids(pid: u32) -> Result<Vec<u32>> {
    let dir = std::fs::read_dir(format!("/proc/{pid}/task"))?;
    Ok(dir.flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect())
}

/// Why the kernel would not let a thread be traced. `PTRACE_SEIZE` fails
/// with EPERM, the error of a lack of permission, for two more reasons
/// (`ptrace_attach` in the kernel's kernel/ptrace.c): the thread has exited
/// (its exit state is set: it is a zombie, as a program that has ended is
/// until its parent reaps it, and as the main thread of a program is while
/// its other threads run on), or it has a tracer already (a debugger,
/// strace, or a thread of memlive itself: an attachment belongs to the one
/// thread that made it). Told apart by the thread's state and tracer as
/// `/proc` shows them once the kernel has refused.
#[derive(Debug, PartialEq)]
pub(crate) enum Refusal {
    /// The thread has exited: nothing of it is left to stop.
    Exited,
    /// The thread has a tracer already: the thread's id, its tracer's
    /// thread id and name, and whether the tracer is a thread of memlive.
    Traced { tid: u32, tracer: u32, name: String, own: bool },
    /// Neither: the kernel does not let memlive trace the thread.
    Denied,
}

impl Refusal {
    /// Why thread `tid` of process `pid` could not be traced (its
    /// `PTRACE_SEIZE` failed with EPERM).
    pub(crate) fn of(pid: u32, tid: u32) -> Refusal {
        // Gone from /proc meanwhile: it had exited.
        let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/task/{tid}/status")) else {
            return Refusal::Exited;
        };
        let field = |name: &str| status.lines().find_map(|l| l.strip_prefix(name)).map_or("", str::trim);
        // "Z (zombie)", or "X (dead)" while the kernel takes it away.
        if field("State:").starts_with(['Z', 'X']) {
            return Refusal::Exited;
        }
        // The tracer's thread id, 0 for none.
        match field("TracerPid:").parse::<u32>() {
            Ok(tracer) if tracer != 0 => {
                let name = std::fs::read_to_string(format!("/proc/{tracer}/comm")).unwrap_or_default();
                Refusal::Traced {
                    tid,
                    tracer,
                    // The program's own text.
                    name: mlv_core::text::printable(name.trim_end()).into_owned(),
                    own: std::path::Path::new(&format!("/proc/self/task/{tracer}")).exists(),
                }
            }
            _ => Refusal::Denied,
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::Exited => write!(f, "the process has exited"),
            Refusal::Traced { tid, tracer, name, own: true } => {
                write!(f, "thread {tid} of the program is still traced by thread {tracer} ({name}) of memlive itself")
            }
            Refusal::Traced { tid, tracer, name, own: false } => write!(
                f,
                "thread {tid} of the program is already traced by {name} (thread {tracer}), for example a debugger \
                 or strace, and Linux allows only one at a time"
            ),
            // SAFETY: geteuid has no preconditions.
            Refusal::Denied if unsafe { libc::geteuid() } == 0 => {
                let scope = std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope").unwrap_or_default();
                if scope.trim() == "3" {
                    write!(
                        f,
                        "memlive may not stop the program: kernel.yama.ptrace_scope is 3, so no process may trace \
                         another one, not even as root"
                    )
                } else {
                    write!(
                        f,
                        "memlive may not stop the program, even as root: it does not have CAP_SYS_PTRACE (for \
                         example in a container), or a security module such as AppArmor or SELinux forbids it"
                    )
                }
            }
            Refusal::Denied => {
                write!(f, "memlive may not stop the program (this needs root, or a program that memlive started)")
            }
        }
    }
}

/// Waits until thread `tid` of `pid`, which was interrupted, is stopped,
/// and reads its registers, for as long as `in_time` holds. `None` if it
/// exited first: a thread that exits while traced stays a zombie until its
/// tracer waits for it or ends, which the kernel shows in its state.
fn wait_stopped(pid: u32, tid: u32, in_time: &dyn Fn() -> bool) -> Result<Option<StoppedThread>> {
    loop {
        if let Some(t) = stop_of(tid) {
            return Ok(Some(t));
        }
        if !matches!(thread_state(pid, tid), Some(state) if state != 'Z' && state != 'X') {
            return Ok(None);
        }
        if !in_time() {
            bail!("thread {tid} of the program did not stop in time");
        }
        std::thread::sleep(Duration::from_micros(200));
    }
}

/// Thread `tid`, attached, if it is stopped: its registers, and the signal
/// it stopped for. Never waits.
fn stop_of(tid: u32) -> Option<StoppedThread> {
    stop_signal(tid).map(|_| read_thread(tid))
}

/// The signal thread `tid`, attached, stopped for, if it is stopped: 0 for
/// a stop for the interrupt, or a group stop, as [`read_thread`] tells it.
/// One system call. Never waits.
fn stop_signal(tid: u32) -> Option<i32> {
    // SAFETY: siginfo_t is plain data, which waitid fills.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // Stopped threads only: an exit status is never collected here.
    // SAFETY: valid out-parameter.
    let r = unsafe {
        libc::waitid(libc::P_PID, tid as libc::id_t, &mut info, libc::WSTOPPED | libc::WNOHANG | libc::__WALL)
    };
    // SAFETY: si_pid is valid for the CLD_* codes waitid reports.
    if r != 0 || unsafe { info.si_pid() } == 0 {
        return None;
    }
    // What the thread stopped with (the kernel's `exit_code`): a signal on
    // its way to it, or, for the interrupt and for a group stop, the event
    // PTRACE_EVENT_STOP above the lowest 8 bits, and nothing to deliver.
    // SAFETY: si_status is valid for the CLD_* codes waitid reports.
    let status = unsafe { info.si_status() };
    Some(if status >> 8 == 0 { status & 0x7f } else { 0 })
}

/// The state letter of thread `tid` of `pid` ('Z' for a zombie), if it is
/// still there.
pub(crate) fn thread_state(pid: u32, tid: u32) -> Option<char> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/task/{tid}/stat")).ok()?;
    stat.rsplit_once(") ")?.1.chars().next()
}

/// The thread id of the tracer of thread `tid` of `pid`, 0 for none, if it
/// is still there.
pub(crate) fn traced_by(pid: u32, tid: u32) -> Option<u32> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/task/{tid}/status")).ok()?;
    status.lines().find_map(|l| l.strip_prefix("TracerPid:"))?.trim().parse().ok()
}

/// The general registers of a stopped thread, its instruction pointer and
/// its thread pointer. A system call that the stop ended is made again once the
/// thread goes on (see [`crate::interrupted`]).
#[cfg(target_arch = "x86_64")]
fn read_registers(tid: u32) -> ([u64; REGISTER_NAMES.len()], u64, u64) {
    // SAFETY: plain data, filled by the request below.
    let mut regs: libc::user_regs_struct = unsafe { std::mem::zeroed() };
    // SAFETY: the thread is stopped under our ptrace; a valid out-parameter.
    unsafe {
        libc::ptrace(libc::PTRACE_GETREGS, tid as libc::pid_t, 0, &mut regs as *mut libc::user_regs_struct);
    }
    crate::interrupted::make_again(tid, &mut regs);
    let r = &regs;
    let gprs =
        [r.rax, r.rbx, r.rcx, r.rdx, r.rsi, r.rdi, r.rbp, r.rsp, r.r8, r.r9, r.r10, r.r11, r.r12, r.r13, r.r14, r.r15];
    (gprs, r.rip, r.fs_base)
}

/// The general registers of a stopped thread, its instruction pointer and
/// its thread pointer: the registers in the kernel's `user_pt_regs` (x0 to
/// x30, sp, pc, pstate), the thread pointer in its own set.
#[cfg(target_arch = "aarch64")]
fn read_registers(tid: u32) -> ([u64; REGISTER_NAMES.len()], u64, u64) {
    /// The register set of `tpidr_el0` (the kernel's `NT_ARM_TLS`).
    const NT_ARM_TLS: usize = 0x401;
    let mut regs = [0u64; 34];
    let mut tp = 0u64;
    for (set, data, len) in [
        (libc::NT_PRSTATUS as usize, regs.as_mut_ptr(), std::mem::size_of_val(&regs)),
        (NT_ARM_TLS, &mut tp as *mut u64, 8),
    ] {
        let mut iov = libc::iovec { iov_base: data.cast(), iov_len: len };
        // SAFETY: the thread is stopped under our ptrace; the vector names
        // a buffer of its length, which the kernel fills at most.
        unsafe {
            libc::ptrace(libc::PTRACE_GETREGSET, tid as libc::pid_t, set, &mut iov as *mut libc::iovec);
        }
    }
    let mut gprs = [0u64; REGISTER_NAMES.len()];
    gprs.copy_from_slice(&regs[..32]);
    (gprs, regs[32], tp)
}

/// The registers of a stopped thread, and the signal it stopped for if it
/// was a signal rather than the interrupt.
fn read_thread(tid: u32) -> StoppedThread {
    let (regs, ip, tp) = read_registers(tid);
    // SAFETY: plain data, filled by the request below.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // A stop for the interrupt reports SIGTRAP with PTRACE_EVENT_STOP in
    // the code; a group stop (someone sent SIGSTOP) has no signal
    // information at all. Anything else is a signal on its way to the
    // thread, to be delivered when it resumes.
    // SAFETY: as above.
    let got =
        unsafe { libc::ptrace(libc::PTRACE_GETSIGINFO, tid as libc::pid_t, 0, &mut info as *mut libc::siginfo_t) };
    let interrupt = info.si_signo == libc::SIGTRAP && (info.si_code >> 8) == libc::PTRACE_EVENT_STOP;
    let signal = if got == 0 && !interrupt { info.si_signo } else { 0 };
    StoppedThread { tid, tp, ip, regs, signal }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A child process of the test, which the test may trace (where
    /// ptrace_scope is 1, a process may trace its descendants): killed and
    /// reaped when dropped, unless it was.
    pub(crate) struct Child(pub(crate) u32);

    impl Child {
        /// Whether it could be reaped within `limit`: its exit status taken.
        fn reaped_within(&self, limit: Duration) -> bool {
            let deadline = Instant::now() + limit;
            loop {
                // SAFETY: waits for the test's own child, without blocking.
                let r =
                    unsafe { libc::waitpid(self.0 as libc::pid_t, std::ptr::null_mut(), libc::WNOHANG | libc::__WALL) };
                if r == self.0 as libc::pid_t || r < 0 {
                    return true;
                }
                if Instant::now() > deadline {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }

    impl Drop for Child {
        fn drop(&mut self) {
            // SAFETY: kills the test's own child.
            unsafe { libc::kill(self.0 as libc::pid_t, libc::SIGKILL) };
            // Not for ever: a thread of it still traced would keep it from
            // being reaped.
            self.reaped_within(Duration::from_secs(2));
        }
    }

    /// Waits at most 10 s for `ready` to hold.
    pub(crate) fn until(what: &str, ready: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !ready() {
            assert!(Instant::now() < deadline, "{what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// A thread of the child below that waits for ever: system calls only.
    extern "C" fn wait_forever(_: *mut libc::c_void) -> libc::c_int {
        loop {
            // SAFETY: ppoll on no descriptors, without a time limit, returns
            // only for a signal.
            unsafe { libc::syscall(libc::SYS_ppoll, 0usize, 0usize, 0usize, 0usize, 0usize) };
        }
    }

    /// A child whose main thread has ended (a plain `exit` system call ends
    /// the calling thread only) while a second thread waits for ever: the
    /// kernel keeps the main thread as a zombie until the whole process
    /// ends.
    fn child_without_main_thread() -> Child {
        const STACK: usize = 64 * 1024;
        // SAFETY: the child makes system calls only, as a child of a process
        // of several threads may, and never returns.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork: {}", io::Error::last_os_error());
        if pid == 0 {
            unsafe {
                let stack = libc::mmap(
                    std::ptr::null_mut(),
                    STACK,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_STACK,
                    -1,
                    0,
                );
                let flags = libc::CLONE_VM
                    | libc::CLONE_FS
                    | libc::CLONE_FILES
                    | libc::CLONE_SIGHAND
                    | libc::CLONE_THREAD
                    | libc::CLONE_SYSVSEM;
                if stack == libc::MAP_FAILED
                    || libc::clone(wait_forever, stack.cast::<u8>().add(STACK).cast(), flags, std::ptr::null_mut()) < 0
                {
                    libc::_exit(1);
                }
                libc::syscall(libc::SYS_exit, 0);
                libc::_exit(1);
            }
        }
        let child = Child(pid as u32);
        until("the child's main thread ends, its other thread running", || {
            thread_state(child.0, child.0) == Some('Z') && task_ids(child.0).is_ok_and(|t| t.len() == 2)
        });
        child
    }

    /// Letting threads go is counted by its system calls, one for a thread seen
    /// stopped and two for one not, or by what the stop's system calls took, on a
    /// slower machine.
    #[test]
    fn letting_go_is_counted_by_its_system_calls_or_by_how_long_stopping_took() {
        let ms = Duration::from_millis;
        // To within a microsecond: counted in floating point.
        let near = |a: Duration, b: Duration| assert!(a.abs_diff(b) < Duration::from_micros(1), "{a:?} != {b:?}");
        // 1 000 threads seen stopped: 8 ms; stopping them took 1 ms.
        near(let_go_estimate(1000, 0, ms(1)), ms(5) + ms(8));
        // 1 000 not seen stopped: twice as many calls.
        near(let_go_estimate(0, 1000, ms(1)), ms(5) + ms(16));
        // Stopping 1 000 threads took 100 ms, five calls each, 20 ms a call for
        // them all: letting one go wakes it, and counts for three.
        near(let_go_estimate(1000, 0, ms(100)), ms(5) + ms(60));
        // Attaching and interrupting them took 100 ms: two calls each, as
        // many as letting them go, which count twice.
        near(let_go_estimate(0, 1000, ms(100)), ms(5) + ms(200));
        near(let_go_estimate(0, 0, ms(100)), ms(5));
        near(let_go_time(1000, ms(1)), let_go_estimate(1000, 0, ms(1)));
    }

    /// The kernel refuses to trace a thread that has exited with the error
    /// of a lack of permission (EPERM): here the main thread of a child of
    /// the test, which the test may trace, left a zombie while another
    /// thread runs on. That thread is stopped and the main thread left out,
    /// rather than the stop refused as not allowed.
    #[test]
    fn a_main_thread_that_ended_is_left_out() {
        let child = child_without_main_thread();
        let stopped = Stopped::all(child.0, Duration::from_secs(2)).expect("the running thread is stopped");
        let tids: Vec<u32> = stopped.threads().iter().map(|t| t.tid).collect();
        assert_eq!(tids.len(), 1, "{tids:?}");
        assert_ne!(tids[0], child.0, "the zombie main thread is left out");
    }

    /// A program that has ended but that its parent has not reaped yet (a
    /// zombie: the walk at attach meets one when the program ends just
    /// after memlive starts) cannot be stopped because it has exited, which
    /// is what is said, rather than that stopping it is not allowed.
    #[test]
    fn a_program_that_ended_is_said_to_have_exited() {
        // SAFETY: the child only exits.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork: {}", io::Error::last_os_error());
        if pid == 0 {
            // SAFETY: ends the child at once.
            unsafe { libc::_exit(0) };
        }
        let child = Child(pid as u32);
        until("the child ends", || thread_state(child.0, child.0) == Some('Z'));
        let Err(e) = Stopped::all(child.0, Duration::from_secs(2)) else { panic!("a zombie's threads were stopped") };
        assert_eq!(format!("{e:#}"), "the process has exited");
    }

    /// A thread that has a tracer already, here another thread of the test
    /// as one of memlive's would be (an attachment belongs to the thread
    /// that made it), is said to be traced, not that stopping it is not
    /// allowed.
    #[test]
    fn a_thread_traced_already_is_said_to_be() {
        // SAFETY: the child makes system calls only and never returns.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork: {}", io::Error::last_os_error());
        if pid == 0 {
            loop {
                // SAFETY: waits for a signal.
                unsafe { libc::pause() };
            }
        }
        let child = Child(pid as u32);
        let (seized_tx, seized) = std::sync::mpsc::channel();
        let (done, done_rx) = std::sync::mpsc::channel::<()>();
        let tracer = std::thread::spawn(move || {
            // SAFETY: attaches to the test's own child without stopping it;
            // the kernel detaches it when this thread ends.
            let r = unsafe { libc::ptrace(libc::PTRACE_SEIZE, pid, 0, 0) };
            seized_tx.send((r, io::Error::last_os_error().to_string())).unwrap();
            let _ = done_rx.recv();
        });
        let (r, err) = seized.recv().unwrap();
        assert_eq!(r, 0, "the other thread attached: {err}");
        let result = Stopped::all(child.0, Duration::from_secs(2)).map(|_| ());
        done.send(()).unwrap();
        tracer.join().unwrap();
        let text = format!("{:#}", result.expect_err("a thread traced by another was stopped"));
        assert!(text.contains(&format!("thread {} of the program is still traced", child.0)), "{text}");
        assert!(text.contains("of memlive itself"), "{text}");
    }

    /// A child that waits in a system call nothing can interrupt but the
    /// end of a child of its own, which it starts with CLONE_VFORK (its
    /// parent waits until it ends or executes a program) and which sleeps
    /// for `sleep` first: the child's one thread cannot stop until then.
    pub(crate) fn child_in_vfork(sleep: Duration) -> Child {
        // SAFETY: the child makes system calls only, as a child of a process
        // of several threads may, and never returns.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork: {}", io::Error::last_os_error());
        if pid == 0 {
            unsafe {
                // Its own copy of the memory (no CLONE_VM), on the stack it
                // returns to: the grandchild sleeps and ends.
                let flags = (libc::CLONE_VFORK | libc::SIGCHLD) as libc::c_ulong;
                if libc::syscall(libc::SYS_clone, flags, 0usize, 0usize, 0usize, 0usize) == 0 {
                    let t =
                        libc::timespec { tv_sec: sleep.as_secs() as libc::time_t, tv_nsec: sleep.subsec_nanos() as _ };
                    libc::syscall(libc::SYS_nanosleep, &t as *const libc::timespec, 0usize);
                    libc::_exit(0);
                }
                loop {
                    libc::syscall(libc::SYS_ppoll, 0usize, 0usize, 0usize, 0usize, 0usize);
                }
            }
        }
        let child = Child(pid as u32);
        // 'D': a wait the kernel lets nothing interrupt but a fatal signal.
        until("the child waits for its own", || thread_state(child.0, child.0) == Some('D'));
        child
    }

    /// A child that makes a system call, and what the call returned: 0 while it
    /// is in the call.
    #[cfg(target_arch = "x86_64")]
    struct Calling {
        child: Child,
        returned: &'static std::sync::atomic::AtomicI64,
    }

    #[cfg(target_arch = "x86_64")]
    impl Calling {
        /// Returns once the child sleeps in system call `nr`. The child has a
        /// handler for SIGUSR1.
        fn child(nr: libc::c_long, args: [usize; 6]) -> Calling {
            extern "C" fn handler(_: libc::c_int) {}
            // SAFETY: a new page, shared with the child, which is left mapped.
            // The child makes system calls only, as a child of a process of
            // several threads may, and never returns.
            unsafe {
                let (prot, flags) = (libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED | libc::MAP_ANONYMOUS);
                let page = libc::mmap(std::ptr::null_mut(), 4096, prot, flags, -1, 0);
                assert_ne!(page, libc::MAP_FAILED);
                let returned = &*(page as *const std::sync::atomic::AtomicI64);
                let pid = libc::fork();
                assert!(pid >= 0, "fork: {}", io::Error::last_os_error());
                if pid == 0 {
                    libc::signal(libc::SIGUSR1, handler as *const () as usize);
                    let [a, b, c, d, e, f] = args;
                    let r = match libc::syscall(nr, a, b, c, d, e, f) {
                        -1 => -i64::from(*libc::__errno_location()),
                        r => r,
                    };
                    returned.store(r, std::sync::atomic::Ordering::SeqCst);
                    loop {
                        libc::pause();
                    }
                }
                let child = Child(pid as u32);
                until("the child waits", || thread_state(child.0, child.0) == Some('S'));
                Calling { child, returned }
            }
        }

        /// Stops the child for a moment, `meanwhile` run while it is stopped, and
        /// returns what the call has returned a little later.
        fn stopped(&self, meanwhile: impl Fn()) -> i64 {
            let stopped = Stopped::all(self.child.0, Duration::from_secs(2)).expect("stopping the child");
            meanwhile();
            drop(stopped);
            std::thread::sleep(Duration::from_millis(20));
            self.returned.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    /// The kernel ends some waits with EINTR when their thread is stopped, which
    /// a program without signal handlers has no reason to expect. They go on
    /// after a stop as if there had been none.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn a_wait_goes_on_after_a_stop() {
        let mut event = [0u8; 16];
        let set = 1u64 << (libc::SIGUSR2 - 1);
        // SAFETY: new descriptors, which the test's process closes as it ends.
        let (epoll, sockets) = unsafe {
            let mut two = [0; 2];
            assert_eq!(libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, two.as_mut_ptr()), 0);
            let limit = libc::timeval { tv_sec: 60, tv_usec: 0 };
            let (at, len) = ((&raw const limit).cast(), size_of_val(&limit) as libc::socklen_t);
            assert_eq!(libc::setsockopt(two[0], libc::SOL_SOCKET, libc::SO_RCVTIMEO, at, len), 0);
            (libc::epoll_create1(libc::EPOLL_CLOEXEC), two)
        };
        let to = event.as_mut_ptr() as usize;
        let calls = [
            ("epoll_wait", libc::SYS_epoll_wait, [epoll as usize, to, 1, -1isize as usize, 0, 0]),
            ("epoll_wait for a minute", libc::SYS_epoll_wait, [epoll as usize, to, 1, 60_000, 0, 0]),
            ("rt_sigtimedwait", libc::SYS_rt_sigtimedwait, [&raw const set as usize, 0, 0, 8, 0, 0]),
            ("read of a socket with a time limit", libc::SYS_read, [sockets[0] as usize, to, 1, 0, 0, 0]),
        ];
        for (what, nr, args) in calls {
            let calling = Calling::child(nr, args);
            assert_eq!([(); 2].map(|()| calling.stopped(|| ())), [0; 2], "{what} returned after a stop");
        }
    }

    /// A signal with a handler ends such a wait, as it does without memlive, also
    /// if it comes while the thread is stopped.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn a_handler_ends_a_wait_after_a_stop() {
        let mut event = [0u8; 16];
        // SAFETY: a new descriptor, which the test's process closes as it ends.
        let epoll = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) } as usize;
        let calling =
            Calling::child(libc::SYS_epoll_wait, [epoll, event.as_mut_ptr() as usize, 1, -1isize as usize, 0, 0]);
        // SAFETY: a signal to the test's own child, which has a handler for it.
        let signal = || assert_eq!(unsafe { libc::kill(calling.child.0 as libc::pid_t, libc::SIGUSR1) }, 0);
        assert_eq!(calling.stopped(signal), -i64::from(libc::EINTR));
    }

    /// A thread that does not stop in time, here one waiting for its own
    /// child started with CLONE_VFORK, which the kernel stops only once
    /// that wait ends: the stop fails, and the thread, once its wait ends,
    /// is neither stopped nor traced. If only the threads seen stopped were
    /// let go, that one, still attached, would stop once its wait ends, and
    /// stay stopped as long as the thread that attached to it lives (the
    /// heap walker's, for the whole session).
    ///
    /// A stop counts its time from before it lists the threads. Given
    /// 50 ms for one thread, it gives up before attaching it once about 15 ms
    /// have passed: that time, 5 ms of letting go and twice that time again
    /// must fit in the 50. A loaded machine can stall its thread, or its
    /// reads of /proc, that long. The stop then fails with [`TooLong`], which
    /// a stop of a program of one thread says only before attaching it, and
    /// the thread under test is never reached. The test tries again with a
    /// new child, three times at most.
    #[test]
    fn a_thread_that_does_not_stop_in_time_is_let_go() {
        let mut tries = Vec::new();
        for _ in 0..3 {
            let child = child_in_vfork(Duration::from_millis(300));
            let begun = Instant::now();
            let Err(e) = Stopped::all(child.0, Duration::from_millis(50)) else {
                panic!("a thread in a wait nothing interrupts was stopped")
            };
            let text = format!("{e:#}");
            if e.is::<TooLong>() {
                tries.push(text);
                continue;
            }
            assert!(text.contains("did not stop in time"), "{text}");
            assert!(begun.elapsed() < Duration::from_millis(250), "the stop took {:?}", begun.elapsed());
            until("the wait for the grandchild ends", || thread_state(child.0, child.0) != Some('D'));
            std::thread::sleep(Duration::from_millis(50));
            assert_eq!(thread_state(child.0, child.0), Some('S'), "the thread goes on");
            assert_eq!(traced_by(child.0, child.0), Some(0), "the thread is traced still");
            return;
        }
        panic!("every stop gave up before attaching the thread: {tries:?}");
    }

    /// A program killed while its threads are stopped: its threads end
    /// while traced, and the kernel keeps a thread that ends so, but for
    /// the main one, until its tracer waits for it, the process with it.
    /// Its parent, here the test, can reap it once the stop ends. Letting
    /// those threads go fails, so without a tracer that ends with the stop,
    /// the process could not be reaped as long as the thread that stopped
    /// it lives.
    #[test]
    fn a_program_killed_while_stopped_can_be_reaped() {
        let child = child_without_main_thread();
        let stopped = Stopped::all(child.0, Duration::from_secs(2)).expect("the running thread is stopped");
        // SAFETY: kills the test's own child.
        unsafe { libc::kill(child.0 as libc::pid_t, libc::SIGKILL) };
        let tid = stopped.threads()[0].tid;
        until("the stopped thread ends", || matches!(thread_state(child.0, tid), Some('Z' | 'X') | None));
        drop(stopped);
        assert!(child.reaped_within(Duration::from_secs(1)), "the program could not be reaped");
    }
}
