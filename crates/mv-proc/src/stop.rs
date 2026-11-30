//! Stopping every thread of a process for a moment, so that the heap walker
//! reads the allocator's records while nothing changes them.
//!
//! The threads are stopped with ptrace: `PTRACE_SEIZE` attaches without
//! stopping, `PTRACE_INTERRUPT` then stops the thread. Neither the program
//! nor its parent can tell, unlike with `SIGSTOP`, which a shell takes for
//! a job being stopped from the terminal. ptrace needs the same permission
//! as reading the program's memory: root, or a program mviewer launched.
//!
//! The stops are collected with `waitid` for stopped threads only, which
//! never collects an exit status: that of a launched program belongs to
//! the poller, which reaps it. In turn the poller must not wait while
//! threads are stopped, because a plain wait for a child also reports the
//! ptrace stops of its threads to any thread of mviewer; both take
//! [`WAIT_LOCK`].

use std::io;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};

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
    /// Its thread pointer (the base of the `fs` segment), from which its
    /// thread-local variables are found.
    pub fs_base: u64,
    pub ip: u64,
    /// The general registers, in the order of [`REGISTER_NAMES`]; `rsp`,
    /// the stack pointer, is the eighth.
    pub regs: [u64; 16],
    /// A signal that arrived for it while it was being stopped, to deliver
    /// when it resumes.
    pub(crate) signal: i32,
}

/// Names of [`StoppedThread::regs`].
pub const REGISTER_NAMES: [&str; 16] =
    ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];

impl StoppedThread {
    pub fn sp(&self) -> u64 {
        self.regs[7]
    }
}

/// Every thread of a process, stopped until this is dropped.
pub struct Stopped {
    threads: Vec<StoppedThread>,
    /// Threads attached but not (yet) seen stopped, which are detached too.
    attached: Vec<u32>,
    since: Instant,
    _guard: MutexGuard<'static, ()>,
}

impl Stopped {
    /// Stops every thread of `pid`, including threads created while doing
    /// so. Fails if the process cannot be traced; a thread that exits in
    /// the meantime is left out.
    pub fn all(pid: u32, timeout: Duration) -> Result<Stopped> {
        let guard = wait_lock();
        let mut stopped = Stopped { threads: Vec::new(), attached: Vec::new(), since: Instant::now(), _guard: guard };
        let deadline = Instant::now() + timeout;
        // A thread that was not stopped yet may create another: list the
        // threads again until no new one appears.
        loop {
            let mut new = 0;
            for tid in task_ids(pid)? {
                if stopped.attached.contains(&tid) {
                    continue;
                }
                // SAFETY: plain ptrace requests on a thread id.
                if unsafe { libc::ptrace(libc::PTRACE_SEIZE, tid as libc::pid_t, 0, 0) } != 0 {
                    let err = io::Error::last_os_error();
                    match err.raw_os_error() {
                        // It exited.
                        Some(libc::ESRCH) => continue,
                        Some(libc::EPERM) => {
                            bail!(
                                "not allowed to stop the program's threads (this needs root, or a program started by mviewer)"
                            )
                        }
                        _ => bail!("stopping thread {tid}: {err}"),
                    }
                }
                stopped.attached.push(tid);
                // SAFETY: as above.
                unsafe { libc::ptrace(libc::PTRACE_INTERRUPT, tid as libc::pid_t, 0, 0) };
                new += 1;
            }
            if new == 0 {
                break;
            }
            let waiting: Vec<u32> =
                stopped.attached.iter().copied().filter(|t| !stopped.threads.iter().any(|s| s.tid == *t)).collect();
            for tid in waiting {
                if let Some(t) = wait_stopped(tid, deadline)? {
                    stopped.threads.push(t);
                }
            }
        }
        stopped.since = Instant::now();
        Ok(stopped)
    }

    pub fn threads(&self) -> &[StoppedThread] {
        &self.threads
    }

    /// How long the threads have been stopped.
    pub fn elapsed(&self) -> Duration {
        self.since.elapsed()
    }
}

impl Drop for Stopped {
    fn drop(&mut self) {
        for &tid in &self.attached {
            let signal = self.threads.iter().find(|t| t.tid == tid).map_or(0, |t| t.signal);
            // SAFETY: detaching resumes the thread, delivering `signal` if
            // one arrived while it was stopped. A thread that exited is gone
            // already (ESRCH), which is fine.
            unsafe { libc::ptrace(libc::PTRACE_DETACH, tid as libc::pid_t, 0, signal as libc::c_long) };
        }
    }
}

/// The threads of `pid`.
fn task_ids(pid: u32) -> Result<Vec<u32>> {
    let dir = std::fs::read_dir(format!("/proc/{pid}/task"))?;
    Ok(dir.flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect())
}

/// Waits until `tid`, which was interrupted, is stopped, and reads its
/// registers. `None` if it exited first.
fn wait_stopped(tid: u32, deadline: Instant) -> Result<Option<StoppedThread>> {
    loop {
        // SAFETY: siginfo_t is plain data, which waitid fills.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // Stopped threads only: an exit status is never collected here.
        // SAFETY: valid out-parameter.
        let r = unsafe {
            libc::waitid(libc::P_PID, tid as libc::id_t, &mut info, libc::WSTOPPED | libc::WNOHANG | libc::__WALL)
        };
        // SAFETY: si_pid is valid for the CLD_* codes waitid reports.
        if r == 0 && unsafe { info.si_pid() } != 0 {
            return Ok(Some(read_thread(tid)));
        }
        if r != 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD) {
            return Ok(None);
        }
        if !std::path::Path::new(&format!("/proc/{tid}")).exists() {
            return Ok(None);
        }
        if Instant::now() > deadline {
            bail!("thread {tid} did not stop in time");
        }
        std::thread::sleep(Duration::from_micros(200));
    }
}

/// The registers of a stopped thread, and the signal it stopped for if it
/// was a signal rather than the interrupt.
fn read_thread(tid: u32) -> StoppedThread {
    // SAFETY: plain data, filled by the requests below.
    let mut regs: libc::user_regs_struct = unsafe { std::mem::zeroed() };
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // SAFETY: the thread is stopped under our ptrace; valid out-parameters.
    unsafe {
        libc::ptrace(libc::PTRACE_GETREGS, tid as libc::pid_t, 0, &mut regs as *mut libc::user_regs_struct);
    }
    // A stop for the interrupt reports SIGTRAP with PTRACE_EVENT_STOP in
    // the code; a group stop (someone sent SIGSTOP) has no signal
    // information at all. Anything else is a signal on its way to the
    // thread, to be delivered when it resumes.
    // SAFETY: as above.
    let got =
        unsafe { libc::ptrace(libc::PTRACE_GETSIGINFO, tid as libc::pid_t, 0, &mut info as *mut libc::siginfo_t) };
    let interrupt = info.si_signo == libc::SIGTRAP && (info.si_code >> 8) == libc::PTRACE_EVENT_STOP;
    let signal = if got == 0 && !interrupt { info.si_signo } else { 0 };
    let r = &regs;
    let gprs =
        [r.rax, r.rbx, r.rcx, r.rdx, r.rsi, r.rdi, r.rbp, r.rsp, r.r8, r.r9, r.r10, r.r11, r.r12, r.r13, r.r14, r.r15];
    StoppedThread { tid, fs_base: regs.fs_base, ip: regs.rip, regs: gprs, signal }
}
