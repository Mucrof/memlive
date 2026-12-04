//! Stopping every thread of a process for a moment, so that the heap walker
//! reads the allocator's records while nothing changes them.
//!
//! The threads are stopped with ptrace: `PTRACE_SEIZE` attaches without
//! stopping, `PTRACE_INTERRUPT` then stops the thread. Neither the program
//! nor its parent can tell, unlike with `SIGSTOP`, which a shell takes for
//! a job being stopped from the terminal. ptrace needs the same permission
//! as reading the program's memory: root, or a program mviewer launched.
//! The kernel refuses with the error of a lack of permission (EPERM) for
//! two more reasons, which `Refusal` tells apart: a thread that has
//! exited, and a thread that has a tracer already.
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
pub use mv_core::pointers::REGISTER_NAMES;

impl StoppedThread {
    pub fn sp(&self) -> u64 {
        self.regs[mv_core::pointers::STACK_POINTER]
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
    /// so. Fails if the process cannot be traced, saying why (see
    /// `Refusal`), or if it has exited. A thread that exits in the
    /// meantime is left out, and so is one that had exited: the main thread
    /// of a program stays a zombie while its other threads run on.
    pub fn all(pid: u32, timeout: Duration) -> Result<Stopped> {
        let guard = wait_lock();
        let mut stopped = Stopped { threads: Vec::new(), attached: Vec::new(), since: Instant::now(), _guard: guard };
        let deadline = Instant::now() + timeout;
        // Threads found to have exited, which are not tried again.
        let mut exited: Vec<u32> = Vec::new();
        // A thread that was not stopped yet may create another: list the
        // threads again until no new one appears.
        loop {
            let mut new = 0;
            for tid in task_ids(pid)? {
                if stopped.attached.contains(&tid) || exited.contains(&tid) {
                    continue;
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
                                exited.push(tid);
                                continue;
                            }
                            refusal => bail!("{refusal}"),
                        },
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
        // Every thread had exited, or did meanwhile: the process is a zombie
        // that its parent has not reaped yet, or it is ending.
        if stopped.threads.is_empty() {
            bail!("the process has exited");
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

/// Why the kernel would not let a thread be traced. `PTRACE_SEIZE` fails
/// with EPERM, the error of a lack of permission, for two more reasons
/// (`ptrace_attach` in the kernel's kernel/ptrace.c): the thread has exited
/// (its exit state is set: it is a zombie, as a program that has ended is
/// until its parent reaps it, and as the main thread of a program is while
/// its other threads run on), or it has a tracer already (a debugger,
/// strace, or a thread of mviewer itself: an attachment belongs to the one
/// thread that made it). Told apart by the thread's state and tracer as
/// `/proc` shows them once the kernel has refused.
#[derive(Debug, PartialEq)]
enum Refusal {
    /// The thread has exited: nothing of it is left to stop.
    Exited,
    /// The thread has a tracer already: the thread's id, its tracer's
    /// thread id and name, and whether the tracer is a thread of mviewer.
    Traced { tid: u32, tracer: u32, name: String, own: bool },
    /// Neither: the kernel does not let mviewer trace the thread.
    Denied,
}

impl Refusal {
    /// Why thread `tid` of process `pid` could not be traced (its
    /// `PTRACE_SEIZE` failed with EPERM).
    fn of(pid: u32, tid: u32) -> Refusal {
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
                    name: mv_core::text::printable(name.trim_end()).into_owned(),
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
            Refusal::Traced { tid, tracer, name, own: true } => write!(
                f,
                "thread {tid} of the program is still traced by thread {tracer} ({name}) of mviewer itself, which \
                 never let it go"
            ),
            Refusal::Traced { tid, tracer, name, own: false } => write!(
                f,
                "thread {tid} of the program is traced already, by {name} (thread {tracer}): a debugger or strace, \
                 say, and a thread can have only one tracer"
            ),
            // SAFETY: geteuid has no preconditions.
            Refusal::Denied if unsafe { libc::geteuid() } == 0 => {
                let scope = std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope").unwrap_or_default();
                if scope.trim() == "3" {
                    write!(
                        f,
                        "not allowed to stop the program's threads: kernel.yama.ptrace_scope is 3, which lets no \
                         process trace another, root included"
                    )
                } else {
                    write!(
                        f,
                        "not allowed to stop the program's threads, even as root: mviewer lacks CAP_SYS_PTRACE (in a \
                         container, say), or a security module such as AppArmor or SELinux forbids it"
                    )
                }
            }
            Refusal::Denied => write!(
                f,
                "not allowed to stop the program's threads (this needs root, or a program started by mviewer)"
            ),
        }
    }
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

/// The general registers of a stopped thread, its instruction pointer and
/// its thread pointer.
#[cfg(target_arch = "x86_64")]
fn read_registers(tid: u32) -> ([u64; REGISTER_NAMES.len()], u64, u64) {
    // SAFETY: plain data, filled by the request below.
    let mut regs: libc::user_regs_struct = unsafe { std::mem::zeroed() };
    // SAFETY: the thread is stopped under our ptrace; a valid out-parameter.
    unsafe {
        libc::ptrace(libc::PTRACE_GETREGS, tid as libc::pid_t, 0, &mut regs as *mut libc::user_regs_struct);
    }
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
mod tests {
    use super::*;

    /// A child process of the test, which the test may trace (where
    /// ptrace_scope is 1, a process may trace its descendants): killed and
    /// reaped when dropped.
    struct Child(u32);

    impl Drop for Child {
        fn drop(&mut self) {
            // SAFETY: kills and reaps the test's own child.
            unsafe {
                libc::kill(self.0 as libc::pid_t, libc::SIGKILL);
                libc::waitpid(self.0 as libc::pid_t, std::ptr::null_mut(), libc::__WALL);
            }
        }
    }

    /// The state letter of thread `tid` of `pid` ('Z' for a zombie).
    fn state(pid: u32, tid: u32) -> Option<char> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/task/{tid}/stat")).ok()?;
        stat.rsplit_once(") ")?.1.chars().next()
    }

    /// Waits at most 10 s for `ready` to hold.
    fn until(what: &str, ready: impl Fn() -> bool) {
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
            state(child.0, child.0) == Some('Z') && task_ids(child.0).is_ok_and(|t| t.len() == 2)
        });
        child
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
    /// after mviewer starts) cannot be stopped because it has exited, which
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
        until("the child ends", || state(child.0, child.0) == Some('Z'));
        let Err(e) = Stopped::all(child.0, Duration::from_secs(2)) else { panic!("a zombie's threads were stopped") };
        assert_eq!(format!("{e:#}"), "the process has exited");
    }

    /// A thread that has a tracer already, here another thread of the test
    /// as one of mviewer's would be (an attachment belongs to the thread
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
        assert!(text.contains("of mviewer itself"), "{text}");
    }
}
