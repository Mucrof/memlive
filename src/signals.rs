//! Leaving cleanly when a signal says so: SIGTERM, which `kill` and service
//! managers send, and SIGHUP, which a terminal sends when it closes (an SSH
//! session that ends, a window closed). memlive then stops as when the user
//! quits: the agent is detached from the program, a program memlive
//! started is stopped, and recordings are finished. Without the handler,
//! either signal would end memlive at once and leave those behind.
//!
//! The handler only sets a flag. The modes poll it where they already watch
//! for the user quitting: the interface's event loop (through
//! `mlv_tui::LEAVE`), and `record` and `serve` through their own loops.
//!
//! A terminal that hangs up also leaves its descriptors dead. The interface
//! notices that directly, since it polls its terminal for the hang-up, and
//! the flag backs that up. Its input library, which reads a dead terminal
//! in a loop without end, runs on a thread of its own, so that loop never
//! holds the interface.

use std::sync::atomic::{AtomicBool, AtomicI32, AtomicPtr, Ordering};

/// What the handler sets: the flag last given to [`leave_on`].
static FLAG: AtomicPtr<AtomicBool> = AtomicPtr::new(std::ptr::null_mut());

/// The signal that set the flag last (0 before any).
static RECEIVED: AtomicI32 = AtomicI32::new(0);

/// Has `flag` set when one of `signals` arrives. A signal ignored when
/// memlive started (`nohup` ignores SIGHUP) stays ignored.
pub fn leave_on(flag: &'static AtomicBool, signals: &[libc::c_int]) {
    FLAG.store(flag as *const AtomicBool as *mut AtomicBool, Ordering::Release);
    for &signal in signals {
        // SAFETY: sigaction with valid structures; the handler only stores
        // into an atomic and reads this thread's errno.
        unsafe {
            let mut old: libc::sigaction = std::mem::zeroed();
            if libc::sigaction(signal, std::ptr::null(), &mut old) != 0 || old.sa_sigaction == libc::SIG_IGN {
                continue;
            }
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = on_signal as *const () as libc::sighandler_t;
            action.sa_flags = libc::SA_RESTART;
            libc::sigemptyset(&mut action.sa_mask);
            libc::sigaction(signal, &action, std::ptr::null_mut());
        }
    }
}

extern "C" fn on_signal(signal: libc::c_int) {
    // SAFETY: errno is this thread's; the flag is static, set with Release.
    unsafe {
        let errno = *libc::__errno_location();
        RECEIVED.store(signal, Ordering::Relaxed);
        if signal == libc::SIGHUP {
            quiet_if_hung_up();
        }
        if let Some(flag) = FLAG.load(Ordering::Acquire).as_ref() {
            flag.store(true, Ordering::Relaxed);
        }
        *libc::__errno_location() = errno;
    }
}

/// Why memlive stopped, when it was not its user's choice: a terminal that
/// hung up (`hung_up`, when the interface found it so, or SIGHUP) or SIGTERM.
/// Nobody may be there to read what memlive prints then, so the session's
/// recording and its `--log` keep this, as a warning of the interface.
pub fn stopped_by(hung_up: bool) -> Option<&'static str> {
    match RECEIVED.load(Ordering::Relaxed) {
        libc::SIGHUP => Some("memlive stopped: its terminal hung up (SIGHUP)"),
        libc::SIGTERM => Some("memlive stopped: told to by SIGTERM"),
        _ if hung_up => Some("memlive stopped: its terminal hung up"),
        _ => None,
    }
}

/// Points standard output and error at /dev/null when they are a terminal
/// that hung up: what memlive prints after, the report of a recording or of
/// the messages at exit, would fail, and Rust's printing macros panic when a
/// write fails, which ended memlive with a panic after its terminal closed.
/// Async-signal-safe: SIGHUP's handler calls it too.
pub fn quiet_if_hung_up() {
    for fd in [libc::STDOUT_FILENO, libc::STDERR_FILENO] {
        let mut p = libc::pollfd { fd, events: 0, revents: 0 };
        // SAFETY: poll, open, dup2 and close on descriptors and a path that
        // are valid; all four are async-signal-safe.
        unsafe {
            if libc::poll(&mut p, 1, 0) == 1 && p.revents & libc::POLLHUP != 0 {
                let null = libc::open(c"/dev/null".as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
                if null >= 0 {
                    libc::dup2(null, fd);
                    libc::close(null);
                }
            }
        }
    }
}
