//! Leaving cleanly when a signal says so: SIGTERM, which `kill` and service
//! managers send, and SIGHUP, which a terminal sends when it closes (an SSH
//! session that ends, a window closed). Either used to end mviewer at once,
//! leaving behind an agent loaded into the program, or a program it started.
//! With a handler, mviewer stops as when the user quits: the agent is detached,
//! a program it started is stopped, and recordings are finished.
//!
//! The handler only sets a flag, which the modes poll where they already
//! watch for the user quitting: the interface's event loop (through
//! `mv_tui::LEAVE`), and `record` and `serve` through their own. A terminal
//! that hangs up also makes its descriptors dead; the interface notices
//! that directly (`mv_tui::input_hung_up`, which this flag backs up), so
//! that its input library does not spin on the end-of-file a dead terminal
//! returns.

use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

/// What the handler sets: the flag last given to [`leave_on`].
static FLAG: AtomicPtr<AtomicBool> = AtomicPtr::new(std::ptr::null_mut());

/// Has `flag` set when one of `signals` arrives. A signal ignored when
/// mviewer started (`nohup` ignores SIGHUP) stays ignored.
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

extern "C" fn on_signal(_: libc::c_int) {
    // SAFETY: errno is this thread's; the flag is static, set with Release.
    unsafe {
        let errno = *libc::__errno_location();
        if let Some(flag) = FLAG.load(Ordering::Acquire).as_ref() {
            flag.store(true, Ordering::Relaxed);
        }
        *libc::__errno_location() = errno;
    }
}
