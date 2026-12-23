//! Leaving cleanly when a signal says so: SIGTERM, which `kill` and service
//! managers send, and SIGHUP, which a terminal sends when it closes (an SSH
//! session that ends, a window closed). memlive then stops as when the user
//! quits: the agent is detached from the program, a program memlive
//! started is stopped, and recordings are finished. Without the handler,
//! either signal would end memlive at once and leave those behind.
//!
//! The handler only sets a flag, and wakes the interface's loop, which may
//! be asleep until something changes (`mlv_tui::wake`). The modes look at
//! the flag where they already watch for the user quitting: the interface's
//! event loop (through `mlv_tui::LEAVE`), and `record` and `serve` through
//! their own loops.
//!
//! The handler is in place before memlive starts a program
//! ([`from_the_start`]). A signal that comes while memlive prepares the
//! program has it never run ([`asked_to_leave`]); one that comes after,
//! before the mode gives its flag, sets that flag once given, and the mode
//! stops at once, as for a signal that comes later.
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

/// The flag of [`from_the_start`], until a mode gives its own.
static STARTING: AtomicBool = AtomicBool::new(false);

/// Has `flag` set when one of `signals` arrives, and at once if one has
/// arrived already: a mode that gives its own flag acts on a signal taken
/// under the flag given before. A signal ignored when memlive started
/// (`nohup` ignores SIGHUP) stays ignored.
pub fn leave_on(flag: &'static AtomicBool, signals: &[libc::c_int]) {
    // In one order with the handler's: a signal that comes meanwhile, on
    // any thread, either finds this flag or is found here.
    FLAG.store(flag as *const AtomicBool as *mut AtomicBool, Ordering::SeqCst);
    if RECEIVED.load(Ordering::SeqCst) != 0 {
        flag.store(true, Ordering::Relaxed);
    }
    for &signal in signals {
        // SAFETY: sigaction with valid structures; the handler only stores
        // into atomics, sends a byte and reads this thread's errno.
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
    // SAFETY: errno is this thread's; the flag is static.
    unsafe {
        let errno = *libc::__errno_location();
        RECEIVED.store(signal, Ordering::SeqCst);
        if signal == libc::SIGHUP {
            mlv_tui::quiet_if_hung_up();
        }
        if PRINTS.load(Ordering::SeqCst) {
            stop_waiting_to_print();
        }
        if let Some(flag) = FLAG.load(Ordering::SeqCst).as_ref() {
            flag.store(true, Ordering::Relaxed);
        }
        mlv_tui::wake();
        *libc::__errno_location() = errno;
    }
}

/// Takes SIGTERM, SIGHUP and SIGINT before memlive starts a program, for
/// memlive to act on once it has prepared the program ([`asked_to_leave`]),
/// or for the mode once it gives its own flag to [`leave_on`]. Their
/// default action would end memlive while it prepared the program, or held
/// it before it runs, before any recording or log could say why. The
/// program memlive holds has the handler until it executes, which gives it
/// the default actions back.
pub fn from_the_start() {
    leave_on(&STARTING, &[libc::SIGTERM, libc::SIGHUP, libc::SIGINT]);
}

/// Whether a signal has asked memlive to leave (see [`from_the_start`]),
/// asked once memlive has prepared the program it starts: if one has, the
/// program, held, never runs.
pub fn asked_to_leave() -> bool {
    received() != 0
}

/// The signal that asked memlive to leave last (0 before any).
pub fn received() -> libc::c_int {
    RECEIVED.load(Ordering::SeqCst)
}

/// Gives `signals` their default action back, which ends memlive at once. For
/// when nothing is left that memlive must not leave behind, only its last words
/// to print: on a terminal that has stopped reading, that waits, and never
/// looks at a flag.
pub fn end_at_once(signals: &[libc::c_int]) {
    for &signal in signals {
        // SAFETY: sigaction and signal with valid arguments.
        unsafe {
            let mut now: libc::sigaction = std::mem::zeroed();
            // One that is ignored stays ignored.
            if libc::sigaction(signal, std::ptr::null(), &mut now) == 0
                && now.sa_sigaction == on_signal as *const () as libc::sighandler_t
            {
                libc::signal(signal, libc::SIG_DFL);
            }
        }
    }
}

/// Whether memlive prints as it goes (see [`printing`]).
static PRINTS: AtomicBool = AtomicBool::new(false);

/// Says that memlive prints as it goes, without an interface. The terminal can
/// have stopped reading, and memlive wait in the middle of a line. A signal that
/// asks it to leave then ends that ([`stop_waiting_to_print`]).
pub fn printing() {
    PRINTS.store(true, Ordering::SeqCst);
}

/// Has nothing that memlive prints from here on wait for a terminal without room
/// for it: what does not fit is lost. A write that a signal interrupted goes on
/// with the new descriptor, and ends too. For a signal's handler: it only makes
/// calls that are allowed there, and leaves errno as it was.
pub fn stop_waiting_to_print() {
    // SAFETY: errno is this thread's.
    let errno = unsafe { *libc::__errno_location() };
    for (fd, path) in [(libc::STDOUT_FILENO, c"/proc/self/fd/1"), (libc::STDERR_FILENO, c"/proc/self/fd/2")] {
        // SAFETY: plain system calls on a descriptor number, valid buffers and
        // a valid path.
        unsafe {
            let mut settings: libc::termios = std::mem::zeroed();
            let mut room = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
            if libc::tcgetattr(fd, &mut settings) != 0 || libc::poll(&mut room, 1, 0) != 0 {
                continue;
            }
            // Opened anew: whoever else has the terminal, as the shell does,
            // shares the settings of the descriptor that memlive was given.
            let flags = libc::O_WRONLY | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;
            let terminal = libc::open(path.as_ptr(), flags);
            if terminal >= 0 {
                libc::dup2(terminal, fd);
                libc::close(terminal);
            }
        }
    }
    // SAFETY: errno is this thread's.
    unsafe { *libc::__errno_location() = errno };
}

/// Why memlive stopped, when it was not its user's choice: a terminal that
/// hung up (`hung_up`, when the interface found it so, or SIGHUP) or SIGTERM.
/// Nobody may be there to read what memlive prints then, so the session's
/// recording and its `--log` keep this, as a warning of the interface.
pub fn stopped_by(hung_up: bool) -> Option<&'static str> {
    match RECEIVED.load(Ordering::Relaxed) {
        libc::SIGHUP => Some("memlive stopped, because its terminal was closed (SIGHUP)"),
        libc::SIGTERM => Some("memlive stopped, because it received SIGTERM"),
        _ if hung_up => Some("memlive stopped, because its terminal was closed"),
        _ => None,
    }
}
