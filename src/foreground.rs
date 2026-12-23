//! memlive beside a program that runs in its terminal: `memlive record -- PROGRAM`.
//! The program has the input, the output and the terminal that memlive was started
//! with, as if the shell had started it.
//!
//! # Pipes
//!
//! A pipe is closed once every process that has it lets go of it. memlive lets go of
//! its input and output as soon as the program has them ([`Foreground::beside`]).
//! Otherwise the `wc` of `memlive record … -- PROGRAM | wc` would wait until memlive
//! has finished the recording, and the `yes` of `yes | memlive record … -- head` for
//! someone to read on. What memlive has to say goes to its standard error.
//!
//! # Ctrl-C
//!
//! The terminal sends SIGINT to every process of its foreground group, so the
//! program has got it already when memlive takes it. Many programs end cleanly then,
//! which can take a while, so memlive goes on recording until the program has ended.
//!
//! Some programs do not end. memlive then says so, and offers to end the program at
//! the next Ctrl-C ([`Interrupts`]). It never ends the program for a Ctrl-C that it
//! has not announced: two of them in a row are an answer to some programs. It offers
//! nothing for a program that has been seen to read single keys, as line editors and
//! programs that take the whole screen do. There, Ctrl-C is one key of many, and
//! ending the program would throw away what its user did in it.
//!
//! Ctrl-\ (SIGQUIT) reaches the program too, and memlive does nothing about it.
//!
//! # The terminal's end
//!
//! When a terminal closes, the kernel sends SIGHUP to the process that leads its
//! session, and a shell passes it on to its jobs. In a window that was opened for
//! memlive alone, memlive is that process, and passes it on to the program. The
//! program then has a moment to end by itself ([`HANG_UP`]) before memlive ends it.
//!
//! # The terminal's settings
//!
//! A program that memlive ends cannot give the terminal back as it was. A shell takes
//! care of that for a program that a signal ended, but not for one that exits, as
//! memlive does then ([`Foreground::give_back`]). `memlive serve` does the same
//! ([`Terminal`]).

use std::fs::File;
use std::io::IsTerminal;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use mlv_proc::target::Pin;

/// How long after Ctrl-C memlive says that the program still runs.
const PATIENCE: Duration = Duration::from_secs(2);

/// The same after another Ctrl-C that came before memlive said anything.
const LESS_PATIENCE: Duration = Duration::from_millis(500);

/// How long the offer to end the program at the next Ctrl-C holds.
const OFFER: Duration = Duration::from_secs(10);

/// How long a program has to end by itself after its terminal was closed.
const HANG_UP: Duration = Duration::from_secs(2);

/// How often memlive looks whether the program reads single keys.
const LOOK_EVERY: Duration = Duration::from_millis(100);

/// Whether the signals that the terminal sends are the program's (see
/// [`is_the_programs`]).
static PROGRAM_RUNS: AtomicBool = AtomicBool::new(false);

/// How many times Ctrl-C was pressed since [`Foreground::look`] looked last.
static PRESSED: AtomicU32 = AtomicU32::new(0);

/// Whether signal `signal`, which `info` describes, was typed into the terminal
/// while the program runs: the program has it too. One that a process sent, as `kill`
/// does, is for memlive alone. For a signal's handler.
pub(super) fn is_the_programs(signal: libc::c_int, info: *const libc::siginfo_t) -> bool {
    // SAFETY: the kernel hands a handler a valid description of its signal.
    let typed = unsafe { (*info).si_code } == libc::SI_KERNEL;
    let theirs = typed && PROGRAM_RUNS.load(Ordering::Relaxed);
    if theirs && signal == libc::SIGINT {
        PRESSED.fetch_add(1, Ordering::Relaxed);
    }
    theirs
}

/// What memlive is to do, as [`Foreground::look`] finds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Asked {
    Nothing,
    /// Say that the program still runs, and that the next Ctrl-C ends it.
    Offer,
    /// End the program and the recording.
    Stop,
}

impl Asked {
    /// What memlive says with [`Asked::Offer`].
    pub(super) const OFFER: &str = "the program still runs after Ctrl-C, so memlive goes on recording. To end the \
                                    program now, press Ctrl-C again within 10 seconds";
}

/// What came of the last times that Ctrl-C was pressed.
#[derive(Debug, Default)]
struct Interrupts {
    /// When memlive is to say that the program still runs.
    due: Option<Instant>,
    /// Until when a Ctrl-C ends the program.
    offered_until: Option<Instant>,
}

impl Interrupts {
    /// Takes that Ctrl-C was pressed `pressed` times until `now`.
    fn take(&mut self, pressed: u32, now: Instant) -> Asked {
        if pressed > 0 {
            if self.offered_until.take().is_some_and(|until| now < until) {
                return Asked::Stop;
            }
            let again = self.due.is_some() || pressed > 1;
            let due = now + if again { LESS_PATIENCE } else { PATIENCE };
            self.due = Some(self.due.map_or(due, |before| before.min(due)));
        } else if self.due.is_some_and(|due| now >= due) {
            *self = Interrupts { due: None, offered_until: Some(now + OFFER) };
            return Asked::Offer;
        }
        Asked::Nothing
    }
}

/// memlive's side of the terminal that it shares with the program it records.
pub(super) struct Foreground {
    program: u32,
    /// None without a terminal: in a service, or in a script of cron's.
    terminal: Option<Terminal>,
    interrupts: Interrupts,
    /// The program has been seen to read single keys.
    reads_keys: bool,
    looked: Instant,
    /// When the terminal was found closed.
    hung_up: Option<Instant>,
}

impl Foreground {
    /// Leaves memlive's input and output to `program`, which was forked with them.
    pub(super) fn beside(program: u32) -> Foreground {
        let terminal = Terminal::ours();
        // In their place, so that no file which memlive opens gets their numbers.
        if let Ok(nothing) = File::options().read(true).write(true).open("/dev/null") {
            for number in [libc::STDIN_FILENO, libc::STDOUT_FILENO] {
                // SAFETY: descriptors of our own, which nothing else in memlive uses.
                unsafe { libc::dup2(nothing.as_raw_fd(), number) };
            }
        }
        let interrupts = Interrupts::default();
        Foreground { program, terminal, interrupts, reads_keys: false, looked: Instant::now(), hung_up: None }
    }

    /// From now on, what is typed into the terminal is the program's.
    pub(super) fn begins() {
        PROGRAM_RUNS.store(true, Ordering::Relaxed);
    }

    /// The program has ended, or memlive is about to end it.
    pub(super) fn ends(&mut self) {
        PROGRAM_RUNS.store(false, Ordering::Relaxed);
    }

    /// What Ctrl-C asks memlive to do, looked at several times a second.
    pub(super) fn look(&mut self) -> Asked {
        let pressed = PRESSED.swap(0, Ordering::Relaxed);
        let now = Instant::now();
        // What is typed reaches one group of processes. A program that has left
        // memlive's did not get it. One that has ended has none (-1).
        // SAFETY: plain system calls.
        let (theirs, ours) = unsafe { (libc::getpgid(self.program as libc::pid_t), libc::getpgrp()) };
        if pressed > 0 && theirs > 0 && theirs != ours {
            return Asked::Stop;
        }
        if !self.reads_keys && now.duration_since(self.looked) >= LOOK_EVERY {
            self.looked = now;
            self.reads_keys = self.terminal.as_ref().is_some_and(Terminal::gives_single_keys);
        }
        if self.reads_keys { Asked::Nothing } else { self.interrupts.take(pressed, now) }
    }

    /// Whether a line that memlive prints would land in the middle of what the program
    /// shows: one that reads single keys draws the terminal's lines itself.
    pub(super) fn program_draws(&self) -> bool {
        std::io::stderr().is_terminal() && self.terminal.as_ref().is_some_and(Terminal::gives_single_keys)
    }

    /// Whether `program` may still end by itself, its terminal having been closed if
    /// `hung_up`.
    pub(super) fn may_end_by_itself(&mut self, hung_up: bool, program: Option<&Pin>) -> bool {
        let first = || {
            // SAFETY: plain system calls.
            if unsafe { libc::getsid(0) == libc::getpid() }
                && let Some(program) = program
            {
                let _ = program.signal(libc::SIGHUP);
            }
            Instant::now()
        };
        hung_up && self.hung_up.get_or_insert_with(first).elapsed() < HANG_UP
    }

    /// Gives the terminal the settings that it had before the program ran.
    pub(super) fn give_back(&self) {
        if let Some(terminal) = &self.terminal {
            terminal.restore();
        }
    }
}

/// The terminal that memlive was started in.
pub(super) struct Terminal {
    file: File,
    /// Its settings before the program ran, if it was memlive's then.
    before: Option<libc::termios>,
}

impl Terminal {
    pub(super) fn ours() -> Option<Terminal> {
        let file = File::options().read(true).write(true).custom_flags(libc::O_NOCTTY).open("/dev/tty").ok()?;
        let mut terminal = Terminal { file, before: None };
        terminal.before = terminal.settings();
        Some(terminal)
    }

    /// Whether memlive's process group has the terminal. A job in the background
    /// leaves it to the shell, or to another job.
    fn is_ours(&self) -> bool {
        // SAFETY: plain system calls.
        unsafe { libc::tcgetpgrp(self.file.as_raw_fd()) == libc::getpgrp() }
    }

    /// The settings that it has while it is ours.
    fn settings(&self) -> Option<libc::termios> {
        // SAFETY: termios is plain data, which tcgetattr fills on success.
        let mut settings: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: a valid descriptor and out-parameter.
        let read = unsafe { libc::tcgetattr(self.file.as_raw_fd(), &mut settings) } == 0;
        (read && self.is_ours()).then_some(settings)
    }

    /// Whether the program reads each key as it is typed, not whole lines.
    fn gives_single_keys(&self) -> bool {
        self.settings().is_some_and(|now| now.c_lflag & libc::ICANON == 0)
    }

    /// Gives it back its settings. An interactive shell takes the terminal for a
    /// group of its own, and nobody has it when that shell is gone.
    pub(super) fn restore(&self) {
        let Some(before) = &self.before else { return };
        // SAFETY: plain system calls with valid arguments.
        unsafe {
            let group = libc::tcgetpgrp(self.file.as_raw_fd());
            let gone = group > 0
                && libc::kill(-group, 0) != 0
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
            if !gone && !self.is_ours() {
                return;
            }
            // The kernel stops a process in the background that does this, unless
            // it blocks the signal.
            let (mut blocked, mut mask): (libc::sigset_t, libc::sigset_t) = std::mem::zeroed();
            libc::sigemptyset(&mut blocked);
            libc::sigaddset(&mut blocked, libc::SIGTTOU);
            libc::pthread_sigmask(libc::SIG_BLOCK, &blocked, &mut mask);
            libc::tcsetattr(self.file.as_raw_fd(), libc::TCSANOW, before);
            libc::pthread_sigmask(libc::SIG_SETMASK, &mask, std::ptr::null_mut());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ctrl-C pressed at each of `times` (in milliseconds), looked at ten times a
    /// second for 20 seconds: what memlive does, and when.
    fn pressed_at(times: &[u64]) -> Vec<(u64, Asked)> {
        let start = Instant::now();
        let mut interrupts = Interrupts::default();
        let mut did = Vec::new();
        for ms in (0..20_000).step_by(100) {
            let pressed = times.iter().filter(|&&t| ms <= t && t < ms + 100).count() as u32;
            let asked = interrupts.take(pressed, start + Duration::from_millis(ms));
            if asked != Asked::Nothing {
                did.push((ms, asked));
            }
            if asked == Asked::Stop {
                break;
            }
        }
        did
    }

    /// A program is ended only by a Ctrl-C that came after memlive had said so,
    /// however fast its user presses the keys, and not long after.
    #[test]
    fn a_ctrl_c_ends_the_program_only_once_that_was_said() {
        use Asked::{Offer, Stop};
        assert_eq!(pressed_at(&[]), []);
        assert_eq!(pressed_at(&[1000]), [(3000, Offer)]);
        assert_eq!(pressed_at(&[1000, 5000]), [(3000, Offer), (5000, Stop)]);
        // Twice in a row, as some programs ask for: not before it was said.
        assert_eq!(pressed_at(&[1000, 1300]), [(1800, Offer)]);
        assert_eq!(pressed_at(&[1000, 1010]), [(1500, Offer)]);
        assert_eq!(pressed_at(&[1000, 1300, 2000]), [(1800, Offer), (2000, Stop)]);
        // The next one a while later is about something else.
        assert_eq!(pressed_at(&[1000, 15_000]), [(3000, Offer), (17_000, Offer)]);
    }
}
