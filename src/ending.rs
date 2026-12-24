//! The exit status that memlive ends with. That of `memlive record -- PROGRAM` is
//! the program's own, so that a script, `make` or a CI job sees what it would see
//! without memlive:
//!
//! - The program exited: memlive exits with the same code.
//! - A signal ended the program: the same signal ends memlive, as strace does it. A
//!   shell then says so, and a script that Ctrl-C interrupted stops.
//! - memlive itself failed: 125, 126 or 127, with which `env`, `timeout` and `nohup`
//!   tell their own errors from the program's.
//!
//! Every other command ends with 0, or with 1 after an error.

use std::process::ExitCode;

use mlv_core::ExitInfo;

/// Something of memlive's own failed, not the program that it records.
pub(super) const OWN_FAILURE: u8 = 125;

/// How memlive ends once its command has done its work.
#[derive(Debug, PartialEq)]
pub(super) enum Ending {
    /// It did what it was asked to do.
    Done,
    /// As the program that it recorded ended.
    AsProgram(ExitInfo),
    /// By this signal, which came before the program ran.
    BySignal(i32),
}

impl Ending {
    /// What `main` is to return. A signal ends memlive here.
    pub(super) fn leave(self) -> ExitCode {
        match self {
            Ending::Done => ExitCode::SUCCESS,
            Ending::BySignal(signal) => end_by(signal),
            Ending::AsProgram(ExitInfo { code: Some(code), .. }) => ExitCode::from(code as u8),
            Ending::AsProgram(ExitInfo { signal: Some(signal), .. }) => end_by(signal),
            Ending::AsProgram(_) => {
                say!("memlive could not find out the program's exit status, so it ends with status {OWN_FAILURE}");
                ExitCode::from(OWN_FAILURE)
            }
        }
    }
}

/// The exit status after the error `e` of a command that records a program: 127 if
/// the program's file was not found, 126 if it could not be executed, and
/// [`OWN_FAILURE`] for anything else.
pub(super) fn beside_a_program(e: &anyhow::Error) -> u8 {
    #[cfg(feature = "collect")]
    if let Some(e) = e.downcast_ref::<mlv_proc::launch::NotExecuted>() {
        return if e.is_missing() { 127 } else { 126 };
    }
    let _ = e;
    OWN_FAILURE
}

/// Ends memlive by `signal`.
fn end_by(signal: libc::c_int) -> ExitCode {
    // The program may have left a core file. memlive's would replace it, or be
    // reported as another crash. The limit keeps the kernel from writing one. A
    // crash reporter that the kernel starts instead gets one whatever the limit
    // is, but not of a process that may not be dumped.
    let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: plain system calls with valid arguments.
    unsafe {
        libc::setrlimit(libc::RLIMIT_CORE, &none);
        #[cfg(target_os = "linux")]
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        libc::signal(signal, libc::SIG_DFL);
        let mut unblocked: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut unblocked);
        libc::sigaddset(&mut unblocked, signal);
        libc::pthread_sigmask(libc::SIG_UNBLOCK, &unblocked, std::ptr::null_mut());
        libc::raise(signal);
    }
    // The first process of a container goes on after a signal that it sends itself.
    // This is what a shell makes of the signal.
    ExitCode::from(128u8.saturating_add(signal as u8))
}
