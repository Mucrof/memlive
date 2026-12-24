//! System calls that a stop cuts short.
//!
//! The kernel makes most calls go on after a stop, and the program does not
//! notice it. Some calls fail with EINTR instead, even in a program that has no
//! signal handler: `epoll_wait`, `semop`, `sigwaitinfo`, `io_getevents`, and
//! calls on a socket with a time limit (signal(7) lists them). Many programs
//! take that for a failure, and end.
//!
//! # Making them again
//!
//! The registers of a stopped thread show such a call by its result. memlive
//! replaces it with ERESTARTNOHAND, a result of the kernel's own that a program
//! never sees. `pause` and `select` use it: the kernel makes the call again, or
//! ends it with EINTR if a signal handler runs first. That is what happens to
//! these calls without memlive, too.
//!
//! This is only for calls that have done nothing yet when they end with EINTR.
//! `close` is not one of them: its descriptor is closed by then.
//!
//! A wait with a time limit gets the time that is left (see [`crate::waits`]). A
//! call on a socket with a time limit starts again with all of its time: the
//! limit is the socket's, not the call's.
//!
//! # Writes that have done a part
//!
//! A `write` of much data to a pipe or a socket waits until there is room. If it
//! has written a part when the stop comes, it ends, and its result is the size of
//! that part. This looks like a write that ended by itself, so it stays. The same
//! happens after SIGSTOP and SIGCONT. A program that takes a small result for a
//! failure does not survive either.
//!
//! # aarch64
//!
//! There, a call cannot be made again: its first argument is lost, for the
//! result took its register. The program gets the EINTR, as it does after
//! SIGSTOP and SIGCONT.

/// The calls that have done nothing yet when they end with EINTR.
const AGAIN: [libc::c_long; 21] = [
    libc::SYS_epoll_wait,
    libc::SYS_epoll_pwait,
    libc::SYS_epoll_pwait2,
    libc::SYS_semop,
    libc::SYS_semtimedop,
    libc::SYS_rt_sigtimedwait,
    libc::SYS_io_getevents,
    libc::SYS_io_uring_enter,
    // On a socket with a time limit.
    libc::SYS_accept,
    libc::SYS_accept4,
    libc::SYS_connect,
    libc::SYS_read,
    libc::SYS_readv,
    libc::SYS_recvfrom,
    libc::SYS_recvmsg,
    libc::SYS_recvmmsg,
    libc::SYS_write,
    libc::SYS_writev,
    libc::SYS_sendto,
    libc::SYS_sendmsg,
    libc::SYS_sendmmsg,
];

/// The result by which the kernel makes a call again, unless a signal handler
/// runs first.
pub(crate) const ERESTARTNOHAND: i64 = 514;

/// Has the kernel make the call again that the stop ended, if there is one.
/// `regs` are the registers of thread `tid`, stopped under the caller's ptrace;
/// they are changed as the thread's own are.
pub(crate) fn make_again(tid: u32, regs: &mut libc::user_regs_struct) {
    // `orig_rax` is the call's number, or -1 outside of a call.
    if regs.rax as i64 != -i64::from(libc::EINTR) || !AGAIN.contains(&(regs.orig_rax as i64)) {
        return;
    }
    let rax = std::mem::offset_of!(libc::user, regs) + std::mem::offset_of!(libc::user_regs_struct, rax);
    // SAFETY: the thread is stopped under our ptrace; the request sets one of
    // its registers.
    if unsafe { libc::ptrace(libc::PTRACE_POKEUSER, tid as libc::pid_t, rax, -ERESTARTNOHAND) } == 0 {
        regs.rax = -ERESTARTNOHAND as u64;
    }
}
