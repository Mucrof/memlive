//! The reader's sleep on Linux: an epoll, in which the terminal is watched
//! edge-triggered, for new input alone.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;

use super::InputFd;

const TERMINAL: u64 = 0;
const NUDGE: u64 = 1;

pub(super) struct Wait {
    ep: OwnedFd,
}

impl Wait {
    pub(super) fn on(tty: &InputFd, nudged: &UnixStream) -> io::Result<Wait> {
        // SAFETY: epoll_create1 with a valid flag.
        let ep = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if ep < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the descriptor was just made, and nothing else owns it.
        let ep = unsafe { OwnedFd::from_raw_fd(ep) };
        let watched =
            [(tty.raw(), libc::EPOLLIN | libc::EPOLLET, TERMINAL), (nudged.as_raw_fd(), libc::EPOLLIN, NUDGE)];
        for (fd, events, token) in watched {
            let mut ev = libc::epoll_event { events: events as u32, u64: token };
            // SAFETY: adds an open descriptor to the epoll set, with a valid
            // event.
            if unsafe { libc::epoll_ctl(ep.as_raw_fd(), libc::EPOLL_CTL_ADD, fd, &mut ev) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(Wait { ep })
    }

    /// Sleeps until the terminal sends something new or hangs up, a nudge, or a
    /// signal. True if the terminal hung up.
    pub(super) fn sleep(&self) -> bool {
        let mut ready = [libc::epoll_event { events: 0, u64: 0 }; 2];
        // SAFETY: waits for at most as many events as `ready` holds.
        let n = unsafe { libc::epoll_wait(self.ep.as_raw_fd(), ready.as_mut_ptr(), ready.len() as i32, -1) };
        ready[..n.max(0) as usize].iter().any(|ev| {
            let (events, token) = (ev.events, ev.u64);
            token == TERMINAL && events & (libc::EPOLLHUP | libc::EPOLLERR) as u32 != 0
        })
    }
}
