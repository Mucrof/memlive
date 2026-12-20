//! The reader's sleep where there is no epoll, as on macOS: a poll.
//!
//! A poll tells that the terminal holds input, not that new input came: while
//! crossterm leaves bytes unread, until more of an escape sequence comes, it
//! would return at once, over and over. So it is asked for the terminal's input
//! only when there is none yet. Otherwise it returns after a while in any case,
//! and crossterm is asked again.

use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;

use super::InputFd;

/// How long it sleeps at most, in milliseconds, while bytes are left unread.
const LEFT: i32 = 50;

pub(super) struct Wait<'a> {
    tty: &'a InputFd,
    nudged: &'a UnixStream,
}

impl<'a> Wait<'a> {
    pub(super) fn on(tty: &'a InputFd, nudged: &'a UnixStream) -> io::Result<Wait<'a>> {
        Ok(Wait { tty, nudged })
    }

    /// Sleeps until the terminal sends something or hangs up, a nudge, or a
    /// signal, or for a moment only (see [`LEFT`]). True if the terminal hung up.
    pub(super) fn sleep(&self) -> bool {
        // macOS tells of a hangup only where it is asked for one.
        let (events, timeout) = match self.tty.unread() {
            0 => (libc::POLLIN | libc::POLLHUP, -1),
            _ => (libc::POLLHUP, LEFT),
        };
        let entry = |fd, events| libc::pollfd { fd, events, revents: 0 };
        let mut watched = [entry(self.tty.raw(), events), entry(self.nudged.as_raw_fd(), libc::POLLIN)];
        // SAFETY: polls the two descriptors of `watched`.
        let n = unsafe { libc::poll(watched.as_mut_ptr(), 2, timeout) };
        n > 0 && watched[0].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::time::{Duration, Instant};

    use super::*;

    /// Input wakes the reader, whenever it comes, and so do a nudge and the
    /// terminal's end. With bytes left unread it wakes now and then, rather than
    /// not at all, or all the time.
    #[test]
    fn the_reader_wakes_for_what_comes_and_rests_otherwise() {
        let (tty, mut terminal) = UnixStream::pair().unwrap();
        let (mut nudge, nudged) = UnixStream::pair().unwrap();
        let mut crossterm = tty.try_clone().unwrap();
        let tty = InputFd(Some(tty.into()));
        let wait = Wait::on(&tty, &nudged).unwrap();
        // How long a sleep took, with what comes after a tenth of a second.
        let sleep = |comes: Option<(&mut UnixStream, &[u8])>| {
            let began = Instant::now();
            let hung_up = std::thread::scope(|threads| {
                if let Some((from, what)) = comes {
                    threads.spawn(move || {
                        std::thread::sleep(Duration::from_millis(100));
                        from.write_all(what).unwrap();
                    });
                }
                wait.sleep()
            });
            assert!(!hung_up);
            began.elapsed()
        };
        let later = Duration::from_millis(90)..Duration::from_secs(5);
        assert!(later.contains(&sleep(Some((&mut terminal, b"a")))), "input");
        crossterm.read_exact(&mut [0]).unwrap();
        assert!(later.contains(&sleep(Some((&mut nudge, b"n")))), "a nudge");
        (&nudged).read_exact(&mut [0]).unwrap();
        terminal.write_all(b"b").unwrap();
        let left = Duration::from_millis(40)..Duration::from_secs(5);
        assert!(left.contains(&sleep(None)), "a byte is left unread");
        crossterm.read_exact(&mut [0]).unwrap();
        drop(terminal);
        assert!(wait.sleep(), "the terminal's end");
    }
}
