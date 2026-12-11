//! What wakes the interface's loop.
//!
//! The loop sleeps until something it shows may change. Whatever hands it
//! news from another thread rings this bell after handing it over: the
//! terminal's reader after a key, a resize or a click, each session's relay
//! after a message from the collectors, a signal's handler after asking
//! memlive to leave. The loop waits on the other end of the bell, with the
//! terminal's descriptor beside it, so that a terminal that hangs up wakes
//! it too, and with a timeout for what changes with time alone.
//!
//! A ring is a byte sent on a socket pair. A signal's handler may send, but
//! may not take a lock, so a mutex and a condition variable would not do.
//! A ring sends only when the bell is not rung yet: a busy program's
//! collectors send hundreds of messages a second, and the loop, busy with
//! them, would otherwise come back to a socket full of bytes.

use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::Duration;

/// Set by a ring and cleared by [`Bell::arm`]: while it is set, a ring sends
/// nothing, since a byte waits already, or the loop has yet to look.
static RUNG: AtomicBool = AtomicBool::new(false);

/// The descriptor rings send on, or -1 before the bell exists.
static SEND_FD: AtomicI32 = AtomicI32::new(-1);

/// Both ends of the bell, kept open as long as memlive runs: a signal's
/// handler may have read the sending end's number at any moment, and once
/// closed, that number could name another file by the time it sends.
static ENDS: OnceLock<Option<(UnixStream, UnixStream)>> = OnceLock::new();

/// Wakes the interface's loop if it sleeps, or keeps it from going to sleep
/// if it is about to. Async-signal-safe: an atomic swap, then `send`.
pub fn wake() {
    if !RUNG.swap(true, Ordering::AcqRel) {
        let fd = SEND_FD.load(Ordering::Acquire);
        if fd >= 0 {
            // SAFETY: send on a descriptor that stays open (see ENDS), from a
            // one-byte buffer; send is async-signal-safe. A full socket
            // fails with EAGAIN, and the byte already there wakes the loop.
            unsafe { libc::send(fd, [1u8].as_ptr().cast(), 1, libc::MSG_DONTWAIT) };
        }
    }
}

/// The loop's end of the bell.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Bell {
    fd: RawFd,
}

impl Bell {
    /// The bell, made the first time it is asked for.
    pub(crate) fn get() -> io::Result<Bell> {
        let ends = ENDS.get_or_init(|| {
            let (send, recv) = UnixStream::pair().ok()?;
            recv.set_nonblocking(true).ok()?;
            SEND_FD.store(send.as_raw_fd(), Ordering::Release);
            Some((send, recv))
        });
        match ends {
            Some((_, recv)) => Ok(Bell { fd: recv.as_raw_fd() }),
            None => Err(io::Error::other("no socket pair for the interface's wake-up")),
        }
    }

    /// Called before the loop looks for news: a ring from here on wakes
    /// the next [`Bell::wait`]. The bytes of earlier rings are taken first,
    /// and the flag cleared after, so that a ring in between is one whose
    /// news the loop is about to find.
    pub(crate) fn arm(self) {
        let mut buf = [0u8; 64];
        // SAFETY: recv into a buffer of its length, on the bell's open end,
        // which does not block.
        while unsafe { libc::recv(self.fd, buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) } > 0 {}
        RUNG.store(false, Ordering::Release);
    }

    /// Sleeps until a ring since the last [`Bell::arm`], or until `timeout`
    /// (for ever without one), or until `terminal` hangs up: a poll for no
    /// events still reports that.
    pub(crate) fn wait(self, timeout: Option<Duration>, terminal: RawFd) {
        let mut fds = [
            libc::pollfd { fd: self.fd, events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: terminal, events: 0, revents: 0 },
        ];
        // Rounded up, so that a deadline is not missed by a fraction of a
        // millisecond and the loop woken twice for it.
        let ms = timeout.map_or(-1, |t| t.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32);
        // SAFETY: polls two descriptors in a buffer of two; an interrupted
        // poll returns early, which the loop takes as a wake-up.
        unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, ms) };
    }
}

/// Held by the tests that ring the bell or wait on it: it is the process's
/// one bell, and a ring of one would wake another's wait.
#[cfg(test)]
pub(crate) fn tests_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    /// A ring wakes a wait at once, also one rung before the wait began;
    /// without one the wait lasts its time; a second ring before the loop
    /// looks again sends nothing more, and arming takes what was sent.
    #[test]
    fn a_ring_wakes_the_wait_and_arming_takes_it() {
        let _lock = tests_lock();
        let bell = Bell::get().unwrap();
        let (r, w) = UnixStream::pair().unwrap();
        let quiet = r.as_raw_fd();
        bell.arm();
        let t = Instant::now();
        bell.wait(Some(Duration::from_millis(60)), quiet);
        assert!(t.elapsed() >= Duration::from_millis(55), "woke without a ring");
        bell.arm();
        wake();
        wake();
        let t = Instant::now();
        bell.wait(Some(Duration::from_secs(5)), quiet);
        assert!(t.elapsed() < Duration::from_secs(1), "a ring did not wake the wait");
        bell.arm();
        let t = Instant::now();
        bell.wait(Some(Duration::from_millis(60)), quiet);
        assert!(t.elapsed() >= Duration::from_millis(55), "arming left a ring behind");
        let waker = std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(50));
            wake();
        });
        let t = Instant::now();
        bell.wait(None, quiet);
        assert!(t.elapsed() < Duration::from_secs(5), "a ring from another thread did not wake the wait");
        waker.join().unwrap();
        drop(w);
    }
}
