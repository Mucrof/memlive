//! A collector thread's pause between two rounds, which whoever owns the
//! thread can cut short.
//!
//! On a virtual machine each wake of a thread costs it tens of microseconds
//! of processor time, the timer's and the scheduler's work included: about
//! 33 µs on the development machine. A thread that sleeps in short steps to
//! look at a stop flag, 100 or 200 times a second, spends more on waking
//! than on its work while the program it watches is idle. A [`Pause`] sleeps
//! once: on an eventfd that [`Pause::stop`] and [`Pause::wake`] write, and on
//! the program's pidfd where it has one, which the kernel makes readable as
//! the program ends.

use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// How long a pause sleeps at a time without an eventfd (the system refused
/// one), looking at the stop flag in between.
const STEP: Duration = Duration::from_millis(10);

/// Stops a collector thread, and wakes it from its pause at once.
#[derive(Debug)]
pub struct Pause {
    stopped: AtomicBool,
    /// An eventfd, readable once written. `None` if it could not be made:
    /// pauses then sleep in steps of [`STEP`].
    fd: Option<OwnedFd>,
}

impl Default for Pause {
    fn default() -> Self {
        Pause::new()
    }
}

impl Pause {
    pub fn new() -> Pause {
        // SAFETY: eventfd takes a count and flags, and returns a new
        // descriptor or -1.
        let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        // SAFETY: a descriptor just made, which nothing else owns.
        let fd = (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd) });
        Pause { stopped: AtomicBool::new(false), fd }
    }

    /// Stops the thread: its pause ends now, and every later one at once.
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        self.wake();
    }

    pub fn stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    /// Ends the thread's pause now, or its next one if it is not pausing:
    /// something it waits for has come.
    pub fn wake(&self) {
        if let Some(fd) = &self.fd {
            let one = 1u64;
            // SAFETY: writes the eight bytes of `one` to the eventfd.
            unsafe { libc::write(fd.as_raw_fd(), (&one as *const u64).cast(), 8) };
        }
    }

    /// Sleeps for `pause`, or until [`Pause::stop`] or [`Pause::wake`], or
    /// until `end` is readable: a pidfd, which the kernel makes readable as
    /// its process ends, and keeps so. Returns at once once stopped. True if
    /// `end` was readable.
    pub fn sleep(&self, pause: Duration, end: Option<BorrowedFd<'_>>) -> bool {
        let deadline = Instant::now() + pause;
        while !self.stopped() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            let Some(fd) = &self.fd else {
                // Without an eventfd: the pidfd alone, a step at a time.
                if wait(&mut [poll_fd(end)], left.min(STEP)) > 0 {
                    return true;
                }
                continue;
            };
            let mut fds = [poll_fd(Some(fd.as_fd())), poll_fd(end)];
            match wait(&mut fds, left) {
                n if n > 0 => {
                    if fds[0].revents & libc::POLLIN != 0 && !self.stopped() {
                        // Woken: read the count back, so that the next pause
                        // sleeps again.
                        let mut count = 0u64;
                        // SAFETY: reads eight bytes into `count`; the eventfd
                        // does not block.
                        unsafe { libc::read(fd.as_raw_fd(), (&mut count as *mut u64).cast(), 8) };
                    }
                    return fds[1].revents != 0;
                }
                0 => return false,
                // Interrupted by a signal: sleep what is left.
                _ if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted => {}
                _ => std::thread::sleep(left.min(STEP)),
            }
        }
        false
    }
}

fn poll_fd(fd: Option<BorrowedFd<'_>>) -> libc::pollfd {
    // A negative descriptor is left out of the poll.
    libc::pollfd { fd: fd.map_or(-1, |fd| fd.as_raw_fd()), events: libc::POLLIN, revents: 0 }
}

/// Polls `fds` for up to `timeout`: the number readable, 0 at the timeout,
/// or -1 (errno set).
fn wait(fds: &mut [libc::pollfd], timeout: Duration) -> i32 {
    let ts = libc::timespec {
        tv_sec: timeout.as_secs().min(i32::MAX as u64) as libc::time_t,
        tv_nsec: timeout.subsec_nanos() as libc::c_long,
    };
    // SAFETY: `fds` are valid pollfds that outlive the call, and `ts` a
    // valid timeout; no signal mask is changed.
    unsafe { libc::ppoll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, &ts, std::ptr::null()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn a_pause_lasts_its_time_unless_cut_short() {
        let pause = Pause::new();
        assert!(pause.fd.is_some(), "this system makes eventfds");
        let t = Instant::now();
        pause.sleep(Duration::from_millis(30), None);
        assert!(t.elapsed() >= Duration::from_millis(30), "{:?}", t.elapsed());
        // A wake ends the next pause, and only that one.
        pause.wake();
        let t = Instant::now();
        pause.sleep(Duration::from_secs(10), None);
        assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
        let t = Instant::now();
        pause.sleep(Duration::from_millis(30), None);
        assert!(t.elapsed() >= Duration::from_millis(30), "{:?}", t.elapsed());
        // Stopping ends a pause under way, and every later one at once.
        let pause = Arc::new(Pause::new());
        let stopper = pause.clone();
        let thread = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            stopper.stop();
        });
        let t = Instant::now();
        pause.sleep(Duration::from_secs(10), None);
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
        thread.join().unwrap();
        assert!(pause.stopped());
        let t = Instant::now();
        pause.sleep(Duration::from_secs(10), None);
        assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
    }

    #[test]
    fn a_pause_ends_as_the_process_of_its_pidfd_ends() {
        let mut child = std::process::Command::new("sleep").arg("0.1").spawn().expect("starting sleep");
        let pin = crate::target::Pin::new(child.id()).expect("pinning sleep");
        let t = Instant::now();
        assert!(Pause::new().sleep(Duration::from_secs(10), pin.fd()), "the pidfd ended the pause");
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
        child.wait().unwrap();
    }
}
