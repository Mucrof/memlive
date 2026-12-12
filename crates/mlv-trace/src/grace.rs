//! Grace periods, for a reader that sleeps until a writer wakes it.
//!
//! Such a reader says that it sleeps, in a word its writers read after each
//! record they publish, and looks for records once more before it sleeps. A
//! writer reads the word without a fence: a fence after each record would cost
//! a busy program more than the reading itself. Without one, the reader could
//! miss a record whose writer had not seen the word yet. So between setting
//! the word and its last look, the reader waits for a grace period of the
//! kernel's RCU, which `membarrier`'s global command waits for. By its end,
//! every thread of every process, and every eBPF program (they run under
//! RCU's read lock), has either finished what it wrote before the word was
//! set, which the last look then sees, or reads the word set.
//!
//! A grace period takes milliseconds, so one is waited for on a thread of its
//! own. The reader goes on reading at its usual pace meanwhile, and sleeps
//! only once the period has ended.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// `membarrier`'s commands (linux/membarrier.h).
const MEMBARRIER_CMD_QUERY: libc::c_long = 0;
const MEMBARRIER_CMD_GLOBAL: libc::c_long = 1;

/// The least time from one grace period's start to the next one's. A reader
/// that a program wakes every few milliseconds goes to sleep as often, and
/// asks for a period each time, which costs every processor a little work;
/// it reads at its idle pace until the period it asked for has ended.
const SPACING: Duration = Duration::from_millis(50);

/// Waits for grace periods on a thread of its own, as they are asked for.
pub(crate) struct Grace {
    inner: Arc<Inner>,
    thread: Option<JoinHandle<()>>,
}

struct Inner {
    /// The latest grace period asked for, and whether the thread is to end.
    asked: Mutex<(u64, bool)>,
    cv: Condvar,
    /// The latest grace period that has ended.
    ended: AtomicU64,
    /// Called once a grace period has ended, so that the reader looks again.
    notify: Box<dyn Fn() + Send + Sync>,
}

impl Grace {
    /// A thread that waits for grace periods, named `name`, calling `notify`
    /// at the end of each; `None` where the kernel offers no global barrier
    /// (a kernel with `nohz_full` CPUs refuses it), and then the reader never
    /// sleeps until woken.
    pub(crate) fn new(name: &str, notify: impl Fn() + Send + Sync + 'static) -> Option<Grace> {
        // SAFETY: a query, with no memory passed.
        let commands = unsafe { libc::syscall(libc::SYS_membarrier, MEMBARRIER_CMD_QUERY, 0, 0) };
        if commands < 0 || commands & MEMBARRIER_CMD_GLOBAL == 0 {
            return None;
        }
        let inner = Arc::new(Inner {
            asked: Mutex::new((0, false)),
            cv: Condvar::new(),
            ended: AtomicU64::new(0),
            notify: Box::new(notify),
        });
        let waiter = inner.clone();
        let thread = thread::Builder::new().name(name.into()).spawn(move || waiter.run()).ok()?;
        Some(Grace { inner, thread: Some(thread) })
    }

    /// Asks for a grace period that begins after this call, and gives its
    /// number for [`Grace::ended`].
    pub(crate) fn ask(&self) -> u64 {
        let mut asked = self.inner.asked.lock().unwrap_or_else(|e| e.into_inner());
        asked.0 += 1;
        self.inner.cv.notify_one();
        asked.0
    }

    /// Whether grace period `n` has ended. One the kernel refused never
    /// ends, nor any after it.
    pub(crate) fn ended(&self, n: u64) -> bool {
        self.inner.ended.load(Ordering::Acquire) >= n
    }
}

impl Inner {
    fn run(&self) {
        let mut last: Option<Instant> = None;
        loop {
            let n = {
                let mut asked = self.asked.lock().unwrap_or_else(|e| e.into_inner());
                loop {
                    if asked.1 {
                        return;
                    }
                    let early = last.map(|t| (t + SPACING).saturating_duration_since(Instant::now()));
                    asked = if asked.0 <= self.ended.load(Ordering::Relaxed) {
                        self.cv.wait(asked).unwrap_or_else(|e| e.into_inner())
                    } else if let Some(wait) = early.filter(|w| !w.is_zero()) {
                        self.cv.wait_timeout(asked, wait).unwrap_or_else(|e| e.into_inner()).0
                    } else {
                        break;
                    };
                }
                asked.0
            };
            last = Some(Instant::now());
            // Each period asked for up to `n` was asked for before this call,
            // and so before the period it waits for begins.
            // SAFETY: a global barrier, with no memory passed.
            if unsafe { libc::syscall(libc::SYS_membarrier, MEMBARRIER_CMD_GLOBAL, 0, 0) } != 0 {
                return;
            }
            self.ended.store(n, Ordering::Release);
            (self.notify)();
        }
    }
}

impl Drop for Grace {
    fn drop(&mut self) {
        self.inner.asked.lock().unwrap_or_else(|e| e.into_inner()).1 = true;
        self.inner.cv.notify_one();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    /// Each period asked for ends, after the call that asked, and says so.
    #[test]
    fn a_grace_period_asked_for_ends_and_says_so() {
        let said = Arc::new(AtomicUsize::new(0));
        let counted = said.clone();
        let Some(grace) = Grace::new("mlv-grace-test", move || {
            counted.fetch_add(1, Ordering::Relaxed);
        }) else {
            return mlv_testkit::skip(mlv_testkit::Need::Kernel, "membarrier's global barrier is not offered");
        };
        for _ in 0..3 {
            let n = grace.ask();
            let deadline = Instant::now() + Duration::from_secs(10);
            while !grace.ended(n) {
                assert!(Instant::now() < deadline, "grace period {n} never ended");
                thread::sleep(Duration::from_millis(1));
            }
        }
        assert!(said.load(Ordering::Relaxed) >= 1);
        assert!(!grace.ended(grace.ask() + 1), "a period not asked for ended");
    }
}
