//! Hints from the viewer to the collectors.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::pages::{PAGE_SIZE, page_ceil};

/// The address range the user is looking at right now.
///
/// The interface updates it whenever the visible part of the grid changes;
/// the residency scanner reads it to scan that range far more often than the
/// rest of the address space ("foveated" sampling). It is a hint only:
/// collectors work without it and never block on it.
#[derive(Debug, Default)]
pub struct Focus {
    range: Mutex<Option<(u64, u64)>>,
    /// Write heat is shown: the residency scanner clears the target's
    /// soft-dirty bits periodically and reports written pages.
    heat: AtomicBool,
    /// Access heat is shown: the residency scanner marks the pages in view idle
    /// periodically and reports those used since.
    access_heat: AtomicBool,
    /// The copy-on-write view is shown: pages in view are scanned for which
    /// share their frames with other mappings.
    sharing: AtomicBool,
    /// Notified when access heat or the copy-on-write view is turned on or
    /// off, and at [`Focus::wake`] (see [`Focus::wait_until`]).
    turned: Condvar,
    turning: Mutex<()>,
}

impl Focus {
    /// Widened to whole pages. Zoomed in below a page, the view can begin and
    /// end inside one, and the kernel refuses to scan from inside a page.
    pub fn set(&self, start: u64, end: u64) {
        let value = (start < end).then(|| (start - start % PAGE_SIZE, page_ceil(end)));
        if let Ok(mut r) = self.range.lock() {
            *r = value;
        }
    }

    /// The range, in whole pages.
    pub fn get(&self) -> Option<(u64, u64)> {
        self.range.lock().ok().and_then(|r| *r)
    }

    pub fn set_heat(&self, on: bool) {
        self.heat.store(on, Ordering::Relaxed);
    }

    pub fn heat(&self) -> bool {
        self.heat.load(Ordering::Relaxed)
    }

    pub fn set_access_heat(&self, on: bool) {
        if self.access_heat.swap(on, Ordering::Relaxed) != on {
            self.wake();
        }
    }

    pub fn access_heat(&self) -> bool {
        self.access_heat.load(Ordering::Relaxed)
    }

    pub fn set_sharing(&self, on: bool) {
        if self.sharing.swap(on, Ordering::Relaxed) != on {
            self.wake();
        }
    }

    pub fn sharing(&self) -> bool {
        self.sharing.load(Ordering::Relaxed)
    }

    /// Wakes the threads waiting in [`Focus::wait_until`] to look again: a
    /// view was turned on or off, or a watcher is being stopped.
    pub fn wake(&self) {
        // Taken and let go: a waiter that found nothing to do under the lock
        // is waiting by now, and gets the notification.
        drop(self.turning.lock());
        self.turned.notify_all();
    }

    /// Waits until `done` holds, `timeout` at most (`None`: as long as it
    /// takes). `done` is asked again at each [`Focus::wake`]. The watchers
    /// that collect only while their view is shown sleep so until it is,
    /// rather than waking to look: on a virtual machine each wake costs a
    /// thread tens of microseconds.
    pub fn wait_until(&self, timeout: Option<Duration>, done: impl Fn() -> bool) {
        let deadline = timeout.map(|t| Instant::now() + t);
        let Ok(mut guard) = self.turning.lock() else { return };
        while !done() {
            let waited = match deadline {
                None => self.turned.wait(guard).ok(),
                Some(deadline) => {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return;
                    }
                    self.turned.wait_timeout(guard, left).ok().map(|(guard, _)| guard)
                }
            };
            match waited {
                Some(g) => guard = g,
                None => return,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// The view ends where its last row does, which can be inside a page;
    /// the collectors scan whole pages.
    #[test]
    fn a_view_covers_the_whole_pages_it_shows_a_part_of() {
        let focus = Focus::default();
        for (view, pages) in [
            ((0x1000, 0x3000), Some((0x1000, 0x3000))),
            ((0x1400, 0x2200), Some((0x1000, 0x3000))),
            ((0x1400, 0x1600), Some((0x1000, 0x2000))),
            ((0x1400, u64::MAX), Some((0x1000, u64::MAX - 0xfff))),
            ((0x1400, 0x1400), None),
        ] {
            focus.set(view.0, view.1);
            assert_eq!(focus.get(), pages, "{view:x?}");
        }
    }

    /// A watcher waiting for its view sleeps until the view is turned on,
    /// and for its timeout at most.
    #[test]
    fn a_wait_ends_when_the_view_is_turned_on_or_at_its_timeout() {
        let focus = Arc::new(Focus::default());
        let t = Instant::now();
        focus.wait_until(Some(Duration::from_millis(30)), || focus.sharing());
        assert!(t.elapsed() >= Duration::from_millis(30), "{:?}", t.elapsed());
        let other = focus.clone();
        let turner = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            other.set_sharing(true);
        });
        let t = Instant::now();
        focus.wait_until(None, || focus.sharing());
        assert!(focus.sharing() && t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
        turner.join().unwrap();
    }
}
