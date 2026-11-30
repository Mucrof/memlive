//! Hints from the viewer to the collectors.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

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
}

impl Focus {
    pub fn set(&self, start: u64, end: u64) {
        let value = (start < end).then_some((start, end));
        if let Ok(mut r) = self.range.lock() {
            *r = value;
        }
    }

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
        self.access_heat.store(on, Ordering::Relaxed);
    }

    pub fn access_heat(&self) -> bool {
        self.access_heat.load(Ordering::Relaxed)
    }

    pub fn set_sharing(&self, on: bool) {
        self.sharing.store(on, Ordering::Relaxed);
    }

    pub fn sharing(&self) -> bool {
        self.sharing.load(Ordering::Relaxed)
    }
}
