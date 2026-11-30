//! Hints from the viewer to the collectors.

use std::sync::Mutex;

/// The address range the user is looking at right now.
///
/// The interface updates it whenever the visible part of the grid changes;
/// the residency scanner reads it to scan that range far more often than the
/// rest of the address space ("foveated" sampling). It is a hint only:
/// collectors work without it and never block on it.
#[derive(Debug, Default)]
pub struct Focus {
    range: Mutex<Option<(u64, u64)>>,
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
}
