//! Stopping a program again and again until no thread of it is found in the middle of
//! changing its heap, whose records may not hold together then.

use std::time::Duration;

use mlv_core::walk::HeapWalk;

use crate::stop::Stopped;

/// How often a walk starts again, 2 ms apart, before it takes the heap as it is and
/// leaves out the arenas whose lock a thread holds (within a budget, fewer: see
/// [`Tries::allow_another`]).
pub(super) const RETRIES: u32 = 50;

/// How long the program stood still for the tries so far, and may for the rest.
pub(crate) struct Tries {
    /// In all; `None` for as long as it takes.
    budget: Option<Duration>,
    /// How many tries may come to nothing.
    retries: u32,
    spent: Duration,
    failed: u32,
}

impl Tries {
    pub(super) fn new(budget: Option<Duration>, retries: u32) -> Tries {
        Tries { budget, retries, spent: Duration::ZERO, failed: 0 }
    }

    /// The tries of a walk for which the program may stand still for `budget` in all.
    pub fn within(budget: Duration) -> Tries {
        Tries::new(Some(budget), RETRIES)
    }

    /// How long the program stood still so far.
    pub fn spent(&self) -> Duration {
        self.spent
    }

    /// How many tries came to nothing.
    pub fn failed(&self) -> u32 {
        self.failed
    }

    /// How long the program may still stand still.
    pub fn left(&self) -> Option<Duration> {
        self.budget.map(|b| b.saturating_sub(self.spent))
    }

    /// Whether there may be another try after the one that the program is `stopped`
    /// for. Those that come to nothing may take half the budget, this one and the
    /// next counted as long as this one is so far, letting the threads go included.
    pub fn allow_another(&self, stopped: &Stopped) -> bool {
        let both = || (stopped.elapsed() + stopped.let_go_time()) * 2;
        self.failed < self.retries && self.budget.is_none_or(|b| self.spent + both() <= b / 2)
    }

    /// Lets the program go.
    pub fn let_go(&mut self, stopped: Stopped) {
        self.spent += stopped.resume();
    }

    /// After a try that came to nothing, gives the program's threads a moment to go on.
    pub fn wait(&mut self) {
        self.failed += 1;
        std::thread::sleep(Duration::from_millis(2));
    }

    /// Notes in `walk` how long the program stood still for it.
    pub fn note_in(&self, walk: &mut HeapWalk) {
        walk.stopped_ns = self.spent.as_nanos() as u64;
        walk.retries = self.failed;
    }
}
