//! Stopping a program again and again until no thread of it is found in the middle of
//! changing its heap, whose records may not hold together then.
//!
//! A thread that holds the lock of an arena keeps a walk out of it. So it is worth half of
//! the time that the program may stand still to find the arena without. Of a thread that
//! was in malloc and holds no lock, only that is known. Mostly the records hold together
//! all the same, and a program can spend nearly all of its time in malloc. So few of the
//! tries go to finding it elsewhere. If a walk then comes upon records that do not hold
//! together, it is made once more.

use std::time::Duration;

use mlv_core::walk::{DOES_NOT_FIT, HeapWalk, WALK_BUDGET};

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
    /// The latest try's part of it.
    last: Duration,
    failed: u32,
}

impl Tries {
    pub(super) fn new(budget: Option<Duration>, retries: u32) -> Tries {
        Tries { budget, retries, spent: Duration::ZERO, last: Duration::ZERO, failed: 0 }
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
    /// for, which found an arena locked. Those that come to nothing may take half the
    /// budget, this one and the next counted as long as this one is so far, letting the
    /// threads go included.
    pub fn allow_another(&self, stopped: &Stopped) -> bool {
        let both = || (stopped.elapsed() + stopped.let_go_time()) * 2;
        self.failed < self.retries && self.budget.is_none_or(|b| self.spent + both() <= b / 2)
    }

    /// The same for one that found a thread in malloc, but no lock. Such tries may take
    /// about a tenth of the budget, and half of the retries.
    pub fn allow_a_cleaner(&self, stopped: &Stopped) -> bool {
        let both = || stopped.elapsed() * 2;
        self.failed < self.retries / 2 && self.budget.is_none_or(|b| self.spent + both() <= b / 10)
    }

    /// Whether to make `walk` once more, the program let go since: it left out what did
    /// not hold together, and had time enough. That may take half the budget in all, the
    /// next walk counted as long as this one.
    pub fn allow_a_repeat(&self, walk: &HeapWalk) -> bool {
        let is_torn = !walk.complete() && !walk.skipped.iter().any(|part| part.contains(DOES_NOT_FIT));
        is_torn && self.failed < self.retries && self.spent + self.last <= self.budget.unwrap_or(WALK_BUDGET) / 2
    }

    /// Lets the program go.
    pub fn let_go(&mut self, stopped: Stopped) {
        self.last = stopped.resume();
        self.spent += self.last;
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
