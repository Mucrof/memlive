//! How late a live view is. Over a connection that takes less than a busy
//! program has to tell, megabytes of events are under way, in `memlive serve`
//! and in what carries them, and the view shows the program as it was seconds
//! ago.

use super::App;

const SECOND: u64 = 1_000_000_000;

/// How old what comes is when it comes, by the collectors' clock.
#[derive(Default)]
pub(super) struct Delay {
    /// Since when the youngest is looked for, and its age.
    since: Option<u64>,
    youngest: Option<u64>,
    /// The age of the youngest that came in the second before.
    shown: u64,
}

impl Delay {
    /// Something comes at `now` that happened at `ts`. It may be old for a
    /// reason of its own, as a reading that took long or the first of a
    /// session, so the youngest of all that comes within a second counts.
    pub(super) fn comes(&mut self, now: u64, ts: u64) {
        let age = now.saturating_sub(ts);
        let youngest = self.youngest.map_or(age, |y| y.min(age));
        if now.saturating_sub(*self.since.get_or_insert(now)) < SECOND {
            self.youngest = Some(youngest);
        } else {
            *self = Delay { since: Some(now), youngest: None, shown: youngest };
        }
    }
}

impl App {
    /// How many seconds late the events come that a live view shows. None for
    /// less than two, which a very busy program on this machine reaches.
    pub fn late(&self) -> Option<u64> {
        Some(self.delay.shown / SECOND).filter(|&seconds| seconds >= 2)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_youngest_of_a_second_tells_how_late_all_come() {
        let mut delay = Delay::default();
        // One that comes at once, among old ones.
        delay.comes(100 * SECOND, 93 * SECOND);
        delay.comes(100 * SECOND + 2, 100 * SECOND);
        delay.comes(101 * SECOND, 95 * SECOND);
        assert_eq!(delay.shown, 2);
        // All of them late.
        for tenths in 11..=20 {
            assert_eq!(delay.shown, 2);
            delay.comes(100 * SECOND + tenths * SECOND / 10, 97 * SECOND + tenths * SECOND / 10);
        }
        assert_eq!(delay.shown, 3 * SECOND);
    }
}
