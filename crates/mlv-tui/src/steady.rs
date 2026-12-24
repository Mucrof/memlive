//! A fitted size that holds still.
//!
//! An overview has the finest size of cell at which everything fits on the screen.
//! Programs map memory for a moment and give it back, several times a second, and
//! each time another size fits. An overview that followed at once would jump between
//! the two sizes. So a size only counts once it was needed for most of a short while:
//! the cells get larger then, and a part of the memory is off the screen until then.
//! They get smaller once that was possible for ten seconds, since it only shows more
//! detail.

use std::cmp::Ordering;

/// For how much of [`WINDOW_NS`] larger cells must have been needed before the cells
/// get larger, in the program's time. What needs them for less is there for moments.
const LARGER_NS: u64 = 1_000_000_000;

/// How far back that is looked at. What is there for half of the time never takes a
/// second of it, whatever its rhythm.
const WINDOW_NS: u64 = 1_400_000_000;

/// How long smaller cells must have been possible before the cells get smaller.
pub(crate) const SMALLER_NS: u64 = 10_000_000_000;

/// A size that follows the one wanted. `K` is what it is for besides the program's
/// memory, such as the room on the screen: for another, the size wanted is taken at
/// once.
#[derive(Clone, Debug)]
pub(crate) struct Steady<K> {
    /// `None` if nothing is held: the next size wanted is the size.
    key: Option<K>,
    size: u64,
    /// Whether the size was needed for more than moments. If not, as when it was taken
    /// at once, it goes as soon as that is known.
    lasts: bool,
    /// When it was, last, or else when the size was taken.
    since: u64,
    /// The largest size that was needed for more than moments after that.
    most: u64,
    /// The sizes wanted lately, each with the time from which it was.
    wanted: Vec<(u64, u64)>,
    /// When the program began. For a second from then on, larger cells are taken at
    /// once.
    began: Option<u64>,
}

impl<K> Default for Steady<K> {
    /// For a program that begins with the first size.
    fn default() -> Self {
        Steady { key: None, size: 0, lasts: false, since: 0, most: 0, wanted: Vec::new(), began: None }
    }
}

impl<K: PartialEq> Steady<K> {
    /// Holds nothing: the next size wanted is the size.
    pub fn forget(&mut self) {
        self.key = None;
    }

    /// The size for `key` at the moment `now`, when `wanted` is the right one, and the
    /// moment at which it may change if `wanted` stays as it is. In a moment that stands
    /// still (`moves` is false), everything is on the screen at once.
    pub fn follow(&mut self, key: K, wanted: u64, now: u64, moves: bool) -> (u64, Option<u64>) {
        let began = *self.began.get_or_insert(now);
        if self.key.as_ref() != Some(&key) {
            self.key = Some(key);
            self.wanted = vec![(now, wanted)];
            self.take(wanted, false, now);
            return (wanted, None);
        }
        // Time can go back in a recording.
        self.since = self.since.min(now);
        self.wanted.iter_mut().for_each(|(from, _)| *from = now.min(*from));

        let lasting = self.lasting(now);
        if lasting >= self.size {
            (self.lasts, self.since, self.most) = (true, now, 0);
        } else {
            self.most = self.most.max(lasting);
        }
        if self.wanted.last().is_none_or(|&(_, last)| last != wanted) {
            let old = self.wanted.iter().rposition(|&(from, _)| now - from >= WINDOW_NS).unwrap_or(0);
            self.wanted.drain(..old);
            self.wanted.push((now, wanted));
        }

        let begins = (began..began + LARGER_NS).contains(&now);
        if wanted > self.size && (begins || !moves) {
            self.take(wanted, !moves, now);
        } else if lasting > self.size {
            self.take(lasting, true, now);
        } else if wanted < self.size && now - self.since >= self.patience() {
            // What was needed longer than for moments has to fit as well.
            self.take(wanted.max(self.most), self.most >= wanted, now);
        }
        let due = match wanted.cmp(&self.size) {
            Ordering::Greater => Some(now + LARGER_NS - self.needed(self.size + 1, now).min(LARGER_NS)),
            Ordering::Less => Some(self.since + self.patience()),
            Ordering::Equal => None,
        };
        (self.size, due)
    }

    fn take(&mut self, size: u64, lasts: bool, now: u64) {
        (self.size, self.lasts, self.since, self.most) = (size, lasts, now, 0);
    }

    /// How long the size stays when a smaller one is enough.
    fn patience(&self) -> u64 {
        if self.lasts { SMALLER_NS } else { WINDOW_NS }
    }

    /// The largest size that was needed for more than moments until `now`. 0 as long as
    /// that is not known.
    fn lasting(&self, now: u64) -> u64 {
        let sizes = self.wanted.iter().map(|&(_, size)| size);
        sizes.filter(|&size| self.needed(size, now) >= LARGER_NS).max().unwrap_or(0)
    }

    /// For how much of the last [`WINDOW_NS`] before `now` cells of `size` or larger ones
    /// were wanted.
    fn needed(&self, size: u64, now: u64) -> u64 {
        let ends = self.wanted.iter().skip(1).map(|&(from, _)| from).chain([now]);
        let stretches = self.wanted.iter().zip(ends).filter(|((_, wanted), _)| *wanted >= size);
        stretches.map(|(&(from, _), end)| end.saturating_sub(from.max(now.saturating_sub(WINDOW_NS)))).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: u64 = 1_000_000_000;
    const TENTH: u64 = SECOND / 10;

    /// The size after each of `steps`: the moment in tenths of a second, and the size
    /// wanted then.
    fn sizes(steps: &[(u64, u64)]) -> Vec<u64> {
        let mut steady = Steady::default();
        steps.iter().map(|&(at, wanted)| steady.follow((), wanted, at * TENTH, true).0).collect()
    }

    /// The same for 40 seconds of a program that needs 4 for the first `quiet` tenths of
    /// every `period` tenths of a second, and 16 for the others.
    fn sizes_of_moments(quiet: u64, period: u64) -> Vec<u64> {
        let steps: Vec<_> = (0..400).map(|i| (i, if i % period < quiet { 4 } else { 16 })).collect();
        sizes(&steps)
    }

    #[test]
    fn what_a_program_maps_for_a_moment_changes_nothing() {
        // Half a second of every second, for as long as one looks.
        let steps: Vec<_> = (0..400).map(|i| (i, if i < 20 || i % 10 < 5 { 4 } else { 16 })).collect();
        assert_eq!(sizes(&steps), [4; 400]);
        // It was quiet for a minute, without a frame.
        assert_eq!(sizes(&[(0, 4), (600, 16), (603, 4)]), [4, 4, 4]);
        // Freed for a moment.
        assert_eq!(sizes(&[(0, 4), (20, 4), (30, 1), (40, 4), (125, 1), (135, 4), (140, 1)]), [4; 7]);
    }

    /// A program that does so from the beginning has everything on the screen in its first
    /// second. The cells then get as small as what stays allows, and hold still.
    #[test]
    fn a_program_that_begins_with_moments_settles() {
        for (quiet, period) in [(3, 5), (1, 2), (7, 10), (5, 10), (6, 12), (9, 18)] {
            let sizes = sizes_of_moments(quiet, period);
            let larger = quiet as usize;
            let settled = sizes.iter().rposition(|&size| size == 16).unwrap() + 1;
            assert_eq!(sizes[..larger], vec![4; larger]);
            assert_eq!(sizes[larger..settled], vec![16; settled - larger], "{quiet} of {period}");
            assert!(settled < 25, "{quiet} of {period}: settled after {settled} tenths of a second");
        }
    }

    /// What is there most of the time is not left off the screen for the short breaks in
    /// between.
    #[test]
    fn a_short_break_changes_nothing() {
        for (quiet, period) in [(1, 9), (2, 10), (1, 4), (2, 8)] {
            let larger = quiet as usize;
            assert_eq!(sizes_of_moments(quiet, period)[larger..], vec![16; 400 - larger], "{quiet} of {period}");
        }
        // Later than in the first second.
        let steps: Vec<_> = (0..400).map(|i| (i, if i < 20 || i % 9 < 1 { 4 } else { 16 })).collect();
        let sizes = sizes(&steps);
        assert_eq!((&sizes[..30], &sizes[35..]), (&[4; 30][..], &[16; 365][..]));
    }

    #[test]
    fn what_stays_changes_the_size() {
        assert_eq!(sizes(&[(0, 4), (20, 4), (30, 16), (39, 16), (40, 16), (41, 16)]), [4, 4, 4, 4, 16, 16]);
        assert_eq!(sizes(&[(0, 4), (20, 4), (30, 1), (129, 1), (130, 1)]), [4, 4, 4, 4, 1]);
        // Each only once it was needed for a second.
        assert_eq!(sizes(&[(0, 4), (20, 4), (30, 8), (35, 64), (40, 64), (44, 64), (45, 64)]), [4, 4, 4, 4, 8, 8, 64]);
        // For a part of the ten seconds, more was needed than for the rest.
        let steps = [(0, 64), (20, 1), (50, 8), (90, 1), (119, 1), (120, 1), (219, 1), (220, 1)];
        assert_eq!(sizes(&steps), [64, 64, 64, 64, 64, 8, 8, 1]);
        // Again and again for longer than a second, but never for ten seconds without.
        assert_eq!(sizes_of_moments(30, 60)[40..], [16; 360]);
    }

    #[test]
    fn a_start_and_another_screen_are_fitted_at_once() {
        assert_eq!(sizes(&[(0, 1), (2, 2), (9, 8), (19, 8), (25, 8)]), [1, 2, 8, 8, 8]);
        let mut steady = Steady::default();
        assert_eq!(steady.follow("80x24", 4, 0, true).0, 4);
        assert_eq!(steady.follow("80x24", 16, 5 * SECOND, true), (4, Some(6 * SECOND)));
        assert_eq!(steady.follow("120x40", 8, 5 * SECOND, true), (8, None));
        assert_eq!(steady.follow("120x40", 64, 5 * SECOND, true), (8, Some(6 * SECOND)), "no program begins");
        steady.forget();
        assert_eq!(steady.follow("120x40", 1, 20 * SECOND, true), (1, None));
        // Fitted in a moment that needs more, the cells are smaller soon after.
        steady.forget();
        assert_eq!(steady.follow("120x40", 64, 300 * TENTH, true), (64, None));
        assert_eq!(steady.follow("120x40", 1, 302 * TENTH, true), (64, Some(314 * TENTH)));
        assert_eq!(steady.follow("120x40", 1, 314 * TENTH, true), (1, None));
    }

    /// Nothing would come to draw what is off the screen in a moment that stands
    /// still.
    #[test]
    fn a_paused_moment_has_everything_on_the_screen() {
        let mut steady = Steady::default();
        steady.follow((), 4, 0, false);
        assert_eq!(steady.follow((), 16, 5 * SECOND, false).0, 16);
        assert_eq!(steady.follow((), 4, 4 * SECOND, false).0, 16, "one step back in time");
        assert_eq!(steady.follow((), 4, 5 * SECOND, false).0, 16);
        assert_eq!(steady.follow((), 4, 15 * SECOND, false).0, 4);
    }
}
