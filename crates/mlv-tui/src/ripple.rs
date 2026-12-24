//! The ripples that `O` starts on the map: what a place in memory leads to, step
//! by step (see [`mlv_core::ripples`]), how far they have come, and how bright each
//! step is.
//!
//! # One moment
//!
//! All of it is read before the first step shows. The program goes on meanwhile,
//! and nothing that it allocates or frees since then changes the picture: the
//! blocks stay as they were read, and the inspector says when that was.
//!
//! # The pace
//!
//! The eye can follow two steps a second, but a list has a step for each node. So
//! after the first seconds the steps come faster and faster, until they are fast
//! enough to show all of them within [`WHOLE`] seconds.
//!
//! # The light
//!
//! A step comes in nearly white and then takes on its own color. The earlier a
//! step was, the darker its color is, so that the brightness tells the order in
//! which the blocks were reached, also when the last step has come.

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::Duration;

use mlv_core::heap::{Allocation, Heap, StackId};
use mlv_core::leaks::Held;
use mlv_core::ripples::{Progress, Reached, Ripples};

use crate::app::BUSY_POLL;
use crate::history::Moment;
use crate::palette::{Hue, PageState, darken, mix};

type Rgb = (u8, u8, u8);

/// Steps a second at first, and for how many seconds.
const SLOW: f64 = 2.0;
const SLOW_FOR: f64 = 2.0;

/// The seconds in which all steps show, unless there are few enough to show each
/// one slowly.
pub const WHOLE: f64 = 12.0;

/// The seconds in which the pace doubles while it rises.
const DOUBLES_IN: f64 = 0.3;

/// How long a step glows, in seconds, and in steps at least.
const GLOWS_FOR: f64 = 0.4;
const GLOWS_FOR_STEPS: f64 = 2.0;

/// The seconds in which the glow goes once the last step has come.
const FADES_IN: f64 = 1.0;

/// How far towards white a step glows as it comes.
const GLOW: f64 = 0.7;

/// The share of its own lightness that the first of many steps keeps.
const DARKEST: f64 = 0.55;

/// Levels of lightness, and of the glow. Working out a color takes about a
/// microsecond, so each is worked out once.
const LEVELS: u8 = 32;

/// What the ripples started from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    Block,
    Blocks,
    Variable,
    Stack,
    Memory,
}

/// Where the ripples started: `[start, end)`, what that is, and its name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Start {
    pub start: u64,
    pub end: u64,
    pub origin: Origin,
    pub name: String,
}

/// Who allocated a block, and when.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Who {
    born_ns: u64,
    tid: u32,
    stack: StackId,
}

/// The pointers are being followed, in a thread of its own. It gives up once
/// nobody waits for it any more.
pub(crate) struct Reading {
    pub(crate) result: Receiver<Result<Ripples, String>>,
    pub(crate) progress: Arc<Progress>,
}

impl Drop for Reading {
    fn drop(&mut self) {
        self.progress.give_up();
    }
}

/// The ripples on the map.
pub struct Ripple {
    pub start: Start,
    /// What was shown as they started: the present or a moment of the recording,
    /// and how many programs the process had executed by then.
    pub(crate) moment: Moment,
    pub(crate) execs: usize,
    /// Whether every block of the heap was known. The pointers may lead to those that
    /// were not.
    pub(crate) all_known: bool,
    /// `Z` was pressed before all was read: it waits for that.
    pub(crate) to_fit: bool,
    state: State,
    /// The time since the picture changed last.
    waited: Duration,
}

enum State {
    Reading(Reading),
    Spreading(Spread),
}

impl Ripple {
    pub(crate) fn new(start: Start, moment: Moment, execs: usize, all_known: bool, reading: Reading) -> Ripple {
        let state = State::Reading(reading);
        Ripple { start, moment, execs, all_known, to_fit: false, state, waited: Duration::ZERO }
    }

    /// The blocks reached so far, while the pointers are being followed.
    pub fn reading(&self) -> Option<u64> {
        match &self.state {
            State::Reading(reading) => Some(reading.progress.blocks()),
            State::Spreading(_) => None,
        }
    }

    /// The steps, once all have been read.
    pub fn spread(&self) -> Option<&Spread> {
        match &self.state {
            State::Reading(_) => None,
            State::Spreading(spread) => Some(spread),
        }
    }

    pub(crate) fn spread_mut(&mut self) -> Option<&mut Spread> {
        match &mut self.state {
            State::Reading(_) => None,
            State::Spreading(spread) => Some(spread),
        }
    }

    /// Takes what was read, if it is there: true if so, and why there is nothing if
    /// it could not be read. `heap` tells who allocated the blocks.
    pub(crate) fn take(&mut self, heap: &Heap) -> Result<bool, String> {
        let State::Reading(reading) = &self.state else { return Ok(false) };
        match reading.result.try_recv() {
            Ok(Ok(found)) => {
                self.state = State::Spreading(Spread::new(found, heap));
                Ok(true)
            }
            Ok(Err(why)) => Err(why),
            Err(TryRecvError::Empty) => Ok(false),
            Err(TryRecvError::Disconnected) => Err("the reading failed".into()),
        }
    }

    /// Whether there are steps to go through, or can be: Space, `.` and `,` are theirs
    /// then.
    pub fn has_steps(&self) -> bool {
        self.spread().is_none_or(|spread| spread.last() > 0)
    }

    /// Whether the picture changes with time alone.
    pub fn moves(&self) -> bool {
        self.spread().is_none_or(Spread::moves)
    }

    /// `elapsed` has gone by. True if the picture changed: that is as often as frames
    /// are worth drawing, however often this is asked.
    pub(crate) fn tick(&mut self, elapsed: Duration) -> bool {
        if !self.moves() {
            self.waited = Duration::ZERO;
            return false;
        }
        self.waited += elapsed;
        // The loop can come back a little early.
        if self.waited < BUSY_POLL - Duration::from_millis(3) {
            return false;
        }
        let waited = std::mem::take(&mut self.waited);
        if let Some(spread) = self.spread_mut() {
            spread.advance(waited);
        }
        true
    }

    /// The step that lights `[start, end)`: the latest that has reached something
    /// there, if any has by now.
    pub fn lit(&self, start: u64, end: u64) -> Option<u32> {
        let from = self.start_apart().filter(|from| from.start < end && start < from.end);
        let latest = self.spread().and_then(|spread| spread.lit_in(start, end).map(|(b, _)| b.step).max());
        latest.max(from.map(|_| 0))
    }

    /// Where they started, unless those are blocks, which are among those that were
    /// found once all is read.
    fn start_apart(&self) -> Option<&Start> {
        let found = self.spread().is_some_and(|spread| spread.upto[0].blocks > 0);
        (!found).then_some(&self.start)
    }

    /// Where to look in `[start, end)`: at where they started, else at the first
    /// block that is lit by now.
    pub fn first_lit(&self, start: u64, end: u64) -> Option<u64> {
        if (start..end).contains(&self.start.start) {
            return Some(self.start.start);
        }
        let from = self.start_apart().filter(|from| from.start < end && start < from.end);
        let block = self.spread().and_then(|spread| Some(spread.lit_in(start, end).next()?.0.start));
        [from.map(|from| from.start), block].into_iter().flatten().min().map(|at| at.max(start))
    }

    /// The color of memory that `step` reached, whose own color is `rgb`.
    pub fn light(&self, rgb: Rgb, step: u32) -> Rgb {
        let (order, glow) = self.spread().map_or((1.0, 1.0), |spread| (spread.order(step), spread.glow(step)));
        lit_rgb(rgb, order, glow)
    }

    /// `rgb` as it is for the first step, for the last one, and in between, for the
    /// legend.
    pub fn scale<const N: usize>(rgb: Rgb) -> [Rgb; N] {
        std::array::from_fn(|i| lit_rgb(rgb, i as f64 / (N - 1).max(1) as f64, 0.0))
    }

    /// `rgb` as it is for a step that comes just now.
    pub fn glowing(rgb: Rgb) -> Rgb {
        lit_rgb(rgb, 1.0, 1.0)
    }
}

/// Whether a cell of `hue` can be lit. The grays say that there is nothing to color,
/// and lit, they would look like what was not reached.
pub fn can_be_lit(hue: &Hue) -> bool {
    let gray = matches!(hue, Hue::NoBlock | Hue::SoloOther | Hue::UnknownHeap | Hue::NotTracked);
    !gray && !matches!(hue, Hue::Page(PageState::Unknown | PageState::Absent))
}

/// `rgb` of a step whose place in the order is `order`, from 0 for the first of many
/// to 1 for the latest, and that still glows by `glow`, from 1 to 0.
fn lit_rgb(rgb: Rgb, order: f64, glow: f64) -> Rgb {
    thread_local! {
        static KNOWN: RefCell<HashMap<(Rgb, u8, u8), Rgb>> = RefCell::default();
    }
    let level = |share: f64| (share.clamp(0.0, 1.0) * f64::from(LEVELS)).round() as u8;
    let share = |level: u8| f64::from(level) / f64::from(LEVELS);
    let (order, glow) = (level(order), level(glow));
    KNOWN.with_borrow_mut(|known| {
        *known.entry((rgb, order, glow)).or_insert_with(|| {
            let own = darken(rgb, DARKEST + (1.0 - DARKEST) * share(order));
            mix(own, (255, 255, 255), GLOW * share(glow))
        })
    })
}

/// Where the place of a block ends. One of no bytes takes a byte, as in the heap.
fn end_of(b: &Reached) -> u64 {
    b.end.max(b.start.saturating_add(1))
}

/// The blocks that were found, and how far the steps have come among them.
pub struct Spread {
    found: Ripples,
    /// Who allocated each of them, where the model still knew.
    who: Vec<Option<Who>>,
    /// The blocks that each step reached, with those of the steps before it.
    upto: Vec<Held>,
    /// How far it is, in steps: step 3 has just come at 3.0, and at 3.9 the next is
    /// about to.
    pos: f64,
    /// Steps a second, and the seconds that the steps have run.
    pace: f64,
    ran: f64,
    /// So many steps glow.
    glows: f64,
    /// The share of the glow that has gone since the last step came.
    faded: f64,
    held: bool,
}

impl Spread {
    fn new(found: Ripples, heap: &Heap) -> Spread {
        let ends = found.blocks.first().zip(found.blocks.last());
        let (first, last) = ends.map_or((0, 0), |(first, last)| (first.start, last.start.saturating_add(1)));
        // Both are in address order. Looking up each of a million takes much longer.
        let mut known = heap.overlapping(first, last).peekable();
        let who = |b: &Reached| {
            while known.next_if(|(start, _)| *start < b.start).is_some() {}
            // Another one can be there by now.
            let same = |(start, al): &&(u64, &Allocation)| *start == b.start && al.born_ns <= found.at_ns;
            let (_, al) = known.peek().filter(same)?;
            Some(Who { born_ns: al.born_ns, tid: al.tid, stack: al.stack })
        };
        let who = found.blocks.iter().map(who).collect();
        let mut upto = found.by_step();
        let mut sum = Held::default();
        for step in &mut upto {
            sum += *step;
            *step = sum;
        }
        if upto.is_empty() {
            upto.push(sum);
        }
        let mut spread =
            Spread { found, who, upto, pos: 0.0, pace: SLOW, ran: 0.0, glows: 0.0, faded: 0.0, held: false };
        spread.start_again();
        spread
    }

    /// What was read.
    pub fn found(&self) -> &Ripples {
        &self.found
    }

    /// The number of the last step.
    pub fn last(&self) -> u32 {
        (self.upto.len() - 1) as u32
    }

    /// The step that came last.
    pub fn step(&self) -> u32 {
        (self.pos as u32).min(self.last())
    }

    pub fn at_end(&self) -> bool {
        self.step() == self.last()
    }

    /// The user holds it, or steps through it.
    pub fn is_held(&self) -> bool {
        self.held && !self.at_end()
    }

    /// The blocks reached so far.
    pub fn so_far(&self) -> Held {
        self.upto[self.step() as usize]
    }

    /// The blocks that the step that came last reached.
    pub fn newest(&self) -> Held {
        let step = self.step() as usize;
        let before = if step == 0 { Held::default() } else { self.upto[step - 1] };
        Held { bytes: self.upto[step].bytes - before.bytes, blocks: self.upto[step].blocks - before.blocks }
    }

    /// The blocks reached so far of which no byte lies in one of `ranges`, which are in
    /// address order.
    pub fn outside(&self, ranges: impl IntoIterator<Item = (u64, u64)>) -> Held {
        let (mut outside, mut last) = (self.so_far(), None);
        for (b, _) in ranges.into_iter().flat_map(|(start, end)| self.lit_in(start, end)) {
            // One that reaches into several of them counts once.
            if last < Some(b.start) {
                last = Some(b.start);
                outside.blocks -= 1;
                outside.bytes -= b.end - b.start;
            }
        }
        outside
    }

    /// The blocks reached so far that have a byte in `[start, end)`, in address
    /// order.
    fn lit_in(&self, start: u64, end: u64) -> impl Iterator<Item = (&Reached, Option<Who>)> {
        let (blocks, step) = (&self.found.blocks, self.step());
        let first = blocks.partition_point(|b| end_of(b) <= start);
        let there = blocks[first..].iter().zip(&self.who[first..]).take_while(move |(b, _)| b.start < end);
        there.filter(move |(b, _)| b.step <= step).map(|(b, who)| (b, *who))
    }

    /// The same blocks as they were allocated, each with its bytes in `[start, end)`:
    /// those of which that is known.
    pub fn allocations_in(&self, start: u64, end: u64) -> impl Iterator<Item = (Allocation, u64)> {
        self.lit_in(start, end).filter_map(move |(b, who)| {
            let Who { born_ns, tid, stack } = who?;
            let inside = end_of(b).min(end).saturating_sub(b.start.max(start));
            Some((Allocation { size: b.end - b.start, born_ns, tid, stack }, inside))
        })
    }

    /// The range that all blocks found lie in, whatever step reached them.
    pub fn range(&self) -> Option<(u64, u64)> {
        let blocks = &self.found.blocks;
        Some((blocks.first()?.start, blocks.iter().map(|b| b.end).max()?))
    }

    /// Whether a step that is still to come reaches something in `[start, end)`.
    pub fn comes_to(&self, start: u64, end: u64) -> bool {
        let blocks = &self.found.blocks;
        let first = blocks.partition_point(|b| end_of(b) <= start);
        blocks[first..].iter().take_while(|b| b.start < end).any(|b| b.step > self.step())
    }

    /// The place of `step` among those that have come: 1 for the latest, near 0 for
    /// the first of many.
    fn order(&self, step: u32) -> f64 {
        f64::from(step + 1) / f64::from(self.step() + 1)
    }

    /// How much `step` still glows, from 1 to 0.
    fn glow(&self, step: u32) -> f64 {
        let since = self.pos - f64::from(step);
        (1.0 - since / self.glows).clamp(0.0, 1.0) * (1.0 - self.faded)
    }

    fn moves(&self) -> bool {
        !self.held && !(self.at_end() && self.faded >= 1.0)
    }

    fn advance(&mut self, elapsed: Duration) {
        if !self.moves() {
            return;
        }
        let secs = elapsed.as_secs_f64();
        if self.at_end() {
            self.faded = (self.faded + secs / FADES_IN).min(1.0);
            return;
        }
        let last = f64::from(self.last());
        if self.ran >= SLOW_FOR {
            let needed = (last - self.pos) / (WHOLE - self.ran).max(1.0);
            // Never slower again: at the end the steps would crawl.
            self.pace = self.pace.max(needed.min(self.pace * (secs / DOUBLES_IN).exp2()));
        }
        self.ran += secs;
        self.pos = (self.pos + self.pace * secs).min(last);
        self.glows = (self.pace * GLOWS_FOR).max(GLOWS_FOR_STEPS);
    }

    /// Space: holds it, goes on, or shows it all once more after the last step.
    pub(crate) fn hold(&mut self) {
        if self.at_end() {
            return self.start_again();
        }
        self.held = !self.held;
        // It goes on as slowly as it began.
        self.pace = SLOW;
    }

    fn start_again(&mut self) {
        (self.pos, self.pace, self.ran) = (0.0, SLOW, 0.0);
        (self.glows, self.faded, self.held) = (GLOWS_FOR_STEPS, 0.0, false);
    }

    /// `.` and `,`: shows the next step or the one before, and holds there.
    pub(crate) fn go(&mut self, forward: bool) {
        let step = if forward { self.step() + 1 } else { self.step().saturating_sub(1) };
        self.pos = f64::from(step.min(self.last()));
        (self.glows, self.faded, self.held) = (GLOWS_FOR_STEPS, 0.0, true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ripples that started in a block at 0x1000, with a block of 16 bytes every
    /// 32, reached in the `steps` given.
    fn spread(steps: &[u32]) -> Spread {
        let block = |(i, &step): (usize, &u32)| {
            let start = 0x1000 + 32 * i as u64;
            Reached { start, end: start + 16, step }
        };
        let blocks = steps.iter().enumerate().map(block).collect();
        Spread::new(Ripples { blocks, ..Ripples::default() }, &Heap::default())
    }

    fn ripple(steps: &[u32]) -> Ripple {
        let start = Start { start: 0x1000, end: 0x1010, origin: Origin::Block, name: "a block".into() };
        let state = State::Spreading(spread(steps));
        let (moment, waited) = (Moment::Live, Duration::ZERO);
        Ripple { start, moment, execs: 0, all_known: true, to_fit: false, state, waited }
    }

    /// Runs `s` at 30 frames a second until nothing moves, and returns the seconds
    /// until the last step came and until its glow was gone.
    fn run(s: &mut Spread) -> (f64, f64) {
        let (frame, mut frames, mut last) = (Duration::from_millis(33), 0, None);
        while s.moves() {
            s.advance(frame);
            frames += 1;
            assert!(frames < 100_000, "it never ends");
            if s.at_end() {
                last.get_or_insert(frames);
            }
        }
        let secs = |frames: i32| f64::from(frames) * frame.as_secs_f64();
        (secs(last.unwrap_or(0)), secs(frames))
    }

    #[test]
    fn a_step_comes_every_half_second() {
        let mut s = spread(&[0, 1, 2, 3]);
        assert_eq!((s.step(), s.last()), (0, 3));
        s.advance(Duration::from_millis(490));
        assert_eq!(s.step(), 0);
        s.advance(Duration::from_millis(20));
        assert_eq!(s.step(), 1);
        let (last, gone) = run(&mut s);
        assert!((0.9..1.1).contains(&last), "two more steps came within {last} s");
        assert!((0.9..1.1).contains(&(gone - last)), "the glow went in {} s", gone - last);
    }

    /// A list of a million nodes has a million steps, and all of them show.
    #[test]
    fn many_steps_take_no_longer_than_a_few_seconds() {
        for steps in [25, 100, 400, 10_000, 1_000_000] {
            let mut s = spread(&(0..steps).collect::<Vec<u32>>());
            s.advance(Duration::from_secs(1));
            assert_eq!(s.step(), 2, "the first steps are slow however many there are");
            let (last, _) = run(&mut s);
            assert!((10.0..WHOLE + 1.0).contains(&(last + 1.0)), "{steps} steps took {last} s");
            assert_eq!(s.so_far().blocks, u64::from(steps));
        }
    }

    #[test]
    fn the_counts_go_along_with_the_steps() {
        let mut s = spread(&[0, 1, 1, 2]);
        let held = |blocks: u64| Held { bytes: 16 * blocks, blocks };
        assert_eq!((s.newest(), s.so_far()), (held(1), held(1)));
        s.go(true);
        assert_eq!((s.newest(), s.so_far()), (held(2), held(3)));
        assert_eq!(s.outside([(0x1000, 0x1020)]), held(2), "the first block alone lies there");
        assert_eq!(s.outside([(0x1000, 0x1008), (0x1008, 0x1020)]), held(2), "it lies in both and counts once");
        assert_eq!(s.outside([(0x0, 0x2000)]), held(0));
        assert_eq!(s.outside([]), held(3));
        s.go(true);
        assert_eq!((s.newest(), s.so_far(), s.at_end()), (held(1), held(4), true));
        s.go(true);
        assert_eq!(s.step(), 2, "there is no step after the last");
    }

    #[test]
    fn a_step_by_hand_holds_and_space_goes_on() {
        let mut s = spread(&[0, 1, 2, 3, 4]);
        s.advance(Duration::from_millis(700));
        assert_eq!(s.step(), 1);
        s.go(false);
        assert_eq!((s.step(), s.is_held(), s.moves()), (0, true, false));
        s.go(true);
        s.go(true);
        s.advance(Duration::from_secs(9));
        assert_eq!(s.step(), 2, "it stays there");
        s.hold();
        assert_eq!((s.is_held(), s.moves()), (false, true));
        s.advance(Duration::from_millis(510));
        assert_eq!(s.step(), 3);
        run(&mut s);
        assert_eq!((s.step(), s.moves()), (4, false));
        s.hold();
        assert_eq!((s.step(), s.moves()), (0, true), "after the last step, it starts again");
    }

    /// Brightness tells the order: the newest step is the brightest, and of the
    /// others, the later the brighter, while they spread and after the last step.
    #[test]
    fn a_later_step_is_brighter() {
        let heap = (235, 130, 60);
        let luma = |(r, g, b): Rgb| 2 * u32::from(r) + 7 * u32::from(g) + u32::from(b);
        let mut r = ripple(&[0, 1, 2, 3, 4, 5, 6, 7]);
        for _ in 0..200 {
            r.spread_mut().unwrap().advance(Duration::from_millis(33));
            let step = r.spread().unwrap().step();
            let lights: Vec<u32> = (0..=step).map(|s| luma(r.light(heap, s))).collect();
            assert!(lights.is_sorted_by(|a, b| a < b), "{lights:?}");
        }
        assert!(!r.moves());
        assert_eq!(r.light(heap, 7), heap, "at the end, the last step has the color itself");
        assert_eq!(Ripple::scale::<3>(heap)[2], heap);
        assert!(luma(Ripple::scale::<3>(heap)[0]) < luma(r.light(heap, 0)), "the first of many is the darkest");
    }

    /// A busy program has the loop come back all the time. No more frames are drawn
    /// for that, and no time is lost.
    #[test]
    fn frames_are_drawn_at_their_own_pace() {
        let mut r = ripple(&[0, 1, 2, 3]);
        let drawn = (0..500).filter(|_| r.tick(Duration::from_millis(2))).count();
        assert!((30..=34).contains(&drawn), "{drawn} frames in a second");
        assert_eq!(r.spread().unwrap().step(), 1, "nearly two steps in a second");
        r.spread_mut().unwrap().hold();
        assert!(!r.tick(Duration::from_secs(60)));
        r.spread_mut().unwrap().hold();
        assert!(!r.tick(Duration::from_millis(2)), "the time it was held does not count");
    }

    #[test]
    fn a_range_is_lit_by_its_latest_step() {
        let mut r = ripple(&[0, 2, 1]);
        assert_eq!(r.lit(0x1000, 0x1100), Some(0));
        assert_eq!(r.lit(0x1020, 0x1100), None, "nothing else yet");
        assert!(r.spread().unwrap().comes_to(0x1020, 0x1100));
        r.spread_mut().unwrap().go(true);
        assert_eq!(r.lit(0x1000, 0x1100), Some(1));
        r.spread_mut().unwrap().go(true);
        assert_eq!(r.lit(0x1000, 0x1100), Some(2));
        assert_eq!((r.lit(0x1008, 0x1009), r.lit(0x1010, 0x1020)), (Some(0), None), "between two blocks");
        assert_eq!(r.first_lit(0, 0x2000), Some(0x1000));
        assert_eq!(r.first_lit(0x1028, 0x2000), Some(0x1028), "the block that reaches into the range");
        assert_eq!(r.first_lit(0x1050, 0x2000), None);
        assert!(!r.spread().unwrap().comes_to(0, u64::MAX));
    }

    /// `malloc(0)` returns a block as well, and a cell can hold nothing else.
    #[test]
    fn a_block_of_no_bytes_is_lit_too() {
        let mut heap = Heap::default();
        heap.alloc(0x1000, 0, 7, 3, 0);
        let blocks = vec![Reached { start: 0x1000, end: 0x1000, step: 0 }];
        let s = Spread::new(Ripples { blocks, ..Ripples::default() }, &heap);
        let in_cell: Vec<_> = s.allocations_in(0x1000, 0x1010).map(|(al, bytes)| (al.tid, bytes)).collect();
        assert_eq!(in_cell, [(7, 1)]);
        assert_eq!((s.lit_in(0xff0, 0x1000).count(), s.lit_in(0x1001, 0x1010).count()), (0, 0));
    }

    /// A variable is no block: its own memory is lit, though none was found there.
    #[test]
    fn the_start_is_lit_where_it_is_no_block() {
        let mut r = ripple(&[1, 2]);
        (r.start.start, r.start.end) = (0x500, 0x508);
        assert_eq!(r.lit(0x500, 0x510), Some(0));
        assert_eq!(r.lit(0x1000, 0x1100), None);
        r.spread_mut().unwrap().go(true);
        assert_eq!((r.lit(0x500, 0x510), r.lit(0x1000, 0x1100)), (Some(0), Some(1)));
        assert_eq!(r.spread().unwrap().newest().blocks, 1);
    }

    /// The reading ends once the ripples are gone.
    #[test]
    fn nobody_reads_on_for_ripples_that_ended() {
        let progress = Arc::new(Progress::default());
        let (_to, result) = std::sync::mpsc::channel();
        let start = Start { start: 0, end: 8, origin: Origin::Memory, name: String::new() };
        let mut r = Ripple::new(start, Moment::Live, 0, true, Reading { result, progress: progress.clone() });
        assert_eq!((r.reading(), r.moves()), (Some(0), true));
        assert_eq!(r.take(&Heap::default()), Ok(false));
        drop(r);
        assert!(progress.is_given_up());
    }
}
