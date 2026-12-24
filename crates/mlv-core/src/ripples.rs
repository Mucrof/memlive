//! What a block leads to, step by step: the blocks it points to, then the
//! blocks that those point to, and so on, as a stone makes ripples in water.
//!
//! [`spread`] starts from the blocks in a range of memory, or from the range
//! itself where there are none: a variable, a part of a stack. Each block is
//! reached once, in the step of the shortest way to it, so that a list takes a
//! step for each node, and a tree one for each level.
//!
//! # What counts as a pointer
//!
//! What counts for a leak scan (see [`crate::leaks`]): an aligned word with the
//! address of any byte of a live block. A number can look like one. A pointer
//! that the program keeps in another form, packed into fewer bits, as an index
//! or as a handle, is not seen, and what only it leads to is not reached.
//!
//! # The program runs on
//!
//! Only the memory of the blocks reached is read, which takes milliseconds as a
//! rule, so the program is not stopped for it. What it changes meanwhile is read
//! as it was or as it is. The blocks are those that a model knew as the reading
//! began: one that was freed since is read like any other memory, and what is
//! there now leads to blocks of the model or to nothing. No block is read twice,
//! so the reading ends whatever the program does.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::heap::{FastMap, Heap};
use crate::leaks::index::Index;
use crate::leaks::{self, Held};
use crate::pages::PAGE_SIZE;
use crate::search::{LeftOut, Memory, Refused};

/// The most blocks reached: what they take in memory, on the wire and in time
/// for each frame drawn stays bounded.
pub const MOST_BLOCKS: usize = 1 << 20;

/// A block that was reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reached {
    pub start: u64,
    pub end: u64,
    /// How many pointers lead to it one after the other, by the shortest way: 0
    /// for a block that it all started from.
    pub step: u32,
}

/// What a place in memory leads to.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ripples {
    /// The time of the model whose blocks these are (CLOCK_MONOTONIC), right
    /// before their memory was read.
    pub at_ns: u64,
    /// In address order.
    pub blocks: Vec<Reached>,
    /// What was not read of them, or of the range it all started from, in bytes.
    pub left_out: LeftOut,
    /// There are more than [`MOST_BLOCKS`], and the others were not reached.
    pub more: bool,
}

impl Ripples {
    /// The blocks that each step reached, those it all started from first.
    pub fn by_step(&self) -> Vec<Held> {
        let mut steps = Vec::new();
        for b in &self.blocks {
            let step = b.step as usize;
            if steps.len() <= step {
                steps.resize(step + 1, Held::default());
            }
            steps[step] += Held { bytes: b.end - b.start, blocks: 1 };
        }
        steps
    }

    /// Whether what another process sent is what [`spread`] makes, or what is
    /// wrong with it: the blocks are in address order, with no more steps than
    /// blocks, since each step reaches one at least.
    pub fn check(&self) -> Result<(), String> {
        let in_order = self.blocks.is_sorted_by(|a, b| a.start < b.start);
        let most = self.blocks.len().min(MOST_BLOCKS);
        let sound = |b: &Reached| b.start <= b.end && b.step as usize <= most;
        match self.blocks.len() <= MOST_BLOCKS && in_order && self.blocks.iter().all(sound) {
            true => Ok(()),
            false => Err("blocks that make no sense".into()),
        }
    }
}

/// The program's live blocks, as a model knows them.
#[derive(Clone, Debug, Default)]
pub struct LiveBlocks {
    at_ns: u64,
    /// `[start, end)`, in address order.
    blocks: Vec<(u64, u64)>,
}

/// Blocks `[start, end)`, in address order.
impl From<Vec<(u64, u64)>> for LiveBlocks {
    fn from(blocks: Vec<(u64, u64)>) -> LiveBlocks {
        LiveBlocks { at_ns: 0, blocks }
    }
}

impl LiveBlocks {
    /// Those of `heap`, whose model has come to `at_ns`.
    pub fn of(heap: &Heap, at_ns: u64) -> LiveBlocks {
        LiveBlocks { at_ns, blocks: leaks::blocks_of(heap) }
    }

    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    /// Whether there is one in `[start, end)`, or a part of one.
    pub fn any_in(&self, start: u64, end: u64) -> bool {
        !self.places_in(start, end).is_empty()
    }

    /// The places of those in `[start, end)`. One of no bytes takes a place too.
    fn places_in(&self, start: u64, end: u64) -> std::ops::Range<usize> {
        let first = self.blocks.partition_point(|b| b.1.max(b.0.saturating_add(1)) <= start);
        first..first + self.blocks[first..].iter().take_while(|b| b.0 < end).count()
    }
}

/// How far a reading has come, for whoever waits for it and can give it up.
#[derive(Debug, Default)]
pub struct Progress {
    blocks: AtomicU64,
    given_up: AtomicBool,
}

impl Progress {
    /// The blocks reached so far.
    pub fn blocks(&self) -> u64 {
        self.blocks.load(Ordering::Relaxed)
    }

    /// Nobody waits for the result any more: the reading ends soon.
    pub fn give_up(&self) {
        self.given_up.store(true, Ordering::Relaxed);
    }

    /// Whether nobody waits for it any more.
    pub fn is_given_up(&self) -> bool {
        self.given_up.load(Ordering::Relaxed)
    }

    fn check(&self) -> Result<(), String> {
        match self.is_given_up() {
            true => Err("the reading was given up".into()),
            false => Ok(()),
        }
    }
}

/// Finds what a place in the program's memory leads to. Of a running program
/// only what is in RAM is read, so that its memory stays as it was.
pub trait RippleReader: Send + Sync {
    /// What `[start, end)` leads to (see [`spread`]). `blocks` are those known
    /// here: a reader on another machine goes by the blocks known there.
    fn ripples(&self, blocks: &LiveBlocks, start: u64, end: u64, progress: &Progress) -> Result<Ripples, String>;
}

/// The step of a block that no step has reached.
const NOT_YET: u32 = u32::MAX;

/// Reads in `memory` what the live blocks in `[start, end)` lead to, and so on
/// from there, or what the words of `[start, end)` lead to if no live block is
/// there.
pub fn spread(
    memory: &mut dyn Memory,
    live: &LiveBlocks,
    start: u64,
    end: u64,
    progress: &Progress,
) -> Result<Ripples, String> {
    spread_to(MOST_BLOCKS, memory, live, start, end, progress)
}

fn spread_to(
    most: usize,
    memory: &mut dyn Memory,
    live: &LiveBlocks,
    start: u64,
    end: u64,
    progress: &Progress,
) -> Result<Ripples, String> {
    // Another process may have asked, through `memlive serve`.
    let end = end.max(start);
    let blocks = &live.blocks[..];
    let mut pages = Pages::of(memory, progress);
    let glibcs = leaks::are_glibcs(blocks, |at| pages.word(at).unwrap_or(0));
    let mut wave = Wave {
        blocks,
        index: Index::of(blocks),
        steps: vec![NOT_YET; blocks.len()],
        next: Vec::new(),
        left: most,
        more: false,
    };
    let there = live.places_in(start, end);
    there.clone().for_each(|i| wave.reach(i, 0));
    let mut left_out = LeftOut::default();
    let mut step = 0;
    if there.is_empty() {
        step = 1;
        left_out += pages.for_each_word(start, end, |word| wave.look(word, step))?;
    }
    let mut newest = Vec::new();
    while !wave.more && !wave.next.is_empty() {
        std::mem::swap(&mut newest, &mut wave.next);
        wave.next.clear();
        newest.sort_unstable();
        step += 1;
        for (n, &i) in newest.iter().enumerate() {
            if wave.more {
                break;
            }
            if n % AHEAD == 0 {
                progress.blocks.store((most - wave.left) as u64, Ordering::Relaxed);
                pages.load(newest[n..].iter().take(AHEAD).map(|&i| blocks[i as usize]))?;
            }
            let i = i as usize;
            let field = if glibcs { Some(pages.word(blocks[i].0.wrapping_sub(8))?) } else { None };
            let end = leaks::end_of(blocks, i, field);
            left_out += pages.for_each_word(blocks[i].0, end, |word| wave.look(word, step))?;
        }
    }
    let mut reached = Vec::new();
    reached.reserve_exact(most - wave.left);
    let steps = blocks.iter().zip(&wave.steps).filter(|(_, step)| **step != NOT_YET);
    reached.extend(steps.map(|(&(start, end), &step)| Reached { start, end, step }));
    Ok(Ripples { at_ns: live.at_ns, blocks: reached, left_out, more: wave.more })
}

/// The blocks, and how far the ripples have come among them.
struct Wave<'a> {
    blocks: &'a [(u64, u64)],
    index: Index,
    /// The step that reached each block, or [`NOT_YET`].
    steps: Vec<u32>,
    /// The blocks that the step under way has reached.
    next: Vec<u32>,
    /// So many more may be reached.
    left: usize,
    /// There was one more than that.
    more: bool,
}

impl Wave<'_> {
    /// `word` was read in what the step before `step` reached.
    #[inline]
    fn look(&mut self, word: u64, step: u32) {
        if let Some(i) = self.index.at(self.blocks, word) {
            self.reach(i, step);
        }
    }

    fn reach(&mut self, i: usize, step: u32) {
        if self.steps[i] != NOT_YET {
            return;
        }
        if self.left == 0 {
            self.more = true;
            return;
        }
        self.steps[i] = step;
        self.next.push(i as u32);
        self.left -= 1;
    }
}

const PAGE: usize = PAGE_SIZE as usize;

/// The pages of so many blocks are read together.
const AHEAD: usize = 256;

/// So many pages are kept at most: 64 MiB.
const KEPT: usize = 16 << 10;

/// Blocks from this size on are read apart, and their pages are not kept: they
/// share few with others, and one of some GiB can have few in RAM.
const LARGE: u64 = 16 * PAGE_SIZE;

/// Bytes read at a time.
const PIECE: usize = 1 << 20;

/// A program's memory, whose pages are read as they are needed and then kept for
/// a while: small blocks share them, and a list can come back to a page again and
/// again.
struct Pages<'a> {
    memory: &'a mut dyn Memory,
    progress: &'a Progress,
    /// Where each page kept is among `known` and `bytes`. The first place there
    /// stands for pages that cannot be read.
    places: FastMap<u64, u32>,
    known: Vec<Known>,
    bytes: Vec<u8>,
    /// What there is to read of the part asked about last.
    parts: Vec<(u64, u64)>,
}

/// What is known of a page's bytes.
#[derive(Clone, Copy, Default)]
struct Known {
    /// Those before this one were read.
    upto: usize,
    /// Why the others were not, if the program has something there.
    left_out: LeftOut,
}

fn page_of(at: u64) -> u64 {
    at & !(PAGE_SIZE - 1)
}

/// Where the page of the byte before `end` ends. That of the last page there is
/// is no address: it is left out, as no program has memory there.
fn page_end(end: u64) -> u64 {
    page_of(page_of(end - 1).saturating_add(PAGE_SIZE))
}

/// `bytes` bytes, left out for the same reason as those of `page`.
fn left_out_as(page: LeftOut, bytes: u64) -> LeftOut {
    let if_any = |n: u64| if n > 0 { bytes } else { 0 };
    LeftOut { swapped: if_any(page.swapped), unreadable: if_any(page.unreadable), unknown: if_any(page.unknown) }
}

impl<'a> Pages<'a> {
    fn of(memory: &'a mut dyn Memory, progress: &'a Progress) -> Pages<'a> {
        let (known, bytes) = (vec![Known::default()], vec![0; PAGE]);
        Pages { memory, progress, places: FastMap::default(), known, bytes, parts: Vec::new() }
    }

    /// Reads the pages of the small ones of `blocks`, which come in address
    /// order, unless they are kept: those next to each other at once.
    fn load(&mut self, blocks: impl Iterator<Item = (u64, u64)>) -> Result<(), String> {
        let (mut from, mut to) = (0, 0);
        for (start, end) in blocks.filter(|(start, end)| end - start < LARGE) {
            let mut page = page_of(start.saturating_sub(8)).max(to);
            while page < page_end(end.max(start.saturating_add(1))) {
                if !self.places.contains_key(&page) {
                    if page != to || to - from == PIECE as u64 {
                        self.read(from, to)?;
                        from = page;
                    }
                    to = page + PAGE_SIZE;
                }
                page += PAGE_SIZE;
            }
        }
        self.read(from, to)
    }

    /// Reads the pages in `[from, to)`, of which none is kept, and keeps them.
    fn read(&mut self, from: u64, to: u64) -> Result<(), String> {
        self.progress.check()?;
        let count = (to - from) as usize / PAGE;
        if self.known.len() + count > KEPT {
            self.places.clear();
            self.known.truncate(1);
        }
        let first = self.known.len();
        self.places.extend((0..count).map(|n| (from + (n * PAGE) as u64, (first + n) as u32)));
        self.known.resize(first + count, Known::default());
        if self.bytes.len() < self.known.len() * PAGE {
            self.bytes.resize(self.known.len() * PAGE, 0);
        }
        let known = &mut self.known[first..];
        let bytes = &mut self.bytes[first * PAGE..];
        let mut pos = from;
        while pos < to {
            self.parts.clear();
            let stop = self.memory.next_part(pos, to, &mut self.parts)?;
            for &(start, end) in &self.parts {
                let (mut at, end) = ((start - from) as usize, (end - from) as usize);
                while at < end {
                    let n = read_some(self.memory, from + at as u64, &mut bytes[at..end])?;
                    let page = at / PAGE;
                    if n == 0 {
                        known[page].left_out.unreadable = PAGE_SIZE;
                        at = (page + 1) * PAGE;
                        continue;
                    }
                    at += n;
                    for (page, k) in known.iter_mut().enumerate().take(at.div_ceil(PAGE)).skip(page) {
                        k.upto = (at - page * PAGE).min(PAGE);
                    }
                }
            }
            for page in (pos..stop).step_by(PAGE) {
                let k = &mut known[(page - from) as usize / PAGE];
                if k.upto < PAGE {
                    k.left_out += self.memory.left_out(page, page + PAGE_SIZE);
                }
            }
            pos = stop;
        }
        Ok(())
    }

    /// The place of the page at `page`, which is read unless it is kept.
    fn place(&mut self, page: u64) -> Result<usize, String> {
        if let Some(&place) = self.places.get(&page) {
            return Ok(place as usize);
        }
        self.read(page, page_end(page + 1))?;
        Ok(self.places.get(&page).map_or(0, |&place| place as usize))
    }

    /// The word at `at`: 0 where none was read.
    fn word(&mut self, at: u64) -> Result<u64, String> {
        let from = (at % PAGE_SIZE) as usize;
        let i = self.place(page_of(at))?;
        let read = &self.bytes[i * PAGE..][..self.known[i].upto];
        Ok(read.get(from..from + 8).map_or(0, |w| u64::from_le_bytes(w.try_into().expect("8 bytes"))))
    }

    /// Hands `f` each word read of `[start, end)`: those at multiples of 8 that
    /// lie in it whole. Returns what was not read of it.
    fn for_each_word(&mut self, start: u64, end: u64, mut f: impl FnMut(u64)) -> Result<LeftOut, String> {
        if end - start >= LARGE {
            return self.for_each_word_apart(start, end, f);
        }
        let mut left_out = LeftOut::default();
        let mut at = start;
        while at < end {
            let page = page_of(at);
            let upto = end.min(page.saturating_add(PAGE_SIZE));
            let (from, to) = ((at - page) as usize, (upto - page) as usize);
            let i = self.place(page)?;
            let known = self.known[i];
            for_each_word_in(from, &self.bytes[i * PAGE..][..to.min(known.upto)], &mut f);
            left_out += left_out_as(known.left_out, to.saturating_sub(from.max(known.upto)) as u64);
            at = upto;
        }
        Ok(left_out)
    }

    /// The same for a large range, whose pages are not kept.
    fn for_each_word_apart(&mut self, start: u64, end: u64, mut f: impl FnMut(u64)) -> Result<LeftOut, String> {
        let mut left_out = LeftOut::default();
        let mut buf = vec![0; PIECE];
        let (mut pos, to) = (page_of(start), page_end(end));
        while pos < to {
            self.progress.check()?;
            self.parts.clear();
            let stop = self.memory.next_part(pos, to, &mut self.parts)?;
            for &(part, part_end) in &self.parts {
                // A damaged core file can have one start anywhere.
                let (mut at, part_end) = (part.next_multiple_of(8), part_end.min(end));
                while at < part_end {
                    self.progress.check()?;
                    let len = (part_end - at).min(PIECE as u64) as usize;
                    let n = read_some(self.memory, at, &mut buf[..len])?;
                    if n == 0 {
                        let after = page_of(at).saturating_add(PAGE_SIZE).min(part_end);
                        left_out.unreadable += after.saturating_sub(at.max(start));
                        at = after;
                        continue;
                    }
                    for_each_word_in(start.saturating_sub(at) as usize, &buf[..n], &mut f);
                    at += n as u64;
                }
            }
            let (from, upto) = (pos.max(start), stop.min(end));
            if from < upto {
                left_out += self.memory.left_out(from, upto);
            }
            pos = stop;
        }
        Ok(left_out)
    }
}

/// Reads the bytes at `at`, a multiple of 8: all that `buf` holds, or whole
/// words from its start on, or none if the page at `at` cannot be read.
fn read_some(memory: &dyn Memory, at: u64, buf: &mut [u8]) -> Result<usize, String> {
    match memory.read(at, buf) {
        Ok(n) if n < buf.len() => Ok(n & !7),
        Ok(_) => Ok(buf.len()),
        Err(Refused::Page) => Ok(0),
        Err(Refused::All(why)) => Err(why),
    }
}

/// Hands `f` each whole word of `bytes`, which start at a multiple of 8, from
/// byte `from` on.
fn for_each_word_in(from: usize, bytes: &[u8], f: &mut impl FnMut(u64)) {
    let whole = bytes.get(from.next_multiple_of(8)..).unwrap_or_default();
    whole.as_chunks::<8>().0.iter().for_each(|w| f(u64::from_le_bytes(*w)));
}

#[cfg(test)]
mod tests;
