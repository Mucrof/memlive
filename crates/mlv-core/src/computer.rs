//! The RAM of the whole computer: what each part of it is used for, and where
//! the pages of the watched program lie in it.
//!
//! The model has a program's memory by the program's own addresses. RAM has
//! addresses too, the physical ones, and the kernel puts a page of a program
//! into any page frame that is free (4 KiB of RAM, which hold one page). A
//! [`Picture`] is the RAM in the order of the physical addresses, with one
//! byte for each frame: what the kernel uses it for, or whose page it holds.
//!
//! # Who draws it
//!
//! Only the kernel knows, so a thread of `mlv-proc` reads it, a small piece at
//! a time and only while the picture is shown. The two meet at a [`Board`]: the
//! interface says what is on the screen, and the reader draws there.
//!
//! # What is newer counts
//!
//! The picture is never of one moment. What the kernel uses a frame for and
//! where the program's pages lie are read apart, and the program goes on
//! meanwhile. A frame where a look at the program found a page stays the
//! program's until a later look does not find it there any more, or until the
//! kernel says that nobody has it.

use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::model::Model;
use crate::pages::PAGE_SIZE;
use crate::ram::is_read;
use crate::vma::VmaKind;

/// The frames that are read together, and that remember when they were: 2 MiB
/// of RAM.
pub const BLOCK: usize = 512;

/// What a page frame is used for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Use {
    /// Not read yet.
    NotRead,
    /// There is no RAM at this address, though there is within the same
    /// [`BLOCK`].
    NoRam,
    Free,
    /// Contents of files, which the kernel keeps to have them at hand. Programs
    /// can have mapped them.
    Files,
    /// Memory of programs: what each has for itself, and what they share
    /// without a file.
    Programs,
    /// The same, where the reader tells the programs apart: taken since it last looked
    /// at their pages, so it does not know yet by which of them.
    Unattributed,
    /// The same where the reader does not see all programs, as in a container: it can be
    /// memory of the others too.
    Unseen,
    /// Mapped by more than one program, where the reader looked at them all.
    Several,
    /// The kernel's own objects and page tables, and what it set aside for
    /// itself as the computer started.
    Kernel,
    /// The kernel's page of zeros, which stands for all pages that programs
    /// have read and never written.
    Zeros,
    /// Huge pages that an administrator had set aside and no program has mapped.
    HugePool,
    /// The kernel leaves it alone: a virtual machine gave it back to its host, or
    /// the memory is being taken out of the computer.
    Offline,
    /// The kernel put it out of use because the RAM there is broken.
    Broken,
    /// The kernel does not say: it uses it itself in some other way, or keeps it
    /// ready for a processor.
    Other,
    /// Holds a page of the owner with this number, below [`OWNERS`]: a kind of
    /// the watched program's memory (see [`Memory::owner`]), or without a watched
    /// program, one of those that run on the computer (see [`Program`]).
    Owned(u8),
}

/// The byte of the first owner.
const OWNED: u8 = 16;

/// How many owners a picture can tell apart.
pub const OWNERS: usize = 256 - OWNED as usize;

/// The last owner: all programs together that are too many to have a number each.
pub const OTHER_OWNER: u8 = OWNERS as u8 - 1;

impl Use {
    /// All but the owners, by their bytes.
    const ALL: [Use; 14] = [
        Use::NotRead,
        Use::NoRam,
        Use::Free,
        Use::Files,
        Use::Programs,
        Use::Kernel,
        Use::Zeros,
        Use::HugePool,
        Use::Offline,
        Use::Broken,
        Use::Other,
        Use::Unattributed,
        Use::Several,
        Use::Unseen,
    ];

    fn code(self) -> u8 {
        match self {
            Use::NotRead => 0,
            Use::NoRam => 1,
            Use::Free => 2,
            Use::Files => 3,
            Use::Programs => 4,
            Use::Kernel => 5,
            Use::Zeros => 6,
            Use::HugePool => 7,
            Use::Offline => 8,
            Use::Broken => 9,
            Use::Other => 10,
            Use::Unattributed => 11,
            Use::Several => 12,
            Use::Unseen => 13,
            Use::Owned(n) => OWNED + n.min(OWNERS as u8 - 1),
        }
    }

    fn of(code: u8) -> Use {
        match code.checked_sub(OWNED) {
            Some(n) => Use::Owned(n),
            None => Use::ALL.get(code as usize).copied().unwrap_or(Use::Other),
        }
    }

    /// Whether no program can have a page of its own there.
    fn is_nobodys(self) -> bool {
        matches!(self, Use::NoRam | Use::Free | Use::Zeros | Use::Offline | Use::Broken)
    }
}

/// Whether a look at the programs' pages told of the frame with this byte, and
/// not the kernel's flags.
fn is_owned(code: u8) -> bool {
    code >= SEVERAL
}

const NOT_READ: u8 = 0;
const NO_RAM: u8 = 1;
const SEVERAL: u8 = 12;

/// Frames that follow each other, from `first` to the one before `end`, whose
/// bytes in the picture begin at `index`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub first: u64,
    pub end: u64,
    index: usize,
}

/// Where the computer has RAM.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ram {
    /// Exactly.
    ranges: Vec<Span>,
    /// Widened to whole [`BLOCK`]s, those that touch joined into one.
    spans: Vec<Span>,
}

impl Ram {
    /// From ranges of physical addresses, which may overlap and come in any
    /// order. A frame counts that lies whole in a range.
    pub fn new(ranges: &[(u64, u64)]) -> Ram {
        let mut ram = Ram::default();
        let frames = |&(start, end): &(u64, u64)| (start.div_ceil(PAGE_SIZE), end / PAGE_SIZE);
        let mut sorted: Vec<(u64, u64)> = ranges.iter().map(frames).filter(|(first, end)| first < end).collect();
        sorted.sort_unstable();
        let block = BLOCK as u64;
        for (first, end) in sorted {
            let first = ram.ranges.last().map_or(first, |r| first.max(r.end));
            if first >= end {
                continue;
            }
            let wide = (first - first % block, end.next_multiple_of(block));
            match ram.spans.last_mut() {
                Some(s) if wide.0 <= s.end => s.end = s.end.max(wide.1),
                _ => ram.spans.push(Span { first: wide.0, end: wide.1, index: ram.len() }),
            }
            let span = ram.spans[ram.spans.len() - 1];
            ram.ranges.push(Span { first, end, index: span.index + (first - span.first) as usize });
        }
        ram
    }

    /// The bytes that a picture of it has: those of the frames of all spans.
    fn len(&self) -> usize {
        self.spans.last().map_or(0, |s| s.index + (s.end - s.first) as usize)
    }

    /// The frames that are RAM.
    pub fn frames(&self) -> u64 {
        self.ranges.iter().map(|r| r.end - r.first).sum()
    }

    /// The stretches of RAM, in whole [`BLOCK`]s: the frame numbers between two
    /// of them have none.
    pub fn spans(&self) -> &[Span] {
        &self.spans
    }

    /// Where frame `frame` is in the picture, if it is RAM.
    pub fn index_of(&self, frame: u64) -> Option<usize> {
        let range = &self.ranges[self.ranges.partition_point(|r| r.end <= frame)..].first()?;
        (range.first <= frame).then(|| range.index + (frame - range.first) as usize)
    }

    /// The frame whose byte is at `index`.
    pub fn frame_at(&self, index: usize) -> u64 {
        let i = self.spans.partition_point(|s| s.index <= index).saturating_sub(1);
        self.spans.get(i).map_or(0, |s| s.first + (index - s.index) as u64)
    }

    /// The bytes of the frames from `first` to before `end`, stretch by stretch.
    pub fn within(&self, first: u64, end: u64) -> impl Iterator<Item = std::ops::Range<usize>> + '_ {
        let from = self.spans.partition_point(|s| s.end <= first);
        self.spans[from..].iter().take_while(move |s| s.first < end).map(move |s| {
            let at = |frame: u64| s.index + (frame - s.first) as usize;
            at(first.max(s.first))..at(end.min(s.end))
        })
    }
}

/// One page of the program that is in RAM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Page {
    pub addr: u64,
    /// Where its frame is in the picture (see [`Ram::frame_at`]).
    pub index: usize,
    /// More than this one mapping has it: other programs use it too, or this
    /// one has it twice.
    pub shared: bool,
}

/// The pages of the program that are in RAM, in the order of their addresses.
#[derive(Clone, Debug, Default)]
pub struct Pages {
    runs: Vec<Run>,
    /// The frame of each page, as its index in the picture. Four bytes are
    /// enough for 16 TiB of RAM.
    frames: Vec<u32>,
}

/// Pages that follow each other: the address of the first, and its place in
/// [`Pages::frames`].
#[derive(Clone, Copy, Debug)]
struct Run {
    addr: u64,
    at: usize,
    shared: bool,
}

impl Pages {
    /// Adds a page, whose address is higher than that of every page before it.
    pub fn push(&mut self, page: Page) {
        let at = self.frames.len();
        let goes_on = |r: &Run| r.addr + (at - r.at) as u64 * PAGE_SIZE == page.addr && r.shared == page.shared;
        if !self.runs.last().is_some_and(goes_on) {
            self.runs.push(Run { addr: page.addr, at, shared: page.shared });
        }
        self.frames.push(page.index as u32);
    }

    pub fn len(&self) -> usize {
        self.frames.len()
    }

    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    fn page(&self, run: &Run, at: usize) -> Page {
        let addr = run.addr + (at - run.at) as u64 * PAGE_SIZE;
        Page { addr, index: self.frames[at] as usize, shared: run.shared }
    }

    /// The pages of the runs from number `from` on.
    fn since_run(&self, from: usize) -> impl Iterator<Item = Page> + '_ {
        let ends = self.runs[from..].iter().skip(1).map(|r| r.at).chain([self.frames.len()]);
        self.runs[from..].iter().zip(ends).flat_map(|(run, end)| (run.at..end).map(|at| self.page(run, at)))
    }

    pub fn iter(&self) -> impl Iterator<Item = Page> + '_ {
        self.since_run(0)
    }

    /// The pages whose addresses lie in `[start, end)`.
    pub fn within(&self, start: u64, end: u64) -> impl Iterator<Item = Page> + '_ {
        let from = self.runs.partition_point(|r| r.addr <= start).saturating_sub(1);
        self.since_run(from).skip_while(move |p| p.addr < start).take_while(move |p| p.addr < end)
    }

    /// The pages whose frames are at `indexes` of the picture.
    fn on(&self, indexes: std::ops::Range<usize>) -> impl Iterator<Item = Page> + '_ {
        let found = move |&(_, &index): &(usize, &u32)| indexes.contains(&(index as usize));
        self.frames.iter().enumerate().filter(found).map(|(at, _)| {
            let run = self.runs.partition_point(|r| r.at <= at) - 1;
            self.page(&self.runs[run], at)
        })
    }
}

/// A program that runs on the computer, with all processes whose programs have the
/// same name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Program {
    /// The number that [`Use::Owned`] has for its pages. It stays the same as long
    /// as one of the processes runs.
    pub owner: u8,
    pub name: String,
    /// The ids of the processes, the one with the most memory in RAM first. There
    /// are none once the program has ended, and until its pages are gone from the
    /// picture.
    pub processes: Vec<u32>,
}

/// How many frames of a stretch of RAM each [`Use`] has.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tally(Vec<(Use, u64)>);

impl Tally {
    fn of_counts(counts: impl Iterator<Item = u64>) -> Tally {
        Tally(counts.enumerate().filter(|&(_, n)| n > 0).map(|(code, n)| (Use::of(code as u8), n)).collect())
    }

    /// Each use that has a frame, with how many.
    pub fn iter(&self) -> impl Iterator<Item = (Use, u64)> + '_ {
        self.0.iter().copied()
    }

    /// The frames of the uses that `of` is true of.
    pub fn sum(&self, of: impl Fn(Use) -> bool) -> u64 {
        self.iter().filter(|(what, _)| of(*what)).map(|(_, n)| n).sum()
    }

    /// The frames that are RAM.
    pub fn ram(&self) -> u64 {
        self.sum(|what| what != Use::NoRam)
    }
}

/// What the picture keeps of a [`BLOCK`].
#[derive(Clone, Copy, Debug, Default)]
struct Block {
    /// When the kernel's flags were read last.
    read: Option<Instant>,
    /// The number of the change that touched it last.
    change: u64,
    /// Whether the look under way or the one before it found a page there.
    looked: bool,
}

/// The RAM of the computer, as far as it was read.
#[derive(Clone, Debug)]
pub struct Picture {
    ram: Ram,
    /// The byte of each frame (see [`Use::code`]).
    codes: Vec<u8>,
    /// A bit for each frame: whether the look under way found an owner there.
    found: Vec<u64>,
    blocks: Vec<Block>,
    counts: [u64; 256],
    /// How often something was drawn into it.
    changes: u64,
    pages: Arc<Pages>,
    looked: Option<Instant>,
    ended: bool,
    /// The computer is a virtual machine: the RAM is what its host gave it.
    pub is_virtual: bool,
    /// The programs that run on the computer, if it is their pages that the owners
    /// are told apart by.
    pub programs: Arc<[Program]>,
}

impl Picture {
    /// Of a computer with this RAM, nothing of which was read yet.
    pub fn new(ram: Ram) -> Picture {
        // Zeros, so that the memory is only taken as the picture is drawn.
        let mut codes = vec![NOT_READ; ram.len()];
        let mut at = 0;
        for r in &ram.ranges {
            codes[at..r.index].fill(NO_RAM);
            at = r.index + (r.end - r.first) as usize;
        }
        codes[at..].fill(NO_RAM);
        let mut counts = [0; 256];
        counts[NOT_READ as usize] = ram.frames();
        counts[NO_RAM as usize] = codes.len() as u64 - ram.frames();
        Picture {
            found: vec![0; codes.len() / 64],
            blocks: vec![Block::default(); codes.len() / BLOCK],
            ram,
            codes,
            counts,
            changes: 0,
            pages: Arc::default(),
            looked: None,
            ended: false,
            is_virtual: false,
            programs: Arc::default(),
        }
    }

    pub fn ram(&self) -> &Ram {
        &self.ram
    }

    /// The number of [`BLOCK`]s. They follow each other as in the picture, and
    /// not all at one address after the other.
    pub fn blocks(&self) -> usize {
        self.blocks.len()
    }

    fn put(&mut self, index: usize, code: u8) {
        let before = std::mem::replace(&mut self.codes[index], code);
        if before != code {
            self.counts[before as usize] -= 1;
            self.counts[code as usize] += 1;
            self.changes += 1;
            self.blocks[index / BLOCK].change = self.changes;
        }
    }

    /// The kernel's flags said at `now` what the frames of block `block` are used
    /// for.
    pub fn read(&mut self, block: usize, uses: &[Use; BLOCK], now: Instant) {
        self.read_frames(block * BLOCK, uses);
        self.blocks[block].read = Some(now);
    }

    /// The kernel's flags said what the frames from the one at `index` on are used
    /// for. One that a look found to have an owner keeps it, unless nobody can have
    /// it.
    pub fn read_frames(&mut self, index: usize, uses: &[Use]) {
        for (index, what) in (index..).zip(uses) {
            let before = self.codes[index];
            if before != NO_RAM && (!is_owned(before) || what.is_nobodys()) {
                self.put(index, what.code());
            }
        }
    }

    /// A look at the programs' pages finds one in the frame at `index`. Gives what
    /// the same look found there before.
    pub fn find(&mut self, index: usize) -> Option<Use> {
        self.blocks[index / BLOCK].looked = true;
        let (word, bit) = (&mut self.found[index / 64], 1 << (index % 64));
        let before = *word & bit != 0;
        *word |= bit;
        before.then(|| Use::of(self.codes[index]))
    }

    /// The look says whose the frame at `index` is: an owner's, or that of
    /// [`Use::Several`].
    pub fn own(&mut self, index: usize, owner: Use) {
        // A program that has only read a page of its own maps the page of zeros.
        // One whose page broke may not have noticed.
        if !matches!(Use::of(self.codes[index]), Use::NoRam | Use::Zeros | Use::Broken) {
            self.put(index, owner.code());
        }
    }

    /// At the end of a look, for each block: what the look before found there and
    /// this one did not was given back. It is not known what the kernel uses those
    /// frames for now, so they go to `given_back`, in their order, to be read again.
    pub fn end_look_at(&mut self, block: usize, given_back: &mut Vec<usize>) {
        if !self.blocks[block].looked {
            return;
        }
        let mut owned = false;
        for word in block * BLOCK / 64..(block + 1) * BLOCK / 64 {
            let found = std::mem::take(&mut self.found[word]);
            for index in word * 64..(word + 1) * 64 {
                if is_owned(self.codes[index]) {
                    if found >> (index % 64) & 1 != 0 {
                        owned = true;
                    } else {
                        given_back.push(index);
                        self.put(index, NOT_READ);
                    }
                }
            }
        }
        self.blocks[block].looked = owned;
    }

    /// The look that began at `began` is over. It found `pages` of the watched
    /// program, which has none once it has `ended`.
    pub fn end_look(&mut self, pages: Arc<Pages>, began: Instant, ended: bool) {
        (self.pages, self.looked, self.ended) = (pages, Some(began), ended);
    }

    /// What the frame at `index` is used for.
    pub fn use_at(&self, index: usize) -> Use {
        Use::of(self.codes[index])
    }

    /// The first frame from `first` on and before `end` that is used for something of
    /// which `of` is true.
    pub fn first_of(&self, first: u64, end: u64, of: impl Fn(Use) -> bool) -> Option<u64> {
        let mut found = self.ram.within(first, end).flatten().filter(|&index| of(self.use_at(index)));
        found.next().map(|index| self.ram.frame_at(index))
    }

    /// The pages of the program that the last look found.
    pub fn pages(&self) -> &Pages {
        &self.pages
    }

    /// When the last whole look at the program's pages began.
    pub fn looked(&self) -> Option<Instant> {
        self.looked
    }

    /// Whether the program had ended at the last look.
    pub fn ended(&self) -> bool {
        self.ended
    }

    /// The share of the RAM that was read at least once, from 0 to 1.
    pub fn share_read(&self) -> f64 {
        let read = self.blocks.iter().filter(|b| b.read.is_some()).count();
        read as f64 / self.blocks.len().max(1) as f64
    }

    /// When the part of the frames from `first` to before `end` was read that was not
    /// read again for the longest time. `None` if one of them was never read.
    pub fn oldest(&self, first: u64, end: u64) -> Option<Instant> {
        // No time comes before all others.
        self.blocks_of(first, end).flatten().map(|block| self.blocks[block].read).min().flatten()
    }

    /// What the frames from `first` to before `end` are used for.
    pub fn tally(&self, first: u64, end: u64) -> Tally {
        let mut counts = [0u32; 256];
        for frames in self.ram.within(first, end) {
            for &code in &self.codes[frames] {
                counts[code as usize] += 1;
            }
        }
        Tally::of_counts(counts.iter().map(|&n| n as u64))
    }

    /// What all of the RAM is used for.
    pub fn total(&self) -> Tally {
        Tally::of_counts(self.counts.iter().copied())
    }

    /// The number of the last change, to ask [`Picture::changed`] with.
    pub fn changes(&self) -> u64 {
        self.changes
    }

    /// Whether something was drawn into the blocks of the frames from `first` to
    /// before `end` since the change with the number `since`.
    pub fn changed(&self, first: u64, end: u64, since: u64) -> bool {
        self.blocks_of(first, end).any(|blocks| self.blocks[blocks].iter().any(|b| b.change > since))
    }

    /// The blocks that have the frames from `first` to before `end`.
    pub fn blocks_of(&self, first: u64, end: u64) -> impl Iterator<Item = std::ops::Range<usize>> + '_ {
        self.ram.within(first, end).map(|frames| frames.start / BLOCK..frames.end.div_ceil(BLOCK))
    }

    /// The pages of the program that lie in the frames from `first` to before
    /// `end`, as far as the frames are still the program's.
    pub fn pages_on(&self, first: u64, end: u64) -> impl Iterator<Item = Page> + '_ {
        let on = self.ram.within(first, end).flat_map(|frames| self.pages.on(frames));
        on.filter(|page| is_owned(self.codes[page.index]))
    }
}

/// Part of the program's address space, and the number that the picture is to
/// have for its pages (see [`Use::Owned`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Memory {
    pub start: u64,
    pub end: u64,
    pub owner: u8,
}

/// The memory of the program that `model` holds, by its kinds as the map shows
/// them (see [`kind_of_owner`]). Mappings of one kind that touch are one part.
pub fn memory_of(model: &Model) -> Arc<[Memory]> {
    let arenas = model.arenas();
    let mut memory: Vec<Memory> = Vec::new();
    for v in model.vmas().filter(|v| is_read(v)) {
        let kind = arenas.kind_of(v);
        let owner = VmaKind::ALL.iter().position(|k| *k == kind).unwrap_or(0) as u8;
        match memory.last_mut() {
            Some(last) if last.end == v.start && last.owner == owner => last.end = v.end,
            _ => memory.push(Memory { start: v.start, end: v.end, owner }),
        }
    }
    memory.into()
}

/// The kind of memory that the owner with this number stands for in a picture
/// that shows [`memory_of`] a program.
pub fn kind_of_owner(owner: u8) -> VmaKind {
    VmaKind::ALL.get(owner as usize).copied().unwrap_or(VmaKind::Anon)
}

/// What the interface wants to see.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wanted {
    /// The frames on the screen, from the first to the one after the last. They
    /// are read more often than the others.
    pub shown: (u64, u64),
    /// The memory of the watched program, in the order of its addresses.
    pub memory: Arc<[Memory]>,
}

/// Where the interface and the reader of the RAM meet.
#[derive(Debug, Default)]
pub struct Board {
    state: Mutex<State>,
    turned: Condvar,
}

#[derive(Debug, Default)]
struct State {
    /// While the interface shows the RAM.
    wanted: Option<Wanted>,
    /// From the reader's first look on, while the interface shows it.
    picture: Option<Picture>,
    refused: Option<String>,
    stopped: bool,
}

impl Board {
    /// A panic of one side leaves the state whole: each change is made at once.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn change<R>(&self, change: impl FnOnce(&mut State) -> R) -> R {
        let changed = change(&mut self.state());
        self.turned.notify_all();
        changed
    }

    /// Waits until `done` gives something, `timeout` at most.
    fn wait<R>(&self, timeout: Option<Duration>, done: impl Fn(&State) -> Option<R>) -> Option<R> {
        let deadline = timeout.map(|t| Instant::now() + t);
        let mut state = self.state();
        loop {
            if let Some(given) = done(&state) {
                return Some(given);
            }
            state = match deadline.map(|d| d.saturating_duration_since(Instant::now())) {
                None => self.turned.wait(state).unwrap_or_else(|poisoned| poisoned.into_inner()),
                Some(Duration::ZERO) => return None,
                Some(left) => self.turned.wait_timeout(state, left).unwrap_or_else(|poisoned| poisoned.into_inner()).0,
            }
        }
    }

    /// The interface shows the RAM, and this of it.
    pub fn show(&self, wanted: Wanted) {
        if self.state().wanted.as_ref() != Some(&wanted) {
            self.change(|state| state.wanted = Some(wanted));
        }
    }

    /// The interface does not show the RAM any more: the reader rests, and the
    /// picture's memory is given back.
    pub fn close(&self) {
        if self.state().wanted.is_some() {
            let _old = self.change(|state| (state.wanted.take(), state.refused.take(), state.picture.take()));
        }
    }

    /// What `see` gets from the picture. `None` while there is none.
    pub fn see<R>(&self, see: impl FnOnce(&Picture) -> R) -> Option<R> {
        self.state().picture.as_ref().map(see)
    }

    /// Why there is no picture, in a sentence for the user.
    pub fn refused(&self) -> Option<String> {
        self.state().refused.clone()
    }

    /// For the reader: what the interface wants to see. `None` once it shows the
    /// RAM no longer, or the reader is to stop.
    pub fn wanted(&self) -> Option<Wanted> {
        let state = self.state();
        state.wanted.clone().filter(|_| !state.stopped)
    }

    /// For the reader: waits until the interface shows the RAM. False if the
    /// reader is to stop.
    pub fn wait_until_shown(&self) -> bool {
        let shown = |s: &State| (s.stopped || s.wanted.is_some()).then_some(!s.stopped);
        self.wait(None, shown).unwrap_or(false)
    }

    /// For the reader: rests for `pause`, or until the interface wants to see
    /// something else than `wanted`.
    pub fn rest(&self, pause: Option<Duration>, wanted: Option<&Wanted>) {
        self.wait(pause, |state| (state.stopped || state.wanted.as_ref() != wanted).then_some(()));
    }

    /// For the reader: begins `picture`, if the interface shows the RAM.
    pub fn begin(&self, picture: Picture) {
        self.change(|state| state.picture = state.wanted.is_some().then_some(picture));
    }

    /// For the reader: `draw` changes the picture. `None` if it is gone, as the
    /// interface showed it no longer.
    pub fn draw<R>(&self, draw: impl FnOnce(&mut Picture) -> R) -> Option<R> {
        self.state().picture.as_mut().map(draw)
    }

    /// For the reader: there is no picture, because of `why`.
    pub fn refuse(&self, why: String) {
        self.change(|state| (state.picture, state.refused) = (None, state.wanted.as_ref().map(|_| why)));
    }

    /// Stops the reader, whatever it does.
    pub fn stop(&self) {
        self.change(|state| state.stopped = true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1 << 20;

    /// Two stretches of RAM, the first with a hole of three frames in it.
    fn ram() -> Ram {
        Ram::new(&[(8 * MIB, 10 * MIB), (0x1000, 2 * MIB - 0x3000), (2 * MIB, 4 * MIB)])
    }

    #[test]
    fn a_frame_is_found_in_the_picture_and_back() {
        let ram = ram();
        let spans: Vec<(u64, u64)> = ram.spans().iter().map(|s| (s.first, s.end)).collect();
        assert_eq!(spans, [(0, 1024), (2048, 2560)], "in whole blocks");
        assert_eq!(ram.frames(), 508 + 512 + 512);
        for (frame, index) in [(0, None), (1, Some(1)), (508, Some(508)), (509, None), (511, None), (512, Some(512))] {
            assert_eq!(ram.index_of(frame), index, "frame {frame}");
        }
        assert_eq!((ram.index_of(1024), ram.index_of(2047), ram.index_of(2560)), (None, None, None));
        assert_eq!(ram.index_of(2050), Some(1026));
        for index in [1, 508, 1023, 1024, 1535] {
            assert_eq!(ram.index_of(ram.frame_at(index)).unwrap_or(index), index);
        }
        assert_eq!(ram.within(1000, 2100).collect::<Vec<_>>(), [1000..1024, 1024..1076]);
        assert_eq!(ram.within(1024, 2048).count(), 0, "no RAM there");
    }

    /// Ranges that overlap or touch are one, and a piece of a frame is none.
    #[test]
    fn ranges_of_ram_that_overlap_count_once() {
        let ram = Ram::new(&[(0x1800, 0x4000), (0x3000, 0x6000), (0x4000, 0x5000), (0x6000, 0x7fff), (0x9000, 0x9000)]);
        assert_eq!(ram.frames(), 5, "frames 2 to 6");
        assert_eq!(ram.spans().len(), 1);
    }

    fn picture_of(what: Use, now: Instant) -> Picture {
        let mut picture = Picture::new(ram());
        for block in 0..picture.blocks() {
            picture.read(block, &[what; BLOCK], now);
        }
        picture
    }

    #[test]
    fn what_was_not_read_is_told_apart() {
        let now = Instant::now();
        let mut picture = Picture::new(ram());
        assert_eq!(picture.total(), Tally(vec![(Use::NotRead, 1532), (Use::NoRam, 4)]));
        assert_eq!(picture.share_read(), 0.0);
        picture.read(1, &[Use::Files; BLOCK], now);
        assert!((picture.share_read() - 1.0 / 3.0).abs() < 1e-9);
        assert_eq!(picture.tally(510, 514), Tally(vec![(Use::NoRam, 2), (Use::Files, 2)]));
        assert_eq!(picture.tally(0, 4096), picture.total());
        assert_eq!(picture.total().ram(), 1532);
    }

    /// A look at a program that has a page in each frame of `found`, with the
    /// number of its owner. Returns the frames that it gave back.
    fn look(picture: &mut Picture, found: &[(usize, u8)]) -> Vec<usize> {
        for &(index, owner) in found {
            if picture.find(index).is_none() {
                picture.own(index, Use::Owned(owner));
            }
        }
        end_look(picture)
    }

    /// The end of a look. Returns the frames that were given back since the one before.
    fn end_look(picture: &mut Picture) -> Vec<usize> {
        let mut given_back = Vec::new();
        (0..picture.blocks()).for_each(|block| picture.end_look_at(block, &mut given_back));
        given_back
    }

    /// The frames that a look finds are the program's, whatever else the kernel
    /// says of them: the page of a file that the program has mapped, for example.
    #[test]
    fn a_frame_is_the_programs_until_it_is_given_back() {
        let now = Instant::now();
        let mut picture = picture_of(Use::Files, now);
        // Frame 0 is no RAM: nothing can lie there. One is found twice.
        assert!(look(&mut picture, &[(0, 3), (1, 3), (2, 3), (1, 4)]).is_empty(), "nothing was given back");
        let first = |p: &Picture| p.tally(0, 4);
        assert_eq!(first(&picture), Tally(vec![(Use::NoRam, 1), (Use::Files, 1), (Use::Owned(3), 2)]));
        picture.read(0, &[Use::Programs; BLOCK], now);
        assert_eq!(first(&picture), Tally(vec![(Use::NoRam, 1), (Use::Programs, 1), (Use::Owned(3), 2)]));
        // One of the pages moved to another block: its old frame is anything's.
        assert_eq!(look(&mut picture, &[(2, 3), (600, 3)]), [1]);
        assert_eq!(picture.tally(1, 3), Tally(vec![(Use::NotRead, 1), (Use::Owned(3), 1)]));
        assert_eq!(picture.tally(600, 601), Tally(vec![(Use::Owned(3), 1)]));
        picture.read_frames(1, &[Use::Kernel]);
        assert_eq!(picture.tally(1, 3), Tally(vec![(Use::Kernel, 1), (Use::Owned(3), 1)]));
        picture.read(0, &[Use::Free; BLOCK], now);
        assert_eq!(picture.tally(0, 512), Tally(vec![(Use::NoRam, 4), (Use::Free, 508)]), "all free");
        assert_eq!(picture.total(), picture.tally(0, u64::MAX));
        assert_eq!(look(&mut picture, &[]), [600], "the other one, which the kernel has not told of");
        assert!(look(&mut picture, &[]).is_empty());
    }

    /// What several programs have is found by each of them, in one look.
    #[test]
    fn a_look_tells_what_it_found_in_a_frame_before() {
        let mut picture = picture_of(Use::Files, Instant::now());
        look(&mut picture, &[(600, 1)]);
        assert_eq!(picture.find(600), None, "that was another look");
        picture.own(600, Use::Owned(2));
        assert_eq!(picture.find(600), Some(Use::Owned(2)));
        picture.own(600, Use::Several);
        assert_eq!(picture.find(600), Some(Use::Several));
        assert!(end_look(&mut picture).is_empty());
        assert_eq!(picture.tally(600, 601), Tally(vec![(Use::Several, 1)]));
        assert_eq!(end_look(&mut picture), [600], "the next look did not find it");
    }

    /// A program that has only read a page maps the page of zeros, and one whose
    /// RAM broke has not noticed yet.
    #[test]
    fn a_broken_frame_and_the_page_of_zeros_are_nobodys() {
        let now = Instant::now();
        for what in [Use::Zeros, Use::Broken] {
            let mut picture = picture_of(what, now);
            look(&mut picture, &[(600, 1), (601, 1)]);
            assert_eq!(picture.tally(512, 1024), Tally(vec![(what, 512)]));
            // The look came first.
            let mut picture = Picture::new(ram());
            look(&mut picture, &[(600, 1)]);
            picture.read(1, &[what; BLOCK], now);
            assert_eq!(picture.tally(512, 1024), Tally(vec![(what, 512)]));
        }
    }

    #[test]
    fn a_part_is_as_old_as_what_was_read_first() {
        let early = Instant::now();
        let late = early + Duration::from_secs(9);
        let mut picture = Picture::new(ram());
        picture.read(1, &[Use::Free; BLOCK], early);
        picture.read(2, &[Use::Free; BLOCK], late);
        assert_eq!(picture.oldest(700, 1200), Some(early));
        assert_eq!(picture.oldest(2050, 2060), Some(late));
        assert_eq!(picture.oldest(0, 700), None, "the first part was not read yet");
        assert_eq!(picture.oldest(0, u64::MAX), None);
    }

    #[test]
    fn a_change_is_told_where_it_was_made() {
        let now = Instant::now();
        let mut picture = picture_of(Use::Free, now);
        let before = picture.changes();
        assert!(!picture.changed(0, u64::MAX, before));
        picture.read(2, &[Use::Kernel; BLOCK], now);
        assert!(picture.changed(2100, 2101, before) && picture.changed(0, u64::MAX, before));
        assert!(!picture.changed(0, 2048, before), "in another block");
    }

    #[test]
    fn a_page_is_found_by_its_address_and_by_its_frame() {
        let mut picture = picture_of(Use::Programs, Instant::now());
        let mut pages = Pages::default();
        let page = |addr, index, shared| Page { addr, index, shared };
        let all = [
            page(0x10000, 700, false),
            page(0x11000, 3, false),
            page(0x12000, 4, true),
            page(0x20000, 1030, true),
            page(0x21000, 701, true),
        ];
        for page in all {
            pages.push(page);
        }
        assert_eq!((pages.len(), pages.runs.len()), (5, 3));
        assert_eq!(pages.iter().collect::<Vec<_>>(), all);
        assert_eq!(pages.within(0x11000, 0x20001).collect::<Vec<_>>(), all[1..4]);
        assert_eq!(pages.within(0x11800, 0x12000).count(), 0);
        assert_eq!(pages.within(0x1000, 0x10001).collect::<Vec<_>>(), all[..1]);
        assert_eq!(pages.within(0x30000, u64::MAX).count(), 0);
        look(&mut picture, &pages.iter().map(|p| (p.index, 1)).collect::<Vec<_>>());
        picture.end_look(Arc::new(pages), Instant::now(), false);
        assert_eq!(picture.pages_on(512, 1024).collect::<Vec<_>>(), [all[0], all[4]]);
        assert_eq!(picture.pages_on(2054, 2055).collect::<Vec<_>>(), [all[3]], "in the second stretch");
        // Freed since: the kernel says so.
        picture.read(1, &[Use::Free; BLOCK], Instant::now());
        assert_eq!(picture.pages_on(512, 1024).count(), 0);
        assert_eq!(picture.pages().len(), 5);
    }

    fn wanted(first: u64) -> Wanted {
        Wanted { shown: (first, first + 10), memory: Arc::from([]) }
    }

    /// The picture is there only while the interface shows it, and the reader
    /// rests otherwise.
    #[test]
    fn the_reader_draws_only_what_is_shown() {
        let board = Arc::new(Board::default());
        board.begin(Picture::new(ram()));
        assert!(board.see(|_| ()).is_none(), "nobody wants to see it");
        let (reader, (tell, told)) = (board.clone(), std::sync::mpsc::channel());
        let reader = std::thread::spawn(move || {
            assert!(reader.wait_until_shown());
            let first = reader.wanted();
            reader.begin(Picture::new(ram()));
            tell.send("begun").unwrap();
            // Until the interface wants to see something else.
            reader.rest(None, first.as_ref());
            let next = reader.wanted();
            assert_eq!(next, Some(wanted(7)));
            tell.send("seen").unwrap();
            reader.rest(None, next.as_ref());
            assert!(reader.wanted().is_none() && reader.draw(|_| ()).is_none(), "closed");
            tell.send("rests").unwrap();
            assert!(!reader.wait_until_shown(), "stopped");
        });
        board.show(wanted(0));
        assert_eq!(told.recv(), Ok("begun"));
        assert_eq!(board.see(|p| p.ram().frames()), Some(1532));
        board.show(wanted(7));
        assert_eq!(told.recv(), Ok("seen"));
        board.close();
        assert!(board.see(|_| ()).is_none());
        assert_eq!(told.recv(), Ok("rests"));
        board.stop();
        reader.join().unwrap();
    }

    #[test]
    fn a_rest_ends_at_its_time() {
        let board = Board::default();
        board.show(wanted(0));
        let t = Instant::now();
        board.rest(Some(Duration::from_millis(30)), Some(&wanted(0)));
        assert!(t.elapsed() >= Duration::from_millis(30), "{:?}", t.elapsed());
        board.refuse("why not".into());
        assert_eq!(board.refused().as_deref(), Some("why not"));
        board.close();
        assert_eq!(board.refused(), None, "it is asked again the next time");
    }
}
