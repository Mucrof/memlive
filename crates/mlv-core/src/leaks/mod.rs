//! Leak scans: which blocks nothing points at any more. One is made as the
//! program ends, and the user can ask for one while it runs, or in a core file
//! (see `pointers`). They judge alike ([`reach`]).
//!
//! # From a copy
//!
//! A scan needs two things of the same moment: the program's memory, and
//! the blocks it had then. The program stands still while its memory is read,
//! so it is copied, and looked through once the program goes on
//! ([`MemoryImage`]).
//!
//! At its exit the program waits for that copy alone. The blocks are the
//! model's, which is behind the program by what is on its way. So the copy
//! travels as an event among the others ([`Body::ExitScan`]), and whoever holds
//! a model that has come to it looks through the copy then ([`HeapThen`],
//! [`find`]), with the program gone.
//!
//! What was found is an event of the same kind, per call stack, which the
//! recording keeps and every model holds. The copy itself is never recorded
//! nor sent.
//!
//! A scan of a program that goes on waits for the model instead (see
//! [`moment`]). Where nobody sees the program's calls of malloc, no model knows
//! its blocks by themselves: the scan then walks the heap in its copy, and goes by
//! the blocks that it finds there ([`KnownHeap::walked`]).
//!
//! # What counts as leaked
//!
//! A block is leaked when no word the program can still follow points into
//! it: none in its data, in the parts of its stacks in use, in its threads'
//! registers, or in a block that is not leaked itself. This is as
//! conservative as a scan of a program that was not built for it can be. A
//! number that happens to look like an address keeps a block from counting;
//! so does a pointer the program left behind somewhere it no longer looks.
//! And a block whose only pointers are hidden (in a file, as an offset, with
//! other bits in them) counts as leaked although it is not. `roots` says
//! which words are left out.
//!
//! Most of what leaks hangs on a block that the program lost: `lost` tells
//! that one from the others. Of the blocks that did not leak, a scan that the
//! user asks for tells what keeps them alive ([`keepers`]), and of those that did,
//! which text they begin with ([`text`]).
//!
//! [`Body::ExitScan`]: crate::Body::ExitScan

use std::cmp::Reverse;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::event::{Body, Event};
use crate::heap::{Allocation, FastMap, Heap, StackId, TCACHE_STRUCT};
use crate::leaks::image::{AreaKind, MemoryImage};
use crate::leaks::index::Index;
use crate::leaks::keepers::Keeper;
use crate::leaks::roots::Threads;
use crate::model::Model;
use crate::pointers::Reachability;
use crate::stored;
use crate::symbols::DataNames;
use crate::units::format_size;
use crate::walk::{Chunk, ChunkState, HeapWalk};

mod graph;
pub mod image;
pub(crate) mod index;
pub mod keepers;
mod lost;
pub mod moment;
mod roots;
pub mod text;

/// What a leak scan at the program's exit came to (see
/// [`crate::Body::ExitScan`]).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExitScan {
    /// How long the program's threads stood still for the copy of its
    /// memory, and the bytes copied; 0 when none was made.
    pub stopped_ns: u64,
    pub copied_bytes: u64,
    pub outcome: Outcome,
    /// The copy, until it is looked through: neither recorded nor sent.
    #[serde(skip)]
    image: Option<Arc<MemoryImage>>,
}

impl ExitScan {
    /// What it came to, in a few words.
    pub fn describe(&self) -> String {
        match &self.outcome {
            Outcome::Copied => format!(
                "leak scan at exit: {} copied, the program was stopped for {:.1} ms",
                format_size(self.copied_bytes),
                self.stopped_ns as f64 / 1e6
            ),
            Outcome::Found(l) if l.leaked.blocks == 0 => {
                format!("leak scan at exit: nothing leaked, {} still live", l.live.words())
            }
            Outcome::Found(l) => {
                format!("leak scan at exit: {} leaked, out of {} still live", l.leaked.words(), l.live.words())
            }
            Outcome::Nothing(why) => format!("no leak scan at exit: {why}"),
        }
    }
}

/// How far a leak scan at the exit got.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Outcome {
    /// The memory was copied, and is not looked through yet.
    Copied,
    /// What the copy held.
    Found(Leaks),
    /// Nothing was copied, and why: words that follow "no leak scan: ".
    Nothing(Arc<str>),
}

impl ExitScan {
    /// The program's memory was copied, its threads stopped for
    /// `stopped_ns`.
    pub fn copied(image: MemoryImage, stopped_ns: u64) -> ExitScan {
        ExitScan { stopped_ns, copied_bytes: image.len(), outcome: Outcome::Copied, image: Some(Arc::new(image)) }
    }

    /// No copy was made, for `why`.
    pub fn nothing(why: impl Into<Arc<str>>) -> ExitScan {
        ExitScan { stopped_ns: 0, copied_bytes: 0, outcome: Outcome::Nothing(why.into()), image: None }
    }

    /// The copy, if this still holds it.
    pub fn image(&self) -> Option<&Arc<MemoryImage>> {
        self.image.as_ref()
    }

    /// This scan without its copy, as a recording keeps it.
    pub fn without_image(&self) -> ExitScan {
        ExitScan { image: None, ..self.clone() }
    }

    /// This scan with what its copy held.
    pub fn with(&self, leaks: Leaks) -> ExitScan {
        ExitScan { outcome: Outcome::Found(leaks), image: None, ..self.clone() }
    }
}

/// Bytes and blocks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Held {
    pub bytes: u64,
    pub blocks: u64,
}

impl Held {
    fn add(&mut self, bytes: u64) {
        *self += Held { bytes, blocks: 1 };
    }

    /// "1.5 MiB in 12 blocks".
    pub fn words(&self) -> String {
        format!("{} in {} block{}", format_size(self.bytes), self.blocks, if self.blocks == 1 { "" } else { "s" })
    }
}

impl std::ops::AddAssign for Held {
    fn add_assign(&mut self, more: Held) {
        self.bytes += more.bytes;
        self.blocks += more.blocks;
    }
}

/// A copy to look through, with what the model knew of the heap then: apart
/// from the model, which goes on.
pub struct Judge {
    event: Event,
    scan: Arc<ExitScan>,
    image: Arc<MemoryImage>,
    heap: HeapThen,
}

impl Judge {
    /// If `event` carries a copy, with `heap` as the model has it after
    /// applying the event.
    pub fn of(heap: &Heap, event: &Event) -> Option<Judge> {
        let Body::ExitScan(scan) = &event.body else { return None };
        let image = scan.image()?.clone();
        let heap = HeapThen::of(heap, &image);
        Some(Judge { event: event.clone(), scan: scan.clone(), image, heap })
    }

    /// Looks through the copy, and returns what it held as the event that
    /// follows the copy's. It takes as long as reading all the program wrote.
    pub fn run(self) -> Event {
        let found = find(&self.image, &self.heap);
        Event { body: Body::ExitScan(Arc::new(self.scan.with(found))), ..self.event }
    }
}

/// What a leak scan at the exit found.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Leaks {
    /// The blocks nothing pointed at, and every live block, at the moment of
    /// the copy.
    pub leaked: Held,
    pub live: Held,
    /// Blocks nothing pointed at either, which a forked process got with its
    /// parent's memory: counted apart, since every child of a parent that
    /// leaks has them.
    pub inherited: Held,
    /// The leaked blocks by the call stack that allocated them, those with
    /// the most bytes first, [`MOST_STACKS`] at most.
    pub stacks: Vec<(StackId, Held)>,
    /// Whether every block was known. Otherwise blocks memlive does not know
    /// may have leaked too, and what they point at counts as reachable.
    pub complete: bool,
    /// Which of the leaked blocks the program lost. `None` in a recording of a
    /// build that did not tell.
    #[serde(deserialize_with = "stored::since::<34, _, _>")]
    pub lost: Option<Lost>,
}

/// The leaked blocks that the program lost, and what leaked with them: the
/// blocks that only leaked ones lead to (see `lost`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lost {
    pub blocks: Held,
    /// By the call stack that allocated them, those that lost the most first,
    /// with what leaked with them counted, [`MOST_STACKS`] at most.
    pub stacks: Vec<LostFrom>,
}

/// The blocks of a call stack that the program lost.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LostFrom {
    pub stack: StackId,
    pub blocks: Held,
    /// What leaked with them, wherever it was allocated.
    pub with_them: Held,
}

impl LostFrom {
    /// The blocks lost and those that leaked with them.
    pub fn in_all(&self) -> Held {
        let mut all = self.blocks;
        all += self.with_them;
        all
    }
}

/// The call stacks a scan's result lists at most: a program can leak from as
/// many as it has, and a recording keeps the list. The figures of all the
/// leaked blocks count the rest.
pub const MOST_STACKS: usize = 4096;

/// What a model knows of the program's heap, as far as it says what the
/// program can reach.
#[derive(Clone, Debug, Default)]
pub struct KnownHeap {
    /// The live blocks, `[start, end)`, in address order.
    pub blocks: Vec<(u64, u64)>,
    /// When each was allocated; empty where nobody knows.
    born: Vec<u64>,
    /// Where every block is known: `None` for everywhere.
    known: Option<Vec<(u64, u64)>>,
    /// Where glibc's malloc has its memory, if a walk at the moment of the scan tells.
    /// Without one, malloc's records do, as far as they can be found.
    mallocs: Vec<(u64, u64)>,
    /// Memory known to be free. It says nothing where the blocks are glibc's,
    /// whose own records do.
    free: Vec<(u64, u64)>,
    /// Whether these are all blocks: tracing began with the program, or a walk
    /// of its heap found the older ones.
    complete: bool,
    /// Whether the blocks are kept up to date by the program's calls of malloc.
    /// Without those they are what an earlier walk of the heap found, if there was
    /// one: some may have been freed since, and newer ones are missing.
    pub traced: bool,
}

/// A heap whose blocks are all known, `[start, end)`, in address order.
impl From<Vec<(u64, u64)>> for KnownHeap {
    fn from(blocks: Vec<(u64, u64)>) -> KnownHeap {
        KnownHeap { blocks, complete: true, traced: true, ..KnownHeap::default() }
    }
}

/// The blocks of `heap` that the program allocated. The others are glibc's caches of
/// threads: where nothing points to one, its thread has ended, and glibc has freed it.
fn programs(heap: &Heap) -> impl Iterator<Item = (u64, &Allocation)> {
    heap.allocations().filter(|(_, al)| al.stack != TCACHE_STRUCT)
}

/// The same blocks, `[start, end)`, in address order.
pub(crate) fn blocks_of(heap: &Heap) -> Vec<(u64, u64)> {
    let mut blocks = Vec::new();
    blocks.reserve_exact(heap.len());
    blocks.extend(programs(heap).map(|(at, al)| (at, at.saturating_add(al.size))));
    blocks
}

/// Blocks looked at to tell whether malloc is glibc's.
const LOOKED_AT: usize = 64;

impl KnownHeap {
    pub fn of(heap: &Heap) -> KnownHeap {
        KnownHeap { free: heap.free_ranges().collect(), ..KnownHeap::but_for_free(heap) }
    }

    /// The heap of the program that `model` is of. `traced` is also false where the
    /// process has executed another program since, whose calls nobody sees.
    pub fn of_model(model: &Model) -> KnownHeap {
        KnownHeap { traced: model.sees_calls(), ..KnownHeap::of(model.heap()) }
    }

    /// The blocks that a walk of glibc's heap found in use, at the moment of the walk.
    /// All are known in the memory that it accounts for.
    pub fn walked(walk: &HeapWalk) -> KnownHeap {
        let in_use = |c: &&Chunk| matches!(c.state, ChunkState::InUse | ChunkState::Mapped);
        let blocks = walk.chunks.iter().filter(in_use).map(|c| (c.block(), c.block().saturating_add(c.usable())));
        KnownHeap {
            blocks: blocks.collect(),
            known: Some(walk.regions.clone()),
            mallocs: walk.regions.clone(),
            complete: walk.complete(),
            ..KnownHeap::default()
        }
    }

    fn but_for_free(heap: &Heap) -> KnownHeap {
        let blocks = blocks_of(heap);
        let mut born = Vec::new();
        born.reserve_exact(blocks.len());
        born.extend(programs(heap).map(|(_, al)| al.born_ns));
        let known = (!heap.all_known()).then(|| heap.known_ranges().collect());
        let (complete, traced) = (heap.every_block_known(), heap.is_traced());
        KnownHeap { blocks, born, known, mallocs: Vec::new(), free: Vec::new(), complete, traced }
    }

    fn is_glibcs(&self, image: &MemoryImage) -> bool {
        are_glibcs(&self.blocks, |at| image.word(at))
    }
}

/// Whether `blocks` are glibc's malloc's, by its records, whose words `word`
/// reads: most of them then lie in chunks of glibc's that fit them. The word
/// before a block of another allocator is anything.
pub(crate) fn are_glibcs(blocks: &[(u64, u64)], mut word: impl FnMut(u64) -> u64) -> bool {
    let looked = &blocks[..blocks.len().min(LOOKED_AT)];
    let fit = looked.iter().filter(|b| roots::usable_end(word(b.0.wrapping_sub(8)), b.0, b.1).is_some()).count();
    fit * 2 > looked.len()
}

/// Where the memory of `blocks[i]` ends. `field` is the word before it if
/// they are glibc's malloc's. What malloc gave beyond what was asked for is the
/// program's to use too, once it has asked how much that is: up to the next
/// block at most, since the program can have written over what says so.
pub(crate) fn end_of(blocks: &[(u64, u64)], i: usize, field: Option<u64>) -> u64 {
    let (start, end) = blocks[i];
    let given = field.and_then(|field| roots::usable_end(field, start, end));
    let next = blocks.get(i + 1).map_or(u64::MAX, |b| b.0);
    given.map_or(end, |g| g.min(next).max(end))
}

/// What a model knew of the heap as it came to the copy made at the exit.
#[derive(Debug, Default)]
pub struct HeapThen {
    heap: KnownHeap,
    /// The call stack that allocated each block, and whether the process was
    /// forked with it.
    stacks: Vec<(StackId, bool)>,
    /// Whether the blocks are glibc's malloc's.
    glibcs: bool,
}

impl HeapThen {
    pub fn of(heap: &Heap, image: &MemoryImage) -> HeapThen {
        let mut known = KnownHeap::but_for_free(heap);
        let glibcs = known.is_glibcs(image);
        if !glibcs {
            known.free = heap.free_ranges().collect();
        }
        let mut stacks = Vec::new();
        stacks.reserve_exact(heap.len());
        stacks.extend(programs(heap).map(|(_, al)| (al.stack, heap.forked_with(al))));
        HeapThen { heap: known, stacks, glibcs }
    }
}

/// Looks through `image` for the blocks of `heap` that nothing points at.
pub fn find(image: &MemoryImage, heap: &HeapThen) -> Leaks {
    let blocks = Blocks::of(image, &heap.heap, heap.glibcs);
    // The blocks that leaked, from here on.
    let mut leaked = reachable(&blocks, &heap.heap);
    let mut out = Leaks { complete: heap.heap.complete, ..Leaks::default() };
    let mut by_stack: FastMap<StackId, Held> = FastMap::default();
    for (i, (leaked, &(stack, inherited))) in leaked.iter_mut().zip(&heap.stacks).enumerate() {
        let (size, reached) = (blocks.size(i), *leaked);
        *leaked = !reached && !inherited;
        out.live.add(size);
        if *leaked {
            out.leaked.add(size);
            by_stack.entry(stack).or_default().add(size);
        } else if !reached {
            out.inherited.add(size);
        }
    }
    out.stacks = by_stack.into_iter().collect();
    out.stacks.sort_unstable_by_key(|&(stack, h)| (Reverse(h), stack));
    out.stacks.truncate(MOST_STACKS);
    let mut lost = Lost::default();
    let mut by_stack: FastMap<StackId, LostFrom> = FastMap::default();
    for (i, with_it) in lost::lost(&blocks, &heap.heap.born, &leaked) {
        let stack = heap.stacks[i].0;
        let none = LostFrom { stack, blocks: Held::default(), with_them: Held::default() };
        let from = by_stack.entry(stack).or_insert(none);
        from.blocks.add(blocks.size(i));
        from.with_them += with_it;
        lost.blocks.add(blocks.size(i));
    }
    lost.stacks = by_stack.into_values().collect();
    lost.stacks.sort_unstable_by_key(|from| (Reverse(from.in_all()), from.stack));
    lost.stacks.truncate(MOST_STACKS);
    out.lost = Some(lost);
    out
}

/// What a scan read of the memory that it did not copy, as that holds none of the
/// blocks.
#[derive(Debug, Default)]
pub struct Elsewhere {
    /// The words there that may point at blocks, each with its address.
    pub words: Vec<(u64, u64)>,
    /// More of them. All their addresses would take too much room.
    pub pieces: Vec<Piece>,
    /// Blocks that other words may point at, which nobody looked for: they count
    /// as reachable.
    pub not_looked_for: Vec<u64>,
}

/// The words in a piece of one mapping that may point at blocks.
#[derive(Debug, PartialEq, Eq)]
pub struct Piece {
    /// Where the first and the last of them are.
    pub first: u64,
    pub last: u64,
    /// Each once, wherever and however often it is there.
    pub words: Box<[u64]>,
}

/// Looks through `image` for the blocks of `heap` that the program can still
/// reach, and for what it reaches them from. `names` says what lies at addresses
/// in the program's data, given in order.
pub fn reach(
    image: &MemoryImage,
    elsewhere: Elsewhere,
    heap: &KnownHeap,
    names: impl FnOnce(&[u64]) -> DataNames,
) -> Reachability {
    let blocks = Blocks::of(image, heap, heap.is_glibcs(image));
    let found = keepers::find(&blocks, heap, elsewhere, names);
    // The blocks that leaked, but for those listed.
    let mut leaked: Vec<bool> = found.reached.iter().map(|reached| !reached).collect();
    let reachable = leaked.iter().filter(|leaked| !**leaked).count();
    let mut lost = lost::lost(&blocks, &heap.born, &leaked);
    lost.sort_unstable_by_key(|&(i, with_it)| (Reverse(blocks.size(i) + with_it.bytes), i));
    lost.iter().for_each(|&(i, _)| leaked[i] = false);
    let others = (0..leaked.len()).filter(|&i| leaked[i]);
    let unreachable: Vec<_> = lost.iter().map(|l| l.0).chain(others).map(|i| heap.blocks[i]).collect();
    Reachability {
        texts: text::texts(image, &unreachable),
        unreachable,
        with_them: lost.iter().map(|l| l.1).collect(),
        blocks: heap.blocks.len(),
        reachable,
        root_bytes: found.root_bytes,
        block_bytes: found.block_bytes,
        keepers: Arc::new(found.keepers),
        ..Reachability::default()
    }
}

/// The program's memory outside its blocks, and which words in it count (see
/// `roots`).
struct Outside {
    threads: Threads,
    /// malloc's arenas, where the blocks are glibc's.
    arenas: Vec<(u64, u64)>,
    /// What is not the program's to follow: malloc's own memory between the
    /// blocks, where all of them are known; memory freed; unused stacks.
    not_its: Vec<(u64, u64)>,
    /// Where glibc's malloc keeps its records, and lists of chunks in them.
    records: Vec<(u64, u64)>,
}

impl Outside {
    fn of(blocks: &Blocks, heap: &KnownHeap) -> Outside {
        let Blocks { image, glibcs, .. } = *blocks;
        let threads = Threads::of(image);
        let mallocs = || [roots::arenas(image, blocks.ranges), heap.mallocs.clone()].concat();
        let arenas = if glibcs { roots::joined(mallocs()) } else { Vec::new() };
        let mut not_its = threads.unused.clone();
        if !glibcs {
            not_its.extend_from_slice(&heap.free);
        }
        match &heap.known {
            None => not_its.extend_from_slice(&arenas),
            Some(known) => not_its.extend(arenas.iter().flat_map(|&(s, e)| within(known, s, e))),
        }
        let libcs = image.areas.iter().filter(|a| glibcs && a.kind == AreaKind::CLibrary);
        let records = roots::joined(libcs.map(|a| (a.start, a.end)).chain(arenas.iter().copied()).collect());
        Outside { threads, arenas, not_its: roots::joined(not_its), records }
    }

    /// Hands `f` each word that the program can follow, with its address. Returns
    /// how many bytes there are of such memory.
    fn for_each_word(&self, blocks: &Blocks, mut f: impl FnMut(u64, u64)) -> u64 {
        let mut bytes = 0;
        for (start, end) in blocks.image.ranges() {
            for_each_gap(start, end, blocks.ranges, &self.not_its, |s, e| {
                bytes += e - s;
                let in_records = within(&self.records, s, e).next().is_some();
                blocks.image.for_each_word(s, e, |at, w| {
                    if !(in_records && blocks.is_next_chunk(w)) {
                        f(at, w);
                    }
                });
            });
        }
        bytes
    }

    /// Whose memory the word at `at` lies in, if it is a thread's or malloc's.
    fn keeper(&self, at: u64) -> Option<Keeper> {
        let used = &self.threads.used;
        let thread = used[..used.partition_point(|u| u.0 <= at)].last().filter(|u| at < u.1);
        let arena = || within(&self.arenas, at, at + 1).next().map(|_| Keeper::Unknown);
        thread.map(|u| u.2.clone()).or_else(arena)
    }
}

/// Which of the blocks of `heap` the program can reach: from the registers and
/// from the words outside blocks that count, through the words of the blocks
/// reached.
fn reachable(blocks: &Blocks, heap: &KnownHeap) -> Vec<bool> {
    let mut marks = Marks { blocks, reached: vec![false; heap.blocks.len()], todo: Vec::new() };
    if heap.blocks.is_empty() {
        return marks.reached;
    }
    let registers = blocks.image.threads.iter().flat_map(|t| &t.registers);
    registers.for_each(|&w| marks.reach(w));
    Outside::of(blocks, heap).for_each_word(blocks, |_, w| marks.reach(w));
    while let Some(i) = marks.todo.pop() {
        blocks.image.for_each_word(blocks.ranges[i].0, blocks.end(i), |_, w| marks.reach(w));
    }
    marks.reached
}

/// The blocks reached so far, and those whose words were not followed yet.
struct Marks<'a> {
    blocks: &'a Blocks<'a>,
    reached: Vec<bool>,
    todo: Vec<usize>,
}

impl Marks<'_> {
    #[inline]
    fn reach(&mut self, word: u64) {
        if let Some(i) = self.blocks.at(word)
            && !self.reached[i]
        {
            self.reached[i] = true;
            self.todo.push(i);
        }
    }
}

/// The program's blocks, and the copy of its memory that they lie in.
struct Blocks<'a> {
    image: &'a MemoryImage,
    /// `[start, end)`, in address order.
    ranges: &'a [(u64, u64)],
    index: Index,
    /// Whether they are glibc's malloc's.
    glibcs: bool,
}

impl<'a> Blocks<'a> {
    fn of(image: &'a MemoryImage, heap: &'a KnownHeap, glibcs: bool) -> Blocks<'a> {
        let ranges = &heap.blocks[..];
        Blocks { image, ranges, index: Index::of(ranges), glibcs }
    }

    fn size(&self, i: usize) -> u64 {
        self.ranges[i].1 - self.ranges[i].0
    }

    /// The block `word` points into, the first byte of one of no bytes
    /// included.
    #[inline]
    fn at(&self, word: u64) -> Option<usize> {
        self.index.at(self.ranges, word)
    }

    /// Where the memory of block `i` ends (see [`end_of`]).
    fn end(&self, i: usize) -> u64 {
        end_of(self.ranges, i, self.glibcs.then(|| self.image.word(self.ranges[i].0.wrapping_sub(8))))
    }

    /// Whether `word` is the address of the chunk after a block, as glibc
    /// makes them: that chunk starts with a word the block may use, so that
    /// its address lies in a block that fills its own chunk. glibc's lists of
    /// free chunks hold such addresses, and its pointer to the last chunk is
    /// one: they would keep the block before each from counting as leaked.
    fn is_next_chunk(&self, word: u64) -> bool {
        self.at(word).is_some_and(|i| word == self.ranges[i].0 - roots::CHUNK_HEADER + roots::chunk_for(self.size(i)))
    }
}

/// The parts of `ranges` (in address order, apart) in `[start, end)`.
fn within(ranges: &[(u64, u64)], start: u64, end: u64) -> impl Iterator<Item = (u64, u64)> + '_ {
    let first = ranges.partition_point(|r| r.1 <= start);
    ranges[first..].iter().take_while(move |r| r.0 < end).map(move |&(s, e)| (s.max(start), e.min(end)))
}

/// Hands `f` each part of `[start, end)` that lies in none of `blocks` and
/// none of `out`, each in address order and apart.
fn for_each_gap(start: u64, end: u64, blocks: &[(u64, u64)], out: &[(u64, u64)], mut f: impl FnMut(u64, u64)) {
    let mut b = blocks.partition_point(|r| r.1 <= start);
    let mut o = out.partition_point(|r| r.1 <= start);
    let mut at = start;
    while at < end {
        while blocks.get(b).is_some_and(|r| r.1 <= at) {
            b += 1;
        }
        while out.get(o).is_some_and(|r| r.1 <= at) {
            o += 1;
        }
        let next = [blocks.get(b), out.get(o)].into_iter().flatten().min_by_key(|r| r.0);
        let Some(&(s, e)) = next.filter(|r| r.0 < end) else {
            f(at, end);
            return;
        };
        if s > at {
            f(at, s);
        }
        at = at.max(e);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::event::Source;
    use crate::heap::WALKED;
    use crate::leaks::image::{Area, ImageThread};
    use crate::leaks::text::BlockText;
    use crate::pages::PAGE_SIZE;

    pub const BRK: u64 = 0x5000_0000;
    pub const DATA: u64 = 0x4000_0000;
    pub const LIBC: u64 = 0x7f10_0000_0000;
    pub const STACK: u64 = 0x7ffc_0000_0000;

    /// A program's memory, word by word, with the brk heap laid out as glibc
    /// does, and the model of its blocks.
    pub struct Program {
        words: Vec<(u64, u64)>,
        pub areas: Vec<Area>,
        pub threads: Vec<ImageThread>,
        pub model: Model,
        /// Where the next chunk of the brk heap starts.
        top: u64,
        ts: u64,
    }

    impl Program {
        pub fn new(from_start: bool) -> Program {
            let area = |start: u64, len: u64, kind| Area { start, end: start + len, kind };
            let mut p = Program {
                words: Vec::new(),
                areas: vec![
                    area(DATA, 0x1000, AreaKind::Other),
                    area(BRK, 0x21000, AreaKind::Brk),
                    area(LIBC, 0x2000, AreaKind::CLibrary),
                    area(STACK, 0x4000, AreaKind::MainStack),
                ],
                threads: vec![ImageThread { tid: 1, tp: 0, stack_from: STACK + 0x2000, registers: Vec::new() }],
                model: Model::default(),
                top: BRK,
                ts: 1,
            };
            p.apply(Body::HeapTraced { from_start });
            p
        }

        pub fn apply(&mut self, body: Body) {
            self.ts += 1;
            self.model.apply(Event { ts_ns: self.ts, tid: 1, src: Source::Agent, body });
        }

        /// A chunk of glibc's for a block of `size` bytes, which nobody
        /// told the model of.
        pub fn chunk(&mut self, size: u64) -> u64 {
            let (at, len) = (self.top, roots::chunk_for(size));
            self.words.push((at + 8, len | 1));
            self.top += len;
            // The last chunk, up to the end of the heap.
            self.words.push((self.top + 8, (BRK + 0x21000 - self.top) | 1));
            at + roots::CHUNK_HEADER
        }

        pub fn malloc(&mut self, size: u64, stack: StackId) -> u64 {
            let addr = self.chunk(size);
            self.apply(Body::Alloc { addr, size, stack });
            addr
        }

        fn free(&mut self, addr: u64) {
            self.apply(Body::Free { addr, size: None, stack: 0 });
        }

        pub fn write(&mut self, at: u64, word: u64) {
            self.words.push((at, word));
        }

        /// Its memory, copied.
        pub fn image(&self) -> MemoryImage {
            let mut pages: Vec<(u64, u64)> =
                self.words.iter().map(|(at, _)| (at & !(PAGE_SIZE - 1), (at & !(PAGE_SIZE - 1)) + PAGE_SIZE)).collect();
            pages = roots::joined(pages);
            let mut image = MemoryImage::with_room(pages);
            (image.areas, image.threads) = (self.areas.clone(), self.threads.clone());
            image.areas.sort_by_key(|a| a.start);
            for part in image.parts(PAGE_SIZE as usize) {
                let start = part.ranges[0].0;
                for &(at, word) in self.words.iter().filter(|(at, _)| *at >= start) {
                    if let Some(w) = part.room.get_mut((at - start) as usize..).and_then(|r| r.get_mut(..8)) {
                        w.copy_from_slice(&word.to_le_bytes());
                    }
                }
            }
            image
        }

        /// What leaked, as the model and the copy tell.
        fn leaks(&self) -> Leaks {
            let scan = ExitScan::copied(self.image(), 7);
            let copied = Event::new(self.ts, Source::Agent, Body::ExitScan(Arc::new(scan)));
            let found = Judge::of(self.model.heap(), &copied).expect("the event carries a copy").run();
            match found.body {
                Body::ExitScan(scan) => match &scan.outcome {
                    Outcome::Found(l) => l.clone(),
                    other => panic!("{other:?}"),
                },
                other => panic!("{other:?}"),
            }
        }

        /// What a scan finds that the user asks for, with these words elsewhere.
        fn reach(&self, elsewhere: &[(u64, u64)]) -> Reachability {
            let elsewhere = Elsewhere { words: elsewhere.to_vec(), ..Elsewhere::default() };
            self.reach_with(elsewhere, DataNames::default())
        }

        /// The same, with these names for its data.
        pub fn reach_with(&self, elsewhere: Elsewhere, names: DataNames) -> Reachability {
            reach(&self.image(), elsewhere, &KnownHeap::of(self.model.heap()), |_| names)
        }

        /// The stacks whose blocks leaked, with their bytes and blocks.
        fn leaked(&self) -> Vec<(StackId, u64, u64)> {
            let mut stacks: Vec<_> = self.leaks().stacks.iter().map(|(s, h)| (*s, h.bytes, h.blocks)).collect();
            stacks.sort_unstable();
            stacks
        }
    }

    /// A block counts as reachable through a word in the program's data, in
    /// a stack in use, in a register, or in a block that is reachable; into
    /// its middle as well as to its start. Blocks that only point at each
    /// other have leaked.
    #[test]
    fn what_the_program_points_at_has_not_leaked() {
        let mut p = Program::new(true);
        let by_data = p.malloc(100, 1);
        let through_it = p.malloc(100, 2);
        let inside = p.malloc(100, 3);
        let on_stack = p.malloc(100, 4);
        let in_register = p.malloc(100, 5);
        let (a, b) = (p.malloc(40, 6), p.malloc(40, 6));
        p.malloc(24, 7);
        p.write(DATA + 8, by_data);
        p.write(by_data + 16, through_it);
        p.write(DATA + 16, inside + 99);
        p.write(STACK + 0x2000, on_stack);
        p.threads[0].registers = vec![in_register];
        p.write(a, b);
        p.write(b, a);
        assert_eq!(p.leaked(), [(6, 80, 2), (7, 24, 1)]);
        let l = p.leaks();
        assert_eq!((l.leaked, l.live), (Held { bytes: 104, blocks: 3 }, Held { bytes: 604, blocks: 8 }));
        assert!(l.complete);
    }

    /// The blocks that the program lost are told from those that leaked with
    /// them, each of which counts once. Of blocks that lead to each other the
    /// oldest counts as lost, wherever it lies. Those that lost the most, all in
    /// all, come first.
    #[test]
    fn the_block_lost_is_told_from_what_leaked_with_it() {
        let mut p = Program::new(true);
        // Two nodes that lead to each other, each with a text, in a table made
        // after them.
        let nodes = [2, 2].map(|stack| p.malloc(32, stack));
        for (node, other) in [(nodes[0], nodes[1]), (nodes[1], nodes[0])] {
            let text = p.malloc(500, 3);
            p.write(node, other);
            p.write(node + 8, text + 4);
        }
        let table = p.malloc(16, 1);
        p.write(table, nodes[0]);
        p.write(table + 8, nodes[1]);
        let alone = p.malloc(1000, 4);
        let kept = p.malloc(24, 5);
        p.write(DATA, kept);
        // A ring, whose oldest block has the highest address.
        let ring = [0x6000_0200, 0x6000_0000, 0x6000_0100];
        for (addr, stack) in ring.into_iter().zip(6..) {
            p.apply(Body::Alloc { addr, size: 40, stack });
        }
        for (i, at) in ring.into_iter().enumerate() {
            p.write(at + 8, ring[(i + 1) % 3]);
        }
        let held = |bytes, blocks| Held { bytes, blocks };
        let from = |stack, blocks, with_them| LostFrom { stack, blocks, with_them };
        let l = p.leaks();
        assert_eq!((l.leaked, l.live), (held(2200, 9), held(2224, 10)));
        let lost = Lost {
            blocks: held(1056, 3),
            stacks: vec![
                from(1, held(16, 1), held(1064, 4)),
                from(4, held(1000, 1), held(0, 0)),
                from(6, held(40, 1), held(80, 2)),
            ],
        };
        assert_eq!(l.lost, Some(lost));
        // A scan that the user asks for lists them first.
        let r = p.reach(&[]);
        assert_eq!(r.with_them, [held(1064, 4), held(0, 0), held(80, 2)]);
        let listed: Vec<u64> = r.unreachable.iter().map(|b| b.0).collect();
        assert_eq!(listed[..3], [table, alone, ring[0]]);
        assert!(listed[3..].is_sorted() && listed.len() == 9 && r.reachable == 1, "{listed:x?}");
    }

    /// The list of what leaked is not in the order of the addresses. Each block has its
    /// own text there.
    #[test]
    fn what_leaked_is_listed_with_its_text() {
        let mut p = Program::new(true);
        let [small, kept, large, inner, table] = [24, 100, 3000, 500, 64].map(|size| p.malloc(size, 1));
        let mut write = |at: u64, text: &str| {
            let words = text.as_bytes().chunks(8).map(|part| {
                let mut word = [0; 8];
                word[..part.len()].copy_from_slice(part);
                u64::from_le_bytes(word)
            });
            (at..).step_by(8).zip(words).for_each(|(at, word)| p.write(at, word));
        };
        write(small, "customer-12");
        write(kept, "a text of a block in use");
        write(large, "GET /orders/206 HTTP/1.1\r\n");
        write(inner + 8, "Zagreb");
        p.write(DATA, kept);
        p.write(inner, DATA + 0x40);
        p.write(large + 64, inner);
        (0..8).for_each(|i| p.write(table + 8 * i, DATA + 0x40 * i));
        let r = p.reach(&[]);
        let listed: Vec<u64> = r.unreachable.iter().map(|b| b.0).collect();
        assert_eq!(listed, [large, table, small, inner]);
        let text = |at, text: &str| Some(BlockText { at, text: text.into() });
        let texts = [text(0, "GET /orders/206 HTTP/1.1"), None, text(0, "customer-12"), text(8, "Zagreb")];
        assert_eq!(r.texts, texts);
    }

    /// Of the blocks that only a heap walk tells of, glibc's caches of threads are not
    /// the program's. Once a thread has ended, nothing points to its cache.
    #[test]
    fn a_threads_cache_is_no_leak() {
        let mut p = Program::new(false);
        let (cache, lost, kept) = (p.chunk(0x2f8), p.chunk(100), p.chunk(100));
        p.write(DATA, kept);
        let chunk = |block, size, state| Chunk { addr: block - roots::CHUNK_HEADER, size, state };
        let chunks = vec![
            chunk(cache, 0x300, ChunkState::TcacheStruct { tid: 2 }),
            chunk(lost, 0x70, ChunkState::InUse),
            chunk(kept, 0x70, ChunkState::InUse),
        ];
        let walk = HeapWalk { regions: vec![(BRK, p.top)], chunks, ..HeapWalk::default() };
        p.apply(Body::HeapWalk(Arc::new(walk)));
        assert_eq!(p.model.heap().total().live_count, 3);
        assert_eq!(p.leaked(), [(WALKED, 0x68, 1)]);
        let r = p.reach(&[]);
        assert_eq!((r.unreachable, r.blocks), (vec![(lost, lost + 0x68)], 2));
    }

    /// The blocks that a walk found are all there are in the memory that it went
    /// through. What lies between them there is malloc's, and keeps nothing. In the
    /// part of the heap that it left out every word counts.
    #[test]
    fn a_scan_goes_by_the_blocks_of_a_walk() {
        let mut p = Program::new(false);
        let [kept, lost, freed, by_rest] = [100; 4].map(|size| p.chunk(size));
        let upto = p.top;
        let rest = p.chunk(100);
        p.write(DATA, kept);
        p.write(freed + 32, lost);
        p.write(rest + 32, by_rest);
        let chunk = |block, state| Chunk { addr: block - roots::CHUNK_HEADER, size: 0x70, state };
        let mut chunks: Vec<Chunk> = [kept, lost, freed, by_rest].map(|block| chunk(block, ChunkState::InUse)).into();
        chunks[2].state = ChunkState::Binned;
        let mut walk = HeapWalk { regions: vec![(BRK, upto)], chunks, ..HeapWalk::default() };
        walk.skipped.push("the rest of the main arena".into());
        let scan = |walk: &HeapWalk| {
            reach(&p.image(), Elsewhere::default(), &KnownHeap::walked(walk), |_| DataNames::default())
        };
        let r = scan(&walk);
        assert_eq!((r.unreachable, r.blocks), (vec![(lost, lost + 0x68)], 3));
        assert!(!r.keepers.all_known && r.keepers.glibcs);
        // With all of it walked, that memory is known to be free.
        walk.regions = vec![(BRK, BRK + 0x21000)];
        walk.skipped.clear();
        let r = scan(&walk);
        assert_eq!(r.unreachable.iter().map(|b| b.0).collect::<Vec<_>>(), [lost, by_rest]);
        assert!(r.keepers.all_known);
    }

    /// In the brk heap of a program linked statically, the storage of its main thread
    /// comes before the first chunk. Where malloc's memory begins, the walk knows.
    #[test]
    fn what_lies_before_mallocs_memory_counts() {
        let mut p = Program::new(false);
        p.top += 0x500;
        let from = p.top;
        let [kept, lost, freed] = [100; 3].map(|size| p.chunk(size));
        p.write(BRK + 0x40, kept);
        p.write(freed + 32, lost);
        let states = [(kept, ChunkState::InUse), (lost, ChunkState::InUse), (freed, ChunkState::Binned)];
        let chunk = |(block, state)| Chunk { addr: block - roots::CHUNK_HEADER, size: 0x70, state };
        let walk = HeapWalk { regions: vec![(from, p.top)], chunks: states.map(chunk).into(), ..HeapWalk::default() };
        let known = KnownHeap::walked(&walk);
        let r = reach(&p.image(), Elsewhere::default(), &known, |_| DataNames::default());
        assert_eq!((r.unreachable, r.blocks), (vec![(lost, lost + 0x68)], 2));
    }

    /// Without a walk, the first block tells it. The chunk before that is malloc's too
    /// if it is free.
    #[test]
    fn the_first_block_tells_where_mallocs_memory_begins() {
        let mut p = Program::new(true);
        p.top += 0x500;
        let before = p.chunk(100);
        let [kept, lost, freed] = [1, 2, 3].map(|stack| p.malloc(100, stack));
        p.free(freed);
        p.write(BRK + 0x40, kept);
        [kept - 16, kept - 8].iter().for_each(|&at| p.write(at, 0x70));
        [before, freed].iter().for_each(|&block| p.write(block + 32, lost));
        assert_eq!(p.leaked(), [(2, 100, 1)]);
        assert_eq!(p.reach(&[]).unreachable, [(lost, lost + 100)]);
    }

    /// A scan that the user asks for goes by the same words. Those in a mapping
    /// with a block count where no block is: it can be one with memory of the
    /// program's own. So do those of memory that was not copied.
    #[test]
    fn words_beside_a_block_count_in_its_mapping() {
        const MAPPED: u64 = 0x6000_0000;
        let mut p = Program::new(true);
        p.areas.push(Area { start: MAPPED, end: MAPPED + 0x3000, kind: AreaKind::Anonymous });
        // A page of the program's own, then a block malloc mapped on its own.
        let mapped = MAPPED + 0x1010;
        p.write(mapped - 8, 0x2000 | 2);
        p.apply(Body::Alloc { addr: mapped, size: 0x1f00, stack: 1 });
        let [by_own, by_block, not_copied, leaked] = [2, 3, 4, 5].map(|stack| p.malloc(24, stack));
        p.write(MAPPED + 8, mapped);
        p.write(MAPPED + 16, by_own);
        p.write(mapped + 0x100, by_block);
        let r = p.reach(&[(0x100, not_copied + 8)]);
        assert_eq!((r.unreachable, r.blocks, r.reachable), (vec![(leaked, leaked + 24)], 5, 4));
        // The scan at the exit copies all there is.
        assert_eq!(p.leaked(), [(4, 24, 1), (5, 24, 1)]);
    }

    /// What malloc keeps between the blocks, and what the program left in
    /// memory it freed, points at nothing for the program; nor does the part
    /// of a stack below what is in use.
    #[test]
    fn what_the_program_left_behind_hides_no_leak() {
        let mut p = Program::new(true);
        let (leaked, freed, last) = (p.malloc(100, 1), p.malloc(100, 2), p.malloc(24, 3));
        p.write(freed + 32, leaked);
        p.free(freed);
        p.write(STACK + 0x1ff8, leaked);
        // glibc's main arena points at the chunk after the last block, whose
        // first word is that block's to use.
        p.write(LIBC + 0x100, last + 16);
        assert_eq!(p.leaked(), [(1, 100, 1), (3, 24, 1)]);
        // A pointer of the program's to the same word keeps the block.
        p.write(DATA, last + 16);
        assert_eq!(p.leaked(), [(1, 100, 1)]);
    }

    /// A block whose size in malloc's records was written over ends at the
    /// next one at the latest, and what that one points at is not its own.
    #[test]
    fn a_size_written_over_ends_at_the_next_block() {
        let mut p = Program::new(true);
        let (kept, next, last) = (p.malloc(100, 1), p.malloc(100, 2), p.malloc(100, 3));
        p.write(DATA, kept);
        p.write(next, last);
        for size in [0x1000 | 2, !15 | 2] {
            p.write(kept - 8, size);
            assert_eq!(p.leaked(), [(2, 100, 1), (3, 100, 1)], "{size:#x}");
        }
    }

    /// Another allocator's records are not known, and each of its words outside
    /// the blocks counts, but for those in memory the program freed.
    #[test]
    fn memory_freed_with_another_allocator_points_at_nothing() {
        let mut p = Program::new(true);
        let blocks: Vec<u64> = (0..4).map(|i| 0x6000_0000 + 64 * i).collect();
        for (&addr, stack) in blocks.iter().zip(1..) {
            p.apply(Body::Alloc { addr, size: 64, stack });
        }
        p.write(blocks[0], blocks[1]);
        p.free(blocks[0]);
        p.write(0x6000_1000, blocks[2]);
        p.write(blocks[2], blocks[3]);
        assert_eq!(p.leaked(), [(2, 64, 1)]);
    }

    /// Where blocks are unknown, as after attaching without a heap walk,
    /// what lies between those known may be one of them: what it points at
    /// counts as reachable, and the result says that it is not complete.
    #[test]
    fn a_block_nobody_knows_keeps_what_it_points_at() {
        let mut p = Program::new(false);
        let unknown = p.chunk(100);
        let kept = p.malloc(100, 1);
        p.malloc(100, 2);
        p.write(unknown, kept);
        assert_eq!(p.leaked(), [(2, 100, 1)]);
        assert!(!p.leaks().complete);
    }

    /// What a forked process got with its parent's memory is counted apart
    /// from what it leaked itself.
    #[test]
    fn what_the_parent_leaked_is_not_the_childs() {
        let mut p = Program::new(true);
        p.malloc(100, 1);
        let kept = p.malloc(50, 2);
        p.write(DATA, kept);
        p.model = p.model.inherit(2, 1, p.ts);
        p.malloc(24, 1);
        let l = p.leaks();
        let held = |bytes, blocks| Held { bytes, blocks };
        assert_eq!((l.leaked, l.inherited, l.live), (held(24, 1), held(100, 1), held(174, 3)));
        assert_eq!(l.stacks, [(1, held(24, 1))]);
    }

    /// Memory the program took from the brk heap for itself, after glibc's
    /// chunks, is the program's: what it holds counts.
    #[test]
    fn memory_of_the_programs_own_in_the_brk_heap_is_not_mallocs() {
        let mut p = Program::new(true);
        let kept = p.malloc(100, 1);
        // The last chunk ends before the heap does.
        let end = p.top + 0x1000;
        p.write(p.top + 8, 0x1001);
        p.write(end + 64, kept);
        assert_eq!(p.leaked(), []);
    }

    /// The list of call stacks is bounded, those with the most bytes kept;
    /// the figures count every block.
    #[test]
    fn the_call_stacks_listed_are_bounded() {
        let mut p = Program::new(true);
        for i in 0..MOST_STACKS as u32 + 10 {
            p.apply(Body::Alloc { addr: 0x6000_0000 + 64 * u64::from(i), size: 1 + u64::from(i % 50), stack: 10 + i });
        }
        let l = p.leaks();
        assert_eq!((l.stacks.len(), l.leaked.blocks), (MOST_STACKS, MOST_STACKS as u64 + 10));
        assert_eq!(l.leaked, l.live);
        assert!(l.stacks.is_sorted_by_key(|(_, h)| std::cmp::Reverse(h.bytes)));
    }

    /// The copy stays with the event alone: the model keeps what the scan
    /// came to, and what is written of the event does not hold it.
    #[test]
    fn the_copy_is_not_kept() {
        let image = MemoryImage::with_room([(0x1000, 0x2000)]);
        let scan = ExitScan::copied(image, 5);
        assert_eq!((scan.copied_bytes, scan.stopped_ns), (0x1000, 5));
        let event = Event::new(1, Source::Agent, Body::ExitScan(Arc::new(scan)));
        let mut m = Model::default();
        m.apply(event.clone());
        let kept = m.exit_scan().expect("the model holds what the scan came to");
        assert!(kept.image().is_none() && kept.outcome == Outcome::Copied);
        let written = postcard::to_stdvec(&event).unwrap();
        assert!(written.len() < 64, "{} bytes", written.len());
        assert!(Judge::of(m.heap(), &postcard::from_bytes(&written).unwrap()).is_none());
    }
}
