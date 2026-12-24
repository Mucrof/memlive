//! What keeps the program's blocks alive, and how much each keeps.
//!
//! Memory mostly grows because the program still holds it: a table that nobody
//! empties. A leak scan then rightly says that nothing leaked. What helps is the
//! name of the table. The scan has come from the words outside the blocks to
//! all that they lead to, and so it can tell for each block where the way began:
//! at a variable, on a stack, in a register ([`Keeper`]).
//!
//! # Two figures
//!
//! A keeper that points anywhere into a structure keeps all that hangs on it,
//! and others can do so too. So there are two figures for each ([`Kept`]): all
//! that it leads to, and what only it leads to. The latter, what several lead
//! to and what nothing does add up to the live blocks.
//!
//! A function that works on a table has pointers into it on its stack and in
//! registers. Any of them can lead to most of the table, as an entry of a list
//! leads to all that follow. They are gone when the function returns, and the
//! table is as large as before. So they count only for blocks that nothing more
//! lasting leads to ([`Keeper::lasts`]). Otherwise, a table that threads use
//! would be nobody's alone, now and then, by chance.
//!
//! # The way
//!
//! The walk goes from the variables to the blocks they point at, then to those
//! that these point at, and so on, all at the same pace. So the first way that
//! it finds to a block is a shortest one ([`Keepers::chain`]). The other keepers
//! follow in turn, for the blocks that the walk has not come to by then
//! ([`Keeper::turn`]).

use std::cmp::Reverse;
use std::ops::RangeInclusive;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::heap::FastMap;
use crate::leaks::graph::{Classes, Graph, NONE};
use crate::leaks::{Blocks, Elsewhere, Held, KnownHeap, Outside, Piece};
use crate::symbols::{DataNames, Variable};

/// What keeps each block, and the way to it, is listed for up to so many blocks,
/// and the sets of keepers up to so many entries. Beyond that, only how much
/// each keeper keeps is known. A block takes 16 bytes here, and more than one
/// computer sends another at once would be refused.
const MOST_LISTED: usize = if cfg!(test) { 1 << 10 } else { 1 << 22 };

/// The variable in which glibc's malloc has the lists of its main arena, and the
/// bytes it can take: about 2200 in glibc's versions so far. The data of the
/// library is told apart without names (see `roots`), but a program that was
/// linked with it statically has that variable among its own.
const MAIN_ARENA: (&str, RangeInclusive<u64>) = ("main_arena", 2000..=2400);

/// Memory outside the blocks that points at some of them.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Keeper {
    /// A variable of the program or of a library, which takes `[start, end)`.
    Variable {
        name: Arc<str>,
        path: Arc<str>,
        start: u64,
        end: u64,
    },
    /// The data of a file, where no variable is known.
    Data {
        path: Arc<str>,
    },
    /// A thread's own variables, and what glibc keeps for it.
    Storage {
        tid: u32,
    },
    /// Memory that belongs to no file and no thread: the program's own mappings.
    Mapped,
    /// Memory of the allocator's that is in no block memlive knows of. It can be
    /// in one that it does not know, or be free.
    Unknown,
    /// The part of a thread's stack that is in use: of the main thread's where
    /// none is given, as it runs on another one.
    Stack {
        tid: Option<u32>,
    },
    Registers {
        tid: u32,
    },
    /// What glibc keeps of threads that have ended.
    Ended,
    /// Nobody looked for pointers to these blocks: they lie in memory that the
    /// program had mapped only just before.
    NotLookedFor,
}

impl Keeper {
    /// When the walk sets out from it: from those first that tell a user the most
    /// about a block.
    fn turn(&self) -> u8 {
        match self {
            Keeper::Variable { .. } => 0,
            Keeper::Data { .. } | Keeper::Storage { .. } | Keeper::Mapped => 1,
            Keeper::Unknown => 2,
            Keeper::Stack { .. } | Keeper::Ended => 3,
            Keeper::Registers { .. } => 4,
            Keeper::NotLookedFor => 5,
        }
    }

    /// How lasting its pointers are, the lowest the most. A block counts for the
    /// most lasting keepers that lead to it.
    fn lasts(&self) -> usize {
        match self.turn() {
            0..=2 => 0,
            turn => turn as usize - 2,
        }
    }
}

/// A keeper and what it keeps alive.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kept {
    pub keeper: Keeper,
    /// Where its first pointer to a block is: no address for one in a register.
    pub at: Option<u64>,
    /// All that it leads to: for a stack or a register, only what nothing more
    /// lasting does.
    pub all: Held,
    /// The part of it that no other keeper counts too.
    pub only: Held,
}

/// What keeps the program's blocks alive, as a leak scan found it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Keepers {
    /// Those that keep the most bytes first.
    pub kept: Vec<Kept>,
    /// What several lead to, and what nothing does.
    pub shared: Held,
    pub leaked: Held,
    /// Every live block.
    pub live: Held,
    /// Whether memlive knew every block. Otherwise [`Keeper::Unknown`] stands for
    /// what the others may lead to.
    pub all_known: bool,
    /// Whether the blocks are glibc's malloc's. The records of another allocator
    /// are not told from the program's own memory.
    pub glibcs: bool,
    /// Every block, in address order: none where they are not listed.
    blocks: Vec<KeptBlock>,
    /// The sets of keepers that the blocks count for, each a list of places in
    /// `kept`. The first is empty: that of the blocks that leaked.
    sets: Vec<Vec<u32>>,
    /// Pointers of keepers that a shortest way begins with: whose they are, by
    /// the place in `kept`, and where, if that is known.
    starts: Vec<(u32, Option<u64>)>,
}

/// A block and what leads to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct KeptBlock {
    start: u64,
    /// The set of its keepers: [`NONE`] where it is not listed.
    by: u32,
    /// What the shortest way comes from: another block, by its place, or one of
    /// `starts`, whose numbers follow those of the blocks. [`NONE`] for a block
    /// that leaked.
    from: u32,
}

/// The shortest way from a keeper to a block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chain {
    /// The keeper, by its place among [`Keepers::kept`].
    pub keeper: usize,
    /// Where its pointer is. That is not known in very large data, and there is no
    /// address for one in a register.
    pub at: Option<u64>,
    /// The blocks on the way, each of which points into the next. The last one is
    /// the block that was asked about.
    pub blocks: Vec<u64>,
}

impl Keepers {
    fn place(&self, block: u64) -> Option<usize> {
        self.blocks.binary_search_by_key(&block, |b| b.start).ok()
    }

    /// The shortest way to the block that starts at `block`: from a variable, if one
    /// leads to it. `None` for a block that leaked, or that the scan did not know.
    pub fn chain(&self, block: u64) -> Option<Chain> {
        let mut blocks = Vec::new();
        let mut at = self.place(block)?;
        // Another machine's memlive can have sent a way that leads nowhere.
        while blocks.len() < self.blocks.len() {
            let here = self.blocks.get(at)?;
            blocks.push(here.start);
            at = here.from as usize;
            if let Some(start) = at.checked_sub(self.blocks.len()) {
                let &(keeper, at) = self.starts.get(start)?;
                blocks.reverse();
                return Some(Chain { keeper: keeper as usize, at, blocks });
            }
        }
        None
    }

    /// What keeps the block that starts at `block`, by the places in
    /// [`Keepers::kept`]. `None` where that is not known.
    pub fn of(&self, block: u64) -> Option<&[u32]> {
        let by = self.blocks[self.place(block)?].by;
        self.sets.get(by as usize).map(|set| &set[..])
    }

    /// The blocks that nothing leads to, in address order, if they are listed.
    pub fn leaked_blocks(&self) -> Vec<u64> {
        self.blocks.iter().filter(|b| b.from == NONE).map(|b| b.start).collect()
    }

    /// The blocks that count for a keeper, in address order, as far as that is
    /// listed: of too many blocks, or of too many keepers for each, only the sums
    /// are known.
    pub fn kept_by(&self, keeper: usize) -> Vec<u64> {
        let by = |set: &Vec<u32>| set.binary_search(&(keeper as u32)).is_ok();
        let by: Vec<bool> = self.sets.iter().map(by).collect();
        self.blocks.iter().filter(|b| by.get(b.by as usize) == Some(&true)).map(|b| b.start).collect()
    }
}

/// What a scan that looks for keepers comes to.
#[derive(Default)]
pub(super) struct Found {
    /// Of each block, whether the program can reach it.
    pub reached: Vec<bool>,
    /// Bytes looked at outside the blocks, and in those reached.
    pub root_bytes: u64,
    pub block_bytes: u64,
    pub keepers: Keepers,
}

/// A pointer to a block from outside.
struct Start {
    /// Whose it is, by its number among the keepers.
    keeper: u32,
    /// Where it is, if it has an address and that was noted.
    at: Option<u64>,
    block: u32,
}

/// Finds what the program can reach of the blocks of `heap`, and what from. `names`
/// says what lies at addresses in the program's data, given in order.
pub(super) fn find(
    blocks: &Blocks,
    heap: &KnownHeap,
    elsewhere: Elsewhere,
    names: impl FnOnce(&[u64]) -> DataNames,
) -> Found {
    let Starts { starts, keepers, root_bytes } = Starts::of(blocks, heap, elsewhere, names);
    let walk = Walk::from(blocks, &starts, &keepers);
    let reached = walk.place.iter().map(|&place| place != NONE).collect();
    let block_bytes = walk.block_bytes;
    let mut found = walk.add_up(blocks, &starts, keepers);
    (found.all_known, found.glibcs) = (heap.complete, blocks.glibcs);
    Found { reached, root_bytes, block_bytes, keepers: found }
}

/// Where the walk through the blocks begins.
struct Starts {
    /// In the order of their keepers' turns.
    starts: Vec<Start>,
    /// Each with where its first pointer is.
    keepers: Vec<(Keeper, Option<u64>)>,
    /// Bytes looked at for pointers.
    root_bytes: u64,
}

impl Starts {
    fn of(blocks: &Blocks, heap: &KnownHeap, elsewhere: Elsewhere, names: impl FnOnce(&[u64]) -> DataNames) -> Starts {
        let outside = Outside::of(blocks, heap);
        // The words that point at blocks, by where they are.
        let Elsewhere { words, mut pieces, not_looked_for } = elsewhere;
        let hit = |at, word| blocks.at(word).map(|block| (at, block as u32));
        let mut words: Vec<(u64, u32)> = words.into_iter().filter_map(|(at, word)| hit(at, word)).collect();
        let root_bytes = outside.for_each_word(blocks, |at, word| words.extend(hit(at, word)));
        words.sort_unstable();
        pieces.sort_unstable_by_key(|p| p.first);
        let ends = pieces.iter().flat_map(|p| [p.first, p.last]);
        let at = words.iter().map(|w| w.0).chain(ends);
        let mut of_data: Vec<u64> = at.filter(|&at| outside.keeper(at).is_none()).collect();
        of_data.sort();
        let names = in_order(names(&of_data));
        drop(of_data);

        let mut whose = Whose::new(&outside, &names, blocks.glibcs, heap.known.is_none());
        let mut starts: Vec<Start> = Vec::new();
        // Of each block, the last keeper found to point at it: a table can do so all
        // over, and once is enough.
        let mut pointed = vec![NONE; blocks.ranges.len()];
        let mut start = |keeper, at, block: u32| {
            if std::mem::replace(&mut pointed[block as usize], keeper) != keeper {
                starts.push(Start { keeper, at, block });
            }
        };
        let mut variable = innermost(&names.variables);
        for &(at, block) in &words {
            if let Some(keeper) = whose.word(at, variable(at)) {
                start(keeper, Some(at), block);
            }
        }
        let mut variable = innermost(&names.variables);
        let mut keeper = |piece: &Piece| {
            // A variable that both ends lie in has all that is between them.
            let (first, last) = (variable(piece.first), variable(piece.last));
            whose.word(piece.first, first.filter(|_| first == last))
        };
        let pieces: Vec<(Option<u32>, &Piece)> = pieces.iter().map(|p| (keeper(p), p)).collect();
        for some in pieces.chunk_by(|a, b| a.0 == b.0).flat_map(|same| same.chunks(16)) {
            let Some(keeper) = some[0].0 else { continue };
            // Words in order take less time to look up, as those next to each other
            // mostly lie in blocks next to each other.
            let mut words: Vec<u64> = some.iter().flat_map(|(_, p)| p.words.iter().copied()).collect();
            words.sort();
            words.dedup();
            words.iter().filter_map(|&w| blocks.at(w)).for_each(|block| start(keeper, None, block as u32));
        }
        // The system lists the threads in any order.
        let mut threads: Vec<_> = blocks.image.threads.iter().collect();
        threads.sort_unstable_by_key(|t| t.tid);
        for t in threads {
            for block in t.registers.iter().filter_map(|&word| blocks.at(word)) {
                let keeper = whose.number(Keeper::Registers { tid: t.tid }, None);
                starts.push(Start { keeper, at: None, block: block as u32 });
            }
        }
        for block in not_looked_for.iter().filter_map(|&at| blocks.at(at)) {
            starts.push(Start { keeper: whose.number(Keeper::NotLookedFor, None), at: None, block: block as u32 });
        }
        let keepers = whose.keepers;
        starts.sort_by_key(|s| (keepers[s.keeper as usize].0.turn(), s.at.is_none(), s.at));
        Starts { starts, keepers, root_bytes }
    }
}

/// `names`, with the files by where their data is, and the variables by where they
/// begin: one that lies in another comes after it, and of several names of one the
/// plainest comes last, `environ`, not `__environ`.
fn in_order(mut names: DataNames) -> DataNames {
    names.files.sort_unstable_by_key(|f| f.0);
    let plain = |v: &Variable| (v.name.len() - v.name.trim_start_matches('_').len(), v.name.len());
    names.variables.sort_by(|a, b| {
        let names = || plain(b).cmp(&plain(a)).then_with(|| b.name.cmp(&a.name));
        a.start.cmp(&b.start).then(b.end.cmp(&a.end)).then_with(names)
    });
    names
}

/// Tells which of `variables`, which are [`in_order`], an address lies in: of
/// several the last. The addresses have to be asked for in order too.
fn innermost(variables: &[Variable]) -> impl FnMut(u64) -> Option<u32> {
    // Those that have begun, of which the last is the innermost.
    let (mut open, mut next) = (Vec::new(), 0);
    move |at| {
        while variables.get(next).is_some_and(|v| v.start <= at) {
            open.push(next as u32);
            next += 1;
        }
        while open.last().is_some_and(|&i| variables[i as usize].end <= at) {
            open.pop();
        }
        open.last().copied()
    }
}

/// Tells whose memory a word outside the blocks lies in, and numbers the keepers
/// as they come.
struct Whose<'a> {
    outside: &'a Outside,
    names: &'a DataNames,
    /// Whether the blocks are glibc's malloc's.
    glibcs: bool,
    /// Whether memory of no file and no thread is the program's own. It may be
    /// the allocator's where that is not glibc's and not all of its blocks are
    /// known.
    mapped: bool,
    /// Each with where its first pointer is.
    keepers: Vec<(Keeper, Option<u64>)>,
    numbers: FastMap<Keeper, u32>,
    /// The number of the variable that a word was found in last: the words of a
    /// table follow each other.
    last: Option<(u32, u32)>,
}

impl<'a> Whose<'a> {
    /// With `names`, which are [`in_order`]. `traced` says that the blocks of any
    /// allocator are all known.
    fn new(outside: &'a Outside, names: &'a DataNames, glibcs: bool, traced: bool) -> Whose<'a> {
        let (keepers, numbers) = (Vec::new(), FastMap::default());
        Whose { outside, names, glibcs, mapped: glibcs || traced, keepers, numbers, last: None }
    }

    /// The number of `keeper`, which has a pointer at `at`.
    fn number(&mut self, keeper: Keeper, at: Option<u64>) -> u32 {
        *self.numbers.entry(keeper).or_insert_with_key(|keeper| {
            self.keepers.push((keeper.clone(), at));
            self.keepers.len() as u32 - 1
        })
    }

    /// The number of what holds the word at `at`, which lies in `variable` if that is
    /// known. A word of malloc's own records keeps nothing.
    fn word(&mut self, at: u64, variable: Option<u32>) -> Option<u32> {
        if let Some(keeper) = self.outside.keeper(at) {
            return Some(self.number(keeper, Some(at)));
        }
        if let Some(variable) = variable {
            if let Some((_, number)) = self.last.filter(|last| last.0 == variable) {
                return Some(number);
            }
            let Variable { name, start, end, path } = self.names.variables[variable as usize].clone();
            if self.glibcs && &*name == MAIN_ARENA.0 && MAIN_ARENA.1.contains(&(end - start)) {
                return None;
            }
            let number = self.number(Keeper::Variable { name, path, start, end }, Some(at));
            self.last = Some((variable, number));
            return Some(number);
        }
        // A file's data can be known from the file and from the mapping.
        let before = self.names.files.partition_point(|f| f.0 <= at);
        let file = self.names.files[..before].iter().rev().take(4).find(|f| at < f.1);
        let keeper = match file {
            Some((.., path)) => Keeper::Data { path: path.clone() },
            None if self.mapped => Keeper::Mapped,
            None => Keeper::Unknown,
        };
        Some(self.number(keeper, Some(at)))
    }
}

/// A walk from the keepers through all blocks that they lead to.
struct Walk {
    /// Of each block, its place in `came`: [`NONE`] if the walk did not come to it.
    place: Vec<u32>,
    /// The blocks as the walk came to them.
    came: Vec<u32>,
    /// What it came to each from: another block, or a pointer from outside, whose
    /// numbers follow those of the blocks.
    from: Vec<u32>,
    /// How lasting the keepers were that it came from, and the number of blocks in
    /// `came` by the time it was through with them.
    until: Vec<(usize, usize)>,
    /// Which block points at which, by their places in `came`.
    pointers: Graph,
    block_bytes: u64,
}

impl Walk {
    /// Goes along the pointers from `starts`, which are in the order of their
    /// keepers' turns.
    fn from(blocks: &Blocks, starts: &[Start], keepers: &[(Keeper, Option<u64>)]) -> Walk {
        let n = blocks.ranges.len();
        let (came, from, until) = (Vec::new(), Vec::new(), Vec::new());
        let mut out = Walk { place: vec![NONE; n], came, from, until, pointers: Graph::new(), block_bytes: 0 };
        // Of each block, the last one found to point at it: a table can do so all
        // over, and once is enough.
        let mut pointed = vec![NONE; n];
        let (mut number, mut next) = (n as u32, 0);
        let keeper = |start: &Start| &keepers[start.keeper as usize].0;
        for starts in starts.chunk_by(|a, b| keeper(a).turn() == keeper(b).turn()) {
            for start in starts {
                out.come(start.block, number);
                number += 1;
            }
            while let Some(&block) = out.came.get(next) {
                out.follow(blocks, block, &mut pointed);
                next += 1;
            }
            out.until.push((keeper(&starts[0]).lasts(), next));
        }
        out
    }

    /// Comes to `block`, from what has the number `from`. Returns its place.
    #[inline]
    fn come(&mut self, block: u32, from: u32) -> u32 {
        let place = &mut self.place[block as usize];
        if *place == NONE {
            *place = self.came.len() as u32;
            self.came.push(block);
            self.from.push(from);
        }
        *place
    }

    /// Goes on from `block` to those that it points at.
    fn follow(&mut self, blocks: &Blocks, block: u32, pointed: &mut [u32]) {
        let (start, end) = (blocks.ranges[block as usize].0, blocks.end(block as usize));
        self.block_bytes += end - start;
        // That it points at itself says nothing.
        pointed[block as usize] = block;
        blocks.image.for_each_word(start, end, |_, word| {
            if let Some(to) = blocks.at(word)
                && std::mem::replace(&mut pointed[to], block) != block
            {
                let place = self.come(to as u32, block);
                self.pointers.add_edge(place);
            }
        });
        self.pointers.add_node();
    }

    /// Adds up what each of `keepers` keeps, which `starts` are the pointers of.
    /// Each comes with where its first pointer is.
    fn add_up(self, blocks: &Blocks, starts: &[Start], keepers: Vec<(Keeper, Option<u64>)>) -> Keepers {
        let first: Vec<(u32, u32)> = starts.iter().map(|s| (s.keeper, self.place[s.block as usize])).collect();
        let classes = Classes::of(&self.pointers, &first, keepers.len());
        // What the blocks of each class hold, and how lasting the keepers are that
        // they count for: the walk came to them from no less lasting ones first.
        let mut held = vec![(Held::default(), 0); classes.count];
        let mut came = self.came.iter().zip(&classes.of);
        let mut before = 0;
        for &(lasts, until) in &self.until {
            for (&block, &class) in came.by_ref().take(until - before) {
                let held = &mut held[class as usize];
                held.0.add(blocks.size(block as usize));
                held.1 = lasts;
            }
            before = until;
        }
        let (mut out, none) = (Keepers::default(), Held::default());
        out.kept = keepers.into_iter().map(|(keeper, at)| Kept { keeper, at, all: none, only: none }).collect();
        let mut sets = Sets::new(classes.count);
        // How many keepers each class has, and one of them.
        let mut found = vec![(0, 0); classes.count];
        for (first, some) in (0..).step_by(64).zip(out.kept.chunks_mut(64)) {
            let mut as_lasting = [0; 4];
            some.iter().enumerate().for_each(|(i, k)| as_lasting[k.keeper.lasts()] |= 1 << i);
            let bits = classes.sources(first);
            for (class, &(held, lasts)) in held.iter().enumerate().filter(|c| c.1.0.blocks > 0) {
                let bits = bits[class] & as_lasting[lasts];
                sets.add(class, first as u32, bits);
                for i in numbers(0, bits) {
                    some[i as usize].all += held;
                    found[class] = (found[class].0 + 1, first + i as usize);
                }
            }
        }
        for (&(held, _), &(count, keeper)) in held.iter().zip(&found) {
            match count {
                1 => out.kept[keeper].only += held,
                _ => out.shared += held,
            }
        }
        let number = out.sort();
        let listed = blocks.ranges.len() <= MOST_LISTED;
        if listed {
            out.sets = sets.listed(&number);
            out.blocks.reserve_exact(blocks.ranges.len());
        }
        for (i, &(start, _)) in blocks.ranges.iter().enumerate() {
            let size = blocks.size(i);
            out.live.add(size);
            let (by, from) = match self.place[i] {
                NONE => {
                    out.leaked.add(size);
                    (0, NONE)
                }
                place => (sets.of[classes.of[place as usize] as usize], self.from[place as usize]),
            };
            if listed {
                out.blocks.push(KeptBlock { start, by, from });
            }
        }
        // Of the pointers from outside, only those that a way begins with.
        for block in &mut out.blocks {
            let start = (block.from as usize).checked_sub(blocks.ranges.len()).and_then(|i| starts.get(i));
            if let Some(start) = start {
                block.from = (blocks.ranges.len() + out.starts.len()) as u32;
                out.starts.push((number[start.keeper as usize], start.at));
            }
        }
        out
    }
}

impl Keepers {
    /// Puts those that keep the most first, and leaves out those that nothing
    /// counts for. Returns the new place of each, [`NONE`] for one left out.
    fn sort(&mut self) -> Vec<u32> {
        let mut order: Vec<usize> = (0..self.kept.len()).filter(|&i| self.kept[i].all.blocks > 0).collect();
        order.sort_by_key(|&i| {
            let Kept { keeper, at, all, only } = &self.kept[i];
            (Reverse((all.bytes, only.bytes, all.blocks)), keeper.turn(), *at)
        });
        let mut place = vec![NONE; self.kept.len()];
        order.iter().zip(0..).for_each(|(&old, new)| place[old] = new);
        self.kept = order.into_iter().map(|i| self.kept[i].clone()).collect();
        place
    }
}

/// The keepers of the blocks of each class, as sets: many classes have the same.
struct Sets {
    /// Of each class, its set: [`NONE`] where that is not listed.
    of: Vec<u32>,
    /// What each set consists of: another one, and keepers numbered from the
    /// second number on, by the bits of the third. The first set is empty.
    made_of: Vec<(u32, u32, u64)>,
    place: FastMap<(u32, u32, u64), u32>,
}

impl Sets {
    fn new(classes: usize) -> Sets {
        Sets { of: vec![0; classes], made_of: vec![(0, 0, 0)], place: FastMap::default() }
    }

    /// Adds the keepers from number `first` on whose `bits` are set to those of
    /// `class`.
    fn add(&mut self, class: usize, first: u32, bits: u64) {
        let set = (self.of[class], first, bits);
        if bits == 0 || set.0 == NONE {
            return;
        }
        let new = self.made_of.len();
        self.of[class] = match self.place.get(&set) {
            Some(&place) => place,
            None if new >= MOST_LISTED => NONE,
            None => {
                self.made_of.push(set);
                self.place.insert(set, new as u32);
                new as u32
            }
        };
    }

    /// Lists the sets that the classes have now, with the keepers in them by their
    /// new `number`. `of` tells the places in that list from then on.
    fn listed(&mut self, number: &[u32]) -> Vec<Vec<u32>> {
        let (mut out, mut entries) = (vec![Vec::new()], 0);
        let mut place = vec![None; self.made_of.len()];
        place[0] = Some(0);
        for of in self.of.iter_mut().filter(|of| **of != NONE) {
            let mut set = *of as usize;
            *of = *place[set].get_or_insert_with(|| {
                let mut keepers = Vec::new();
                while set != 0 {
                    let (rest, first, bits) = self.made_of[set];
                    keepers.extend(numbers(first, bits).map(|keeper| number[keeper as usize]));
                    set = rest as usize;
                }
                entries += keepers.len();
                if entries > MOST_LISTED {
                    return NONE;
                }
                keepers.sort_unstable();
                out.push(keepers);
                out.len() as u32 - 1
            });
        }
        out
    }
}

/// The numbers from `first` on whose bits are set.
fn numbers(first: u32, mut bits: u64) -> impl Iterator<Item = u32> {
    std::iter::from_fn(move || {
        let next = bits.trailing_zeros();
        bits &= bits.wrapping_sub(1);
        (next < 64).then_some(first + next)
    })
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, VecDeque};

    use proptest::prelude::*;

    use super::*;
    use crate::Body;
    use crate::leaks::image::{Area, AreaKind};
    use crate::leaks::roots::{CHUNK_HEADER, chunk_for};
    use crate::leaks::tests::{DATA, LIBC, Program, STACK};
    use crate::pointers::Reachability;
    use crate::walk::{Chunk, ChunkState, HeapWalk};

    const APP: &str = "/usr/bin/app";

    /// The variables of the program, each at its place in the data, of so many
    /// bytes.
    fn names(variables: &[(&str, u64, u64)]) -> DataNames {
        let variable = |&(name, at, size): &(&str, u64, u64)| Variable {
            name: name.into(),
            start: DATA + at,
            end: DATA + at + size,
            path: APP.into(),
        };
        DataNames {
            variables: variables.iter().map(variable).collect(),
            files: vec![(DATA, DATA + 0x1000, APP.into())],
        }
    }

    fn held(bytes: u64, blocks: u64) -> Held {
        Held { bytes, blocks }
    }

    /// The name of a keeper as the tests have it.
    fn name(keeper: &Keeper) -> String {
        match keeper {
            Keeper::Variable { name, .. } => name.to_string(),
            other => format!("{other:?}"),
        }
    }

    /// Each keeper with all that it keeps and with what only it keeps.
    fn figures(r: &Reachability) -> Vec<(String, Held, Held)> {
        r.keepers.kept.iter().map(|k| (name(&k.keeper), k.all, k.only)).collect()
    }

    /// What only one keeps, what several share and what nothing keeps are all
    /// there is.
    fn adds_up(r: &Reachability) -> bool {
        let mut sum = r.keepers.shared;
        r.keepers.kept.iter().for_each(|k| sum += k.only);
        sum += r.keepers.leaked;
        sum == r.keepers.live
    }

    /// A cache, a structure that two variables lead to, blocks that only a stack,
    /// a register and thread-local storage point at, a ring, and a lost block:
    /// each counts where it belongs, and once.
    #[test]
    fn each_block_counts_with_what_keeps_it() {
        let mut p = Program::new(true);
        // A table of the cache, two nodes, the second only led to by the first.
        let (table, first, second) = (p.malloc(64, 1), p.malloc(100, 1), p.malloc(100, 1));
        p.write(DATA + 0x10, table);
        p.write(table + 8, first);
        p.write(first, second);
        let (both, below) = (p.malloc(200, 2), p.malloc(24, 2));
        p.write(DATA + 0x40, both);
        p.write(DATA + 0x50, both + 100);
        p.write(both + 16, below);
        let (stacked, registered) = (p.malloc(1000, 3), p.malloc(2000, 4));
        p.write(STACK + 0x2010, stacked);
        p.threads[0].registers = vec![0, registered + 5];
        // A ring that a variable leads to, and one that nothing does.
        let ring: Vec<u64> = (0..4).map(|_| p.malloc(40, 5)).collect();
        for (from, to) in [(0, 1), (1, 0), (2, 3), (3, 2)] {
            p.write(ring[from], ring[to]);
        }
        p.write(DATA + 0x60, ring[1]);
        p.malloc(300, 6);
        let names = names(&[("cache", 0x8, 0x20), ("a", 0x40, 8), ("b", 0x50, 8), ("ring", 0x60, 8)]);
        let r = p.reach_with(Elsewhere::default(), names);
        let kept = |name: &str, all, only| (name.to_string(), all, only);
        let expected = [
            kept("Registers { tid: 1 }", held(2000, 1), held(2000, 1)),
            kept("Stack { tid: Some(1) }", held(1000, 1), held(1000, 1)),
            kept("cache", held(264, 3), held(264, 3)),
            kept("a", held(224, 2), held(0, 0)),
            kept("b", held(224, 2), held(0, 0)),
            kept("ring", held(80, 2), held(80, 2)),
        ];
        assert_eq!(figures(&r), expected);
        let k = &r.keepers;
        assert_eq!((k.shared, k.leaked, k.live), (held(224, 2), held(380, 3), held(3948, 12)));
        assert!(adds_up(&r) && k.all_known && k.glibcs);
        assert_eq!((r.reachable, r.unreachable.len()), (9, 3));
        // A variable is found where it begins, whatever part of it points there.
        let start = |i: usize| match &k.kept[i].keeper {
            Keeper::Variable { start, end, path, .. } => (*start, *end, &**path),
            other => panic!("{other:?}"),
        };
        assert_eq!((start(2), k.kept[2].at), ((DATA + 0x8, DATA + 0x28, APP), Some(DATA + 0x10)));
        // The way to a block, and which blocks a keeper leads to.
        let way = |block| k.chain(block).map(|c| (name(&k.kept[c.keeper].keeper), c.at, c.blocks));
        assert_eq!(way(second), Some(("cache".into(), Some(DATA + 0x10), vec![table, first, second])));
        assert_eq!(way(below), Some(("a".into(), Some(DATA + 0x40), vec![both, below])));
        assert_eq!(way(registered), Some((expected[0].0.clone(), None, vec![registered])));
        assert_eq!((way(ring[2]), way(ring[2] + 1)), (None, None));
        assert_eq!((k.kept_by(2), k.kept_by(4)), (vec![table, first, second], vec![both, below]));
        assert_eq!((k.of(below), k.of(ring[3])), (Some(&[3, 4][..]), Some(&[][..])));
    }

    /// What a function works on has pointers on its stack and in registers for as
    /// long as that takes. They count for nothing that a variable leads to, and a
    /// register for nothing that a stack does. The way begins at the variable.
    #[test]
    fn a_pointer_on_a_stack_takes_nothing_from_a_variable() {
        let mut p = Program::new(true);
        let nodes: Vec<u64> = (0..5).map(|_| p.malloc(32, 1)).collect();
        nodes.windows(2).for_each(|w| p.write(w[0], w[1]));
        p.write(DATA, nodes[0]);
        let (buffer, inside) = (p.malloc(100, 1), p.malloc(50, 1));
        p.write(buffer, inside);
        p.write(STACK + 0x2000, nodes[2]);
        p.write(STACK + 0x2008, buffer);
        p.threads[0].registers = vec![nodes[4], inside];
        let r = p.reach_with(Elsewhere::default(), names(&[("list", 0, 8)]));
        let expected = [
            ("list".to_string(), held(160, 5), held(160, 5)),
            ("Stack { tid: Some(1) }".into(), held(150, 2), held(150, 2)),
        ];
        assert_eq!(figures(&r), expected);
        assert!(adds_up(&r));
        let way = |block| r.keepers.chain(block).map(|c| (c.keeper, c.blocks));
        assert_eq!((way(nodes[4]), way(inside)), (Some((0, nodes)), Some((1, vec![buffer, inside]))));
    }

    /// Of variables that lie in each other the inner one counts, of several names
    /// of one the plainest. Where no name is known, it is the data of the file; and
    /// other memory of the program's is none of a file's.
    #[test]
    fn a_pointer_is_named_after_what_it_lies_in() {
        const MAPPED: u64 = 0x6000_0000;
        let mut p = Program::new(true);
        p.areas.push(Area { start: MAPPED, end: MAPPED + 0x1000, kind: AreaKind::Anonymous });
        let places = [DATA, DATA + 8, DATA + 0x10, DATA + 0x18, DATA + 0x20, DATA + 0x40, LIBC + 8, MAPPED + 8];
        for at in places {
            let block = p.malloc(24, 1);
            p.write(at, block);
        }
        let mut names = names(&[
            ("outer", 0, 0x20),
            ("__inner", 8, 8),
            ("inner", 8, 8),
            ("_inner", 8, 8),
            ("last", 0x18, 8),
            ("next", 0x20, 8),
        ]);
        names.files.push((LIBC, LIBC + 0x2000, "/usr/lib/libc.so.6".into()));
        let r = p.reach_with(Elsewhere::default(), names);
        let mut named: Vec<(String, u64)> = figures(&r).into_iter().map(|(name, all, _)| (name, all.blocks)).collect();
        named.sort_unstable();
        let expected = [
            (r#"Data { path: "/usr/bin/app" }"#, 1),
            (r#"Data { path: "/usr/lib/libc.so.6" }"#, 1),
            ("Mapped", 1),
            ("inner", 1),
            ("last", 1),
            ("next", 1),
            ("outer", 2),
        ];
        assert_eq!(named, expected.map(|(name, blocks)| (name.to_string(), blocks)));
    }

    /// Where data is too large to note the place of each word, a piece of it that
    /// lies in one variable is that one's. Of others, only the file is told.
    #[test]
    fn a_piece_of_large_data_is_named_if_one_variable_has_it() {
        let mut p = Program::new(true);
        let [one, two, three] = [24, 40, 56].map(|size| p.malloc(size, 1));
        let piece = |first, last, words: &[u64]| Piece { first: DATA + first, last: DATA + last, words: words.into() };
        let elsewhere = Elsewhere {
            words: vec![(DATA + 0x100, one)],
            pieces: vec![piece(0x800, 0x900, &[one, three]), piece(0x108, 0x7f8, &[one, two])],
            ..Elsewhere::default()
        };
        let r = p.reach_with(elsewhere, names(&[("table", 0x100, 0x700), ("next", 0x800, 8), ("last", 0x900, 8)]));
        let data = r#"Data { path: "/usr/bin/app" }"#.to_string();
        let expected = [(data, held(80, 2), held(56, 1)), ("table".into(), held(64, 2), held(40, 1))];
        assert_eq!(figures(&r), expected);
        assert!(adds_up(&r));
        // Where the pointer is, is told only if it was noted.
        let way = |block| r.keepers.chain(block).map(|c| (c.keeper, c.at));
        assert_eq!([one, two, three].map(way), [Some((1, Some(DATA + 0x100))), Some((1, None)), Some((0, None))]);
        assert_eq!(r.keepers.kept.iter().map(|k| k.at).collect::<Vec<_>>(), [0x800, 0x100].map(|at| Some(DATA + at)));
    }

    /// Where not every block is known, what lies between those that are may be
    /// others, or be free. Nobody can say what keeps what it points at.
    #[test]
    fn blocks_that_nobody_knows_are_said_to_be_unknown() {
        let mut p = Program::new(false);
        let unknown = p.chunk(100);
        let kept = p.malloc(100, 1);
        p.write(DATA, unknown);
        p.write(unknown, kept);
        let elsewhere = Elsewhere { not_looked_for: vec![kept], ..Elsewhere::default() };
        let r = p.reach_with(elsewhere, names(&[("table", 0, 8)]));
        assert_eq!(figures(&r), [("Unknown".to_string(), held(100, 1), held(100, 1))]);
        assert!(!r.keepers.all_known && adds_up(&r));
        // A walk of the heap finds them all.
        let in_use = |block| Chunk { addr: block - CHUNK_HEADER, size: chunk_for(100), state: ChunkState::InUse };
        let chunks = vec![in_use(unknown), in_use(kept)];
        let regions = vec![(chunks[0].addr, chunks[1].addr + chunks[1].size)];
        p.apply(Body::HeapWalk(Arc::new(HeapWalk { regions, chunks, ..HeapWalk::default() })));
        let r = p.reach_with(Elsewhere::default(), names(&[("table", 0, 8)]));
        let all = held(chunk_for(100) - 8 + 100, 2);
        assert_eq!(figures(&r), [("table".to_string(), all, all)]);
        assert!(r.keepers.all_known);
        // With another allocator, that can be any memory outside the files.
        let mut p = Program::new(false);
        let kept = 0x6000_0000;
        p.apply(Body::Alloc { addr: kept, size: 64, stack: 1 });
        p.write(kept + 0x100, kept);
        let r = p.reach_with(Elsewhere::default(), DataNames::default());
        assert_eq!(figures(&r), [("Unknown".to_string(), held(64, 1), held(64, 1))]);
        assert!(!r.keepers.glibcs);
    }

    /// A block that memlive was told to leave out can be the one that points to
    /// another. That one did not leak.
    #[test]
    fn what_a_block_that_was_left_out_points_to_did_not_leak() {
        let mut p = Program::new(true);
        let small = p.chunk(48);
        let large = p.malloc(20_000, 1);
        p.write(DATA, small);
        p.write(small, large);
        let table = || names(&[("table", 0, 8)]);
        assert_eq!(p.reach_with(Elsewhere::default(), table()).keepers.leaked, held(20_000, 1), "nothing says so");
        p.apply(Body::SmallBlocksLeftOut { min_size: 4096 });
        let r = p.reach_with(Elsewhere::default(), table());
        assert_eq!(figures(&r), [("Unknown".to_string(), held(20_000, 1), held(20_000, 1))]);
        assert!(r.keepers.leaked.blocks == 0 && !r.keepers.all_known && adds_up(&r));
    }

    /// A program that was linked with glibc statically has malloc's records in its
    /// own data. Their pointers to free chunks lie in the blocks before those. A
    /// variable of the program's own can have the same name.
    #[test]
    fn mallocs_records_in_the_programs_data_keep_nothing() {
        let mut p = Program::new(true);
        let (first, second) = (p.malloc(24, 1), p.malloc(24, 1));
        p.write(DATA, second);
        p.write(DATA + 0x100, second - CHUNK_HEADER);
        let r = p.reach_with(Elsewhere::default(), names(&[("list", 0, 8), ("main_arena", 0x80, 2200)]));
        let one = held(24, 1);
        assert_eq!(figures(&r), [("list".to_string(), one, one)]);
        assert_eq!(r.keepers.leaked_blocks(), [first]);
        let r = p.reach_with(Elsewhere::default(), names(&[("list", 0, 8), ("main_arena", 0x80, 256)]));
        assert_eq!(figures(&r), [("list".to_string(), one, one), ("main_arena".to_string(), one, one)]);
    }

    /// Of too many blocks, only the sums are known.
    #[test]
    fn not_every_block_of_a_huge_heap_is_listed() {
        let mut p = Program::new(true);
        let first = p.malloc(24, 1);
        p.write(DATA, first);
        for _ in 1..MOST_LISTED {
            p.malloc(24, 1);
        }
        let table = || names(&[("table", 0, 8)]);
        let k = p.reach_with(Elsewhere::default(), table()).keepers;
        assert_eq!((k.kept_by(0), k.leaked_blocks().len()), (vec![first], MOST_LISTED - 1));
        assert!(k.chain(first).is_some());
        p.malloc(24, 1);
        let more = p.reach_with(Elsewhere::default(), table()).keepers;
        assert_eq!((&more.kept, more.leaked.blocks), (&k.kept, MOST_LISTED as u64));
        assert!(more.chain(first).is_none() && more.kept_by(0).is_empty() && more.leaked_blocks().is_empty());
    }

    proptest! {
        /// The figures, the blocks of each keeper and the length of the ways are
        /// those that a walk from each keeper finds, in any program.
        #[test]
        fn the_figures_are_those_of_a_walk_from_each_keeper(
            blocks in prop::collection::vec(prop::collection::vec(any::<prop::sample::Index>(), 0..3), 1..30),
            words in prop::collection::vec((0..90u64, any::<prop::sample::Index>()), 0..30),
            on_stack in prop::collection::vec(any::<prop::sample::Index>(), 0..3),
        ) {
            let mut p = Program::new(true);
            let at: Vec<u64> = (0..blocks.len()).map(|i| p.malloc(24 + 8 * i as u64, 1)).collect();
            for (i, to) in blocks.iter().enumerate() {
                to.iter().enumerate().for_each(|(k, to)| p.write(at[i] + 8 * k as u64, at[to.index(at.len())]));
            }
            // A variable for each word of the data, the stack as one more keeper.
            let of_word: BTreeMap<u64, usize> = words.iter().map(|(w, to)| (*w, to.index(at.len()))).collect();
            let mut keepers: BTreeMap<String, Vec<usize>> = BTreeMap::new();
            for (word, to) in &of_word {
                p.write(DATA + 8 * word, at[*to]);
                keepers.insert(format!("v{word}"), vec![*to]);
            }
            let stack: Vec<usize> = on_stack.iter().map(|to| to.index(at.len())).collect();
            stack.iter().enumerate().for_each(|(i, to)| p.write(STACK + 0x2000 + 8 * i as u64, at[*to]));
            if !stack.is_empty() {
                keepers.insert("Stack { tid: Some(1) }".into(), stack);
            }
            let variables: Vec<(String, u64)> = (0..90).map(|w| (format!("v{w}"), 8 * w)).collect();
            let variables: Vec<(&str, u64, u64)> = variables.iter().map(|(n, at)| (&**n, *at, 8)).collect();
            let r = p.reach_with(Elsewhere::default(), names(&variables));
            prop_assert!(adds_up(&r));

            // How many steps it is to each block, from each keeper.
            let steps = |from: &[usize]| {
                let mut steps = vec![None; at.len()];
                let mut todo: VecDeque<(usize, usize)> = from.iter().map(|&i| (i, 1)).collect();
                while let Some((i, n)) = todo.pop_front() {
                    if steps[i].is_none() {
                        steps[i] = Some(n);
                        todo.extend(blocks[i].iter().map(|to| (to.index(at.len()), n + 1)));
                    }
                }
                steps
            };
            let walks: BTreeMap<&String, Vec<Option<usize>>> =
                keepers.iter().map(|(name, from)| (name, steps(from))).collect();
            let size = |i: usize| 24 + 8 * i as u64;
            let sum = |of: &dyn Fn(usize) -> bool| {
                let mut sum = Held::default();
                (0..at.len()).filter(|&i| of(i)).for_each(|i| sum.add(size(i)));
                sum
            };
            let variables = |i: usize| walks.iter().filter(|w| w.0.starts_with('v') && w.1[i].is_some()).count();
            let mut left = walks.len();
            for (k, (name, all, only)) in figures(&r).into_iter().enumerate() {
                let steps = &walks[&name];
                // What the stack leads to counts where no variable does.
                let is_variable = name.starts_with('v');
                let mine = |i: usize| steps[i].is_some() && (is_variable || variables(i) == 0);
                prop_assert_eq!(all, sum(&mine), "{}", &name);
                prop_assert_eq!(only, sum(&|i| mine(i) && variables(i) < 2), "{}", &name);
                let blocks: Vec<u64> = (0..at.len()).filter(|&i| mine(i)).map(|i| at[i]).collect();
                prop_assert!(!blocks.is_empty());
                prop_assert_eq!(r.keepers.kept_by(k), blocks);
                left -= 1;
            }
            // Only the stack can have nothing left.
            prop_assert!(left == 0 || left == 1 && r.keepers.kept.iter().all(|k| k.keeper.lasts() == 0));
            for (i, &block) in at.iter().enumerate() {
                let of = |stack: bool| {
                    walks.iter().filter(|w| w.0.starts_with('v') != stack).filter_map(|w| w.1[i]).min()
                };
                let shortest = of(false).or(of(true));
                prop_assert_eq!(r.keepers.chain(block).map(|c| c.blocks.len()), shortest);
            }
        }
    }
}
