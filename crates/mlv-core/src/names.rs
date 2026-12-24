//! What the memory at an address is called: the functions and variables of a file,
//! by where they are. `g` goes from a name to its address (see [`crate::symbols`]),
//! and this is the way back, for the memory under the cursor.
//!
//! # A file is read once
//!
//! [`FileNames`] has all the names of a file. A cursor in one of its cells is in
//! the next one soon, and nothing has to be asked for on the way.
//!
//! # Where the program has it
//!
//! A file counts addresses from a start of its own, and a program can have loaded
//! it more than once. [`FileNames::loaded_at`] finds the copy that an address is
//! in. It counts only if the program has the parts of the file mapped there as the
//! file's headers say.
//!
//! Variables that start as zeros (`.bss`) are in memory of no file, right after the
//! part that the file has. That can be one mapping with memory that the program got
//! for something else, and only the headers tell where it ends.
//!
//! # What has no name
//!
//! Nothing takes the name of what comes before it: what lies between two variables
//! has none, nor do the texts in a program, nor a symbol whose size the file does not
//! say. The variables that each thread has for itself (`thread_local`) have an address
//! of their own for each, which the file does not say either.

use std::cmp::Reverse;

use crate::model::Model;
use crate::pages::PAGE_SIZE;
use crate::symbols::SymbolKind;
use crate::vma::Vma;

/// How many mappings the variables of a file that start as zeros are looked for
/// behind it at most. They are one, unless the program protects parts of it.
const MOST_PIECES: usize = 64;

/// How many symbols, one in the other, are looked at around a place at most, for the
/// sake of files that are damaged.
const MOST_AROUND: usize = 1000;

/// How many names of one thing are looked at at most. A linker that joins equal
/// functions can give one of them thousands.
const MOST_NAMES: usize = 64;

/// No symbol (see [`Symbol::around`]).
const NONE: u32 = u32::MAX;

/// A part of a file that is loaded into memory, as the headers of the file say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Load {
    pub offset: u64,
    /// Its bytes in the file.
    pub size: u64,
    pub address: u64,
    /// Its bytes in memory: those that the file does not have start as zeros.
    pub memory: u64,
    /// Whether the program can write to it.
    pub write: bool,
}

impl Load {
    /// Whether all of `[start, end)`, addresses in the file, lies in it.
    fn holds(&self, start: u64, end: u64) -> bool {
        start >= self.address && end.checked_sub(self.address).is_some_and(|size| size <= self.memory)
    }
}

/// Symbols of one kind, in the order in which a file has them.
#[derive(Debug, Default)]
pub struct Found {
    /// Each with its address, its size, and where its name is in `text`.
    symbols: Vec<(u64, u64, u32, u32)>,
    text: String,
}

impl Found {
    /// Adds one, unless its size is not known, or the names take more than 4 GiB.
    pub fn add(&mut self, address: u64, size: u64, name: &str) {
        let start = self.text.len();
        if let (1.., Ok(end)) = (size, u32::try_from(start + name.len()))
            && !name.is_empty()
        {
            self.text.push_str(name);
            self.symbols.push((address, size, start as u32, end));
        }
    }

    /// The memory that they take.
    pub fn bytes(&self) -> usize {
        self.symbols.len() * size_of::<(u64, u64, u32, u32)>() + self.text.len()
    }
}

/// A symbol of a [`Table`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Symbol {
    start: u64,
    size: u64,
    /// Where its name ends in the table's text. It starts where the one before ends.
    name_end: u32,
    /// Of the symbols that this one starts in, the one that starts last, or
    /// [`NONE`]. All others that it starts in are found from there on.
    around: u32,
}

impl Symbol {
    fn end(&self) -> u64 {
        self.start.saturating_add(self.size)
    }
}

/// The functions of a file, or its variables, by address. Those that start at the
/// same one are next to each other, the largest first.
#[derive(Debug, Default)]
struct Table {
    symbols: Vec<Symbol>,
    text: String,
}

impl Table {
    /// Those of `found` that lie in one of `loads`: a damaged file can have others.
    fn new(found: Found, loads: &[Load]) -> Table {
        let Found { mut symbols, text: all } = found;
        let name = |&(.., from, to): &(u64, u64, u32, u32)| &all[from as usize..to as usize];
        symbols.retain(|s| s.0.checked_add(s.1).is_some_and(|end| loads.iter().any(|l| l.holds(s.0, end))));
        symbols.sort_unstable_by(|a, b| (a.0, Reverse(a.1), name(a)).cmp(&(b.0, Reverse(b.1), name(b))));
        // The full symbol table and the one of what the file exports can both have it.
        symbols.dedup_by(|a, b| (a.0, a.1, name(a)) == (b.0, b.1, name(b)));
        let mut table = Table {
            symbols: Vec::with_capacity(symbols.len()),
            text: String::with_capacity(symbols.iter().map(|s| (s.3 - s.2) as usize).sum()),
        };
        for (i, s) in symbols.iter().enumerate() {
            table.text.push_str(name(s));
            let around = table.outwards(i).find(|&o| table.symbols[o as usize].end() > s.0).unwrap_or(NONE);
            table.symbols.push(Symbol { start: s.0, size: s.1, name_end: table.text.len() as u32, around });
        }
        table
    }

    /// The last of the first `n` symbols, and the ones it starts in, from the inside
    /// out. Whatever lies around a place after its start is among them, if no other
    /// symbol starts between the two.
    fn outwards(&self, n: usize) -> impl Iterator<Item = u32> + '_ {
        let is_one = |&i: &u32| i != NONE;
        let last = n.checked_sub(1).map(|last| last as u32);
        std::iter::successors(last, move |&i| Some(self.symbols[i as usize].around).filter(is_one))
    }

    /// The symbols with bytes in `[start, end)`: first those around its start, from
    /// the inside out, then the others in the order of their addresses. Those with
    /// the same place are next to each other.
    fn within(&self, start: u64, end: u64) -> impl Iterator<Item = u32> + '_ {
        let first = self.symbols.partition_point(|s| s.start <= start);
        let after = self.symbols.partition_point(|s| s.start < end).max(first);
        let around = self.outwards(first).take(MOST_AROUND);
        around.filter(move |&i| self.symbols[i as usize].end() > start).chain(first as u32..after as u32)
    }

    /// The name of symbol `i` as the file has it.
    fn name(&self, i: u32) -> &str {
        let i = i as usize;
        let start = i.checked_sub(1).map_or(0, |before| self.symbols[before].name_end);
        &self.text[start as usize..self.symbols[i].name_end as usize]
    }

    /// The names of what symbol `i` names: several symbols can have the same place.
    fn names(&self, i: u32) -> impl Iterator<Item = &str> + '_ {
        let place = |s: &Symbol| (s.start, s.size);
        let own = place(&self.symbols[i as usize]);
        let is_there = move |i: &u32| self.symbols.get(*i as usize).is_some_and(|s| place(s) == own);
        let first = (0..i).rev().take(MOST_NAMES).take_while(is_there).last().unwrap_or(i);
        (first..).take_while(is_there).take(MOST_NAMES).map(|i| self.name(i))
    }

    fn bytes(&self) -> usize {
        self.symbols.capacity() * size_of::<Symbol>() + self.text.capacity()
    }
}

/// The names of a file's functions and variables, by address.
#[derive(Debug)]
pub struct FileNames {
    loads: Vec<Load>,
    functions: Table,
    variables: Table,
    /// Makes a name of the file one to read.
    readable: fn(&str) -> String,
    /// The file has the names of what it exports alone: it was stripped, and its
    /// debug file is not here.
    pub stripped: bool,
}

/// A copy of a file that the program has loaded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Loaded {
    /// What to add to an address in the file to find it in the program.
    bias: u64,
    /// The place asked about is in the file's data: in a variable, or between two.
    pub in_data: bool,
}

/// A function or variable, where the program has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Thing {
    pub kind: SymbolKind,
    pub start: u64,
    pub size: u64,
    /// One of its symbols, in the table of its kind.
    symbol: u32,
}

impl Thing {
    /// Whether it has all of `[start, end)`.
    pub fn holds(&self, start: u64, end: u64) -> bool {
        self.start <= start && end <= self.start.saturating_add(self.size)
    }

    /// Whether all of it lies in `[start, end)`.
    pub fn lies_in(&self, start: u64, end: u64) -> bool {
        start <= self.start && self.start.saturating_add(self.size) <= end
    }
}

/// What has a name in a range of the program's memory.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Things {
    pub functions: usize,
    pub variables: usize,
    /// The largest of them, the largest first.
    pub largest: Vec<Thing>,
}

impl FileNames {
    pub fn new(
        loads: Vec<Load>,
        functions: Found,
        variables: Found,
        readable: fn(&str) -> String,
        stripped: bool,
    ) -> FileNames {
        let (functions, variables) = (Table::new(functions, &loads), Table::new(variables, &loads));
        FileNames { loads, functions, variables, readable, stripped }
    }

    /// The memory that the names take.
    pub fn bytes(&self) -> usize {
        self.functions.bytes() + self.variables.bytes()
    }

    /// The copy of the file that the program has at `at`, if it has one there. The
    /// file is the one that [`file_at`] finds there.
    pub fn loaded_at(&self, model: &Model, at: u64) -> Option<Loaded> {
        let vma = model.vma_at(at)?;
        let file = file_at(model, vma)?;
        // Where the program has this byte of the file, if at all.
        let is_mapped = |at: u64, offset: u64| {
            let there = model.vma_at(at).filter(|v| (v.dev, v.inode) == (file.dev, file.inode));
            there.is_some_and(|v| v.offset.checked_add(at - v.start) == Some(offset))
        };
        // A page can hold the end of one part and the start of the next, and is then
        // mapped for both. Only one of them leads to where the other parts are.
        self.loads.iter().filter(|l| l.size > 0).find_map(|of| {
            let (first, last) = (file.offset, file.offset.checked_add(file.len())?);
            if last <= of.offset || of.offset.checked_add(of.size)? <= first {
                return None;
            }
            let bias = file.start.wrapping_sub(file.offset.wrapping_add(of.address.wrapping_sub(of.offset)));
            let is_there = |l: &Load| {
                let ends = [Some(0), l.size.checked_sub(1)];
                l.size == 0
                    || ends
                        .into_iter()
                        .flatten()
                        .all(|by| is_mapped(bias.wrapping_add(l.address.wrapping_add(by)), l.offset.wrapping_add(by)))
            };
            // What a program maps over its code, such as huge pages with a copy of it,
            // moves none of its variables.
            let first = self.loads.iter().min_by_key(|l| l.address)?;
            if !self.loads.iter().filter(|l| l.write).chain([first, of]).all(is_there) {
                return None;
            }
            let (at, own) = (at.wrapping_sub(bias), vma.is_file_backed());
            // The loader maps whole pages.
            let page = |at: u64| at & !(PAGE_SIZE - 1);
            let is_in = |l: &&Load| {
                // Memory of no file is the file's only where that has no bytes for it.
                let from = if own { page(l.address) } else { l.address.saturating_add(l.size) };
                let to = page(l.address.saturating_add(l.memory).saturating_add(PAGE_SIZE - 1));
                (from..to).contains(&at)
            };
            let there = if own { Some(of).filter(is_in) } else { self.loads.iter().find(is_in) };
            there.map(|l| Loaded { bias, in_data: l.write })
        })
    }

    /// What has a name in `[start, end)` of the program, all or a part of it, in the
    /// copy `loaded` of the file: how many, and the largest of them, `most` at most.
    pub fn things(&self, loaded: &Loaded, start: u64, end: u64, most: usize) -> Things {
        let mut largest: Vec<Thing> = Vec::new();
        // The rest of the range has other things, or nothing.
        let ends = |l: &Load| [l.address, l.address.saturating_add(l.memory)].map(|at| at.wrapping_add(loaded.bias));
        let first = self.loads.iter().map(|l| ends(l)[0]).min().unwrap_or(0);
        let last = self.loads.iter().map(|l| ends(l)[1]).max().unwrap_or(0);
        let (start, end) = (start.max(first).wrapping_sub(loaded.bias), end.min(last).wrapping_sub(loaded.bias));
        let mut count = |kind: SymbolKind| {
            let table = self.table(kind);
            let (mut count, mut before) = (0, None);
            for i in table.within(start, end) {
                let s = &table.symbols[i as usize];
                // Other names of the same thing come one after the other.
                if before.replace((s.start, s.size)) == Some((s.start, s.size)) {
                    continue;
                }
                count += 1;
                let thing = Thing { kind, start: s.start.wrapping_add(loaded.bias), size: s.size, symbol: i };
                let place = |t: &Thing| (Reverse(t.size), t.start);
                if largest.len() < most || largest.last().is_some_and(|last| place(&thing) < place(last)) {
                    largest.insert(largest.partition_point(|t| place(t) < place(&thing)), thing);
                    largest.truncate(most);
                }
            }
            count
        };
        let (functions, variables) = (count(SymbolKind::Function), count(SymbolKind::Variable));
        Things { functions, variables, largest }
    }

    /// What has all of `[start, end)` of the program, in the copy `loaded` of the file: of
    /// several, one in the other, the innermost.
    pub fn thing_around(&self, loaded: &Loaded, start: u64, end: u64) -> Option<Thing> {
        let innermost = |kind: SymbolKind| {
            let (table, at) = (self.table(kind), start.wrapping_sub(loaded.bias));
            let things = table.within(at, at.saturating_add(1)).map(|symbol| {
                let s = &table.symbols[symbol as usize];
                Thing { kind, start: s.start.wrapping_add(loaded.bias), size: s.size, symbol }
            });
            things.take(MOST_AROUND).find(|thing| thing.holds(start, end))
        };
        [SymbolKind::Variable, SymbolKind::Function].into_iter().filter_map(innermost).min_by_key(|t| t.size)
    }

    /// The name of `thing`. Of several, the plainest: the one with the fewest
    /// underscores before it (`malloc`, not `__libc_malloc`), or else the shortest.
    pub fn name(&self, thing: &Thing) -> String {
        let underscores = |name: &str| match ["_Z", "_R"].iter().any(|mangled| name.starts_with(mangled)) {
            true => 0,
            false => name.len() - name.trim_start_matches('_').len(),
        };
        let names = self.table(thing.kind).names(thing.symbol);
        (self.readable)(names.min_by_key(|name| (underscores(name), name.len(), *name)).unwrap_or_default())
    }

    /// All names of `thing`, each once.
    pub fn names(&self, thing: &Thing) -> Vec<String> {
        let mut names: Vec<String> = self.table(thing.kind).names(thing.symbol).map(self.readable).collect();
        names.sort_unstable();
        names.dedup();
        names
    }

    fn table(&self, kind: SymbolKind) -> &Table {
        if kind == SymbolKind::Function { &self.functions } else { &self.variables }
    }
}

/// The mapping of a file that the memory of `vma` belongs to, if it is the program's
/// or a library's: `vma` itself, or the one right before it where that is memory of
/// no file. Whether the file reaches so far, only its headers say
/// ([`FileNames::loaded_at`]).
pub fn file_at<'a>(model: &'a Model, vma: &'a Vma) -> Option<&'a Vma> {
    let mut v = vma;
    for _ in 0..MOST_PIECES {
        if v.is_file_backed() {
            // Programs and libraries are private to the process that loads them.
            return Some(v).filter(|v| !v.perms.shared);
        }
        // Without address randomization, the heap goes on where the variables end, and
        // the kernel names both after it.
        if !v.is_anonymous() && v.name.as_deref() != Some("[heap]") {
            return None;
        }
        v = model.prev_vma(v.start).filter(|before| before.end == v.start)?;
    }
    None
}

/// The first of the mappings in a row that `file`, one of them, has of its file. It
/// tells one time that the program loaded the file from another: what a program
/// does with a file that it has loaded changes other mappings, not this one.
pub fn first_of<'a>(model: &'a Model, file: &'a Vma) -> &'a Vma {
    let (mut first, mut v) = (file, file);
    for _ in 0..MOST_PIECES {
        match model.prev_vma(v.start).filter(|before| before.end == v.start) {
            Some(before) if (before.dev, before.inode) == (file.dev, file.inode) => (first, v) = (before, before),
            Some(before) if before.is_anonymous() => v = before,
            _ => break,
        }
    }
    first
}

#[cfg(test)]
mod tests;
