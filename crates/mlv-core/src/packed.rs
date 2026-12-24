//! The memory in RAM alone, put together by what it is used for: the second
//! arrangement of the map's cells.
//!
//! The map gives every address its place (see [`crate::layout`]). A program with
//! 28 MB in RAM is a few cells there, between long stretches that hold nothing. This
//! arrangement leaves those stretches out. Each cell still stands for one aligned
//! range of addresses, and every page in RAM lies in exactly one cell. So the bytes
//! in RAM of all cells together are the program's resident set size (RSS).
//!
//! # Groups
//!
//! The cells come in groups, by what their memory is used for (see [`Use`]), and
//! each group begins on a row of its own. [`crate::ram`] says what a piece of memory
//! is used for. A cell can hold memory of two groups, where one ends and the next
//! begins: it is drawn in the group that has more of it. The figure of a group is
//! exact all the same: it counts pages, not cells.
//!
//! # Rows that hold still
//!
//! Programs get memory and give it back all the time. So that the picture does not
//! move with it, cells keep their column wherever that costs little room (see
//! [`Places`]): rows without memory in RAM are left out, but a hole in a row stays a
//! hole. A heap that grows gets new rows at its end, and memory that it gives back
//! leaves the rest where it was.

use std::collections::BTreeMap;

use crate::model::Model;
use crate::pages::{PAGE_SIZE, Residency};
use crate::ram;
use crate::vma::VmaKind;

/// What the memory of a group is used for, in the order that the groups have.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Use {
    /// `[heap]`, which the main arena of glibc's malloc grows in.
    Heap,
    /// The heap of a thread: the arena of glibc's that starts at this address.
    ThreadHeap(u64),
    /// The heaps of all threads, where they are too many for a group each.
    ThreadHeaps,
    /// The allocator's memory elsewhere: large blocks, which glibc maps one by one, or
    /// the heap of another allocator.
    MoreHeap,
    /// The program's own file and its libraries.
    Program,
    /// The stacks of its threads.
    Stacks,
    /// Memory that it can share with other programs, without a file on disk.
    Shared,
    /// The files that it mapped.
    Files,
    /// What it or a library mapped for itself, and what nothing is known of.
    Other,
    /// memlive's own code and buffers in the program.
    Memlive,
}

/// Where the cells of a group go in its rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Places {
    /// As far from the group's first place as they are from this one in memory, the
    /// number of a cell: a heap grows from where it starts.
    From(u64),
    /// As far from the edge of a row as they are from a round address, if they are as
    /// many as a row holds and close together: such memory grows at either end. A few
    /// cells between those would take a row for each mapping, so they follow each
    /// other.
    Round,
    /// One after the other. What is mapped for as long as the program runs, such as its
    /// code, holds still without more.
    InOrder,
}

/// Memory in RAM without a gap, `[start, end)`, used for one thing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stretch {
    start: u64,
    end: u64,
    what: Use,
}

/// What a program has in RAM of one use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Sum {
    bytes: u64,
    /// Where the first memory of this use begins, in RAM or not.
    start: u64,
}

/// Mapped memory that is in no cell, in bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LeftOut {
    /// Whether it is in RAM is not known: no scan has read its pages yet.
    pub unread: u64,
    pub swapped: u64,
    /// In the pool that an administrator reserves for huge pages. It is in RAM, but
    /// the kernel does not count it as the program's.
    pub huge_pool: u64,
    /// The rest, which is neither in RAM nor swapped out.
    pub absent: u64,
}

/// The memory of a program that is in RAM at one moment, by what it is used for.
/// Arrangements with cells of any size are made from it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Resident {
    /// In the order of the addresses.
    stretches: Vec<Stretch>,
    sums: BTreeMap<Use, Sum>,
    left_out: LeftOut,
}

impl Resident {
    pub fn of(model: &Model) -> Resident {
        let mut found = Resident::default();
        let residency = model.residency();
        ram::each_piece(model, |v, start, end, what| {
            let counts = residency.counts(start, end);
            let resident = counts.resident() * PAGE_SIZE;
            let out = &mut found.left_out;
            if ram::is_read(v) {
                let unread = (end - start) - residency.read_in(start, end);
                let swapped = counts.swapped * PAGE_SIZE;
                out.unread += unread;
                out.swapped += swapped;
                out.absent += (end - start).saturating_sub(unread + swapped + resident);
            }
            match what {
                Some(what) => {
                    found.begin(what, start);
                    found.add_pages(residency, start, end, what);
                }
                None => out.huge_pool += resident,
            }
        });
        found.sums.retain(|_, sum| sum.bytes > 0);
        found
    }

    /// The same of a core file, which does not say what was in RAM: the memory whose
    /// contents are `known`, `[start, end)` each and in the order of the addresses.
    pub fn of_known(model: &Model, known: &[(u64, u64)]) -> Resident {
        let mut found = Resident::default();
        ram::each_piece(model, |v, start, end, what| {
            let what = match what {
                // Guard pages tell the stacks of threads, but a core file does not tell
                // guard pages. There the model finds stacks by the stack pointers.
                Some(Use::Other) if v.kind == VmaKind::Stack => Use::Stacks,
                what => what.unwrap_or(Use::Other),
            };
            found.begin(what, start);
            found.left_out.absent += end - start;
            let first = known.partition_point(|&(_, past)| past <= start);
            for &(from, past) in known[first..].iter().take_while(|&&(from, _)| from < end) {
                let (from, past) = (from.max(start), past.min(end));
                found.left_out.absent -= past - from;
                found.add(from, past, what);
            }
        });
        found.sums.retain(|_, sum| sum.bytes > 0);
        found
    }

    /// Notes that memory used for `what` is at `start`.
    fn begin(&mut self, what: Use, start: u64) {
        self.sums.entry(what).or_insert(Sum { bytes: 0, start });
    }

    /// Adds `[start, end)`, which is in RAM and lies after all that was added before.
    fn add(&mut self, start: u64, end: u64, what: Use) {
        self.sums.entry(what).or_insert(Sum { bytes: 0, start }).bytes += end - start;
        match self.stretches.last_mut() {
            Some(last) if last.end == start && last.what == what => last.end = end,
            _ => self.stretches.push(Stretch { start, end, what }),
        }
    }

    /// Adds the pages in RAM of `[start, end)`.
    fn add_pages(&mut self, residency: &Residency, start: u64, end: u64, what: Use) {
        const GROUP: u64 = 64 * PAGE_SIZE;
        let mut at = start;
        while let Some(next) = residency.next_in_ram(at, end) {
            let base = next - next % GROUP;
            let mut left = residency.in_ram(base);
            while left != 0 {
                let first = left.trailing_zeros();
                let count = (left >> first).trailing_ones();
                left &= !(u64::MAX >> (64 - count) << first);
                let from = (base + u64::from(first) * PAGE_SIZE).max(start);
                let to = (base + u64::from(first + count) * PAGE_SIZE).min(end);
                if from < to {
                    self.add(from, to, what);
                }
            }
            at = base + GROUP;
        }
    }

    /// What is in RAM, in bytes: the RSS, as far as its pages were read.
    pub fn total(&self) -> u64 {
        self.sums.values().map(|sum| sum.bytes).sum()
    }

    pub fn left_out(&self) -> LeftOut {
        self.left_out
    }

    /// How many groups there are if the heap of each thread is one.
    pub fn groups(&self) -> usize {
        self.sums.len()
    }

    /// Where the first byte in RAM of `[start, end)` is, and where the last one ends.
    pub fn bounds(&self, start: u64, end: u64) -> Option<(u64, u64)> {
        let first = self.stretches.partition_point(|s| s.end <= start);
        let past = self.stretches.partition_point(|s| s.start < end);
        let inside = self.stretches.get(first..past)?;
        Some((inside.first()?.start.max(start), inside.last()?.end.min(end)))
    }
}

/// Cells of a group one after the other, in memory and on the screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cells {
    /// The number of the first: its address in cells.
    first: u64,
    count: u64,
    /// How many places of the group come before it.
    place: u64,
}

/// Rows of a group one after the other, each with a cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Rows {
    /// The first one, counting rows without a cell too.
    first: u64,
    count: u64,
    /// How many lines of the group come before it.
    line: u64,
}

/// The cells of one use, in rows of their own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    pub what: Use,
    /// What is in RAM of it, in bytes, also where a cell is drawn in another group.
    pub bytes: u64,
    pub first_line: u64,
    /// None if other groups have more of every cell that it is in.
    pub lines: u64,
    cells: Vec<Cells>,
    rows: Vec<Rows>,
}

impl Group {
    /// Gives the cells their places in rows of `columns`.
    fn set_places(&mut self, places: Places, columns: u64) {
        // The first place after the cells so far, and whether they keep their columns.
        let (mut next, mut kept) = (0u64, false);
        for cells in self.cells.chunk_by_mut(|a, b| b.first - (a.first + a.count) < columns) {
            let (first, last) = (cells[0].first, cells[cells.len() - 1]);
            let count: u64 = cells.iter().map(|c| c.count).sum();
            let many = count >= columns && 2 * count >= last.first + last.count - first;
            let origin = match places {
                Places::From(start) => Some((0, start)),
                Places::Round if many => Some((next.div_ceil(columns) * columns, first - first % columns)),
                _ => None,
            };
            if kept && origin.is_none() {
                next = next.div_ceil(columns) * columns;
            }
            kept = origin.is_some();
            for cells in cells {
                cells.place = origin.map_or(next, |(base, origin)| base + (cells.first - origin));
                next = cells.place + cells.count;
                let (first, past) = (cells.place / columns, (next - 1) / columns + 1);
                match self.rows.last_mut() {
                    Some(rows) if first <= rows.first + rows.count => rows.count = past - rows.first,
                    _ => self.rows.push(Rows { first, count: past - first, line: self.lines }),
                }
                self.lines = self.rows.last().map_or(0, |rows| rows.line + rows.count);
            }
        }
    }

    /// The row that its line `line` shows.
    fn row_of(&self, line: u64) -> u64 {
        let rows = &self.rows[self.rows.partition_point(|r| r.line <= line) - 1];
        rows.first + (line - rows.line)
    }

    /// The line that shows its row `row`, which has a cell.
    fn line_of(&self, row: u64) -> u64 {
        let rows = &self.rows[self.rows.partition_point(|r| r.first <= row) - 1];
        rows.line + (row - rows.first)
    }
}

/// Cells next to each other on a line that are so in memory too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Piece {
    pub column: u64,
    /// The address of the first cell.
    pub start: u64,
    pub cells: u64,
}

/// The arrangement of a program's memory in RAM, in rows of `columns` cells.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packed {
    bytes_per_cell: u64,
    columns: u64,
    /// In the order of their lines, those without a line too.
    groups: Vec<Group>,
}

/// Gives each cell to the group that has the most of it, from the lowest address
/// up.
struct Sorter {
    bytes_per_cell: u64,
    groups: BTreeMap<Use, Group>,
    /// The cell that the memory so far ends in, and how much of it each use has.
    cell: u64,
    holds: Vec<(Use, u64)>,
}

impl Sorter {
    /// Adds the memory in RAM `[start, end)`.
    fn add(&mut self, what: Use, start: u64, end: u64) {
        let size = self.bytes_per_cell;
        let mut at = start;
        while at < end {
            let cell = at / size;
            let whole = if at.is_multiple_of(size) { (end - at) / size } else { 0 };
            if whole > 0 {
                self.settle();
                self.give(what, cell, whole);
                at += whole * size;
                continue;
            }
            if self.cell != cell {
                self.settle();
                self.cell = cell;
            }
            let to = (cell + 1).saturating_mul(size).min(end);
            match self.holds.iter_mut().find(|(other, _)| *other == what) {
                Some((_, bytes)) => *bytes += to - at,
                None => self.holds.push((what, to - at)),
            }
            at = to;
        }
    }

    /// Nothing more comes into the cell that the memory so far ends in.
    fn settle(&mut self) {
        // Of two uses that have as much of it, the one that comes first in memory.
        let most = self.holds.drain(..).reduce(|a, b| if b.1 > a.1 { b } else { a });
        if let Some((what, _)) = most {
            self.give(what, self.cell, 1);
        }
    }

    fn give(&mut self, what: Use, first: u64, count: u64) {
        let cells = &mut self.groups.get_mut(&what).expect("each use has a group").cells;
        match cells.last_mut() {
            Some(last) if last.first + last.count == first => last.count += count,
            _ => cells.push(Cells { first, count, place: 0 }),
        }
    }
}

impl Packed {
    /// Arranges `memory` in cells of `bytes_per_cell` bytes, a power of two. With
    /// `apart`, the heap of each thread is a group of its own.
    pub fn new(memory: &Resident, bytes_per_cell: u64, columns: u64, apart: bool) -> Packed {
        assert!(bytes_per_cell.is_power_of_two() && columns > 0);
        let of = |what: Use| match what {
            Use::ThreadHeap(_) if !apart => Use::ThreadHeaps,
            what => what,
        };
        let mut groups: BTreeMap<Use, Group> = BTreeMap::new();
        for (&what, sum) in &memory.sums {
            let what = of(what);
            let new = || Group { what, bytes: 0, first_line: 0, lines: 0, cells: Vec::new(), rows: Vec::new() };
            groups.entry(what).or_insert_with(new).bytes += sum.bytes;
        }
        let mut sorter = Sorter { bytes_per_cell, groups, cell: 0, holds: Vec::new() };
        for stretch in &memory.stretches {
            sorter.add(of(stretch.what), stretch.start, stretch.end);
        }
        sorter.settle();
        let mut packed = Packed { bytes_per_cell, columns, groups: sorter.groups.into_values().collect() };
        let mut line = 0;
        for group in &mut packed.groups {
            let places = match (group.what, memory.sums.get(&group.what)) {
                (Use::Heap | Use::ThreadHeap(_), Some(sum)) => Places::From(sum.start / bytes_per_cell),
                (Use::MoreHeap | Use::Other, _) => Places::Round,
                _ => Places::InOrder,
            };
            group.set_places(places, columns);
            group.first_line = line;
            line += group.lines;
        }
        packed
    }

    pub fn bytes_per_cell(&self) -> u64 {
        self.bytes_per_cell
    }

    pub fn columns(&self) -> u64 {
        self.columns
    }

    pub fn groups(&self) -> &[Group] {
        &self.groups
    }

    pub fn total_lines(&self) -> u64 {
        self.groups.last().map_or(0, |group| group.first_line + group.lines)
    }

    /// The group that `line` belongs to.
    pub fn group_of(&self, line: u64) -> Option<&Group> {
        self.groups.get(self.groups.partition_point(|group| group.first_line + group.lines <= line))
    }

    /// The cells of `line`, from left to right.
    pub fn pieces(&self, line: u64) -> impl Iterator<Item = Piece> + '_ {
        let columns = self.columns;
        self.group_of(line).into_iter().flat_map(move |group| {
            let first = group.row_of(line - group.first_line) * columns;
            let from = group.cells.partition_point(|c| c.place + c.count <= first);
            group.cells[from..].iter().take_while(move |c| c.place < first + columns).map(move |c| {
                let (place, past) = (c.place.max(first), (c.place + c.count).min(first + columns));
                let start = (c.first + (place - c.place)) * self.bytes_per_cell;
                Piece { column: place - first, start, cells: past - place }
            })
        })
    }

    /// The address of the cell at `column` of `line`, if there is one.
    pub fn cell(&self, line: u64, column: u64) -> Option<u64> {
        let piece = self.pieces(line).find(|p| (p.column..p.column + p.cells).contains(&column))?;
        Some(piece.start + (column - piece.column) * self.bytes_per_cell)
    }

    /// Whether `line` is the first of its group.
    pub fn begins_group(&self, line: u64) -> bool {
        self.group_of(line).is_some_and(|group| group.first_line == line)
    }

    /// The column of the cell of `line` that is nearest to `column`: of two, the one
    /// before it.
    pub fn column_near(&self, line: u64, column: u64) -> Option<u64> {
        let near = |p: Piece| column.clamp(p.column, p.column + p.cells - 1);
        self.pieces(line).map(near).min_by_key(|near| near.abs_diff(column))
    }

    /// The cell after the one at `column` of `line`, or the one before it, on the next
    /// line or the one above where this one ends.
    pub fn beside(&self, line: u64, column: u64, forward: bool) -> Option<(u64, u64)> {
        let mut here = self.pieces(line);
        let next = if forward {
            here.find(|p| p.column + p.cells > column + 1).map(|p| p.column.max(column + 1))
        } else {
            here.take_while(|p| p.column < column).last().map(|p| (p.column + p.cells).min(column) - 1)
        };
        match next {
            Some(column) => Some((line, column)),
            None if forward => Some((line + 1, self.pieces(line + 1).next()?.column)),
            None => {
                let above = line.checked_sub(1)?;
                Some((above, self.column_near(above, u64::MAX)?))
            }
        }
    }

    /// The first and the last of the lines that have cells of `[start, end)`.
    pub fn lines_of(&self, start: u64, end: u64) -> Option<(u64, u64)> {
        let (first, last) = (start / self.bytes_per_cell, end.checked_sub(1)? / self.bytes_per_cell);
        let of_group = |group: &Group| {
            let from = group.cells.partition_point(|c| c.first + c.count <= first);
            let past = group.cells.partition_point(|c| c.first <= last);
            let inside = group.cells.get(from..past)?;
            let line = |cells: &Cells, cell: u64| {
                group.first_line + group.line_of((cells.place + (cell - cells.first)) / self.columns)
            };
            let (a, b) = (inside.first()?, inside.last()?);
            Some((line(a, first.max(a.first)), line(b, last.min(b.first + b.count - 1))))
        };
        self.groups.iter().filter_map(of_group).reduce(|a, b| (a.0.min(b.0), a.1.max(b.1)))
    }

    /// The line and the column of the cell that holds `addr`, if there is one.
    pub fn position(&self, addr: u64) -> Option<(u64, u64)> {
        let (distance, line, column) = self.nearest_to(addr)?;
        (distance == 0).then_some((line, column))
    }

    /// The same of the cell that holds `addr`, or of the one nearest to it in memory.
    /// `None` only if nothing is in RAM.
    pub fn nearest(&self, addr: u64) -> Option<(u64, u64)> {
        self.nearest_to(addr).map(|(_, line, column)| (line, column))
    }

    /// How many cells are between `addr` and the cell nearest to it, and where that
    /// is.
    fn nearest_to(&self, addr: u64) -> Option<(u64, u64, u64)> {
        let wanted = addr / self.bytes_per_cell;
        let in_group = |group: &Group| {
            let next = group.cells.partition_point(|c| c.first + c.count <= wanted);
            let after = group.cells.get(next).map(|c| (c.first.saturating_sub(wanted), c.first.max(wanted), c));
            let before = next.checked_sub(1).map(|i| &group.cells[i]);
            let before = before.map(|c| (c.first + c.count - 1, c)).map(|(last, c)| (wanted - last, last, c));
            let (distance, cell, cells) = before.into_iter().chain(after).min_by_key(|&(distance, ..)| distance)?;
            let place = cells.place + (cell - cells.first);
            let line = group.first_line + group.line_of(place / self.columns);
            Some((distance, line, place % self.columns))
        };
        self.groups.iter().filter_map(in_group).min_by_key(|&(distance, ..)| distance)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::Arc;

    use super::*;
    use crate::event::{Body, Event, Source};
    use crate::pages::{PageFlags, PageRun};
    use crate::vma::{Perms, Vma, classify};

    const K4: u64 = PAGE_SIZE;
    const EXE: u64 = 0x5555_5555_4000;
    const HEAP: u64 = 0x5555_5560_0000;
    /// A multiple of the size of a thread's heap.
    const ARENA: u64 = 0x7f00_0000_0000;
    const ARENA_SIZE: u64 = 64 << 20;

    fn map(start: u64, end: u64, perms: &str, name: &str) -> Event {
        let perms = Perms::parse(perms).unwrap();
        let inode = u64::from(name.starts_with('/'));
        let name: Option<Arc<str>> = (!name.is_empty()).then(|| name.into());
        let kind = classify(perms, inode, name.as_deref());
        Event::new(1, Source::ProcPoll, Body::map(Vma { start, end, perms, offset: 0, dev: (0, 0), inode, name, kind }))
    }

    /// A scan of `[start, end)` that found the pages of `runs` in RAM.
    fn scan(start: u64, end: u64, runs: &[(u64, u64)]) -> Event {
        let run = |&(start, end)| PageRun { start, end, flags: PageFlags(PageFlags::PRESENT) };
        Event::new(2, Source::PageScan, Body::PageRuns { start, end, runs: runs.iter().map(run).collect() })
    }

    fn model(events: impl IntoIterator<Item = Event>) -> Model {
        let mut model = Model::default();
        events.into_iter().for_each(|event| model.apply(event));
        model
    }

    /// A mapping that is in RAM from its start on, `in_ram` bytes of it.
    fn filled(start: u64, end: u64, perms: &str, name: &str, in_ram: u64) -> [Event; 2] {
        [map(start, end, perms, name), scan(start, end, &[(start, start + in_ram)])]
    }

    /// The lines of `packed`, each as its group and its cells: column and address.
    fn lines(packed: &Packed) -> Vec<(Use, Vec<(u64, u64)>)> {
        let cells = |line| {
            let of = |p: Piece| (0..p.cells).map(move |i| (p.column + i, p.start + i * packed.bytes_per_cell));
            packed.pieces(line).flat_map(of).collect()
        };
        (0..packed.total_lines()).map(|line| (packed.group_of(line).unwrap().what, cells(line))).collect()
    }

    fn below(state: &mut u64, n: u64) -> u64 {
        *state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (*state >> 33) % n
    }

    /// Every page in RAM is in exactly one cell, at every size of cell, so what the
    /// cells have in RAM together is the RSS. Each cell is found again from its place
    /// and from its address.
    #[test]
    fn the_cells_hold_what_is_in_ram_and_nothing_twice() {
        let mut state = 7;
        for round in 0..400 {
            let mut at = 0x1000 * (1 + below(&mut state, 50));
            let mut events = Vec::new();
            for _ in 0..1 + below(&mut state, 9) {
                at += K4 * [0, 0, below(&mut state, 9), below(&mut state, 3000)][below(&mut state, 4) as usize];
                let (start, pages) = (at, 1 + below(&mut state, 60));
                at += pages * K4;
                let kinds = [
                    ("rw-p", "[heap]"),
                    ("r-xp", "/bin/demo"),
                    ("rw-p", ""),
                    ("rw-s", "/dev/shm/x"),
                    ("rw-p", "[stack]"),
                ];
                let (perms, name) = kinds[below(&mut state, 5) as usize];
                let mut runs = Vec::new();
                let mut page = 0;
                while page < pages {
                    let past = (page + 1 + below(&mut state, 12)).min(pages);
                    if below(&mut state, 3) > 0 {
                        runs.push((start + page * K4, start + past * K4));
                    }
                    page = past;
                }
                events.extend([map(start, at, perms, name), scan(start, at, &runs)]);
            }
            let model = model(events);
            let memory = Resident::of(&model);
            let residency = model.residency();
            let rss = residency.counts(0, at).resident() * K4;
            assert_eq!(memory.total(), rss, "round {round}");
            assert_eq!(memory.total(), ram::Ram::of(&model, false).total(), "round {round}");
            let bytes_per_cell = 1 << (10 + below(&mut state, 9));
            let packed = Packed::new(&memory, bytes_per_cell, 1 + below(&mut state, 30), below(&mut state, 2) == 0);
            assert_eq!(packed.groups().iter().map(|g| g.bytes).sum::<u64>(), rss, "round {round}");
            let mut seen = HashSet::new();
            for (line, (_, cells)) in lines(&packed).into_iter().enumerate() {
                assert!(!cells.is_empty(), "round {round}: line {line} is empty");
                for (column, addr) in cells {
                    assert!(addr.is_multiple_of(bytes_per_cell) && seen.insert(addr), "round {round}: {addr:#x} twice");
                    assert_eq!(packed.cell(line as u64, column), Some(addr), "round {round}");
                    for addr in [addr, addr + bytes_per_cell - 1] {
                        assert_eq!(packed.position(addr), Some((line as u64, column)), "round {round}: {addr:#x}");
                    }
                }
            }
            // From cell to cell and back, all of them are passed.
            let places: Vec<_> = lines(&packed)
                .iter()
                .enumerate()
                .flat_map(|(line, (_, cells))| {
                    cells.iter().map(move |&(column, _)| (line as u64, column)).collect::<Vec<_>>()
                })
                .collect();
            for (i, &(line, column)) in places.iter().enumerate() {
                assert_eq!(packed.beside(line, column, true), places.get(i + 1).copied(), "round {round}");
                assert_eq!(packed.beside(line, column, false), i.checked_sub(1).map(|i| places[i]), "round {round}");
                assert_eq!(packed.column_near(line, column), Some(column));
            }
            let in_cells: u64 = seen.iter().map(|&addr| residency.resident_bytes(addr, addr + bytes_per_cell)).sum();
            assert_eq!(in_cells, rss, "round {round}");
            assert_eq!(packed.group_of(packed.total_lines()), None);
        }
    }

    /// A heap that grows gets rows at its end. The pages that it gives back leave a
    /// hole, or their row goes, and all others keep their place in their group.
    #[test]
    fn the_rows_of_a_heap_hold_still() {
        let heap = |pages: u64, runs: &[(u64, u64)]| {
            let end = HEAP + pages * K4;
            let runs: Vec<_> = runs.iter().map(|&(from, to)| (HEAP + from * K4, HEAP + to * K4)).collect();
            let mut events = filled(EXE, EXE + 3 * K4, "r-xp", "/bin/demo", 3 * K4).to_vec();
            events.extend([map(HEAP, end, "rw-p", "[heap]"), scan(HEAP, end, &runs)]);
            Packed::new(&Resident::of(&model(events)), K4, 8, true)
        };
        let page = |n: u64| HEAP + n * K4;
        let before = heap(20, &[(0, 20)]);
        assert_eq!(before.total_lines(), 3 + 1);
        assert_eq!(before.position(page(17)), Some((2, 1)));
        let grown = heap(40, &[(0, 30)]);
        assert_eq!(lines(&grown)[..2], lines(&before)[..2]);
        assert_eq!(grown.position(page(17)), Some((2, 1)));
        assert_eq!(grown.total_lines(), 4 + 1);
        // Pages 3 to 6 make a hole, 8 to 15 are a row.
        let shrunk = heap(20, &[(0, 3), (7, 8), (16, 20)]);
        assert_eq!(lines(&shrunk)[0].1, [(0, page(0)), (1, page(1)), (2, page(2)), (7, page(7))]);
        assert_eq!(shrunk.position(page(17)), Some((1, 1)));
        assert_eq!((shrunk.position(page(4)), shrunk.cell(0, 4)), (None, None));
        assert_eq!(shrunk.nearest(page(4)), Some((0, 2)), "the nearest one in memory");
        assert_eq!(shrunk.nearest(page(9)), Some((0, 7)));
        assert_eq!([3, 5, 7].map(|column| shrunk.column_near(0, column)), [Some(2), Some(7), Some(7)]);
        assert_eq!(shrunk.nearest(0), Some((2, 0)), "the program's file, on the line after the heap's");
    }

    /// Memory that an allocator maps for itself grows at either end, and parts of it go
    /// and come back. The rest of it keeps its columns. A few cells here and there
    /// follow each other instead, on rows of their own.
    #[test]
    fn large_stretches_keep_their_columns() {
        let at = |page: u64| ARENA + ARENA_SIZE / 2 + page * K4;
        let packed = |in_ram: &[(u64, u64)]| {
            let runs: Vec<_> = in_ram.iter().map(|&(from, to)| (at(from), at(to))).collect();
            let (start, end) = (at(0), at(1000));
            Packed::new(&Resident::of(&model([map(start, end, "rw-p", ""), scan(start, end, &runs)])), K4, 8, true)
        };
        let places = |packed: &Packed, pages: std::ops::Range<u64>| -> Vec<_> {
            pages.map(|page| packed.position(at(page)).unwrap()).collect()
        };
        let before = packed(&[(101, 130)]);
        assert_eq!(before.position(at(101)), Some((0, 5)));
        assert_eq!(before.total_lines(), 5);
        let after = packed(&[(98, 110), (112, 131)]);
        assert_eq!(places(&after, 112..130), places(&before, 112..130));
        assert_eq!(after.position(at(98)), Some((0, 2)));
        assert_eq!(after.position(at(110)), None);
        // A whole row more in front of it: all others are one further down.
        let grown = packed(&[(90, 130)]);
        let down: Vec<_> = places(&before, 101..130).into_iter().map(|(line, column)| (line + 1, column)).collect();
        assert_eq!(places(&grown, 101..130), down);
        // Small ones before and after it, far from each other.
        let small = packed(&[(3, 5), (40, 41), (101, 130), (200, 201), (300, 303), (500, 501)]);
        assert_eq!([3, 4, 40].map(|page| small.position(at(page))), [Some((0, 0)), Some((0, 1)), Some((0, 2))]);
        assert_eq!(small.position(at(101)), Some((1, 5)));
        assert_eq!([200, 300, 302, 500].map(|page| small.position(at(page))), [0, 1, 3, 4].map(|c| Some((6, c))));
        // Thinly spread, it would take a row for a cell or two.
        let spread: Vec<_> = (0..20).map(|i| (i * 7, i * 7 + 1)).collect();
        assert_eq!(packed(&spread).total_lines(), 3);
    }

    /// A cell in which one use ends and another begins is drawn once, with the one
    /// that has more of it. The figures of both stay exact.
    #[test]
    fn a_cell_of_two_uses_is_drawn_where_most_of_it_is() {
        // The program's last page and the heap's first three are one cell of 16 KiB.
        let at = HEAP + K4;
        let events =
            [filled(EXE, EXE + 4 * K4, "r-xp", "/bin/demo", 4 * K4), filled(HEAP, at, "rw-p", "/bin/demo", K4)];
        let heap = filled(at, HEAP + 8 * K4, "rw-p", "[heap]", 7 * K4);
        let memory = Resident::of(&model(events.into_iter().flatten().chain(heap)));
        let packed = Packed::new(&memory, 4 * K4, 8, true);
        let figures: Vec<_> = packed.groups().iter().map(|g| (g.what, g.bytes, g.lines)).collect();
        assert_eq!(figures, [(Use::Heap, 7 * K4, 1), (Use::Program, 5 * K4, 1)]);
        assert_eq!(packed.position(HEAP), packed.position(at), "in the heap's group");
        assert_eq!(packed.position(HEAP), Some((0, 0)));
        // At 64 KiB a cell, the heap has less of the only cell of both.
        let small = [
            filled(EXE, EXE + 4 * K4, "r-xp", "/bin/demo", 4 * K4),
            filled(EXE + 4 * K4, EXE + 6 * K4, "rw-p", "[heap]", 2 * K4),
        ];
        let packed = Packed::new(&Resident::of(&model(small.into_iter().flatten())), 64 << 10, 8, true);
        let figures: Vec<_> = packed.groups().iter().map(|g| (g.what, g.bytes, g.lines)).collect();
        assert_eq!(figures, [(Use::Heap, 2 * K4, 0), (Use::Program, 4 * K4, 1)]);
        assert_eq!(packed.group_of(0).map(|g| g.what), Some(Use::Program), "a group without a line is passed over");
    }

    /// The heap of each thread is a group in which cells keep their distance from the
    /// heap's start. Where there are too many of them, they are one group.
    #[test]
    fn the_heaps_of_threads_are_groups_or_one() {
        let heaps = (0..3).flat_map(|n| {
            let start = ARENA + 2 * n * ARENA_SIZE;
            let used = start + 32 * K4;
            let mut events = filled(start, used, "rw-p", "", (n + 1) * 4 * K4).to_vec();
            events.push(map(used, start + ARENA_SIZE, "---p", ""));
            events
        });
        let memory = Resident::of(&model(heaps));
        assert_eq!(memory.groups(), 3);
        let apart = Packed::new(&memory, K4, 8, true);
        let figures: Vec<_> = apart.groups().iter().map(|g| (g.what, g.bytes, g.lines)).collect();
        let heap = |n: u64| Use::ThreadHeap(ARENA + 2 * n * ARENA_SIZE);
        assert_eq!(figures, [(heap(0), 4 * K4, 1), (heap(1), 8 * K4, 1), (heap(2), 12 * K4, 2)]);
        let together = Packed::new(&memory, K4, 8, false);
        let figures: Vec<_> = together.groups().iter().map(|g| (g.what, g.bytes, g.lines)).collect();
        assert_eq!(figures, [(Use::ThreadHeaps, 24 * K4, 3)]);
        assert_eq!(apart.lines_of(0, u64::MAX), Some((0, 3)));
        assert_eq!(apart.lines_of(ARENA + 2 * ARENA_SIZE, ARENA + 4 * ARENA_SIZE + 9 * K4), Some((1, 3)));
        assert_eq!(apart.lines_of(ARENA + 4 * K4, ARENA + ARENA_SIZE), None);
    }

    /// What is in no cell is told apart by why.
    #[test]
    fn what_is_left_out_is_known() {
        let end = HEAP + 16 * K4;
        let runs = vec![
            PageRun { start: HEAP, end: HEAP + 4 * K4, flags: PageFlags(PageFlags::PRESENT) },
            PageRun { start: HEAP + 4 * K4, end: HEAP + 6 * K4, flags: PageFlags(PageFlags::SWAPPED) },
            // The zero page, which takes no RAM of the program's.
            PageRun {
                start: HEAP + 6 * K4,
                end: HEAP + 7 * K4,
                flags: PageFlags(PageFlags::PRESENT | PageFlags::ZERO),
            },
        ];
        let scan = Event::new(2, Source::PageScan, Body::PageRuns { start: HEAP, end: HEAP + 10 * K4, runs });
        let memory = Resident::of(&model([map(HEAP, end, "rw-p", "[heap]"), scan]));
        assert_eq!(memory.total(), 4 * K4);
        let left_out = LeftOut { unread: 6 * K4, swapped: 2 * K4, huge_pool: 0, absent: 4 * K4 };
        assert_eq!(memory.left_out(), left_out);
        assert_eq!(memory.bounds(0, u64::MAX), Some((HEAP, HEAP + 4 * K4)));
        assert_eq!(memory.bounds(HEAP + K4, HEAP + 2 * K4), Some((HEAP + K4, HEAP + 2 * K4)));
        assert_eq!(memory.bounds(HEAP + 4 * K4, end), None);
        let none = Resident::of(&Model::default());
        assert_eq!((none.total(), Packed::new(&none, K4, 8, true).total_lines()), (0, 0));
        assert_eq!(Packed::new(&none, K4, 8, true).nearest(HEAP), None);
    }

    /// A core file has contents instead of pages in RAM, of any length.
    #[test]
    fn a_core_file_shows_what_is_known() {
        let end = HEAP + 16 * K4;
        let model = model([map(EXE, EXE + 2 * K4, "r-xp", "/bin/demo"), map(HEAP, end, "rw-p", "[heap]")]);
        let memory = Resident::of_known(&model, &[(EXE + 100, EXE + 300), (HEAP, HEAP + 3 * K4), (end - K4, end)]);
        assert_eq!(memory.total(), 200 + 4 * K4);
        assert_eq!(memory.left_out(), LeftOut { absent: 14 * K4 - 200, ..LeftOut::default() });
        let packed = Packed::new(&memory, K4, 8, true);
        let expected = vec![
            (Use::Heap, vec![(0, HEAP), (1, HEAP + K4), (2, HEAP + 2 * K4)]),
            (Use::Heap, vec![(7, end - K4)]),
            (Use::Program, vec![(0, EXE)]),
        ];
        assert_eq!(lines(&packed), expected);
    }
}
