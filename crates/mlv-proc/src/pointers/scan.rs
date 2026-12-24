//! The scans for pointers themselves, over what a program wrote in its memory
//! and its threads' registers, whoever holds the program still.
//!
//! The memory scanned is all that the program can have written (see
//! `written`): its data and zero-initialized data, the heap, thread stacks,
//! anonymous memory. The rings of memlive's own preload agent are left out:
//! they hold the addresses of blocks the program allocated, and would keep
//! every block reachable.
//!
//! A program that runs waits meanwhile, so a scan of it has a deadline. What
//! the search for pointers into a range found by then is true, if not all
//! there is. A leak scan needs all of the memory: from a part of it, blocks
//! that the rest points at would look leaked.
//!
//! Which words of the memory keep a block from counting as leaked is not for
//! this module to say (see `mlv_core::leaks`). It copies the memory that takes
//! more than one look, and of the rest hands on the words that may point at
//! blocks, with where they are: what keeps a block alive is named after that.
//!
//! Where nobody knows the blocks, the memory that malloc has them in is copied, or can
//! have them in if that cannot be told. malloc's own records are copied too, and the
//! heap is walked in the copy.

use std::ops::ControlFlow;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use mlv_core::leaks::image::{Area, AreaKind, MemoryImage, cut};
use mlv_core::leaks::{Elsewhere, KnownHeap, Piece, reach};
use mlv_core::pointers::{Holder, PointerHit, Pointers, Reachability};
use mlv_core::search::LeftOut;
use mlv_core::symbols::{MappedFile, VariableFinder};
use mlv_core::units::format_size;
use mlv_core::vma::Vma;
use mlv_core::walk::HeapWalk;

use crate::exit_copy::MAX_COPY_BYTES;
use crate::heapwalk::{Glibc, walk_copied};
use crate::stop::StoppedThread;
use crate::written::{Bytes, PART, Progress, Written, enough_memory_for, fill, share, size, thread};

/// A mapping without blocks is copied for a leak scan up to this much of it in
/// RAM: more than malloc's own records, or a thread's stack, take as a rule.
const SMALL_AREA: u64 = 16 << 20;

/// The words that may point at blocks are told with their places up to about so
/// many, in data that is not copied: they take 64 MiB.
const MOST_PLACED: usize = 1 << 22;

/// Of more data than that, each piece of so many bytes has a list of its words.
const PIECE: u64 = 64 << 10;

/// What a scan goes through.
pub(crate) struct Scan<'a> {
    /// The program's mappings.
    pub maps: &'a [Vma],
    pub written: &'a Written,
    pub memory: &'a dyn Bytes,
    pub threads: &'a [StoppedThread],
    /// When it has to end, if the program waits for it.
    pub deadline: Option<Instant>,
}

/// Which mappings a leak scan copies as those that hold the blocks.
#[derive(Clone, Copy)]
pub(crate) enum Heap<'a> {
    /// Those with any of these ranges in them, `[start, end)`, in address order: the
    /// blocks, or where they are.
    In(&'a [(u64, u64)]),
    /// All that glibc's malloc can have blocks in, and those with these ranges in them,
    /// where it keeps its records: a walk of the copy finds the blocks.
    Unknown(&'a [(u64, u64)]),
}

impl Heap<'_> {
    fn is_in(&self, a: &Area) -> bool {
        let (Heap::In(ranges) | Heap::Unknown(ranges)) = self;
        let may_have_blocks = matches!((self, a.kind), (Heap::Unknown(_), AreaKind::Brk | AreaKind::Anonymous));
        may_have_blocks || ranges.get(ranges.partition_point(|r| r.1 <= a.start)).is_some_and(|r| r.0 < a.end)
    }
}

/// Why a leak scan was not made.
#[derive(Debug)]
pub(crate) enum NotMade {
    /// Reading so many bytes takes longer than the program may wait.
    TooSlow(u64),
    Failed(String),
}

impl Scan<'_> {
    /// Every register of the threads, and every word of the memory, that
    /// points into `[start, end)`: the registers first, then the memory in
    /// address order, `limit` in all at most.
    pub fn who_points(&self, start: u64, end: u64, limit: usize) -> Pointers {
        let mut hits = Vec::new();
        for t in self.threads {
            for (i, &r) in t.regs.iter().enumerate() {
                if (start..end).contains(&r) {
                    hits.push(PointerHit { holder: Holder::Register { tid: t.tid, reg: i as u8 }, value: r });
                }
            }
        }
        // One more than there is room for tells that there are more.
        let enough = limit.saturating_add(1).saturating_sub(hits.len());
        let (found, read) = (Mutex::new(Vec::new()), AtomicU64::new(0));
        let late = || self.deadline.is_some_and(|deadline| Instant::now() >= deadline);
        let unread = self.read_through(cut(self.written.ranges.iter().copied(), PART as u64).collect(), |part, len| {
            let mut here = Vec::new();
            part.for_each(|at, w| {
                if (start..end).contains(&w) {
                    here.push((at, w));
                }
            });
            read.fetch_add(len, Ordering::Relaxed);
            let mut found = found.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            found.append(&mut here);
            if found.len() >= enough || late() { ControlFlow::Break(()) } else { ControlFlow::Continue(()) }
        });
        let mut found: Vec<(u64, u64)> = found.into_inner().unwrap_or_else(|poisoned| poisoned.into_inner());
        found.sort_unstable();
        hits.extend(found.iter().map(|&(at, value)| PointerHit { holder: Holder::Memory(at), value }));
        let more = hits.len() > limit;
        hits.truncate(limit);
        Pointers {
            hits,
            more,
            late: if more { 0 } else { self.written.bytes() - read.into_inner() },
            left_out: self.left_out(unread),
            stopped_ns: 0,
        }
    }

    /// Whether an anonymous mapping has more in RAM than is copied of one without blocks:
    /// then it is worth to know which of them have some.
    pub fn may_spare_a_copy(&self) -> bool {
        let anonymous = self.written.areas.iter().filter(|a| a.kind == AreaKind::Anonymous);
        anonymous.map(|a| size(&self.written.of(a))).any(|bytes| bytes > SMALL_AREA)
    }

    /// Whether there is room for the copy that [`Scan::leaks`] makes of `heap`.
    pub fn has_room_for(&self, heap: Heap) -> bool {
        let bytes = self.areas_of(heap).map(|a| size(&self.written.of(a))).sum();
        bytes <= MAX_COPY_BYTES && enough_memory_for(bytes).is_ok()
    }

    /// Whether a part of `heap` is swapped out, which that copy lacks.
    pub fn is_swapped(&self, heap: Heap) -> bool {
        self.areas_of(heap).any(|a| self.written.is_swapped(a))
    }

    fn areas_of<'b>(&'b self, heap: Heap<'b>) -> impl Iterator<Item = &'b Area> {
        self.written.areas.iter().filter(move |a| heap.is_in(a))
    }

    /// Reads what a leak scan needs, `heap` telling where the blocks are. What is
    /// made of it ([`LeakScan::reachability`]) reads nothing of the program, which
    /// may go on by then.
    ///
    /// The mappings that hold blocks are copied, to follow the pointers in the
    /// blocks that are reached. So is what shows which words the program left
    /// behind: malloc's records, the stacks, and what the threads keep beside
    /// them. Of other memory, which can be far more than there is room for, every
    /// word counts, and those that point at none of the mappings with blocks are
    /// not kept.
    pub fn leaks(&self, heap: Heap) -> Result<LeakScan, NotMade> {
        let (in_heap, others): (Vec<&Area>, Vec<&Area>) = self.written.areas.iter().partition(|a| heap.is_in(a));
        let heap_bytes: u64 = in_heap.iter().map(|a| size(&self.written.of(a))).sum();
        if heap_bytes > MAX_COPY_BYTES {
            return Err(NotMade::Failed(format!(
                "its heap has {} in RAM, and memlive can copy {} at most to look for leaks",
                format_size(heap_bytes),
                format_size(MAX_COPY_BYTES)
            )));
        }
        let mut copied: Vec<(u64, u64)> = in_heap.iter().flat_map(|a| self.written.of(a)).collect();
        let mut whole: Vec<(u64, u64)> = in_heap.iter().map(|a| (a.start, a.end)).collect();
        // What is read through: where variables can be, and other memory.
        let (mut copy_bytes, mut data, mut others_ranges) = (heap_bytes, Vec::new(), Vec::new());
        for a in others {
            let ranges = self.written.of(a);
            let bytes = size(&ranges);
            let is_a_threads = |t: &StoppedThread| [t.sp(), t.tp].iter().any(|at| (a.start..a.end).contains(at));
            let of_threads = || self.threads.iter().any(is_a_threads);
            let may_have_records = a.kind != AreaKind::Other && (bytes <= SMALL_AREA || of_threads());
            if may_have_records && copy_bytes + bytes <= MAX_COPY_BYTES {
                copy_bytes += bytes;
                copied.extend(ranges);
                whole.push((a.start, a.end));
            } else if may_have_variables(self.maps, a) {
                data.extend(ranges);
            } else {
                others_ranges.extend(ranges);
            }
        }
        whole.sort_unstable();
        copied.sort_unstable();
        enough_memory_for(copy_bytes).map_err(NotMade::Failed)?;
        let root_bytes = size(&data) + size(&others_ranges);
        let progress = Progress::new(copy_bytes + root_bytes, self.deadline);
        let mut image = MemoryImage::with_room(copied);
        image.areas = self.written.areas.clone();
        image.guards = self.written.guards.clone();
        image.threads = self.threads.iter().map(thread).collect();
        let mut unread = fill(&mut image, self.memory, PART, &progress);
        let heap = Mappings(in_heap.iter().map(|a| (a.start, a.end)).collect());
        let (span, data) = (heap.span(), Mappings(data));
        let parts = [&data.0, &others_ranges].into_iter().flat_map(|ranges| cut(ranges.iter().copied(), PART as u64));
        let found = Mutex::new(Elsewhere::default());
        // Most words are far from every block.
        let may_point = |w| span.contains(&w) && heap.hold(w);
        unread += self.read_through(parts.collect(), |part, len| {
            let of_data = part.ranges.first().is_some_and(|r| data.hold(r.0));
            part.add_to(&found, if of_data { (MOST_PLACED, PIECE) } else { (0, PART as u64) }, may_point);
            progress.read(len)
        });
        if !progress.all_read() {
            return Err(NotMade::TooSlow(copy_bytes + root_bytes));
        }
        let elsewhere = found.into_inner().unwrap_or_else(|poisoned| poisoned.into_inner());
        let files = self.maps.iter().filter(|v| v.is_file_backed()).cloned().collect();
        Ok(LeakScan { image, whole, elsewhere, root_bytes, heap, files, left_out: self.left_out(unread) })
    }

    /// What a scan did not look at, of which so many bytes could not be read.
    fn left_out(&self, unreadable: u64) -> LeftOut {
        LeftOut { swapped: size(&self.written.swapped), unreadable, unknown: self.written.unknown }
    }

    /// Reads `parts` of the memory and hands each to `f`, with its size, on
    /// several threads, until `f` breaks off. Returns how many bytes could not
    /// be read.
    fn read_through(&self, parts: Vec<Vec<(u64, u64)>>, f: impl Fn(Words<'_>, u64) -> ControlFlow<()> + Sync) -> u64 {
        let unread = AtomicU64::new(0);
        share(parts, || {
            let mut buf = Vec::new();
            let (unread, f) = (&unread, &f);
            move |ranges: Vec<(u64, u64)>| {
                let len: u64 = ranges.iter().map(|r| r.1 - r.0).sum();
                buf.resize(buf.len().max(len as usize), 0);
                let bytes = &mut buf[..len as usize];
                unread.fetch_add(self.memory.read_ranges(&ranges, bytes), Ordering::Relaxed);
                f(Words { ranges: &ranges, bytes }, len)
            }
        });
        unread.into_inner()
    }
}

/// Whether variables of the program or of a library can lie in `a`, one of its
/// mappings `maps`: in what a file was mapped for, or in the memory right after
/// that, where those are that start as zeros.
fn may_have_variables(maps: &[Vma], a: &Area) -> bool {
    let mut i = maps.partition_point(|v| v.end <= a.start);
    // That memory is cut up where the program protects a part of it.
    while i > 0 && maps.get(i).is_some_and(|v| v.is_anonymous() && maps[i - 1].end == v.start) {
        i -= 1;
    }
    maps.get(i).is_some_and(|v| v.is_file_backed() && !v.perms.shared)
}

/// The words of a part of the program's memory.
struct Words<'a> {
    ranges: &'a [(u64, u64)],
    /// Those at `ranges`, one after the other.
    bytes: &'a [u8],
}

impl Words<'_> {
    /// Adds those that may point at blocks to the ones that were found `elsewhere`:
    /// with their places, if there are fewer than `most` such so far, or else as a
    /// list for each piece of `size` bytes.
    fn add_to(&self, elsewhere: &Mutex<Elsewhere>, (most, size): (usize, u64), may_point: impl Fn(u64) -> bool) {
        let elsewhere = || elsewhere.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if elsewhere().words.len() < most {
            let mut here = Vec::new();
            self.for_each(|at, w| here.extend(may_point(w).then_some((at, w))));
            return elsewhere().words.append(&mut here);
        }
        // The lock is not held meanwhile: sorting takes longer than reading.
        let mut pieces = Vec::new();
        self.for_each_piece(size, |piece| {
            let (mut first, mut last, mut words) = (None, 0, Vec::new());
            piece.for_each(|at, w| {
                if may_point(w) {
                    first.get_or_insert(at);
                    last = at;
                    words.push(w);
                }
            });
            // Each once: a table can point at the same few blocks all over.
            words.sort_unstable();
            words.dedup();
            pieces.extend(first.map(|first| Piece { first, last, words: words.into() }));
        });
        elsewhere().pieces.append(&mut pieces);
    }

    /// Hands `f` the words of each range, in pieces of `size` bytes and a last one.
    fn for_each_piece(&self, size: u64, mut f: impl FnMut(Words<'_>)) {
        let mut bytes = self.bytes;
        for &(start, end) in self.ranges {
            for start in (start..end).step_by(size as usize) {
                let range = (start, end.min(start + size));
                let (here, rest) = bytes.split_at((range.1 - range.0) as usize);
                f(Words { ranges: &[range], bytes: here });
                bytes = rest;
            }
        }
    }

    /// Hands each aligned word, with its address, to `f`.
    fn for_each(&self, mut f: impl FnMut(u64, u64)) {
        let mut bytes = self.bytes;
        for &(start, end) in self.ranges {
            let (here, rest) = bytes.split_at((end - start) as usize);
            for (at, w) in (start..).step_by(8).zip(here.as_chunks::<8>().0) {
                f(at, u64::from_le_bytes(*w));
            }
            bytes = rest;
        }
    }
}

/// Some of a program's mappings, `[start, end)`, in address order.
#[derive(Debug, Default)]
struct Mappings(Vec<(u64, u64)>);

impl Mappings {
    /// From the start of the first to the end of the last.
    fn span(&self) -> std::ops::Range<u64> {
        self.0.first().map_or(0, |m| m.0)..self.0.last().map_or(0, |m| m.1)
    }

    /// Whether `at` lies in one of them.
    fn hold(&self, at: u64) -> bool {
        self.0.get(self.0.partition_point(|m| m.1 <= at)).is_some_and(|m| m.0 <= at)
    }
}

/// What a leak scan read of a program while nothing changed it.
#[derive(Debug, Default)]
pub(crate) struct LeakScan {
    /// The mappings that hold blocks, and those that tell what the program left
    /// behind.
    image: MemoryImage,
    /// Where these mappings are, `[start, end)`, in address order.
    whole: Vec<(u64, u64)>,
    /// The words of its other memory that point into the mappings with blocks,
    /// and the bytes of that memory.
    elsewhere: Elsewhere,
    root_bytes: u64,
    /// The mappings that held blocks, or could, as far as was known by then.
    heap: Mappings,
    /// The mappings of files.
    files: Vec<Vma>,
    left_out: LeftOut,
}

impl LeakScan {
    /// Walks the heap in what was read, which must have all of it
    /// ([`Scan::has_room_for`]). The program had the mappings `maps` and `threads` then.
    pub fn walk(&self, maps: &[Vma], threads: &[StoppedThread], glibc: &Glibc) -> anyhow::Result<HeapWalk> {
        walk_copied(&self.image, &self.whole, maps, threads, glibc)
    }

    /// Which blocks of `heap` the program can still reach, and what keeps them,
    /// `heap` being that of the moment the memory was read. The program's
    /// variables are named by `finder`.
    pub fn reachability(mut self, heap: &KnownHeap, finder: Option<&dyn VariableFinder>) -> Reachability {
        // What points into the other mappings was not looked for in all of the
        // memory: a block that turned out to lie in one counts as reached.
        self.elsewhere.not_looked_for = heap.blocks.iter().map(|b| b.0).filter(|&at| !self.heap.hold(at)).collect();
        let names = |at: &[u64]| {
            let files: Vec<MappedFile> = self.files.iter().filter_map(MappedFile::of).collect();
            let mut names = finder.map(|finder| finder.variables(at, &files)).unwrap_or_default();
            let name = |v: &Vma| Arc::from(v.display_name().trim_end_matches(" (deleted)"));
            names.files.extend(self.files.iter().map(|v| (v.start, v.end, name(v))));
            names
        };
        let found = reach(&self.image, self.elsewhere, heap, names);
        Reachability { root_bytes: found.root_bytes + self.root_bytes, left_out: self.left_out, ..found }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::parse_maps;
    use mlv_core::leaks::image::{Area, AreaKind};
    use mlv_core::leaks::keepers::Keeper;
    use mlv_core::pages::PAGE_SIZE;
    use mlv_core::symbols::{DataNames, Variable};
    use std::collections::BTreeMap;
    use std::time::Duration;

    const DATA: u64 = 0x10_0000_0000;
    const HEAP: u64 = 0x20_0000_0000;

    /// Memory of zeros but for a few words, some pages of which cannot be
    /// read.
    #[derive(Default)]
    struct Fake {
        words: BTreeMap<u64, u64>,
        refused: Vec<u64>,
    }

    impl Bytes for Fake {
        fn read_ranges(&self, ranges: &[(u64, u64)], room: &mut [u8]) -> u64 {
            room.fill(0);
            let (mut at, mut unread) = (0, 0);
            for &(start, end) in ranges {
                for (word, value) in self.words.range(start..end) {
                    let i = at + (word - start) as usize;
                    room[i..i + 8].copy_from_slice(&value.to_le_bytes());
                }
                unread += PAGE_SIZE * self.refused.iter().filter(|p| (start..end).contains(p)).count() as u64;
                at += (end - start) as usize;
            }
            unread
        }
    }

    /// A program that wrote 64 MiB of data and 1 MiB of heap.
    fn written() -> Written {
        let area = |start, end, kind| Area { start, end, kind };
        let (data, heap) = ((DATA, DATA + (64 << 20)), (HEAP, HEAP + (1 << 20)));
        Written {
            areas: vec![area(data.0, data.1, AreaKind::Other), area(heap.0, heap.1, AreaKind::Brk)],
            ranges: vec![data, heap],
            swapped: vec![(HEAP + (2 << 20), HEAP + (2 << 20) + 3 * PAGE_SIZE)],
            ..Written::default()
        }
    }

    /// The pointers found are the first in address order, however many threads
    /// read, and the result says whether there are more, and what was left out.
    #[test]
    fn the_first_pointers_are_listed() {
        let written = written();
        let step = 5 << 20;
        let words = (0..12).map(|i| (DATA + i * step, HEAP + 0x40 + i)).collect();
        let memory = Fake { words, refused: vec![DATA + (9 << 20)] };
        let scan = Scan { maps: &[], written: &written, memory: &memory, threads: &[], deadline: None };
        let at = |found: &Pointers| found.hits.iter().map(|h| h.holder.clone()).collect::<Vec<_>>();
        let expected: Vec<Holder> = (0..12).map(|i| Holder::Memory(DATA + i * step)).collect();
        for (limit, more) in [(5, true), (11, true), (12, false), (100, false)] {
            let found = scan.who_points(HEAP + 0x40, HEAP + 0x80, limit);
            assert_eq!(at(&found), expected[..limit.min(12)], "{limit}");
            assert_eq!((found.more, found.late), (more, 0), "{limit}");
            assert_eq!(found.left_out.swapped, 3 * PAGE_SIZE);
        }
        let found = scan.who_points(HEAP + 0x40, HEAP + 0x80, 100);
        assert_eq!(found.left_out.unreadable, PAGE_SIZE);
    }

    /// A program is not kept waiting past the deadline. The pointers found by
    /// then are listed, with how much was not searched. A leak scan of a part
    /// of the memory would call blocks leaked that the rest points to: there is
    /// none then.
    #[test]
    fn a_scan_ends_at_its_deadline() {
        let written = written();
        let memory = Fake { words: BTreeMap::from([(DATA + 0x100, HEAP + 0x40)]), refused: Vec::new() };
        let now = Some(Instant::now());
        let scan = Scan { maps: &[], written: &written, memory: &memory, threads: &[], deadline: now };
        let found = scan.who_points(HEAP + 0x40, HEAP + 0x80, 100);
        assert_eq!(found.hits.len(), 1);
        // Each thread reads the part it has taken.
        assert!(found.late >= 60 << 20 && found.late < 65 << 20, "{}", found.late);
        assert!(!found.more);
        let blocks = [(HEAP + 0x40, HEAP + 0x80), (HEAP + 0x100, HEAP + 0x140)];
        match scan.leaks(Heap::In(&blocks)) {
            Err(NotMade::TooSlow(bytes)) => assert_eq!(bytes, 65 << 20),
            other => panic!("{:?}", other.err()),
        }
        let scan = Scan { deadline: Some(Instant::now() + Duration::from_secs(600)), ..scan };
        let found = scan.leaks(Heap::In(&blocks)).expect("there is time").reachability(&blocks.to_vec().into(), None);
        assert_eq!((found.unreachable, found.left_out.swapped), (vec![blocks[1]], 3 * PAGE_SIZE));
    }

    /// A table of 256 bytes at a place in the program's data.
    struct Table(u64);

    impl VariableFinder for Table {
        fn variables(&self, _: &[u64], files: &[MappedFile]) -> DataNames {
            let path = files[0].path.as_str().into();
            let table = Variable { name: "table".into(), start: self.0, end: self.0 + 256, path };
            DataNames { variables: vec![table], files: Vec::new() }
        }
    }

    /// Data that is too large to copy is read through, and a pointer in it has
    /// its place: it is named after the variable there, or else after the file.
    #[test]
    fn a_pointer_in_large_data_has_its_place() {
        let written = written();
        let (table, other) = (DATA + (40 << 20), DATA + (50 << 20));
        let blocks = [0x40, 0x80, 0xc0].map(|at| (HEAP + at, HEAP + at + 0x20));
        let words = [(table + 8, blocks[0].0), (other, blocks[1].0), (table + 256, blocks[2].0)];
        let memory = Fake { words: words.into(), refused: Vec::new() };
        let maps = parse_maps(&format!("{DATA:x}-{:x} rw-p 0 08:01 7 /usr/bin/app\n", DATA + (64 << 20))).unwrap();
        let scan = Scan { maps: &maps, written: &written, memory: &memory, threads: &[], deadline: None };
        let read = scan.leaks(Heap::In(&blocks)).unwrap();
        let found = read.reachability(&blocks.to_vec().into(), Some(&Table(table)));
        let path: Arc<str> = "/usr/bin/app".into();
        let table = Keeper::Variable { name: "table".into(), path: path.clone(), start: table, end: table + 256 };
        let mut kept: Vec<_> = found.keepers.kept.iter().map(|k| (k.keeper.clone(), k.at, k.all.blocks)).collect();
        kept.sort_by_key(|k| k.2);
        assert_eq!(kept, [(table, Some(words[0].0), 1), (Keeper::Data { path }, Some(words[2].0), 2)]);
    }

    /// Where nobody knows the blocks, the copy has all the memory that malloc can have
    /// them in, and what it keeps its records in. Whether it can have all of that is
    /// known before.
    #[test]
    fn a_heap_that_nobody_knows_is_copied_whole() {
        const MIB: u64 = 1 << 20;
        let (data, large, heap) =
            ((DATA, DATA + 64 * MIB), (DATA + 128 * MIB, DATA + 160 * MIB), (HEAP, HEAP + 8 * MIB));
        let written = |large: (u64, u64), swapped: Vec<(u64, u64)>| {
            let area = |(start, end), kind| Area { start, end, kind };
            let kinds = [(data, AreaKind::Other), (large, AreaKind::Anonymous), (heap, AreaKind::Brk)];
            let areas = kinds.map(|(range, kind)| area(range, kind)).to_vec();
            Written { areas, ranges: vec![data, large, heap], swapped, ..Written::default() }
        };
        let memory = Fake::default();
        let (block, records) = ([(HEAP + 0x40, HEAP + 0x80)], [(DATA + MIB, DATA + 2 * MIB)]);
        let wrote = written(large, Vec::new());
        let scan = |written| Scan { maps: &[], written, memory: &memory, threads: &[], deadline: None };
        let whole = |heap| scan(&wrote).leaks(heap).unwrap().whole;
        assert_eq!(whole(Heap::In(&block)), [heap]);
        assert_eq!(whole(Heap::Unknown(&[])), [large, heap]);
        assert_eq!(whole(Heap::Unknown(&records)), [data, large, heap]);
        let asked = |large, swapped: Vec<(u64, u64)>| {
            let written = &written(large, swapped);
            let scan = Scan { maps: &[], written, memory: &memory, threads: &[], deadline: None };
            (scan.has_room_for(Heap::Unknown(&[])), scan.is_swapped(Heap::Unknown(&[])))
        };
        let page = |at| vec![(at, at + PAGE_SIZE)];
        assert_eq!([DATA, large.0, HEAP + 7 * MIB].map(|at| asked(large, page(at)).1), [false, true, true]);
        assert_eq!(asked(large, Vec::new()), (true, false));
        assert_eq!(asked((large.0, large.0 + MAX_COPY_BYTES), Vec::new()), (false, false));
    }

    /// Where each word is takes room, which has its limit. Beyond it, each piece of
    /// a range has a list of its words, and one of no such word has none.
    #[test]
    fn places_are_kept_up_to_a_limit() {
        let found = Mutex::new(Elsewhere::default());
        let add = |ranges: &[(u64, u64)], words: &[u64], how| {
            let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
            Words { ranges, bytes: &bytes }.add_to(&found, how, |w| w >= 100);
        };
        add(&[(0, 32)], &[1, 100, 100, 200], (2, 32));
        add(&[(32, 88), (96, 128)], &[2, 200, 100, 200, 3, 4, 300, 5, 6, 7, 8], (2, 32));
        add(&[(160, 176), (192, 208)], &[400, 100, 9, 100], (0, 1024));
        let found = found.into_inner().unwrap();
        assert_eq!(found.words, [(8, 100), (16, 100), (24, 200)]);
        let piece = |first, last, words: &[u64]| Piece { first, last, words: words.into() };
        let of_range = [piece(40, 56, &[100, 200]), piece(80, 80, &[300])];
        let of_others = [piece(160, 168, &[100, 400]), piece(200, 200, &[100])];
        assert_eq!(found.pieces.iter().collect::<Vec<_>>(), of_range.iter().chain(&of_others).collect::<Vec<_>>());
    }

    /// Variables lie in what a file was mapped for, and right after it, also
    /// where the program protects a part of that.
    #[test]
    fn variables_lie_in_files_and_right_after_them() {
        let maps = parse_maps(
            "10000-11000 r--p 0 08:01 7 /usr/bin/app
             11000-12000 rw-p 1000 08:01 7 /usr/bin/app
             12000-13000 rw-p 0 00:00 0
             13000-14000 r--p 0 00:00 0
             14000-15000 rw-p 0 00:00 0
             20000-30000 rw-p 0 00:00 0
             40000-50000 rw-s 0 08:01 9 /var/lib/shared
             50000-51000 rw-p 0 00:00 0
             60000-70000 rw-p 0 00:00 0 [heap]",
        )
        .unwrap();
        let has = |start: u64, end: u64| may_have_variables(&maps, &Area { start, end, kind: AreaKind::Other });
        let places = [(0x11000, 0x13000), (0x14000, 0x15000), (0x20000, 0x30000), (0x40000, 0x50000)];
        assert_eq!(places.map(|(start, end)| has(start, end)), [true, true, false, false]);
        assert_eq!([has(0x50000, 0x51000), has(0x60000, 0x70000), has(0x80000, 0x81000)], [false; 3]);
    }
}
