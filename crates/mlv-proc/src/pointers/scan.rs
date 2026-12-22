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
//! blocks.

use std::ops::ControlFlow;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use mlv_core::leaks::image::{Area, AreaKind, MemoryImage, cut};
use mlv_core::leaks::{KnownHeap, reach};
use mlv_core::pointers::{Holder, PointerHit, Pointers, Reachability};
use mlv_core::search::LeftOut;
use mlv_core::units::format_size;

use crate::exit_copy::MAX_COPY_BYTES;
use crate::stop::StoppedThread;
use crate::written::{Bytes, PART, Progress, Written, enough_memory_for, fill, share, thread};

/// A mapping without blocks is copied for a leak scan up to this much of it in
/// RAM: more than malloc's own records, or a thread's stack, take as a rule.
const SMALL_AREA: u64 = 16 << 20;

/// What a scan goes through.
pub(crate) struct Scan<'a> {
    pub written: &'a Written,
    pub memory: &'a dyn Bytes,
    pub threads: &'a [StoppedThread],
    /// When it has to end, if the program waits for it.
    pub deadline: Option<Instant>,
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

    /// Reads what a leak scan needs, with `blocks` (`[start, end)`, in address
    /// order) as those known: they tell where the heap is. What is made of it
    /// ([`LeakScan::reachability`]) reads nothing of the program, which may go
    /// on by then.
    ///
    /// The mappings that hold blocks are copied, to follow the pointers in the
    /// blocks that are reached. So is what shows which words the program left
    /// behind: malloc's records, and the stacks. Of other memory, which can be
    /// far more than there is room for, every word counts, and those that point
    /// at none of the mappings with blocks are not kept.
    pub fn leaks(&self, blocks: &[(u64, u64)]) -> Result<LeakScan, NotMade> {
        let size = |ranges: &[(u64, u64)]| ranges.iter().map(|r| r.1 - r.0).sum::<u64>();
        let holds_blocks = |a: &Area| {
            let first = blocks.partition_point(|b| b.1 <= a.start);
            blocks.get(first).is_some_and(|b| b.0 < a.end)
        };
        let (heap, others): (Vec<&Area>, Vec<&Area>) = self.written.areas.iter().partition(|a| holds_blocks(a));
        let heap_bytes: u64 = heap.iter().map(|a| size(&self.written.of(a))).sum();
        if heap_bytes > MAX_COPY_BYTES {
            return Err(NotMade::Failed(format!(
                "its heap has {} in RAM, and memlive can copy {} at most to look for leaks",
                format_size(heap_bytes),
                format_size(MAX_COPY_BYTES)
            )));
        }
        let mut copied: Vec<(u64, u64)> = heap.iter().flat_map(|a| self.written.of(a)).collect();
        let (mut copy_bytes, mut read_through) = (heap_bytes, Vec::new());
        for a in others {
            let ranges = self.written.of(a);
            let bytes = size(&ranges);
            let has_a_stack = || self.threads.iter().any(|t| (a.start..a.end).contains(&t.sp()));
            let may_have_records = a.kind != AreaKind::Other && (bytes <= SMALL_AREA || has_a_stack());
            if may_have_records && copy_bytes + bytes <= MAX_COPY_BYTES {
                copy_bytes += bytes;
                copied.extend(ranges);
            } else {
                read_through.extend(ranges);
            }
        }
        copied.sort_unstable();
        enough_memory_for(copy_bytes).map_err(NotMade::Failed)?;
        let root_bytes = size(&read_through);
        let progress = Progress::new(copy_bytes + root_bytes, self.deadline);
        let mut image = MemoryImage::with_room(copied);
        image.areas = self.written.areas.clone();
        image.guards = self.written.guards.clone();
        image.threads = self.threads.iter().map(thread).collect();
        let mut unread = fill(&mut image, self.memory, PART, &progress);
        let heap = Mappings(heap.iter().map(|a| (a.start, a.end)).collect());
        let span = heap.span();
        let words = Mutex::new(Vec::new());
        unread += self.read_through(cut(read_through, PART as u64).collect(), |part, len| {
            let mut here = Vec::new();
            part.for_each(|_, w| {
                // Most words are far from every block.
                if span.contains(&w) && heap.hold(w) {
                    here.push(w);
                }
            });
            // Each once: a table can point at the same few blocks all over.
            here.sort_unstable();
            here.dedup();
            words.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).append(&mut here);
            progress.read(len)
        });
        if !progress.all_read() {
            return Err(NotMade::TooSlow(copy_bytes + root_bytes));
        }
        let words = words.into_inner().unwrap_or_else(|poisoned| poisoned.into_inner());
        Ok(LeakScan { image, words, root_bytes, heap, left_out: self.left_out(unread) })
    }

    /// What a scan did not look at, of which so many bytes could not be read.
    fn left_out(&self, unreadable: u64) -> LeftOut {
        LeftOut { swapped: self.written.swapped, unreadable, unknown: self.written.unknown }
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

/// The words of a part of the program's memory.
struct Words<'a> {
    ranges: &'a [(u64, u64)],
    /// Those at `ranges`, one after the other.
    bytes: &'a [u8],
}

impl Words<'_> {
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
    /// The words of its other memory that point into the mappings with blocks,
    /// and the bytes of that memory.
    words: Vec<u64>,
    root_bytes: u64,
    /// The mappings that held blocks as far as was known by then.
    heap: Mappings,
    left_out: LeftOut,
}

impl LeakScan {
    /// Which blocks of `heap` the program can still reach, `heap` being that of
    /// the moment the memory was read.
    pub fn reachability(mut self, heap: &KnownHeap) -> Reachability {
        // What points into the other mappings was not looked for in all of the
        // memory: a block that turned out to lie in one counts as reached.
        self.words.extend(heap.blocks.iter().map(|b| b.0).filter(|&at| !self.heap.hold(at)));
        let found = reach(&self.image, &self.words, heap);
        Reachability { root_bytes: found.root_bytes + self.root_bytes, left_out: self.left_out, ..found }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mlv_core::leaks::image::{Area, AreaKind};
    use mlv_core::pages::PAGE_SIZE;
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
            swapped: 3 * PAGE_SIZE,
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
        let scan = Scan { written: &written, memory: &memory, threads: &[], deadline: None };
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
        let scan = Scan { written: &written, memory: &memory, threads: &[], deadline: now };
        let found = scan.who_points(HEAP + 0x40, HEAP + 0x80, 100);
        assert_eq!(found.hits.len(), 1);
        // Each thread reads the part it has taken.
        assert!(found.late >= 60 << 20 && found.late < 65 << 20, "{}", found.late);
        assert!(!found.more);
        let blocks = [(HEAP + 0x40, HEAP + 0x80), (HEAP + 0x100, HEAP + 0x140)];
        match scan.leaks(&blocks) {
            Err(NotMade::TooSlow(bytes)) => assert_eq!(bytes, 65 << 20),
            other => panic!("{:?}", other.err()),
        }
        let scan = Scan { deadline: Some(Instant::now() + Duration::from_secs(600)), ..scan };
        let found = scan.leaks(&blocks).expect("there is time").reachability(&blocks.to_vec().into());
        assert_eq!((found.unreachable, found.left_out.swapped), (vec![blocks[1]], 3 * PAGE_SIZE));
    }
}
