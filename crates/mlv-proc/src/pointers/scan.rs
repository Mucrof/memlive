//! The scans for pointers themselves, over what a program wrote in its memory
//! and its threads' registers, whoever holds the program still.
//!
//! The memory scanned is all that the program can have written (see
//! `written`): its data and zero-initialized data, the heap, thread stacks,
//! anonymous memory. Of a thread stack only the part in use counts as a root,
//! from the thread's stack pointer up (with the 128 bytes below it that
//! functions may use without moving it); below lies stale data of returned
//! calls. The rings of memlive's own preload agent are left out: they hold the
//! addresses of blocks the program allocated, and would keep every block
//! reachable.
//!
//! A program that runs waits meanwhile, so a scan of it has a deadline. What
//! the search for pointers into a range found by then is true, if not all
//! there is. A leak scan needs all of the memory: from a part of it, blocks
//! that the rest points at would look leaked.

use std::ops::ControlFlow;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use mlv_core::leaks::image::{MemoryImage, cut};
use mlv_core::pointers::{Holder, PointerHit, Pointers, Reachability, block_containing, mark};
use mlv_core::search::LeftOut;
use mlv_core::units::format_size;

use crate::exit_copy::MAX_COPY_BYTES;
use crate::stop::StoppedThread;
use crate::written::{Bytes, PART, Progress, Written, enough_memory_for, fill, share};

/// Below the stack pointer, functions may use this much without moving it
/// (the red zone of the x86-64 System V ABI).
const RED_ZONE: u64 = 128;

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

    /// Reads the roots, and the memory that holds `blocks` (`[start, end)`,
    /// sorted and disjoint). What is made of them ([`LeakScan::reachability`])
    /// reads nothing of the program, which may go on by then.
    pub fn leaks(&self, blocks: &[(u64, u64)]) -> Result<LeakScan, NotMade> {
        let (lo, hi) = match (blocks.first(), blocks.last()) {
            (Some(f), Some(l)) => (f.0, l.1),
            _ => return Ok(LeakScan::default()),
        };
        // Mappings holding blocks are copied, to follow the pointers inside
        // reachable blocks; the others are roots.
        let (mut heap, mut roots) = (Vec::new(), Vec::new());
        for a in &self.written.areas {
            let i = blocks.partition_point(|&(_, e)| e <= a.start);
            let holds_blocks = blocks.get(i).is_some_and(|&(s, _)| s < a.end);
            let (into, from) = match holds_blocks {
                true => (&mut heap, a.start),
                false => (&mut roots, self.in_use_from(a.start, a.end)),
            };
            let first = self.written.ranges.partition_point(|r| r.1 <= from);
            let ranges = self.written.ranges[first..].iter().take_while(|r| r.0 < a.end);
            into.extend(ranges.map(|&(s, e)| (s.max(from), e.min(a.end))));
        }
        let size = |ranges: &[(u64, u64)]| ranges.iter().map(|r| r.1 - r.0).sum::<u64>();
        let (heap_bytes, root_bytes) = (size(&heap), size(&roots));
        if heap_bytes > MAX_COPY_BYTES {
            return Err(NotMade::Failed(format!(
                "its heap has {} in RAM, and memlive can copy {} at most to look for leaks",
                format_size(heap_bytes),
                format_size(MAX_COPY_BYTES)
            )));
        }
        enough_memory_for(heap_bytes).map_err(NotMade::Failed)?;
        let progress = Progress::new(heap_bytes + root_bytes, self.deadline);
        let mut image = MemoryImage::with_room(heap);
        let mut unread = fill(&mut image, self.memory, PART, &progress);
        let words = Mutex::new(self.threads.iter().flat_map(|t| t.regs).collect::<Vec<u64>>());
        unread += self.read_through(cut(roots, PART as u64).collect(), |part, len| {
            let mut here = Vec::new();
            part.for_each(|_, w| {
                if w >= lo && w < hi {
                    here.push(w);
                }
            });
            words.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).append(&mut here);
            progress.read(len)
        });
        if !progress.all_read() {
            return Err(NotMade::TooSlow(heap_bytes + root_bytes));
        }
        Ok(LeakScan {
            roots: words.into_inner().unwrap_or_else(|poisoned| poisoned.into_inner()),
            root_bytes,
            image,
            left_out: self.left_out(unread),
        })
    }

    /// What a scan did not look at, of which so many bytes could not be read.
    fn left_out(&self, unreadable: u64) -> LeftOut {
        LeftOut { swapped: self.written.swapped, unreadable, unknown: self.written.unknown }
    }

    /// From where `[start, end)` counts as roots: of a thread stack the part
    /// in use, from the stack pointer up. glibc 2.42 and later mark the guard
    /// pages of thread stacks in place, so the kernel merges stacks that lie
    /// next to each other into one mapping: then the scan starts at the lowest
    /// stack pointer in it, and covers every thread's stack and control block
    /// above (with the unused parts of the higher stacks, which only makes the
    /// scan more conservative).
    fn in_use_from(&self, start: u64, end: u64) -> u64 {
        match self.threads.iter().map(|t| t.sp()).filter(|sp| (start..end).contains(sp)).min() {
            Some(sp) => (sp.saturating_sub(RED_ZONE) & !7).max(start),
            None => start,
        }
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

/// What a leak scan read of a program while nothing changed it.
#[derive(Default)]
pub(crate) struct LeakScan {
    /// The words of the roots that point between the first block and the
    /// last, and every register.
    roots: Vec<u64>,
    root_bytes: u64,
    /// The mappings that hold blocks.
    image: MemoryImage,
    left_out: LeftOut,
}

impl LeakScan {
    /// Which of `blocks`, those given to [`Scan::leaks`], the roots reach.
    pub fn reachability(self, blocks: &[(u64, u64)]) -> Reachability {
        let LeakScan { roots, root_bytes, image, left_out } = self;
        let mut out = Reachability { blocks: blocks.len(), root_bytes, left_out, ..Reachability::default() };
        let mut block_bytes = 0u64;
        let reached = mark(blocks, roots, |i| {
            let (s, e) = blocks[i];
            block_bytes += e - s;
            let mut words = Vec::with_capacity(((e - s) / 8) as usize);
            image.for_each_word(s, e, |_, w| words.push(w));
            words
        });
        out.block_bytes = block_bytes;
        out.reachable = reached.iter().filter(|r| **r).count();
        out.unreachable = blocks.iter().zip(&reached).filter(|(_, r)| !**r).map(|(b, _)| *b).collect();
        debug_assert!(out.unreachable.iter().all(|b| block_containing(blocks, b.0).is_some()));
        out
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
        let Ok(copied) = scan.leaks(&blocks) else { panic!("there is time") };
        let found = copied.reachability(&blocks);
        assert_eq!((found.unreachable, found.left_out.swapped), (vec![blocks[1]], 3 * PAGE_SIZE));
    }
}
