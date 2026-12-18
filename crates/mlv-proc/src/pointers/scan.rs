//! The scans for pointers themselves, over any reader of a program's memory,
//! its mappings and its threads' registers, whoever holds the program still.
//!
//! The memory scanned is every mapping the program can write: its data and
//! zero-initialized data, the heap, thread stacks, anonymous memory. Of a
//! thread stack only the part in use counts as a root, from the thread's
//! stack pointer up (with the 128 bytes below it that functions may use
//! without moving it); below lies stale data of returned calls. The rings
//! of memlive's own preload agent are left out: they hold the addresses of
//! blocks the program allocated, and would keep every block reachable.

use mlv_core::memory::MemoryReader;
use mlv_core::pointers::{Holder, PointerHit, Reachability, block_containing, mark};
use mlv_core::vma::Vma;

use crate::stop::StoppedThread;

/// Memory is read in pieces of this size.
const PIECE: usize = 1 << 20;
/// The heap is held in memory during a leak scan; larger ones are refused.
const MAX_HEAP_BYTES: u64 = 1 << 30;
/// Below the stack pointer, functions may use this much without moving it
/// (the red zone of the x86-64 System V ABI).
const RED_ZONE: u64 = 128;

/// Mappings that may hold pointers: those the program can write, except
/// the kernel's pages and the agent's rings.
fn writable(maps: &[Vma]) -> impl Iterator<Item = &Vma> {
    maps.iter().filter(|v| {
        v.perms.read && v.perms.write && !v.is_the_agents() && !v.name.as_deref().is_some_and(|n| n.starts_with("[v"))
    })
}

/// The part of `v` worth scanning as roots: of a thread stack, the part in
/// use, from the stack pointer up. glibc 2.42 and later mark the guard
/// pages of thread stacks in place, so the kernel merges stacks that lie
/// next to each other into one mapping: then the scan starts at the lowest
/// stack pointer in it, and covers every thread's stack and control block
/// above (with the unused parts of the higher stacks, which only makes the
/// scan more conservative).
fn live_part(v: &Vma, threads: &[StoppedThread]) -> (u64, u64) {
    match threads.iter().map(|t| t.sp()).filter(|&sp| v.contains(sp)).min() {
        Some(sp) => (sp.saturating_sub(RED_ZONE).max(v.start), v.end),
        None => (v.start, v.end),
    }
}

/// Reads `[start, end)` piece by piece and hands each aligned word, with
/// its address, to `f`. Pages that cannot be read (guard pages) are
/// skipped.
fn for_each_word(mem: &dyn MemoryReader, start: u64, end: u64, mut f: impl FnMut(u64, u64)) {
    let mut buf = vec![0u8; PIECE];
    let mut pos = start & !7;
    while pos < end {
        let len = (end - pos).min(PIECE as u64) as usize;
        let n = match mem.read(pos, &mut buf[..len]) {
            Ok(n) if n > 0 => n,
            // Skip the page that failed.
            _ => {
                pos = (pos | 0xfff) + 1;
                continue;
            }
        };
        for (k, w) in buf[..n & !7].as_chunks::<8>().0.iter().enumerate() {
            f(pos + 8 * k as u64, u64::from_le_bytes(*w));
        }
        pos += (n as u64).max(8) & !7;
    }
}

/// Reads `[start, end)` whole, unreadable pages as zeros.
fn read_all(mem: &dyn MemoryReader, start: u64, end: u64) -> Vec<u8> {
    let mut out = vec![0u8; (end - start) as usize];
    let mut pos = 0usize;
    while pos < out.len() {
        let len = (out.len() - pos).min(PIECE);
        match mem.read(start + pos as u64, &mut out[pos..pos + len]) {
            Ok(n) if n > 0 => pos += n,
            _ => pos = (pos | 0xfff) + 1,
        }
    }
    out
}

/// Every register of `threads`, and every word of the writable memory of
/// `maps`, that points into `[start, end)`: the registers first, then at
/// most `limit` in all.
pub fn who_points(
    mem: &dyn MemoryReader,
    maps: &[Vma],
    threads: &[StoppedThread],
    start: u64,
    end: u64,
    limit: usize,
) -> Vec<PointerHit> {
    let mut hits = Vec::new();
    for t in threads {
        for (i, &r) in t.regs.iter().enumerate() {
            if (start..end).contains(&r) {
                hits.push(PointerHit { holder: Holder::Register { tid: t.tid, reg: i as u8 }, value: r });
            }
        }
    }
    for v in writable(maps) {
        if hits.len() >= limit {
            break;
        }
        for (s, e) in mem.worth_reading(v.start, v.end) {
            for_each_word(mem, s, e, |at, w| {
                if (start..end).contains(&w) && hits.len() < limit {
                    hits.push(PointerHit { holder: Holder::Memory(at), value: w });
                }
            });
        }
    }
    hits
}

/// What a leak scan reads of a program while nothing changes it. What it
/// makes of that ([`LeakScan::reachability`]) reads nothing of the program,
/// which may go on by then.
pub struct LeakScan {
    /// The words of the roots that point between the first block and the
    /// last, and every register.
    roots: Vec<u64>,
    root_bytes: u64,
    /// The mappings that hold blocks, read whole, by where each starts.
    images: Vec<(u64, Vec<u8>)>,
}

impl LeakScan {
    /// Reads the roots, and the memory that holds `blocks` (`[start, end)`,
    /// sorted and disjoint), through `mem`. Refuses a heap too large to
    /// hold in memory.
    pub fn read(
        mem: &dyn MemoryReader,
        maps: &[Vma],
        threads: &[StoppedThread],
        blocks: &[(u64, u64)],
    ) -> Result<LeakScan, String> {
        let mut out = LeakScan { roots: Vec::new(), root_bytes: 0, images: Vec::new() };
        let (lo, hi) = match (blocks.first(), blocks.last()) {
            (Some(f), Some(l)) => (f.0, l.1),
            _ => return Ok(out),
        };
        // Mappings holding blocks are read whole, to follow the pointers
        // inside reachable blocks; the others are roots.
        let holds_blocks = |v: &Vma| {
            let i = blocks.partition_point(|&(_, e)| e <= v.start);
            blocks.get(i).is_some_and(|&(s, _)| s < v.end)
        };
        let heap: Vec<&Vma> = writable(maps).filter(|v| holds_blocks(v)).collect();
        let heap_bytes: u64 = heap.iter().map(|v| v.len()).sum();
        if heap_bytes > MAX_HEAP_BYTES {
            return Err(format!("the heap is too large for a leak scan ({} MiB)", heap_bytes >> 20));
        }
        out.roots = threads.iter().flat_map(|t| t.regs).collect();
        for v in writable(maps).filter(|v| !holds_blocks(v)) {
            let (s, e) = live_part(v, threads);
            for (s, e) in mem.worth_reading(s, e) {
                out.root_bytes += e - s;
                for_each_word(mem, s, e, |_, w| {
                    if w >= lo && w < hi {
                        out.roots.push(w);
                    }
                });
            }
        }
        out.images = heap.iter().map(|v| (v.start, read_all(mem, v.start, v.end))).collect();
        Ok(out)
    }

    /// Which of `blocks`, those given to [`LeakScan::read`], the roots
    /// reach.
    pub fn reachability(self, blocks: &[(u64, u64)]) -> Reachability {
        let LeakScan { roots, root_bytes, images } = self;
        let mut out = Reachability { blocks: blocks.len(), root_bytes, ..Reachability::default() };
        let starts: Vec<u64> = images.iter().map(|(s, _)| *s).collect();
        let mut block_bytes = 0u64;
        let reached = mark(blocks, roots, |i| {
            let (s, e) = blocks[i];
            block_bytes += e - s;
            let k = starts.partition_point(|&st| st <= s).saturating_sub(1);
            let Some((base, bytes)) = images.get(k) else { return Vec::new() };
            let (from, to) = ((s - base) as usize, ((e - base) as usize).min(bytes.len()));
            if from >= to {
                return Vec::new();
            }
            bytes[from..to].as_chunks::<8>().0.iter().map(|w| u64::from_le_bytes(*w)).collect()
        });
        out.block_bytes = block_bytes;
        out.reachable = reached.iter().filter(|r| **r).count();
        out.unreachable = blocks.iter().zip(&reached).filter(|(_, r)| !**r).map(|(b, _)| *b).collect();
        debug_assert!(out.unreachable.iter().all(|b| block_containing(blocks, b.0).is_some()));
        out
    }
}
