//! Scanning a live program's memory for pointers, with its threads stopped (see
//! `stop`) so that nothing moves meanwhile: who points into an address range,
//! and which live blocks nothing reachable points at (see
//! `mlv_core::pointers`).
//!
//! The memory scanned is every mapping the program can write: its data and
//! zero-initialized data, the heap, thread stacks, anonymous memory. Of a
//! thread stack only the part in use counts as a root, from the thread's
//! stack pointer up (with the 128 bytes below it that functions may use
//! without moving it); below lies stale data of returned calls. The rings
//! of memlive's own preload agent are left out: they hold the addresses of
//! blocks the program allocated, and would keep every block reachable.

use std::sync::Arc;
use std::time::Duration;

use mlv_core::memory::MemoryReader;
use mlv_core::pointers::{Holder, PointerHit, PointerScanner, Reachability, block_containing, mark};
use mlv_core::vma::Vma;

use crate::ProcessMemory;
use crate::stop::{Stopped, StoppedThread};
use crate::target::Pin;

/// Memory is read in pieces of this size.
const PIECE: usize = 1 << 20;
/// The heap is held in memory during a leak scan; larger ones are refused.
const MAX_HEAP_BYTES: u64 = 1 << 30;
/// Below the stack pointer, functions may use this much without moving it
/// (the red zone of the x86-64 System V ABI).
const RED_ZONE: u64 = 128;

pub struct ProcessPointers {
    pid: u32,
    pin: Option<Arc<Pin>>,
}

impl ProcessPointers {
    pub fn new(pid: u32) -> ProcessPointers {
        ProcessPointers { pid, pin: None }
    }

    /// The program is pinned by `pin`: once it has ended, a scan neither
    /// stops nor reads anything by its pid, which may name another process
    /// by then, and a scan it ended during is no scan.
    pub fn with_pin(mut self, pin: Option<Arc<Pin>>) -> ProcessPointers {
        self.pin = pin;
        self
    }

    /// Whether the pinned program has ended; checked before a scan stops
    /// it, and after the scan's reads, which are the program's only if it
    /// had not ended then.
    fn ended(&self) -> Result<(), String> {
        match self.pin.as_deref().is_some_and(Pin::ended) {
            true => Err("the program has ended".into()),
            false => Ok(()),
        }
    }

    fn stop_and_map(&self) -> Result<(Stopped, Vec<Vma>), String> {
        self.ended()?;
        let stopped = Stopped::all(self.pid, Duration::from_secs(2)).map_err(|e| format!("{e:#}"))?;
        match crate::target::read_maps(self.pid) {
            Ok(crate::target::MapsRead::Live(maps)) => self.ended().map(|()| (stopped, maps)),
            Ok(_) => Err("the process has exited".into()),
            Err(e) => Err(format!("{e:#}")),
        }
    }
}

/// Mappings that may hold pointers: those the program can write, except
/// the kernel's pages and the agent's rings.
fn writable(maps: &[Vma]) -> impl Iterator<Item = &Vma> {
    maps.iter().filter(|v| {
        v.perms.read
            && v.perms.write
            && !v.name.as_deref().is_some_and(|n| n.starts_with("/memfd:memlive-agent") || n.starts_with("[v"))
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

impl PointerScanner for ProcessPointers {
    fn who_points(&self, start: u64, end: u64, limit: usize) -> Result<Vec<PointerHit>, String> {
        let (stopped, maps) = self.stop_and_map()?;
        let mem = ProcessMemory::new(self.pid);
        let mut hits = Vec::new();
        for t in stopped.threads() {
            for (i, &r) in t.regs.iter().enumerate() {
                if (start..end).contains(&r) {
                    hits.push(PointerHit { holder: Holder::Register { tid: t.tid, reg: i as u8 }, value: r });
                }
            }
        }
        for v in writable(&maps) {
            if hits.len() >= limit {
                break;
            }
            for_each_word(&mem, v.start, v.end, |at, w| {
                if (start..end).contains(&w) && hits.len() < limit {
                    hits.push(PointerHit { holder: Holder::Memory(at), value: w });
                }
            });
        }
        drop(stopped);
        self.ended().map(|()| hits)
    }

    fn reachability(&self, blocks: &[(u64, u64)]) -> Result<Reachability, String> {
        let (stopped, maps) = self.stop_and_map()?;
        let mem = ProcessMemory::new(self.pid);
        let (lo, hi) = match (blocks.first(), blocks.last()) {
            (Some(f), Some(l)) => (f.0, l.1),
            _ => return Ok(Reachability::default()),
        };
        // Mappings holding blocks are read whole, to follow the pointers
        // inside reachable blocks; the others are roots.
        let holds_blocks = |v: &Vma| {
            let i = blocks.partition_point(|&(_, e)| e <= v.start);
            blocks.get(i).is_some_and(|&(s, _)| s < v.end)
        };
        let heap: Vec<&Vma> = writable(&maps).filter(|v| holds_blocks(v)).collect();
        let heap_bytes: u64 = heap.iter().map(|v| v.len()).sum();
        if heap_bytes > MAX_HEAP_BYTES {
            return Err(format!("the heap is too large for a leak scan ({} MiB)", heap_bytes >> 20));
        }
        let mut out = Reachability { blocks: blocks.len(), ..Reachability::default() };
        let mut roots: Vec<u64> = stopped.threads().iter().flat_map(|t| t.regs).collect();
        for v in writable(&maps).filter(|v| !holds_blocks(v)) {
            let (s, e) = live_part(v, stopped.threads());
            out.root_bytes += e - s;
            for_each_word(&mem, s, e, |_, w| {
                if w >= lo && w < hi {
                    roots.push(w);
                }
            });
        }
        let images: Vec<(u64, Vec<u8>)> = heap.iter().map(|v| (v.start, read_all(&mem, v.start, v.end))).collect();
        out.stopped_ns = stopped.elapsed().as_nanos() as u64;
        drop(stopped);
        self.ended()?;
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
        Ok(out)
    }
}
