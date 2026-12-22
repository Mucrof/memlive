//! Pointers in the program's memory: who points at an address range, and which
//! live blocks nothing points at, the latter as a conservative leak scan like
//! Valgrind's and the Boehm collector's. The scans need the live program (they
//! read its memory and its threads' registers), so `mlv-proc` implements them
//! and the interface asks through [`PointerScanner`].

use std::time::Duration;

use mlv_ebpf_common::arch;
use serde::{Deserialize, Serialize};

use crate::search::LeftOut;

/// How long a scan may stop the program, its threads stopped and let go
/// included: as long as a heap walk that the user asks for.
pub const SCAN_BUDGET: Duration = crate::walk::WALK_BUDGET;

/// Where a pointer was found.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Holder {
    /// In memory, at this address.
    Memory(u64),
    /// In a register of a stopped thread, by its index among the general
    /// registers of the program's machine ([`arch::register_names`]).
    Register { tid: u32, reg: u8 },
}

impl Holder {
    /// The register's name, for a register of a thread on the machine
    /// named `arch` ("x86_64", "aarch64"), which a recording or `serve`
    /// reports: a viewer on another machine names it as the program's.
    pub fn register(&self, arch: &str) -> Option<&'static str> {
        match self {
            Holder::Register { reg, .. } => arch::register_names(arch).get(*reg as usize).copied(),
            Holder::Memory(_) => None,
        }
    }
}

/// A word that points into the range asked about.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PointerHit {
    pub holder: Holder,
    pub value: u64,
}

/// What a search for pointers into a range found.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pointers {
    /// The registers first, then the words in memory in address order.
    pub hits: Vec<PointerHit>,
    /// Whether there are more than were asked for.
    pub more: bool,
    /// Memory that was not searched, and why.
    pub left_out: LeftOut,
    /// Bytes in RAM that were not searched, since the program had been stopped
    /// for as long as it may.
    pub late: u64,
    /// How long the program's threads were stopped.
    pub stopped_ns: u64,
}

/// The result of a leak scan.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reachability {
    /// The blocks nothing reachable points at, `[start, end)`, in address
    /// order: leaked, unless the program hides its pointers (in files,
    /// XORed, or as offsets).
    pub unreachable: Vec<(u64, u64)>,
    /// Blocks scanned in all, and of those reachable.
    pub blocks: usize,
    pub reachable: usize,
    /// Bytes of roots (data, stacks) and of reachable blocks read.
    pub root_bytes: u64,
    pub block_bytes: u64,
    /// Memory that was not searched, and why: a block that only a word there
    /// points at counts as unreachable.
    pub left_out: LeftOut,
    /// How long the program's threads were stopped.
    pub stopped_ns: u64,
}

/// Scans a program's memory for pointers. Of a running program only what is in
/// RAM is read, so that a scan leaves its memory as it was.
pub trait PointerScanner: Send + Sync {
    /// Every word of the memory the program wrote, and every register of its
    /// threads, that points into `[start, end)`, at most `limit`.
    fn who_points(&self, start: u64, end: u64, limit: usize) -> Result<Pointers, String>;

    /// Which of `blocks` (live blocks, `[start, end)`, sorted and disjoint)
    /// can be reached from the program's roots: its writable data, the live
    /// part of each thread stack and the threads' registers, through
    /// pointers to anywhere inside a block.
    fn reachability(&self, blocks: &[(u64, u64)]) -> Result<Reachability, String>;
}

/// Index of the block of `blocks` (sorted, disjoint `[start, end)`) that
/// contains `addr`.
pub fn block_containing(blocks: &[(u64, u64)], addr: u64) -> Option<usize> {
    let i = blocks.partition_point(|&(s, _)| s <= addr);
    (i > 0 && addr < blocks[i - 1].1).then(|| i - 1)
}

/// Marks the blocks reachable from `roots` (words found in root memory and
/// registers), following the pointers inside each block reached, whose
/// words `words_of` gives. Returns one flag per block.
pub fn mark(
    blocks: &[(u64, u64)],
    roots: impl IntoIterator<Item = u64>,
    mut words_of: impl FnMut(usize) -> Vec<u64>,
) -> Vec<bool> {
    let mut reached = vec![false; blocks.len()];
    let (lo, hi) = match (blocks.first(), blocks.last()) {
        (Some(f), Some(l)) => (f.0, l.1),
        _ => return reached,
    };
    let mut todo = Vec::new();
    let reach = |w: u64, todo: &mut Vec<usize>, reached: &mut Vec<bool>| {
        if w >= lo
            && w < hi
            && let Some(i) = block_containing(blocks, w)
            && !reached[i]
        {
            reached[i] = true;
            todo.push(i);
        }
    };
    for w in roots {
        reach(w, &mut todo, &mut reached);
    }
    while let Some(i) = todo.pop() {
        for w in words_of(i) {
            reach(w, &mut todo, &mut reached);
        }
    }
    reached
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marking_follows_pointers_and_leaves_cycles_unreached() {
        // Block 0 is pointed at by a root and points to block 1 (inside
        // it); blocks 2 and 3 point at each other only.
        let blocks = [(0x100, 0x140), (0x200, 0x240), (0x300, 0x340), (0x400, 0x440)];
        let contents = [vec![0x208u64], vec![], vec![0x400], vec![0x300]];
        let reached = mark(&blocks, [0x110, 0x999], |i| contents[i].clone());
        assert_eq!(reached, vec![true, true, false, false]);
        assert_eq!(block_containing(&blocks, 0x23f), Some(1));
        assert_eq!(block_containing(&blocks, 0x240), None);
    }
}
