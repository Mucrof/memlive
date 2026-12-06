//! Pointers in the program's memory: who points at an address range, and which
//! live blocks nothing points at, the latter as a conservative leak scan like
//! Valgrind's and the Boehm collector's. The scans need the live program (they
//! read its memory and its threads' registers), so `mlv-proc` implements them
//! and the interface asks through [`PointerScanner`].

use serde::{Deserialize, Serialize};

/// The general registers of the machine memlive runs on, the stack
/// pointer among them, in the order threads' registers are given in: those
/// of x86-64, or of aarch64.
#[cfg(not(target_arch = "aarch64"))]
pub const REGISTER_NAMES: [&str; 16] =
    ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
#[cfg(target_arch = "aarch64")]
pub const REGISTER_NAMES: [&str; 32] = [
    "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17",
    "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp",
];

/// Where the stack pointer is in [`REGISTER_NAMES`].
#[cfg(not(target_arch = "aarch64"))]
pub const STACK_POINTER: usize = 7;
#[cfg(target_arch = "aarch64")]
pub const STACK_POINTER: usize = 31;

/// Where a pointer was found.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Holder {
    /// In memory, at this address.
    Memory(u64),
    /// In a register of a stopped thread, by its index in
    /// [`REGISTER_NAMES`].
    Register { tid: u32, reg: u8 },
}

impl Holder {
    /// The register's name, for a register.
    pub fn register(&self) -> Option<&'static str> {
        match self {
            Holder::Register { reg, .. } => REGISTER_NAMES.get(*reg as usize).copied(),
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
    /// How long the program's threads were stopped.
    pub stopped_ns: u64,
}

/// Scans a live program's memory for pointers.
pub trait PointerScanner: Send + Sync {
    /// Every word of the program's writable memory, and every register of
    /// its threads, that points into `[start, end)`, at most `limit`.
    fn who_points(&self, start: u64, end: u64, limit: usize) -> Result<Vec<PointerHit>, String>;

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
