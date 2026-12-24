//! Pointers in the program's memory: who points at an address range, and which
//! live blocks nothing points at, the latter as a conservative leak scan like
//! Valgrind's and the Boehm collector's. The scans need the live program (they
//! read its memory and its threads' registers), so `mlv-proc` implements them
//! and the interface asks through [`PointerScanner`].

use std::sync::Arc;
use std::time::Duration;

use mlv_ebpf_common::arch;
use serde::{Deserialize, Serialize};

use crate::leaks::keepers::Keepers;
use crate::leaks::moment::HeapAsker;
use crate::leaks::text::BlockText;
use crate::leaks::{Held, KnownHeap};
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
    /// The blocks nothing reachable points at, `[start, end)`: leaked, unless
    /// the program hides its pointers (in files, XORed, or as offsets). Those the
    /// program lost come first, the ones with the most bytes before the others,
    /// what leaked with them counted. The rest follows in address order.
    pub unreachable: Vec<(u64, u64)>,
    /// What leaked with each block that was lost, the first of `unreachable`:
    /// blocks that only leaked ones lead to (see `leaks::Lost`).
    pub with_them: Vec<Held>,
    /// The text in each of the first of `unreachable`, as it was when the program was
    /// stopped. It is contents of the program's memory: it goes to the screen, and to no
    /// recording and no report.
    pub texts: Vec<Option<BlockText>>,
    /// Blocks scanned in all, and of those reachable.
    pub blocks: usize,
    pub reachable: usize,
    /// Bytes looked at for pointers: outside the blocks, and in those
    /// reachable.
    pub root_bytes: u64,
    pub block_bytes: u64,
    /// Memory that was not searched, and why: a block that only a word there
    /// points at counts as unreachable.
    pub left_out: LeftOut,
    /// When the program's threads were stopped (CLOCK_MONOTONIC), and for how long.
    pub at_ns: u64,
    pub stopped_ns: u64,
    /// What keeps the other blocks alive.
    pub keepers: Arc<Keepers>,
}

/// Scans a program's memory for pointers. Of a running program only what is in
/// RAM is read, so that a scan leaves its memory as it was.
pub trait PointerScanner: Send + Sync {
    /// Every word of the memory the program wrote, and every register of its
    /// threads, that points into `[start, end)`, at most `limit`.
    fn who_points(&self, start: u64, end: u64, limit: usize) -> Result<Pointers, String>;

    /// Which of the blocks of `heap` the program can reach: from its
    /// registers, its data, the parts of its stacks in use and whatever other
    /// memory it wrote, through pointers to anywhere inside a block (see
    /// `leaks`). `heap` is what is known by now. Of a program that runs,
    /// `asker` is asked for the heap as of the moment it was stopped, which the
    /// scan then goes by. Where nobody sees the program's calls of malloc
    /// ([`KnownHeap::traced`]), it walks the heap of that moment itself. The model that
    /// `asker` asks has the walk too by the time that this returns. A scan made
    /// elsewhere goes by what is known there.
    fn reachability(&self, heap: &KnownHeap, asker: Option<&HeapAsker>) -> Result<Reachability, String>;
}
