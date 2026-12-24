//! Which allocator arena a mapping belongs to.
//!
//! glibc serves allocations from arenas. The main arena grows the brk heap
//! (`[heap]`). Every other arena lives in what glibc's source calls a heap:
//! a region of `HEAP_MAX_SIZE` bytes (64 MiB on 64-bit systems), aligned to
//! that size, mapped inaccessible and made accessible from its start as the
//! arena grows. Blocks too large for an arena (128 KiB and up by default)
//! are mapped one by one.
//!
//! Tracing system calls tells which mappings the allocator made: they are
//! labelled [`VmaKind::Malloc`]. Arenas created before tracing started, and
//! every arena of a program traced by the preload agent (which sees no
//! system calls), are plain anonymous memory in `/proc/<pid>/maps`, so arenas
//! are also recognized by their shape. [`Arenas::kind_of`] calls them the same
//! either way.

use std::cell::Cell;

use crate::model::Model;
use crate::vma::{Vma, VmaKind};

/// Size and alignment of glibc's per-thread arena regions on 64-bit systems.
pub const ARENA_SIZE: u64 = 64 << 20;

/// Addresses from here on are the kernel's own.
const KERNEL_HALF: u64 = 1 << 63;

/// An allocator arena, or the blocks the allocator maps on their own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ArenaId {
    /// glibc's main arena: the brk heap.
    Main,
    /// A per-thread arena: the region of [`ARENA_SIZE`] bytes starting here.
    At(u64),
    /// Blocks mapped one by one, outside any arena.
    OnTheirOwn,
}

impl ArenaId {
    pub fn label(self) -> String {
        match self {
            ArenaId::Main => "main arena ([heap])".to_string(),
            ArenaId::At(base) => format!("arena at {base:#x}"),
            ArenaId::OnTheirOwn => "blocks mapped separately".to_string(),
        }
    }
}

/// Private anonymous memory without execute permission: what arenas and
/// large blocks are made of.
fn plain_anonymous(v: &Vma) -> bool {
    matches!(v.kind, VmaKind::Anon | VmaKind::Guard | VmaKind::Malloc)
}

/// The arenas of a model's mappings, to be asked of many of them one after the
/// other: whether a region is an arena takes a look at each of its mappings,
/// and the answer for the region asked of last is kept for the next of them.
pub struct Arenas<'m> {
    model: &'m Model,
    /// The start of that region, and whether it is an arena.
    last: Cell<Option<(u64, bool)>>,
    /// The start of the mapping asked of last that is in no such region, and whether
    /// a known block lies in it: to find that out can take a look at all of a large
    /// mapping, which the map asks of once per cell.
    last_own: Cell<Option<(u64, bool)>>,
}

impl Arenas<'_> {
    /// The arena `vma` belongs to, or `None` if it is not allocator memory
    /// as far as can be told: neither the brk heap, nor an arena region,
    /// nor labelled as made by the allocator, nor holding a traced block.
    pub fn of(&self, vma: &Vma) -> Option<ArenaId> {
        if vma.name.as_deref() == Some("[heap]") {
            return Some(ArenaId::Main);
        }
        if !plain_anonymous(vma) {
            return None;
        }
        if let Some(base) = self.region_around(vma) {
            return Some(ArenaId::At(base));
        }
        (vma.kind == VmaKind::Malloc || self.has_block(vma)).then_some(ArenaId::OnTheirOwn)
    }

    /// The kind of `vma` that is shown everywhere: the one in the model, except
    /// for the allocator's memory. That is [`VmaKind::Malloc`] whether or not
    /// tracing saw malloc map it: the arenas of threads, and what holds blocks
    /// outside of them. The rest that an arena reserves is [`VmaKind::Guard`], as
    /// in /proc.
    pub fn kind_of(&self, vma: &Vma) -> VmaKind {
        match vma.kind {
            VmaKind::Malloc if vma.perms.is_none() => VmaKind::Guard,
            VmaKind::Anon if self.of(vma).is_some() => VmaKind::Malloc,
            kind => kind,
        }
    }

    /// What the memory of `vma` is, in words: its kind, except that the mapping of a
    /// large block is no arena.
    pub fn label_of(&self, vma: &Vma) -> &'static str {
        match self.kind_of(vma) {
            VmaKind::Malloc if self.of(vma) == Some(ArenaId::OnTheirOwn) => "malloc memory",
            kind => kind.label(),
        }
    }

    /// Whether a known block lies in `vma`.
    fn has_block(&self, vma: &Vma) -> bool {
        let has = match self.last_own.get() {
            Some((of, has)) if of == vma.start => has,
            _ => self.model.heap().overlapping(vma.start, vma.end).next().is_some(),
        };
        self.last_own.set(Some((vma.start, has)));
        has
    }

    /// The start of the arena region that `vma`, private anonymous memory,
    /// begins in, if it is one.
    fn region_around(&self, vma: &Vma) -> Option<u64> {
        let base = vma.start & !(ARENA_SIZE - 1);
        let is_arena = match self.last.get() {
            Some((of, is_arena)) if of == base => is_arena,
            _ => self.model.is_arena_region(base),
        };
        self.last.set(Some((base, is_arena)));
        is_arena.then_some(base)
    }
}

impl Model {
    /// To ask for the arenas of many mappings.
    pub fn arenas(&self) -> Arenas<'_> {
        Arenas { model: self, last: Cell::new(None), last_own: Cell::new(None) }
    }

    /// The arena of one mapping (see [`Arenas::of`]).
    pub fn arena_of(&self, vma: &Vma) -> Option<ArenaId> {
        self.arenas().of(vma)
    }

    /// The kind of one mapping that is shown (see [`Arenas::kind_of`]).
    pub fn kind_of(&self, vma: &Vma) -> VmaKind {
        self.arenas().kind_of(vma)
    }

    /// What the memory of one mapping is, in words (see [`Arenas::label_of`]).
    pub fn label_of(&self, vma: &Vma) -> &'static str {
        self.arenas().label_of(vma)
    }

    /// Whether the region of [`ARENA_SIZE`] bytes at `base` has the shape of
    /// a glibc arena: an accessible mapping starts exactly at `base`, where
    /// glibc keeps its records of the region, and private anonymous mappings
    /// fill the region without a hole and without reaching past either end of
    /// it (the allocator mapped it in one piece). Merged thread stacks or a
    /// large block that happen to start at such an address almost never end
    /// exactly at the end of the region.
    ///
    /// An arena that uses all of a region has no inaccessible rest there. The
    /// kernel then shows it as one mapping with the region after it, which is
    /// often the next one of the same arena. So one mapping can cover many
    /// regions, from the start of the first one. As other memory of a program
    /// can look like that, a block of glibc's has to be in it.
    ///
    /// Go's runtime reserves its heap in regions of the same size and
    /// alignment, but at an address that it chooses itself, no higher than the
    /// middle of the address space. glibc asks for no address, and the kernel
    /// then finds room from the top down, in the upper third. Only with the
    /// older layout, which an unlimited stack (`ulimit -s`) brings, does it
    /// begin lower, so there a block of malloc's in the region decides.
    fn is_arena_region(&self, base: u64) -> bool {
        let Some(first) = self.vma_at(base).filter(|v| base < KERNEL_HALF && !v.perms.is_none()) else { return false };
        let start = first.start;
        // Where the last region begins that `first` reaches into, and where that ends.
        let last = (first.end - 1) & !(ARENA_SIZE - 1);
        let Some(end) = last.checked_add(ARENA_SIZE).filter(|_| start.is_multiple_of(ARENA_SIZE)) else { return false };
        let mut pos = start;
        for v in self.overlapping(start, end) {
            if v.start != pos || v.end > end || !plain_anonymous(v) {
                return false;
            }
            pos = v.end;
        }
        let has_blocks = || self.heap().overlapping(start, end).next().is_some();
        if pos == end && last > start {
            return has_blocks() && self.heap().in_glibc_chunks();
        }
        let top = self.prev_vma(KERNEL_HALF).map_or(0, |v| v.end);
        pos == end && (base >= top / 3 * 2 || has_blocks())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Body, Event, Source};
    use crate::vma::{Perms, classify};

    fn map(m: &mut Model, start: u64, end: u64, perms: &str, name: Option<&str>) {
        let perms = Perms::parse(perms).unwrap();
        let kind = classify(perms, 0, name);
        let vma = Vma { start, end, perms, offset: 0, dev: (0, 0), inode: 0, name: name.map(Into::into), kind };
        m.apply(Event::new(0, Source::ProcPoll, Body::map(vma)));
    }

    #[test]
    fn arenas_are_recognized_by_their_shape() {
        let mut m = Model::default();
        let base = 0x7f00_0000_0000u64;
        map(&mut m, 0x5555_0000_0000, 0x5555_0002_1000, "rw-p", Some("[heap]"));
        // An arena: accessible start, inaccessible rest, 64 MiB in all.
        map(&mut m, base, base + 0x21000, "rw-p", None);
        map(&mut m, base + 0x21000, base + ARENA_SIZE, "---p", None);
        // Anonymous memory right after it, and a region that is not full.
        map(&mut m, base + ARENA_SIZE, base + ARENA_SIZE + 0x10_0000, "rw-p", None);
        let at = |m: &Model, addr: u64| m.arena_of(m.vma_at(addr).unwrap());
        assert_eq!(at(&m, 0x5555_0000_1000), Some(ArenaId::Main));
        assert_eq!(at(&m, base + 0x1000), Some(ArenaId::At(base)));
        assert_eq!(at(&m, base + 0x30_0000), Some(ArenaId::At(base)), "the reserved rest belongs to it too");
        assert_eq!(at(&m, base + ARENA_SIZE), None, "plain anonymous memory without blocks");
    }

    #[test]
    fn mappings_crossing_the_region_or_files_are_not_arenas() {
        let mut m = Model::default();
        let base = 0x7f00_0000_0000u64;
        // One mapping reaching past the region: merged thread stacks, say.
        map(&mut m, base, base + ARENA_SIZE + 0x1000, "rw-p", None);
        assert_eq!(m.arena_of(m.vma_at(base).unwrap()), None);
        let mut m = Model::default();
        map(&mut m, base, base + 0x1000, "rw-p", None);
        map(&mut m, base + 0x1000, base + ARENA_SIZE, "r--p", Some("/usr/lib/data.bin"));
        assert_eq!(m.arena_of(m.vma_at(base).unwrap()), None);
        // Where the address space ends, a region has no end that a number can hold.
        let mut m = Model::default();
        let last = u64::MAX - ARENA_SIZE + 1;
        map(&mut m, last, last + 0x1000, "rw-p", None);
        assert_eq!(m.arena_of(m.vma_at(last).unwrap()), None);
    }

    /// An arena that has filled its region goes on in the next one, which the kernel
    /// shows as one mapping with it. So does the region of another thread that lies
    /// right after a full one.
    #[test]
    fn regions_in_full_use_belong_to_arenas_too() {
        let base = 0x7f00_0000_0000u64;
        let of = |parts: &[(u64, &str)], block: Option<u64>| {
            let mut m = Model::default();
            let mut start = base;
            for &(end, perms) in parts {
                map(&mut m, start, base + end, perms, None);
                start = base + end;
            }
            m.apply(Event::new(1, Source::Agent, Body::HeapTraced { from_start: false }));
            for addr in block.into_iter().flat_map(|at| [at, at + 0x20]) {
                m.apply(Event::new(2, Source::Agent, Body::Alloc { addr: base + addr, size: 24, stack: 1 }));
            }
            m.vmas().map(|v| m.arena_of(v)).collect::<Vec<_>>()
        };
        let at = |region: u64| Some(ArenaId::At(base + region * ARENA_SIZE));
        // One that is full, and two of which the second is.
        assert_eq!(of(&[(ARENA_SIZE, "rw-p")], Some(0x8b0)), [at(0)]);
        assert_eq!(of(&[(2 * ARENA_SIZE, "rw-p")], Some(0x8b0)), [at(0)]);
        // Two full ones, and the beginning of a third.
        let parts = [(2 * ARENA_SIZE + 0x21000, "rw-p"), (3 * ARENA_SIZE, "---p")];
        for block in [0x8b0, ARENA_SIZE + 0x5010, 2 * ARENA_SIZE + 0x30] {
            assert_eq!(of(&parts, Some(block)), [at(0), at(2)], "a block at {block:#x}");
        }
        // Without a block of malloc's, it can be any memory.
        assert_eq!(of(&parts, None), [None, None]);
        // Large blocks that lie side by side end anywhere, and so does what follows.
        assert_eq!(of(&[(ARENA_SIZE + 0x21000, "rw-p")], Some(0x10)), [Some(ArenaId::OnTheirOwn)]);
        let parts = [(ARENA_SIZE + 0x21000, "rw-p"), (2 * ARENA_SIZE + 0x1000, "---p")];
        assert_eq!(of(&parts, Some(0x10)), [Some(ArenaId::OnTheirOwn), None]);
    }

    /// /proc shows an arena as anonymous memory and a reservation. Tracing
    /// labels all 64 MiB when malloc maps them, and the part in use stays
    /// labelled when malloc makes it accessible.
    #[test]
    fn the_memory_of_an_arena_is_malloc_s_with_and_without_tracing() {
        let base = 0x7f00_0000_0000u64;
        let kinds = |m: &Model| m.vmas().map(|v| m.kind_of(v)).collect::<Vec<_>>();
        let mut polled = Model::default();
        map(&mut polled, base, base + 0x21000, "rw-p", None);
        map(&mut polled, base + 0x21000, base + ARENA_SIZE, "---p", None);
        map(&mut polled, base + ARENA_SIZE, base + ARENA_SIZE + 0x1000, "rw-p", None);
        assert_eq!(kinds(&polled), [VmaKind::Malloc, VmaKind::Guard, VmaKind::Anon]);
        let mut traced = Model::default();
        let (none, usable) = (Perms::parse("---p").unwrap(), Perms::parse("rw-p").unwrap());
        let (kind, dev) = (VmaKind::Malloc, (0, 0));
        let whole =
            Vma { start: base, end: base + ARENA_SIZE, perms: none, offset: 0, dev, inode: 0, name: None, kind };
        traced.apply(Event::new(1, Source::Ebpf, Body::map(whole)));
        let stack = crate::heap::NO_STACK;
        traced.apply(Event::new(2, Source::Ebpf, Body::Protect { start: base, len: 0x21000, perms: usable, stack }));
        assert_eq!(kinds(&traced), [VmaKind::Malloc, VmaKind::Guard]);
    }

    /// A block too large for an arena has a mapping of its own. The agent, which sees no
    /// system calls, tells of the block alone.
    #[test]
    fn the_mapping_of_a_large_block_is_mallocs() {
        let mut m = Model::default();
        let (own, other) = (0x7f12_3450_0000u64, 0x7f12_3560_0000u64);
        map(&mut m, own, own + 0x80_1000, "rw-p", None);
        map(&mut m, other, other + 0x80_1000, "rw-p", None);
        let kinds = |m: &Model| m.vmas().map(|v| m.kind_of(v)).collect::<Vec<_>>();
        assert_eq!(kinds(&m), [VmaKind::Anon, VmaKind::Anon]);
        m.apply(Event::new(1, Source::Agent, Body::HeapTraced { from_start: true }));
        m.apply(Event::new(2, Source::Agent, Body::Alloc { addr: own + 16, size: 8 << 20, stack: 0 }));
        assert_eq!(kinds(&m), [VmaKind::Malloc, VmaKind::Anon]);
        let own = m.vma_at(own).unwrap();
        assert_eq!((m.arena_of(own), m.label_of(own)), (Some(ArenaId::OnTheirOwn), "malloc memory"));
    }

    /// The heap of a program written in Go, as /proc showed it. Its regions
    /// are as large as glibc's and stand at multiples of their size too.
    #[test]
    fn a_heap_of_go_is_no_arena() {
        let go = |stack: u64, base: u64, parts: &[(u64, &str)]| {
            let mut m = Model::default();
            map(&mut m, stack, stack + 0x2_1000, "rw-p", Some("[stack]"));
            let mut start = base;
            for &(end, perms) in parts {
                map(&mut m, start, base + end, perms, None);
                start = base + end;
            }
            m
        };
        // Go 1.26 lets it begin at a random place, inside its first region.
        let base = 0x1e17_1800_0000u64;
        let parts = [(0xc0_0000, "---p"), (0x200_0000, "rw-p"), (ARENA_SIZE, "---p")];
        let m = go(0x7fff_1f67_a000, base, &parts);
        assert!(m.vmas().all(|v| m.arena_of(v).is_none()));
        // Older versions have a fixed address, with memory in use from the start
        // on. On an arm64 kernel with addresses of 39 bits it is in the middle.
        let parts = [(0x40_0000, "rw-p"), (ARENA_SIZE, "---p")];
        let m = go(0x7f_ee67_a000, 0x40_0000_0000, &parts);
        assert!(m.vmas().all(|v| m.arena_of(v).is_none()));
        let base = 0xc0_0000_0000u64;
        let mut m = go(0x7fff_1f67_a000, base, &parts);
        assert!(m.vmas().all(|v| m.arena_of(v).is_none()));
        // A block that malloc gave out there says that it is glibc's.
        m.apply(Event::new(1, Source::Agent, Body::HeapTraced { from_start: true }));
        m.apply(Event::new(2, Source::Agent, Body::Alloc { addr: base + 0x8a0, size: 24, stack: 1 }));
        assert_eq!(m.arena_of(m.vma_at(base).unwrap()), Some(ArenaId::At(base)));
    }

    /// A region full of small mappings, as a program with thousands of guard
    /// pages has, is looked at once for all of them, not once for each.
    #[test]
    fn many_mappings_in_one_region_are_told_in_one_look() {
        let mut m = Model::default();
        let base = 0x7f00_0000_0000u64;
        let pages = ARENA_SIZE / 0x1000;
        for i in 0..pages {
            let perms = if i % 2 == 0 { "rw-p" } else { "---p" };
            map(&mut m, base + i * 0x1000, base + (i + 1) * 0x1000, perms, None);
        }
        let arenas = m.arenas();
        let started = std::time::Instant::now();
        assert!(m.vmas().all(|v| arenas.of(v) == Some(ArenaId::At(base))));
        // Looking at the region anew for each mapping takes seconds.
        assert!(started.elapsed().as_millis() < 500, "{:?} for {pages} mappings", started.elapsed());
        assert_eq!(m.arena_of(m.vma_at(base).unwrap()), Some(ArenaId::At(base)));
    }
}
