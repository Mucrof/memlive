//! What the memory in RAM consists of: a list whose parts add up to the whole.
//!
//! The kernel gives one figure for the memory a program has in RAM, its
//! resident set size (RSS). [`Ram`] splits it into parts: the blocks the
//! program has from malloc, the memory malloc keeps although it is free, the
//! program's file and its libraries, stacks, shared memory, what the program
//! mapped itself, and memlive's own buffers. What memlive cannot tell is a part
//! too, so that the parts always add up.
//!
//! # Which pages count
//!
//! The pages the kernel counts: those in RAM, without guard pages and without
//! the zero page, which all programs share. They count once a scan has read
//! them. How much memory no scan has read yet is told apart ([`Ram::unread`]).
//! So are the pages of the pool an administrator can reserve for huge pages
//! ([`Ram::huge_pool`]): they are in RAM, but the kernel leaves them out of the
//! RSS.
//!
//! # Whose a mapping is
//!
//! Most mappings tell it by their name or file. Private memory without a file
//! does not, and the kernel shows neighbouring pieces of it as one mapping: a
//! large block, a thread's stack and memory the program mapped can be one. Such
//! a mapping is cut into pieces, by what is known best:
//!
//! 1. a heap of glibc's, by its shape (see [`crate::arena`]);
//! 2. a stack that a traced call gave to a thread;
//! 3. memory that a traced call mapped (see [`crate::model::Origin`]). It is the
//!    allocator's if blocks lie in it, else that of the code that made the call;
//! 4. the pages of blocks, where no call was traced;
//! 5. a stack, told by the guard page below it and by its thread's stack pointer;
//! 6. right after a mapping of a program's or library's file, the variables that
//!    the file has no contents for (`.bss`).
//!
//! What is left was mapped by unknown code.
//!
//! # A page with blocks and free memory
//!
//! It is split by bytes. In memory of which everything is known, what the
//! blocks do not take (see [`crate::chunks`]) is free. Elsewhere, only memory
//! seen freed is free, and the rest is unknown: a block from before tracing
//! may lie there. It is unknown too what another allocator than glibc's takes
//! besides the blocks.
//!
//! # Which code keeps free memory in RAM
//!
//! malloc can give memory back to the kernel only in whole pages. A page with
//! one small block stays in RAM whole, so its free bytes are there because of
//! that block ([`Ram::kept_by`]). Several blocks in a page get equal shares of
//! its free bytes, whatever their sizes: each of them alone would keep the page.
//! This way, the shares add up to the free bytes, and the share of a site or a
//! thread is the sum over its blocks. Pages without a block are told apart
//! ([`Ram::free_pages`]).
//!
//! # In steps
//!
//! To count takes about 15 ms for a heap of 360 MB with a million blocks, and 50 ms
//! for a program with 90 000 mappings. [`RamCount`] does it in steps, so that an
//! interface can go on drawing. The program runs meanwhile, but each page is
//! looked at once, so the parts still add up to what was counted.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crate::arena::{ArenaId, Arenas};
use crate::chunks::{ALIGNMENT, MAPPED_FROM, MIN_CHUNK, WORD, taken};
use crate::heap::{Allocation, FastMap, GROUP_BYTES, GROUP_PAGES, Heap, NO_STACK, PageUse, StackId, pages_between};
use crate::model::{Model, ThreadStack};
use crate::packed::Use;
use crate::pages::{PAGE_SIZE, USER_END, page_ceil};
use crate::vma::{Perms, Vma, VmaKind};
use crate::walk::CHUNK_HEADER;

/// What memory in RAM is used for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Part {
    /// Live blocks, with what malloc adds to each, and malloc's own records.
    Blocks,
    /// Memory that malloc could give out: freed by the program, or never given
    /// out yet.
    Free,
    /// Memory of the program's allocator of which memlive cannot tell whether it
    /// is in use.
    Unknown,
    /// The program's own file and its libraries.
    Program,
    /// The stacks of its threads.
    Stacks,
    /// Memory that the program can share with others, without a file on disk.
    Shared,
    /// What the program or a library mapped for itself: files, and memory that
    /// does not come from malloc.
    Mapped,
    /// memlive's own code and buffers in the program.
    Memlive,
}

impl Part {
    pub const ALL: [Part; 8] = [
        Part::Blocks,
        Part::Free,
        Part::Unknown,
        Part::Program,
        Part::Stacks,
        Part::Shared,
        Part::Mapped,
        Part::Memlive,
    ];
}

/// Who mapped memory of [`Part::Mapped`], or what it holds.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Mapper {
    /// The code of this call stack (see [`Model::call_site`]).
    Code(StackId),
    /// Whoever it was, it holds this file.
    File(Arc<str>),
    /// Code that memlive did not see, which gave the memory this name.
    Named(Arc<str>),
    /// Code that memlive did not see.
    Unknown,
}

/// What a program's or library's file has in RAM, in bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileUse {
    pub name: Arc<str>,
    pub code: u64,
    /// What the program only reads: constants, and tables that the loader fills
    /// in as the program starts.
    pub constants: u64,
    /// Variables, also those that the file has no contents for.
    pub data: u64,
}

impl FileUse {
    pub fn total(&self) -> u64 {
        self.code + self.constants + self.data
    }
}

/// What the memory in RAM consists of, in bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ram {
    /// By [`Part`].
    bytes: [u64; Part::ALL.len()],
    /// What the program asked for of [`Part::Blocks`]. malloc adds the rest.
    pub asked: u64,
    /// [`Part::Free`] by the call stacks of the blocks that keep it in RAM, the
    /// most first.
    pub kept_by: Vec<(StackId, u64)>,
    /// The part of [`Part::Free`] kept by malloc's own records, or by memory of
    /// which is not known what it holds.
    pub kept_by_other: u64,
    /// The part of [`Part::Free`] in pages that are free from end to end. malloc
    /// could give them back.
    pub free_pages: u64,
    /// The part of [`Ram::free_pages`] after the last block of a thread's arena.
    /// glibc calls it the arena's top. It gives it back when a lot is freed there,
    /// but not when the program calls `malloc_trim`.
    pub free_tails: u64,
    /// [`Part::Program`] by file, the largest first.
    pub files: Vec<FileUse>,
    /// [`Part::Mapped`] by who mapped it, the most first.
    pub mapped: Vec<(Mapper, u64)>,
    /// Mapped memory whose pages no scan has read yet. It is in no part.
    pub unread: u64,
    /// Memory in the pool of huge pages, which the kernel does not count as the
    /// program's. It is in no part.
    pub huge_pool: u64,
    rules: Rules,
    /// What each piece of the address space is used for, in address order.
    areas: Vec<Area>,
    /// The allocator's memory in RAM, by group of 64 pages and by page, in order.
    groups: Vec<GroupSum>,
    pages: Vec<PageSplit>,
}

impl Ram {
    /// Counts all of it at once. `blocks_left_out` says that memlive was asked to
    /// leave out some of the program's blocks: memory without a block may then be
    /// in use.
    pub fn of(model: &Model, blocks_left_out: bool) -> Ram {
        let mut count = RamCount::new(model, blocks_left_out);
        while !count.step(model, usize::MAX) {}
        count.finish()
    }

    pub fn bytes(&self, part: Part) -> u64 {
        self.bytes[part as usize]
    }

    /// All parts: the program's RSS, as far as its pages were read.
    pub fn total(&self) -> u64 {
        self.bytes.iter().sum()
    }

    /// How many bytes of `part` lie in `[start, end)`: a line of the list lights up
    /// the cells of the map where this is not 0. For all addresses, it is
    /// [`Ram::bytes`]. `model` is the one counted, or a later state of it.
    ///
    /// The count kept what each page holds, so that this is quick. Only for a part of
    /// a page, `model` is asked again.
    pub fn bytes_in(&self, model: &Model, part: Part, start: u64, end: u64) -> u64 {
        let first = self.areas.partition_point(|a| a.end <= start);
        let within = self.areas[first..].iter().take_while(|a| a.start < end);
        let of = |a: &Area| match a.what {
            What::Heap(bounds) if matches!(part, Part::Blocks | Part::Free | Part::Unknown) => {
                self.heap_bytes_in(model, part, a, bounds.records_end, start.max(a.start), end.min(a.end))
            }
            _ if a.what.part() != Some(part) => 0,
            _ if start <= a.start && a.end <= end => a.bytes,
            _ => model.residency().resident_bytes(a.start.max(start), a.end.min(end)),
        };
        within.map(of).sum()
    }

    /// [`Ram::bytes_in`] for `[start, end)` in `a`, an area of the allocator's memory.
    fn heap_bytes_in(&self, model: &Model, part: Part, a: &Area, records_end: u64, start: u64, end: u64) -> u64 {
        // The whole pages in the range, between a part of a page on either side.
        let first = page_ceil(start).min(end);
        let last = (end - end % PAGE_SIZE).max(first);
        let of_page = |from: u64, to: u64| match from < to {
            true => self.rules.split_in_page(model, records_end, from, to)[part as usize],
            false => 0,
        };
        let groups = &self.groups[a.groups.0..a.groups.1];
        let from = groups.partition_point(|g| g.n < first / GROUP_BYTES);
        let within = groups[from..].iter().take_while(|g| g.n * GROUP_BYTES < last);
        let of_group = |g: &GroupSum| {
            let page = |addr: u64| addr.saturating_sub(g.n * GROUP_BYTES) / PAGE_SIZE;
            let wanted = g.in_ram & pages_between(page(first), page(last));
            if wanted == g.in_ram {
                return u64::from(g.bytes[part as usize]);
            }
            let skipped = (g.in_ram & pages_between(0, page(first))).count_ones() as usize;
            let pages = self.pages[g.first + skipped..].iter().take(wanted.count_ones() as usize);
            pages.map(|page| u64::from(page.0[part as usize])).sum()
        };
        of_page(start, first) + within.map(of_group).sum::<u64>() + of_page(last, end)
    }
}

/// The parts that the allocator's memory is split into, by [`Part`].
type HeapSplit = [u64; 3];

const _: () = assert!(Part::Blocks as usize == 0 && Part::Free as usize == 1 && Part::Unknown as usize == 2);

/// How to read the program's heap, the same for all of it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Rules {
    /// Its blocks lie in glibc's chunks ([`Heap::in_glibc_chunks`]).
    chunks: bool,
    /// The program that runs now is traced, and every block seen is told: what
    /// no block takes is free, where everything is known.
    whole: bool,
    /// Memory seen freed is free. It is not where blocks were left out: one of
    /// them may lie there now.
    frees: bool,
}

impl Rules {
    fn of(model: &Model, blocks_left_out: bool) -> Rules {
        let heap = model.heap();
        let traced = heap.since_ns.is_some() && model.untraced_program().is_none();
        Rules { chunks: heap.in_glibc_chunks(), whole: traced && !blocks_left_out, frees: !blocks_left_out }
    }

    /// The pages of group `n` of which everything is known, a bit each.
    fn known_pages(&self, heap: &Heap, n: u64) -> u64 {
        if self.whole && self.chunks { heap.fresh_pages_of_group(n) } else { 0 }
    }

    /// Splits `[start, end)`, a part of a page of the allocator's memory, if it is in
    /// RAM: for a cell of the map.
    fn split_in_page(&self, model: &Model, records_end: u64, start: u64, end: u64) -> HeapSplit {
        if model.residency().resident_bytes(start, end) == 0 {
            return HeapSplit::default();
        }
        let heap = model.heap();
        let sum = heap.summary(start, end);
        let taken = if self.chunks { sum.taken } else { sum.allocated };
        let used = (records_end.clamp(start, end) - start + taken).min(end - start);
        let rest = end - start - used;
        let known = self.known_pages(heap, start / GROUP_BYTES) >> (start / PAGE_SIZE % GROUP_PAGES) & 1 == 1;
        let free = match known {
            true => rest,
            false if self.frees => sum.known_free.min(rest),
            false => 0,
        };
        [used, free, rest - free]
    }
}

/// A piece of the address space that is used for one thing.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Area {
    start: u64,
    end: u64,
    what: What,
    /// What is in RAM of it.
    bytes: u64,
    /// For memory of the allocator, where its sums are in [`Ram::groups`].
    groups: (usize, usize),
}

/// What a piece of the address space is used for.
#[derive(Clone, Debug, PartialEq, Eq)]
enum What {
    /// Memory of the program's allocator, told apart page by page.
    Heap(Bounds),
    /// A block that glibc mapped on its own: its pages are in use whole.
    Block,
    Program(Segment, Arc<str>),
    Stacks,
    Shared,
    Mapped(Mapper),
    Memlive,
    HugePool,
}

/// Where the blocks of an arena begin and end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Bounds {
    /// Before this address lie glibc's records of the arena.
    records_end: u64,
    /// From this one on, no block lies in a thread's arena.
    tail: u64,
}

impl What {
    /// Its part, where all of it is of one.
    fn part(&self) -> Option<Part> {
        match self {
            What::Heap(_) | What::HugePool => None,
            What::Block => Some(Part::Blocks),
            What::Program(..) => Some(Part::Program),
            What::Stacks => Some(Part::Stacks),
            What::Shared => Some(Part::Shared),
            What::Mapped(_) => Some(Part::Mapped),
            What::Memlive => Some(Part::Memlive),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Segment {
    Code,
    Constants,
    Data,
}

impl Segment {
    fn of(perms: Perms) -> Segment {
        match perms {
            Perms { exec: true, .. } => Segment::Code,
            Perms { write: true, .. } => Segment::Data,
            _ => Segment::Constants,
        }
    }
}

/// The pages in RAM of one group of 64 pages of the allocator's memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct GroupSum {
    n: u64,
    /// Which of its pages these are, a bit each. The first one is `first` in
    /// [`Ram::pages`], and the others follow it.
    in_ram: u64,
    first: usize,
    /// Their sums, by [`Part`].
    bytes: [u32; 3],
}

/// The bytes of a page, by [`Part`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PageSplit([u16; 3]);

/// What glibc maps for a thread's stack, above its guard page, unless the program
/// or its limits (`ulimit -s`) ask for another size.
const DEFAULT_STACK: u64 = 8 << 20;

/// The most that counts as a guard page below a stack. More memory without access
/// than that is reserved for something.
const MAX_GUARD: u64 = 64 << 10;

/// The C library puts a thread's own variables this near above its stack.
const NEAR: u64 = 1 << 20;

/// What tells the uses of a program's memory apart, looked up once for a count.
#[derive(Clone, Debug, Default)]
struct Facts {
    rules: Rules,
    /// The files that the program runs code from, by device and inode.
    programs: HashSet<((u32, u32), u64)>,
    /// The stacks that traced calls gave to threads, in address order, each with
    /// the thread's own variables above it.
    stacks: Vec<(u64, u64)>,
    /// The threads' stack pointers, in order, where they are known.
    pointers: Vec<u64>,
}

impl Facts {
    fn of(model: &Model, blocks_left_out: bool) -> Facts {
        let code = model.vmas().filter(|v| v.perms.exec && v.is_file_backed());
        // A runtime that is not the C library, as Go's, tells only where a thread
        // begins to use its stack. The rest of that mapping can be anything.
        let made = model.stacks().filter(|st| st.exact && st.tls >= st.end && st.tls - st.end < NEAR);
        let whole_pages = |st: &ThreadStack| (st.start - st.start % PAGE_SIZE, page_ceil(st.tls + 1));
        let mut pointers: Vec<u64> = model.threads().values().filter_map(|t| t.sp).collect();
        pointers.sort_unstable();
        Facts {
            rules: Rules::of(model, blocks_left_out),
            programs: code.map(|v| (v.dev, v.inode)).collect(),
            stacks: made.map(whole_pages).collect(),
            pointers,
        }
    }
}

/// The model of a step, with the facts looked up for the count.
struct Seen<'a> {
    model: &'a Model,
    facts: &'a Facts,
    arenas: Arenas<'a>,
}

impl<'a> Seen<'a> {
    /// What the memory of `v` is used for from `at` on, and up to where.
    fn area(&self, v: &Vma, at: u64) -> Area {
        let (end, what) = match self.whole(v) {
            Some(what) => (v.end, what),
            // No program can have memory there, so nothing is known of it.
            None if v.end > USER_END => (v.end, What::Mapped(Mapper::Unknown)),
            None => {
                let (end, what) = self.piece(v, at);
                (page_ceil(end).min(v.end), what)
            }
        };
        Area { start: at, end, what, bytes: 0, groups: (0, 0) }
    }

    /// What all of `v` is used for, where its name or its file tells.
    fn whole(&self, v: &Vma) -> Option<What> {
        let name = || v.name.clone().unwrap_or_else(|| "[no name]".into());
        let text = v.name.as_deref().unwrap_or_default();
        Some(match text {
            "[heap]" if v.end <= USER_END => self.heap(v.start, v.end),
            "[stack]" => What::Stacks,
            // The kernel makes it for a tracer's probes in the program.
            "[uprobes]" if self.model.is_traced() => What::Memlive,
            _ if v.is_the_agents() || is_the_agent(text) => What::Memlive,
            _ if v.kind == VmaKind::Kernel => What::Program(Segment::Code, name()),
            _ if self.is_huge_pool(v) => What::HugePool,
            _ if is_shared_memory(v) => What::Shared,
            _ if !(v.is_file_backed() || text.starts_with('/') || text.starts_with("[file")) => return None,
            _ if self.facts.programs.contains(&(v.dev, v.inode)) || is_library(text) => {
                What::Program(Segment::of(v.perms), name())
            }
            _ => What::Mapped(Mapper::File(name())),
        })
    }

    /// Whether `v` maps huge pages of the pool that an administrator reserves
    /// (hugetlb). The kernel names memory from it that a program asked for
    /// without a file. Files on it are told by what is special about them: all
    /// their pages in RAM are huge, and the kernel counts none in the RSS.
    fn is_huge_pool(&self, v: &Vma) -> bool {
        if v.name.as_deref().is_some_and(|n| n.starts_with("/anon_hugepage")) {
            return true;
        }
        v.is_file_backed() && self.model.usage(v).is_some_and(|u| u.rss == 0) && {
            let pages = self.model.residency().counts(v.start, v.end);
            pages.present > 0 && pages.huge == pages.present
        }
    }

    /// What the private memory without a file of `v` is used for from `at` on, and
    /// up to where (see the module's description).
    fn piece(&self, v: &Vma, at: u64) -> (u64, What) {
        let (model, heap) = (self.model, self.model.heap());
        let block = |from: u64, to: u64| heap.overlapping(from, to).next();
        if let Some(name) = v.name.as_ref().filter(|_| block(at, v.end).is_none()) {
            return (v.end, self.named(v, name));
        }
        let origin = model.origin_at(at);
        // A program can map memory of its own in this shape.
        let own = origin.is_some() && v.kind != VmaKind::Malloc && block(v.start, v.end).is_none();
        if !own && matches!(self.arenas.of(v), Some(ArenaId::At(_))) {
            let last = heap.prev_before(v.end).filter(|&(addr, _)| addr >= v.start);
            let tail = last.map_or(v.start, |(addr, al)| addr + al.size);
            return (v.end, What::Heap(Bounds { tail, ..self.bounds(v.start, v.end) }));
        }
        let mut end = v.end;
        let next = self.facts.stacks.partition_point(|&(_, stack_end)| stack_end <= at);
        if let Some(&(start, stack_end)) = self.facts.stacks.get(next) {
            if start <= at {
                return (stack_end.min(end), What::Stacks);
            }
            end = end.min(start);
        }
        let chunks = self.facts.rules.chunks;
        let mapped_alone = |al: &Allocation| chunks && al.size >= MAPPED_FROM;
        if let Some(o) = origin {
            let end = end.min(o.end);
            let what = match block(at, end) {
                Some((_, al)) if mapped_alone(al) => What::Block,
                Some(_) => self.heap(at, end),
                // Mapped inside malloc, by an allocator that is not glibc's.
                None if !chunks && (o.stack == NO_STACK || v.kind == VmaKind::Malloc) => self.heap(at, end),
                None if o.stack == NO_STACK => What::Mapped(Mapper::Unknown),
                None => What::Mapped(Mapper::Code(o.stack)),
            };
            return (end, what);
        }
        if let Some(next) = model.origins_in(at, end).next() {
            end = next.start;
        }
        if let Some((addr, al)) = block(at, end) {
            let first_page = addr - if chunks { CHUNK_HEADER.min(addr) } else { 0 };
            let first_page = first_page - first_page % PAGE_SIZE;
            if first_page <= at {
                return match mapped_alone(al) {
                    true => (page_ceil(addr + al.size).min(end), What::Block),
                    false => {
                        let end = self.blocks_end(addr, al, end);
                        (end, self.heap(at, end))
                    }
                };
            }
            end = first_page;
        }
        self.unclaimed(v, at, end)
    }

    /// What `[at, end)` of `v` is used for, or the first part of it: memory that
    /// neither blocks nor traced calls tell anything of.
    fn unclaimed(&self, v: &Vma, at: u64, end: u64) -> (u64, What) {
        let pages = self.model.residency();
        let before = self.model.prev_vma(v.start).filter(|b| at == v.start && b.end == at);
        let guards_end = pages.guards_end(at, end);
        let top = pages.next_guard(guards_end, end).unwrap_or(end);
        // glibc puts a guard page below each stack: since version 2.42 it is in
        // the stack's mapping, and before that it was a mapping with no access.
        let guard = |b: &Vma| b.perms.is_none() && !b.is_file_backed() && b.len() <= MAX_GUARD;
        if guards_end > at || before.is_some_and(guard) {
            let first = self.facts.pointers.partition_point(|&sp| sp < guards_end);
            let used = self.facts.pointers[first..].iter().take_while(|&&sp| sp < top).last();
            // What lies above a stack of the usual size may be something else. A
            // thread uses its stack from the top down to its stack pointer.
            let usual = guards_end.saturating_add(DEFAULT_STACK).min(top);
            let stack_end = if used.is_some_and(|&sp| sp >= usual) { top } else { usual };
            // glibc keeps the stacks of threads that have ended, and what it knows
            // of the thread is in the last page. Other memory can have guard pages
            // too.
            if used.is_some() || pages.resident_bytes(stack_end.saturating_sub(PAGE_SIZE), stack_end) > 0 {
                return (stack_end, What::Stacks);
            }
        }
        let what = before.and_then(|b| self.variables_after(b)).unwrap_or(What::Mapped(Mapper::Unknown));
        (top, what)
    }

    /// The variables of a program's or library's file, if `before` is its last
    /// mapping: those that the file has no contents for come right after it. They
    /// are several mappings if the program changed how it can use some of them.
    fn variables_after(&self, mut before: &'a Vma) -> Option<What> {
        const MOST_MAPPINGS: usize = 8;
        let (model, heap) = (self.model, self.model.heap());
        let unclaimed = |v: &Vma| {
            v.name.is_none()
                && !v.is_file_backed()
                && model.origins_in(v.start, v.end).next().is_none()
                && heap.overlapping(v.start, v.end).next().is_none()
        };
        for _ in 0..MOST_MAPPINGS {
            if before.perms.shared || before.kind == VmaKind::Kernel {
                return None;
            }
            if !unclaimed(before) {
                return match self.whole(before)? {
                    What::Program(_, name) => Some(What::Program(Segment::Data, name)),
                    What::Memlive => Some(What::Memlive),
                    _ => None,
                };
            }
            before = model.prev_vma(before.start).filter(|b| b.end == before.start)?;
        }
        None
    }

    /// What `v` is used for, private memory that the program gave `name`. No block
    /// lies in it.
    fn named(&self, v: &Vma, name: &Arc<str>) -> What {
        // glibc names its memory if it is asked to (`glibc.mem.decorate_maps`).
        if name.starts_with("[anon: glibc: malloc") {
            self.heap(v.start, v.end)
        } else if name.contains("stack") {
            What::Stacks
        } else {
            What::Mapped(Mapper::Named(name.clone()))
        }
    }

    /// Where the memory ends that holds the block `al` at `addr` and other small
    /// ones: after the last of them before `end`, or before a block mapped on its
    /// own.
    fn blocks_end(&self, addr: u64, al: &Allocation, end: u64) -> u64 {
        let heap = self.model.heap();
        let alone = match self.facts.rules.chunks {
            true => heap.across_pages(addr, end).find(|(_, al)| al.size >= MAPPED_FROM),
            false => None,
        };
        let limit = alone.map_or(end, |(a, _)| (a - CHUNK_HEADER.min(a)) / PAGE_SIZE * PAGE_SIZE);
        let last = heap.prev_before(limit).filter(|&(a, _)| a > addr).unwrap_or((addr, al));
        page_ceil(last.0 + last.1.size.max(1)).min(end)
    }

    /// `[start, end)` as memory of the allocator.
    fn heap(&self, start: u64, end: u64) -> What {
        What::Heap(self.bounds(start, end))
    }

    fn bounds(&self, start: u64, end: u64) -> Bounds {
        let rules = self.facts.rules;
        let records_end = if rules.chunks && rules.whole {
            let first_live = self.model.heap().overlapping(start, end).next().map_or(end, |(addr, _)| addr);
            self.model.first_given_out(start, end, first_live).unwrap_or(start)
        } else {
            start
        };
        Bounds { records_end, tail: end }
    }
}

/// Tells `each` what the mapped memory is used for, in the order of the addresses:
/// a mapping, a piece of it from its start to its end, and the use, or `None` for the
/// pool of huge pages, which is not in the RSS.
pub(crate) fn each_piece(model: &Model, mut each: impl FnMut(&Vma, u64, u64, Option<Use>)) {
    let facts = Facts::of(model, false);
    let seen = Seen { model, facts: &facts, arenas: model.arenas() };
    for v in model.vmas() {
        let mut at = v.start;
        while at < v.end {
            let area = seen.area(v, at);
            let what = match area.what {
                What::HugePool => None,
                What::Heap(_) => Some(match seen.arenas.of(v) {
                    Some(ArenaId::Main) => Use::Heap,
                    Some(ArenaId::At(start)) => Use::ThreadHeap(start),
                    Some(ArenaId::OnTheirOwn) | None => Use::MoreHeap,
                }),
                What::Block => Some(Use::MoreHeap),
                What::Program(..) => Some(Use::Program),
                What::Stacks => Some(Use::Stacks),
                What::Shared => Some(Use::Shared),
                What::Mapped(Mapper::File(_)) => Some(Use::Files),
                What::Mapped(_) => Some(Use::Other),
                What::Memlive => Some(Use::Memlive),
            };
            each(v, at, area.end, what);
            at = area.end;
        }
    }
}

/// Whether scans read the pages of `v`. They leave out the kernel's own, which are
/// in no program's RSS.
pub(crate) fn is_read(v: &Vma) -> bool {
    v.start < 1 << 63 && !matches!(v.name.as_deref(), Some("[vvar]" | "[vvar_vclock]" | "[vsyscall]"))
}

/// Whether `name` is the file of memlive's agent, a library that it puts into the
/// program.
fn is_the_agent(name: &str) -> bool {
    name.rsplit(['/', ':']).next().is_some_and(|file| file.starts_with("libmlv_agent"))
}

/// Whether `v` is shared memory without a file on disk, which the kernel names
/// after the call that made it.
fn is_shared_memory(v: &Vma) -> bool {
    match v.name.as_deref() {
        None => v.perms.shared && !v.is_file_backed(),
        Some(n) if n.starts_with("/dev/zero") => v.perms.shared,
        Some(n) => ["/memfd:", "/dev/shm/", "/SYSV", "[anon_shmem:"].iter().any(|p| n.starts_with(p)),
    }
}

/// Whether `path` is a library by its name. Some hold only data, so that the
/// program runs no code from them.
fn is_library(path: &str) -> bool {
    let path = path.strip_suffix(" (deleted)").unwrap_or(path);
    let file = path.rsplit('/').next().unwrap_or(path);
    file.rsplit_once(".so").is_some_and(|(_, version)| version.chars().all(|c| c == '.' || c.is_ascii_digit()))
}

/// The bytes of free memory that each call stack's blocks keep in RAM.
#[derive(Clone, Debug, Default)]
struct Keepers {
    /// By stack. Collectors number them from 1 up.
    listed: Vec<u64>,
    /// Those with a higher number, as the stacks of blocks a heap walk found.
    others: FastMap<StackId, u64>,
}

/// How many stacks [`Keepers`] lists at most.
const LISTED_STACKS: usize = 1 << 16;

impl Keepers {
    fn of(heap: &Heap) -> Keepers {
        Keepers { listed: vec![0; (heap.stacks().len() + 1).min(LISTED_STACKS)], others: FastMap::default() }
    }

    #[inline]
    fn add(&mut self, stack: StackId, bytes: u64) {
        match self.listed.get_mut(stack as usize) {
            Some(sum) => *sum += bytes,
            None => *self.others.entry(stack).or_default() += bytes,
        }
    }

    /// The most first.
    fn sorted(self) -> Vec<(StackId, u64)> {
        let listed = self.listed.into_iter().enumerate().map(|(stack, bytes)| (stack as StackId, bytes));
        let mut all: Vec<_> = listed.chain(self.others).filter(|&(_, bytes)| bytes > 0).collect();
        all.sort_unstable_by_key(|&(stack, bytes)| (std::cmp::Reverse(bytes), stack));
        all
    }
}

/// What one page of the allocator's memory holds.
#[derive(Clone, Copy, Debug, Default)]
struct PageHolds<'h> {
    /// What its live blocks take, and what the program asked for of it.
    taken: u32,
    asked: u32,
    /// Bytes known to be free.
    free: u32,
    /// The live blocks that lie wholly in the page.
    blocks: &'h [(u64, Allocation)],
    /// The call stacks of those that cross into it or out of it: `crossing` many.
    across: [StackId; 2],
    crossing: u8,
}

/// Counts a [`Ram`] in steps, from the lowest address up.
#[derive(Clone, Debug)]
pub struct RamCount {
    facts: Facts,
    counted: Counted,
}

/// What a [`RamCount`] has counted so far.
#[derive(Clone, Debug, Default)]
struct Counted {
    /// Everything below is counted.
    at: u64,
    /// The area that the last step ended in, before its end.
    open: Option<Area>,
    ram: Ram,
    files: HashMap<Arc<str>, FileUse>,
    mapped: HashMap<Mapper, u64>,
    keepers: Keepers,
}

impl RamCount {
    /// Begins to count. For `blocks_left_out`, see [`Ram::of`].
    pub fn new(model: &Model, blocks_left_out: bool) -> RamCount {
        let facts = Facts::of(model, blocks_left_out);
        let ram = Ram { rules: facts.rules, ..Ram::default() };
        RamCount { facts, counted: Counted { ram, keepers: Keepers::of(model.heap()), ..Counted::default() } }
    }

    /// Goes on until about `pages` pages were looked at, and returns whether
    /// everything is counted. `model` can have changed since the last step. A
    /// step of 1024 pages takes 50 to 500 microseconds, the most where they hold
    /// many small blocks.
    pub fn step(&mut self, model: &Model, pages: usize) -> bool {
        self.counted.go_on(&Seen { model, facts: &self.facts, arenas: model.arenas() }, pages)
    }

    /// The list, once [`RamCount::step`] says that everything is counted. Before
    /// that, it holds what is counted so far.
    pub fn finish(mut self) -> Ram {
        self.counted.close();
        let Counted { ram, files, mapped, keepers, .. } = self.counted;
        let mut files: Vec<FileUse> = files.into_values().collect();
        files.sort_unstable_by(|a, b| b.total().cmp(&a.total()).then_with(|| a.name.cmp(&b.name)));
        let mut mapped: Vec<(Mapper, u64)> = mapped.into_iter().collect();
        mapped.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        Ram { files, mapped, kept_by: keepers.sorted(), ..ram }
    }
}

impl Counted {
    fn go_on(&mut self, seen: &Seen<'_>, pages: usize) -> bool {
        let mut left = pages;
        for v in seen.model.overlapping(self.at, u64::MAX) {
            if self.at < v.start {
                self.close();
                self.at = v.start;
            }
            while self.at < v.end {
                if left == 0 {
                    return false;
                }
                let area = match self.open.take() {
                    Some(open) => Area { end: open.end.min(v.end), ..open },
                    None => seen.area(v, self.at),
                };
                let from = self.at;
                self.count(seen, area, &mut left);
                if is_read(v) {
                    self.ram.unread += (self.at - from) - seen.model.residency().read_in(from, self.at);
                }
            }
        }
        true
    }

    /// Ends the area that is open where the count is. The program can have unmapped
    /// the rest of it between two steps.
    fn close(&mut self) {
        if let Some(open) = self.open.take().filter(|area| area.bytes > 0) {
            self.ram.areas.push(Area { end: self.at, ..open });
        }
    }

    /// Counts `area` from where the count is, up to its end or until no pages are
    /// `left` to look at.
    fn count(&mut self, seen: &Seen<'_>, mut area: Area, left: &mut usize) {
        let (from, pages) = (self.at, seen.model.residency());
        let to = match area.what {
            What::Heap(bounds) => {
                if from == area.start {
                    area.groups.0 = self.ram.groups.len();
                }
                let (to, bytes) = self.count_heap(seen, &area, bounds, left);
                area.bytes += bytes;
                area.groups.1 = self.ram.groups.len();
                to
            }
            _ => {
                area.bytes = pages.resident_bytes(from, area.end);
                self.count_whole(seen.model, &area);
                // As much work as some pages.
                *left = left.saturating_sub(8);
                area.end
            }
        };
        self.at = to;
        if to < area.end {
            self.open = Some(area);
        } else if area.bytes > 0 {
            self.ram.areas.push(area);
        }
    }

    /// Adds `area`, all of one part, to it.
    fn count_whole(&mut self, model: &Model, area: &Area) {
        let bytes = area.bytes;
        match area.what.part() {
            Some(part) => self.ram.bytes[part as usize] += bytes,
            None => self.ram.huge_pool += bytes,
        }
        if bytes == 0 {
            return;
        }
        match &area.what {
            What::Program(segment, name) => {
                let new = || FileUse { name: name.clone(), code: 0, constants: 0, data: 0 };
                let file = self.files.entry(name.clone()).or_insert_with(new);
                *match segment {
                    Segment::Code => &mut file.code,
                    Segment::Constants => &mut file.constants,
                    Segment::Data => &mut file.data,
                } += bytes;
            }
            What::Mapped(mapper) => *self.mapped.entry(mapper.clone()).or_default() += bytes,
            What::Block => {
                for (addr, al) in model.heap().overlapping(area.start, area.end) {
                    let (start, end) = (addr.max(area.start), (addr + al.size).min(area.end));
                    self.ram.asked += model.residency().resident_bytes(start, end);
                }
            }
            _ => {}
        }
    }

    /// Counts the allocator's memory in `area` group by group, from where the
    /// count is. Returns how far it came, and what is in RAM there.
    fn count_heap(&mut self, seen: &Seen<'_>, area: &Area, bounds: Bounds, left: &mut usize) -> (u64, u64) {
        let (heap, pages) = (seen.model.heap(), seen.model.residency());
        let (mut at, mut sum) = (self.at, 0);
        while let Some(next) = pages.next_in_ram(at, area.end) {
            if *left == 0 {
                return (next, sum);
            }
            let n = next / GROUP_BYTES;
            let base = n * GROUP_BYTES;
            let (first, last) = (area.start.max(base) - base, area.end.min(base + GROUP_BYTES) - base);
            let mask = pages.in_ram(base) & pages_between(first / PAGE_SIZE, last.div_ceil(PAGE_SIZE));
            if mask != 0 {
                let first = self.ram.pages.len();
                let split = self.count_group(heap, n, mask, bounds);
                for (part, bytes) in self.ram.bytes.iter_mut().zip(split) {
                    *part += u64::from(bytes);
                    sum += u64::from(bytes);
                }
                self.ram.groups.push(GroupSum { n, in_ram: mask, first, bytes: split });
            }
            *left = left.saturating_sub(GROUP_PAGES as usize);
            at = base + GROUP_BYTES;
        }
        (area.end, sum)
    }

    /// Splits the pages of `mask` in group `n`, all of them in RAM, and shares out
    /// their free bytes.
    fn count_group(&mut self, heap: &Heap, n: u64, mask: u64, bounds: Bounds) -> [u32; 3] {
        const PAGE: u32 = PAGE_SIZE as u32;
        let rules = self.ram.rules;
        let known = rules.known_pages(heap, n);
        let holds = holds_of_group(heap, n, rules, known);
        let base = n * GROUP_BYTES;
        let mut split = [0; 3];
        let mut left = mask;
        while left != 0 {
            let slot = left.trailing_zeros();
            left &= left - 1;
            let page = &holds[slot as usize];
            let start = base + u64::from(slot) * PAGE_SIZE;
            let records = bounds.records_end.saturating_sub(start).min(PAGE_SIZE) as u32;
            let mut used = (records + page.taken).min(PAGE);
            // malloc has no use for less than a chunk: it is part of a block.
            if rules.chunks && PAGE - used < MIN_CHUNK as u32 {
                used = PAGE;
            }
            let rest = PAGE - used;
            let free = if known >> slot & 1 == 1 { rest } else { page.free.min(rest) };
            let of_page = [used, free, rest - free];
            for (part, bytes) in split.iter_mut().zip(of_page) {
                *part += bytes;
            }
            self.ram.pages.push(PageSplit(of_page.map(|bytes| bytes as u16)));
            self.ram.asked += u64::from(page.asked.min(used));
            if free > 0 && !self.share(page, free, records > 0 || rest > free) {
                self.ram.free_pages += u64::from(free);
                self.ram.free_tails += if start >= bounds.tail { u64::from(free) } else { 0 };
            }
        }
        split
    }

    /// Shares the `free` bytes of `page` out among the blocks in it, and `other`
    /// memory in it that is not free: see the module's description. Returns whether
    /// there are any.
    fn share(&mut self, page: &PageHolds<'_>, free: u32, other: bool) -> bool {
        let across = &page.across[..usize::from(page.crossing)];
        let holders = (across.len() + page.blocks.len()) as u32 + u32::from(other);
        if holders == 0 {
            return false;
        }
        // The first ones get a byte more, as many as the division leaves.
        let (each, mut more) = (u64::from(free / holders), free % holders);
        let mut next = || {
            let one = u64::from(more > 0);
            more -= one as u32;
            each + one
        };
        if other {
            self.ram.kept_by_other += next();
        }
        for stack in across.iter().copied().chain(page.blocks.iter().map(|(_, al)| al.stack)) {
            self.keepers.add(stack, next());
        }
        true
    }
}

/// What the pages of group `n` hold. `known` has a bit for each page of which
/// everything is known: what is free there needs no look.
fn holds_of_group(heap: &Heap, n: u64, rules: Rules, known: u64) -> [PageHolds<'_>; GROUP_PAGES as usize] {
    let mut holds = [PageHolds::default(); GROUP_PAGES as usize];
    let look = rules.frees && known != u64::MAX;
    if look {
        let mut left = heap.free_pages_of_group(n);
        while left != 0 {
            holds[left.trailing_zeros() as usize].free = PAGE_SIZE as u32;
            left &= left - 1;
        }
    }
    for PageUse { slot, blocks, bytes, taken, free } in heap.pages_of_group(n) {
        let page = &mut holds[slot];
        (page.blocks, page.asked) = (blocks, bytes);
        page.taken = if rules.chunks { taken } else { bytes };
        if look {
            page.free += free.iter().map(|&(lo, hi)| u32::from(freed_end(hi, rules.chunks) - lo)).sum::<u32>();
        }
    }
    let base = n * GROUP_BYTES;
    for (addr, al) in heap.across_pages(base, base + GROUP_BYTES) {
        let end = addr + al.size;
        let taken_end = if rules.chunks { addr + taken(addr, al.size) } else { end };
        let first = addr.max(base) - base;
        let last = (taken_end.min(base + GROUP_BYTES) - base).div_ceil(PAGE_SIZE);
        for slot in first / PAGE_SIZE..last {
            let start = base + slot * PAGE_SIZE;
            let part = |to: u64| to.min(start + PAGE_SIZE).saturating_sub(addr.max(start)) as u32;
            let page = &mut holds[slot as usize];
            page.taken += part(taken_end);
            page.asked += part(end);
            // What malloc takes past a block's end can reach into a page that the
            // block does not.
            if part(end) > 0 && usize::from(page.crossing) < page.across.len() {
                page.across[usize::from(page.crossing)] = al.stack;
                page.crossing += 1;
            }
        }
    }
    holds
}

/// Where a range seen freed ends that ends at `hi` in its page. The end of the
/// chunk that glibc gave the block is free with it.
fn freed_end(hi: u16, chunks: bool) -> u16 {
    let end = u64::from(hi);
    let chunk_end = if chunks { (end + WORD).next_multiple_of(ALIGNMENT) } else { end };
    chunk_end.min(PAGE_SIZE) as u16
}

#[cfg(test)]
mod tests;
