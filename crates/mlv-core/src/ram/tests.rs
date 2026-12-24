use super::*;
use crate::chunks::chunk_for;
use crate::event::{Body, Event, Source, VmaUsage};
use crate::pages::{PageFlags, PageRun};
use crate::vma::classify;
use crate::walk::{Chunk, ChunkState, HeapWalk};

const PROGRAM: u64 = 0x5555_0000_0000;
const HEAP: u64 = 0x5555_1000_0000;
const LIBRARY: u64 = 0x7f00_0000_0000;
const ANONYMOUS: u64 = 0x7e00_0000_0000;
const PAGE: u64 = PAGE_SIZE;
/// The cache of the first thread, which glibc puts first into the heap.
const CACHE: u64 = 0x290;

const TOUCHED: u8 = PageFlags::PRESENT;

/// A program, told by events one after the other.
#[derive(Default)]
struct Program {
    model: Model,
    now: u64,
    /// What a scan would find, by its start.
    runs: std::collections::BTreeMap<u64, PageRun>,
}

impl Program {
    /// Traced from its start.
    fn traced() -> Program {
        let mut p = Program::default();
        p.agent(Body::HeapTraced { from_start: true });
        p
    }

    fn event(&mut self, source: Source, body: Body) {
        self.now += 1;
        self.model.apply(Event::new(self.now, source, body));
    }

    fn agent(&mut self, body: Body) {
        self.event(Source::Agent, body);
    }

    fn vma(start: u64, pages: u64, perms: &str, name: Option<&str>) -> Vma {
        let perms = Perms::parse(perms).unwrap();
        // The kernel gives a file for shared memory too.
        let inode = match name {
            Some(n) if n.starts_with('/') => 1 + n.bytes().map(u64::from).sum::<u64>(),
            _ => 0,
        };
        let kind = classify(perms, inode, name);
        let name = name.map(Into::into);
        Vma { start, end: start + pages * PAGE, perms, offset: 0, dev: (8, 1), inode, name, kind }
    }

    /// Maps memory and returns where it ends.
    fn map(&mut self, start: u64, pages: u64, perms: &str, name: Option<&str>) -> u64 {
        self.event(Source::ProcPoll, Body::map(Program::vma(start, pages, perms, name)));
        start + pages * PAGE
    }

    /// The program maps memory itself, by the code of `stack`.
    fn mmap(&mut self, start: u64, pages: u64, stack: StackId) {
        self.agent(Body::Map { vma: Box::new(Program::vma(start, pages, "rw-p", None)), stack });
    }

    fn pages(&mut self, start: u64, pages: u64, flags: u8) {
        self.runs.insert(start, PageRun { start, end: start + pages * PAGE, flags: PageFlags(flags) });
    }

    fn alloc(&mut self, addr: u64, size: u64, stack: StackId) {
        self.agent(Body::Alloc { addr, size, stack });
    }

    fn free(&mut self, addr: u64) {
        self.agent(Body::Free { addr, size: None, stack: NO_STACK });
    }

    /// Reads all pages, and counts. The parts add up to the pages in RAM.
    fn count(&mut self) -> Ram {
        let mapped: Vec<(u64, u64)> = self.model.vmas().map(|v| (v.start, v.end)).collect();
        for (start, end) in mapped {
            let runs = self.runs.values().filter(|r| r.start < end && r.end > start).copied().collect();
            self.event(Source::PageScan, Body::PageRuns { start, end, runs });
        }
        self.check()
    }

    /// Counts what the model has, in steps of all sizes, and asks for each part's
    /// addresses: everything adds up.
    fn check(&self) -> Ram {
        let m = &self.model;
        let ram = Ram::of(m);
        let in_ram: u64 = m.vmas().map(|v| m.residency().resident_bytes(v.start, v.end)).sum();
        assert_eq!(ram.total() + ram.huge_pool, in_ram, "the parts and the pages in RAM");
        for pages in [1, 64, 100, 1000] {
            let mut count = RamCount::new(m);
            while !count.step(m, pages) {}
            assert_eq!(count.finish(), ram, "in steps of {pages} pages");
        }
        adds_up(&ram);
        for part in Part::ALL {
            assert_eq!(ram.bytes_in(m, part, 0, u64::MAX), ram.bytes(part), "all addresses, {part:?}");
        }
        ram
    }
}

impl Program {
    /// As [`Program::check`], had memlive been told to leave out small blocks.
    fn check_with_blocks_left_out(&mut self) -> Ram {
        self.agent(Body::SmallBlocksLeftOut { min_size: 4096 });
        let ram = self.check();
        assert_eq!(ram.bytes(Part::Free), 0, "a small block may lie there");
        self.agent(Body::SmallBlocksLeftOut { min_size: 0 });
        ram
    }
}

/// What is told of the parts of `ram` adds up to them.
fn adds_up(ram: &Ram) {
    let kept: u64 = ram.kept_by.iter().map(|&(_, bytes)| bytes).sum();
    assert_eq!(kept + ram.kept_by_other + ram.free_pages, ram.bytes(Part::Free), "who keeps free memory");
    assert!(ram.free_tails <= ram.free_pages);
    assert_eq!(ram.files.iter().map(FileUse::total).sum::<u64>(), ram.bytes(Part::Program));
    assert_eq!(ram.mapped.iter().map(|&(_, bytes)| bytes).sum::<u64>(), ram.bytes(Part::Mapped));
    assert!(ram.asked <= ram.bytes(Part::Blocks));
    let areas: u64 = ram.areas.iter().map(|a| a.bytes).sum();
    assert_eq!(areas, ram.total() + ram.huge_pool);
    assert!(ram.areas.is_sorted_by(|a, b| a.end <= b.start), "in order, each address once");
}

/// The parts of `ram` that are not empty, in pages.
fn pages_of(ram: &Ram) -> Vec<(Part, f64)> {
    let pages = |part| ram.bytes(part) as f64 / PAGE as f64;
    Part::ALL.into_iter().map(|part| (part, pages(part))).filter(|&(_, n)| n > 0.0).collect()
}

/// Every kind of mapping goes to its part, and only the pages the kernel counts.
#[test]
fn every_mapping_goes_to_its_part() {
    let mut p = Program::traced();
    // The program's file, with variables that the file has no contents for. The
    // program made some of them read-only.
    let shop = Some("/home/u/shop");
    let mut at = p.map(PROGRAM, 1, "r--p", shop);
    at = p.map(at, 4, "r-xp", shop);
    at = p.map(at, 2, "r--p", shop);
    at = p.map(at, 1, "rw-p", shop);
    at = p.map(at, 3, "rw-p", None);
    let end = p.map(at, 2, "r--p", None);
    p.pages(PROGRAM, (end - PROGRAM) / PAGE - 1, TOUCHED);
    // A library that runs no code, a file that the program reads, and one that it
    // shares.
    p.map(LIBRARY, 10, "r--p", Some("/usr/lib/libicudata.so.76 (deleted)"));
    p.pages(LIBRARY, 3, TOUCHED);
    p.map(LIBRARY + 0x10_0000, 10, "r--p", Some("/home/u/words.txt"));
    p.pages(LIBRARY + 0x10_0000, 5, TOUCHED);
    p.map(LIBRARY + 0x20_0000, 10, "rw-s", Some("/home/u/table.db"));
    p.pages(LIBRARY + 0x20_0000, 2, TOUCHED);
    // Shared memory of every kind.
    let shared = ["/memfd:frames (deleted)", "/dev/shm/queue", "/SYSV00000000 (deleted)", "/dev/zero (deleted)"];
    for (i, name) in (0u64..).zip(shared) {
        p.map(LIBRARY + 0x30_0000 + i * 0x10_0000, 10, "rw-s", Some(name));
        p.pages(LIBRARY + 0x30_0000 + i * 0x10_0000, 1, TOUCHED);
    }
    // memlive's own: its buffers, and its library with the variables after it.
    p.map(LIBRARY + 0x80_0000, 10, "rw-s", Some("/memfd:memlive-agent-rings (deleted)"));
    p.pages(LIBRARY + 0x80_0000, 7, TOUCHED);
    let end = p.map(LIBRARY + 0x90_0000, 2, "rw-p", Some("/home/u/.cache/memlive/libmlv_agent.so.0123"));
    p.map(end, 2, "rw-p", None);
    p.pages(LIBRARY + 0x90_0000, 4, TOUCHED);
    p.map(0x7fff_0000_0000, 33, "rw-p", Some("[stack]"));
    p.pages(0x7fff_0000_0000 + 30 * PAGE, 3, TOUCHED);
    p.map(0x7fff_1000_0000, 2, "r-xp", Some("[vdso]"));
    p.pages(0x7fff_1000_0000, 2, TOUCHED);
    // No scan reads this one, and it is in no program's RSS.
    p.map(0x7fff_2000_0000, 4, "r--p", Some("[vvar]"));
    // What the program mapped itself. Of these pages, 2 count.
    p.mmap(ANONYMOUS, 100, 5);
    p.pages(ANONYMOUS, 1, PageFlags::PRESENT);
    p.pages(ANONYMOUS + PAGE, 1, PageFlags::PRESENT | PageFlags::ZERO);
    p.pages(ANONYMOUS + 2 * PAGE, 1, PageFlags::SWAPPED);
    p.pages(ANONYMOUS + 3 * PAGE, 1, PageFlags::PRESENT | PageFlags::HUGE);
    // And memory with a name, from code that no tracer saw.
    p.map(ANONYMOUS + 0x100_0000, 10, "rw-p", Some("[anon:tiles]"));
    p.pages(ANONYMOUS + 0x100_0000, 6, TOUCHED);
    p.map(ANONYMOUS + 0x200_0000, 10, "rwxp", None);
    p.pages(ANONYMOUS + 0x200_0000, 1, TOUCHED);

    let ram = p.count();
    let want = [
        (Part::Program, 12.0 + 3.0 + 2.0),
        (Part::Stacks, 3.0),
        (Part::Shared, 4.0),
        (Part::Mapped, 5.0 + 2.0 + 2.0 + 6.0 + 1.0),
        (Part::Memlive, 7.0 + 4.0),
    ];
    assert_eq!(pages_of(&ram), want);
    let files: Vec<_> =
        ram.files.iter().map(|f| (&*f.name, f.code / PAGE, f.constants / PAGE, f.data / PAGE)).collect();
    let want = [("/home/u/shop", 4, 3, 5), ("/usr/lib/libicudata.so.76 (deleted)", 0, 3, 0), ("[vdso]", 2, 0, 0)];
    assert_eq!(files, want);
    let mapped: Vec<_> = ram.mapped.iter().map(|(by, bytes)| (by.clone(), bytes / PAGE)).collect();
    let want = [
        (Mapper::Named("[anon:tiles]".into()), 6),
        (Mapper::File("/home/u/words.txt".into()), 5),
        (Mapper::Code(5), 2),
        (Mapper::File("/home/u/table.db".into()), 2),
        (Mapper::Unknown, 1),
    ];
    assert_eq!(mapped, want);
    assert_eq!(ram.unread, 0);
}

/// Memory that no scan has read is said to be unread. It is in no part.
#[test]
fn pages_that_no_scan_has_read_are_told_apart() {
    let mut p = Program::traced();
    p.map(ANONYMOUS, 100, "rw-p", None);
    p.map(HEAP, 200, "rw-p", Some("[heap]"));
    let ram = p.check();
    assert_eq!((ram.total(), ram.unread), (0, 300 * PAGE));
    let runs = vec![PageRun { start: HEAP, end: HEAP + 3 * PAGE, flags: PageFlags(TOUCHED) }];
    p.event(Source::PageScan, Body::PageRuns { start: HEAP, end: HEAP + 50 * PAGE, runs });
    let ram = p.check();
    assert_eq!((ram.total(), ram.unread), (3 * PAGE, 250 * PAGE));
}

/// The kernel leaves the pages of the huge page pool out of the RSS.
#[test]
fn pages_of_the_huge_page_pool_are_told_apart() {
    let mut p = Program::traced();
    let huge = PageFlags::PRESENT | PageFlags::HUGE;
    p.map(ANONYMOUS, 1024, "rw-s", Some("/anon_hugepage (deleted)"));
    p.pages(ANONYMOUS, 512, huge);
    // Its name does not tell it. The kernel's own count does.
    let pool = ANONYMOUS + 0x1000_0000;
    p.map(pool, 512, "rw-s", Some("/memfd:pool (deleted)"));
    p.pages(pool, 512, huge);
    let plain = ANONYMOUS + 0x2000_0000;
    p.map(plain, 512, "rw-s", Some("/memfd:plain (deleted)"));
    p.pages(plain, 512, huge);
    let usage = |start, rss| VmaUsage { start, end: start + 512 * PAGE, rss, ..VmaUsage::default() };
    p.event(Source::ProcPoll, Body::Usage(vec![usage(pool, 0), usage(plain, 512 * PAGE)]));
    let ram = p.count();
    assert_eq!(ram.huge_pool, 1024 * PAGE);
    assert_eq!(pages_of(&ram), [(Part::Shared, 512.0)]);
}

/// The free bytes of a page are shared out among the blocks in it, whatever their
/// sizes, also one that crosses into the page. Pages without a block are told
/// apart.
#[test]
fn free_bytes_go_in_equal_shares_to_the_blocks_of_their_page() {
    let mut p = Program::traced();
    p.map(HEAP, 8, "rw-p", Some("[heap]"));
    p.pages(HEAP, 7, TOUCHED);
    // The first page is full: the thread's cache, and one block up to its end.
    p.alloc(HEAP + CACHE + 16, PAGE - CACHE - 16, 1);
    // Three blocks in the second page, and one that crosses into the third.
    let second = HEAP + PAGE + 16;
    p.alloc(second, 24, 2);
    p.alloc(second + 0x100, 1000, 3);
    p.alloc(second + 0x800, 24, 2);
    p.alloc(second + 0xf00, 0x200, 4);
    let ram = p.count();
    let chunks = [24, 1000, 24].map(chunk_for).iter().sum::<u64>();
    let in_second = PAGE - (second + 0xf00) % PAGE;
    let in_third = chunk_for(0x200) - in_second;
    // What malloc takes of the first page ends a few bytes into the second.
    let first = PAGE + 16;
    let free = [2 * PAGE - first - chunks - in_second, PAGE - in_third];
    let of = |stack| ram.kept_by.iter().find(|k| k.0 == stack).map_or(0, |k| k.1);
    assert_eq!(ram.bytes(Part::Free), free[0] + 16 + free[1] + 4 * PAGE);
    assert_eq!(ram.free_pages, 4 * PAGE, "of 5 pages after the last block, one is not in RAM");
    let quarter = (free[0] + 16) / 4;
    assert_eq!((free[0] + 16) % 4, 0);
    assert_eq!((of(1), of(2), of(3)), (0, 2 * quarter, quarter));
    assert_eq!(of(4), quarter + free[1], "it has the third page for itself");
    assert_eq!(ram.kept_by_other, 0);
}

/// Bytes that do not divide go to the first blocks, so that nothing is lost.
#[test]
fn shares_add_up_where_they_do_not_divide() {
    let mut p = Program::traced();
    p.map(HEAP, 4, "rw-p", Some("[heap]"));
    p.pages(HEAP, 4, TOUCHED);
    p.alloc(HEAP + 16, 24, 9);
    for (stack, blocks) in [(1u32, 1u64), (2, 3), (3, 7)] {
        for i in 0..blocks {
            p.alloc(HEAP + u64::from(stack) * PAGE + i * 0x200 + 16, 24, stack);
        }
    }
    let ram = p.count();
    let of = |stack| ram.kept_by.iter().find(|k| k.0 == stack).unwrap().1;
    for (stack, blocks) in [(1, 1), (2, 3), (3, 7)] {
        assert_eq!(of(stack), PAGE - blocks * 32, "{blocks} blocks");
    }
}

/// What is free after the last block of a thread's arena is told apart. In the main
/// arena it is not: `malloc_trim` gives that back too.
#[test]
fn the_free_end_of_a_threads_arena_is_told_apart() {
    let mut p = Program::traced();
    let arena = ANONYMOUS - ANONYMOUS % crate::arena::ARENA_SIZE;
    p.map(HEAP, 100, "rw-p", Some("[heap]"));
    p.map(arena, 100, "rw-p", None);
    p.map(arena + 100 * PAGE, crate::arena::ARENA_SIZE / PAGE - 100, "---p", None);
    for start in [HEAP, arena] {
        p.pages(start, 100, TOUCHED);
        p.alloc(start + CACHE + 16, 1000, 1);
        // It crosses from page 29 into page 30.
        p.alloc(start + 30 * PAGE - 500, 1000, 1);
    }
    let ram = p.count();
    assert_eq!((ram.free_pages, ram.free_tails), ((28 + 69) * 2 * PAGE, 69 * PAGE));
    p.free(arena + 30 * PAGE - 500);
    p.free(arena + CACHE + 16);
    let ram = p.count();
    assert_eq!((ram.free_pages, ram.free_tails), ((28 + 69) * PAGE + 99 * PAGE, 99 * PAGE));
}

/// Small random numbers, the same in each run.
fn random(seed: u64) -> impl FnMut(u64) -> u64 {
    let mut rng = seed | 1;
    move |n| {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng % n
    }
}

/// Fills `[start, end)` with chunks as malloc does, and frees some of them, in
/// runs, so that whole pages are free too.
fn fill(p: &mut Program, start: u64, end: u64, next: &mut impl FnMut(u64) -> u64) {
    let (mut chunk, mut freed) = (start, Vec::new());
    let mut keep = 50;
    while chunk + 0x1_0000 < end {
        if next(40) == 0 {
            keep = [0, 3, 50, 97, 100][next(5) as usize];
        }
        let size = 1 + [next(100), next(600), next(3000), next(40_000)][next(4) as usize];
        p.alloc(chunk + CHUNK_HEADER, size, 1 + next(20) as StackId);
        if next(100) >= keep {
            freed.push(chunk + CHUNK_HEADER);
        }
        chunk += chunk_for(size);
    }
    freed.into_iter().for_each(|addr| p.free(addr));
}

/// In a heap that is in RAM as a whole, what is free agrees with what the Arenas
/// tab says, which looks at each block.
#[test]
fn free_memory_agrees_with_what_each_block_tells() {
    for seed in 1..20 {
        let mut p = Program::traced();
        let pages = 2000;
        p.map(HEAP, pages, "rw-p", Some("[heap]"));
        p.pages(HEAP, pages, TOUCHED);
        fill(&mut p, HEAP + CACHE, HEAP + pages * PAGE, &mut random(seed));
        let ram = p.count();
        let vma = p.model.vma_at(HEAP).unwrap();
        let used = p.model.arena_use(vma, ArenaId::Main, true);
        assert_eq!(ram.asked, used.live, "seed {seed}");
        let off = ram.bytes(Part::Free).abs_diff(used.free);
        // A page can miss the few bytes that a chunk has beside a block that
        // crosses into another page.
        assert!(off <= pages * 32 && off < used.free / 100, "seed {seed}: {off} of {}", used.free);
        assert_eq!(ram.bytes(Part::Unknown), 0);
    }
}

/// Any memory, in RAM in any part: everything adds up (see [`Program::check`]), and
/// the cells of a map show it, whatever their size.
#[test]
fn everything_adds_up_whatever_is_in_ram() {
    for seed in 1..40 {
        let mut next = random(seed * 77);
        // Traced from the start, attached to while it runs, or not traced.
        let mut p = Program::default();
        let known = next(3);
        if known > 0 {
            p.agent(Body::HeapTraced { from_start: known == 2 });
        }
        let arena = LIBRARY + 0x1000_0000;
        let arena = arena - arena % crate::arena::ARENA_SIZE;
        p.map(HEAP, 700, "rw-p", Some("[heap]"));
        p.map(arena, 700, "rw-p", None);
        p.map(arena + 700 * PAGE, crate::arena::ARENA_SIZE / PAGE - 700, "---p", None);
        p.map(ANONYMOUS, 700, "rw-p", None);
        for start in [HEAP, arena, ANONYMOUS] {
            if known > 0 {
                fill(&mut p, start, start + 700 * PAGE, &mut next);
            }
            let mut at = 0;
            while at < 700 {
                let run = (1 + next(40)).min(700 - at);
                let flags = [0, TOUCHED, TOUCHED, PageFlags::GUARD, PageFlags::SWAPPED, TOUCHED | PageFlags::ZERO];
                p.pages(start + at * PAGE, run, flags[next(6) as usize]);
                at += run;
            }
        }
        let ram = p.count();
        p.check_with_blocks_left_out();
        for part in Part::ALL {
            for (start, end) in
                [(HEAP, HEAP + 700 * PAGE), (arena, arena + 700 * PAGE), (ANONYMOUS, ANONYMOUS + 700 * PAGE)]
            {
                let whole = ram.bytes_in(&p.model, part, start, end);
                for cell in [1024, PAGE, 3 * PAGE, 64 * PAGE, 100 * PAGE] {
                    let cells = (start..end).step_by(cell as usize);
                    let sum: u64 = cells.map(|s| ram.bytes_in(&p.model, part, s, (s + cell).min(end))).sum();
                    // A page has a few bytes to spare that belong to its last block.
                    // Alone, a part of a page does not show that.
                    let off = if cell < PAGE { 700 * MIN_CHUNK } else { 0 };
                    let right = sum.abs_diff(whole) <= off;
                    assert!(right, "seed {seed}, {part:?} in cells of {cell} B: {sum}, not {whole}");
                }
            }
        }
    }
}

/// The program goes on between the steps of a count: it maps memory in place of
/// other, and allocates and frees. The count ends all the same, and what it says
/// adds up.
#[test]
fn a_count_goes_on_while_the_program_does() {
    for seed in 1..60 {
        let mut next = random(seed * 31);
        let mut p = Program::traced();
        p.map(HEAP, 500, "rw-p", Some("[heap]"));
        p.map(ANONYMOUS, 500, "rw-p", None);
        for start in [HEAP, ANONYMOUS] {
            fill(&mut p, start, start + 500 * PAGE, &mut next);
            p.pages(start, 500, TOUCHED);
        }
        p.count();
        let mut count = RamCount::new(&p.model);
        while !count.step(&p.model, 1 + next(100) as usize) {
            for _ in 0..next(8) {
                let at = [HEAP, ANONYMOUS][next(2) as usize] + next(490) * PAGE;
                let pages = 1 + [next(10), next(500)][next(2) as usize];
                match next(7) {
                    0 => p.event(Source::ProcPoll, Body::unmap(at, pages * PAGE)),
                    1 => drop(p.map(at, pages, "rw-p", None)),
                    2 => drop(p.map(at, pages, "rw-s", Some("/memfd:frames (deleted)"))),
                    3 => p.mmap(at, pages, 3),
                    4 => p.alloc(at + 16, 1 + next(300_000), 4),
                    5 => p.free(at + 16),
                    _ => {
                        let runs = vec![PageRun { start: at, end: at + PAGE, flags: PageFlags(TOUCHED) }];
                        let end = at + pages * PAGE;
                        p.event(Source::PageScan, Body::PageRuns { start: at, end, runs });
                    }
                }
            }
        }
        adds_up(&count.finish());
        p.check();
    }
}

/// Neighbours that the kernel shows as one mapping are told apart: the variables
/// of a library, a block mapped on its own, stacks, and memory of the program.
#[test]
fn neighbours_in_one_mapping_are_told_apart() {
    let mut p = Program::traced();
    let library = Some("/usr/lib/libc.so.6");
    let at = p.map(LIBRARY, 1, "r-xp", library);
    let start = p.map(at, 1, "rw-p", library);
    let stack = 1 + DEFAULT_STACK / PAGE;
    let all = 5 + 50 + 2 * stack + 40 + 30;
    p.map(start, all, "rw-p", None);
    p.pages(LIBRARY, 2, TOUCHED);
    p.pages(start, 4, TOUCHED);
    let block = start + 5 * PAGE;
    p.alloc(block + CHUNK_HEADER, 49 * PAGE + 100, 1);
    p.pages(block, 50, TOUCHED);
    let stacks = block + 50 * PAGE;
    for i in 0..2 {
        let guard = stacks + i * stack * PAGE;
        p.pages(guard, 1, PageFlags::GUARD);
        p.pages(guard + (stack - 3) * PAGE, 3, TOUCHED);
    }
    let own = stacks + 2 * stack * PAGE;
    p.agent(Body::Map { vma: Box::new(Program::vma(own, 40, "rw-p", None)), stack: 7 });
    p.map(start, all, "rw-p", None);
    p.pages(own, 40, TOUCHED);
    p.pages(own + 40 * PAGE, 9, TOUCHED);
    let ram = p.count();
    assert_eq!(p.model.vma_count(), 3, "one mapping after the library's two");
    let want = [(Part::Blocks, 50.0), (Part::Program, 6.0), (Part::Stacks, 6.0), (Part::Mapped, 49.0)];
    assert_eq!(pages_of(&ram), want);
    assert_eq!(ram.mapped, [(Mapper::Code(7), 40 * PAGE), (Mapper::Unknown, 9 * PAGE)]);
    let of = |part, addr| ram.bytes_in(&p.model, part, addr, addr + PAGE);
    assert_eq!(of(Part::Program, start), PAGE);
    assert_eq!((of(Part::Blocks, block + PAGE), of(Part::Mapped, block + PAGE)), (PAGE, 0));
    assert_eq!(of(Part::Stacks, own - PAGE), PAGE);
    assert_eq!((of(Part::Mapped, own), of(Part::Stacks, own)), (PAGE, 0));
}

/// Before glibc 2.42, the guard page below a stack was a mapping. Another
/// runtime's stacks can lie in memory with other things, and other memory can have
/// guard pages.
#[test]
fn stacks_are_told_by_the_page_below_them_and_by_the_call_that_made_them() {
    let mut p = Program::traced();
    let guard = p.map(ANONYMOUS, 1, "---p", None);
    p.map(guard, 2048, "rw-p", None);
    p.pages(guard + 2040 * PAGE, 8, TOUCHED);
    // A buffer with guard pages at both ends, not used up to its end.
    let buffer = ANONYMOUS + 0x4000_0000;
    p.map(buffer, 100, "rw-p", None);
    p.pages(buffer, 1, PageFlags::GUARD);
    p.pages(buffer + PAGE, 40, TOUCHED);
    p.pages(buffer + 99 * PAGE, 1, PageFlags::GUARD);
    // A larger stack than usual, of which a thread uses more than the usual size.
    let large = ANONYMOUS + 0x5000_0000;
    let end = p.map(large, 5000, "rw-p", None);
    p.pages(large, 1, PageFlags::GUARD);
    p.pages(end - 2900 * PAGE, 2900, TOUCHED);
    p.event(Source::ProcPoll, Body::ThreadStart { tid: 9, name: "worker".into() });
    p.agent(Body::StackPointer { tid: 9, sp: end - 2900 * PAGE + 8 });
    // Reserved memory is no guard page.
    let reserved = p.map(ANONYMOUS + 0x1000_0000, 2000, "---p", None);
    p.map(reserved, 100, "rw-p", None);
    p.pages(reserved, 1, TOUCHED);
    // A stack from `clone3`, with the thread's own variables in the page above it.
    let made = ANONYMOUS + 0x2000_0000;
    p.map(made, 300, "rw-p", None);
    p.pages(made + 90 * PAGE, 210, TOUCHED);
    let end = made + 100 * PAGE - 0x900;
    p.agent(Body::ThreadStack { tid: 7, start: made, end, tls: end + 0x100 });
    // A thread that only says where it begins to use its stack.
    let other = ANONYMOUS + 0x3000_0000;
    p.map(other, 100, "rw-p", None);
    p.pages(other, 100, TOUCHED);
    p.agent(Body::ThreadStack { tid: 8, start: 0, end: other + 50 * PAGE, tls: PROGRAM });
    let ram = p.count();
    let stacks = 8.0 + 2900.0 + 10.0;
    assert_eq!(pages_of(&ram), [(Part::Stacks, stacks), (Part::Mapped, 40.0 + 1.0 + 200.0 + 100.0)]);
}

/// What the calls did not tell is unknown, never free or in use.
#[test]
fn what_no_call_tells_is_unknown() {
    // Not traced at all.
    let mut p = Program::default();
    p.map(HEAP, 100, "rw-p", Some("[heap]"));
    p.pages(HEAP, 80, TOUCHED);
    assert_eq!(pages_of(&p.count()), [(Part::Unknown, 80.0)]);
    // Attached to: the blocks seen since, and memory seen freed.
    p.agent(Body::HeapTraced { from_start: false });
    p.alloc(HEAP + 10 * PAGE + 16, 1000, 1);
    p.alloc(HEAP + 10 * PAGE + 16 + chunk_for(1000), 24, 2);
    p.free(HEAP + 10 * PAGE + 16 + chunk_for(1000));
    let ram = p.count();
    let bytes = |ram: &Ram| [Part::Blocks, Part::Free, Part::Unknown].map(|part| ram.bytes(part));
    assert_eq!(bytes(&ram), [chunk_for(1000), 32, 80 * PAGE - chunk_for(1000) - 32]);
    // The block shares the page with memory that may hold blocks.
    assert_eq!((ram.kept_by.as_slice(), ram.kept_by_other), (&[(1, 16)][..], 16));
    // Blocks were left out: one may lie where another was freed.
    assert_eq!(bytes(&p.check_with_blocks_left_out()), [chunk_for(1000), 0, 80 * PAGE - chunk_for(1000)]);
    // The program executed another, which the agent is not in.
    let mut p = Program::traced();
    p.map(HEAP, 100, "rw-p", Some("[heap]"));
    p.event(Source::ProcPoll, Body::Exec { name: "static".into() });
    p.pages(HEAP, 80, TOUCHED);
    assert_eq!(pages_of(&p.count()), [(Part::Unknown, 80.0)]);
}

/// memlive attached while the program ran. What a walk of malloc's records found is
/// known. Of an arena that the walk left out, only what was traced since is.
#[test]
fn a_heap_walk_tells_what_was_not_traced() {
    let arena = ANONYMOUS - ANONYMOUS % crate::arena::ARENA_SIZE;
    let mut p = Program::default();
    p.map(HEAP, 100, "rw-p", Some("[heap]"));
    p.map(arena, 10, "rw-p", None);
    p.map(arena + 10 * PAGE, crate::arena::ARENA_SIZE / PAGE - 10, "---p", None);
    p.pages(HEAP, 100, TOUCHED);
    p.pages(arena, 10, TOUCHED);
    p.agent(Body::HeapTraced { from_start: false });
    let (size, block) = (1010, chunk_for(1010));
    let found = [
        (CACHE, ChunkState::TcacheStruct { tid: 1 }),
        (block, ChunkState::InUse),
        (3 * PAGE, ChunkState::Binned),
        (block, ChunkState::InUse),
        (97 * PAGE - CACHE - 2 * block, ChunkState::Top),
    ];
    let (mut end, mut chunks) = (HEAP, Vec::new());
    for (size, state) in found {
        chunks.push(Chunk { addr: end, size, state });
        end += size;
    }
    let skipped = vec![format!("heap at {arena:#x}: a thread held its lock")];
    let walk = HeapWalk { regions: vec![(HEAP, end)], chunks, skipped, ..HeapWalk::default() };
    p.event(Source::Walker, Body::HeapWalk(Arc::new(walk)));
    p.alloc(arena + PAGE + 16, size, 1);
    p.alloc(arena + 2 * PAGE + 16, size, 1);
    p.free(arena + 2 * PAGE + 16);

    let ram = p.count();
    // The first block comes 16 bytes after the start of the heap.
    let in_use = 16 + CACHE + 2 * block;
    assert_eq!(ram.bytes(Part::Blocks), in_use + block);
    assert_eq!(ram.bytes(Part::Free), 100 * PAGE - in_use + block);
    assert_eq!(ram.bytes(Part::Unknown), 10 * PAGE - 2 * block);
    // The first page has one of the two blocks, the cache, and malloc's records.
    let (third, second) = ((PAGE - 16 - CACHE - block) / 3, PAGE - block);
    assert_eq!(ram.kept_by, [(crate::heap::WALKED, third + second), (crate::heap::TCACHE_STRUCT, third)]);
    assert_eq!((ram.kept_by_other, ram.free_pages), (third + block, 98 * PAGE));
}

/// Another allocator's blocks lie closer together than glibc's chunks. What it
/// takes besides them is unknown, also in memory that it mapped inside a call.
#[test]
fn what_another_allocator_adds_is_unknown() {
    let mut p = Program::traced();
    p.mmap(ANONYMOUS, 1024, NO_STACK);
    p.mmap(ANONYMOUS + 0x100_0000, 512, NO_STACK);
    p.pages(ANONYMOUS, 1024, TOUCHED);
    p.pages(ANONYMOUS + 0x100_0000, 3, TOUCHED);
    for i in 0..4000 {
        p.alloc(ANONYMOUS + 64 * PAGE + i * 48, 48, 1);
    }
    for i in 0..500 {
        p.free(ANONYMOUS + 64 * PAGE + i * 48);
    }
    let ram = p.count();
    assert!(!ram.rules.chunks);
    assert_eq!((ram.asked, ram.bytes(Part::Blocks)), (3500 * 48, 3500 * 48));
    assert_eq!(ram.bytes(Part::Free), 500 * 48);
    assert_eq!(ram.bytes(Part::Unknown), 1027 * PAGE - 4000 * 48);
}

/// A program can map memory in the shape of glibc's arenas. A traced call tells
/// that it is the program's.
#[test]
fn memory_in_the_shape_of_an_arena_can_be_the_programs() {
    let region = ANONYMOUS - ANONYMOUS % crate::arena::ARENA_SIZE;
    let pages = crate::arena::ARENA_SIZE / PAGE;
    let mut p = Program::traced();
    p.mmap(region, pages, 3);
    p.pages(region, 10, TOUCHED);
    assert_eq!(pages_of(&p.count()), [(Part::Mapped, 10.0)]);
    let mut p = Program::traced();
    p.map(region, pages, "rw-p", None);
    p.pages(region, 10, TOUCHED);
    p.alloc(region + 0x8a0, 100, 1);
    let ram = p.count();
    assert_eq!(ram.bytes(Part::Blocks), 0x8a0 + chunk_for(100), "with the arena's records before the block");
    assert_eq!(ram.bytes(Part::Free), 10 * PAGE - 0x8a0 - chunk_for(100));
    assert_eq!(ram.free_pages, 9 * PAGE);
}

/// Mappings where no program can have memory, as a damaged recording can hold
/// them, end the count all the same.
#[test]
fn a_count_ends_whatever_is_mapped() {
    let mut p = Program::traced();
    let top = 0xffff_ffff_ffff_f000;
    p.map(top - 100 * PAGE, 100, "rw-p", Some("[heap]"));
    p.map(USER_END - 10 * PAGE, 20, "rw-p", None);
    p.map(0, 1, "rw-p", None);
    p.event(Source::ProcPoll, Body::map(Vma { end: 0x5123, ..Program::vma(0x3001, 1, "rw-p", None) }));
    p.runs.insert(0, PageRun { start: 0, end: u64::MAX, flags: PageFlags(TOUCHED) });
    p.alloc(16, 24, 1);
    let ram = p.count();
    assert!(ram.total() > 0);
}
