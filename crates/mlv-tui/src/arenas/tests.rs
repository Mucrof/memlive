use std::sync::Arc;

use mlv_core::pages::{PageFlags, PageRun};
use mlv_core::vma::classify;
use mlv_core::walk::{Chunk, ChunkState, HeapWalk, TrimRange};
use mlv_core::{Body, Event, Message, Perms, Source, Vma};

use super::*;
use crate::TargetSummary;
use crate::app::Tab;

const PAGE: u64 = 4096;
const HEAP: u64 = 0x5555_1000_0000;
/// Where the first region of a thread's arena starts, and a second one.
const ARENA: u64 = 0x7f00_0000_0000;
const SECOND: u64 = ARENA + 4 * ARENA_SIZE;
/// A block mapped on its own.
const LARGE: u64 = 0x7f80_0000_0000;

fn apply(m: &mut Model, src: Source, tid: u32, body: Body) {
    let ts_ns = m.last_ts_ns() + 1000;
    m.apply(Event { ts_ns, tid, src, body });
}

/// Memory at `start`, all of it in RAM unless it is only reserved.
fn map(m: &mut Model, start: u64, len: u64, perms: &str, name: Option<&str>) {
    let perms = Perms::parse(perms).unwrap();
    let kind = classify(perms, 0, name);
    let end = start + len;
    let vma = Vma { start, end, perms, offset: 0, dev: (0, 0), inode: 0, name: name.map(Into::into), kind };
    apply(m, Source::ProcPoll, 0, Body::map(vma));
    if !perms.is_none() {
        let runs = vec![PageRun { start, end, flags: PageFlags(PageFlags::PRESENT) }];
        apply(m, Source::PageScan, 0, Body::PageRuns { start, end, runs });
    }
}

/// A region of a thread's arena, of which malloc uses `pages`.
fn region(m: &mut Model, start: u64, pages: u64) {
    map(m, start, pages * PAGE, "rw-p", None);
    map(m, start + pages * PAGE, ARENA_SIZE - pages * PAGE, "---p", None);
}

fn alloc(m: &mut Model, tid: u32, addr: u64, size: u64) {
    apply(m, Source::Agent, tid, Body::Alloc { addr, size, stack: 1 });
}

/// A program with a main arena of 10 pages, a thread's arena with two regions, of
/// 20 and 30 pages, and a block mapped on its own. Threads 7, 8 and 9 run.
fn program(from_start: bool) -> Model {
    let mut m = Model::default();
    for (tid, name) in [(7, "shop"), (8, "worker"), (9, "helper")] {
        apply(&mut m, Source::ProcPoll, 0, Body::ThreadStart { tid, name: name.into() });
    }
    if from_start {
        apply(&mut m, Source::Agent, 7, Body::HeapTraced { from_start });
    }
    map(&mut m, HEAP, 10 * PAGE, "rw-p", Some("[heap]"));
    region(&mut m, ARENA, 20);
    region(&mut m, SECOND, 30);
    map(&mut m, LARGE, 64 * PAGE, "rw-p", None);
    map(&mut m, LARGE + ARENA_SIZE, 8 * PAGE, "r-xp", Some("/usr/lib/libshop.so"));
    if !from_start {
        apply(&mut m, Source::Agent, 7, Body::HeapTraced { from_start });
    }
    alloc(&mut m, 7, HEAP + 0x10, 1000);
    alloc(&mut m, 8, ARENA + 0x1000 + 0x10, 5000);
    alloc(&mut m, 9, SECOND + 0x1000 + 0x10, 3000);
    alloc(&mut m, 8, LARGE + 0x10, 64 * PAGE - 0x10);
    m
}

/// What a heap walk read of the thread's arena: the region with its end first, as
/// glibc links them.
fn arena(threads: Vec<u32>) -> WalkedArena {
    let resident = 2 * PAGE;
    WalkedArena {
        heaps: vec![(SECOND, SECOND + 30 * PAGE), (ARENA, ARENA + 20 * PAGE)],
        threads,
        system_mem: 50 * PAGE,
        trim: vec![TrimRange { start: SECOND + 8 * PAGE, end: SECOND + 11 * PAGE, resident }],
        trim_known: true,
        ..WalkedArena::new(ARENA + 0x30, false)
    }
}

fn main_arena() -> WalkedArena {
    let heaps = vec![(HEAP, HEAP + 10 * PAGE)];
    WalkedArena { heaps, system_mem: 10 * PAGE, trim_known: true, ..WalkedArena::new(LARGE + ARENA_SIZE, true) }
}

fn walk(m: &mut Model, arenas: Vec<WalkedArena>) {
    apply(m, Source::Walker, 0, Body::HeapWalk(Arc::new(HeapWalk { arenas, ..HeapWalk::default() })));
}

fn ids(arenas: &Arenas) -> Vec<ArenaId> {
    arenas.rows.iter().map(|row| row.id).collect()
}

/// The sentence and the table have one source, which is also what the list of all
/// memory in RAM counts.
#[test]
fn the_arenas_add_up() {
    let m = program(true);
    let arenas = Arenas::of(&m);
    assert_eq!(ids(&arenas), [ArenaId::Main, ArenaId::At(ARENA), ArenaId::At(SECOND), ArenaId::OnTheirOwn]);
    let of = |f: fn(&Figures) -> u64| arenas.rows.iter().map(|row| f(&row.figures)).collect::<Vec<_>>();
    // Not the memory that is only reserved, nor the library.
    assert_eq!(of(|f| f.used.usable), [10 * PAGE, 20 * PAGE, 30 * PAGE, 64 * PAGE]);
    assert_eq!(of(|f| f.used.live), [1000, 5000, 3000, 64 * PAGE - 0x10]);
    assert_eq!(arenas.sum.used.usable, 124 * PAGE);
    assert_eq!(arenas.sum.used.live, 9000 + 64 * PAGE - 0x10);
    let ram = Ram::of(&m);
    let sum = arenas.sum.in_ram.unwrap();
    let parts = [Part::Blocks, Part::Free, Part::Unknown].map(|part| ram.bytes(part));
    assert_eq!([sum.blocks, sum.free, sum.unknown], parts);
    assert_eq!((sum.total(), sum.unknown), (124 * PAGE, 0), "all of it is in RAM, and known");
    assert!(!arenas.sum.partly_unknown);
    assert_eq!(arenas.sum.trim, None, "only a heap walk tells");
}

/// malloc's records tell which regions are one arena: the first one, which has the
/// records, gives it its name.
#[test]
fn a_walk_joins_the_regions_of_an_arena() {
    let mut m = program(true);
    let apart = Arenas::of(&m);
    walk(&mut m, vec![main_arena(), arena(vec![8, 9])]);
    let arenas = Arenas::of(&m);
    assert_eq!(ids(&arenas), [ArenaId::Main, ArenaId::At(ARENA), ArenaId::OnTheirOwn]);
    let row = &arenas.rows[1];
    assert_eq!((row.start, row.walked), (ARENA, Some(1)));
    assert_eq!((row.figures.used.usable, row.figures.used.live), (50 * PAGE, 8000));
    assert_eq!(row.figures.trim, Some(2 * PAGE));
    assert_eq!(row.threads, Some(vec![8, 9]));
    assert_eq!((arenas.rows[0].figures.trim, arenas.sum.trim), (Some(0), Some(2 * PAGE)));
    assert_eq!(arenas.rows[2].figures.trim, None, "malloc_trim leaves the blocks mapped on their own alone");
    let of = |arenas: &Arenas| (arenas.sum.used, arenas.sum.in_ram);
    assert_eq!(of(&arenas), of(&apart), "what is known of all arenas together did not change");
}

/// Where brk could not grow the heap, malloc maps more memory for the main arena.
#[test]
fn a_walk_tells_the_parts_of_the_main_arena() {
    let mut m = program(true);
    let mut main = main_arena();
    main.heaps.push((LARGE, LARGE + 64 * PAGE));
    walk(&mut m, vec![main]);
    let arenas = Arenas::of(&m);
    assert_eq!(ids(&arenas), [ArenaId::Main, ArenaId::At(ARENA), ArenaId::At(SECOND)]);
    assert_eq!(arenas.rows[0].figures.used.usable, 74 * PAGE);
    assert_eq!(arenas.rows[1].walked, None, "malloc made it after the walk");
}

/// An arena that uses all of a region lies in one mapping with the region after
/// it. Each region counts as an arena, until a walk says which are of the same one.
#[test]
fn regions_in_one_mapping_count_apart() {
    let mut m = Model::default();
    apply(&mut m, Source::Agent, 7, Body::HeapTraced { from_start: true });
    let next = ARENA + ARENA_SIZE;
    map(&mut m, ARENA, ARENA_SIZE + 20 * PAGE, "rw-p", None);
    map(&mut m, next + 20 * PAGE, ARENA_SIZE - 20 * PAGE, "---p", None);
    alloc(&mut m, 7, ARENA + 0x1000 + 0x10, 5000);
    alloc(&mut m, 7, next + 0x1000 + 0x10, 3000);
    let used = |arenas: &Arenas| -> Vec<_> {
        arenas.rows.iter().map(|row| (row.id, row.figures.used.usable, row.figures.used.live)).collect()
    };
    let apart = [(ArenaId::At(ARENA), ARENA_SIZE, 5000), (ArenaId::At(next), 20 * PAGE, 3000)];
    assert_eq!(used(&Arenas::of(&m)), apart);
    let of = |base: u64, len: u64| WalkedArena {
        heaps: vec![(base, base + len)],
        system_mem: len,
        trim_known: true,
        ..WalkedArena::new(base + 0x30, false)
    };
    walk(&mut m, vec![of(ARENA, ARENA_SIZE), of(next, 20 * PAGE)]);
    assert_eq!(used(&Arenas::of(&m)), apart);
    let heaps = vec![(next, next + 20 * PAGE), (ARENA, ARENA + ARENA_SIZE)];
    walk(&mut m, vec![WalkedArena { heaps, ..of(ARENA, ARENA_SIZE + 20 * PAGE) }]);
    assert_eq!(used(&Arenas::of(&m)), [(ArenaId::At(ARENA), ARENA_SIZE + 20 * PAGE, 8000)]);
    // What came to be there since is not taken for an arena's.
    apply(&mut m, Source::ProcPoll, 0, Body::Unmap { start: next, len: ARENA_SIZE, stack: 0 });
    map(&mut m, next, 8 * PAGE, "rw-p", None);
    assert_eq!(ids(&Arenas::of(&m)), [ArenaId::At(ARENA)]);
}

/// Of an arena that the walk had to leave out, nobody knows what malloc_trim(0)
/// would give back, so nobody knows it of all arenas.
#[test]
fn what_a_walk_left_out_is_not_called_nothing() {
    let mut m = program(true);
    let locked = WalkedArena { heaps: Vec::new(), trim: Vec::new(), ..arena(Vec::new()) };
    walk(&mut m, vec![main_arena(), locked]);
    let arenas = Arenas::of(&m);
    let trim: Vec<Option<u64>> = arenas.rows.iter().map(|row| row.figures.trim).collect();
    assert_eq!((trim[0], trim[1], arenas.sum.trim), (Some(0), None, None));
    // An arena that has no memory yet was not left out.
    let unused = WalkedArena { trim_known: true, ..WalkedArena::new(SECOND + ARENA_SIZE, true) };
    walk(&mut m, vec![unused, arena(vec![8])]);
    assert_eq!(Arenas::of(&m).sum.trim, Some(2 * PAGE));
}

/// The threads that use an arena are those that the walk found there, or else
/// those with blocks in it. A thread that has ended uses none.
#[test]
fn an_arena_says_whose_it_is() {
    let threads = |m: &Model| Arenas::of(m).rows.into_iter().map(|row| row.threads).collect::<Vec<_>>();
    let mut m = program(true);
    let by_blocks = [Some(vec![7]), Some(vec![8]), Some(vec![9]), Some(vec![8])];
    assert_eq!(threads(&m), by_blocks);
    // It holds a block of thread 9, but only thread 8 allocates from it now.
    walk(&mut m, vec![WalkedArena { threads: vec![7], ..main_arena() }, arena(vec![8])]);
    assert_eq!(threads(&m), [Some(vec![7]), Some(vec![8]), Some(vec![8])]);
    apply(&mut m, Source::ProcPoll, 0, Body::ThreadExit { tid: 8 });
    assert_eq!(threads(&m), [Some(vec![7]), Some(vec![9]), None]);
    apply(&mut m, Source::ProcPoll, 0, Body::ThreadExit { tid: 9 });
    assert_eq!(threads(&m), [Some(vec![7]), Some(vec![]), None], "the walk knows that no thread uses it");
}

/// Attached to a running program, memlive does not take memory for free that can
/// have blocks from before.
#[test]
fn memory_from_before_tracing_is_not_called_free() {
    let mut m = program(false);
    let arenas = Arenas::of(&m);
    let main = arenas.rows[0].figures;
    let ram = main.in_ram.unwrap();
    assert!(main.partly_unknown && arenas.sum.partly_unknown);
    assert_eq!((ram.free, ram.unknown), (0, 10 * PAGE - 1008), "all but the block and its header");
    // A walk that read it finds the others.
    let block = Chunk { addr: HEAP + 0x1000, size: 0x40, state: ChunkState::InUse };
    let regions = vec![(HEAP, HEAP + 10 * PAGE), (ARENA, ARENA + ARENA_SIZE), (SECOND, SECOND + ARENA_SIZE)];
    let walk = HeapWalk { regions, chunks: vec![block], arenas: vec![main_arena()], ..HeapWalk::default() };
    apply(&mut m, Source::Walker, 0, Body::HeapWalk(Arc::new(walk)));
    let main = Arenas::of(&m).rows[0].figures;
    assert!(!main.partly_unknown);
    assert_eq!((main.used.blocks, main.in_ram.unwrap().unknown), (2, 0));
}

/// memlive can be told to leave out small blocks, and a recording to keep some blocks
/// alone. What is not in a block may then be in one of the others.
#[test]
fn memory_is_not_called_free_where_blocks_were_left_out() {
    let (mut live, mut replayed) = (program(true), program(true));
    apply(&mut live, Source::Ebpf, 7, Body::SmallBlocksLeftOut { min_size: 64 });
    replayed.keep_only("blocks allocated by thread 7".into());
    for m in [live, replayed] {
        let arenas = Arenas::of(&m);
        let [main, sum] = [arenas.rows[0].figures, arenas.sum];
        assert!(main.partly_unknown && sum.partly_unknown);
        let ram = main.in_ram.unwrap();
        assert_eq!((ram.blocks, ram.free, ram.unknown), (1008, 0, 10 * PAGE - 1008));
    }
}

/// A walk reads glibc's records. If glibc's malloc has no memory, the heap that is
/// there is another allocator's.
#[test]
fn a_walk_tells_that_the_heap_is_not_of_glibc() {
    let empty = || vec![WalkedArena { trim_known: true, ..WalkedArena::new(LARGE + ARENA_SIZE, true) }];
    let mut m = Model::default();
    walk(&mut m, empty());
    map(&mut m, HEAP, 10 * PAGE, "rw-p", Some("[heap]"));
    assert!(Arenas::of(&m).chunks, "malloc can have begun after the walk");
    walk(&mut m, empty());
    let arenas = Arenas::of(&m);
    assert!(!arenas.chunks);
    let row = &arenas.rows[0];
    assert_eq!((row.id, row.walked, row.figures.trim, arenas.sum.trim), (ArenaId::Main, None, None, None));
    walk(&mut m, vec![main_arena()]);
    assert!(Arenas::of(&m).chunks);
}

/// Of memory whose pages no scan has read, nobody knows how much is in RAM.
#[test]
fn pages_that_are_not_scanned_are_not_called_missing() {
    let mut m = Model::default();
    apply(&mut m, Source::Agent, 7, Body::HeapTraced { from_start: true });
    let perms = Perms::parse("rw-p").unwrap();
    let (kind, name) = (classify(perms, 0, Some("[heap]")), Some("[heap]".into()));
    let vma = Vma { start: HEAP, end: HEAP + PAGE, perms, offset: 0, dev: (0, 0), inode: 0, name, kind };
    apply(&mut m, Source::ProcPoll, 0, Body::map(vma));
    let arenas = Arenas::of(&m);
    assert_eq!((arenas.rows[0].figures.in_ram, arenas.sum.in_ram), (None, None));
    assert_eq!(arenas.sum.used.free, PAGE);
}

/// The memory of a block mapped on its own stays the program's for a moment after
/// it is freed. Without a block, there is nothing to say of it.
#[test]
fn a_program_without_large_blocks_has_no_row_for_them() {
    let mut m = program(true);
    apply(&mut m, Source::Agent, 8, Body::Free { addr: LARGE + 0x10, size: None, stack: 1 });
    assert!(!Arenas::of(&m).rows.iter().any(ArenaRow::standalone));
}

/// Many blocks take long to count. While the program runs on, they are not counted
/// again for each frame, and the tab says how often they are. A moment that stands
/// still is always counted.
#[test]
fn a_long_count_is_not_repeated_for_each_frame() {
    const SEC: u64 = 1_000_000_000;
    let mut app = App::new(TargetSummary::default());
    app.tab = Tab::Heap;
    let perms = Perms::parse("rw-p").unwrap();
    let (kind, name) = (classify(perms, 0, Some("[heap]")), Some("[heap]".into()));
    let heap = Vma { start: HEAP, end: HEAP + 10 * PAGE, perms, offset: 0, dev: (0, 0), inode: 0, name, kind };
    let now = |app: &mut App, s: u64, body| {
        app.ingest(Message::Events(vec![Event { ts_ns: s * SEC, tid: 7, src: Source::Agent, body }]));
    };
    let block = |i: u64| Body::Alloc { addr: HEAP + 0x10 + i * 0x100, size: 0x80, stack: 1 };
    let blocks = |app: &App| app.arenas().sum.used.blocks;
    fn kept(app: &mut App) -> &mut Kept {
        app.heap.arenas.get_mut().as_mut().unwrap()
    }
    let long = Duration::from_millis(150);
    now(&mut app, 0, Body::HeapTraced { from_start: true });
    now(&mut app, 0, Body::map(heap));
    now(&mut app, 1, block(1));
    assert_eq!(blocks(&app), 1);
    // The times are set here: a slow computer takes long for few blocks too.
    kept(&mut app).took = Duration::ZERO;
    assert_eq!(app.arenas_counted_every(), None);
    now(&mut app, 2, block(2));
    assert_eq!(blocks(&app), 2, "a quick count is made at once");
    kept(&mut app).took = long;
    now(&mut app, 3, block(3));
    let mut term = ratatui::Terminal::new(ratatui::backend::TestBackend::new(80, 24)).unwrap();
    term.draw(|f| crate::ui::draw(f, &mut app)).unwrap();
    let screen: String = term.backend().buffer().content().iter().map(|cell| cell.symbol()).collect();
    assert!(screen.contains(" arenas: 1 · counted every 2 s · ↑ ↓: choose one · Enter: "), "{screen}");
    assert_eq!(blocks(&app), 2, "a long one is not made again yet");
    kept(&mut app).at -= Duration::from_secs(2);
    assert_eq!(blocks(&app), 3, "after ten times as long, it is");
    assert_ne!(kept(&mut app).took, long, "and its time is taken again");
    kept(&mut app).took = long;
    now(&mut app, 4, block(4));
    assert_eq!(blocks(&app), 3);
    app.handle_key(ratatui::crossterm::event::KeyCode::Char(' ').into());
    assert_eq!((blocks(&app), app.arenas_counted_every()), (4, None), "paused, at once");
}
