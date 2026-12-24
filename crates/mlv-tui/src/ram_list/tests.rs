use std::sync::Arc;

use mlv_core::arena::ARENA_SIZE;
use mlv_core::event::Counters;
use mlv_core::pages::{PageFlags, PageRun};
use mlv_core::stacks::SourceLine;
use mlv_core::vma::classify;
use mlv_core::walk::{Chunk, ChunkState, HeapWalk};
use mlv_core::{Body, Event, FrameName, Perms, Source, Vma};

use super::*;

const PAGE: u64 = 4096;
const PROGRAM: u64 = 0x5555_0000_0000;
const HEAP: u64 = 0x5555_1000_0000;
const LIBRARY: u64 = 0x7f00_0000_0000;
const MAPPED: u64 = 0x7e00_0000_0000;
const SHOP: Option<&str> = Some("/home/u/shop");
const LIBC: Option<&str> = Some("/usr/lib/libc.so.6");

fn apply(m: &mut Model, src: Source, body: Body) {
    let ts_ns = m.last_ts_ns() + 1000;
    m.apply(Event { ts_ns, tid: 7, src, body });
}

/// A program traced from its start, or not at all.
fn program(traced: bool) -> Model {
    let mut m = Model::default();
    if traced {
        apply(&mut m, Source::Agent, Body::HeapTraced { from_start: true });
    }
    m
}

/// Memory at `start`, all of it in RAM. `stack` is the call that mapped it, if a
/// tracer saw it.
fn map(m: &mut Model, start: u64, pages: u64, perms: &str, name: Option<&str>, stack: Option<StackId>) {
    let perms = Perms::parse(perms).unwrap();
    let inode = name.filter(|n| n.starts_with('/')).map_or(0, |n| n.len() as u64);
    let kind = classify(perms, inode, name);
    let end = start + pages * PAGE;
    let vma = Vma { start, end, perms, offset: 0, dev: (8, 1), inode, name: name.map(Into::into), kind };
    match stack {
        Some(stack) => apply(m, Source::Agent, Body::Map { vma: Box::new(vma), stack }),
        None => apply(m, Source::ProcPoll, Body::map(vma)),
    }
    let runs = vec![PageRun { start, end, flags: PageFlags(PageFlags::PRESENT) }];
    apply(m, Source::PageScan, Body::PageRuns { start, end, runs });
}

/// A call stack through `function`, which is in `file` if there is one.
fn stack(m: &mut Model, id: StackId, function: &str, file: Option<(&str, u32)>) {
    apply(m, Source::Agent, Body::Stack { id, frames: vec![0x10, 0x1000 * u64::from(id)], cut: false });
    let (file, line) = file.map_or((None, 0), |(file, line)| (Some(Arc::from(file)), line));
    let line = SourceLine { function: function.into(), file, line };
    let names = vec![FrameName::from("malloc"), FrameName::new(vec![line]).unwrap()];
    apply(m, Source::Agent, Body::StackNames { id, names });
}

/// `n` blocks of `size` bytes, each `apart` bytes after the other. Of each `keep`,
/// one stays.
fn blocks(m: &mut Model, start: u64, n: u64, size: u64, apart: u64, keep: u64, stack: StackId) {
    for i in 0..n {
        apply(m, Source::Agent, Body::Alloc { addr: start + 16 + i * apart, size, stack });
    }
    for i in (0..n).filter(|i| i % keep != 0) {
        apply(m, Source::Agent, Body::Free { addr: start + 16 + i * apart, size: None, stack });
    }
}

fn kernel_says(m: &mut Model, rss: u64) {
    apply(m, Source::ProcPoll, Body::Counters(Box::new(Counters { rss, ..Counters::default() })));
}

fn list(m: &Model, kept: Option<&str>) -> RamList {
    let mut m = m.clone();
    if let Some(kept) = kept {
        m.keep_only(kept.into());
    }
    RamList::of(&Ram::of(&m), &m)
}

fn text(list: &RamList, width: usize) -> String {
    list.lines(width).into_iter().map(|line| line.text + "\n").collect()
}

/// A program that has freed most of its rows. Some small keys keep their pages.
fn shop() -> Model {
    let mut m = program(true);
    map(&mut m, PROGRAM, 100, "r-xp", SHOP, None);
    map(&mut m, LIBRARY, 400, "r-xp", LIBC, None);
    map(&mut m, LIBRARY + 400 * PAGE, 20, "rw-p", LIBC, None);
    map(&mut m, HEAP, 4000, "rw-p", Some("[heap]"), None);
    stack(&mut m, 1, "Catalog::remember_key(int)", Some(("/home/u/catalog.cpp", 41)));
    stack(&mut m, 2, "load_rows", Some(("/home/u/shop.c", 7)));
    blocks(&mut m, HEAP, 12_000, 1000, 1008, 4, 1);
    blocks(&mut m, HEAP + 3000 * PAGE, 900, 1000, 1008, 1, 2);
    map(&mut m, 0x7fff_0000_0000, 10, "rw-p", Some("[stack]"), None);
    map(&mut m, LIBRARY + 0x100_0000, 200, "rw-s", Some("/memfd:memlive-agent-rings (deleted)"), None);
    map(&mut m, MAPPED, 12, "rw-p", None, Some(2));
    kernel_says(&mut m, 4742 * PAGE);
    m
}

/// The whole list, as it stands on a screen of 80 columns and in a narrow place.
#[test]
fn the_list_says_what_the_memory_consists_of() {
    let list = list(&shop(), None);
    let wide = "\
Most of this memory is free, but malloc keeps it. malloc can only give back
whole pages, and blocks in use lie on most of them. Blocks from
Catalog::remember_key catalog.cpp:41 keep most of it in RAM.

  11.9M   64%  free, but kept by malloc for new blocks
     8.7M        on pages with blocks from Catalog::remember_key catalog.cpp:41
     3.2M        on pages without a block in use
   3.7M   20%  blocks in use, which malloc gave to the program
   2.0M   11%  the program's file and its libraries
     1.6M        libc.so.6
     0.4M        shop
   0.8M    4%  memlive's own buffers and code
   0.1M   <1%  the rest: other mapped memory and stacks
  18.5M        in all; the kernel says 18.5M
";
    assert_eq!(text(&list, 80), wide);
    let narrow = "\
Most of this memory is free, but malloc
keeps it. malloc can only give back
whole pages, and blocks in use lie on
most of them. Blocks from
Catalog::remember_key catalog.cpp:41
keep most of it in RAM.

  11.9M   64%  free, but kept by malloc
     8.7M        on pages with blocks
                 from
                 Catalog::remember_key
                 catalog.cpp:41
     3.2M        on pages without a
                 block in use
   3.7M   20%  blocks in use
   2.0M   11%  program and libraries
     1.6M        libc.so.6
     0.4M        shop
   0.8M    4%  memlive's own
   0.1M   <1%  the rest
  18.5M        in all; the kernel says
               18.5M
";
    assert_eq!(text(&list, 40), narrow);
}

/// Where hardly any page has a block, that comes first, and then what keeps the few
/// that have one.
#[test]
fn free_memory_is_told_with_the_larger_share_first() {
    let mut m = program(true);
    map(&mut m, HEAP, 1000, "rw-p", Some("[heap]"), None);
    stack(&mut m, 1, "load", Some(("/home/u/frag.c", 8)));
    blocks(&mut m, HEAP, 4000, 1000, 1008, 100, 1);
    let list = list(&m, None);
    let details: Vec<String> = list.rows[0].details.iter().map(|(_, words)| words.text()).collect();
    assert_eq!(list.rows[0].parts, [Part::Free]);
    assert_eq!(details, ["on pages without a block in use", "on pages with blocks from load frag.c:8"]);
}

/// Each line fits, whatever the width, and says which parts it is about.
#[test]
fn the_lines_fit_in_any_width() {
    let list = list(&shop(), None);
    for width in 0..200 {
        let lines = list.lines(width);
        let wide = lines.iter().map(|line| line.text.chars().count()).max().unwrap();
        // The figures alone take 17.
        assert!(wide <= width.max(17) || width == 0, "{wide} columns, not {width}");
        for line in &lines {
            let of_parts = matches!(line.kind, LineKind::Row | LineKind::Detail);
            assert_eq!(!line.parts.is_empty(), of_parts, "{line:?}");
        }
    }
    let parts: Vec<Part> = list.rows.iter().flat_map(|row| row.parts.clone()).collect();
    assert_eq!(parts, [Part::Free, Part::Blocks, Part::Program, Part::Memlive, Part::Mapped, Part::Stacks]);
    assert_eq!(list.rows.iter().map(|row| row.bytes).sum::<u64>(), list.total);
}

/// What the figures mean, for programs of which one part is the largest.
#[test]
fn the_meaning_is_said_where_one_part_is_about_half() {
    let meaning = |m: &Model| list(m, None).meaning.join(" ");
    // A program that uses its memory needs no words.
    let mut m = program(true);
    map(&mut m, HEAP, 100, "rw-p", Some("[heap]"), None);
    stack(&mut m, 1, "load_rows", Some(("/home/u/shop.c", 7)));
    blocks(&mut m, HEAP, 400, 1000, 1008, 1, 1);
    assert_eq!(meaning(&m), "");
    // Its largest part is less than half of it.
    map(&mut m, PROGRAM, 70, "r-xp", SHOP, None);
    assert_eq!(meaning(&m), "");
    map(&mut m, LIBRARY, 10, "r-xp", LIBC, None);
    let files = "of this memory holds the program's file and its libraries, not its data.";
    assert_eq!(meaning(&m), "");
    map(&mut m, LIBRARY + 10 * PAGE, 10, "r--p", LIBC, None);
    assert_eq!(meaning(&m), format!("About half {files}"));
    map(&mut m, LIBRARY + 20 * PAGE, 60, "r--p", LIBC, None);
    assert_eq!(meaning(&m), format!("Most {files}"));
    map(&mut m, LIBRARY + 80 * PAGE, 1000, "r--p", LIBC, None);
    assert_eq!(meaning(&m), format!("Nearly all {files}"));

    // Whole pages are free: a block in use lies on one of 25.
    let mut m = program(true);
    map(&mut m, HEAP, 1000, "rw-p", Some("[heap]"), None);
    blocks(&mut m, HEAP, 4000, 1000, 1008, 100, 1);
    assert_eq!(
        meaning(&m),
        "Nearly all of this memory is free, but malloc keeps it. Most of its pages hold no block in use. The program \
         can give them back to the system with malloc_trim(0)."
    );

    // So they are at the end of a thread's arena, which malloc_trim leaves alone.
    let mut m = program(true);
    let arena = MAPPED - MAPPED % ARENA_SIZE;
    map(&mut m, arena, 1000, "rw-p", None, None);
    map(&mut m, arena + 1000 * PAGE, ARENA_SIZE / PAGE - 1000, "---p", None, None);
    blocks(&mut m, arena, 4000, 1000, 1008, 4000, 1);
    apply(
        &mut m,
        Source::PageScan,
        Body::PageRuns { start: arena + 1000 * PAGE, end: arena + ARENA_SIZE, runs: vec![] },
    );
    let free = "of this memory is free, but malloc keeps it. Most of its pages hold no block in use.";
    assert_eq!(meaning(&m), format!("Nearly all {free}"));

    let outside = "of this memory does not come from malloc. The program mapped it itself.";
    let mut m = program(true);
    stack(&mut m, 5, "new_arena", Some(("/home/u/obmalloc.c", 9)));
    map(&mut m, MAPPED, 100, "rw-p", None, Some(5));
    assert_eq!(meaning(&m), format!("Nearly all {outside} Most of that was mapped by new_arena obmalloc.c:9."));
    map(&mut m, MAPPED + 0x100_0000, 200, "r--p", Some("/home/u/words.db"), None);
    assert_eq!(meaning(&m), format!("Nearly all {outside} Most of that is the file words.db."));
    map(&mut m, MAPPED + 0x200_0000, 400, "rw-p", Some("[anon:tiles]"), None);
    assert_eq!(meaning(&m), format!("Nearly all {outside} Most of that has the name [anon:tiles]."));

    map(&mut m, LIBRARY, 800, "rw-s", Some("/dev/shm/frames"), None);
    assert_eq!(meaning(&m), "About half of this memory is shared memory, which other programs can use too.");

    let mut m = program(true);
    map(&mut m, LIBRARY, 200, "rw-s", Some("/memfd:memlive-agent-rings (deleted)"), None);
    map(&mut m, PROGRAM, 100, "r-xp", SHOP, None);
    let said = "Most of this memory is memlive's own. Without memlive, the program would have about 400K in RAM.";
    assert_eq!(meaning(&m), said);
    // It is not said again below the list.
    assert_eq!(list(&m, None).notes, Vec::<String>::new());
    map(&mut m, PROGRAM + 100 * PAGE, 300, "r-xp", SHOP, None);
    assert_eq!(list(&m, None).notes, ["Without memlive, the program would have about 1600K in RAM."]);
}

/// What memlive does not know is said with the reason, and nothing is concluded
/// from it.
#[test]
fn what_is_not_known_is_said_with_the_reason() {
    let notes = |m: &Model, kept| {
        let list = list(m, kept);
        assert_eq!(list.meaning, Vec::<String>::new(), "nothing is clear");
        list.notes.join(" ")
    };
    // Not traced. malloc may have mapped the large piece, for one block.
    let mut m = program(false);
    map(&mut m, HEAP, 25, "rw-p", Some("[heap]"), None);
    map(&mut m, MAPPED, 75, "rw-p", None, None);
    let what = "memlive does not know whether 100K of the heap is in use or free, nor which code mapped the other \
                memory.";
    let why = "Allocations are not traced. To trace them, start the program with `memlive run`, or attach as root.";
    assert_eq!(notes(&m, None), format!("{what} {why}"));
    // memlive started it, and said why it cannot trace it.
    let text = "allocations are not traced: the program is statically linked, and uprobes need root";
    apply(&mut m, Source::ProcPoll, Body::Warning { from: Collector::Setup, text: text.into() });
    let why = "Allocations are not traced: the program is statically linked, and uprobes need root.";
    assert_eq!(notes(&m, None), format!("{what} {why}"));

    // Attached to while it runs.
    let mut m = program(false);
    map(&mut m, HEAP, 100, "rw-p", Some("[heap]"), None);
    apply(&mut m, Source::Agent, Body::HeapTraced { from_start: false });
    blocks(&mut m, HEAP, 10, 1000, 1008, 1, 1);
    let heap = "memlive does not know whether 390K of the heap is in use or free.";
    let why = "There are blocks from before tracing started that it may not know: it did not walk the heap.";
    assert_eq!(notes(&m, None), format!("{heap} {why}"));

    // Some blocks were left out.
    let mut m = program(true);
    map(&mut m, HEAP, 100, "rw-p", Some("[heap]"), None);
    blocks(&mut m, HEAP, 10, 1000, 1008, 1, 1);
    let why = "The recording only keeps blocks of at least 1.0 KiB.";
    assert_eq!(notes(&m, Some("blocks of at least 1.0 KiB")), format!("{heap} {why}"));
    apply(&mut m, Source::Ebpf, Body::SmallBlocksLeftOut { min_size: 512 });
    let why = "--min-alloc leaves out blocks smaller than 512 B.";
    assert_eq!(notes(&m, None), format!("{heap} {why}"));
    // glibc maps no block of that size on its own, so the program mapped this.
    map(&mut m, MAPPED, 75, "rw-p", None, None);
    assert_eq!(notes(&m, None), format!("{heap} {why}"));
    // It does map larger ones.
    apply(&mut m, Source::Ebpf, Body::SmallBlocksLeftOut { min_size: 1 << 20 });
    let what = "memlive does not know whether 390K of the heap is in use or free, nor which code mapped the other \
                memory.";
    let why = "--min-alloc leaves out blocks smaller than 1 MiB.";
    assert_eq!(notes(&m, None), format!("{what} {why}"));

    // The program executed another.
    apply(&mut m, Source::ProcPoll, Body::Exec { name: "static".into() });
    apply(&mut m, Source::ProcPoll, Body::unmap(HEAP, 100 * PAGE));
    apply(&mut m, Source::ProcPoll, Body::unmap(MAPPED, 75 * PAGE));
    map(&mut m, HEAP, 100, "rw-p", Some("[heap]"), None);
    let what = "memlive does not know whether 400K of the heap is in use or free.";
    assert_eq!(notes(&m, None), format!("{what} It does not trace the allocations of static."));

    // Its blocks lie closer together than glibc puts them.
    let mut m = program(true);
    map(&mut m, MAPPED, 100, "rw-p", None, Some(mlv_core::heap::NO_STACK));
    blocks(&mut m, MAPPED, 4000, 48, 48, 1, 1);
    let what = "memlive does not know whether 212K of the heap is in use or free.";
    let why = "The program does not use the C library's malloc, and memlive cannot read the records of another \
               allocator.";
    assert_eq!(notes(&m, None), format!("{what} {why}"));
}

/// memlive attached while the program ran, and walked the whole heap. Then it knows
/// each large block, and what code it did not see mapped is not malloc's.
#[test]
fn a_walk_of_the_whole_heap_tells_what_is_not_mallocs() {
    let mut m = program(false);
    map(&mut m, HEAP, 25, "rw-p", Some("[heap]"), None);
    map(&mut m, MAPPED, 75, "rw-p", None, None);
    apply(&mut m, Source::Agent, Body::HeapTraced { from_start: false });
    let walk = |skipped: Vec<String>| {
        let chunks = vec![Chunk { addr: HEAP, size: 25 * PAGE, state: ChunkState::InUse }];
        let regions = vec![(HEAP, HEAP + 25 * PAGE)];
        Body::HeapWalk(Arc::new(HeapWalk { regions, chunks, skipped, ..HeapWalk::default() }))
    };
    apply(&mut m, Source::Walker, walk(vec!["heap at 0x7e0000000000: damaged".into()]));
    let part = list(&m, None);
    assert_eq!(part.meaning, Vec::<String>::new());
    let why = "There are blocks from before tracing started that it may not know: the heap walk left out heap at \
               0x7e0000000000: damaged.";
    assert_eq!(part.notes, [format!("memlive does not know which code mapped the other memory. {why}")]);
    apply(&mut m, Source::Walker, walk(vec![]));
    let whole = list(&m, None);
    let meaning = "Most of this memory does not come from malloc. The program mapped it itself.";
    assert_eq!((whole.meaning.join(" "), whole.notes.len()), (meaning.into(), 0));
}

/// What the list lacks, and why it may be wrong, is said below it.
#[test]
fn what_the_list_lacks_is_said_below_it() {
    let nothing = "memlive has not looked at the program's pages, so it does not know what is in RAM.\n";
    assert_eq!(text(&list(&program(true), None), 200), nothing);

    let mut m = shop();
    kernel_says(&mut m, 5000 * PAGE);
    let lost = Body::Lost { loss: mlv_core::Loss::AgentRing, count: 3 };
    apply(&mut m, Source::Agent, lost);
    map(&mut m, MAPPED + 0x100_0000, 512, "rw-p", Some("/anon_hugepage (deleted)"), None);
    let kind = classify(Perms::parse("rw-p").unwrap(), 0, None);
    let (start, end) = (MAPPED + 0x200_0000, MAPPED + 0x200_0000 + 1024 * PAGE);
    let vma =
        Vma { start, end, perms: Perms::parse("rw-p").unwrap(), offset: 0, dev: (0, 0), inode: 0, name: None, kind };
    apply(&mut m, Source::ProcPoll, Body::map(vma));
    let want = [
        "memlive missed some of the program's allocations, so these numbers may be wrong.",
        "memlive has not looked at 4.0M of the program's address space. What is in RAM there is missing here.",
        "The program also uses 2.0M of the huge pages that the administrator has reserved. The kernel does not count \
         them as the program's memory.",
        "memlive reads the pages and the kernel's figure at different times, so the two can differ.",
    ];
    let list = list(&m, None);
    assert_eq!(list.notes, want);
    assert!(text(&list, 80).contains("\n  18.5M        in all; the kernel says 19.5M\n\nmemlive missed"));
}

/// A single small part has a row for itself, and how much is in use and free
/// always has.
#[test]
fn small_parts_share_a_row() {
    let mut m = program(true);
    map(&mut m, PROGRAM, 10_000, "r-xp", SHOP, None);
    map(&mut m, HEAP, 10, "rw-p", Some("[heap]"), None);
    blocks(&mut m, HEAP, 1, 5000, 5008, 1, 1);
    map(&mut m, 0x7fff_0000_0000, 3, "rw-p", Some("[stack]"), None);
    let rows = |m: &Model| -> Vec<String> {
        let lines = list(m, None).lines(80).into_iter().filter(|line| line.kind == LineKind::Row);
        lines.map(|line| line.text).collect()
    };
    let mut want = vec![
        "  39.1M  100%  the program's file and its libraries",
        "  <0.1M   <1%  free, but kept by malloc for new blocks",
        "  <0.1M   <1%  stacks of its threads",
        "  <0.1M   <1%  blocks in use, which malloc gave to the program",
    ];
    assert_eq!(rows(&m), want);
    map(&mut m, LIBRARY, 20, "rw-s", None, None);
    want.remove(2);
    want.push("   0.1M   <1%  the rest: shared memory and stacks");
    assert_eq!(rows(&m), want);
}

/// All sizes have the unit that suits the total.
#[test]
fn sizes_have_one_unit() {
    let sizes = |total: u64| [total, total / 100, 1, 0].map(|bytes| Unit::of(total).write(bytes));
    assert_eq!(sizes(2 << 20), ["2048K", "20K", "<1K", "0K"]);
    assert_eq!(sizes(10 << 20), ["10.0M", "0.1M", "<0.1M", "0.0M"]);
    assert_eq!(sizes(9 << 30), ["9216.0M", "92.2M", "<0.1M", "0.0M"]);
    assert_eq!(sizes(700 << 30), ["700.0G", "7.0G", "<0.1G", "0.0G"]);
    assert_eq!([percent(1, 101), percent(1, 100), percent(299, 300)], ["<1%", "1%", "100%"]);
}

/// Names come from the program: they are escaped, and long ones are cut where
/// they say the least. The file and the line stay.
#[test]
fn names_are_escaped_and_cut() {
    let mut m = program(true);
    map(&mut m, HEAP, 100, "rw-p", Some("[heap]"), None);
    let function = "shop::cache::Lru<std::string, std::vector<double>>::insert(int)";
    stack(&mut m, 1, function, Some(("/home/u/a\u{1b}b.h", 12)));
    blocks(&mut m, HEAP, 400, 1000, 1008, 4, 1);
    let list = list(&m, None);
    let lines = list.lines(80);
    let line = lines.iter().find(|line| line.kind == LineKind::Detail).unwrap();
    assert_eq!(line.text, "    293K        on pages with blocks from …insert a\\u{1b}b.h:12");
    assert!(lines.iter().all(|line| !line.text.contains('\u{1b}')));
}

/// Blocks that no traced call made keep memory too. The list says so in words.
#[test]
fn blocks_without_a_call_stack_are_named_in_words() {
    let known = [
        (WALKED, "before tracing started"),
        (NO_STACK, "code that memlive did not see"),
        (TCACHE_STRUCT, "malloc itself, for its threads' caches"),
    ];
    for (stack, from) in known {
        let mut m = program(true);
        map(&mut m, HEAP, 100, "rw-p", Some("[heap]"), None);
        blocks(&mut m, HEAP, 400, 1000, 1008, 4, stack);
        let list = list(&m, None);
        assert_eq!(list.meaning.last().unwrap(), &format!("Blocks from {from} keep most of it in RAM."));
        assert_eq!(list.rows[0].details[0].1.text(), format!("on pages with blocks from {from}"));
    }
}
