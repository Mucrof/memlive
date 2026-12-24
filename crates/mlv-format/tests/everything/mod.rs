//! A session that has one of everything a recording stores: every kind of
//! event, every kind of what they name, and a model none of whose lists stays
//! empty. Nobody ran such a program; each event is there for what it makes a
//! recording hold.
//!
//! Two kinds of tests need it whole, and say what it lacks:
//!
//! - those that hold the form of what is stored to the forms of the versions
//!   before (`src/forms.rs`);
//! - those of the redaction (`tests/redacted.rs`), for which every string in
//!   it names a home directory, and every label a secret.

use std::sync::Arc;

use mlv_core::contents::{Capture, PageCopy};
use mlv_core::event::AccessRound;
use mlv_core::leaks::image::MemoryImage;
use mlv_core::leaks::{ExitScan, Held, Leaks, Lost, LostFrom};
use mlv_core::pages::{PageFlags, PageRun, Sharers};
use mlv_core::walk::{BinTally, Chunk, ChunkState, HeapWalk, MallocParams, TrimRange, WalkedArena, WalkedCache};
use mlv_core::{
    Body, Collector, Counters, Event, ExitInfo, FrameName, Gap, Layer, Layers, Loss, Model, Perms, Source, SourceLine,
    Vma, VmaKind, VmaUsage,
};

/// A text that names a home directory.
pub const HOME: &str = "/home/someone/work/secret-project";

/// What its user wrote at a mark.
pub const LABEL: &str = "before someone logs in with hunter2";

/// What the memory kept at a mark holds.
pub const CONTENTS: &[u8; 8] = b"hunter2!";

const S: u64 = 1_000_000_000;

/// The child recorded, and the parent's thread that forked it.
pub const CHILD: u32 = 77;
const FORKING: u32 = 7;

/// The heap the program's break moves, an arena of 4 MiB, and memory for
/// mappings of other kinds.
const BRK: u64 = 0x5555_0000_0000;
const ARENA: u64 = 0x7f00_0000_0000;
const OTHERS: u64 = 0x7f10_0000_0000;
const PAGE: u64 = 4096;

fn text(of: &str) -> Arc<str> {
    format!("{HOME}/{of}").into()
}

fn vma(start: u64, pages: u64, kind: VmaKind, name: Option<Arc<str>>) -> Vma {
    let perms = Perms { read: true, write: kind != VmaKind::Code, exec: kind == VmaKind::Code, shared: false };
    let (offset, dev, inode) = if name.is_some() { (2 * PAGE, (8, 1), 9) } else { (0, (0, 0), 0) };
    Vma { start, end: start + pages * PAGE, perms, offset, dev, inode, name, kind }
}

/// The model the recording starts from, in `version` of the format: the
/// child's as it was forked, with its parent's memory.
pub fn at_the_fork(version: u32) -> Model {
    let mut parent = Model::default();
    let bodies = [
        Body::Map { vma: Box::new(vma(ARENA, 1024, VmaKind::Malloc, None)), stack: 1 },
        Body::ThreadStart { tid: FORKING, name: text("parent") },
        Body::HeapTraced { from_start: true },
        Body::Stack { id: 1, frames: vec![0x40_1010, 0x40_1020], cut: false },
        Body::Alloc { addr: ARENA + 16, size: 100, stack: 1 },
        Body::Fork { child: CHILD, name: text("child") },
    ];
    for (i, body) in (0..).zip(bodies) {
        parent.apply(Event { ts_ns: S + i, tid: FORKING, src: Source::Agent, body });
    }
    let mut child = parent.inherit(CHILD, FORKING, S + 10);
    if version >= 33 {
        // As if read from a recording that lacks events before it.
        let applied = child.events_applied();
        child.read_after([Gap { from_ns: S, until_ns: S + 9, events: 5, right_ns: Some(S + 10) }], applied);
    }
    child
}

/// What a heap walk found; `whole` if it left nothing out.
fn walk(whole: bool) -> HeapWalk {
    let chunk = |page: u64, size, state| Chunk { addr: ARENA + page * PAGE, size, state };
    let bin = |index| {
        let mut bin = BinTally::new(index);
        bin.add(64);
        bin.add(96);
        bin
    };
    let mut arena = WalkedArena::new(ARENA + 32, true);
    arena.heaps = vec![(ARENA, ARENA + 1024 * PAGE)];
    arena.threads = vec![FORKING, 12];
    (arena.top, arena.top_size) = (ARENA + 1000 * PAGE, 24 * PAGE);
    (arena.system_mem, arena.max_system_mem) = (1024 * PAGE, 1025 * PAGE);
    (arena.bins, arena.fast) = (vec![bin(5)], vec![bin(1)]);
    arena.trim = vec![TrimRange { start: ARENA + 1001 * PAGE, end: ARENA + 1003 * PAGE, resident: PAGE }];
    arena.trim_known = true;
    HeapWalk {
        regions: vec![(ARENA, ARENA + 1024 * PAGE)],
        chunks: vec![
            chunk(900, 64, ChunkState::InUse),
            chunk(901, 80, ChunkState::Binned),
            chunk(902, 96, ChunkState::Tcache { tid: 12 }),
            chunk(903, 656, ChunkState::TcacheStruct { tid: 12 }),
            chunk(904, 3 * PAGE, ChunkState::Mapped),
            chunk(1000, 24 * PAGE, ChunkState::Top),
        ],
        arenas: vec![arena],
        skipped: if whole { Vec::new() } else { vec![text("left out").to_string()] },
        stopped_ns: 1_234,
        retries: 2,
        glibc: text("glibc").to_string(),
        params: Some(MallocParams {
            addr: ARENA - 1,
            mmap_threshold: 1 << 17,
            dynamic_threshold: true,
            trim_threshold: 1 << 18,
            top_pad: 3,
            mapped: 4,
            mapped_peak: 5,
            mapped_limit: 6,
            mapped_bytes: 7,
            mapped_bytes_peak: 8,
            arena_test: 9,
            arena_max: 10,
            sbrk_base: 11,
            tcache_bins: 12,
            tcache_max_bytes: 13,
            tcache_count: 14,
            thp_pagesize: 15,
        }),
        caches: vec![WalkedCache { tid: 12, addr: ARENA + 903 * PAGE + 16, bins: vec![bin(0)] }],
    }
}

/// Memory kept at a mark: a page of every state.
fn contents() -> Capture {
    let mut kept = Capture::new(ARENA, ARENA + 5 * PAGE, LABEL.into());
    kept.push_copied(ARENA, &CONTENTS.repeat(512));
    kept.push_missing(ARENA + PAGE, ARENA + 2 * PAGE, PageCopy::NotInRam);
    kept.push_missing(ARENA + 2 * PAGE, ARENA + 3 * PAGE, PageCopy::Swapped);
    kept.push_missing(ARENA + 3 * PAGE, ARENA + 4 * PAGE, PageCopy::Unreadable);
    kept.stopped_ns = 321;
    kept
}

/// Every kind of loss there was as of format `version`.
fn losses(_version: u32) -> Vec<Loss> {
    let layers = Layer::ALL.into_iter().flat_map(|l| [Loss::EbpfRing(l), Loss::EbpfState(l), Loss::EbpfInFlight(l)]);
    let others = [
        Loss::EbpfLive,
        Loss::EbpfUnmarked,
        Loss::AgentRing,
        Loss::AgentDamaged,
        Loss::AgentBroken,
        Loss::AgentUnknown,
        Loss::RepeatedFree,
        Loss::FirstFreeTwice,
        Loss::ChildNotFollowed,
        Loss::AgentRefused,
        Loss::AgentStopped,
        Loss::AgentSealed,
        Loss::EbpfThreadDetails,
    ];
    layers.chain(others).collect()
}

/// The events of the session, as a recording of format `version` has them:
/// what a later version added is not among those of an earlier one. What a
/// version adds goes to the end, or takes the default an earlier one is read
/// with, so that the events of the earlier ones stay as they are.
pub fn events(version: u32) -> Vec<Event> {
    use Source::*;
    let at = |block: u64| ARENA + 16 * block;
    let alloc = |block, size, stack| (Agent, Body::Alloc { addr: at(block), size, stack });
    let free = |addr, stack| (Agent, Body::Free { addr, size: None, stack });
    let map = |src, vma, stack| (src, Body::Map { vma: Box::new(vma), stack });
    let named =
        |function: &str, file: Option<&str>, line| SourceLine { function: text(function), file: file.map(text), line };
    let mut all: Vec<(Source, Body)> = vec![
        // Two programs after the child's copy of its parent's: the first's
        // figures are kept as it is replaced.
        (Ebpf, Body::Exec { name: text("first") }),
        (Agent, Body::HeapTraced { from_start: true }),
        alloc(1, 24, 1),
        (Ebpf, Body::Exec { name: text("second") }),
        (Agent, Body::HeapTraced { from_start: true }),
        map(Agent, vma(ARENA, 1024, VmaKind::Malloc, None), 1),
        // Call stacks, with the lines and inlined functions of their frames.
        (Agent, Body::Stack { id: 2, frames: vec![0x40_1010, 0x40_1020], cut: false }),
        (Agent, Body::Stack { id: 3, frames: vec![0x40_1010, 0x40_1030, u64::MAX], cut: true }),
        (
            Agent,
            Body::StackNames {
                id: 2,
                names: vec![
                    FrameName::from("malloc"),
                    FrameName::new(vec![named("inlined", Some("a.h"), 3), named("main", Some("a.c"), 40)]).unwrap(),
                ],
            },
        ),
        // Blocks: several in a page, one alone in another, one over several
        // pages; freed at once, later, and by another thread.
        alloc(1, 24, 2),
        alloc(4, 40, 3),
        alloc(8, 100, 2),
        alloc(512, 64, 2),
        alloc(1024, 3 * PAGE, 3),
        free(at(4), 3),
        alloc(2 * 1024, 48, 2),
        free(at(2 * 1024), 0),
        alloc(3 * 1024, 5 * PAGE, 3),
        (Agent, Body::Free { addr: at(3 * 1024), size: Some(5 * PAGE + 8), stack: 2 }),
        (Agent, Body::Realloc { old: at(1), new: at(16), size: 200, begin_ns: 0, stack: 3 }),
        // Wrong frees: of a block freed before, of what lies in memory freed
        // before, inside a block, and of what is no block.
        free(at(4), 2),
        free(at(5), 2),
        free(at(9), 3),
        free(BRK - 64, 2),
        // A block where another still is, whose free was missed, and blocks
        // whose memory goes before their free.
        alloc(8, 16, 2),
        alloc(6 * 1024, 72, 3),
        (Agent, Body::Unmap { start: at(6 * 1024), len: 2 * PAGE, stack: 2 }),
        // The program's own pools.
        (Agent, Body::PoolAlloc { pool: text("pool"), addr: at(1024) + 64, size: 32, stack: 2 }),
        (Agent, Body::PoolAlloc { pool: text("pool"), addr: at(1024) + 128, size: 33, stack: 3 }),
        (Agent, Body::PoolFree { pool: text("pool"), addr: at(1024) + 64 }),
        (Agent, Body::TracerCost { calls: 1000, sampled: 15, sampled_ns: 900, blocked_ns: 20 }),
        (Agent, Body::TracerCost { calls: 2000, sampled: 31, sampled_ns: 1900, blocked_ns: 21 }),
    ];
    // A mapping of every kind, the calls that make some, and what becomes of
    // them.
    for (i, kind) in (0..).zip(VmaKind::ALL) {
        let name = (kind != VmaKind::Anon).then(|| text(&format!("lib{i}.so")));
        all.push((ProcPoll, Body::map(vma(OTHERS + i * 64 * PAGE, 32, kind, name))));
    }
    all.extend([
        map(Agent, vma(BRK, 33, VmaKind::Heap, Some("[heap]".into())), 2),
        map(Ebpf, vma(OTHERS + 8 * PAGE, 4, VmaKind::Anon, None), 3),
        (
            Ebpf,
            Body::Remap {
                old_start: OTHERS + 8 * PAGE,
                old_len: 4 * PAGE,
                new_start: OTHERS + 2048 * PAGE,
                new_len: 6 * PAGE,
                begin_ns: 0,
                stack: 2,
            },
        ),
        (
            Ebpf,
            Body::Protect {
                start: OTHERS + 64 * PAGE,
                len: 2 * PAGE,
                perms: Perms { read: false, write: false, exec: true, shared: true },
                stack: 3,
            },
        ),
        (Ebpf, Body::Unmap { start: OTHERS + 128 * PAGE, len: PAGE, stack: 2 }),
        (Ebpf, Body::Discard { start: OTHERS + 192 * PAGE, len: PAGE, stack: 2 }),
        // What is in RAM, written, accessed and shared.
        (
            PageScan,
            Body::PageRuns {
                start: ARENA,
                end: ARENA + 16 * PAGE,
                runs: vec![
                    PageRun {
                        start: ARENA,
                        end: ARENA + 3 * PAGE,
                        flags: PageFlags(PageFlags::PRESENT | PageFlags::SOFT_DIRTY),
                    },
                    PageRun { start: ARENA + 5 * PAGE, end: ARENA + 6 * PAGE, flags: PageFlags(PageFlags::SWAPPED) },
                ],
            },
        ),
        (
            PageScan,
            Body::Accesses(Box::new(AccessRound {
                start: ARENA,
                end: ARENA + 16 * PAGE,
                tracked: vec![(ARENA, ARENA + 3 * PAGE)],
                accessed: vec![(ARENA + PAGE, ARENA + 2 * PAGE)],
            })),
        ),
        (
            PageScan,
            Body::Sharing {
                start: ARENA,
                end: ARENA + 16 * PAGE,
                runs: vec![(ARENA, ARENA + PAGE, Sharers::PRIVATE), (ARENA + PAGE, ARENA + 3 * PAGE, 2)],
            },
        ),
        (
            ProcPoll,
            Body::Usage(vec![VmaUsage {
                start: OTHERS + 64 * PAGE,
                end: OTHERS + 96 * PAGE,
                rss: 101,
                pss: 102,
                swap: 103,
                anonymous: 104,
                anon_huge: 105,
                private: 106,
                shared: 107,
            }]),
        ),
        (
            ProcPoll,
            Body::Counters(Box::new(Counters {
                rss: 201,
                rss_anon: 202,
                rss_file: 203,
                rss_shmem: 204,
                swap: 205,
                rss_peak: 206,
                threads: 207,
            })),
        ),
        (Ebpf, Body::Rss { file: 301, anon: 302, swap: 303, shmem: 304 }),
        // Threads.
        (Ebpf, Body::ThreadStart { tid: 12, name: text("worker") }),
        (
            Ebpf,
            Body::ThreadStack {
                tid: 12,
                start: OTHERS + 321 * PAGE,
                end: OTHERS + 351 * PAGE,
                tls: OTHERS + 351 * PAGE + 64,
            },
        ),
        (Ebpf, Body::StackPointer { tid: 12, sp: OTHERS + 340 * PAGE }),
        (Ebpf, Body::ThreadRename { tid: 12, name: text("renamed") }),
        (Ebpf, Body::ThreadStart { tid: 13, name: text("brief") }),
        (Ebpf, Body::ThreadExit { tid: 13 }),
        (Ebpf, Body::Fork { child: 78, name: text("grandchild") }),
        // Marks, and memory kept at one.
        (Launcher, Body::Mark { label: LABEL.into() }),
        (Launcher, Body::Mark { label: "mark 1".into() }),
        (Walker, Body::Contents(Arc::new(contents()))),
    ]);
    // The end, and the leak scan before it: what it copied, then what it
    // found.
    let copied = ExitScan::copied(MemoryImage::with_room([(ARENA, ARENA + PAGE)]), 501).without_image();
    all.extend([
        (Launcher, Body::ExitScan(Arc::new(ExitScan::nothing(text("no scan"))))),
        (Launcher, Body::ExitScan(Arc::new(copied.clone()))),
        (
            Launcher,
            Body::ExitScan(Arc::new(copied.with(Leaks {
                leaked: Held { bytes: 401, blocks: 402 },
                live: Held { bytes: 403, blocks: 404 },
                inherited: Held { bytes: 405, blocks: 406 },
                stacks: vec![(2, Held { bytes: 407, blocks: 408 })],
                complete: true,
                lost: (version >= 34).then(|| Lost {
                    blocks: Held { bytes: 409, blocks: 410 },
                    stacks: vec![LostFrom {
                        stack: 2,
                        blocks: Held { bytes: 411, blocks: 412 },
                        with_them: Held { bytes: 413, blocks: 414 },
                    }],
                }),
            }))),
        ),
        (Launcher, Body::Exit(ExitInfo { code: Some(3), ..ExitInfo::default() })),
        (Launcher, Body::Exit(ExitInfo { code: None, signal: Some(9), core_dumped: true, oom_killed: true })),
    ]);
    // What collection lost and said, and how the layers healed.
    all.extend([
        (Launcher, Body::Collection { method: text("method") }),
        (
            PageScan,
            Body::Fault {
                from: Collector::Access,
                stops: Layers::of(&[Layer::Access, Layer::Sharing]),
                text: text("fault"),
            },
        ),
        (Launcher, Body::Collection { method: text("another method") }),
    ]);
    all.extend(losses(version).into_iter().zip(1..).map(|(loss, count)| (Agent, Body::Lost { loss, count })));
    all.extend([
        (Walker, Body::HeapWalk(Arc::new(walk(true)))),
        (Reconcile, Body::Synced { drift_bytes: 40, started_ns: 2 * S - 1 }),
        (Walker, Body::HeapWalk(Arc::new(walk(false)))),
    ]);
    all.extend(Collector::ALL.map(|from| (from.source(), Body::Warning { from, text: text(from.name()) })));
    if version >= 35 {
        all.push((Ebpf, Body::SmallBlocksLeftOut { min_size: 501 }));
    }
    if version >= 33 {
        // Events missing from a recording that was damaged, with enough after
        // them for a snapshot that knows of them.
        all.push((Launcher, Body::Gap { until_ns: 3 * S, events: 601 }));
        all.extend((0..60).map(|i| (Launcher, Body::Mark { label: format!("mark {i}").into() })));
    }
    let events = all.into_iter().zip(0u64..).map(|((src, mut body), i)| {
        let ts_ns = S + 20 + i * 2_000_000;
        // A call that moves memory begins a little before it is told.
        if let Body::Remap { begin_ns, .. } | Body::Realloc { begin_ns, .. } = &mut body {
            *begin_ns = ts_ns - 1000;
        }
        Event { ts_ns, tid: if i % 5 == 0 { 12 } else { CHILD }, src, body }
    });
    events.collect()
}
