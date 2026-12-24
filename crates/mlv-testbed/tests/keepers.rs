//! What keeps a program's memory alive, on one that says so itself of each block
//! that it allocates (`keeps.c` of mlv-testkit). The leak scan names the same
//! keepers for every block, and its figures are the sums of those blocks.
//!
//! The program is a child of the test, which may stop and read it without
//! root. Needs gcc; without it the tests say that they skip, and pass.

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Lines};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::Arc;

use mlv_core::leaks::keepers::{Keeper, Keepers};
use mlv_core::leaks::{Held, KnownHeap};
use mlv_core::pointers::PointerScanner;
use mlv_core::walk::{ChunkState, WalkBound};
use mlv_core::{Body, Event, Model, Source};
use mlv_proc::clock::monotonic_ns;
use mlv_proc::heapwalk::walk_process;
use mlv_proc::pointers::ProcessPointers;
use mlv_testkit::programs;
use mlv_trace::inspect::ElfSymbols;

/// The program, and what it says.
struct Program {
    child: Child,
    /// Each block with its size and what keeps it, as the program calls that.
    blocks: Vec<(u64, u64, BTreeSet<String>)>,
    /// The pointer in the program's data and the blocks that lead to one block.
    chain: Vec<u64>,
}

impl Drop for Program {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn hex(s: &str) -> u64 {
    u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap()
}

impl Program {
    fn start(path: &str) -> Program {
        let mut child = Command::new(path).stdout(Stdio::piped()).spawn().expect("starting it");
        let lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut program = Program { child, blocks: Vec::new(), chain: Vec::new() };
        for line in lines.map(|line| line.expect("reading what it says")) {
            let words: Vec<&str> = line.split_whitespace().collect();
            match words[..] {
                ["block", at, size, ref keepers @ ..] => {
                    let keepers = keepers.iter().map(|k| k.to_string()).collect();
                    program.blocks.push((hex(at), size.parse().unwrap(), keepers));
                }
                ["chain", ref places @ ..] => program.chain = places.iter().map(|at| hex(at)).collect(),
                ["ready"] => return program,
                _ => panic!("{line}"),
            }
        }
        panic!("the program ended")
    }

    /// What a leak scan finds, by the blocks that a walk of the heap lists.
    fn scan(&self) -> Arc<Keepers> {
        let pid = self.child.id();
        let scanner = ProcessPointers::new(pid).with_names(Arc::new(ElfSymbols::of_process(pid)));
        scanner.reachability(&every_block_of(pid), None).expect("leak scan").keepers
    }
}

/// The blocks of the program `pid` as its calls of malloc tell of them: every one, and
/// not where malloc has its memory.
fn every_block_of(pid: u32) -> KnownHeap {
    let (_, walk) = walk_process(pid, WalkBound::Budget, monotonic_ns).expect("walking the heap");
    let live = walk.chunks.iter().filter(|c| !c.state.is_free() && c.state != ChunkState::Top);
    KnownHeap::from(live.map(|c| (c.block(), c.block() + c.usable())).collect::<Vec<_>>())
}

/// A keeper as the program calls it.
fn name(keeper: &Keeper) -> String {
    match keeper {
        Keeper::Variable { name, .. } => name.to_string(),
        Keeper::Data { path } => format!("data of {}", path.rsplit('/').next().unwrap()),
        Keeper::Storage { tid } => format!("storage={tid}"),
        Keeper::Stack { tid: Some(tid) } => format!("stack={tid}"),
        Keeper::Registers { tid } => format!("registers={tid}"),
        Keeper::Mapped => "mapped".into(),
        Keeper::Ended => "ended".into(),
        other => format!("{other:?}"),
    }
}

/// Compares what a scan of `program` finds with what the program says, where it
/// calls a variable by the name that `known` gives. Returns what the scan found.
fn compare(program: &Program, known: impl Fn(&str) -> String) -> Arc<Keepers> {
    let keepers = program.scan();
    let (mut shared, mut leaked) = (Held::default(), Held::default());
    // What each keeper keeps in all and alone, and in how many blocks.
    let mut sums = vec![(Held::default(), Held::default()); keepers.kept.len()];
    for (at, size, by) in &program.blocks {
        let set = keepers.of(*at).unwrap_or_else(|| panic!("the scan knows nothing of {at:#x}"));
        let by: BTreeSet<String> = by.iter().map(|name| known(name)).collect();
        let found: BTreeSet<String> = set.iter().map(|&k| name(&keepers.kept[k as usize].keeper)).collect();
        assert_eq!(found, by, "what keeps {at:#x}");
        let one = Held { bytes: *size, blocks: 1 };
        set.iter().for_each(|&k| sums[k as usize].0 += one);
        match set {
            [] => leaked += one,
            [k] => sums[*k as usize].1 += one,
            _ => shared += one,
        }
    }
    assert_eq!((keepers.shared, keepers.leaked), (shared, leaked));
    for (i, (kept, sum)) in keepers.kept.iter().zip(sums).enumerate() {
        let blocks = keepers.kept_by(i);
        assert_eq!(blocks.len() as u64, kept.all.blocks, "{kept:?}");
        // The C library has a few blocks of its own, of which the program does
        // not know.
        if blocks.iter().all(|at| program.blocks.iter().any(|b| b.0 == *at)) {
            assert_eq!((kept.all, kept.only), sum, "{kept:?}");
        }
    }
    let mut all = keepers.shared;
    keepers.kept.iter().for_each(|k| all += k.only);
    all += keepers.leaked;
    assert_eq!(all, keepers.live, "every block counts once");
    assert!(keepers.all_known && keepers.glibcs);
    keepers
}

/// What a keeper keeps in all and alone, by its name.
fn figures(keepers: &Keepers, of: &str) -> (Held, Held) {
    let kept = keepers.kept.iter().find(|k| name(&k.keeper) == of);
    kept.map(|k| (k.all, k.only)).unwrap_or_else(|| panic!("{of}: {:?}", keepers.kept))
}

fn held(bytes: u64, blocks: u64) -> Held {
    Held { bytes, blocks }
}

#[test]
fn every_block_has_the_keepers_that_the_program_gives_it() {
    let Some(path) = programs::keeps() else { return };
    let program = Program::start(path);
    let keepers = compare(&program, str::to_string);
    let expected = [
        ("cache", held(208_000, 400), held(208_000, 400)),
        ("left", held(2128, 4), held(40, 1)),
        ("right", held(2128, 4), held(40, 1)),
        ("ring", held(320, 8), held(320, 8)),
        ("both", held(40, 1), held(40, 1)),
        ("mapped", held(40, 1), held(40, 1)),
    ];
    for (of, all, only) in expected {
        assert_eq!(figures(&keepers, of), (all, only), "{of}");
    }
    assert_eq!((keepers.shared, keepers.leaked), (held(2088, 3), held(728, 5)));
    assert_eq!(name(&keepers.kept[0].keeper), "cache", "what keeps the most comes first");
    // The threads that have blocks of their own, by what the program calls that.
    let of_a_thread = |kind: &str| {
        let mut all = program.blocks.iter().flat_map(|(.., by)| by);
        figures(&keepers, all.find(|name| name.starts_with(kind)).expect("said by the program"))
    };
    assert_eq!(of_a_thread("stack="), (held(3040, 2), held(3040, 2)));
    assert_eq!(of_a_thread("registers="), (held(5040, 2), held(5040, 2)));

    // The shortest way to a block goes by the pointers that the program names.
    let Some((&first, blocks)) = program.chain.split_first() else { panic!("no chain") };
    let chain = keepers.chain(*blocks.last().unwrap()).expect("a way to the block");
    assert_eq!(name(&keepers.kept[chain.keeper].keeper), "cache");
    assert_eq!((chain.at, &chain.blocks[..]), (Some(first), blocks));
}

/// Without the names of its variables, the program's data is one keeper, and
/// nothing else changes.
#[test]
fn a_program_without_symbols_has_the_data_of_its_file() {
    let Some(path) = programs::keeps_stripped() else { return };
    let program = Program::start(path);
    let data = format!("data of {}", path.rsplit('/').next().unwrap());
    let variables = ["cache", "left", "right", "ring", "both"];
    let keepers = compare(&program, |name| if variables.contains(&name) { data.clone() } else { name.to_string() });
    let all = held(208_000 + 2168 + 320 + 40, 400 + 5 + 8 + 1);
    assert_eq!(figures(&keepers, &data), (all, all));
}

/// A program that builds more when it is told to, and what it says.
struct Rebuilds {
    child: Child,
    says: Lines<BufReader<ChildStdout>>,
    /// The blocks and bytes that its list keeps, and the blocks that it lost.
    kept: Held,
    lost: BTreeSet<u64>,
}

impl Drop for Rebuilds {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Rebuilds {
    fn start(path: &str) -> Rebuilds {
        let mut child = Command::new(path).stdout(Stdio::piped()).spawn().expect("starting it");
        let says = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut program = Rebuilds { child, says, kept: Held::default(), lost: BTreeSet::new() };
        program.listen();
        program
    }

    /// Takes in what the program says of its blocks, up to "ready".
    fn listen(&mut self) {
        self.lost.clear();
        for line in self.says.by_ref().map(|line| line.expect("reading what it says")) {
            let words: Vec<&str> = line.split_whitespace().collect();
            match words[..] {
                ["pid", _] => {}
                ["kept", blocks, bytes] => self.kept = held(bytes.parse().unwrap(), blocks.parse().unwrap()),
                ["lost", at] => _ = self.lost.insert(hex(at)),
                ["ready"] => return,
                _ => panic!("{line}"),
            }
        }
        panic!("the program ended")
    }

    /// Has the program free a part of its list and build more.
    fn rebuild(&mut self) {
        // SAFETY: a signal to the test's own child, which has not been waited for.
        assert_eq!(unsafe { libc::kill(self.child.id() as i32, libc::SIGUSR1) }, 0);
        self.listen();
    }
}

/// Where nobody sees the program's calls of malloc, what is known of its blocks can be
/// old: some are freed, and new ones lead to others. So it can where a list of them
/// comes now and then. The scan walks the heap itself. With that walk or with every call
/// known, it names the blocks that the program lost, and no other. All others hang on
/// the list, and only on that, but for `by_chance`: a number can look like a block's
/// address.
fn names_what_was_lost(path: &str, by_chance: u64) {
    let mut program = Rebuilds::start(path);
    let pid = program.child.id();
    let mut model = Model::default();
    let (ts, walk) = walk_process(pid, WalkBound::Budget, monotonic_ns).expect("walking the heap");
    model.apply(Event::new(ts, Source::Walker, Body::HeapWalk(Arc::new(walk))));
    program.rebuild();
    let old = |traced| {
        let mut known = KnownHeap::of(model.heap());
        known.traced = traced;
        known
    };
    let cases = [("not traced", old(false)), ("told late", old(true)), ("traced", every_block_of(pid))];
    for (case, known) in cases {
        let names = Arc::new(ElfSymbols::of_process(pid));
        let scanner = ProcessPointers::new(pid).with_names(names).with_late_blocks(case == "told late");
        let r = scanner.reachability(&known, None).expect("leak scan");
        let leaked: BTreeSet<u64> = r.unreachable.iter().map(|b| b.0).collect();
        assert_eq!(leaked, program.lost, "{case}");
        let (all, only) = figures(&r.keepers, "list");
        assert!(all == program.kept && only.blocks + by_chance >= all.blocks, "{:#?}", r.keepers.kept);
    }
}

#[test]
fn a_program_that_is_not_traced_is_judged_by_the_blocks_that_it_has() {
    let Some(path) = programs::rebuilds() else { return };
    names_what_was_lost(path, 0);
}

/// In a program linked statically the heap starts with memory that is not malloc's. It
/// lies at low addresses, which some of the sizes in the program's data look like.
#[test]
fn a_static_program_is_judged_by_the_blocks_that_it_has() {
    let Some(path) = programs::rebuilds_static() else { return };
    names_what_was_lost(path, 3);
}

/// Nor is a program scanned in the middle of malloc, where a block that the kernel has
/// just resized is not found, and the heap looks damaged. One that is there at nearly
/// every stop is scanned where its heap is whole.
#[test]
fn a_program_is_not_scanned_in_the_middle_of_malloc() {
    let Some(path) = programs::changes_heap() else { return };
    for always in [None, Some("nothing else")] {
        let mut child = Command::new(path).args(always).stdout(Stdio::piped()).spawn().expect("starting it");
        let says = BufReader::new(child.stdout.take().unwrap()).lines();
        let blocks = says.map(|line| line.expect("reading what it says")).take_while(|line| line != "ready").count();
        let scanner = ProcessPointers::new(child.id()).with_names(Arc::new(ElfSymbols::of_process(child.id())));
        let scans: Vec<_> = (0..30).map(|_| scanner.reachability(&KnownHeap::default(), None)).collect();
        let _ = child.kill();
        let _ = child.wait();
        for r in scans {
            let r = r.expect("leak scan");
            assert!(r.keepers.all_known, "{always:?}: {:#?}", r.keepers);
            assert_eq!(figures(&r.keepers, "kept").0.blocks, blocks as u64);
            // The block that malloc is about to give the program may have no pointer yet.
            if always.is_none() {
                assert!(r.unreachable.is_empty(), "{:#?}", r.keepers);
                assert_eq!(figures(&r.keepers, "large").0.blocks, 1);
            }
        }
    }
}
