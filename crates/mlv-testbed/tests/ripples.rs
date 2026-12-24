//! What a program's variables lead to, step by step, on one that says itself how
//! many blocks each of its structures has and how far away the last one is
//! (`structures.c` of mlv-testkit).
//!
//! The program is a child of the test, which may read it without root. Needs gcc;
//! without it the test says that it skips, and passes.

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};

use mlv_core::ripples::{LiveBlocks, Progress, RippleReader, Ripples};
use mlv_core::walk::{ChunkState, WalkBound};
use mlv_proc::clock::monotonic_ns;
use mlv_proc::heapwalk::walk_process;
use mlv_proc::search::ProcessContents;
use mlv_testkit::programs;

/// The program, killed and reaped when dropped.
struct Program(Child);

impl Drop for Program {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Program {
    /// What it has in RAM, by kind, and its page tables, in KiB.
    fn uses(&self) -> Vec<String> {
        let status = std::fs::read_to_string(format!("/proc/{}/status", self.0.id())).unwrap();
        let kept = ["VmRSS", "RssAnon", "RssFile", "RssShmem", "VmSwap", "VmPTE"];
        status.lines().filter(|l| kept.iter().any(|k| l.starts_with(k))).map(String::from).collect()
    }
}

#[test]
fn a_structure_is_reached_step_by_step() {
    let Some(path) = programs::structures() else { return };
    let mut child = Command::new(path).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().expect("starting it");
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines().map(|line| line.expect("what it says"));
    let program = Program(child);
    // Each structure's variable, its blocks, and the steps to the last of them.
    let said: Vec<(String, u64, usize, u32)> = lines
        .by_ref()
        .take_while(|line| line != "ready")
        .map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            let [name, at, blocks, steps] = words[..] else { panic!("{line}") };
            let at = u64::from_str_radix(at.trim_start_matches("0x"), 16).unwrap();
            (name.to_string(), at, blocks.parse().unwrap(), steps.parse().unwrap())
        })
        .collect();
    assert_eq!(said.len(), 3, "{said:?}");

    let pid = program.0.id();
    let (_, walk) = walk_process(pid, WalkBound::Budget, monotonic_ns).expect("walking the heap");
    let live = walk.chunks.iter().filter(|c| !c.state.is_free() && c.state != ChunkState::Top);
    let blocks: Vec<(u64, u64)> = live.map(|c| (c.block(), c.block() + c.usable())).collect();
    let live = LiveBlocks::from(blocks);
    let before = program.uses();
    assert_eq!(before.len(), 6, "{before:?}");
    let reader = ProcessContents::new(pid);
    let follow = |at: u64| reader.ripples(&live, at, at + 8, &Progress::default()).expect("following the pointers");
    let found: Vec<Ripples> = said.iter().map(|&(_, at, ..)| follow(at)).collect();
    // The last page alone of the large buffer was ever touched, and none was since.
    assert_eq!(program.uses(), before);

    for ((name, _, blocks, steps), found) in said.iter().zip(&found) {
        let last = found.blocks.iter().map(|b| b.step).max();
        assert_eq!((found.blocks.len(), last), (*blocks, Some(*steps)), "{name}");
        assert_eq!((found.left_out, found.more), (Default::default(), false), "{name}");
    }
    // How often the next step goes back to a lower address: never in the list that
    // lies in its order, and half of the time in the one that was shuffled.
    let back = |found: &Ripples| {
        let mut nodes: Vec<_> = found.blocks.iter().filter(|b| b.end - b.start < 100).collect();
        nodes.sort_unstable_by_key(|b| b.step);
        nodes.windows(2).filter(|next| next[1].start < next[0].start).count()
    };
    assert_eq!(back(&found[0]), 0);
    assert!((150..250).contains(&back(&found[1])), "{}", back(&found[1]));
    let of_the_tree = found[2].by_step();
    let counts: Vec<u64> = of_the_tree.iter().map(|step| step.blocks).collect();
    assert_eq!(counts, [0, 1, 2, 4, 8, 16, 32, 64, 128]);
}
