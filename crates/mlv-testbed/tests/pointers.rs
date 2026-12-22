//! Pointer navigation on a program whose pointers are known: the conservative
//! leak scan finds exactly the blocks it leaked, a cycle included, and none of
//! those whose only pointers lie outside its data and stacks, and "who points
//! here" finds the global that holds its list and the node that points at the
//! next one.
//!
//! The program is a child of the test, which may stop and read it without
//! root. Needs gcc; without it the test says it skips and passes.

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use mlv_core::leaks::KnownHeap;
use mlv_core::pointers::{Holder, PointerScanner};
use mlv_core::walk::ChunkState;
use mlv_proc::pointers::ProcessPointers;
use mlv_testkit::built;

struct Reap(std::process::Child);

impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn hex(s: &str) -> u64 {
    u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap()
}

#[test]
fn leaks_and_the_pointers_to_a_block_are_found() {
    let Some(program) = built!("MLV_POINTERS") else { return };
    let mut child =
        Reap(Command::new(program).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().expect("starting it"));
    let pid = child.0.id();
    let mut out = BufReader::new(child.0.stdout.take().unwrap());
    let mut lines = Vec::new();
    while lines.len() < 4 {
        let mut l = String::new();
        out.read_line(&mut l).unwrap();
        lines.push(l.split_whitespace().map(String::from).collect::<Vec<_>>());
    }
    let leak = hex(&lines[0][1]);
    let cycle = [hex(&lines[1][1]), hex(&lines[1][2])];
    let kept: Vec<u64> = lines[2][1..].iter().map(|at| hex(at)).collect();
    let (head, global) = (hex(&lines[3][1]), hex(&lines[3][3]));

    // The live blocks, from a walk of the heap.
    let (_, walk) =
        mlv_proc::heapwalk::walk_process(pid, mlv_core::walk::WalkBound::Budget, mlv_proc::clock::monotonic_ns)
            .expect("walking the heap");
    let blocks: Vec<(u64, u64)> = walk
        .chunks
        .iter()
        .filter(|c| !c.state.is_free() && c.state != ChunkState::Top)
        .map(|c| (c.block(), c.block() + c.usable()))
        .collect();
    let scanner = ProcessPointers::new(pid);
    let r = scanner.reachability(&KnownHeap::from(blocks.clone()), None).expect("leak scan");
    let mut unreachable: Vec<u64> = r.unreachable.iter().map(|b| b.0).collect();
    // What the program keeps is known, the block mapped on its own in one
    // mapping with the memory that points at it.
    assert!(kept.iter().all(|k| blocks.iter().any(|b| b.0 == *k)), "{kept:x?}");
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    let own = maps.lines().any(|l| {
        let (start, end) = l.split_once(' ').unwrap().0.split_once('-').unwrap();
        (hex(start)..hex(end)).contains(&kept[0]) && (hex(start)..hex(end)).contains(&(kept[0] - 4096))
    });
    assert!(own, "one mapping:\n{maps}");
    eprintln!(
        "{} blocks, {} reachable; unreachable {unreachable:x?}; read {} bytes of roots, {} of blocks; stopped {:.2} ms",
        r.blocks,
        r.reachable,
        r.root_bytes,
        r.block_bytes,
        r.stopped_ns as f64 / 1e6
    );
    // One block of the cycle stands for the other.
    let (lost, others) = unreachable.split_at(r.with_them.len());
    assert!(lost.contains(&leak) && others.iter().all(|at| cycle.contains(at)), "{lost:x?} lost, then {others:x?}");
    let mut with_them: Vec<u64> = r.with_them.iter().map(|with_it| with_it.blocks).collect();
    with_them.sort_unstable();
    assert_eq!(with_them, [0, 1]);
    let mut expected = vec![leak, cycle[0], cycle[1]];
    expected.sort_unstable();
    unreachable.sort_unstable();
    assert_eq!(unreachable, expected, "exactly the leaked block and the leaked cycle");

    // The head of the list is held by the global, each node by the one
    // before it, at its `next` field (its first word).
    let hits = scanner.who_points(head, head + 32, 16).expect("who points").hits;
    assert!(hits.iter().any(|h| h.holder == Holder::Memory(global)), "{hits:x?}");
    let second = blocks.iter().map(|b| b.0).find(|&b| {
        let hits = scanner.who_points(b, b + 1, 4).unwrap().hits;
        hits.iter().any(|h| h.holder == Holder::Memory(head))
    });
    assert!(second.is_some(), "the head node points at the second one");
    writeln!(child.0.stdin.as_mut().unwrap()).unwrap();
}
