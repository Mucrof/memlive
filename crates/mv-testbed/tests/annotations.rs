//! The annotation API: a program built with include/mviewer.h and launched with
//! the preload agent reports the blocks of its own pool and its marks, and runs
//! unchanged without mviewer.
//!
//! Needs no root; needs gcc and an mviewer built with the agent, otherwise
//! the test says so and passes.

mod common;

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::time::Duration;

use common::Pipeline;
use mv_core::Body;
use mv_trace::agent::{Agent, AgentConfig};

struct Reap(std::process::Child);

impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(pools_program)]
#[test]
fn a_programs_own_pool_and_marks_are_reported() {
    if !mv_trace::agent::built_in() {
        eprintln!("skipped: mviewer was built without the preload agent");
        return;
    }
    let agent = Agent::create(&AgentConfig::default()).expect("creating the agent");
    let mut cmd = Command::new(env!("MV_POOLS"));
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped());
    for (k, v) in agent.env() {
        cmd.env(k, v);
    }
    let held = mv_proc::launch::spawn_held(cmd, agent.fds()).expect("forking");
    let pid = held.pid();
    agent.set_target(pid);
    let (tx, rx) = mv_core::pipeline();
    let reader = agent.start(pid, tx, mv_proc::clock::monotonic_ns).expect("starting the agent reader");
    let mut child = Reap(held.release().expect("starting the program"));
    let mut line = String::new();
    BufReader::new(child.0.stdout.take().unwrap()).read_line(&mut line).unwrap();
    let addrs: Vec<u64> =
        line.split_whitespace().map(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap()).collect();
    let (arena, a, b, c) = (addrs[0], addrs[1], addrs[2], addrs[3]);

    let mut p = Pipeline::new();
    p.settle(&rx, Duration::from_millis(500));
    let heap = p.model.heap();
    let bump = heap.pools().get("bump").copied().expect("the pool is known");
    assert_eq!((bump.live_count, bump.live_bytes, bump.allocs, bump.frees), (2, 400, 3, 1));
    let blocks: Vec<(u64, u64)> = heap.pool_blocks_in(arena, arena + (1 << 16)).map(|(at, b)| (at, b.size)).collect();
    assert_eq!(blocks, vec![(a, 100), (c, 300)], "the middle block was freed");
    assert!(heap.pool_blocks_in(b, b + 1).next().is_none());
    // The block from malloc that holds the pool is a block as before.
    assert_eq!(heap.at(arena).map(|(at, al)| (at, al.size)), Some((arena, 1 << 16)));
    let marks: Vec<String> = p
        .model
        .event_log()
        .iter()
        .filter_map(|e| match &e.body {
            Body::Mark { label } => Some(label.to_string()),
            _ => None,
        })
        .collect();
    assert_eq!(marks, vec!["start", "pool ready"]);
    writeln!(child.0.stdin.as_mut().unwrap()).unwrap();
    let _ = child.0.wait();
    drop(reader);
}

#[cfg(not(pools_program))]
#[test]
fn a_programs_own_pool_and_marks_are_reported() {
    eprintln!("skipped: gcc was not available to build the pools program");
}
