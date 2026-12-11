//! The annotation API: a program built with include/memlive.h and launched
//! with the preload agent reports the blocks of its own pool and its marks, and
//! runs unchanged without memlive.
//!
//! Needs no root; needs gcc and a memlive built with the agent, otherwise
//! the test says it skips and passes.

mod common;

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::time::Duration;

use common::Pipeline;
use mlv_core::Body;
use mlv_testkit::{Need, built, skip};
use mlv_trace::agent::{Agent, AgentConfig};

struct Reap(std::process::Child);

impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn a_programs_own_pool_and_marks_are_reported() {
    let Some(program) = built!("MLV_POOLS") else { return };
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let agent = Agent::create(&AgentConfig::default()).expect("creating the agent");
    let mut cmd = Command::new(program);
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped());
    for (k, v) in agent.env() {
        cmd.env(k, v);
    }
    let held = mlv_proc::launch::spawn_held(cmd, agent.fds()).expect("forking");
    let pid = held.pid();
    agent.set_target(pid);
    let (tx, rx) = mlv_core::pipeline();
    let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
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

/// The header puts a USDT probe at each annotation: notes that memlive
/// finds in the program, each pointing at a nop.
#[test]
fn the_annotations_are_usdt_probes_in_the_program() {
    use std::os::unix::fs::FileExt;
    let Some(program) = built!("MLV_POOLS") else { return };
    let path = std::path::Path::new(program);
    let probes = mlv_trace::usdt::probes(path).expect("reading the program");
    let mut names: Vec<&str> = probes.iter().filter(|p| p.provider == "memlive").map(|p| p.name.as_str()).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names, vec!["mark", "pool_alloc", "pool_free"], "{probes:?}");
    let file = std::fs::File::open(path).unwrap();
    // The first three argument registers, and a nop, of the machine.
    #[cfg(target_arch = "x86_64")]
    let (args, nop): (&str, &[u8]) = ("8@%rdi 8@%rsi 8@%rdx", &[0x90]);
    #[cfg(target_arch = "aarch64")]
    let (args, nop): (&str, &[u8]) = ("8@x0 8@x1 8@x2", &[0x1f, 0x20, 0x03, 0xd5]);
    for p in &probes {
        assert_eq!(p.args, args);
        let mut code = vec![0u8; nop.len()];
        file.read_exact_at(&mut code, p.offset).unwrap();
        assert_eq!(code, nop, "{} at {:#x} is a nop", p.name, p.offset);
    }
}

/// Attached to with eBPF (root), where the preload agent is not there, the
/// program's annotations arrive through its USDT probes.
#[test]
fn annotations_arrive_through_usdt_probes_when_attaching() {
    use mlv_trace::{TraceConfig, Tracer};
    let Some(program) = built!("MLV_POOLS") else { return };
    if !common::is_root() {
        return skip(Need::Root, "eBPF needs root (run the test binary with sudo)");
    }
    let mut child = Reap(Command::new(program).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().expect("starting"));
    let pid = child.0.id();
    let mut out = BufReader::new(child.0.stdout.take().unwrap());
    let mut line = String::new();
    out.read_line(&mut line).unwrap();
    let hex = |s: &str| u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).unwrap();
    let a = hex(line.split_whitespace().nth(1).unwrap());
    let (tx, rx) = mlv_core::pipeline();
    let tracer = Tracer::start(pid, TraceConfig::default(), tx, None).expect("starting eBPF tracing");
    assert!(tracer.annotations >= 3, "{} probe sites attached", tracer.annotations);
    writeln!(child.0.stdin.as_mut().unwrap(), "again").unwrap();
    line.clear();
    out.read_line(&mut line).unwrap();
    let d = hex(&line);
    let mut seen = Vec::new();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while seen.len() < 3 && std::time::Instant::now() < deadline {
        let Ok(mlv_core::Message::Events(batch)) = rx.recv_timeout(Duration::from_millis(100)) else { continue };
        for e in batch {
            match e.body {
                Body::PoolAlloc { pool, addr, size, .. } => seen.push(format!("alloc {pool} {addr:#x} {size}")),
                Body::PoolFree { pool, addr } => seen.push(format!("free {pool} {addr:#x}")),
                Body::Mark { label } => seen.push(format!("mark {label}")),
                _ => {}
            }
        }
    }
    assert_eq!(seen, vec![format!("alloc bump {d:#x} 50"), format!("free bump {a:#x}"), "mark again".to_string()]);
    writeln!(child.0.stdin.as_mut().unwrap()).unwrap();
    drop(tracer);
}
