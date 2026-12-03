//! A multi-threaded C++ program launched with the preload agent, without root,
//! has every allocation captured from its first instruction. At each quiet
//! point, mviewer's live heap per site and per thread matches the program's own
//! accounting, and no free ever names a block mviewer did not see allocated,
//! while the mappings are followed from /proc snapshots as `mviewer run` does
//! without root.
//!
//! Needs g++ (the program is built by this crate's build script) and an
//! mviewer built with the agent; otherwise the test says so and passes.

mod common;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use common::Pipeline;
use mv_core::{Model, Source};
use mv_trace::agent::{Agent, AgentConfig};

const SITES: [&str; 5] = ["make_node", "make_buffer", "make_vector", "make_string", "grow_block"];

fn site_of(model: &Model, stack: u32) -> Option<&'static str> {
    let site = model.heap().stack(stack)?.site()?;
    SITES.iter().copied().find(|s| site.strip_prefix(s).is_some_and(|rest| rest.starts_with(['(', '['])))
}

type Live = (i64, i64);

fn measured(model: &Model) -> (BTreeMap<&'static str, Live>, BTreeMap<u32, Live>) {
    let mut sites = BTreeMap::new();
    let mut threads = BTreeMap::new();
    for (_, al) in model.heap().allocations() {
        let Some(site) = site_of(model, al.stack) else { continue };
        let s = sites.entry(site).or_insert((0, 0));
        s.0 += al.size as i64;
        s.1 += 1;
        let t = threads.entry(al.tid).or_insert((0, 0));
        t.0 += al.size as i64;
        t.1 += 1;
    }
    (sites, threads)
}

struct Reap(std::process::Child);

impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(heap_workers)]
#[test]
fn every_allocation_is_captured_from_the_first_instruction() {
    if !mv_trace::agent::built_in() {
        eprintln!("skipped: mviewer was built without the preload agent");
        return;
    }
    // MV_AGENT_SMALL=1 uses tiny rings, so that threads keep finding their
    // ring full and must wait for the reader: nothing may be lost then.
    let small = std::env::var("MV_AGENT_SMALL").is_ok_and(|v| v == "1");
    let cfg = if small {
        AgentConfig { slots: 2, ring_bytes: 4096, fallback_bytes: 4096, ..AgentConfig::default() }
    } else {
        AgentConfig::default()
    };
    // The agent walks stacks with the call frame information, as `--unwind
    // auto` does: with a C++ library that keeps no frame pointers first in
    // LD_LIBRARY_PATH (Fedora's), the sites must stay exact. MV_AGENT_UNWIND=fp
    // walks by frame pointers alone.
    let unwind = std::env::var("MV_AGENT_UNWIND").map_or(true, |v| v != "fp");
    let cfg = AgentConfig { unwind, ..cfg };
    let agent = Agent::create(&cfg).expect("creating the agent");
    let mut cmd = Command::new(env!("MV_HEAP_WORKERS"));
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped());
    for (k, v) in agent.env() {
        cmd.env(k, v);
    }
    let held = mv_proc::launch::spawn_held(cmd, agent.fds()).expect("forking heap-workers");
    let pid = held.pid();
    agent.set_target(pid);
    let (tx, rx) = mv_core::pipeline();
    let reader = agent.start(pid, tx, mv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    let mut child = Reap(held.release().expect("starting heap-workers"));

    let mut stdin = child.0.stdin.take().unwrap();
    let (line_tx, lines) = mpsc::channel::<String>();
    let stdout = child.0.stdout.take().unwrap();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let _ = line_tx.send(line);
        }
    });
    let next_line = || lines.recv_timeout(Duration::from_secs(60)).expect("heap-workers stopped talking");
    let early: usize = next_line().strip_prefix("early ").expect("early line").parse().unwrap();
    let mut p = Pipeline::new();
    writeln!(stdin, "go").unwrap();

    // Without root, `mviewer run` follows the mappings by reading
    // /proc/<pid>/maps ten times a second, and the model reconciles each
    // snapshot: a glibc arena that grew in between must keep its blocks.
    let mut last_snapshot = Instant::now();
    for phase in 1..=3 {
        let mut truth_sites = BTreeMap::new();
        let mut truth_threads = BTreeMap::new();
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            assert!(Instant::now() < deadline, "phase {phase} never went quiet");
            p.pump(&rx, Duration::from_millis(5));
            if last_snapshot.elapsed() >= Duration::from_millis(100) {
                last_snapshot = Instant::now();
                p.feed(vec![common::snapshot(pid)], false);
            }
            let Ok(line) = lines.try_recv() else { continue };
            let f: Vec<&str> = line.split_whitespace().collect();
            match f.as_slice() {
                ["site", name, bytes, count] => {
                    let name = SITES.iter().copied().find(|s| s == name).unwrap();
                    truth_sites.insert(name, (bytes.parse::<i64>().unwrap(), count.parse::<i64>().unwrap()));
                }
                ["thread", tid, bytes, count] => {
                    truth_threads.insert(tid.parse::<u32>().unwrap(), (bytes.parse().unwrap(), count.parse().unwrap()));
                }
                ["quiet", n] => {
                    assert_eq!(n.parse::<i32>().unwrap(), phase);
                    break;
                }
                _ => {}
            }
        }
        p.feed(vec![common::snapshot(pid)], false);
        p.settle(&rx, Duration::from_millis(1000));
        let heap = p.model.heap();
        let (sites, threads) = measured(&p.model);
        eprintln!(
            "phase {phase}: {} live blocks traced, {} events, {} lost, {} inferred frees, {} frees of unknown blocks",
            heap.len(),
            p.events,
            p.model.lost_events(),
            heap.inferred_frees,
            heap.frees_of_unknown
        );
        assert_eq!(p.model.lost_events(), 0, "calls were dropped");
        assert_eq!(heap.frees_of_unknown, 0, "a free named a block whose allocation was not seen");
        assert_eq!(heap.inferred_frees, 0, "a free was missed");
        assert!(heap.all_known(), "tracing started with the program");
        // Its threads free each other's blocks, whose allocations can come
        // after the frees from another ring: no free may stay wrong.
        assert!(heap.checks_frees(), "every free is checked");
        assert_eq!(heap.error_count(), 0, "wrong frees in a right program: {:?}", heap.errors());
        assert_eq!(sites, truth_sites, "per-site live heap (bytes, blocks), phase {phase}");
        assert_eq!(threads, truth_threads, "per-thread live heap of the five sites, phase {phase}");
        writeln!(stdin).unwrap();
    }
    // The early blocks, allocated before "go", were seen allocated too.
    assert!(p.model.heap().total().allocs as usize > early);
    assert!(p.model.tracer_cost().is_some(), "the agent reported its cost");
    drop(stdin);
    let _ = child.0.wait();
    drop(reader);
    // The last records and the final cost report arrive as the reader stops.
    p.settle(&rx, Duration::from_millis(100));
    let cost = p.model.tracer_cost().unwrap();
    eprintln!("agent cost: {:.0} ns per call, {:.1}% of a core", cost.ns_per_call, cost.cores * 100.0);
    assert!(p.events > 0);
    let _ = Source::Agent;
}

#[cfg(not(heap_workers))]
#[test]
fn every_allocation_is_captured_from_the_first_instruction() {
    eprintln!("skipped: g++ was not available to build heap-workers");
}
