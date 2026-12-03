//! Attached to a running multi-threaded C++ program as root, through the
//! preload agent loaded into it instead of uprobes, the per-site and per-thread
//! live heap mviewer builds matches the program's own accounting at its quiet
//! points; detached, the program goes on and ends as it would have.
//!
//! Needs root (ptrace of a process that is not a child, pidfd_getfd) and
//! g++ (the program is built by this crate's build script). Without them
//! the test says so and passes; run the test binary under sudo.

mod common;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use common::{Pipeline, snapshot};
use mv_core::Model;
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

#[cfg(all(heap_workers, target_arch = "x86_64"))]
#[test]
fn the_agent_loaded_into_a_running_program_matches_its_accounting() {
    if !common::is_root() {
        eprintln!("skipped: needs root to load the agent into a running program (run the test binary with sudo)");
        return;
    }
    if !mv_trace::agent::built_in() {
        eprintln!("skipped: mviewer was built without the preload agent");
        return;
    }
    let mut child = Reap(
        Command::new(env!("MV_HEAP_WORKERS"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("starting heap-workers"),
    );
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
    let pid = child.0.id();

    // Loaded after the early blocks were allocated: they are freed in phase
    // 1, frees of blocks the agent never saw.
    let started = Instant::now();
    let agent = Agent::inject(pid, &AgentConfig::default()).expect("loading the agent into heap-workers");
    eprintln!("the agent was loaded in {:?}", started.elapsed());
    let (tx, rx) = mv_core::pipeline();
    let reader = agent.start(pid, tx, mv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    let mut p = Pipeline::new();
    p.feed(vec![snapshot(pid)], false);
    writeln!(stdin, "go").unwrap();

    let mut last_snapshot = Instant::now();
    for phase in 1..=3 {
        let mut truth_sites = BTreeMap::new();
        let mut truth_threads = BTreeMap::new();
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            assert!(Instant::now() < deadline, "phase {phase} never went quiet");
            p.pump(&rx, Duration::from_millis(5));
            // The mappings, from /proc as without eBPF.
            if last_snapshot.elapsed() >= Duration::from_millis(100) {
                last_snapshot = Instant::now();
                p.feed(vec![snapshot(pid)], false);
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
        p.feed(vec![snapshot(pid)], false);
        p.settle(&rx, Duration::from_millis(1000));
        let (sites, threads) = measured(&p.model);
        eprintln!(
            "phase {phase}: {} live blocks traced, {} events, {} lost, {} inferred frees, {} frees of unknown blocks",
            p.model.heap().len(),
            p.events,
            p.model.lost_events(),
            p.model.heap().inferred_frees,
            p.model.heap().frees_of_unknown
        );
        assert_eq!(p.model.lost_events(), 0, "calls were dropped");
        assert_eq!(sites, truth_sites, "per-site live heap (bytes, blocks), phase {phase}");
        assert_eq!(threads, truth_threads, "per-thread live heap of the five sites, phase {phase}");
        // After the last phase it waits, until the agent is detached.
        if phase < 3 {
            writeln!(stdin).unwrap();
        }
    }
    let heap = p.model.heap();
    // Not traced from the start: frees of the early blocks are no errors.
    assert!(!heap.checks_frees(), "an agent loaded late cannot check frees");
    assert!(heap.frees_of_unknown >= early as u64, "{} frees of unknown blocks", heap.frees_of_unknown);
    assert!(p.model.tracer_cost().is_some(), "the agent reported its cost");

    // Detached while it waits, the program goes on with its own malloc,
    // frees its blocks and ends normally.
    drop(reader);
    writeln!(stdin).unwrap();
    drop(stdin);
    let status = child.0.wait().expect("waiting for heap-workers");
    assert!(status.success(), "heap-workers ended with {status} after the agent was detached");
}
