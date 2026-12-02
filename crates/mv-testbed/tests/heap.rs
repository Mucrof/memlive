//! Attached to a running multi-threaded C++ program, the per-site and
//! per-thread live heap mviewer builds from eBPF uprobes matches the program's
//! own ground truth at quiet points.
//!
//! Needs root (eBPF) and g++ (the program is built by this crate's build
//! script). Without them the test says so and passes; run it with
//! `cargo test -p mv-testbed --no-run` and the printed binary under sudo.
//!
//! With `MV_HEAP_CONTAINER=IMAGE`, the program runs in a container of IMAGE
//! instead, started by rootless podman as the user who ran sudo, and the test
//! attaches to it by its pid on this machine, from outside the container.
//! `container-check.sh` builds such images.

mod common;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use common::{Pipeline, snapshot};
use mv_core::Model;
use mv_trace::{TraceConfig, Tracer};

const SITES: [&str; 5] = ["make_node", "make_buffer", "make_vector", "make_string", "grow_block"];

/// Which of the testbed's sites a stack belongs to: the function named by
/// the model's allocation site for that stack.
fn site_of(model: &Model, stack: u32) -> Option<&'static str> {
    let site = model.heap().stack(stack)?.site()?;
    // C++ may tag a name with its ABI: `make_string[abi:cxx11](unsigned long)`.
    SITES.iter().copied().find(|s| site.strip_prefix(s).is_some_and(|rest| rest.starts_with(['(', '['])))
}

/// Live (bytes, blocks).
type Live = (i64, i64);

/// Live bytes and blocks per site, and per thread over the five sites, from
/// the model.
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

/// Ends the testbed however the test ends, also when an assertion fails.
struct Reap(std::process::Child, Option<Container>);

impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        // Killing the podman client leaves its container running.
        if let Some(c) = &self.1 {
            let _ =
                c.podman().args(["rm", "-f", "-t", "0", &c.name]).stdout(Stdio::null()).stderr(Stdio::null()).status();
        }
    }
}

/// A rootless podman container, run as the user who ran sudo.
#[derive(Clone)]
struct Container {
    name: String,
    user: String,
    uid: String,
}

impl Container {
    fn from_sudo() -> Container {
        let var = |v: &str| std::env::var(v).unwrap_or_else(|_| panic!("MV_HEAP_CONTAINER needs sudo's {v}"));
        Container { name: format!("mv-heap-{}", std::process::id()), user: var("SUDO_USER"), uid: var("SUDO_UID") }
    }

    fn podman(&self) -> Command {
        let mut c = Command::new("runuser");
        c.args(["-u", &self.user, "--", "env", &format!("XDG_RUNTIME_DIR=/run/user/{}", self.uid), "podman"]);
        c
    }

    /// The pid, on this machine, of the container's first process.
    fn host_pid(&self) -> u32 {
        let out = self.podman().args(["inspect", "--format", "{{.State.Pid}}", &self.name]).output().unwrap();
        String::from_utf8_lossy(&out.stdout).trim().parse().expect("the container's pid")
    }
}

/// The id on this machine of the thread of `pid` that its own pid
/// namespace calls `ns_tid`: the first and last ids of its NSpid line.
fn host_tid(pid: u32, ns_tid: u32) -> u32 {
    for task in std::fs::read_dir(format!("/proc/{pid}/task")).unwrap().flatten() {
        let status = std::fs::read_to_string(task.path().join("status")).unwrap_or_default();
        let Some(line) = status.lines().find_map(|l| l.strip_prefix("NSpid:")) else { continue };
        let ids: Vec<u32> = line.split_whitespace().filter_map(|t| t.parse().ok()).collect();
        if ids.last() == Some(&ns_tid) {
            return ids[0];
        }
    }
    panic!("no thread of {pid} is {ns_tid} in its pid namespace");
}

#[cfg(heap_workers)]
#[test]
fn live_heap_matches_the_programs_own_accounting() {
    if !common::is_root() {
        eprintln!("skipped: needs root for eBPF (run the test binary with sudo)");
        return;
    }
    let container = std::env::var("MV_HEAP_CONTAINER").ok().map(|image| (image, Container::from_sudo()));
    let mut command = match &container {
        None => Command::new(env!("MV_HEAP_WORKERS")),
        Some((image, c)) => {
            let mut podman = c.podman();
            podman.args(["run", "-i", "--rm", "--name", &c.name, image, "heap-workers"]);
            podman
        }
    };
    let mut child = Reap(
        command.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().expect("starting heap-workers"),
        container.as_ref().map(|(_, c)| c.clone()),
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
    let pid = match &container {
        None => child.0.id(),
        Some((image, c)) => {
            let pid = c.host_pid();
            eprintln!("heap-workers runs in a container of {image}, pid {pid} here");
            pid
        }
    };

    // Attach after the early blocks were allocated: they are the blind spot.
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    // MV_HEAP_ALLOC=state checks state mode instead: only the set of live
    // blocks, read once per second, which must also be exact when quiet.
    let state = std::env::var("MV_HEAP_ALLOC").is_ok_and(|v| v == "state");
    let alloc = if state { mv_trace::AllocMode::State } else { mv_trace::AllocMode::Events };
    let tracer =
        Tracer::start(pid, TraceConfig { alloc, ..TraceConfig::default() }, tx, None).expect("starting eBPF tracing");
    assert!(tracer.allocator.is_ok(), "{:?}", tracer.allocator);
    let mut p = Pipeline::new();
    p.feed(vec![snapshot(pid)], false);
    writeln!(stdin, "go").unwrap();

    for phase in 1..=3 {
        // The program's accounting, until its quiet line.
        let mut truth_sites = BTreeMap::new();
        let mut truth_threads = BTreeMap::new();
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            assert!(Instant::now() < deadline, "phase {phase} never went quiet");
            p.settle(&rx, Duration::from_millis(5));
            let Ok(line) = lines.try_recv() else { continue };
            let f: Vec<&str> = line.split_whitespace().collect();
            match f.as_slice() {
                ["site", name, bytes, count] => {
                    let name = SITES.iter().copied().find(|s| s == name).unwrap();
                    truth_sites.insert(name, (bytes.parse::<i64>().unwrap(), count.parse::<i64>().unwrap()));
                }
                ["thread", tid, bytes, count] => {
                    // In a container the program knows its threads by the
                    // ids of its own pid namespace; mviewer by this machine's.
                    let mut tid = tid.parse::<u32>().unwrap();
                    if container.is_some() {
                        tid = host_tid(pid, tid);
                    }
                    truth_threads.insert(tid, (bytes.parse().unwrap(), count.parse().unwrap()));
                }
                ["quiet", n] => {
                    assert_eq!(n.parse::<i32>().unwrap(), phase);
                    break;
                }
                _ => {}
            }
        }
        // Quiet: let every record and every stack's names arrive.
        p.settle(&rx, Duration::from_millis(if state { 2500 } else { 1000 }));
        let (sites, threads) = measured(&p.model);
        let lost = tracer.stats().lost.load(std::sync::atomic::Ordering::Relaxed);
        eprintln!(
            "phase {phase}: {} live blocks traced, {} events, {lost} lost, {} inferred frees",
            p.model.heap().len(),
            p.events,
            p.model.heap().inferred_frees
        );
        assert_eq!(lost, 0, "events were lost");
        if sites != truth_sites {
            // What the other live blocks were attributed to, for diagnosis.
            let mut other: BTreeMap<String, i64> = BTreeMap::new();
            for (_, al) in p.model.heap().allocations() {
                if site_of(&p.model, al.stack).is_none() {
                    let st = p.model.heap().stack(al.stack);
                    let names = st.map(|s| s.names.join(" <- ")).unwrap_or_else(|| "(no stack)".into());
                    *other.entry(names).or_default() += al.size as i64;
                }
            }
            for (names, bytes) in other.iter().take(12) {
                eprintln!("  {bytes:>8}  {}", names.chars().take(300).collect::<String>());
            }
        }
        assert_eq!(sites, truth_sites, "per-site live heap (bytes, blocks), phase {phase}");
        assert_eq!(threads, truth_threads, "per-thread live heap of the five sites, phase {phase}");
        writeln!(stdin).unwrap();
    }
    // The early blocks were freed after attaching: the free probe read their
    // sizes from glibc's chunk headers. (State mode has no free events.)
    if state {
        return;
    }
    let heap = p.model.heap();
    assert!(heap.frees_of_unknown >= early as u64, "{} frees of unknown blocks", heap.frees_of_unknown);
    let early_bytes: u64 = (0..early as u64).map(|i| 500 + i).sum();
    let known_free: u64 = heap.known_free_in(0, u64::MAX);
    assert!(known_free >= early_bytes, "{known_free} bytes known free, the early blocks alone were {early_bytes}");
    drop(stdin);
    let _ = child.0.wait();
}

#[cfg(not(heap_workers))]
#[test]
fn live_heap_matches_the_programs_own_accounting() {
    eprintln!("skipped: g++ was not available to build heap-workers");
}
