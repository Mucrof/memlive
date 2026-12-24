//! Attached to a running multi-threaded C++ program, the per-site and
//! per-thread live heap memlive builds from eBPF uprobes matches the program's
//! own ground truth at quiet points.
//!
//! Needs root (eBPF) and g++ (the program is built by this crate's build
//! script). Without them the test says it skips and passes; run it with
//! `cargo test -p mlv-testbed --no-run` and the printed binary under sudo.
//!
//! With `MLV_HEAP_CONTAINER=IMAGE`, the program runs in a container of IMAGE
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
use mlv_core::Model;
use mlv_testkit::{Need, built, skip};
use mlv_trace::{TraceConfig, Tracer};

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
        let var = |v: &str| std::env::var(v).unwrap_or_else(|_| panic!("MLV_HEAP_CONTAINER needs sudo's {v}"));
        Container { name: format!("mlv-heap-{}", std::process::id()), user: var("SUDO_USER"), uid: var("SUDO_UID") }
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

#[test]
fn live_heap_matches_the_programs_own_accounting() {
    live_heap_matches(mlv_trace::AllocMode::Events);
}

/// Where the eBPF programs only keep the live blocks, read once a second, that is just as
/// exact when the program is quiet. Blocks from before tracing started are in no such
/// list, but their frees are told as they come.
#[test]
fn a_list_of_the_live_blocks_matches_the_programs_own_accounting() {
    live_heap_matches(mlv_trace::AllocMode::State);
}

fn live_heap_matches(alloc: mlv_trace::AllocMode) {
    let Some(heap_workers) = built!("MLV_HEAP_WORKERS") else { return };
    if !common::is_root() {
        return skip(Need::Root, "eBPF needs root (run the test binary with sudo)");
    }
    let container = std::env::var("MLV_HEAP_CONTAINER").ok().map(|image| (image, Container::from_sudo()));
    let mut command = match &container {
        None => Command::new(heap_workers),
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
    let state = alloc == mlv_trace::AllocMode::State;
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
                    // ids of its own pid namespace; memlive by this machine's.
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
                    let names = st
                        .map(|s| s.names().map(|n| &**n).collect::<Vec<_>>().join(" <- "))
                        .unwrap_or_else(|| "(no stack)".into());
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
    // sizes from glibc's chunk headers.
    let heap = p.model.heap();
    eprintln!("{early} early blocks, {} frees of unknown blocks", heap.frees_of_unknown);
    assert!(heap.frees_of_unknown >= early as u64, "{} frees of unknown blocks", heap.frees_of_unknown);
    let early_bytes: u64 = (0..early as u64).map(|i| 500 + i).sum();
    let known_free: u64 = heap.known_free_in(0, u64::MAX);
    assert!(known_free >= early_bytes, "{known_free} bytes known free, the early blocks alone were {early_bytes}");
    drop(stdin);
    let _ = child.0.wait();
}

/// Starts `program` with `args` held before it runs, traced by eBPF from
/// its first instruction with uprobes on its C library, and with the
/// tracer's configuration changed by `cfg`.
fn launch_traced(
    program: &str,
    args: &[&str],
    cfg: impl FnOnce(TraceConfig) -> TraceConfig,
) -> (std::process::Child, Tracer, mpsc::Receiver<mlv_core::Message>) {
    let mut cmd = Command::new(program);
    cmd.args(args).stdin(Stdio::piped()).stdout(Stdio::piped());
    launch_command_traced(program, cmd, cfg)
}

/// As [`launch_traced`], with `cmd`, a command that runs `program`.
fn launch_command_traced(
    program: &str,
    cmd: Command,
    cfg: impl FnOnce(TraceConfig) -> TraceConfig,
) -> (std::process::Child, Tracer, mpsc::Receiver<mlv_core::Message>) {
    let objects = mlv_proc::launch::loaded_objects(std::path::Path::new(program));
    let libc = objects.iter().find(|(n, _)| n.starts_with("libc.so")).map(|(_, p)| p.to_string_lossy().into_owned());
    let held = mlv_proc::launch::spawn_held(cmd, Vec::new()).expect("forking the program");
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let base = TraceConfig {
        allocator_objects: libc.into_iter().collect(),
        program: Some(program.to_string()),
        from_start: true,
        ..TraceConfig::default()
    };
    let tracer = Tracer::start(held.pid(), cfg(base), tx, None).expect("starting eBPF tracing");
    assert!(tracer.allocator.is_ok(), "{:?}", tracer.allocator);
    (held.release().expect("starting the program"), tracer, rx)
}

/// With the eBPF programs' table of allocation calls in progress
/// (`ALLOC_STATE`) shrunk to 4 entries, 16 threads allocating at once find no
/// room for some of their calls, and each call without a state is counted lost
/// at its return. Only malloc calls lose their state here: a free keeps none
/// (it only reads its thread's, to tell a free made inside an allocation call),
/// and the program's other calls come before its threads allocate at once.
/// Each malloc lost returns the block its thread freed last, which the thread
/// frees next and the model does not hold: each call lost shows as one free of
/// a block never seen, and the two counts are equal, live and in a replay of
/// the session's recording. That holds for calls that make a block, not for
/// every kind. A realloc that lost its state leaves the model its old block: a
/// block resized in place is then freed as that one, and a block moved leaves
/// it behind. A realloc to size 0 frees through free, which is then seen.
/// No free is missed and no allocation hidden, so no block is left for a later
/// allocation at its address to evict, and the only frees dropped are those
/// that glibc makes come twice, the first of each of the 17 threads. What the
/// program never frees, which starting each thread allocates, is allocated
/// before the threads allocate at once (a block never freed whose allocation
/// was lost would show as no free at all).
#[test]
fn allocation_calls_that_lost_their_state_are_counted() {
    count_lost_states("malloc");
}

/// As [`allocation_calls_that_lost_their_state_are_counted`], with the blocks
/// allocated by realloc of a null pointer, which glibc's realloc passes on to
/// malloc as a tail call. Each probed call keeps a state of its own, and the
/// two are one call of the program: it counts once when both lost theirs, and
/// not at all when malloc kept its state and reported the block. So the calls
/// lost still equal the frees of blocks never seen.
#[test]
fn a_realloc_of_nothing_that_lost_its_state_counts_once() {
    count_lost_states("realloc");
}

/// Runs alloc-threads, its threads allocating with `call` (malloc or
/// realloc), and compares the calls lost with the frees of blocks never seen.
fn count_lost_states(call: &str) {
    use mlv_core::{Layer, Loss};
    if !common::is_root() {
        return skip(Need::Root, "eBPF needs root (run the test binary with sudo)");
    }
    let program = env!("CARGO_BIN_EXE_mlv-testbed");
    let (mut child, tracer, rx) = launch_traced(program, &["alloc-threads", "16", "20000", call], |cfg| TraceConfig {
        alloc_state_entries: Some(4),
        ring_bytes: 64 << 20,
        ..cfg
    });
    let mut stdin = child.stdin.take().unwrap();
    let (line_tx, lines) = mpsc::channel::<String>();
    let stdout = child.stdout.take().unwrap();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let _ = line_tx.send(line);
        }
    });
    let mut p = Pipeline::new();
    p.record(&format!("lost-states-{call}"));
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut allocs = 0u64;
    loop {
        assert!(Instant::now() < deadline, "alloc-threads never finished");
        p.pump(&rx, Duration::from_millis(5));
        match lines.try_recv().as_deref().map(str::split_whitespace).map(Iterator::collect::<Vec<_>>).as_deref() {
            Ok(["allocs", n]) => allocs = n.parse().unwrap(),
            Ok(["done"]) => break,
            _ => {}
        }
    }
    // The two counts come by two paths: the losses from the kernel side's
    // counters, which the reader reads every 50 ms, and the frees from the
    // ring, record by record. Either leads while records are in flight: the
    // losses while the reader is behind on the ring, the frees while a batch
    // read since the last reading of the counters is ahead of it. On an
    // emulated processor the reader and this thread are tens of thousands of
    // records behind when the program ends. The counts are compared once
    // nothing changes for a second: no record read, nothing more counted.
    let stats = tracer.stats();
    let counts = |p: &Pipeline| {
        let (heap, ledger) = (p.model.heap(), p.model.ledger());
        let read = stats.records.load(std::sync::atomic::Ordering::Relaxed);
        let lost = ledger.count(Loss::EbpfState(Layer::Heap));
        (read, heap.total().allocs, heap.total().frees, heap.frees_of_unknown, lost)
    };
    let deadline = Instant::now() + Duration::from_secs(300);
    let mut last = None;
    while last != Some(counts(&p)) {
        assert!(Instant::now() < deadline, "the records never stopped coming");
        last = Some(counts(&p));
        p.settle(&rx, Duration::from_millis(1000));
    }
    let ledger = p.model.ledger().clone();
    let lost = ledger.count(Loss::EbpfState(Layer::Heap));
    let heap = p.model.heap();
    eprintln!(
        "{allocs} calls, {} allocations seen, {lost} lost with their state, {} frees of blocks never seen, {} \
         inferred frees; ledger: {}",
        heap.total().allocs,
        heap.frees_of_unknown,
        heap.inferred_frees,
        ledger.summary()
    );
    assert_eq!(ledger.count(Loss::EbpfRing(Layer::Heap)), 0, "the ring lost records: nothing to compare then");
    assert_eq!(ledger.count(Loss::EbpfInFlight(Layer::Heap)), 0, "a launched program has nothing in flight");
    assert_eq!(ledger.count(Loss::EbpfUnmarked), 0);
    // The free of a block whose allocation was lost comes after another
    // free of the same address, by the same thread: told apart from a
    // repeated free (`kind::ALLOC_LOST`).
    assert_eq!(ledger.count(Loss::RepeatedFree), 0, "frees of lost allocations taken for repeats");
    // Each thread's state is its own. One that another thread's insert took
    // over made frees look inside the allocator, skipped uncounted, and
    // allocations look nested, hidden uncounted: the blocks they left were
    // evicted by later allocations at their addresses, as inferred frees.
    assert_eq!(heap.inferred_frees, 0, "frees missed or allocations hidden, uncounted");
    // The first free of each thread, which comes twice: the 16 threads' and
    // the main thread's.
    assert_eq!(ledger.count(Loss::FirstFreeTwice), 16 + 1);
    assert!(lost > 0, "4 entries for 16 threads lost no state");
    assert_eq!(lost, heap.frees_of_unknown, "each allocation lost shows as a free of a block never seen");
    assert!(ledger.layer(Layer::Heap).is_some_and(|st| st.degraded_since.is_some()), "the heap is degraded");
    assert_eq!(tracer.stats().lost.load(std::sync::atomic::Ordering::Relaxed), lost);
    writeln!(stdin).unwrap();
    let _ = child.wait();
    drop(tracer);
    p.settle(&rx, Duration::from_millis(100));
    let (replayed, keyframes) = p.replayed();
    assert!(keyframes > 0, "the replay starts from a keyframe");
    assert_eq!(replayed.ledger(), p.model.ledger(), "the replay shows the same losses");
    assert_eq!(replayed.heap().frees_of_unknown, p.model.heap().frees_of_unknown);
}

/// A block freed twice in a row by the same thread, which glibc stops the
/// program for, looks like the probe's own repeated report of one free, which
/// the translator drops: the dropped free is counted, live and in a replay of
/// the session's recording. The free in which glibc sets up a thread's cache is
/// counted apart: it comes twice in a right program as well.
#[test]
fn a_free_repeated_at_once_is_counted() {
    use mlv_core::{Loss, Model};
    let Some(heap_errors) = built!("MLV_HEAP_ERRORS") else { return };
    if !common::is_root() {
        return skip(Need::Root, "eBPF needs root (run the test binary with sudo)");
    }
    let run = |mode: &str| -> (Model, Model) {
        let (mut child, tracer, rx) = launch_traced(heap_errors, &[mode], |cfg| cfg);
        let mut p = Pipeline::new();
        p.record(&format!("free-{mode}"));
        let deadline = Instant::now() + Duration::from_secs(30);
        while child.try_wait().expect("waiting for heap_errors").is_none() {
            assert!(Instant::now() < deadline, "heap_errors did not end");
            p.pump(&rx, Duration::from_millis(20));
        }
        p.settle(&rx, Duration::from_millis(500));
        drop(tracer);
        p.settle(&rx, Duration::from_millis(100));
        let (replayed, _) = p.replayed();
        (p.model, replayed)
    };
    let (right, right_replayed) = run("ok");
    let (wrong, wrong_replayed) = run("again");
    let counts = |m: &Model| (m.ledger().count(Loss::RepeatedFree), m.ledger().count(Loss::FirstFreeTwice));
    eprintln!(
        "(repeated frees, frees that glibc made come twice): right program {:?}, freeing twice in a row {:?}",
        counts(&right),
        counts(&wrong)
    );
    assert_eq!(counts(&right).0, 0, "a right program repeats no free");
    assert_eq!(counts(&wrong).0, 1, "the second free in a row was dropped without a count");
    assert_eq!(counts(&wrong).1, counts(&right).1, "the frees that glibc made come twice");
    assert!(wrong.ledger().marked().next().is_none(), "a repeat makes no layer wrong");
    // Only the repeated free is a message, and told as lost. A warning about a
    // mistake in the kernel comes on top of it.
    let of_the_kernel = usize::from(mlv_trace::sandbox::warning().is_some());
    assert_eq!(wrong.ledger().notes().len(), 1 + of_the_kernel, "{:?}", wrong.ledger().notes());
    assert_eq!((right.ledger().told().count(), wrong.ledger().told().count()), (0, 1));
    assert_eq!(right_replayed.ledger(), right.ledger(), "the replay shows the same counts");
    assert_eq!(wrong_replayed.ledger(), wrong.ledger(), "the replay shows the same counts");
}

/// A launched program that keeps blocks and starts another at once, as env
/// does, traced with uprobes. There are two execs: memlive's launch of the
/// program, and the program's own exec. Each wakes the reader, which can
/// still take both in one read when it is late. Each is handled. The launch
/// is no new epoch; the exec is one, named after the program started, and
/// the heap starts over there, without the first program's blocks. Taken
/// for one, the two would mark the launch as the epoch, under the first
/// program's name, and the exec would not start the heap over nor have the
/// new program's C library checked. Three launches, since when the reader
/// looks varies.
#[test]
fn a_program_started_by_another_at_once_starts_an_epoch_of_its_own() {
    use mlv_core::{Body, Message};
    let (Some(execs), Some(heap_workers)) = (built!("MLV_EXECS"), built!("MLV_HEAP_WORKERS")) else { return };
    if !common::is_root() {
        return skip(Need::Root, "eBPF needs root (run the test binary with sudo)");
    }
    for run in 1..=3 {
        let (mut child, tracer, rx) = launch_traced(execs, &[heap_workers], |cfg| cfg);
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        stdout.read_line(&mut line).expect("reading heap-workers");
        assert!(line.starts_with("early "), "heap-workers started: {line:?}");
        let mut p = Pipeline::new();
        let (mut epochs, mut seen) = (Vec::new(), 0);
        let until = Instant::now() + Duration::from_millis(500);
        while let Some(left) = until.checked_duration_since(Instant::now()) {
            if let Ok(Message::Events(batch)) = rx.recv_timeout(left) {
                for e in &batch {
                    match &e.body {
                        Body::Exec { name } => epochs.push(name.to_string()),
                        Body::Alloc { size: 4243, .. } => seen += 1,
                        _ => {}
                    }
                }
                p.feed(batch, false);
            }
        }
        p.feed(Vec::new(), true);
        let _ = child.kill();
        let _ = child.wait();
        drop(tracer);
        let kept = p.model.heap().allocations().filter(|(_, al)| al.size == 4243).count();
        eprintln!("run {run}: epochs {epochs:?}; execs' blocks: {seen} allocated, {kept} live once heap-workers runs");
        assert_eq!(seen, 100, "execs' blocks were traced");
        assert_eq!(epochs, ["heap-workers"], "the epochs");
        assert_eq!(kept, 0, "blocks of execs live after it executed heap-workers");
    }
}

/// A program started at once by another, with addresses not randomized,
/// as under a debugger: a first `execs` starts a second, which keeps its
/// blocks and starts heap-workers a few milliseconds after its own start.
/// Each exec record wakes the reader and says who the program is, so memlive
/// reads the second `execs`'s mappings while it runs and keeps that reading:
/// the stack of its blocks has its main named. That holds once the first's own
/// stacks are named, and also while the symbolizer is still busy with them,
/// which takes some 50 ms. The C library's frames are named from a later
/// reading, or stand as addresses if that reading shows heap-workers, which
/// maps libstdc++ where `execs` had the C library: never with names of
/// heap-workers. A reading taken without that check would name them so,
/// and one refused for a wrong identity would leave main as an address.
#[test]
fn a_program_started_by_another_at_once_is_named_from_its_own_mappings() {
    use mlv_core::{Body, Message};
    use std::os::unix::process::CommandExt;
    use std::sync::mpsc::RecvTimeoutError;
    let (Some(execs), Some(heap_workers)) = (built!("MLV_EXECS"), built!("MLV_HEAP_WORKERS")) else { return };
    if !common::is_root() {
        return skip(Need::Root, "eBPF needs root (run the test binary with sudo)");
    }
    // The names `execs`'s frames may have, from its own files: the blocks
    // are allocated in main.
    let own = |f: &str| {
        ["0x", "libc.so.6+0x", "__libc_start"].iter().any(|start| f.starts_with(start))
            || ["main", "_start"].contains(&f)
            || f.contains("malloc")
    };
    for wait in ["200", "40", "20"] {
        let mut cmd = Command::new(execs);
        cmd.args(["--wait", wait, execs, heap_workers]).stdin(Stdio::piped()).stdout(Stdio::piped());
        // SAFETY: personality is a system call, safe between fork and exec,
        // and the closure touches nothing of the parent's.
        unsafe {
            cmd.pre_exec(|| {
                let persona = libc::personality(0xffff_ffff) as libc::c_ulong;
                libc::personality(persona | libc::ADDR_NO_RANDOMIZE as libc::c_ulong);
                Ok(())
            });
        }
        let (mut child, tracer, rx) = launch_command_traced(execs, cmd, |cfg| cfg);
        // The epochs with their times (the second `execs`, then
        // heap-workers), the blocks of 4243 bytes with theirs, and the names
        // of the stacks.
        let (mut epochs, mut blocks, mut names) = (Vec::new(), Vec::new(), std::collections::HashMap::new());
        // Read until heap-workers has started, and then for as long as the names
        // of the second `execs` can take.
        let mut until = Instant::now() + Duration::from_secs(30);
        while let Some(left) = until.checked_duration_since(Instant::now()) {
            let batch = match rx.recv_timeout(left) {
                Ok(Message::Events(batch)) => batch,
                Ok(_) | Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => break,
            };
            for e in batch {
                match e.body {
                    Body::Exec { name } => {
                        epochs.push((e.ts_ns, name.to_string()));
                        if epochs.len() == 2 {
                            until = Instant::now() + Duration::from_secs(2);
                        }
                    }
                    Body::Alloc { size: 4243, stack, .. } => blocks.push((e.ts_ns, stack)),
                    Body::StackNames { id, names: n } => {
                        names.insert(id, n);
                    }
                    _ => {}
                }
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        drop(rx);
        drop(tracer);
        let programs: Vec<&str> = epochs.iter().map(|(_, n)| n.as_str()).collect();
        assert_eq!(programs, ["execs", "heap-workers"], "after {wait} ms: the epochs");
        let second = epochs[0].0..epochs[1].0;
        let stacks: Vec<_> = blocks.iter().filter(|(ts, _)| second.contains(ts)).map(|(_, s)| *s).collect();
        assert_eq!(stacks.len(), 100, "after {wait} ms: the blocks of the second execs");
        let n = names.get(&stacks[0]).unwrap_or_else(|| panic!("after {wait} ms: stack {} was not named", stacks[0]));
        eprintln!("after {wait} ms: the stack of the second execs' blocks, named {n:?}");
        assert!(stacks.iter().all(|s| *s == stacks[0]), "after {wait} ms: one stack for the blocks of main");
        assert_eq!(
            n.first().map(|f| &**f.function()),
            Some("main"),
            "after {wait} ms: main named from the program's own mappings"
        );
        assert!(n.iter().all(|f| own(f.function())), "after {wait} ms: named from another program's mappings: {n:?}");
    }
}

/// How many blocks leader-exits' other thread makes once its main thread
/// has ended.
const AFTER_THE_END: usize = 1000;

/// A program whose main thread ended with `pthread_exit` while another runs
/// on: the allocations the other thread makes after the end are all traced
/// with uprobes, whether tracing started before the end or after it, and
/// whether children are followed or not. The kernel takes an uprobe out of
/// the program at the first call after the thread its perf event was opened
/// for has ended: opened for the main thread alone, the probes traced none
/// of these allocations, and could not be opened at all after the end.
#[test]
fn allocations_after_the_main_thread_ended_are_traced() {
    let Some(leader_exits) = mlv_testkit::programs::leader_exits() else { return };
    if !common::is_root() {
        return skip(Need::Root, "eBPF needs root (run the test binary with sudo)");
    }
    for (before, follow) in [(true, false), (false, false), (true, true), (false, true)] {
        let case = format!(
            "tracing started {} the main thread ended{}",
            if before { "before" } else { "after" },
            if follow { ", children followed" } else { "" }
        );
        let (model, warnings) = after_the_main_thread(leader_exits, before, follow, true);
        assert!(warnings.is_empty(), "{case}: {warnings:?}");
        assert_eq!(blocks_of(&model, 4321), AFTER_THE_END, "{case}: the blocks made after the end");
    }
}

/// Where uprobes cannot be opened on every thread through tracefs, they are
/// opened through perf on one thread: the main thread while it runs, whose
/// end takes them out of the program, which a warning says; tracing that
/// starts after the end opens them on a thread that runs.
#[test]
fn allocations_after_the_main_thread_ended_without_tracefs_are_said_untraced() {
    let Some(leader_exits) = mlv_testkit::programs::leader_exits() else { return };
    if !common::is_root() {
        return skip(Need::Root, "eBPF needs root (run the test binary with sudo)");
    }
    let (model, warnings) = after_the_main_thread(leader_exits, true, false, false);
    eprintln!("tracing started before the end: {warnings:?}");
    assert_eq!(blocks_of(&model, 4321), 0, "the blocks made after the end");
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].starts_with("allocations are no longer traced:"), "{warnings:?}");
    let (model, warnings) = after_the_main_thread(leader_exits, false, false, false);
    assert!(warnings.is_empty(), "tracing started after the end: {warnings:?}");
    assert_eq!(blocks_of(&model, 4321), AFTER_THE_END, "tracing started after the end: the blocks made after it");
}

/// The live blocks of `size` bytes in `model`.
fn blocks_of(model: &Model, size: u64) -> usize {
    model.heap().allocations().filter(|(_, al)| al.size == size).count()
}

/// Children a test does not expect: none is followed.
struct NoChildren;

impl mlv_trace::Streams for NoChildren {
    fn open(
        &self,
        _parent: u32,
        _child: u32,
        _copy: bool,
        _source: mlv_core::Source,
    ) -> Option<mpsc::SyncSender<mlv_core::Message>> {
        None
    }
}

/// Traces leader-exits, from before its main thread ends (`before`) or
/// after, following its children or not, and with `per_thread` probes or
/// not (see [`TraceConfig::per_thread_probes`]), while its other thread
/// makes [`AFTER_THE_END`] blocks of 4321 bytes once the main thread has
/// ended. Returns the model built from the events, and the warnings given.
fn after_the_main_thread(program: &str, before: bool, follow: bool, per_thread: bool) -> (Model, Vec<String>) {
    use mlv_core::Message;
    let child = Command::new(program)
        .arg(AFTER_THE_END.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("starting leader-exits");
    let mut child = Reap(child, None);
    let pid = child.0.id();
    let mut stdin = child.0.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.0.stdout.take().unwrap());
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    assert_eq!(line, "ready\n");
    let mut end_main = || {
        writeln!(stdin, "end").unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let zombie = || std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| s.contains(") Z "));
        while !zombie() {
            assert!(Instant::now() < deadline, "the main thread did not end");
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    if !before {
        end_main();
    }
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let streams = follow.then(|| std::sync::Arc::new(NoChildren) as std::sync::Arc<dyn mlv_trace::Streams>);
    let cfg = TraceConfig { per_thread_probes: per_thread, ..TraceConfig::default() };
    let tracer = Tracer::start(pid, cfg, tx, streams).expect("starting eBPF tracing");
    assert!(tracer.allocator.is_ok(), "{:?}", tracer.allocator);
    let mut p = Pipeline::new();
    p.feed(vec![snapshot(pid)], false);
    let mut warnings = Vec::new();
    let mut take = |p: &mut Pipeline, until: Instant| {
        while let Some(left) = until.checked_duration_since(Instant::now()) {
            match rx.recv_timeout(left) {
                Ok(Message::Events(batch)) => {
                    warnings.extend(common::said(&batch));
                    p.feed(batch, false);
                }
                Ok(Message::Warning(w)) => warnings.push(w),
                Ok(Message::KeyframeWanted(_)) => {}
                Err(_) => break,
            }
        }
    };
    if before {
        end_main();
        // The end is told before the other thread allocates.
        take(&mut p, Instant::now() + Duration::from_millis(300));
    }
    writeln!(stdin, "allocate").unwrap();
    line.clear();
    stdout.read_line(&mut line).unwrap();
    assert_eq!(line, format!("allocated {AFTER_THE_END}\n"));
    take(&mut p, Instant::now() + Duration::from_millis(1500));
    p.feed(Vec::new(), true);
    drop(child);
    drop(tracer);
    (p.model, warnings)
}
