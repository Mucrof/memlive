//! Child processes followed from their fork: as root, the target's tracer
//! watches each child it forks from its first instruction, and the child's
//! model starts as a copy of its parent's. A program that forks three children,
//! which free blocks their parent allocated and allocate their own, and a
//! grandchild, which frees the blocks its parent allocated, then shows in each
//! process exactly the blocks its own accounting says it holds, each under the
//! function that allocated it, and every free a process makes finds its block:
//! none is "from before tracing". The parent is still traced once its children
//! have exited. The same holds for children that end at once, before memlive
//! reads anything of them.
//!
//! How a process ends: as root, the end of a process memlive attached to,
//! which only its parent learns from `wait`, is told by eBPF, with what no
//! status says, that the out-of-memory killer killed it.
//!
//! Needs root (eBPF). Without it the test says it skips and passes; run the
//! test binary under sudo.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{Pipeline, snapshot};
use mlv_core::{Body, Message, Model, Source};
use mlv_proc::exit::ExitWatch;
use mlv_proc::target::Pin;
use mlv_proc::{PollConfig, Poller};
use mlv_testkit::{Need, built, skip};
use mlv_trace::agent::{Agent, AgentConfig, AgentReader};
use mlv_trace::{AllocMode, Streams, TraceConfig, Tracer};

/// A stream the tracer opened: parent, child, whether it is a fork, and
/// the child's events.
type Opened = (u32, u32, bool, Receiver<Message>);

/// The streams the tracer opens for children, kept for the test to read. Each has
/// `room` for so many messages.
struct TestStreams {
    opened: Mutex<Vec<Opened>>,
    room: usize,
}

impl Default for TestStreams {
    fn default() -> TestStreams {
        TestStreams { opened: Mutex::default(), room: 1 << 16 }
    }
}

impl Streams for TestStreams {
    fn open(&self, parent: u32, child: u32, copy: bool, _source: Source) -> Option<SyncSender<Message>> {
        let (tx, rx) = mpsc::sync_channel(self.room);
        self.opened.lock().unwrap().push((parent, child, copy, rx));
        Some(tx)
    }
}

/// Live (blocks, bytes) per function the program allocates from.
fn live_by_site(model: &Model) -> BTreeMap<&'static str, (u64, u64)> {
    let mut out = BTreeMap::new();
    for (_, al) in model.heap().allocations() {
        let Some(site) = model.heap().stack(al.stack).and_then(|s| s.site()) else { continue };
        let sites = ["parent_block", "child_block", "grand_block"];
        let Some(name) = sites.into_iter().find(|n| site.starts_with(n)) else { continue };
        let e = out.entry(name).or_insert((0, 0));
        e.0 += 1;
        e.1 += al.size;
    }
    out
}

/// How many live blocks each stack has made, by the names of its functions.
fn stacks(model: &Model) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    for (_, al) in model.heap().allocations() {
        let stack = model.heap().stack(al.stack);
        let names = stack.map(|s| s.names().map(|name| &**name).collect::<Vec<&str>>().join(" < "));
        *out.entry(names.unwrap_or_else(|| "unknown".into())).or_insert(0) += 1;
    }
    out
}

/// Ends the program however the test ends.
struct Reap(std::process::Child);

impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The program, its stdin, and the lines it prints.
struct Program {
    _reap: Reap,
    pid: u32,
    stdin: std::process::ChildStdin,
    lines: Receiver<String>,
}

impl Program {
    fn run(mut child: std::process::Child) -> Program {
        let pid = child.id();
        let stdin = child.stdin.take().unwrap();
        let (line_tx, lines) = mpsc::channel::<String>();
        let stdout = child.stdout.take().unwrap();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                let _ = line_tx.send(line);
            }
        });
        Program { _reap: Reap(child), pid, stdin, lines }
    }
}

/// Lets the program go, follows it and its children (its events arrive on
/// `rx`, after `first`, and its children's through `streams`) until it is
/// done, and checks every process against its own accounting.
fn follow_and_check_with(
    mut program: Program,
    rx: Receiver<Message>,
    streams: &TestStreams,
    first: Option<mlv_core::Event>,
) {
    let (pid, lines) = (program.pid, &program.lines);
    let mut parent = Pipeline::new();
    parent.snapshot_forks = true;
    parent.feed(first.into_iter().collect(), false);
    writeln!(program.stdin, "go").unwrap();

    // Each child's stream, its parent, and its pipeline once the parent's
    // model was copied at its fork.
    let mut children: BTreeMap<u32, (u32, Receiver<Message>, Option<Pipeline>)> = BTreeMap::new();
    let mut truth: BTreeMap<&str, Vec<Vec<u64>>> = BTreeMap::new();
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut done = false;
    type Children = BTreeMap<u32, (u32, Receiver<Message>, Option<Pipeline>)>;
    let pump = |parent: &mut Pipeline, children: &mut Children| {
        parent.pump(&rx, Duration::from_millis(5));
        for (p, child, copy, crx) in streams.opened.lock().unwrap().drain(..) {
            assert!(copy, "child {child} of {p} is a fork");
            children.insert(child, (p, crx, None));
        }
        // The copies of the models taken at forks, the parent's and the
        // children's.
        let mut forks: Vec<(u32, Model)> = std::mem::take(&mut parent.forks);
        for (_, _, p) in children.values_mut() {
            forks.extend(p.iter_mut().flat_map(|p| p.forks.drain(..)));
        }
        for (child, model) in forks {
            let entry = children.get_mut(&child).expect("a stream was opened before the fork was reported");
            let mut p = Pipeline::from_model(model);
            p.snapshot_forks = true;
            if !probes_stay() {
                p.expected.push(mlv_trace::PROBES_GONE);
            }
            entry.2 = Some(p);
        }
        for (_, crx, pipeline) in children.values_mut() {
            if let Some(p) = pipeline {
                p.pump(crx, Duration::from_millis(1));
            }
        }
    };
    while !done {
        assert!(Instant::now() < deadline, "the program never finished");
        pump(&mut parent, &mut children);
        while let Ok(line) = lines.try_recv() {
            let f: Vec<&str> = line.split_whitespace().collect();
            let numbers = f[1..].iter().map(|n| n.parse::<u64>().unwrap()).collect();
            match f[0] {
                "done" => done = true,
                "parent" => truth.entry("parent").or_default().push(numbers),
                "child" => truth.entry("child").or_default().push(numbers),
                "grandchild" => truth.entry("grandchild").or_default().push(numbers),
                "after" => truth.entry("after").or_default().push(numbers),
                "others" => truth.entry("others").or_default().push(numbers),
                _ => {}
            }
        }
    }
    // Let every record and every stack's names arrive: for a while at least, and for as long
    // as a slow machine needs.
    let done = Instant::now();
    let named = |p: &Pipeline| {
        let heap = p.model.heap();
        heap.allocations().all(|(_, al)| heap.stack(al.stack).is_none_or(|s| s.is_named()))
    };
    while done.elapsed() < Duration::from_millis(1500)
        || done.elapsed() < Duration::from_secs(60)
            && !(named(&parent) && children.values().all(|(_, _, p)| p.as_ref().is_some_and(named)))
    {
        pump(&mut parent, &mut children);
    }
    parent.feed(Vec::new(), true);
    for (_, crx, p) in children.values_mut() {
        let p = p.as_mut().expect("every child's model was copied at its fork");
        p.settle(crx, Duration::from_millis(1));
    }
    assert_eq!(parent.model.lost_events(), 0, "the parent's events were lost");

    let after = (truth["after"][0][0], truth["after"][0][1]);
    assert_eq!(live_by_site(&parent.model).get("parent_block"), Some(&after), "the parent, traced after its children");
    assert_eq!(parent.model.heap().frees_of_unknown, 0);
    let (child_truth, grand) = (&truth["child"], &truth["grandchild"]);
    assert_eq!((child_truth.len(), grand.len()), (3, 1), "three children and a grandchild reported");
    let others = truth.get("others").map_or(0, |n| n[0][0] as usize);
    assert_eq!(children.len(), 4 + others);
    let check = |pid: u32, want: BTreeMap<&'static str, (u64, u64)>| {
        let p = children[&pid].2.as_ref().unwrap();
        let model = &p.model;
        let sites = live_by_site(model);
        eprintln!("{pid}: {sites:?}, {} frees of unknown blocks, {} events", model.heap().frees_of_unknown, p.events);
        assert_eq!(sites, want, "process {pid}'s live blocks by site, with these stacks: {:#?}", stacks(model));
        assert_eq!(model.heap().frees_of_unknown, 0, "process {pid} freed blocks the model did not know");
        assert_eq!(model.lost_events(), 0, "process {pid}'s events were lost");
        // One thread, the process's own, named; none of its parent's. (eBPF
        // reports its exit too; the agent does not, for a thread the
        // program did not start through pthread_create: memlive's /proc
        // poller does.)
        assert!(model.threads().iter().all(|(&t, info)| t == pid && &*info.name == "forks"), "{:?}", model.threads());
        let exits =
            model.event_log().iter().filter(|e| matches!(e.body, mlv_core::Body::ThreadExit { tid } if tid != pid));
        assert_eq!(exits.count(), 0, "process {pid}'s threads");
    };
    for (c, before) in child_truth.iter().zip(&truth["parent"]) {
        let (blocks, bytes) = (before[1], before[2]);
        let (child, freed, freed_bytes, live, live_bytes) = (c[0] as u32, c[1], c[2], c[3], c[4]);
        assert_eq!(children[&child].0, pid);
        check(
            child,
            BTreeMap::from([
                ("parent_block", (blocks - freed, bytes - freed_bytes)),
                ("child_block", (live, live_bytes)),
            ]),
        );
    }
    // The grandchild freed every block its parent, the last child, made.
    let (g, own, own_bytes) = (grand[0][0] as u32, grand[0][1], grand[0][2]);
    let last = child_truth[2][0] as u32;
    assert_eq!(children[&g].0, last, "the grandchild is the last child's");
    let inherited = live_by_site(&children[&last].2.as_ref().unwrap().model)["parent_block"];
    check(g, BTreeMap::from([("parent_block", inherited), ("grand_block", (own, own_bytes))]));
}

#[test]
fn forked_children_are_followed_from_their_fork() {
    follow_with_ebpf(&[]);
}

#[test]
fn children_that_end_at_once_are_followed_from_their_fork() {
    follow_with_ebpf(&["at-once"]);
}

/// The memory of these children is gone by the time that memlive reads of their
/// fork. The functions in their stacks have names all the same.
#[test]
fn children_that_ended_before_memlive_looked_are_followed_from_their_fork() {
    follow_with_ebpf(&["unseen"]);
}

#[test]
fn a_child_whose_parent_has_ended_is_followed_from_its_fork() {
    // Else it does its work once memlive has read of its fork.
    follow_with_ebpf(if probes_stay() { &["orphan"] } else { &["orphan", "late"] });
}

/// Whether the probes stay in a process whatever other processes end, as since Linux 6.12.
/// On an older kernel they can be gone until memlive has read of the process's fork.
fn probes_stay() -> bool {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
    mlv_proc::doctor::kernel_version(&release).is_some_and(|version| version >= (6, 12))
}

/// The last child waits for each child of its own on the processor that both share. The
/// kernel switches from one to the other, which may exchange their perf events, and frees
/// those of the process that ends. The other one is traced all the same.
#[test]
fn a_child_is_followed_after_the_end_of_its_own_children() {
    follow_with_ebpf(&["one-processor"]);
}

fn follow_with_ebpf(args: &[&str]) {
    let Some(forks) = built!("MLV_FORKS") else { return };
    if !common::is_root() {
        return skip(Need::Root, "eBPF needs root (run the test binary with sudo)");
    }
    let mut cmd = Command::new(forks);
    cmd.args(args).stdin(Stdio::piped()).stdout(Stdio::piped());
    let program = Program::run(cmd.spawn().expect("starting forks"));
    let pid = program.pid;
    // Until its loader has mapped the C library, no malloc of it can be probed.
    let deadline = Instant::now() + Duration::from_secs(30);
    while !std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap().contains("/libc.so") {
        assert!(Instant::now() < deadline, "forks did not load its C library");
        std::thread::sleep(Duration::from_millis(1));
    }
    let streams = Arc::new(TestStreams::default());
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let tracer = Tracer::start(pid, TraceConfig::default(), tx, Some(streams.clone() as Arc<dyn Streams>))
        .expect("starting eBPF tracing");
    assert!(tracer.allocator.is_ok(), "{:?}", tracer.allocator);
    assert!(tracer.missing.is_empty(), "{:?}", tracer.missing);
    let snapshot = snapshot(pid);
    follow_and_check_with(program, rx, &streams, Some(snapshot));
    let lost = tracer.stats().lost.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(lost, 0, "records were lost");
}

/// The same program launched under the preload agent, without root: each child
/// goes on recording in rings of its own from its fork, and the grandchild too.
#[test]
fn forked_children_are_followed_by_the_agent() {
    follow_with_agent(&[]);
}

#[test]
fn children_that_end_at_once_are_followed_by_the_agent() {
    follow_with_agent(&["at-once"]);
}

/// The agent does not see the end of these children, and their memory is gone by
/// the time that memlive reads of their fork.
#[test]
fn children_that_ended_before_memlive_looked_are_followed_by_the_agent() {
    follow_with_agent(&["unseen"]);
}

/// A process that becomes a daemon has no parent any more by the time that memlive
/// reads of its fork, but the one that the kernel gave it.
#[test]
fn a_child_whose_parent_has_ended_is_followed_by_the_agent() {
    follow_with_agent(&["orphan"]);
}

/// Once a second, memlive lets go of the processes that have ended. These children have
/// ended by the time that memlive reads their first records, and around each full second
/// it reads one burst of them after the other. So it lets some go right after it has
/// read of their stacks, and these get names all the same.
#[test]
fn a_child_that_is_let_go_at_once_has_its_functions_named() {
    const BURST: usize = 8;
    let streams = Arc::new(TestStreams { room: 64, ..TestStreams::default() });
    let start = Instant::now();
    let Some((mut program, rx, reader)) = run_with_agent(&["bursts"], &streams) else { return };
    // Nobody looks at what the parent does, but it must not wait for that.
    std::thread::spawn(move || rx.iter().for_each(drop));
    let mut made = 0;
    for second in 1..=4 {
        let full = start + Duration::from_secs(second);
        std::thread::sleep((full - Duration::from_millis(20)).saturating_duration_since(Instant::now()));
        while Instant::now() < full + Duration::from_millis(100) {
            writeln!(program.stdin, "go").unwrap();
            made += BURST;
            // The program keeps them until the next line, so that memlive finds them.
            let deadline = Instant::now() + Duration::from_secs(30);
            while streams.opened.lock().unwrap().len() < made {
                assert!(Instant::now() < deadline, "memlive does not follow all of {made} children");
                std::thread::sleep(Duration::from_micros(200));
            }
        }
    }
    drop(reader);
    let children = std::mem::take(&mut *streams.opened.lock().unwrap());
    let mut unnamed = Vec::new();
    for (_, child, _, events) in children {
        let (mut stacks, mut named) = (BTreeSet::new(), BTreeSet::new());
        loop {
            match events.recv_timeout(Duration::from_secs(30)) {
                Ok(Message::Events(events)) => events.into_iter().for_each(|e| match e.body {
                    Body::Stack { id, .. } => drop(stacks.insert(id)),
                    Body::StackNames { id, .. } => drop(named.insert(id)),
                    _ => {}
                }),
                Ok(_) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
                Err(mpsc::RecvTimeoutError::Timeout) => panic!("the events of process {child} never ended"),
            }
        }
        assert!(!stacks.is_empty(), "process {child} allocated a block, but there is no stack of it");
        if !stacks.is_subset(&named) {
            unnamed.push(child);
        }
    }
    assert!(unnamed.is_empty(), "of {made} children, these have stacks without names: {unnamed:?}");
}

fn follow_with_agent(args: &[&str]) {
    let streams = Arc::new(TestStreams::default());
    let Some((program, rx, reader)) = run_with_agent(args, &streams) else { return };
    follow_and_check_with(program, rx, &streams, None);
    drop(reader);
}

/// Starts the program with the agent and follows it, and its children through
/// `streams`: the program, its events, and what reads them until it is dropped.
fn run_with_agent(args: &[&str], streams: &Arc<TestStreams>) -> Option<(Program, Receiver<Message>, AgentReader)> {
    let forks = built!("MLV_FORKS")?;
    if !mlv_trace::agent::built_in() {
        skip(Need::Agent, "memlive was built without the preload agent");
        return None;
    }
    let agent = Agent::create(&AgentConfig::default()).expect("creating the agent");
    let mut cmd = Command::new(forks);
    cmd.args(args).stdin(Stdio::piped()).stdout(Stdio::piped());
    for (k, v) in agent.env() {
        cmd.env(k, v);
    }
    let held = mlv_proc::launch::spawn_held(cmd, agent.fds()).expect("forking the program");
    let pid = held.pid();
    agent.set_target(pid);
    agent.report_mappings();
    agent.follow_forks();
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let reader = agent
        .start(pid, tx, mlv_proc::clock::monotonic_ns, Some(streams.clone() as Arc<dyn Streams>))
        .expect("starting the agent reader");
    Some((Program::run(held.release().expect("starting the program")), rx, reader))
}

/// python3, in a scope of its own whose memory is held to 64 MiB so that
/// it cannot take the machine's: once watched, it writes 1 MiB after 1 MiB
/// until the kernel kills it. Its parent, the test, reaps it at once; the
/// tracer and the poller, attached as `memlive record -p PID` attaches, say
/// it was killed by SIGKILL, chosen by the out-of-memory killer.
#[test]
fn an_attached_program_killed_by_the_out_of_memory_killer_is_told_so() {
    if !common::is_root() {
        return skip(Need::Root, "eBPF needs root (run the test binary with sudo)");
    }
    told_killed_for_memory(
        "import sys\nprint('ready', flush=True)\nsys.stdin.readline()\nheld = []\n\
         while True:\n    held.append(b'x' * (1 << 20))\n",
    );
}

/// The same, with python3's main thread ended (`pthread_exit`) while
/// another thread writes: the killer names that thread, by its own id,
/// where it named the process by its leader's.
#[test]
fn a_program_whose_leader_exited_is_told_killed_by_the_out_of_memory_killer() {
    if !common::is_root() {
        return skip(Need::Root, "eBPF needs root (run the test binary with sudo)");
    }
    told_killed_for_memory(
        "import ctypes, sys, threading\nprint('ready', flush=True)\nsys.stdin.readline()\n\
         def eat():\n    held = []\n    while True:\n        held.append(b'x' * (1 << 20))\n\
         threading.Thread(target=eat).start()\nctypes.CDLL(None).pthread_exit(None)\n",
    );
}

/// Runs the python3 `script`, which says "ready", waits for a line and
/// then writes memory until the out-of-memory killer kills it, in a scope
/// held to 64 MiB, attached as `memlive record -p PID` attaches; checks
/// that its end is told as the killer's. Skips on a machine without
/// systemd, which makes the scope.
fn told_killed_for_memory(script: &str) {
    // systemd-run asks the system's systemd for the scope.
    if !std::path::Path::new("/run/systemd/system").exists() {
        return skip(Need::System, "systemd does not run here, to hold python3 to 64 MiB in a scope of its own");
    }
    // `systemd-run --scope` puts itself in the new scope, then becomes
    // python3: the pid stays the test's child.
    let scope = ["--scope", "--collect", "-q", "-p", "MemoryMax=64M", "-p", "MemorySwapMax=0", "--"];
    let started = Command::new("systemd-run")
        .args(scope)
        .args(["python3", "-c", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn();
    let mut victim = match started {
        Ok(victim) => victim,
        // A machine started without systemd, as an emulated one may be.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return skip(Need::System, "systemd-run is not here, to hold python3 to 64 MiB in a scope of its own");
        }
        Err(e) => panic!("starting python3 in a scope of its own: {e}"),
    };
    let pid = victim.id();
    let mut ready = String::new();
    BufReader::new(victim.stdout.take().unwrap()).read_line(&mut ready).unwrap();
    assert_eq!(ready.trim(), "ready");
    let pin = Arc::new(Pin::new(pid).expect("pinning python3"));
    let watch = Arc::new(ExitWatch::attached(pin.clone()));
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let cfg = TraceConfig {
        alloc: AllocMode::Off,
        exit: Some(watch.clone()),
        pin: Some(pin.clone()),
        ..TraceConfig::default()
    };
    let tracer = Tracer::start(pid, cfg, tx.clone(), None).expect("starting eBPF tracing");
    assert!(tracer.missing.is_empty(), "{:?}", tracer.missing);
    let poller =
        Poller::spawn(pid, PollConfig { exit: Some(watch.clone()), pin: Some(pin), ..PollConfig::default() }, None, tx);
    let mut stdin = victim.stdin.take().unwrap();
    stdin.write_all(b"go\n").unwrap();
    drop(stdin);
    let reaper = std::thread::spawn(move || victim.wait().unwrap());
    let deadline = Instant::now() + Duration::from_secs(60);
    let exit = loop {
        assert!(Instant::now() < deadline, "no end of python3 came");
        if let Ok(Message::Events(events)) = rx.recv_timeout(Duration::from_millis(100))
            && let Some(info) = events.iter().find_map(|e| match e.body {
                Body::Exit(info) => Some(info),
                _ => None,
            })
        {
            break info;
        }
    };
    drop(poller);
    drop(tracer);
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(reaper.join().unwrap().signal(), Some(libc::SIGKILL));
    assert_eq!(watch.traced_status(), Some(libc::SIGKILL), "eBPF saw the last thread end");
    assert_eq!((exit.signal, exit.oom_killed), (Some(libc::SIGKILL), true), "{exit:?}");
    assert_eq!(exit.describe(), "killed by the out-of-memory killer (SIGKILL)");
}
