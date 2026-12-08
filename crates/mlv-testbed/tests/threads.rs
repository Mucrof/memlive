//! A program launched with the preload agent has every thread it starts
//! reported when it starts and when it exits, whether it returns, calls
//! `pthread_exit` or was started by another thread, without root and without
//! polling /proc. Each thread of the test program lives about 5 ms.
//!
//! A program that executes another is read in order too: one with more
//! threads than the agent has rings is read exactly, and a program started
//! through `env` has each of its call stacks announced once.
//!
//! Needs gcc (the programs are built by this crate's build script) and an
//! memlive built with the agent; otherwise the tests say they skip and pass.

use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use mlv_core::{Body, Message, Source};
use mlv_testkit::{Need, built, skip};
use mlv_trace::agent::{Agent, AgentConfig};

#[test]
fn every_thread_is_reported_when_it_starts_and_when_it_exits() {
    let Some(program) = built!("MLV_THREADS") else { return };
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let agent = Agent::create(&AgentConfig::default()).expect("creating the agent");
    let mut cmd = Command::new(program);
    cmd.stdin(Stdio::null()).stdout(Stdio::piped());
    for (k, v) in agent.env() {
        cmd.env(k, v);
    }
    let held = mlv_proc::launch::spawn_held(cmd, agent.fds()).expect("forking the threads program");
    let pid = held.pid();
    agent.set_target(pid);
    let (tx, rx) = mlv_core::pipeline();
    let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    let mut child = held.release().expect("starting the threads program");
    let stdout = child.stdout.take().unwrap();
    let (line_tx, lines) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let _ = line_tx.send(line);
        }
    });
    // The program's own list of its threads, and what the agent said.
    let mut truth: BTreeMap<u32, String> = BTreeMap::new();
    let (mut starts, mut exits) = (BTreeMap::new(), BTreeMap::new());
    let mut done = false;
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        assert!(Instant::now() < deadline, "the threads program did not finish, or a thread's exit never came");
        while let Ok(line) = lines.try_recv() {
            let f: Vec<&str> = line.split_whitespace().collect();
            match f.as_slice() {
                ["tid", tid, how] => drop(truth.insert(tid.parse().unwrap(), how.to_string())),
                ["done"] => done = true,
                _ => {}
            }
        }
        if let Ok(Message::Events(events)) = rx.recv_timeout(Duration::from_millis(20)) {
            for e in events.into_iter().filter(|e| e.src == Source::Agent) {
                match e.body {
                    Body::ThreadStart { tid, name } => drop(starts.insert(tid, (e.ts_ns, name))),
                    Body::ThreadExit { tid } => drop(exits.insert(tid, e.ts_ns)),
                    _ => {}
                }
            }
        }
        if done && truth.keys().all(|t| exits.contains_key(t)) {
            break;
        }
    }
    let _ = child.wait();
    drop(reader);
    assert_eq!(truth.len(), 32, "the program's threads: {truth:?}");
    for (tid, how) in &truth {
        let (started, name) = starts.get(tid).unwrap_or_else(|| panic!("thread {tid} ({how}) not reported started"));
        let exited = exits.get(tid).unwrap_or_else(|| panic!("thread {tid} ({how}) not reported exiting"));
        assert!(started < exited, "thread {tid} ({how}) exited before it started");
        assert!(!name.is_empty(), "thread {tid} has a name");
    }
    eprintln!("{} threads, each reported starting and exiting", truth.len());
}

/// A program with more threads than the agent has rings (`crowded`), which
/// then executes itself, ten times over: the agent's record that the new
/// program started goes to the shared fallback ring, and so do the new
/// program's records after it, one allocation every 5 µs. Reading that
/// record reads what the program before it left in its rings first, the
/// fallback ring among them, past the head that the reading of the fallback
/// ring had taken: that reading then took the tail past its head for damage and
/// set the tail back to that head, and the records in between were read again
/// in the next round, 6 of 2,000,000 in 10 rounds. Now every block allocated is
/// read once: none twice, none lost, and no record taken for damage.
#[test]
fn a_program_that_executes_while_every_ring_is_taken_is_read_once() {
    use mlv_core::Loss;
    use std::io::Write;
    let Some(program) = built!("MLV_CROWDED") else { return };
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let (threads, rounds) = (140, 10);
    let agent = Agent::create(&AgentConfig::default()).expect("creating the agent");
    let mut cmd = Command::new(program);
    cmd.args([threads.to_string(), rounds.to_string(), "5000".into()]).stdin(Stdio::piped()).stdout(Stdio::piped());
    for (k, v) in agent.env() {
        cmd.env(k, v);
    }
    let held = mlv_proc::launch::spawn_held(cmd, agent.fds()).expect("forking the program");
    let pid = held.pid();
    agent.set_target(pid);
    let (tx, rx) = mlv_core::pipeline();
    let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    let mut child = held.release().expect("starting the program");
    let stdout = child.stdout.take().unwrap();
    let (line_tx, lines) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let _ = line_tx.send(line);
        }
    });
    assert_eq!(lines.recv_timeout(Duration::from_secs(30)).as_deref(), Ok("waiting"));
    let mut stdin = child.stdin.take().unwrap();
    writeln!(stdin, "go").unwrap();
    let (mut allocated, mut fallback, mut own, mut done) = (0u64, 0, 0, false);
    let (mut read, mut damaged, mut lost) = (0u64, 0u64, 0u64);
    let deadline = Instant::now() + Duration::from_secs(90);
    while !(done && read >= allocated) {
        assert!(Instant::now() < deadline, "done {done}: {read} of {allocated} blocks read, {damaged} damaged");
        while let Ok(line) = lines.try_recv() {
            assert!(!line.starts_with("no "), "the program said {line}");
            fallback += (line == "ring fallback") as u32;
            own += (line == "ring own") as u32;
            done |= line == "done";
            if let Some(n) = line.strip_prefix("count ") {
                allocated += n.parse::<u64>().expect("a count");
            }
        }
        if let Ok(Message::Events(events)) = rx.recv_timeout(Duration::from_millis(20)) {
            for e in events.into_iter().filter(|e| e.src == Source::Agent) {
                match e.body {
                    Body::Alloc { size: 4242, .. } => read += 1,
                    Body::Lost { loss: Loss::AgentDamaged, count } => damaged += count,
                    Body::Lost { count, .. } => lost += count,
                    _ => {}
                }
            }
        }
    }
    // A moment more, for a record read twice to arrive.
    let settle = Instant::now() + Duration::from_millis(500);
    while Instant::now() < settle {
        if let Ok(Message::Events(events)) = rx.recv_timeout(Duration::from_millis(20)) {
            for e in events.into_iter().filter(|e| e.src == Source::Agent) {
                match e.body {
                    Body::Alloc { size: 4242, .. } => read += 1,
                    Body::Lost { loss: Loss::AgentDamaged, count } => damaged += count,
                    Body::Lost { count, .. } => lost += count,
                    _ => {}
                }
            }
        }
    }
    eprintln!(
        "{rounds} programs executed with {threads} threads taking the rings: {fallback} wrote into the fallback \
         ring, {own} into a ring of their own; {allocated} blocks allocated, {read} read, {damaged} records taken \
         for damage, {lost} lost otherwise"
    );
    assert!(fallback > 0, "no program executed wrote into the fallback ring");
    assert_eq!((read, damaged, lost), (allocated, 0, 0), "blocks read, records taken for damage, records lost");
    // The pipeline first: a reader waiting for room in it would never stop.
    drop(rx);
    drop(reader);
    drop(stdin);
    let _ = child.wait();
}

/// The busy C++ program started through `env`, with the agent: each of its
/// call stacks is announced once. The reader reads one ring at a time, so
/// the program's first records in its threads' rings can be read before the
/// record saying that it started, in its main thread's ring. Reading that
/// record forgets the stacks of `env`, whose addresses now hold other code;
/// forgetting the new program's with them would announce those again, under
/// new ids, to be named twice. Whether a run reads the rings in that order
/// depends on when the reader looks.
#[test]
fn a_program_started_through_env_has_each_stack_announced_once() {
    let Some(heap_workers) = built!("MLV_HEAP_WORKERS") else { return };
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let agent = Agent::create(&AgentConfig::default()).expect("creating the agent");
    let mut cmd = Command::new("env");
    cmd.arg("MLV_HEAP_LOOP=1").arg(heap_workers).stdin(Stdio::null()).stdout(Stdio::null());
    for (k, v) in agent.env() {
        cmd.env(k, v);
    }
    let held = mlv_proc::launch::spawn_held(cmd, agent.fds()).expect("forking env");
    let pid = held.pid();
    agent.set_target(pid);
    let (tx, rx) = mlv_core::pipeline();
    let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    let mut child = held.release().expect("starting env");
    // When the heap is traced from: the reader's start, then each program
    // started (heap-workers, which env executes).
    let mut starts = Vec::new();
    let mut stacks = Vec::new();
    // Three seconds: six of the program's phases, each using its stacks.
    let until = Instant::now() + Duration::from_secs(3);
    while Instant::now() < until {
        if let Ok(Message::Events(events)) = rx.recv_timeout(Duration::from_millis(20)) {
            for e in events.into_iter().filter(|e| e.src == Source::Agent) {
                match e.body {
                    Body::HeapTraced { from_start: true } => starts.push(e.ts_ns),
                    Body::Stack { frames, cut, .. } => stacks.push((e.ts_ns, frames, cut)),
                    _ => {}
                }
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    // The pipeline first: a reader waiting for room in it would never stop.
    drop(rx);
    drop(reader);
    assert_eq!(starts.len(), 2, "the reader's start, and heap-workers': {starts:?}");
    let mut announced: HashMap<(Vec<u64>, bool), u32> = HashMap::new();
    for (_, frames, cut) in stacks.into_iter().filter(|&(ts, ..)| ts >= starts[1]) {
        *announced.entry((frames, cut)).or_default() += 1;
    }
    let again = announced.values().filter(|&&n| n > 1).count();
    eprintln!("heap-workers through env: {} stacks, {again} announced more than once", announced.len());
    assert!(announced.len() >= 20, "heap-workers' stacks were read: {}", announced.len());
    assert_eq!(again, 0, "stacks of heap-workers announced more than once");
}
