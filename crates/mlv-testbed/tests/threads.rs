//! A program launched with the preload agent has every thread it starts
//! reported when it starts and when it exits, whether it returns, calls
//! `pthread_exit` or was started by another thread, without root and without
//! polling /proc. Each thread of the test program lives about 5 ms.
//!
//! A program with more threads than the agent has large rings has a ring of
//! its own for each, read exactly. A program that executes another is read
//! in order too: one with more threads than the agent has rings is read
//! exactly, the blocks of one that started another go with it, the stacks of
//! one that executed another keep its names, and a program started through
//! `env` has each of its call stacks announced once.
//!
//! Needs gcc (the programs are built by this crate's build script) and an
//! memlive built with the agent; otherwise the tests say they skip and pass.

mod common;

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

/// A program with more threads than the agent has large rings: every thread
/// holds a ring of its own, those after the large ones a small one, and none
/// writes into the fallback ring, where they would wait for each other at
/// its lock. Each thread's records take several times the room of a small
/// ring, and every block is read, none lost. What a call costs is the mean of
/// one in 64, and not of each thread's first call as well, which costs far more.
#[test]
fn a_program_of_many_threads_has_a_ring_for_each() {
    let Some(program) = built!("MLV_MANY_THREADS") else { return };
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let (threads, blocks) = (300u64, 1000u64);
    let cfg = AgentConfig::default();
    assert!(threads > cfg.large_rings as u64 && threads < cfg.slots as u64, "more threads than large rings");
    let agent = Agent::create(&cfg).expect("creating the agent");
    let mut cmd = Command::new(program);
    cmd.args([threads.to_string(), blocks.to_string()]).stdin(Stdio::piped()).stdout(Stdio::piped());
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
    let (mut rings, mut done, mut allocated, mut lost, mut cost) = (None, false, 0u64, 0u64, (0, 0));
    let mut take = |rx: &mpsc::Receiver<Message>, allocated: &mut u64, lost: &mut u64| {
        if let Ok(Message::Events(events)) = rx.recv_timeout(Duration::from_millis(20)) {
            for e in events.into_iter().filter(|e| e.src == Source::Agent) {
                match e.body {
                    Body::Alloc { size: 4244, .. } => *allocated += 1,
                    Body::Lost { count, .. } => *lost += count,
                    Body::TracerCost { calls, sampled, .. } => cost = (calls, sampled),
                    _ => {}
                }
            }
        }
    };
    let deadline = Instant::now() + Duration::from_secs(60);
    while !(done && allocated >= threads * blocks) {
        assert!(Instant::now() < deadline, "done {done}: {allocated} blocks read, {rings:?}");
        while let Ok(line) = lines.try_recv() {
            assert!(!line.starts_with("no "), "the program said {line}");
            done |= line == "done";
            if let Some(counts) = line.strip_prefix("own ") {
                rings = Some(counts.to_string());
            }
        }
        take(&rx, &mut allocated, &mut lost);
    }
    // The losses, which the reader reports once a second.
    let settle = Instant::now() + Duration::from_millis(1500);
    while Instant::now() < settle {
        take(&rx, &mut allocated, &mut lost);
    }
    // The pipeline first: a reader waiting for room in it would never stop.
    drop(rx);
    drop(reader);
    drop(child.stdin.take());
    let _ = child.wait();
    let rings = rings.expect("the program said where its records went");
    eprintln!("{threads} threads, {blocks} blocks each: own {rings}; {allocated} blocks read, {lost} records lost");
    let counts: Vec<u64> = rings.split_whitespace().filter_map(|w| w.parse().ok()).collect();
    let [own, small, fallback] = counts[..] else { panic!("own {rings}") };
    assert_eq!((own, fallback), (threads, 0), "threads with a ring of their own, and without");
    assert!(small > 0 && small < threads, "threads with a small ring: {small}");
    assert_eq!((allocated, lost), (threads * blocks, 0), "blocks read, records lost");
    let (calls, measured) = cost;
    let measured_for = measured * u64::from(cfg.sample_every);
    assert!(calls >= 2 * threads * blocks, "{calls} calls counted");
    assert!(measured_for < calls && measured_for > calls - calls / 10, "{measured} of {calls} calls measured");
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
    // More threads than the 128 rings.
    let (threads, rounds) = (140, 10);
    let agent = Agent::create(&AgentConfig { slots: 128, ..AgentConfig::default() }).expect("creating the agent");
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

/// A program that keeps blocks and then starts another, as env does, with
/// the agent: the heap starts over when the program it started does, and
/// the first program's blocks go with it. The reader starts only once the
/// program started runs its four workers. Its first round begins at the
/// second ring, so it reads that program's start, in its main thread's
/// ring, before the first program's start and blocks, in the first ring.
/// Taken for the exec, the first program's start would restart the heap
/// before its blocks, which would then stay live.
///
/// The reader says that the heap is traced from its start: memlive starts
/// it before the program, but here that is later, and the heap would start
/// over then, without the blocks. That one event takes the time the
/// program was set running instead.
#[test]
fn the_blocks_of_a_program_that_started_another_go_with_it() {
    let (Some(execs), Some(heap_workers)) = (built!("MLV_EXECS"), built!("MLV_HEAP_WORKERS")) else { return };
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let agent = Agent::create(&AgentConfig::default()).expect("creating the agent");
    let mut cmd = Command::new(execs);
    cmd.arg(heap_workers).env("MLV_HEAP_LOOP", "1").stdin(Stdio::null()).stdout(Stdio::null());
    for (k, v) in agent.env() {
        cmd.env(k, v);
    }
    let held = mlv_proc::launch::spawn_held(cmd, agent.fds()).expect("forking execs");
    let pid = held.pid();
    agent.set_target(pid);
    let released = mlv_proc::clock::monotonic_ns();
    let mut child = held.release().expect("starting execs");
    // heap-workers' main thread and its workers. Their rings fill up while
    // no reader runs, and they wait for it, losing nothing for a second.
    let deadline = Instant::now() + Duration::from_secs(10);
    while std::fs::read_dir(format!("/proc/{pid}/task")).map_or(0, |d| d.count()) < 5 {
        assert!(Instant::now() < deadline, "heap-workers did not start its workers");
        std::thread::sleep(Duration::from_millis(1));
    }
    let (tx, rx) = mlv_core::pipeline();
    let reading = mlv_proc::clock::monotonic_ns();
    let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    let mut p = common::Pipeline::new();
    let mut seen = 0;
    let until = Instant::now() + Duration::from_secs(1);
    while let Some(left) = until.checked_duration_since(Instant::now()) {
        if let Ok(Message::Events(mut batch)) = rx.recv_timeout(left) {
            seen += batch.iter().filter(|e| matches!(e.body, Body::Alloc { size: 4243, .. })).count();
            for e in batch.iter_mut().filter(|e| matches!(e.body, Body::HeapTraced { .. }) && e.ts_ns > reading) {
                e.ts_ns = released;
            }
            p.feed(batch, false);
        }
    }
    p.feed(Vec::new(), true);
    let _ = child.kill();
    let _ = child.wait();
    // The pipeline first: a reader waiting for room in it would never stop.
    drop(rx);
    drop(reader);
    let kept = p.model.heap().allocations().filter(|(_, al)| al.size == 4243).count();
    eprintln!("execs' blocks: {seen} allocated, {kept} live once heap-workers runs");
    assert_eq!(seen, 100, "execs' blocks were read");
    assert_eq!(p.model.lost_events(), 0, "records were lost");
    assert_eq!(p.model.heap().frees_of_unknown, 0, "a free named a block whose allocation was not seen");
    assert_eq!(kept, 0, "blocks of execs live after it executed heap-workers");
}

/// A program that executed another has its stacks named from its own
/// mappings, also those that reach the symbolizer after the exec, when the
/// process's mappings are the new program's. `execs` waits at its start,
/// while memlive reads its mappings, then keeps 100 blocks and executes the
/// busy program at once: the reader, asleep meanwhile, reads the blocks'
/// records after the exec in most runs. Three runs, since whether a run
/// reads them so depends on when the reader looks. Named from the new
/// program's mappings, where nothing of `execs` lies with addresses
/// randomized, the stack of the blocks stands as addresses.
#[test]
fn the_stacks_of_a_program_that_executed_another_keep_its_names() {
    let (Some(execs), Some(heap_workers)) = (built!("MLV_EXECS"), built!("MLV_HEAP_WORKERS")) else { return };
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    for run in 1..=3 {
        let agent = Agent::create(&AgentConfig::default()).expect("creating the agent");
        let mut cmd = Command::new(execs);
        cmd.arg(heap_workers).env("MLV_HEAP_LOOP", "1").env("MLV_EXECS_PAUSE_MS", "100");
        cmd.stdin(Stdio::null()).stdout(Stdio::null());
        for (k, v) in agent.env() {
            cmd.env(k, v);
        }
        let held = mlv_proc::launch::spawn_held(cmd, agent.fds()).expect("forking execs");
        let pid = held.pid();
        agent.set_target(pid);
        let (tx, rx) = mlv_core::pipeline();
        let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
        let mut child = held.release().expect("starting execs");
        // When each program started (the reader's start, then heap-workers'),
        // the stacks of the blocks of execs, and the names given.
        let (mut starts, mut blocks, mut names) = (Vec::new(), HashMap::new(), HashMap::new());
        let until = Instant::now() + Duration::from_secs(2);
        while Instant::now() < until {
            if let Ok(Message::Events(events)) = rx.recv_timeout(Duration::from_millis(20)) {
                for e in events.into_iter().filter(|e| e.src == Source::Agent) {
                    match e.body {
                        Body::HeapTraced { from_start: true } => starts.push(e.ts_ns),
                        Body::Alloc { size: 4243, stack, .. } => *blocks.entry(stack).or_insert(0) += 1,
                        Body::StackNames { id, names: n } => {
                            names.insert(id, (e.ts_ns, n));
                        }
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
        assert_eq!(starts.len(), 2, "run {run}: the reader's start, and heap-workers': {starts:?}");
        assert_eq!(blocks.values().sum::<u32>(), 100, "run {run}: execs' blocks were read: {blocks:?}");
        for stack in blocks.keys() {
            let (at, n) = names.get(stack).unwrap_or_else(|| panic!("run {run}: stack {stack} was not named"));
            let after = if *at > starts[1] { "after" } else { "before" };
            eprintln!("run {run}: the stack of execs' blocks, named {after} the exec: {n:?}");
            assert!(n.iter().any(|f| &**f.function() == "main"), "run {run}: execs' main is not named: {n:?}");
            let libc = |f: &mlv_core::FrameName| f.function().starts_with("__libc_start");
            assert!(n.iter().any(libc), "run {run}: the C library is not named: {n:?}");
        }
    }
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
