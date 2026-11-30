//! A program launched with the preload agent has every thread it starts
//! reported when it starts and when it exits, whether it returns, calls
//! `pthread_exit` or was started by another thread, without root and without
//! polling /proc. Each thread of the test program lives about 5 ms.
//!
//! Needs gcc (the program is built by this crate's build script) and an
//! mviewer built with the agent; otherwise the test says so and passes.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use mv_core::{Body, Message, Source};
use mv_trace::agent::{Agent, AgentConfig};

#[cfg(threads_program)]
#[test]
fn every_thread_is_reported_when_it_starts_and_when_it_exits() {
    if !mv_trace::agent::built_in() {
        eprintln!("skipped: mviewer was built without the preload agent");
        return;
    }
    let agent = Agent::create(&AgentConfig::default()).expect("creating the agent");
    let mut cmd = Command::new(env!("MV_THREADS"));
    cmd.stdin(Stdio::null()).stdout(Stdio::piped());
    for (k, v) in agent.env() {
        cmd.env(k, v);
    }
    let held = mv_proc::launch::spawn_held(cmd, agent.fds()).expect("forking the threads program");
    let pid = held.pid();
    agent.set_target(pid);
    let (tx, rx) = mv_core::pipeline();
    let reader = agent.start(pid, tx, mv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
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
