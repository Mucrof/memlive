//! A program that turns against mviewer, and mviewer that holds: the preload
//! agent's shared memory is the program's to write, and to truncate if it can.
//! `untrusted rings` writes bad sizes and garbage into the header of the
//! agent's rings, bytes that are no record into its thread's ring and into the
//! fallback ring, a head far past its tail into a free ring, and then tries to
//! shrink and grow the memory file. mviewer, launching the program (`run`) or
//! loading the agent into it (`attach`), goes on reading the agent, and counts
//! what it could not read as lost.
//!
//! Needs gcc (the program is built by this crate's build script) and an
//! mviewer built with the agent; the test of `attach` needs root too (the
//! agent is loaded with ptrace and pidfd_getfd). Without them the tests
//! say so and pass.

#![cfg_attr(not(untrusted_program), allow(dead_code, unused_imports))]

mod common;

use std::io::{BufRead, BufReader};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use mv_core::{Body, Message, Source};
use mv_trace::agent::{Agent, AgentConfig, AgentReader};

/// The size of the blocks the program allocates once it has done its
/// damage, which the test looks for.
#[cfg(untrusted_program)]
const MARKER: u64 = 12345;

struct Reap(Child);

impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The lines of a program's output, from a thread of their own.
fn lines_of(child: &mut Child) -> Receiver<String> {
    let (tx, rx) = mpsc::channel::<String>();
    let stdout = child.stdout.take().expect("piped");
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    rx
}

/// What mviewer made of the program's damage.
#[derive(Debug, Default)]
struct Seen {
    /// The program's lines, from the first after "waiting".
    said: Vec<String>,
    /// Records counted lost by the agent's reader.
    lost: u64,
    warnings: Vec<String>,
    /// Allocations of the marker's size.
    markers: usize,
}

/// Reads the program's lines and mviewer's messages until the program is
/// done and the reader has seen its ten blocks of the marker's size, and
/// counted and said the losses: a record at least in the fallback ring, in
/// the free ring and in the thread's ring.
#[cfg(untrusted_program)]
fn watch(lines: &Receiver<String>, rx: &Receiver<Message>) -> Seen {
    let mut seen = Seen::default();
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut done = false;
    let said = |seen: &Seen| seen.warnings.iter().any(|w| w.contains("damaged"));
    while !(done && seen.markers >= 10 && seen.lost >= 3 && said(&seen)) {
        assert!(Instant::now() < deadline, "the program or the reader stopped short: {seen:?}");
        while let Ok(line) = lines.try_recv() {
            done |= line == "done";
            assert_ne!(line, "no rings", "the program found no ring of its own");
            seen.said.push(line);
        }
        match rx.recv_timeout(Duration::from_millis(20)) {
            Ok(Message::Events(events)) => {
                for e in events.into_iter().filter(|e| e.src == Source::Agent) {
                    match e.body {
                        Body::Lost { count } => seen.lost += count,
                        Body::Alloc { size: MARKER, .. } => seen.markers += 1,
                        _ => {}
                    }
                }
            }
            Ok(Message::Warning(w)) => seen.warnings.push(w),
            Ok(_) | Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => panic!("the reader stopped: {seen:?}"),
        }
    }
    seen
}

/// The checks common to `run` and `attach`, once the reader has seen what
/// [`watch`] waits for: the memory file kept its size, and the reader read
/// the program's calls after the damage, each once. Then the reader stops
/// (detaching the agent, when it was loaded into the program), and the
/// program ends as it would have.
#[cfg(untrusted_program)]
fn check(seen: &Seen, mut child: Reap, stdin: ChildStdin, reader: AgentReader) {
    eprintln!("{seen:?}");
    for size in ["0", "twice"] {
        let said = seen.said.iter().find(|l| l.starts_with(&format!("truncate {size}:")));
        let said = said.unwrap_or_else(|| panic!("no truncation to {size}: {seen:?}"));
        assert!(said.ends_with("Operation not permitted"), "the memory file was resized: {said}");
    }
    assert_eq!(seen.markers, 10, "the program's blocks after the damage: {seen:?}");
    drop(reader);
    drop(stdin);
    let status = child.0.wait().expect("waiting for the program");
    assert!(status.success(), "the program ended with {status}");
}

/// `run`: the program launched with the agent preloaded.
#[cfg(untrusted_program)]
#[test]
fn a_program_that_damages_the_agents_memory_leaves_run_going() {
    if !mv_trace::agent::built_in() {
        eprintln!("skipped: mviewer was built without the preload agent");
        return;
    }
    let agent = Agent::create(&AgentConfig::default()).expect("creating the agent");
    let mut cmd = Command::new(env!("MV_UNTRUSTED"));
    cmd.arg("rings").stdin(Stdio::piped()).stdout(Stdio::piped());
    for (k, v) in agent.env() {
        cmd.env(k, v);
    }
    let held = mv_proc::launch::spawn_held(cmd, agent.fds()).expect("forking the program");
    let pid = held.pid();
    agent.set_target(pid);
    let (tx, rx) = mv_core::pipeline();
    let reader = agent.start(pid, tx, mv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    let mut child = Reap(held.release().expect("starting the program"));
    let stdin = child.0.stdin.take().expect("piped");
    let lines = lines_of(&mut child.0);
    let seen = watch(&lines, &rx);
    check(&seen, child, stdin, reader);
}

/// `attach`: the agent loaded into the program as it runs, as root.
#[cfg(untrusted_program)]
#[test]
fn a_program_that_damages_the_agents_memory_leaves_attach_going() {
    if !common::is_root() {
        eprintln!("skipped: needs root to load the agent into a running program (run the test binary with sudo)");
        return;
    }
    if !mv_trace::agent::built_in() {
        eprintln!("skipped: mviewer was built without the preload agent");
        return;
    }
    let mut child = Reap(
        Command::new(env!("MV_UNTRUSTED"))
            .arg("rings")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("starting the program"),
    );
    let stdin = child.0.stdin.take().expect("piped");
    let lines = lines_of(&mut child.0);
    assert_eq!(lines.recv_timeout(Duration::from_secs(30)).as_deref(), Ok("waiting"));
    let pid = child.0.id();
    let agent = Agent::inject(pid, &AgentConfig::default()).expect("loading the agent into the program");
    let (tx, rx) = mv_core::pipeline();
    let reader = agent.start(pid, tx, mv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    let seen = watch(&lines, &rx);
    check(&seen, child, stdin, reader);
}

#[cfg(not(untrusted_program))]
#[test]
fn a_program_that_damages_the_agents_memory_leaves_run_going() {
    eprintln!("skipped: gcc was not available to build the program");
}
