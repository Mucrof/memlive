//! Without root: a program launched with the preload agent has every call it
//! makes that changes its address space reported, with the call stack of the
//! code that made it. The mmap storm's workers map, unmap, re-protect, resize
//! and discard memory as fast as they can, most of it for a few microseconds,
//! which polling /proc ten times a second never sees; at the end the storm
//! prints how many of each call succeeded, and the agent must have reported
//! exactly as many.
//!
//! Needs a memlive built with the agent; otherwise the test says it skips
//! and passes.

mod common;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use common::Pipeline;
use mlv_core::{Body, Event, Message, Source};
use mlv_testkit::{Need, skip};
use mlv_trace::agent::{Agent, AgentConfig};

/// Which of the storm's counts an event answers to.
fn kind(e: &Event) -> Option<&'static str> {
    match e.body {
        Body::Map { .. } => Some("mmap"),
        Body::Unmap { .. } => Some("munmap"),
        Body::Protect { .. } => Some("mprotect"),
        Body::Remap { .. } => Some("mremap"),
        Body::Discard { .. } => Some("madvise"),
        _ => None,
    }
}

#[test]
fn every_change_of_the_address_space_is_seen_with_its_stack() {
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let agent = Agent::create(&AgentConfig::default()).expect("creating the agent");
    agent.report_mappings();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mlv-testbed"));
    cmd.args(["mmap-storm", "4", &common::storm_seconds(2)]).stdin(Stdio::null()).stdout(Stdio::piped());
    for (k, v) in agent.env() {
        cmd.env(k, v);
    }
    let held = mlv_proc::launch::spawn_held(cmd, agent.fds()).expect("forking the storm");
    let pid = held.pid();
    agent.set_target(pid);
    let (tx, rx) = mlv_core::pipeline();
    let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    let mut child = held.release().expect("starting the storm");
    let stdout = child.stdout.take().unwrap();
    let (line_tx, lines) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let _ = line_tx.send(line);
        }
    });

    // What the storm says it did, and every event, through the pipeline
    // memlive uses (the stacks' names arrive there too).
    let mut truth: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut p = Pipeline::new();
    let mut seen = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut quiet_at = None;
    // Once quiet, the last records and the names of the stacks follow.
    while quiet_at.is_none_or(|t: Instant| t.elapsed() < Duration::from_secs(2)) {
        assert!(Instant::now() < deadline, "the storm never went quiet");
        while let Ok(line) = lines.try_recv() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if let ["calls", rest @ ..] = f.as_slice() {
                for pair in rest.chunks(2) {
                    let name = ["mmap", "munmap", "mprotect", "mremap", "madvise"].into_iter().find(|n| *n == pair[0]);
                    truth.insert(name.expect("a known call"), pair[1].parse().unwrap());
                }
            }
            if line == "quiet" {
                quiet_at = Some(Instant::now());
            }
        }
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(Message::Events(batch)) => {
                seen.extend(batch.iter().filter(|e| e.src == Source::Agent && kind(e).is_some()).cloned());
                if let Some(w) = common::said(&batch) {
                    panic!("warning: {w}");
                }
                p.feed(batch, false);
            }
            Ok(Message::Warning(w)) => panic!("warning: {w}"),
            Ok(Message::KeyframeWanted(_)) => {}
            Err(_) => p.feed(Vec::new(), false),
        }
    }
    p.feed(Vec::new(), true);
    let _ = child.kill();
    let _ = child.wait();
    drop(reader);
    assert_eq!(truth.len(), 5, "the storm's counts: {truth:?}");

    // The storm's own calls are those its code made: the agent's stacks
    // start in the caller. Rust's runtime maps and unmaps each thread's
    // signal stack too, from its own functions.
    let mut got: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut others: BTreeMap<String, u64> = BTreeMap::new();
    for e in &seen {
        let stack = e.body.call_stack().unwrap_or_else(|| panic!("no stack: {e:x?}"));
        let st = p.model.heap().stack(stack).expect("each stack is announced");
        let caller = st.names.first().unwrap_or_else(|| panic!("stack {stack} was never named"));
        if caller.starts_with("mlv_testbed::") {
            *got.entry(kind(e).unwrap()).or_default() += 1;
        } else {
            *others.entry(caller.to_string()).or_default() += 1;
        }
    }
    eprintln!("the storm: {truth:?}; the agent saw: {got:?}; other callers: {others:?}");
    assert_eq!(got, truth, "every call the storm made, and no more");
    assert!(truth.values().sum::<u64>() > 10_000, "the storm made only {truth:?}");
}
