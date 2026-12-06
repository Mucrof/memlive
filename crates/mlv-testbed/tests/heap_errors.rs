//! Launched with the preload agent, which records the call stack of every free,
//! a program that frees wrongly is caught: a double free with the stacks of
//! both frees, a free of the inside of a block, a free of no block; and a
//! program that frees rightly is not. glibc ends the program after most wrong
//! frees, which must not matter. No root needed.

mod common;

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::Pipeline;
use mlv_core::Model;
use mlv_core::heap::{HeapError, HeapErrorKind, StackId};
use mlv_trace::agent::{Agent, AgentConfig};

/// Runs `heap-errors MODE` under the agent until it ends; its model, and the
/// address of its first block and of the one it keeps.
#[cfg(heap_errors_program)]
fn run(mode: &str) -> (Model, u64, u64) {
    let agent = Agent::create(&AgentConfig { free_stacks: true, ..AgentConfig::default() }).expect("the agent");
    let mut cmd = Command::new(env!("MLV_HEAP_ERRORS"));
    cmd.arg(mode).stdout(Stdio::piped()).stderr(Stdio::null());
    for (k, v) in agent.env() {
        cmd.env(k, v);
    }
    let held = mlv_proc::launch::spawn_held(cmd, agent.fds()).expect("forking heap-errors");
    let pid = held.pid();
    agent.set_target(pid);
    let (tx, rx) = mlv_core::pipeline();
    let _reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("the agent reader");
    let mut child = held.release().expect("starting heap-errors");
    let mut first = String::new();
    BufReader::new(child.stdout.take().unwrap()).read_line(&mut first).unwrap();
    let addr = |word: &str| -> u64 {
        let w = first.split_whitespace().skip_while(|w| *w != word).nth(1).expect("an address");
        u64::from_str_radix(w.trim_start_matches("0x"), 16).unwrap()
    };
    let (block, kept) = (addr("block"), addr("kept"));
    let mut p = Pipeline::new();
    let deadline = Instant::now() + Duration::from_secs(30);
    while child.try_wait().unwrap().is_none() {
        assert!(Instant::now() < deadline, "heap-errors did not end");
        p.settle(&rx, Duration::from_millis(50));
    }
    // What the rings still hold, and the stacks' names.
    p.settle(&rx, Duration::from_millis(1500));
    (p.model, block, kept)
}

/// The names of `stack`'s frames.
fn names(model: &Model, stack: StackId) -> Vec<String> {
    model.heap().stack(stack).map(|s| s.names.iter().map(|n| n.to_string()).collect()).unwrap_or_default()
}

fn calls(model: &Model, stack: StackId, function: &str) -> bool {
    names(model, stack).iter().any(|n| n == function)
}

fn only_error(model: &Model) -> HeapError {
    let heap = model.heap();
    assert!(heap.checks_frees(), "frees are checked from the program's start");
    assert_eq!(heap.error_count(), 1, "{:?}", heap.errors());
    heap.errors()[0].clone()
}

#[cfg(heap_errors_program)]
#[test]
fn a_double_free_shows_the_stacks_of_both_frees() {
    if !mlv_trace::agent::built_in() {
        eprintln!("skipped: memlive was built without the preload agent");
        return;
    }
    let (m, block, _) = run("double");
    let e = only_error(&m);
    assert_eq!(e.addr, block);
    assert!(calls(&m, e.stack, "second_free"), "{:?}", names(&m, e.stack));
    let HeapErrorKind::DoubleFree { first: Some(f) } = e.kind else { panic!("{e:?}") };
    assert!(f.ts_ns < e.ts_ns);
    assert!(calls(&m, f.stack, "first_free"), "{:?}", names(&m, f.stack));
}

#[cfg(heap_errors_program)]
#[test]
fn a_free_inside_a_block_is_told_with_the_block() {
    if !mlv_trace::agent::built_in() {
        return;
    }
    let (m, _, kept) = run("inside");
    let e = only_error(&m);
    assert_eq!(e.addr, kept + 16);
    assert!(calls(&m, e.stack, "free_inside"), "{:?}", names(&m, e.stack));
    let HeapErrorKind::Inside { block, size, stack, .. } = e.kind else { panic!("{e:?}") };
    assert_eq!((block, size), (kept, 64));
    assert!(calls(&m, stack, "make_block"), "{:?}", names(&m, stack));
}

#[cfg(heap_errors_program)]
#[test]
fn a_free_of_no_block_is_told() {
    if !mlv_trace::agent::built_in() {
        return;
    }
    let (m, _, _) = run("none");
    let e = only_error(&m);
    assert_eq!(e.kind, HeapErrorKind::NotABlock);
    assert!(calls(&m, e.stack, "second_free"), "{:?}", names(&m, e.stack));
}

#[cfg(heap_errors_program)]
#[test]
fn right_frees_are_no_errors() {
    if !mlv_trace::agent::built_in() {
        return;
    }
    let (m, _, _) = run("ok");
    assert!(m.heap().checks_frees());
    assert_eq!(m.heap().error_count(), 0, "{:?}", m.heap().errors());
}

#[cfg(not(heap_errors_program))]
#[test]
fn a_double_free_shows_the_stacks_of_both_frees() {
    eprintln!("skipped: gcc was not available to build heap-errors");
}
