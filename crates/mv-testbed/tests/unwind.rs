//! With `--unwind dwarf` the preload agent walks the call stacks of a program
//! built without frame pointers whole, through the unwind tables; by frame
//! pointers it gets only the frame that calls malloc.
//!
//! Needs gcc (the program is built here) and an mviewer built with the
//! agent; otherwise the test says so and passes.

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use mv_core::{Body, Message};
use mv_trace::agent::{Agent, AgentConfig};

const PROGRAM: &str = r#"
#include <stdio.h>
#include <stdlib.h>
__attribute__((noinline)) void *leaf(int n) { void *p = malloc(32 + n); __asm__ volatile("" : : "r"(p) : "memory"); return p; }
__attribute__((noinline)) void *middle(int n) { void *p = leaf(n * 2); __asm__ volatile("" ::: "memory"); return p; }
__attribute__((noinline)) void *outer(int n) { void *p = middle(n + 1); __asm__ volatile("" ::: "memory"); return p; }
int main(void) {
    printf("%lu %lu %lu\n", (unsigned long)leaf, (unsigned long)middle, (unsigned long)outer);
    fflush(stdout);
    void *keep[16] = {0};
    for (int i = 0; i < 200; i++) { free(keep[i & 15]); keep[i & 15] = outer(i & 7); }
    return 0;
}
"#;

/// The stacks of the program's allocations of 32 bytes or more, and the
/// addresses of leaf, middle and outer.
fn stacks(unwind: bool, exe: &std::path::Path) -> (Vec<Vec<u64>>, [u64; 3]) {
    let agent = Agent::create(&AgentConfig { unwind, ..AgentConfig::default() }).expect("creating the agent");
    let mut cmd = Command::new(exe);
    cmd.stdin(Stdio::null()).stdout(Stdio::piped());
    for (k, v) in agent.env() {
        cmd.env(k, v);
    }
    let held = mv_proc::launch::spawn_held(cmd, agent.fds()).expect("forking the program");
    let pid = held.pid();
    agent.set_target(pid);
    let (tx, rx) = mv_core::pipeline();
    let reader = agent.start(pid, tx, mv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    let mut child = held.release().expect("starting the program");
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
    let f: Vec<u64> = line.split_whitespace().map(|w| w.parse().unwrap()).collect();
    let _ = child.wait();
    let (mut frames, mut used) = (std::collections::HashMap::new(), Vec::new());
    let deadline = Instant::now() + Duration::from_secs(10);
    while used.len() < 200 && Instant::now() < deadline {
        if let Ok(Message::Events(events)) = rx.recv_timeout(Duration::from_millis(50)) {
            for e in events {
                match e.body {
                    Body::Stack { id, frames: fr } => drop(frames.insert(id, fr)),
                    Body::Alloc { size, stack, .. } if size >= 32 => used.push(stack),
                    _ => {}
                }
            }
        }
    }
    drop(reader);
    (used.iter().filter_map(|s| frames.get(s).cloned()).collect(), [f[0], f[1], f[2]])
}

/// C++'s library allocates in its own constructor, which can run before
/// the agent's: the agent then starts before it has looked up the
/// unwinder, and must still unwind once it has (this was missed at
/// first: every C++ program was walked by frame pointers).
const CXX_PART: &str = r#"
#include <string>
std::string *kept = new std::string(64, 'x');
"#;

#[test]
fn stacks_of_code_without_frame_pointers_are_whole_with_unwind_tables() {
    check_unwinding("gcc", "chain.c", PROGRAM);
}

#[test]
fn stacks_of_a_cxx_program_are_whole_with_unwind_tables() {
    check_unwinding("g++", "chain.cpp", &format!("{CXX_PART}{PROGRAM}"));
}

/// Builds `source` with `compiler`, without frame pointers, and checks the
/// stacks of its allocations through leaf, middle and outer, with and
/// without the unwind tables.
fn check_unwinding(compiler: &str, file: &str, source: &str) {
    if !mv_trace::agent::built_in() {
        eprintln!("skipped: mviewer was built without the preload agent");
        return;
    }
    let dir = std::env::temp_dir().join(format!("mv-unwind-{}-{file}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (src, exe) = (dir.join(file), dir.join("chain"));
    std::fs::write(&src, source).unwrap();
    let built = Command::new(compiler).args(["-O2", "-fomit-frame-pointer", "-o"]).arg(&exe).arg(&src).status();
    if !built.is_ok_and(|s| s.success()) {
        eprintln!("skipped: {compiler} could not build the program");
        return;
    }
    // A return address lies in the function after its start, and before
    // the next one (gcc lays them out in order).
    let within = |a: u64, f: &[u64; 3], i: usize| a > f[i] && (i == 2 || a < f[i + 1]) && a < f[i] + 0x100;
    // The allocations made through leaf (not, say, stdio's buffer).
    let through = |(all, f): (Vec<Vec<u64>>, [u64; 3])| {
        (all.into_iter().filter(|s| !s.is_empty() && within(s[0], &f, 0)).collect::<Vec<_>>(), f)
    };
    let (whole, f) = through(stacks(true, &exe));
    assert!(whole.len() >= 150, "allocations through leaf seen: {}", whole.len());
    for s in &whole {
        assert!(s.len() >= 3 && within(s[0], &f, 0) && within(s[1], &f, 1) && within(s[2], &f, 2), "{s:x?} for {f:x?}");
    }
    let (cut, f) = through(stacks(false, &exe));
    assert!(cut.len() >= 150, "the frame calling malloc is right either way");
    assert!(cut.iter().all(|s| s.len() < 2 || !within(s[1], &f, 1)), "frame pointers do not see middle");
    std::fs::remove_dir_all(&dir).ok();
}
