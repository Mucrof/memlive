//! Who called for each change of the address space. As root, the kernel side sends
//! a piece of the stack with each, and memlive walks it with the call frame
//! information of the program's files. Without root, memlive's agent walks the
//! stack in the program as it calls. Both give the same callers, whether the
//! program was built with frame pointers or without.
//!
//! Needs root, gcc and a memlive built with the eBPF programs and the agent;
//! otherwise the test says it skips and passes.

mod common;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::mpsc::Receiver;
use std::time::Duration;

use mlv_core::{Body, Message};
use mlv_testkit::{Need, skip};
use mlv_trace::agent::{Agent, AgentConfig};
use mlv_trace::{AllocMode, TraceConfig, Tracer};

/// Changes its address space in every way, once it is told to: three functions
/// below main, and from one with more on its stack than the kernel side sends. The
/// callers keep numbers over the call, for which the compiler takes the frame
/// pointer's register too if it may.
const PROGRAM: &str = r#"
#define _GNU_SOURCE
#include <malloc.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#define OWN __attribute__((noinline)) long
#define SIZE (1 << 20)
#define ROOM (16 << 10)
extern char __executable_start, etext;
void _start(void);
static char *region, *block;
OWN leaf(int how, long x) {
    int failed = 0;
    switch (how) {
    case 0: region = mmap(0, SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); break;
    case 1: failed = mprotect(region, SIZE, PROT_READ); break;
    case 2: failed = madvise(region + 4096, 8192, MADV_DONTNEED); break;
    case 3: region = mremap(region, SIZE, 2 * SIZE, MREMAP_MAYMOVE); break;
    case 4: failed = munmap(region, 2 * SIZE); break;
    case 5: block = malloc(SIZE); break;
    case 6: free(block); break;
    }
    if (failed || region == MAP_FAILED || !block && how == 5) abort();
    return x + how;
}
OWN wide(long x) {
    char room[ROOM];
    __asm__ volatile("" : : "r"(room) : "memory");
    void *p = mmap(0, 3 * SIZE, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    __asm__ volatile("" : : "r"(p), "r"(room) : "memory");
    return x + room[x & (ROOM - 1)];
}
OWN middle(int how, long a, long b, long c, long d, long e) {
    long x = how == 7 ? wide(a) : leaf(how, a ^ b);
    return x + 3 * a + 5 * b + 7 * c + 11 * d + 13 * e;
}
OWN outer(int how, long a, long b, long c, long d, long e) {
    long x = middle(how, b, c, d, e, a);
    return x ^ (a + 3 * b + 5 * c + 7 * d + 9 * e);
}
int main(void) {
    char line[8];
    /* malloc maps every large block, not only the first. */
    mallopt(M_MMAP_THRESHOLD, 1 << 16);
    printf("%lu %lu %lu %lu %lu %lu %lu %lu\n", (unsigned long)&__executable_start, (unsigned long)&etext,
           (unsigned long)leaf, (unsigned long)wide, (unsigned long)middle, (unsigned long)outer, (unsigned long)main,
           (unsigned long)_start);
    fflush(stdout);
    if (!fgets(line, sizeof line, stdin)) return 1;
    long x = 0;
    for (int i = 0; i < 20; i++)
        for (int how = 0; how < 8; how++) x += outer(how, i, x, how, i ^ x, 1);
    printf("done %ld\n", x);
    fflush(stdout);
    return !fgets(line, sizeof line, stdin);
}
"#;

/// The program, running.
struct Program {
    child: Child,
    stdin: ChildStdin,
    lines: std::io::Lines<BufReader<ChildStdout>>,
    /// Where it lies, and its functions, each with its name.
    from: u64,
    to: u64,
    functions: Vec<(u64, &'static str)>,
}

impl Program {
    /// Of the program that starts in `child`.
    fn of(mut child: Child) -> Program {
        let stdin = child.stdin.take().unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let line = lines.next().expect("the program's first line").unwrap();
        let mut numbers = line.split_whitespace().map(|w| w.parse::<u64>().unwrap());
        let (from, to) = (numbers.next().unwrap(), numbers.next().unwrap());
        let functions = numbers.zip(["leaf", "wide", "middle", "outer", "main", "_start"]).collect();
        Program { child, stdin, lines, from, to, functions }
    }

    /// Tells it to make its calls, and waits until it has.
    fn call(&mut self) {
        writeln!(self.stdin).unwrap();
        let line = self.lines.next().expect("the program's second line").unwrap();
        assert!(line.starts_with("done"), "{line}");
    }

    /// The function that the return address `pc` leads into: its name, and where in
    /// the program the address is.
    fn place(&self, pc: u64) -> (&'static str, u64) {
        if !(self.from..self.to).contains(&pc) {
            return ("(library)", 0);
        }
        let function = self.functions.iter().filter(|(at, _)| *at < pc).max();
        (function.map_or("(unknown)", |(_, name)| name), pc - self.from)
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The callers of a change of the address space from the program's first function
/// on, and whether they were cut there.
type Callers = (Vec<(&'static str, u64)>, bool);

/// The changes that the program made in its functions, by kind and by the function
/// that made them, and how many frames of libraries came before that.
#[derive(Default)]
struct Changes {
    of: BTreeMap<(&'static str, &'static str), BTreeSet<Callers>>,
    before: BTreeMap<(&'static str, &'static str), BTreeSet<usize>>,
}

/// Those of `program`, from the events that come until none has for a while.
fn changes(rx: &Receiver<Message>, program: &Program) -> Changes {
    let (mut stacks, mut found) = (HashMap::new(), Changes::default());
    while let Ok(message) = rx.recv_timeout(Duration::from_secs(1)) {
        let Message::Events(events) = message else { continue };
        for e in events {
            let kind = match &e.body {
                Body::Stack { id, frames, cut } => {
                    stacks.insert(*id, (frames.clone(), *cut));
                    continue;
                }
                Body::Map { .. } => "map",
                Body::Protect { .. } => "protect",
                Body::Discard { .. } => "discard",
                Body::Remap { .. } => "remap",
                Body::Unmap { .. } => "unmap",
                _ => continue,
            };
            let Some((frames, cut)) = e.body.call_stack().and_then(|id| stacks.get(&id)) else { continue };
            let places: Vec<_> = frames.iter().map(|&pc| program.place(pc)).collect();
            let Some(first) = places.iter().position(|(name, _)| matches!(*name, "leaf" | "wide")) else { continue };
            // What malloc and free map comes from deeper in the C library, and only
            // the kernel side sees it.
            let through = if places[0].0 == "(library)" && first > 1 && malloc_made(&e.body) { "malloc" } else { kind };
            let key = (through, places[first].0);
            found.before.entry(key).or_default().insert(first);
            found.of.entry(key).or_default().insert((places[first..].to_vec(), *cut));
        }
    }
    found
}

/// Whether malloc made the mapping, or free unmapped it: a megabyte with malloc's
/// own page.
fn malloc_made(body: &Body) -> bool {
    match body {
        Body::Map { vma, .. } => vma.end - vma.start == (1 << 20) + 4096,
        Body::Unmap { len, .. } => *len == (1 << 20) + 4096,
        _ => false,
    }
}

/// The program's changes as the kernel side tells them, with probes on malloc.
fn as_root(exe: &Path) -> Changes {
    let child = Command::new(exe).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let mut program = Program::of(child);
    let (tx, rx) = mlv_core::pipeline();
    let cfg = TraceConfig { alloc: AllocMode::Events, ..TraceConfig::default() };
    let _tracer = Tracer::start(program.child.id(), cfg, tx, None).expect("starting eBPF tracing");
    program.call();
    changes(&rx, &program)
}

/// The program's changes as memlive's agent records them.
fn by_the_agent(exe: &Path) -> Changes {
    let agent = Agent::create(&AgentConfig::default()).expect("creating the agent");
    agent.report_mappings();
    let mut cmd = Command::new(exe);
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).envs(agent.env());
    let held = mlv_proc::launch::spawn_held(cmd, agent.fds()).expect("forking the program");
    let pid = held.pid();
    agent.set_target(pid);
    let (tx, rx) = mlv_core::pipeline();
    let _reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent's reader");
    let mut program = Program::of(held.release().expect("starting the program"));
    program.call();
    changes(&rx, &program)
}

/// The program built with `flag`, in a directory of its own.
fn build(flag: &str) -> Option<(PathBuf, PathBuf)> {
    let dir = std::env::temp_dir().join(format!("mlv-callers-{}{flag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (src, exe) = (dir.join("maps.c"), dir.join("maps"));
    std::fs::write(&src, PROGRAM).unwrap();
    let built = Command::new("gcc").args(["-O2", flag, "-o"]).args([&exe, &src]).status();
    built.is_ok_and(|s| s.success()).then_some((dir, exe))
}

#[test]
fn mappings_have_the_same_callers_as_root_and_by_the_agent() {
    if !common::is_root() {
        return skip(Need::Root, "eBPF needs root (run the test binary with sudo)");
    }
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    for flag in ["-fno-omit-frame-pointer", "-fomit-frame-pointer"] {
        let Some((dir, exe)) = build(flag) else { return skip(Need::Gcc, "gcc could not build the program") };
        let (mut root, agent) = (as_root(&exe), by_the_agent(&exe));
        let _ = std::fs::remove_dir_all(&dir);
        let through_malloc = root.of.remove(&("malloc", "leaf")).expect("the calls that malloc and free made");
        let from_wide = root.of.remove(&("map", "wide")).expect("the calls from the function with much on its stack");
        let names = |(callers, _): &Callers| callers.iter().map(|(name, _)| *name).collect::<Vec<_>>();

        // Each way, from one place: the function that called, then all up to the
        // program's start.
        for kind in ["map", "protect", "discard", "remap", "unmap"] {
            let found = root.of.get(&(kind, "leaf")).unwrap_or_else(|| panic!("{flag}: no {kind} in {:x?}", root.of));
            assert_eq!(found.len(), 1, "{flag}: {kind}: {found:x?}");
            let callers = found.first().unwrap();
            let own = names(callers).starts_with(&["leaf", "middle", "outer", "main"]);
            assert!(own && names(callers).ends_with(&["_start"]) && !callers.1, "{flag}: {kind}: {found:x?}");
        }
        let mut user = agent.of;
        let whole = user.remove(&("map", "wide")).expect("the calls that the agent saw");
        assert_eq!(root.of, user, "{flag}: as root, then by the agent");

        // Through malloc and free, whose returns have the kernel's probes.
        assert_eq!(through_malloc.len(), 2, "{flag}: {through_malloc:x?}");
        let above = &root.of[&("map", "leaf")].first().unwrap().0[1..];
        for (callers, cut) in &through_malloc {
            assert!(callers[0].0 == "leaf" && callers[1..] == *above && !cut, "{flag}: {through_malloc:x?}");
        }

        // The stack of that function is larger than what the kernel side sends. Its
        // callers are known by its frame pointer, if it has one, and else left out.
        let (from_wide, whole) = (from_wide.first().unwrap(), whole.first().unwrap());
        if flag == "-fomit-frame-pointer" {
            assert_eq!(*from_wide, (whole.0[..1].to_vec(), true), "{flag}: the agent has {whole:x?}");
        } else {
            assert!(from_wide.0.starts_with(&whole.0[..4]), "{flag}: {from_wide:x?}, the agent has {whole:x?}");
        }
    }
}
