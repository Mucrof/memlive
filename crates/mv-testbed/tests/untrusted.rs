//! A program that turns against mviewer, and mviewer that holds.
//!
//! The preload agent's shared memory is the program's to write, and to
//! truncate if it can. `untrusted rings` writes bad sizes and garbage into the
//! header of the agent's rings, bytes that are no record into its thread's ring
//! and into the fallback ring, a head far past its tail into a free ring, and
//! then tries to shrink and grow the memory file. mviewer, launching the
//! program (`run`) or loading the agent into it (`attach`), goes on reading the
//! agent, and counts what it could not read as lost.
//!
//! The files the program maps are the program's to replace: a C library
//! replaced on disk, or replaced by links to `/dev/zero`, to a FIFO and to a
//! file of mviewer's own, is read as the file the program maps or refused,
//! quickly and without growing mviewer, and the agent is loaded through the C
//! library of the program's own namespace when it has loaded another; a program
//! whose path is not UTF-8 has its stacks and their names.
//!
//! Needs gcc (the programs are built by this crate's build script, or
//! here) and an mviewer built with the agent; the tests of `attach` and of
//! eBPF need root too (the agent is loaded with ptrace and pidfd_getfd).
//! Without them the tests say so and pass.

#![cfg_attr(not(untrusted_program), allow(dead_code, unused_imports))]

mod common;

use std::collections::HashMap;
use std::ffi::OsStr;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use mv_core::{Body, Loss, Message, Source};
use mv_proc::mapped::{self, Mapping};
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
    /// Records counted lost by the agent's reader, and the kinds they were
    /// counted as, each a message of the ledger.
    lost: u64,
    kinds: Vec<Loss>,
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
    let said = |seen: &Seen| seen.kinds.iter().any(|k| matches!(k, Loss::AgentDamaged | Loss::AgentBroken));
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
                        Body::Lost { loss, count } => {
                            seen.lost += count;
                            seen.kinds.push(loss);
                        }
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

/// A directory of its own for a test, emptied first.
fn scratch(what: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("mv-untrusted-{}-{what}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("making a directory for the test");
    dir
}

/// The mapping at offset 0 of the first C library `pid` maps.
fn c_library(pid: u32) -> Option<Mapping> {
    mapped::read(pid).ok()?.into_iter().find(|m| m.is_file() && m.offset == 0 && mapped::is_libc(m.file_name()))
}

/// A copy of this process's C library in `dir`, under its own name, which
/// a program run with `LD_LIBRARY_PATH=dir` maps instead of the system's.
fn copy_c_library(dir: &Path) -> PathBuf {
    let ours = c_library(std::process::id()).expect("this process maps a C library");
    let copy = dir.join(OsStr::from_bytes(ours.file_name()));
    std::fs::copy(ours.path(), &copy).expect("copying the C library");
    copy
}

/// Builds the C program `source` (a shared library with `shared`) at `out`.
fn build(source: &str, out: &Path, flags: &[&str]) -> bool {
    let src = out.with_extension("c");
    std::fs::write(&src, source).expect("writing the source");
    Command::new("gcc").args(flags).arg("-o").arg(out).arg(&src).status().is_ok_and(|s| s.success())
}

/// `untrusted MODE` started with its libraries looked for in `libraries`
/// first, once it says it is waiting; with its input, and its output's
/// lines. None if it said something else first (which is printed).
#[cfg(untrusted_program)]
fn spawn_waiting(mode: &str, libraries: Option<&Path>) -> Option<(Reap, ChildStdin, Receiver<String>)> {
    let mut cmd = Command::new(env!("MV_UNTRUSTED"));
    cmd.arg(mode).stdin(Stdio::piped()).stdout(Stdio::piped());
    if let Some(dir) = libraries {
        cmd.env("LD_LIBRARY_PATH", dir);
    }
    let mut child = Reap(cmd.spawn().expect("starting the program"));
    let stdin = child.0.stdin.take().expect("piped");
    let lines = lines_of(&mut child.0);
    match lines.recv_timeout(Duration::from_secs(30)) {
        Ok(line) if line == "waiting" => Some((child, stdin, lines)),
        said => {
            eprintln!("the program said {said:?}");
            None
        }
    }
}

/// Tells the waiting program to allocate its ten blocks of the marker's
/// size, and the number of those the agent's reader reported once the
/// program said it was done (at most 30 s later).
#[cfg(untrusted_program)]
fn markers_seen(stdin: &mut ChildStdin, lines: &Receiver<String>, rx: Option<&Receiver<Message>>) -> usize {
    stdin.write_all(b"go\n").expect("telling the program to go on");
    let deadline = Instant::now() + Duration::from_secs(30);
    let (mut done, mut markers) = (false, 0);
    while !(done && (rx.is_none() || markers >= 10)) && Instant::now() < deadline {
        done |= lines.try_recv().is_ok_and(|l| l == "done");
        let Some(rx) = rx else {
            std::thread::sleep(Duration::from_millis(10));
            continue;
        };
        if let Ok(Message::Events(events)) = rx.recv_timeout(Duration::from_millis(10)) {
            markers += events
                .iter()
                .filter(|e| e.src == Source::Agent && matches!(e.body, Body::Alloc { size: MARKER, .. }))
                .count();
        }
    }
    assert!(done, "the program did not go on");
    markers
}

/// Puts a link to `target` at `path`, in one step, as a program can.
fn replace_with_link(path: &Path, target: &Path) {
    let link = path.with_extension("link");
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(target, &link).expect("making a link");
    std::fs::rename(&link, path).expect("putting the link in place");
}

/// This process's resident memory now, and its peak since the last
/// [`reset_peak`], in bytes.
fn memory() -> (u64, u64) {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let kib = |key: &str| {
        status.lines().find_map(|l| l.strip_prefix(key)?.trim().strip_suffix("kB")?.trim().parse::<u64>().ok())
    };
    (kib("VmRSS:").unwrap_or(0) << 10, kib("VmHWM:").unwrap_or(0) << 10)
}

fn reset_peak() {
    let _ = std::fs::write("/proc/self/clear_refs", "5");
}

/// A C library replaced, on the path the program mapped it from, by links
/// that lead out of the file: to /dev/zero, which reads without end, to a
/// FIFO, which blocks its reader, and to a large file of mviewer's own (the
/// host's, for a program in a container). The function every reader opens
/// the program's files with, and the heap walker's reading of the C
/// library through it, each answer within a second and grow mviewer by
/// less than 50 MiB, having refused the link or read the file the program
/// maps (root reads it through /proc/PID/map_files), never the link's.
#[cfg(untrusted_program)]
#[test]
fn links_put_in_place_of_a_mapped_c_library_are_never_followed() {
    let dir = scratch("links");
    let library = copy_c_library(&dir);
    let fifo = dir.join("fifo");
    let c = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0, "making a FIFO");
    let large = dir.join("large");
    std::fs::File::create(&large).and_then(|f| f.set_len(256 << 20)).expect("making a large file");
    let Some((mut child, mut stdin, lines)) = spawn_waiting("idle", Some(&dir)) else {
        panic!("the program did not start");
    };
    let pid = child.0.id();
    let mapping = c_library(pid).expect("the program maps a C library");
    assert!(mapping.path().starts_with(&dir), "the program maps {}, not the copy", mapping.name());
    for (what, target) in [("/dev/zero", PathBuf::from("/dev/zero")), ("a FIFO", fifo), ("a large file", large)] {
        replace_with_link(&library, &target);
        let (before, _) = memory();
        reset_peak();
        let started = Instant::now();
        // In a thread of its own: a reader that hangs fails the test rather
        // than stopping it.
        let (tx, rx) = mpsc::channel();
        let m = mapping.clone();
        std::thread::spawn(move || {
            let opened = mapped::open(pid, &m, mapped::MAX_FILE_BYTES).map(|f| f.id().1);
            let vmas = match mv_proc::target::read_maps(pid) {
                Ok(mv_proc::target::MapsRead::Live(vmas)) => vmas,
                _ => Vec::new(),
            };
            let checked = mv_proc::heapwalk::check_glibc(pid, &vmas).map(|g| g.version);
            let _ = tx.send((opened, checked));
        });
        let answer = rx.recv_timeout(Duration::from_secs(1));
        let took = started.elapsed();
        let (opened, checked) = answer.unwrap_or_else(|_| panic!("{what}: no answer within a second"));
        let grown = memory().1.saturating_sub(before);
        eprintln!("{what}: {took:.1?}, {} KiB more at most; opened {opened:?}; walker {checked:?}", grown >> 10);
        assert!(grown < 50 << 20, "{what}: mviewer grew by {} MiB", grown >> 20);
        match opened {
            Ok(inode) => assert_eq!(inode, mapping.inode, "{what}: another file than the one mapped was read"),
            Err(e) => assert!(e.to_string().starts_with("not "), "{what}: {e}"),
        }
        if let Err(e) = &checked {
            assert!(format!("{e:#}").contains(": not "), "{what}: {e:#}");
        }
        assert!(child.0.try_wait().unwrap().is_none(), "the program ended");
    }
    // The program goes on as it would have.
    markers_seen(&mut stdin, &lines, None);
    drop(stdin);
    assert!(child.0.wait().unwrap().success(), "the program failed");
    std::fs::remove_dir_all(&dir).ok();
}

/// Not a C library: the functions the agent's loading calls, by their
/// names, elsewhere than the C library has them. Read in place of the C
/// library mapped, it would send the program into other code.
const NOT_A_C_LIBRARY: &str = r#"
char filler[1 << 16] = {1};
int close(int fd) { return fd; }
int memfd_create(const char *name, unsigned flags) { (void)name; (void)flags; return -1; }
void *dlopen(const char *file, int mode) { (void)file; (void)mode; return 0; }
void *dlsym(void *handle, const char *name) { (void)handle; (void)name; return 0; }
char *dlerror(void) { return 0; }
"#;

/// `attach` to a program whose C library, a copy, was replaced on disk
/// after it mapped it (as an upgrade replaces a long-running daemon's): the
/// agent is loaded through the C library mapped, which root reads through
/// /proc/PID/map_files, or is refused with a message; the program goes on
/// either way.
#[cfg(untrusted_program)]
#[test]
fn attaching_to_a_program_whose_c_library_was_replaced_loads_the_agent_or_says_why() {
    if !common::is_root() {
        eprintln!("skipped: needs root to load the agent into a running program (run the test binary with sudo)");
        return;
    }
    if !mv_trace::agent::built_in() {
        eprintln!("skipped: mviewer was built without the preload agent");
        return;
    }
    let dir = scratch("replaced");
    let library = copy_c_library(&dir);
    let other = dir.join("other.so");
    if !build(NOT_A_C_LIBRARY, &other, &["-shared", "-fPIC", "-fno-builtin", "-O2"]) {
        eprintln!("skipped: gcc could not build the library");
        return;
    }
    let Some((mut child, mut stdin, lines)) = spawn_waiting("idle", Some(&dir)) else {
        panic!("the program did not start");
    };
    let pid = child.0.id();
    let m = c_library(pid).expect("the program maps a C library");
    assert!(m.path().starts_with(&dir), "the program maps {}, not the copy", m.name());
    std::fs::rename(&other, &library).expect("replacing the C library");
    let map_files = std::fs::metadata(format!("/proc/{pid}/map_files/{:x}-{:x}", m.start, m.end)).is_ok();
    match Agent::inject(pid, &AgentConfig::default()) {
        Ok(agent) => {
            let (tx, rx) = mv_core::pipeline();
            let reader = agent.start(pid, tx, mv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
            assert_eq!(markers_seen(&mut stdin, &lines, Some(&rx)), 10, "the program's blocks through the agent");
            // The pipeline first: a reader waiting for room in it would
            // never stop.
            drop(rx);
            drop(reader);
        }
        Err(e) => {
            let why = format!("{e:#}");
            eprintln!("the agent was not loaded: {why}");
            assert!(!map_files, "root reads the C library mapped through map_files, yet: {why}");
            assert!(why.contains("cannot be confirmed"), "{why}");
            markers_seen(&mut stdin, &lines, None);
        }
    }
    drop(stdin);
    assert!(child.0.wait().unwrap().success(), "the program failed");
    std::fs::remove_dir_all(&dir).ok();
}

/// `attach` to a program that loaded a second C library in a namespace of
/// its own (`dlmopen`), which maps lower, and so first: the agent is loaded
/// through the C library of the program's own namespace, and sees the
/// program's allocations.
#[cfg(untrusted_program)]
#[test]
fn the_agent_is_loaded_through_the_c_library_of_the_programs_own_namespace() {
    if !common::is_root() {
        eprintln!("skipped: needs root to load the agent into a running program (run the test binary with sudo)");
        return;
    }
    if !mv_trace::agent::built_in() {
        eprintln!("skipped: mviewer was built without the preload agent");
        return;
    }
    let Some((mut child, mut stdin, lines)) = spawn_waiting("dlmopen", None) else {
        eprintln!("skipped: the C library could not be loaded in a namespace of its own");
        return;
    };
    let pid = child.0.id();
    let loads = mapped::read(pid)
        .unwrap()
        .iter()
        .filter(|m| m.is_file() && m.offset == 0 && mapped::is_libc(m.file_name()))
        .count();
    assert_eq!(loads, 2, "two C libraries mapped");
    let agent = Agent::inject(pid, &AgentConfig::default()).expect("loading the agent into the program");
    let (tx, rx) = mv_core::pipeline();
    let reader = agent.start(pid, tx, mv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    assert_eq!(markers_seen(&mut stdin, &lines, Some(&rx)), 10, "the program's blocks through the agent");
    // The pipeline first: a reader waiting for room in it would never stop.
    drop(rx);
    drop(reader);
    drop(stdin);
    assert!(child.0.wait().unwrap().success(), "the program failed");
}

/// A program without frame pointers whose functions allocate 12347 bytes
/// and up, through leaf, middle and outer, once told to.
const CHAIN: &str = r#"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
__attribute__((noinline)) void *leaf(int n) { void *p = malloc(12345 + n); __asm__ volatile("" : : "r"(p) : "memory"); return p; }
__attribute__((noinline)) void *middle(int n) { void *p = leaf(n * 2); __asm__ volatile("" ::: "memory"); return p; }
__attribute__((noinline)) void *outer(int n) { void *p = middle(n + 1); __asm__ volatile("" ::: "memory"); return p; }
int main(void) {
    puts("waiting");
    fflush(stdout);
    char c;
    if (read(0, &c, 1) != 1) return 1;
    void *keep[16] = {0};
    for (int i = 0; i < 100; i++) { free(keep[i & 15]); keep[i & 15] = outer(i & 7); usleep(1000); }
    puts("done");
    fflush(stdout);
    while (read(0, &c, 1) > 0) {}
    return 0;
}
"#;

/// A program run from a directory whose name is not UTF-8, so that its
/// path in its maps is not either: its allocations have whole stacks, and
/// their frames are named (their sites). As root, through eBPF, whose
/// stacks are unwound with the call frame information of the program's
/// file; otherwise through the preload agent.
#[test]
fn a_program_whose_path_is_not_utf8_has_its_stacks_and_sites() {
    let root = common::is_root();
    if !root && !mv_trace::agent::built_in() {
        eprintln!("skipped: needs root for eBPF, or an mviewer built with the preload agent");
        return;
    }
    let dir = scratch("utf8");
    let bin = dir.join(OsStr::from_bytes(b"\xff\xfe-not-utf8"));
    std::fs::create_dir_all(&bin).unwrap();
    let exe = bin.join("chain");
    if !build(CHAIN, &dir.join("chain"), &["-O2", "-fomit-frame-pointer"]) {
        eprintln!("skipped: gcc could not build the program");
        return;
    }
    std::fs::rename(dir.join("chain"), &exe).unwrap();
    let (tx, rx) = mv_core::pipeline();
    let mut cmd = Command::new(&exe);
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped());
    // Either collector, and the program, live until the end of the test.
    let (child, collector): (Child, Box<dyn std::any::Any>) = if root {
        let child = cmd.spawn().expect("starting the program");
        let tracer = mv_trace::Tracer::start(child.id(), mv_trace::TraceConfig::default(), tx, None).expect("eBPF");
        (child, Box::new(tracer))
    } else {
        let agent = Agent::create(&AgentConfig::default()).expect("creating the agent");
        for (k, v) in agent.env() {
            cmd.env(k, v);
        }
        let held = mv_proc::launch::spawn_held(cmd, agent.fds()).expect("forking the program");
        agent.set_target(held.pid());
        let reader = agent.start(held.pid(), tx, mv_proc::clock::monotonic_ns, None).expect("starting the reader");
        (held.release().expect("starting the program"), Box::new(reader))
    };
    let mut child = Reap(child);
    let mut stdin = child.0.stdin.take().expect("piped");
    let lines = lines_of(&mut child.0);
    assert_eq!(lines.recv_timeout(Duration::from_secs(30)).as_deref(), Ok("waiting"));
    stdin.write_all(b"g").unwrap();
    let mut frames: HashMap<_, Vec<u64>> = HashMap::new();
    let mut names: HashMap<_, Vec<Arc<str>>> = HashMap::new();
    let mut stacks = Vec::new();
    let whole = |names: &HashMap<_, Vec<Arc<str>>>, stacks: &Vec<_>| {
        stacks.len() >= 50 && stacks.iter().all(|s| names.contains_key(s))
    };
    let deadline = Instant::now() + Duration::from_secs(15);
    while !whole(&names, &stacks) && Instant::now() < deadline {
        if let Ok(Message::Events(events)) = rx.recv_timeout(Duration::from_millis(20)) {
            for e in events {
                match e.body {
                    Body::Stack { id, frames: f } => drop(frames.insert(id, f)),
                    Body::StackNames { id, names: n } => drop(names.insert(id, n)),
                    Body::Alloc { size: 12345..=12400, stack, .. } => stacks.push(stack),
                    _ => {}
                }
            }
        }
    }
    assert!(stacks.len() >= 50, "allocations through leaf seen: {}", stacks.len());
    for s in &stacks {
        let f = frames.get(s).map(Vec::as_slice).unwrap_or_default();
        let n = names.get(s).map(Vec::as_slice).unwrap_or_default();
        let sites = n.len() >= 3 && n[0].contains("leaf") && n[1].contains("middle") && n[2].contains("outer");
        assert!(f.len() >= 3 && sites, "a stack not whole, or not named: {f:x?} {n:?}");
    }
    eprintln!("{} allocations, their stacks whole and named", stacks.len());
    drop(stdin);
    let _ = child.0.wait();
    // The pipeline first: a collector waiting for room in it would never
    // stop.
    drop(rx);
    drop(collector);
    std::fs::remove_dir_all(&dir).ok();
}
