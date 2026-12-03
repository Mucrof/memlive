//! Attached to a running multi-threaded C++ program as root, through the
//! preload agent loaded into it instead of uprobes, the per-site and per-thread
//! live heap mviewer builds matches the program's own accounting at its quiet
//! points, on the C library's malloc and on the malloc libraries; detached, the
//! program goes on and ends as it would have. A program executed after the
//! agent was loaded is traced from its first instruction, and a library the C
//! library opens itself later allocates through the agent too.
//!
//! Needs root (ptrace of a process that is not a child, pidfd_getfd) and
//! g++ (the programs are built by this crate's build script; two small C
//! programs by the tests). Without them the tests say so and pass; run the
//! test binary under sudo.

mod common;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use common::{Pipeline, snapshot};
use mv_core::{Body, Message, Model};
use mv_trace::agent::{Agent, AgentConfig};

const SITES: [&str; 5] = ["make_node", "make_buffer", "make_vector", "make_string", "grow_block"];

fn site_of(model: &Model, stack: u32) -> Option<&'static str> {
    let site = model.heap().stack(stack)?.site()?;
    SITES.iter().copied().find(|s| site.strip_prefix(s).is_some_and(|rest| rest.starts_with(['(', '['])))
}

type Live = (i64, i64);

fn measured(model: &Model) -> (BTreeMap<&'static str, Live>, BTreeMap<u32, Live>) {
    let mut sites = BTreeMap::new();
    let mut threads = BTreeMap::new();
    for (_, al) in model.heap().allocations() {
        let Some(site) = site_of(model, al.stack) else { continue };
        let s = sites.entry(site).or_insert((0, 0));
        s.0 += al.size as i64;
        s.1 += 1;
        let t = threads.entry(al.tid).or_insert((0, 0));
        t.0 += al.size as i64;
        t.1 += 1;
    }
    (sites, threads)
}

struct Reap(std::process::Child);

impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Whether the tests can run here, else why not.
fn able() -> bool {
    if !common::is_root() {
        eprintln!("skipped: needs root to load the agent into a running program (run the test binary with sudo)");
        return false;
    }
    if !mv_trace::agent::built_in() {
        eprintln!("skipped: mviewer was built without the preload agent");
        return false;
    }
    true
}

/// A program with piped input and output, its output read line by line.
fn spawn(mut cmd: Command) -> (Reap, std::process::ChildStdin, Receiver<String>) {
    let mut child = Reap(cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().expect("starting the program"));
    let stdin = child.0.stdin.take().unwrap();
    let (line_tx, lines) = mpsc::channel::<String>();
    let stdout = child.0.stdout.take().unwrap();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let _ = line_tx.send(line);
        }
    });
    (child, stdin, lines)
}

fn next_line(lines: &Receiver<String>) -> String {
    lines.recv_timeout(Duration::from_secs(60)).expect("the program stopped talking")
}

/// Runs the testbed's three phases, `pid` traced into `p` from `rx`, and
/// checks at each quiet point the live heap per site and per thread
/// against the program's accounting. The last phase is left waiting.
fn phases(
    name: &str,
    pid: u32,
    p: &mut Pipeline,
    rx: &Receiver<Message>,
    lines: &Receiver<String>,
    stdin: &mut std::process::ChildStdin,
) {
    let mut last_snapshot = Instant::now();
    for phase in 1..=3 {
        let mut truth_sites = BTreeMap::new();
        let mut truth_threads = BTreeMap::new();
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            assert!(Instant::now() < deadline, "{name}: phase {phase} never went quiet");
            p.pump(rx, Duration::from_millis(5));
            // The mappings, from /proc as without eBPF.
            if last_snapshot.elapsed() >= Duration::from_millis(100) {
                last_snapshot = Instant::now();
                p.feed(vec![snapshot(pid)], false);
            }
            let Ok(line) = lines.try_recv() else { continue };
            let f: Vec<&str> = line.split_whitespace().collect();
            match f.as_slice() {
                ["site", site, bytes, count] => {
                    let site = SITES.iter().copied().find(|s| s == site).unwrap();
                    truth_sites.insert(site, (bytes.parse::<i64>().unwrap(), count.parse::<i64>().unwrap()));
                }
                ["thread", tid, bytes, count] => {
                    truth_threads.insert(tid.parse::<u32>().unwrap(), (bytes.parse().unwrap(), count.parse().unwrap()));
                }
                ["quiet", n] => {
                    assert_eq!(n.parse::<i32>().unwrap(), phase);
                    break;
                }
                _ => {}
            }
        }
        p.feed(vec![snapshot(pid)], false);
        p.settle(rx, Duration::from_millis(1000));
        let (sites, threads) = measured(&p.model);
        eprintln!(
            "{name}, phase {phase}: {} live blocks traced, {} events, {} lost, {} frees of unknown blocks",
            p.model.heap().len(),
            p.events,
            p.model.lost_events(),
            p.model.heap().frees_of_unknown
        );
        assert_eq!(p.model.lost_events(), 0, "{name}: calls were dropped");
        assert_eq!(sites, truth_sites, "{name}: per-site live heap (bytes, blocks), phase {phase}");
        assert_eq!(threads, truth_threads, "{name}: per-thread live heap of the five sites, phase {phase}");
        if phase < 3 {
            writeln!(stdin).unwrap();
        }
    }
}

/// The program's descriptors of the agent's memory files.
fn agent_files(pid: u32) -> usize {
    let Ok(dir) = std::fs::read_dir(format!("/proc/{pid}/fd")) else { return 0 };
    dir.flatten()
        .filter_map(|e| std::fs::read_link(e.path()).ok())
        .filter(|t| {
            let t = t.to_string_lossy();
            t.contains("mviewer-agent-rings") || t.contains("libmv_agent.so")
        })
        .count()
}

/// Loads the agent into the testbed built on `name`'s malloc after its
/// early blocks, and checks every phase; then detaches it while the
/// program waits, and checks that it closed its files and that the
/// program ends normally.
fn check(name: &str, program: &str) {
    let (mut child, mut stdin, lines) = spawn(Command::new(program));
    let early: usize = next_line(&lines).strip_prefix("early ").expect("early line").parse().unwrap();
    let pid = child.0.id();
    // A malloc linked into the executable (tcmalloc's here) is refused:
    // uprobes trace such a program (`allocators.rs`).
    if mv_trace::agent::defines_malloc(pid) {
        let refused = Agent::inject(pid, &AgentConfig::default()).err().map(|e| format!("{e:#}"));
        assert_eq!(refused.as_deref(), Some(mv_trace::agent::OWN_MALLOC), "{name}");
        eprintln!("{name}: refused, {}", mv_trace::agent::OWN_MALLOC);
        return;
    }
    let started = Instant::now();
    let agent = Agent::inject(pid, &AgentConfig::default()).expect("loading the agent into the program");
    eprintln!("{name}: the agent was loaded in {:?}", started.elapsed());
    assert_eq!(agent_files(pid), 2, "{name}: the program keeps the agent's two memory files while attached");
    let (tx, rx) = mv_core::pipeline();
    let reader = agent.start(pid, tx, mv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    let mut p = Pipeline::new();
    p.feed(vec![snapshot(pid)], false);
    writeln!(stdin, "go").unwrap();
    phases(name, pid, &mut p, &rx, &lines, &mut stdin);
    let heap = p.model.heap();
    // Not traced from the start: frees of the early blocks are no errors.
    assert!(!heap.checks_frees(), "{name}: an agent loaded late cannot check frees");
    assert!(heap.frees_of_unknown >= early as u64, "{name}: {} frees of unknown blocks", heap.frees_of_unknown);
    assert!(p.model.tracer_cost().is_some(), "{name}: the agent reported its cost");

    // Detached while it waits, the program closes the agent's files, goes
    // on with its own malloc, frees its blocks and ends normally.
    drop(reader);
    assert_eq!(agent_files(pid), 0, "{name}: the agent's files are open after detaching");
    writeln!(stdin).unwrap();
    drop(stdin);
    let status = child.0.wait().expect("waiting for the program");
    assert!(status.success(), "{name}: the program ended with {status} after the agent was detached");
}

#[cfg(all(heap_workers, any(target_arch = "x86_64", target_arch = "aarch64")))]
#[test]
fn the_agent_loaded_into_a_running_program_matches_its_accounting() {
    if able() {
        check("glibc", env!("MV_HEAP_WORKERS"));
    }
}

/// On jemalloc, mimalloc and tcmalloc, whose operators new and delete do
/// not call malloc: the agent takes theirs over too, through its
/// trampolines.
#[cfg(all(heap_workers, any(target_arch = "x86_64", target_arch = "aarch64")))]
#[test]
#[allow(clippy::vec_init_then_push, reason = "each push depends on a malloc library being installed")]
fn the_agent_loaded_into_programs_on_malloc_libraries_matches_them() {
    if !able() {
        return;
    }
    let mut all: Vec<(&str, &str)> = Vec::new();
    #[cfg(heap_workers_jemalloc)]
    all.push(("jemalloc", env!("MV_HEAP_WORKERS_JEMALLOC")));
    #[cfg(heap_workers_mimalloc)]
    all.push(("mimalloc", env!("MV_HEAP_WORKERS_MIMALLOC")));
    #[cfg(heap_workers_tcmalloc)]
    all.push(("tcmalloc", env!("MV_HEAP_WORKERS_TCMALLOC")));
    if all.is_empty() {
        eprintln!("skipped: no other allocator's development files were found (libjemalloc-dev, ...)");
    }
    for (name, program) in all {
        check(name, program);
    }
}

/// Builds the C program `source` into a temporary directory; None without
/// gcc.
fn build(name: &str, source: &str) -> Option<std::path::PathBuf> {
    let dir = std::env::temp_dir().join(format!("mv-inject-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).ok()?;
    let (src, exe) = (dir.join(format!("{name}.c")), dir.join(name));
    std::fs::write(&src, source).ok()?;
    Command::new("gcc").args(["-O2", "-o"]).arg(&exe).arg(&src).status().ok()?.success().then_some(exe)
}

/// Waits for a line, then executes the program its arguments name.
const EXEC_AFTER: &str = r#"
#include <stdio.h>
#include <unistd.h>
int main(int argc, char **argv) {
    char line[16];
    printf("waiting\n");
    fflush(stdout);
    if (argc < 2 || !fgets(line, sizeof line, stdin)) return 1;
    execv(argv[1], &argv[1]);
    perror("execv");
    return 1;
}
"#;

/// The agent loaded into a program that then executes the testbed: through
/// the agent's exec wrappers, the testbed starts with the agent preloaded,
/// is traced from its first instruction into the same rings, and matches
/// its accounting with every free checked.
#[cfg(all(heap_workers, any(target_arch = "x86_64", target_arch = "aarch64")))]
#[test]
fn a_program_executed_after_loading_is_traced_from_its_start() {
    if !able() {
        return;
    }
    let Some(exe) = build("exec_after", EXEC_AFTER) else {
        eprintln!("skipped: gcc could not build the program");
        return;
    };
    let mut cmd = Command::new(&exe);
    cmd.arg(env!("MV_HEAP_WORKERS"));
    let (mut child, mut stdin, lines) = spawn(cmd);
    assert_eq!(next_line(&lines), "waiting");
    let pid = child.0.id();
    let agent = Agent::inject(pid, &AgentConfig::default()).expect("loading the agent into the program");
    let (tx, rx) = mv_core::pipeline();
    let reader = agent.start(pid, tx, mv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    let mut p = Pipeline::new();
    p.feed(vec![snapshot(pid)], false);
    writeln!(stdin).unwrap();
    // Now the testbed, from its first instruction.
    let early: usize = next_line(&lines).strip_prefix("early ").expect("early line").parse().unwrap();
    writeln!(stdin, "go").unwrap();
    phases("after exec", pid, &mut p, &rx, &lines, &mut stdin);
    let heap = p.model.heap();
    assert!(heap.checks_frees(), "the program executed is traced from its start: every free is checked");
    assert_eq!(heap.frees_of_unknown, 0, "the {early} early blocks were seen allocated");
    assert_eq!(heap.error_count(), 0, "wrong frees in a right program: {:?}", heap.errors());
    drop(reader);
    writeln!(stdin).unwrap();
    drop(stdin);
    let status = child.0.wait().expect("waiting for the program");
    assert!(status.success(), "the program ended with {status}");
}

/// Waits for a line, then opens a conversion whose module the C library
/// loads itself (gconv, through its own dlopen), and waits again.
const ICONV_AFTER: &str = r#"
#include <iconv.h>
#include <stdio.h>
int main(void) {
    char line[16];
    printf("waiting\n");
    fflush(stdout);
    if (!fgets(line, sizeof line, stdin)) return 1;
    iconv_t cd = iconv_open("UTF-16", "UTF-8");
    printf("opened %d\n", cd != (iconv_t)-1);
    fflush(stdout);
    if (!fgets(line, sizeof line, stdin)) return 1;
    return 0;
}
"#;

/// A library the C library opens itself after the agent was loaded (here
/// iconv's UTF-16 module, whose initialization allocates) binds its malloc
/// to the agent, through the C library's symbol table: an allocation is
/// seen whose call comes from inside it.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn a_library_the_c_library_opens_later_allocates_through_the_agent() {
    if !able() {
        return;
    }
    let Some(exe) = build("iconv_after", ICONV_AFTER) else {
        eprintln!("skipped: gcc could not build the program");
        return;
    };
    let (mut child, mut stdin, lines) = spawn(Command::new(&exe));
    assert_eq!(next_line(&lines), "waiting");
    let pid = child.0.id();
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    assert!(!maps.contains("UTF-16.so"), "the module is loaded already");
    let agent = Agent::inject(pid, &AgentConfig::default()).expect("loading the agent into the program");
    let (tx, rx) = mv_core::pipeline();
    let reader = agent.start(pid, tx, mv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    writeln!(stdin).unwrap();
    assert_eq!(next_line(&lines), "opened 1", "the conversion could not be opened");
    // Where the module is, now that the C library has loaded it.
    let module: Vec<(u64, u64)> = std::fs::read_to_string(format!("/proc/{pid}/maps"))
        .unwrap()
        .lines()
        .filter(|l| l.contains("UTF-16.so"))
        .filter_map(|l| {
            let (s, e) = l.split_whitespace().next()?.split_once('-')?;
            Some((u64::from_str_radix(s, 16).ok()?, u64::from_str_radix(e, 16).ok()?))
        })
        .collect();
    if module.is_empty() {
        eprintln!("skipped: the C library has no UTF-16 module of its own here");
        return;
    }
    let (mut stacks, mut allocs) = (std::collections::HashMap::new(), Vec::new());
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(Message::Events(events)) = rx.recv_timeout(Duration::from_millis(50)) {
            for e in events {
                match e.body {
                    Body::Stack { id, frames } => drop(stacks.insert(id, frames)),
                    Body::Alloc { stack, .. } => allocs.push(stack),
                    _ => {}
                }
            }
        }
    }
    let inside = |a: u64| module.iter().any(|&(s, e)| (s..e).contains(&a));
    let from_module = allocs.iter().filter_map(|s| stacks.get(s)).filter(|f| f.iter().any(|&a| inside(a))).count();
    assert!(from_module > 0, "no allocation made from the module, of {} seen", allocs.len());
    drop(reader);
    writeln!(stdin).unwrap();
    drop(stdin);
    let status = child.0.wait().expect("waiting for the program");
    assert!(status.success(), "the program ended with {status}");
}

/// Waits for a line, then executes sleep with an environment of its own,
/// which drops the agent's variables.
const EXEC_BARE: &str = r#"
#include <stdio.h>
#include <unistd.h>
int main(void) {
    char line[16];
    char *env[] = {NULL};
    printf("waiting\n");
    fflush(stdout);
    if (!fgets(line, sizeof line, stdin)) return 1;
    execle("/bin/sleep", "sleep", "5", (char *)NULL, env);
    perror("execle");
    return 1;
}
"#;

/// A program executed without the agent (here through execle, with an
/// empty environment) has its allocations untraced: mviewer says so.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn a_program_executed_without_the_agent_is_said_to_be_untraced() {
    if !able() {
        return;
    }
    let Some(exe) = build("exec_bare", EXEC_BARE) else {
        eprintln!("skipped: gcc could not build the program");
        return;
    };
    let (_child, mut stdin, lines) = spawn(Command::new(&exe));
    assert_eq!(next_line(&lines), "waiting");
    let pid = _child.0.id();
    let agent = Agent::inject(pid, &AgentConfig::default()).expect("loading the agent into the program");
    let (tx, rx) = mv_core::pipeline();
    let reader = agent.start(pid, tx, mv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    writeln!(stdin).unwrap();
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut said = None;
    while said.is_none() && Instant::now() < deadline {
        if let Ok(Message::Events(events)) = rx.recv_timeout(Duration::from_millis(50)) {
            said = events.into_iter().find_map(|e| match e.body {
                Body::Warning { text, .. } => Some(text.to_string()),
                _ => None,
            });
        }
    }
    let said = said.expect("nothing said about the program executed without the agent");
    assert!(said.contains("without the agent"), "{said}");
    drop(reader);
}
