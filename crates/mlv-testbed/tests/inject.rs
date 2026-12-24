//! Attached to a running multi-threaded C++ program as root, through the
//! preload agent loaded into it instead of uprobes, the per-site and per-thread
//! live heap memlive builds matches the program's own accounting at its quiet
//! points, on the C library's malloc and on the malloc libraries; detached, the
//! program goes on and ends as it would have. A program executed after the
//! agent was loaded is traced from its first instruction, and a library the C
//! library opens itself later allocates through the agent too.
//!
//! Needs root (ptrace of a process that is not a child, pidfd_getfd) and
//! g++ (the programs are built by this crate's build script; two small C
//! programs by the tests). Without them the tests say they skip and pass;
//! run the test binary under sudo.

mod common;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use common::{Pipeline, snapshot};
use mlv_core::ledger::STORED_POINTERS;
use mlv_core::{Body, Message, Model};
use mlv_testkit::{Need, built, built_part, skip, skip_part};
use mlv_trace::agent::{Agent, AgentConfig};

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
        skip(Need::Root, "loading the agent into a running program needs root (run the test binary with sudo)");
        return false;
    }
    if !mlv_trace::agent::built_in() {
        skip(Need::Agent, "memlive was built without the preload agent");
        return false;
    }
    true
}

/// A program with piped input and output, its output read line by line.
/// Both standard output and standard error go to the channel, so a marker
/// the injector prints to standard error (the stand-in's pause, asked for
/// with `MLV_INJECT_PAUSE`) is seen.
fn spawn(mut cmd: Command) -> (Reap, std::process::ChildStdin, Receiver<String>) {
    let mut child = Reap(
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().expect("starting the program"),
    );
    let stdin = child.0.stdin.take().unwrap();
    let (line_tx, lines) = mpsc::channel::<String>();
    for stream in [
        Box::new(child.0.stdout.take().unwrap()) as Box<dyn std::io::Read + Send>,
        Box::new(child.0.stderr.take().unwrap()),
    ] {
        let tx = line_tx.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(stream).lines().map_while(Result::ok) {
                let _ = tx.send(line);
            }
        });
    }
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
        p.settle_agent(rx, Duration::from_millis(300));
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

/// The program's descriptors of the agent's files, by their numbers.
fn agent_files(pid: u32) -> Vec<i32> {
    let Ok(dir) = std::fs::read_dir(format!("/proc/{pid}/fd")) else { return Vec::new() };
    dir.flatten()
        .filter(|e| {
            let leads_to = std::fs::read_link(e.path()).unwrap_or_default();
            let leads_to = leads_to.to_string_lossy();
            leads_to.contains("memlive-agent-rings") || leads_to.contains("libmlv_agent.so")
        })
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .collect()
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
    if mlv_trace::agent::defines_malloc(pid) {
        let refused = Agent::inject(pid, &AgentConfig::default()).err().map(|e| format!("{e:#}"));
        assert_eq!(refused.as_deref(), Some(mlv_trace::agent::OWN_MALLOC), "{name}");
        eprintln!("{name}: refused, {}", mlv_trace::agent::OWN_MALLOC);
        return;
    }
    let started = Instant::now();
    let agent = Agent::inject(pid, &AgentConfig::default()).expect("loading the agent into the program");
    eprintln!("{name}: the agent was loaded in {:?}", started.elapsed());
    // The programs that it executes find the rings through it. The number is one
    // that the program itself does not get to.
    let kept = agent_files(pid);
    assert!(matches!(kept[..], [fd] if fd > 1000), "{name}: descriptors of the agent's files: {kept:?}");
    let (tx, rx) = mlv_core::pipeline();
    let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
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
    assert_eq!(agent_files(pid), [0; 0], "{name}: the agent's files are open after detaching");
    writeln!(stdin).unwrap();
    drop(stdin);
    let status = child.0.wait().expect("waiting for the program");
    assert!(status.success(), "{name}: the program ended with {status} after the agent was detached");
}

#[test]
fn the_agent_loaded_into_a_running_program_matches_its_accounting() {
    let Some(heap_workers) = built!("MLV_HEAP_WORKERS") else { return };
    if able() {
        check("glibc", heap_workers);
    }
}

/// On jemalloc, mimalloc and tcmalloc, whose operators new and delete do
/// not call malloc: the agent takes theirs over too, through its
/// trampolines.
#[test]
fn the_agent_loaded_into_programs_on_malloc_libraries_matches_them() {
    if !able() {
        return;
    }
    // Each one the build could not make is a part of the test that says it
    // skips.
    let all = [
        ("jemalloc", built_part!("MLV_HEAP_WORKERS_JEMALLOC")),
        ("mimalloc", built_part!("MLV_HEAP_WORKERS_MIMALLOC")),
        ("tcmalloc", built_part!("MLV_HEAP_WORKERS_TCMALLOC")),
    ];
    for (name, program) in all {
        if let Some(program) = program {
            check(name, program);
        }
    }
}

/// The directory of this test process's programs: `/tmp/mlv-inject-PID`,
/// removed as the process ends. Each program once had a directory of its
/// own there that nothing removed, and runs as root had left 342 that only
/// root could.
fn programs() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("mlv-inject-{}", std::process::id()))
}

/// The directory to build program `name` into (see [`programs`]).
fn build_dir(name: &str) -> std::path::PathBuf {
    static ONCE: std::sync::Once = std::sync::Once::new();
    extern "C" fn remove() {
        let _ = std::fs::remove_dir_all(programs());
    }
    // SAFETY: registers a function that takes no argument, once.
    ONCE.call_once(|| unsafe {
        libc::atexit(remove);
    });
    programs().join(name)
}

/// Builds the C program `source` into a temporary directory; None without
/// gcc.
fn build(name: &str, source: &str) -> Option<std::path::PathBuf> {
    let dir = build_dir(name);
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
#[test]
fn a_program_executed_after_loading_is_traced_from_its_start() {
    let Some(heap_workers) = built!("MLV_HEAP_WORKERS") else { return };
    if !able() {
        return;
    }
    let Some(exe) = build("exec_after", EXEC_AFTER) else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    let mut cmd = Command::new(&exe);
    cmd.arg(heap_workers);
    let (mut child, mut stdin, lines) = spawn(cmd);
    assert_eq!(next_line(&lines), "waiting");
    let pid = child.0.id();
    let agent = Agent::inject(pid, &AgentConfig::default()).expect("loading the agent into the program");
    let (tx, rx) = mlv_core::pipeline();
    let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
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
#[test]
fn a_library_the_c_library_opens_later_allocates_through_the_agent() {
    if !able() {
        return;
    }
    let Some(exe) = build("iconv_after", ICONV_AFTER) else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    let (mut child, mut stdin, lines) = spawn(Command::new(&exe));
    assert_eq!(next_line(&lines), "waiting");
    let pid = child.0.id();
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    assert!(!maps.contains("UTF-16.so"), "the module is loaded already");
    let agent = Agent::inject(pid, &AgentConfig::default()).expect("loading the agent into the program");
    let (tx, rx) = mlv_core::pipeline();
    let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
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
        return skip(Need::Platform, "the C library has no UTF-16 module of its own here");
    }
    let (mut stacks, mut allocs) = (std::collections::HashMap::new(), Vec::new());
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(Message::Events(events)) = rx.recv_timeout(Duration::from_millis(50)) {
            for e in events {
                match e.body {
                    Body::Stack { id, frames, .. } => drop(stacks.insert(id, frames)),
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
/// empty environment) has its allocations untraced: memlive says so.
#[test]
fn a_program_executed_without_the_agent_is_said_to_be_untraced() {
    if !able() {
        return;
    }
    let Some(exe) = build("exec_bare", EXEC_BARE) else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    let (_child, mut stdin, lines) = spawn(Command::new(&exe));
    assert_eq!(next_line(&lines), "waiting");
    let pid = _child.0.id();
    let agent = Agent::inject(pid, &AgentConfig::default()).expect("loading the agent into the program");
    let (tx, rx) = mlv_core::pipeline();
    let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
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
    assert!(said.contains("did not load the agent"), "{said}");
    drop(reader);
}

// ----- a memlive killed ------------------------------------------

/// Allocates and frees a block in two threads, for ever; every quarter of a
/// second, prints how long a malloc and free pair took in a thread.
const CHURN: &str = r#"
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#define THREADS 2
static struct { _Atomic unsigned long n; char pad[56]; } pairs[THREADS];
static void *churn(void *arg) {
    long i = (long)arg;
    for (;;) {
        void *p = malloc(64);
        __asm__ volatile("" : : "r"(p) : "memory");
        free(p);
        atomic_fetch_add_explicit(&pairs[i].n, 1, memory_order_relaxed);
    }
    return 0;
}
static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}
int main(void) {
    pthread_t t[THREADS];
    for (long i = 0; i < THREADS; i++) pthread_create(&t[i], 0, churn, (void *)i);
    unsigned long last = 0;
    double then = now();
    for (;;) {
        struct timespec quarter = {0, 250000000};
        nanosleep(&quarter, 0);
        unsigned long n = 0;
        for (int i = 0; i < THREADS; i++) n += atomic_load_explicit(&pairs[i].n, memory_order_relaxed);
        double t = now();
        printf("ns %.1f\n", (t - then) * 1e9 * THREADS / (double)(n - last + 1));
        fflush(stdout);
        last = n;
        then = t;
    }
}
"#;

/// Set in the environment of the stand-in for memlive (see
/// [`stand_in_for_memlive`]): what it does.
const STAND_IN: &str = "MLV_INJECT_STAND_IN";

/// Stands in for memlive in [`a_killed_memlive_leaves_the_program_unharmed`],
/// in a process of its own, which that test kills. With "inject PID" in
/// [`STAND_IN`] it loads the agent into the program, with "run PATH" it
/// starts the program with the agent preloaded, which its output shares;
/// then it reads the rings, the events going nowhere. With "+detach" after
/// the mode, it detaches after a second, as memlive does when it quits. It
/// says "ready PID" once it reads, and "detached" after detaching, then
/// waits to be killed. With "+stay" after "inject", a load that fails is
/// said ("failed ERROR"), and the stand-in then waits to be killed, as
/// memlive goes on after a load that failed. `MLV_INJECT_DEADLINE_MS` sets
/// how long an injected call may run before it is left to finish by itself
/// (ten seconds otherwise). With "+scan" it would copy the program's memory at
/// its exit, as memlive does. Does nothing otherwise.
#[test]
fn stand_in_for_memlive() {
    let Ok(what) = std::env::var(STAND_IN) else { return };
    let (mode, arg) = what.split_once(' ').expect("MODE ARGUMENT");
    let (mode, detach) = match mode.strip_suffix("+detach") {
        Some(mode) => (mode, true),
        None => (mode, false),
    };
    let (mode, stay) = match mode.strip_suffix("+stay") {
        Some(mode) => (mode, true),
        None => (mode, false),
    };
    let (mode, exit_scan) = match mode.strip_suffix("+scan") {
        Some(mode) => (mode, true),
        None => (mode, false),
    };
    let (tx, rx) = mlv_core::pipeline();
    let clock = mlv_proc::clock::monotonic_ns;
    let (reader, pid) = if mode == "inject" {
        let pid = arg.parse().expect("a pid");
        // A test asks for the first call to hang once parked, to kill this
        // stand-in, or the program, at that moment.
        if std::env::var_os("MLV_INJECT_PAUSE").is_some() {
            mlv_proc::inject::pause_after_first_call();
        }
        // A test has a call left to finish by itself sooner than after ten
        // seconds.
        if let Some(ms) = std::env::var("MLV_INJECT_DEADLINE_MS").ok().and_then(|v| v.parse().ok()) {
            mlv_proc::inject::call_deadline(Duration::from_millis(ms));
        }
        let loaded = Agent::inject(pid, &AgentConfig { exit_scan, ..AgentConfig::default() });
        if stay && let Err(e) = &loaded {
            println!("failed {e:#}");
            loop {
                std::thread::sleep(Duration::from_secs(1));
            }
        }
        let agent = loaded.expect("loading the agent");
        (agent.start(pid, tx, clock, None).expect("starting the agent reader"), pid)
    } else {
        let agent = Agent::create(&AgentConfig::default()).expect("making the agent");
        let mut cmd = Command::new(arg);
        for (k, v) in agent.env() {
            cmd.env(k, v);
        }
        let held = mlv_proc::launch::spawn_held(cmd, agent.fds()).expect("forking the program");
        let pid = held.pid();
        agent.set_target(pid);
        let reader = agent.start(pid, tx, clock, None).expect("starting the agent reader");
        // Not waited for: it outlives this process.
        drop(held.release().expect("starting the program"));
        (reader, pid)
    };
    std::thread::spawn(move || for _ in rx {});
    println!("ready {pid}");
    if detach {
        std::thread::sleep(Duration::from_secs(1));
        drop(reader);
        println!("detached");
    } else {
        std::mem::forget(reader);
    }
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Kills process `pid` when dropped: a program the stand-in started, which
/// outlives it.
struct KillPid(u32);

impl Drop for KillPid {
    fn drop(&mut self) {
        // SAFETY: a plain system call.
        unsafe { libc::kill(self.0 as i32, libc::SIGKILL) };
    }
}

/// The stand-in for memlive doing `what` (see [`stand_in_for_memlive`]),
/// its output (and that of a program it starts) read line by line.
fn stand_in(what: &str) -> (Reap, Receiver<String>) {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["--exact", "stand_in_for_memlive", "--nocapture", "--test-threads=1"]).env(STAND_IN, what);
    let (child, _stdin, lines) = spawn(cmd);
    (child, lines)
}

/// The number after `word` in `line`, if any: libtest writes its own words
/// before the first line a test prints.
fn after<T: std::str::FromStr>(line: &str, word: &str) -> Option<T> {
    let mut words = line.split_whitespace();
    words.by_ref().find(|w| *w == word)?;
    words.next()?.parse().ok()
}

/// Waits for the line with `word` and returns the number after it (0 when
/// there is none), passing over the program's lines.
fn wait_for(lines: &Receiver<String>, word: &str) -> u64 {
    loop {
        let line = next_line(lines);
        if line.split_whitespace().any(|w| w == word) {
            return after(&line, word).unwrap_or(0);
        }
    }
}

/// The median of the program's next `n` reports of the time a malloc and
/// free pair takes, in ns, after those that arrived so far.
fn pair_ns(lines: &Receiver<String>, n: usize) -> f64 {
    while lines.try_recv().is_ok() {}
    let mut times = Vec::new();
    while times.len() < n {
        if let Some(t) = after::<f64>(&next_line(lines), "ns") {
            times.push(t);
        }
    }
    times.sort_by(f64::total_cmp);
    times[n / 2]
}

/// What the agent's rings hold in process `pid`: the resident size of their
/// mappings there, in kB (smaps), the bytes their memory files hold (the
/// files' blocks, through `map_files`, as root), and how many files they are.
fn rings_held(pid: u32) -> (u64, u64, u64) {
    use std::os::unix::fs::MetadataExt;
    let smaps = std::fs::read_to_string(format!("/proc/{pid}/smaps")).expect("reading smaps");
    let (mut rss, mut files) = (0, std::collections::HashMap::new());
    let mut lines = smaps.lines();
    while let Some(l) = lines.next() {
        if !l.contains("memlive-agent-rings") {
            continue;
        }
        let range = l.split_whitespace().next().unwrap();
        let kb = lines.by_ref().find_map(|l| l.strip_prefix("Rss:")).unwrap();
        rss += kb.trim().trim_end_matches("kB").trim().parse::<u64>().unwrap();
        let m = std::fs::metadata(format!("/proc/{pid}/map_files/{range}")).expect("the mapped file");
        files.insert(m.ino(), m.blocks() * 512);
    }
    (rss, files.values().sum(), files.len() as u64)
}

/// Whether process `pid` runs (neither gone nor a zombie). The stat file is
/// read as bytes: the program's name in it need not be UTF-8.
fn runs(pid: u32) -> bool {
    std::fs::read(format!("/proc/{pid}/stat")).is_ok_and(|s| {
        s.iter()
            .rposition(|&b| b == b')')
            .is_some_and(|i| !matches!(s[i + 1..].trim_ascii_start().first(), Some(b'Z' | b'X')))
    })
}

/// After memlive is killed (`kill -9`), the agent left in the program stops
/// by itself once memlive's heartbeat has stood still for a few seconds:
/// within 15 s the program runs as fast as after a clean detach, the rings
/// hold no resident pages, and the program still runs. The agent loaded
/// into a running program first, then the agent preloaded into a program
/// memlive started.
#[test]
fn a_killed_memlive_leaves_the_program_unharmed() {
    if !able() {
        return;
    }
    let Some(exe) = build("churn", CHURN) else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    let page = 4096;
    // Loaded into the program: first detached cleanly, then killed.
    let (child, _stdin, lines) = spawn(Command::new(&exe));
    let pid = child.0.id();
    let untraced = pair_ns(&lines, 8);
    let (helper, said) = stand_in(&format!("inject+detach {pid}"));
    wait_for(&said, "detached");
    std::thread::sleep(Duration::from_millis(500));
    let clean = pair_ns(&lines, 8);
    let after_clean = rings_held(pid);
    drop(helper);
    let (mut helper, said) = stand_in(&format!("inject {pid}"));
    wait_for(&said, "ready");
    let recording = pair_ns(&lines, 4);
    let killed = kill_and_wait(&mut helper, pid, page);
    let inert = pair_ns(&lines, 8);
    eprintln!(
        "loaded: {untraced:.1} ns a pair untraced, {recording:.1} recording, {clean:.1} after a clean detach \
         (rings {after_clean:?}), {inert:.1} after memlive was killed, inert {killed:.1} s after"
    );
    assert_eq!(after_clean.0, 0, "rings resident in the program after a clean detach");
    assert!(runs(pid), "the program ended");
    assert!(inert <= (clean * 1.5).max(clean + 10.0), "{inert:.1} ns a pair against {clean:.1} after a clean detach");

    // Preloaded into a program memlive started.
    let (clean_helper, said) = stand_in(&format!("run+detach {}", exe.display()));
    let first = KillPid(wait_for(&said, "ready") as u32);
    wait_for(&said, "detached");
    std::thread::sleep(Duration::from_millis(500));
    let clean = pair_ns(&said, 8);
    drop((first, clean_helper));
    let (mut helper, said) = stand_in(&format!("run {}", exe.display()));
    let pid = wait_for(&said, "ready") as u32;
    let _program = KillPid(pid);
    let recording = pair_ns(&said, 4);
    let killed = kill_and_wait(&mut helper, pid, page);
    let inert = pair_ns(&said, 8);
    eprintln!(
        "preloaded: {recording:.1} ns a pair recording, {clean:.1} after a clean detach, {inert:.1} after memlive \
         was killed, inert {killed:.1} s after"
    );
    assert!(runs(pid), "the program ended");
    assert!(inert <= (clean * 1.5).max(clean + 10.0), "{inert:.1} ns a pair against {clean:.1} after a clean detach");
}

/// Kills the stand-in (`kill -9`), then waits until the rings in process
/// `pid` hold no resident page (and their files only the header's page,
/// each), for at most 15 s; returns how long that took, in seconds.
fn kill_and_wait(helper: &mut Reap, pid: u32, page: u64) -> f64 {
    helper.0.kill().unwrap();
    helper.0.wait().unwrap();
    let killed = Instant::now();
    loop {
        let (rss, bytes, files) = rings_held(pid);
        if rss == 0 && bytes <= files * page {
            return killed.elapsed().as_secs_f64();
        }
        assert!(
            killed.elapsed() < Duration::from_secs(15),
            "15 s after memlive was killed, the rings hold {rss} kB in the program and {bytes} bytes in all"
        );
        assert!(runs(pid), "the program ended");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The bytes of addresses that process `pid` has mapped.
fn addresses_of(pid: u32) -> u64 {
    let statm = std::fs::read_to_string(format!("/proc/{pid}/statm")).expect("reading statm");
    statm.split(' ').next().unwrap().parse::<u64>().unwrap() * 4096
}

/// memlive attaches to a program that lives long many times. The program gives up
/// addresses for the rings once: they stay mapped when memlive leaves, since a
/// thread can still be about to write there.
#[test]
fn a_program_gives_up_addresses_for_one_session() {
    if !able() {
        return;
    }
    let Some(exe) = build("churn", CHURN) else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    let (child, _stdin, lines) = spawn(Command::new(&exe));
    let pid = child.0.id();
    let _ = pair_ns(&lines, 1);
    let mut sizes = vec![addresses_of(pid)];
    for session in 0..8 {
        let agent = Agent::inject(pid, &AgentConfig::default()).expect("loading the agent");
        let (tx, rx) = mlv_core::pipeline();
        let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
        let events = std::thread::spawn(move || rx.into_iter().map(|m| allocs_in(&m)).sum::<usize>());
        let _ = pair_ns(&lines, 1);
        drop(reader);
        let recorded = events.join().unwrap();
        assert!(recorded > 1000, "{recorded} allocations recorded in session {session}");
        assert!(runs(pid), "the program ended");
        sizes.push(addresses_of(pid));
    }
    let mib: Vec<u64> = sizes.iter().map(|s| s >> 20).collect();
    eprintln!("MiB of addresses before the first session and after each: {mib:?}");
    assert!(sizes[1] < sizes[0] + (32 << 20), "{mib:?}");
    assert!(sizes[8] < sizes[1] + (1 << 20), "{mib:?}");
}

/// The allocations in a message.
fn allocs_in(m: &Message) -> usize {
    match m {
        Message::Events(events) => events.iter().filter(|e| matches!(e.body, Body::Alloc { .. })).count(),
        _ => 0,
    }
}

/// Allocates a block at each line of its input, and rests in between.
const AT_REST: &str = r#"
#include <stdio.h>
#include <stdlib.h>
int main(void) {
    char line[16];
    puts("ready");
    fflush(stdout);
    while (fgets(line, sizeof line, stdin)) {
        void *volatile p = malloc(100);
        free(p);
        puts("allocated");
        fflush(stdout);
    }
    return 0;
}
"#;

/// The agent finds out at the program's next call that memlive was killed. A
/// program at rest makes none, and another memlive attaches to it all the same: at
/// once if the first would have copied the program's memory at its exit, whose
/// end the kernel tells then, and else when its heartbeat has stood still for
/// five seconds.
#[test]
fn memlive_attaches_to_a_program_after_one_that_was_killed() {
    if !able() {
        return;
    }
    let Some(exe) = build("at-rest", AT_REST) else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    for (mode, wait) in [("inject+scan", 0), ("inject", 6)] {
        let (child, mut stdin, lines) = spawn(Command::new(&exe));
        let pid = child.0.id();
        assert_eq!(next_line(&lines), "ready");
        let (helper, said) = stand_in(&format!("{mode} {pid}"));
        wait_for(&said, "ready");
        stdin.write_all(b"\n").unwrap();
        assert_eq!(next_line(&lines), "allocated");
        drop(helper);
        let load = || Agent::inject(pid, &AgentConfig::default());
        if wait != 0 {
            let why = load().err().map(|e| format!("{e:#}")).expect("the other memlive may still be there");
            assert!(why.contains("another memlive traces the program"), "{why}");
            std::thread::sleep(Duration::from_secs(wait));
        }
        let agent = load().unwrap_or_else(|e| panic!("{mode}: loading the agent: {e:#}"));
        let (tx, rx) = mlv_core::pipeline();
        let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
        stdin.write_all(b"\n").unwrap();
        assert_eq!(next_line(&lines), "allocated");
        std::thread::sleep(Duration::from_millis(200));
        let events = std::thread::spawn(move || rx.into_iter().map(|m| allocs_in(&m)).sum::<usize>());
        drop(reader);
        assert!(events.join().unwrap() > 0, "{mode}: the second memlive records nothing");
        assert!(runs(pid), "the program ended");
    }
}

/// Builds the C program `source` with `flags` besides `-O2` (full RELRO,
/// say): the executable's path, or `None` if gcc could not build it.
fn build_with(name: &str, source: &str, flags: &[&str]) -> Option<std::path::PathBuf> {
    let dir = build_dir(name);
    std::fs::create_dir_all(&dir).ok()?;
    let (src, exe) = (dir.join(format!("{name}.c")), dir.join(name));
    std::fs::write(&src, source).ok()?;
    Command::new("gcc").args(["-O2", "-o"]).arg(&exe).arg(&src).args(flags).status().ok()?.success().then_some(exe)
}

/// Installs a seccomp filter that kills the process if it ever calls
/// `memfd_create` (as systemd's `SystemCallFilter=` kills by default),
/// then loops allocating. Says "ready" once the filter is on. Its argument,
/// if any, is the name it gives itself first.
const SECCOMP_KILL_MEMFD: &str = r#"
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <stddef.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#if defined(__x86_64__)
#define ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define ARCH AUDIT_ARCH_AARCH64
#else
#define ARCH 0
#endif
int main(int argc, char **argv) {
    if (argc > 1) prctl(PR_SET_NAME, argv[1], 0, 0, 0);
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ARCH, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_memfd_create, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = { .len = sizeof f / sizeof f[0], .filter = f };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) { perror("no_new_privs"); return 1; }
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) != 0) { perror("seccomp"); return 1; }
    printf("ready\n");
    fflush(stdout);
    for (;;) { void *p = malloc(64); if (p) free(p); usleep(1000); }
}
"#;

/// A program under a seccomp filter that kills on `memfd_create` is left
/// alone: the agent refuses it (the injected `memfd_create` would be the
/// program's death) rather than inject, and the program runs on. Asked
/// for by name (`--alloc-via agent`), the agent is refused all the same:
/// asking by name must not force it past the refusal.
#[test]
fn a_seccomp_filtered_program_is_left_alone() {
    if !able() {
        return;
    }
    let Some(exe) = build("seccomp", SECCOMP_KILL_MEMFD) else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    let (child, _stdin, lines) = spawn(Command::new(&exe));
    let pid = child.0.id();
    wait_for(&lines, "ready");
    // The default path refuses, naming seccomp, and does not touch the
    // program (no injected call, so the kill-on-memfd never fires).
    let refused = Agent::inject(pid, &AgentConfig::default()).err().map(|e| format!("{e:#}"));
    assert!(
        refused.as_deref().is_some_and(|e| e.contains("seccomp")),
        "the agent did not refuse a seccomp-filtered program: {refused:?}"
    );
    std::thread::sleep(Duration::from_millis(200));
    assert!(runs(pid), "the program was killed rather than left alone");
}

/// A second thread installs, for itself only (no `TSYNC`), a seccomp filter
/// that kills the process if it calls `memfd_create`, as a sandboxed worker
/// does, says "ready", then loops allocating and sleeping. Main loops
/// allocating without a system call, so that the worker is the only thread
/// at a safe point.
const SECCOMP_ONE_THREAD: &str = r#"
#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <stddef.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#if defined(__x86_64__)
#define ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define ARCH AUDIT_ARCH_AARCH64
#else
#define ARCH 0
#endif
static void *volatile kept;
static void *worker(void *arg) {
    (void)arg;
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ARCH, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_memfd_create, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = { .len = sizeof f / sizeof f[0], .filter = f };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) { perror("no_new_privs"); exit(1); }
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) != 0) { perror("seccomp"); exit(1); }
    printf("ready\n");
    fflush(stdout);
    for (;;) { kept = malloc(64); free(kept); usleep(1000); }
    return 0;
}
int main(void) {
    pthread_t t;
    pthread_create(&t, 0, worker, 0);
    for (;;) { kept = malloc(64); free(kept); }
}
"#;

/// A program one thread of which runs under a seccomp filter of its own (a
/// sandboxed worker's, the other threads unfiltered) is left alone as one
/// filtered whole is. Reading the main thread's status alone would miss the
/// filter, and the filtered thread, chosen for the calls, would kill the
/// program at the injected `memfd_create`.
#[test]
fn a_program_with_one_seccomp_filtered_thread_is_left_alone() {
    if !able() {
        return;
    }
    let Some(exe) = build_with("seccomp_one_thread", SECCOMP_ONE_THREAD, &["-pthread"]) else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    let (child, _stdin, lines) = spawn(Command::new(&exe));
    let pid = child.0.id();
    wait_for(&lines, "ready");
    let refused = Agent::inject(pid, &AgentConfig::default()).err().map(|e| format!("{e:#}"));
    std::thread::sleep(Duration::from_millis(200));
    assert!(runs(pid), "the program was killed rather than left alone");
    assert!(
        refused.as_deref().is_some_and(|e| e.contains("seccomp")),
        "the agent did not refuse a program with a seccomp-filtered thread: {refused:?}"
    );
}

/// A program under a seccomp filter is left alone whatever its name: one that
/// is not UTF-8 (a file named in Latin-1, a thread the program renamed) made
/// the status file the check reads fail to read as text, which the check took
/// for no filter at all, and the program was killed by the injected
/// `memfd_create`.
#[test]
fn a_seccomp_filtered_program_named_in_latin1_is_left_alone() {
    use std::os::unix::ffi::OsStrExt;
    if !able() {
        return;
    }
    let Some(exe) = build("seccomp_named", SECCOMP_KILL_MEMFD) else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    let mut cmd = Command::new(&exe);
    cmd.arg(std::ffi::OsStr::from_bytes(b"\xff\xfe-sandboxed"));
    let (child, _stdin, lines) = spawn(cmd);
    let pid = child.0.id();
    wait_for(&lines, "ready");
    let status = std::fs::read(format!("/proc/{pid}/status")).unwrap();
    assert!(status.windows(2).any(|w| w == b"\xff\xfe"), "the program's name is not the one it was given");
    let refused = Agent::inject(pid, &AgentConfig::default()).err().map(|e| format!("{e:#}"));
    std::thread::sleep(Duration::from_millis(200));
    assert!(runs(pid), "the program was killed rather than left alone");
    assert!(
        refused.as_deref().is_some_and(|e| e.contains("seccomp")),
        "the agent did not refuse a seccomp-filtered program: {refused:?}"
    );
}

/// Seals (`mseal`) every read-only mapping of its own executable, the one
/// holding the global offset table under full RELRO among them, so that
/// `mprotect` can no longer make it writable; then loops allocating, through
/// a volatile, since `-O2` drops a `malloc` whose block is only freed, and
/// with it the program's own `malloc` and `free` slots. Says "ready" once
/// sealed.
const SEAL_RELRO: &str = r#"
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/syscall.h>
#ifndef SYS_mseal
#define SYS_mseal 462
#endif
static void *volatile kept;
int main(void) {
    char self[4096];
    ssize_t n = readlink("/proc/self/exe", self, sizeof self - 1);
    if (n <= 0) return 1;
    self[n] = 0;
    FILE *m = fopen("/proc/self/maps", "r");
    if (!m) return 1;
    char line[4096];
    int sealed = 0;
    while (fgets(line, sizeof line, m)) {
        unsigned long lo, hi;
        char perms[8], path[4096];
        path[0] = 0;
        if (sscanf(line, "%lx-%lx %7s %*x %*x:%*x %*u %4095[^\n]", &lo, &hi, perms, path) < 4) continue;
        char *p = path;
        while (*p == ' ') p++;
        if (strcmp(perms, "r--p") == 0 && strcmp(p, self) == 0) {
            if (syscall(SYS_mseal, lo, hi - lo, 0) == 0) sealed++;
        }
    }
    fclose(m);
    printf("ready %d\n", sealed);
    fflush(stdout);
    for (;;) { kept = malloc(64); free(kept); usleep(1000); }
}
"#;

/// A program whose RELRO (its read-only global offset table) is sealed
/// against `mprotect` is not crashed by an injection: the agent, finding it
/// cannot make those slots writable, leaves them alone and counts them,
/// rather than write through a read-only page and fault. It loads through
/// the C library's own slots, and the reader reports the sealed ones as
/// lost, with a warning; the program runs on.
#[test]
fn a_program_with_sealed_relro_survives_an_injection() {
    if !able() {
        return;
    }
    // Frame pointers kept, so that the safe-point walk can follow the main
    // thread's stack: it refuses a chain it cannot follow, which `-O2`
    // alone makes of this `main`, and the agent would never load.
    let Some(exe) = build_with("seal", SEAL_RELRO, &["-fno-omit-frame-pointer", "-Wl,-z,relro,-z,now"]) else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    let (child, _stdin, lines) = spawn(Command::new(&exe));
    let pid = child.0.id();
    let sealed = wait_for(&lines, "ready");
    if sealed == 0 {
        return skip(Need::Kernel, "the program could not seal its RELRO (mseal may be unsupported)");
    }
    // The C library's own slots are writable: the agent loads through them,
    // without faulting on the program's sealed ones, which are reported as
    // lost, and a warning names them.
    let agent = Agent::inject(pid, &AgentConfig::default()).expect("loading the agent past the sealed slots");
    let (tx, rx) = mlv_core::pipeline();
    let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    let (mut lost, mut warned) = (0u64, None);
    let deadline = Instant::now() + Duration::from_secs(10);
    while (lost == 0 || warned.is_none()) && Instant::now() < deadline {
        if let Ok(Message::Events(batch)) = rx.recv_timeout(Duration::from_millis(50)) {
            for e in &batch {
                match &e.body {
                    Body::Lost { loss: mlv_core::Loss::AgentSealed, count } => lost += count,
                    Body::Warning { text, .. } if text.contains("cannot be changed") => warned = Some(text.to_string()),
                    _ => {}
                }
            }
        }
    }
    eprintln!("sealed RELRO: {sealed} mappings sealed, {lost} reported lost; {warned:?}");
    assert!(lost > 0, "the sealed slots were not reported as lost");
    assert!(warned.is_some(), "no warning named the sealed slots");
    // No longer read: the reader's last sends fail at once.
    drop(rx);
    drop(reader);
    std::thread::sleep(Duration::from_millis(500));
    assert!(runs(pid), "the program was crashed by the injection into sealed memory");
}

/// memlive killed (`kill -9`) while an injected call is in flight leaves the
/// program as it was: the hijacked thread, parked in the stub rather than
/// fault at address 0, finds the stub's pipe hung up and goes back to its
/// own code with its own state, the stub's page gone, rather than stay
/// parked for ever. A stand-in injects with `MLV_INJECT_PAUSE` set, so
/// it hangs with a call parked; this test kills it at that moment.
#[test]
fn memlive_killed_mid_injection_leaves_the_program() {
    if !able() {
        return;
    }
    let Some(exe) = build("churn", CHURN) else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    let (child, _stdin, lines) = spawn(Command::new(&exe));
    let pid = child.0.id();
    // The program is up and allocating before the injection.
    let _ = pair_ns(&lines, 2);
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["--exact", "stand_in_for_memlive", "--nocapture", "--test-threads=1"])
        .env(STAND_IN, format!("inject {pid}"))
        .env("MLV_INJECT_PAUSE", "1");
    let (mut helper, _stdin, said) = spawn(cmd);
    // Wait until a call is parked (the injector prints it), then kill
    // memlive at that instant.
    wait_for(&said, "parked");
    helper.0.kill().unwrap();
    helper.0.wait().unwrap();
    // The program lives on and keeps allocating, and its main thread, the
    // one the calls were made by (the only one blocked in a system call),
    // prints again: its reports are new ones, those before drained.
    std::thread::sleep(Duration::from_secs(1));
    assert!(runs(pid), "the program died when memlive was killed mid-injection");
    assert!(pair_ns(&lines, 2) > 0.0, "the program stopped allocating");
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap_or_default();
    assert!(!maps.lines().any(|l| l.contains(" rwxp ")), "the stub's page is left in the program:\n{maps}");
}

/// Its main thread computes for ever and never makes a system call, so
/// that the injector passes it over; a second thread waits in `pause`, and
/// the calls are made by it. Says "ready" from the second thread.
const BUSY_MAIN: &str = r#"
#include <pthread.h>
#include <stdio.h>
#include <unistd.h>
static void *waiter(void *arg) {
    (void)arg;
    printf("ready\n");
    fflush(stdout);
    for (;;) pause();
    return 0;
}
int main(void) {
    pthread_t t;
    pthread_create(&t, 0, waiter, 0);
    for (volatile unsigned long n = 0;; n++) {
    }
}
"#;

/// A program killed (`kill -9`) while an injected call is parked in one of its
/// threads is reaped by its parent at once, while memlive goes on, and the
/// parent sees it killed by SIGKILL, as without memlive. Not collected, the
/// thread, dead under the trace, would stay a zombie that only memlive sees,
/// and the parent's wait would go on until memlive ended. A stand-in injects
/// with `MLV_INJECT_PAUSE` set, so that the first call parks, and stays after
/// its load fails, as memlive does. The calls are made by the main thread of
/// `CHURN`, which can be collected only once the program's other threads are
/// gone, and by the second thread of `BUSY_MAIN`, which holds back the main
/// thread until it is collected.
#[test]
fn a_program_killed_mid_injection_is_reaped_by_its_parent() {
    use std::os::unix::process::ExitStatusExt;
    if !able() {
        return;
    }
    let (Some(churn), Some(busy)) = (build("churn", CHURN), build_with("busy_main", BUSY_MAIN, &["-pthread"])) else {
        return skip(Need::Gcc, "gcc could not build the programs");
    };
    let mut not_reaped = Vec::new();
    for (exe, by_main) in [(churn, true), (busy, false)] {
        let by = if by_main { "its main thread" } else { "another of its threads" };
        let (mut child, _stdin, lines) = spawn(Command::new(&exe));
        let pid = child.0.id();
        // Up before the injection.
        wait_for(&lines, if by_main { "ns" } else { "ready" });
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", "stand_in_for_memlive", "--nocapture", "--test-threads=1"])
            .env(STAND_IN, format!("inject+stay {pid}"))
            .env("MLV_INJECT_PAUSE", "1");
        let (mut helper, _helper_stdin, said) = spawn(cmd);
        // The injector names the thread the call is parked in.
        let parked = loop {
            let line = next_line(&said);
            assert!(!line.split_whitespace().any(|w| w == "failed"), "the load failed before its first call: {line}");
            if line.contains("parked") {
                break line;
            }
        };
        let tid = after::<u32>(&parked, "thread").expect("the thread the call is parked in");
        assert_eq!(tid == pid, by_main, "the call is parked in thread {tid} of process {pid}");
        // SAFETY: a plain system call.
        unsafe { libc::kill(pid as i32, libc::SIGKILL) };
        let killed = Instant::now();
        let reaped = loop {
            if let Some(status) = child.0.try_wait().expect("waiting for the program") {
                break Some((status, killed.elapsed()));
            }
            if killed.elapsed() >= Duration::from_secs(5) {
                break None;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        // The stand-in lives on: its end would let the program go.
        assert!(helper.0.try_wait().unwrap().is_none(), "the stand-in for memlive ended");
        match reaped {
            Some((status, took)) => {
                eprintln!("the call parked in {by}: the program was reaped {took:?} after the kill");
                assert_eq!(status.signal(), Some(libc::SIGKILL), "the call parked in {by}: the parent saw {status}");
            }
            None => not_reaped.push(format!("the call parked in {by}: the program was not reaped within 5 s")),
        }
    }
    assert!(not_reaped.is_empty(), "killed, the program was not reaped by its parent: {}", not_reaped.join("; "));
}

/// A library that brings its own allocator: a malloc and a free of its own
/// (a bump allocator in an arena of its own, whose blocks carry a mark its
/// free checks and the C library's free rejects), which the library's own
/// calls reach through its slots when it is opened with `RTLD_DEEPBIND`, as
/// a plugin with an allocator of its own is; `take` and `give` call them.
const OWN_ALLOCATOR: &str = r#"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#define MARK 0xdeeb1d0000000001ULL
static char *arena;
static size_t used;
void *malloc(size_t n) {
    if (!arena)
        arena = mmap(0, 1UL << 30, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    n = (n + 15) & ~(size_t)15;
    uint64_t *h = (uint64_t *)(arena + used);
    used += n + 16;
    h[0] = n;
    h[1] = MARK;
    return h + 2;
}
void free(void *p) {
    if (!p) return;
    uint64_t *h = (uint64_t *)p - 2;
    if (h[1] != MARK) __builtin_trap();
    h[1] = 0;
}
void *calloc(size_t a, size_t b) {
    void *p = malloc(a * b);
    memset(p, 0, a * b);
    return p;
}
void *realloc(void *q, size_t n) {
    void *p = malloc(n);
    if (q) {
        size_t o = ((uint64_t *)q - 2)[0];
        memcpy(p, q, o < n ? o : n);
        free(q);
    }
    return p;
}
void *take(size_t n) { return malloc(n); }
void give(void *p) { free(p); }
"#;

/// Opens the library named by its argument with `RTLD_DEEPBIND` (its own
/// definitions first, for its own calls), takes 1000 blocks from it and
/// says "ready"; then, at each line it reads, gives them back and takes
/// 1000 new ones, through the library, and says "done".
const DEEPBIND_USER: &str = r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
int main(int argc, char **argv) {
    if (argc < 2) return 1;
    void *h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL | RTLD_DEEPBIND);
    if (!h) { printf("error %s\n", dlerror()); return 1; }
    void *(*take)(size_t) = (void *(*)(size_t))dlsym(h, "take");
    void (*give)(void *) = (void (*)(void *))dlsym(h, "give");
    static void *kept[1000];
    for (int i = 0; i < 1000; i++) kept[i] = take(32 + i);
    printf("ready\n");
    fflush(stdout);
    char line[16];
    while (fgets(line, sizeof line, stdin)) {
        for (int i = 0; i < 1000; i++) {
            give(kept[i]);
            kept[i] = take(32 + i);
        }
        printf("done\n");
        fflush(stdout);
    }
    return 0;
}
"#;

/// Has the program behind `stdin` and `lines` (process `pid`) do a round
/// of its work, and asserts that it says "done" and lives.
fn round(stdin: &mut std::process::ChildStdin, lines: &Receiver<String>, pid: u32, when: &str) {
    writeln!(stdin).unwrap();
    let said = lines.recv_timeout(Duration::from_secs(10));
    assert!(runs(pid), "{when}: the program died");
    assert_eq!(said.as_deref(), Ok("done"), "{when}");
}

/// A library with an allocator of its own, opened with `RTLD_DEEPBIND` so that
/// its own calls reach it, keeps it while the agent is loaded and after. An
/// agent that pointed every slot named malloc or free at itself, whatever it
/// held, would pass the calls on to the C library's functions, whose free would
/// take the library's blocks and abort the program; detaching would write the C
/// library's functions into those slots for good. memlive warns of the slots
/// left to it, whose calls are not traced.
#[test]
fn a_library_with_its_own_allocator_keeps_it_under_the_agent() {
    if !able() {
        return;
    }
    let (Some(exe), Some(lib)) =
        (build("deepbind_user", DEEPBIND_USER), build_library("own_allocator", OWN_ALLOCATOR, &[]))
    else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    let mut cmd = Command::new(&exe);
    cmd.arg(&lib);
    let (child, mut stdin, lines) = spawn(cmd);
    let pid = child.0.id();
    assert_eq!(next_line(&lines), "ready");
    let agent = Agent::inject(pid, &AgentConfig::default()).expect("loading the agent");
    let (tx, rx) = mlv_core::pipeline();
    let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    round(&mut stdin, &lines, pid, "with the agent loaded");
    let mut warned = None;
    let deadline = Instant::now() + Duration::from_secs(5);
    while warned.is_none() && Instant::now() < deadline {
        if let Ok(Message::Events(batch)) = rx.recv_timeout(Duration::from_millis(50)) {
            warned = batch.iter().find_map(|e| match &e.body {
                Body::Warning { text, .. } if text.contains("call another allocator") => Some(text.to_string()),
                _ => None,
            });
        }
    }
    eprintln!("own allocator: {warned:?}");
    assert!(warned.is_some(), "no warning named the slots bound to the library's own allocator");
    // No longer read: the reader's last sends fail at once.
    drop(rx);
    drop(reader);
    round(&mut stdin, &lines, pid, "after the agent detached");
}

/// Calls malloc and free through variables, as many libraries do: two that a
/// program can use and set itself, as libxml2 has them, a table of the library's
/// own (libuv), one that the dynamic loader makes read-only, and one whose page
/// the library makes read-only itself.
const CALLS_THROUGH_DATA: &str = r#"
#include <stdlib.h>
#include <sys/mman.h>
#define PAGE (1 << 16)
typedef struct { void *(*alloc)(size_t); void (*release)(void *); } calls;
void *(*shown_alloc)(size_t) = malloc;
void (*shown_release)(void *) = free;
static calls own = {malloc, free};
static const calls fixed = {malloc, free};
static union { calls in; char page[PAGE]; } closed __attribute__((aligned(PAGE))) = {{malloc, free}};
static const calls *volatile all[] = {&own, &fixed, &closed.in};
int close_page(void) { return mprotect(&closed, PAGE, PROT_READ); }
void *take(int how, size_t n) { return all[how]->alloc(n); }
void give(int how, void *p) { all[how]->release(p); }
"#;

/// Linked with `CALLS_THROUGH_DATA`. Says "ready", then allocates and frees
/// through it at each line it reads, each way 50 blocks of a size of their own.
/// Says "done" if a variable of the library still equals `malloc` for it, else
/// "differs".
const DATA_CALLER: &str = r#"
#include <stdio.h>
#include <stdlib.h>
extern void *(*shown_alloc)(size_t);
extern void (*shown_release)(void *);
int close_page(void);
void *take(int how, size_t n);
void give(int how, void *p);
int main(void) {
    char line[16];
    if (close_page() != 0) return 1;
    printf("ready\n");
    fflush(stdout);
    while (fgets(line, sizeof line, stdin)) {
        for (int i = 0; i < 50; i++) {
            free(shown_alloc(1001));
            shown_release(malloc(1002));
            for (int how = 0; how < 2; how++) {
                free(take(how, 2001 + 1000 * how));
                give(how, malloc(2002 + 1000 * how));
            }
            give(2, take(2, 4001));
        }
        printf(shown_alloc == malloc ? "done\n" : "differs\n");
        fflush(stdout);
    }
    return 0;
}
"#;

/// Calls through variables that held malloc and free when the agent was loaded
/// are traced, and the variables hold the program's own functions again once it
/// has left. A page that the program made read-only is not written, which would
/// end the program: memlive says how many calls it misses there.
#[test]
fn calls_through_pointers_in_data_are_traced() {
    if !able() {
        return;
    }
    let Some(lib) = build_library("calls_through_data", CALLS_THROUGH_DATA, &[]) else {
        return skip(Need::Gcc, "gcc could not build the library");
    };
    let dir = lib.parent().expect("the library's directory").display().to_string();
    let flags = [&format!("-L{dir}")[..], "-lcalls_through_data", &format!("-Wl,-rpath,{dir}")];
    let Some(exe) = build_with("data_caller", DATA_CALLER, &flags) else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    let (child, mut stdin, lines) = spawn(Command::new(&exe));
    let pid = child.0.id();
    assert_eq!(next_line(&lines), "ready");
    let agent = Agent::inject(pid, &AgentConfig::default()).expect("loading the agent");
    let (tx, rx) = mlv_core::pipeline();
    let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    let mut p = Pipeline::new();
    p.feed(vec![snapshot(pid)], false);
    round(&mut stdin, &lines, pid, "with the agent loaded");
    // The blocks allocated, by size, and what memlive warned of.
    let (mut taken, mut warned) = (BTreeMap::new(), Vec::new());
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        let Ok(Message::Events(batch)) = rx.recv_timeout(Duration::from_millis(50)) else { continue };
        for e in &batch {
            match &e.body {
                Body::Alloc { size, .. } if *size > 1000 => *taken.entry(*size).or_insert(0) += 1,
                Body::Warning { text, .. } => warned.push(text.to_string()),
                _ => {}
            }
        }
        p.feed(batch, false);
    }
    p.feed(Vec::new(), true);
    let each = [1001, 1002, 2001, 2002, 3001, 3002].map(|size| (size, 50));
    assert_eq!(taken, BTreeMap::from(each), "allocations seen, by size");
    let live: Vec<u64> = p.model.heap().allocations().map(|(_, a)| a.size).filter(|&s| s > 1000).collect();
    assert!(live.is_empty(), "blocks whose free was not seen, by size: {live:?}");
    assert!(warned.iter().any(|w| w.starts_with("2 of the program's pointers")), "{warned:#?}");
    assert!(!warned.iter().any(|w| w.contains(STORED_POINTERS)), "it stored none itself: {warned:#?}");
    drop(rx);
    drop(reader);
    round(&mut stdin, &lines, pid, "after the agent left");
}

/// Stores malloc and free in 20 objects, as a parser does that is given an
/// allocator, and says "ready". Then it allocates and frees through them at each
/// line it reads, and says "done".
const STORED_CALLER: &str = r#"
#include <stdio.h>
#include <stdlib.h>
typedef struct { void *(*alloc)(size_t); void (*release)(void *); } calls;
int main(void) {
    char line[16];
    calls *objects[20];
    for (int i = 0; i < 20; i++) {
        objects[i] = malloc(sizeof(calls));
        *objects[i] = (calls){malloc, free};
    }
    printf("ready\n");
    fflush(stdout);
    while (fgets(line, sizeof line, stdin)) {
        for (int i = 0; i < 20; i++) objects[i]->release(objects[i]->alloc(1000));
        printf("done\n");
        fflush(stdout);
    }
    return 0;
}
"#;

/// The agent does not change pointers that the program stored itself, and does
/// not see the calls made through them. memlive counts them once, and warns.
#[test]
fn pointers_that_the_program_stored_are_counted() {
    if !able() {
        return;
    }
    let Some(exe) = build("stored_caller", STORED_CALLER) else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    let (child, mut stdin, lines) = spawn(Command::new(&exe));
    let pid = child.0.id();
    assert_eq!(next_line(&lines), "ready");
    let agent = Agent::inject(pid, &AgentConfig::default()).expect("loading the agent");
    let (tx, rx) = mlv_core::pipeline();
    let _reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    let (mut warned, deadline) = (Vec::new(), Instant::now() + Duration::from_secs(20));
    while warned.is_empty() && Instant::now() < deadline {
        let Ok(Message::Events(batch)) = rx.recv_timeout(Duration::from_millis(50)) else { continue };
        warned.extend(batch.iter().filter_map(|e| match &e.body {
            Body::Warning { text, .. } if text.contains(STORED_POINTERS) => Some(text.to_string()),
            _ => None,
        }));
    }
    assert!(warned.iter().any(|w| w.starts_with("the program had stored 40 pointers ")), "{warned:#?}");
    round(&mut stdin, &lines, pid, "with the agent loaded");
}

/// Enters a new time namespace whose monotonic clock lags the machine's by as
/// many seconds as its argument says, or by half its uptime (at most 500 s), then
/// forks: the child, in it, says "child PID" and runs as `CHURN` does, until its
/// parent, which waits for it, dies. Says "unshared no" if the namespace could not
/// be made.
const TIME_NAMESPACE: &str = r#"
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifndef CLONE_NEWTIME
#define CLONE_NEWTIME 0x80
#endif
#define THREADS 2
static struct { _Atomic unsigned long n; char pad[56]; } pairs[THREADS];
static void *churn(void *arg) {
    long i = (long)arg;
    for (;;) {
        void *p = malloc(64);
        __asm__ volatile("" : : "r"(p) : "memory");
        free(p);
        atomic_fetch_add_explicit(&pairs[i].n, 1, memory_order_relaxed);
    }
    return 0;
}
static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}
static int no(void) {
    printf("unshared no\n");
    fflush(stdout);
    return 0;
}
int main(int argc, char **argv) {
    long lag = (long)(now() / 2);
    if (lag > 500) lag = 500;
    if (lag < 10) return no();
    if (argc > 1) lag = atol(argv[1]);
    if (unshare(CLONE_NEWTIME) != 0) return no();
    char offsets[64];
    snprintf(offsets, sizeof offsets, "monotonic %ld 0", -lag);
    int fd = open("/proc/self/timens_offsets", O_WRONLY);
    if (fd < 0 || write(fd, offsets, strlen(offsets)) < 0) return no();
    close(fd);
    pid_t child = fork();
    if (child != 0) {
        waitpid(child, 0, 0);
        return 0;
    }
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    printf("child %d lag %ld\n", (int)getpid(), lag);
    fflush(stdout);
    pthread_t t[THREADS];
    for (long i = 0; i < THREADS; i++) pthread_create(&t[i], 0, churn, (void *)i);
    unsigned long last = 0;
    double then = now();
    for (;;) {
        struct timespec quarter = {0, 250000000};
        nanosleep(&quarter, 0);
        unsigned long n = 0;
        for (int i = 0; i < THREADS; i++) n += atomic_load_explicit(&pairs[i].n, memory_order_relaxed);
        double t = now();
        printf("ns %.1f\n", (t - then) * 1e9 * THREADS / (double)(n - last + 1));
        fflush(stdout);
        last = n;
        then = t;
    }
}
"#;

/// A program in another time namespace, as in a container that was restored,
/// stamps its calls with a clock that is not memlive's. memlive puts the times on
/// its own clock. Otherwise, the calls of a program whose clock is ahead would be
/// held back until memlive's clock is as far, and its heap would look empty.
#[test]
fn the_calls_of_a_program_with_another_clock_have_times_of_memlives() {
    if !able() {
        return;
    }
    let Some(exe) = build_with("another_clock", TIME_NAMESPACE, &["-pthread"]) else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    for lag in ["-1000", "10"] {
        let mut cmd = Command::new(&exe);
        cmd.arg(lag);
        let (_parent, _stdin, lines) = spawn(cmd);
        let line = next_line(&lines);
        let Some(pid) = after::<u32>(&line, "child") else {
            return skip(Need::Kernel, format!("no time namespace could be made here ({line})"));
        };
        let _child = KillPid(pid);
        let start = mlv_proc::clock::monotonic_ns();
        let agent = Agent::inject(pid, &AgentConfig::default()).expect("loading the agent");
        let (tx, rx) = mlv_core::pipeline();
        let _reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
        // Of calls over a while, the times are spread over that while.
        let (mut first, mut last, until) = (u64::MAX, 0, Instant::now() + Duration::from_secs(1));
        while Instant::now() < until {
            let Ok(Message::Events(batch)) = rx.recv_timeout(Duration::from_millis(50)) else { continue };
            let now = mlv_proc::clock::monotonic_ns();
            for e in batch.iter().filter(|e| matches!(e.body, Body::Alloc { .. })) {
                assert!((start..=now).contains(&e.ts_ns), "{lag} s behind: not between {start} and {now}: {e:?}");
                (first, last) = (first.min(e.ts_ns), last.max(e.ts_ns));
            }
        }
        assert!(last.saturating_sub(first) > 500_000_000, "{lag} s behind: calls from {first} to {last}");
    }
}

/// An agent left behind in a program whose monotonic clock lags memlive's (in
/// a time namespace, as a container restored on another machine is) stops by
/// itself as in any other program. A wait for room in a full ring that compared
/// memlive's last heartbeat, a time on memlive's clock, with the program's
/// clock would take it for a recent one as long as the program's clock had not
/// reached it: the program's allocating threads would wait, 50 µs at a time,
/// for as long as the clocks were apart, and the check that stops the agent,
/// made after the wait, would never come.
#[test]
fn an_agent_left_behind_in_a_time_namespace_stops_by_itself() {
    if !able() {
        return;
    }
    let Some(exe) = build_with("time_namespace", TIME_NAMESPACE, &["-pthread"]) else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    let (parent, _stdin, lines) = spawn(Command::new(&exe));
    let line = next_line(&lines);
    let Some(pid) = after::<u32>(&line, "child") else {
        return skip(Need::Kernel, format!("no time namespace could be made here ({line})"));
    };
    let lag: u64 = after(&line, "lag").unwrap_or(0);
    let _child = KillPid(pid);
    let (mut helper, said) = stand_in(&format!("inject {pid}"));
    wait_for(&said, "ready");
    let recording = pair_ns(&lines, 4);
    let stopped = kill_and_wait(&mut helper, pid, 4096);
    let inert = pair_ns(&lines, 4);
    eprintln!(
        "clock {lag} s behind: {recording:.1} ns a pair recording, {inert:.1} after memlive was killed, inert \
         {stopped:.1} s after"
    );
    assert!(runs(pid), "the program ended");
    drop(parent);
}

/// Holds values in its vector registers, the sixteen 256-bit `ymm0` to
/// `ymm15`, and the direction flag set, across system calls of its own code
/// (`nanosleep` for a millisecond, where a thread is chosen for the calls),
/// and checks them after each: they are stored and compared with what was
/// loaded through general registers alone, never loaded again, and the
/// flag is read through a string instruction. Its only thread stays in
/// that loop but to say "kept" every quarter of a second or so, and
/// "changed N" (register N, 16 for the flag) as soon as one differs, when
/// it ends. Says "ready" first, or "no AVX" on a processor without it.
#[cfg(target_arch = "x86_64")]
const VECTORS: &str = r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdint.h>
#include <time.h>
#include <unistd.h>
static long (*real_sysconf)(int);
static volatile unsigned long calls, flag_set;
/* Exported, it takes the place of the C library's for the agent: the
   agent's calls into the program reach it on the thread they are made in,
   with the direction flag they run with. */
long sysconf(int name) {
    unsigned long f;
    __asm__ volatile("pushfq\n\tpopq %0" : "=r"(f));
    calls++;
    if (f & 0x400) flag_set++;
    return real_sysconf(name);
}
static uint8_t want[512] __attribute__((aligned(64)));
static uint8_t seen[512] __attribute__((aligned(64)));
static uint8_t probe[16];
static struct timespec nap = {0, 1000000};
static long hold(long rounds) {
    long r;
    __asm__ volatile(
        "vmovdqa 0(%[w]), %%ymm0\n\t"
        "vmovdqa 32(%[w]), %%ymm1\n\t"
        "vmovdqa 64(%[w]), %%ymm2\n\t"
        "vmovdqa 96(%[w]), %%ymm3\n\t"
        "vmovdqa 128(%[w]), %%ymm4\n\t"
        "vmovdqa 160(%[w]), %%ymm5\n\t"
        "vmovdqa 192(%[w]), %%ymm6\n\t"
        "vmovdqa 224(%[w]), %%ymm7\n\t"
        "vmovdqa 256(%[w]), %%ymm8\n\t"
        "vmovdqa 288(%[w]), %%ymm9\n\t"
        "vmovdqa 320(%[w]), %%ymm10\n\t"
        "vmovdqa 352(%[w]), %%ymm11\n\t"
        "vmovdqa 384(%[w]), %%ymm12\n\t"
        "vmovdqa 416(%[w]), %%ymm13\n\t"
        "vmovdqa 448(%[w]), %%ymm14\n\t"
        "vmovdqa 480(%[w]), %%ymm15\n\t"
        "1:\n\t"
        "std\n\t"
        "mov $35, %%eax\n\t"
        "mov %[nap], %%rdi\n\t"
        "xor %%esi, %%esi\n\t"
        "syscall\n\t"
        "lea 8(%[p]), %%rsi\n\t"
        "lodsb\n\t"
        "cld\n\t"
        "lea 8(%[p]), %%rdx\n\t"
        "cmp %%rdx, %%rsi\n\t"
        "ja 6f\n\t"
        "vmovdqa %%ymm0, 0(%[s])\n\t"
        "vmovdqa %%ymm1, 32(%[s])\n\t"
        "vmovdqa %%ymm2, 64(%[s])\n\t"
        "vmovdqa %%ymm3, 96(%[s])\n\t"
        "vmovdqa %%ymm4, 128(%[s])\n\t"
        "vmovdqa %%ymm5, 160(%[s])\n\t"
        "vmovdqa %%ymm6, 192(%[s])\n\t"
        "vmovdqa %%ymm7, 224(%[s])\n\t"
        "vmovdqa %%ymm8, 256(%[s])\n\t"
        "vmovdqa %%ymm9, 288(%[s])\n\t"
        "vmovdqa %%ymm10, 320(%[s])\n\t"
        "vmovdqa %%ymm11, 352(%[s])\n\t"
        "vmovdqa %%ymm12, 384(%[s])\n\t"
        "vmovdqa %%ymm13, 416(%[s])\n\t"
        "vmovdqa %%ymm14, 448(%[s])\n\t"
        "vmovdqa %%ymm15, 480(%[s])\n\t"
        "xor %%eax, %%eax\n\t"
        "3:\n\t"
        "mov (%[s],%%rax,8), %%rdx\n\t"
        "cmp (%[w],%%rax,8), %%rdx\n\t"
        "jne 4f\n\t"
        "inc %%eax\n\t"
        "cmp $64, %%eax\n\t"
        "jne 3b\n\t"
        "dec %[n]\n\t"
        "jnz 1b\n\t"
        "mov $-1, %%rax\n\t"
        "jmp 5f\n\t"
        "4:\n\t"
        "shr $2, %%eax\n\t"
        "jmp 5f\n\t"
        "6:\n\t"
        "mov $16, %%eax\n\t"
        "5:\n\t"
        : "=&a"(r), [n] "+r"(rounds)
        : [w] "r"(want), [s] "r"(seen), [p] "r"(probe), [nap] "r"(&nap)
        : "rcx", "rdx", "rsi", "rdi", "r11", "memory", "cc", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
    return r;
}
int main(void) {
    if (!__builtin_cpu_supports("avx")) {
        printf("no AVX\n");
        return 0;
    }
    real_sysconf = dlsym(RTLD_NEXT, "sysconf");
    if (!real_sysconf) return 1;
    for (int i = 0; i < 512; i++) want[i] = (uint8_t)(0x80 | (i * 37));
    printf("ready\n");
    fflush(stdout);
    for (;;) {
        long changed = hold(250);
        if (changed >= 0) {
            printf("changed %ld\n", changed);
            return 1;
        }
        if (flag_set) {
            printf("a call ran with the direction flag set\n");
            return 1;
        }
        printf("kept %lu\n", calls);
        fflush(stdout);
    }
}
"#;

/// The thread the calls were made in keeps its vector registers and its
/// direction flag through a load of the agent and its detach, and the calls
/// run with the flag clear, as a function is entered. The program's only
/// thread holds values in all sixteen `ymm` registers and the flag set while
/// it waits. The calls run the C library's code, whose string functions use
/// those registers and end with `vzeroupper`, which clears the upper half of
/// every `ymm` register: the signal frame the thread leaves the stub through
/// puts them back with the flag, not the general registers alone. The agent
/// calls `sysconf` as it loads and detaches. The program exports a function of
/// its own by that name, which looks at the flag. The program finds its
/// registers unchanged after the load and after the detach, and its function
/// was called, never with the flag set.
#[cfg(target_arch = "x86_64")]
#[test]
fn values_in_vector_registers_survive_an_injection() {
    if !able() {
        return;
    }
    // Its function exported, in the program's table of dynamic symbols.
    let Some(exe) = build_with("vectors", VECTORS, &["-rdynamic"]) else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    let (child, _stdin, lines) = spawn(Command::new(&exe));
    let pid = child.0.id();
    let first = next_line(&lines);
    if first == "no AVX" {
        return skip(Need::Platform, "the processor has no AVX");
    }
    assert_eq!(first, "ready", "the program could not start");
    // The next `n` reports of the loop that holds the values: the calls of
    // the program's `sysconf` in the last.
    let kept = |n: usize, after: &str| {
        let mut calls = 0;
        for _ in 0..n {
            let line = next_line(&lines);
            let count = line.strip_prefix("kept ").and_then(|c| c.parse::<u64>().ok());
            calls = count.unwrap_or_else(|| panic!("{after}: {line}"));
        }
        calls
    };
    assert_eq!(kept(1, "before the injection"), 0, "the program's sysconf was called before the agent");
    let agent = Agent::inject(pid, &AgentConfig::default()).expect("loading the agent");
    let (tx, rx) = mlv_core::pipeline();
    let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    let loaded = kept(2, "when the agent was loaded");
    assert!(loaded > 0, "the agent did not call the program's sysconf: the flag was not looked at");
    // Detaching makes calls in the thread again. No longer read: the
    // reader's last sends fail at once.
    drop(rx);
    drop(reader);
    let detached = kept(2, "when the agent was detached");
    assert!(detached > loaded, "the detach did not call the program's sysconf");
    assert!(runs(pid), "the program ended");
}

/// Seals (`mseal`) every read-only mapping of its executable and of the C
/// library, the global offset tables of both (full RELRO) and the C
/// library's symbol table among them, so that no slot of the malloc family
/// can be pointed at the agent; says "ready N", N the mappings sealed. It
/// opens libgcc_s first, which the agent's library needs, bound lazily: its
/// slots, in a page that stays writable, point at its own code until a
/// call binds them, where opened along with the agent they would be bound
/// at once, and taken. At a line, opens the library named by its argument,
/// whose calls of malloc go through a slot of its own, says "loaded", then
/// allocates through it every millisecond.
const SEALED_ALL: &str = r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/syscall.h>
#ifndef SYS_mseal
#define SYS_mseal 462
#endif
int main(int argc, char **argv) {
    if (argc < 2) return 1;
    if (!dlopen("libgcc_s.so.1", RTLD_LAZY)) { printf("error %s\n", dlerror()); fflush(stdout); return 1; }
    char self[4096];
    ssize_t n = readlink("/proc/self/exe", self, sizeof self - 1);
    if (n <= 0) return 1;
    self[n] = 0;
    FILE *m = fopen("/proc/self/maps", "r");
    if (!m) return 1;
    char line[4096];
    int sealed = 0;
    while (fgets(line, sizeof line, m)) {
        unsigned long lo, hi;
        char perms[8], path[4096];
        path[0] = 0;
        if (sscanf(line, "%lx-%lx %7s %*x %*x:%*x %*u %4095[^\n]", &lo, &hi, perms, path) < 4) continue;
        char *p = path;
        while (*p == ' ') p++;
        if (strcmp(perms, "r--p") == 0 && (strcmp(p, self) == 0 || strstr(p, "/libc.so"))) {
            if (syscall(SYS_mseal, lo, hi - lo, 0) == 0) sealed++;
        }
    }
    fclose(m);
    printf("ready %d\n", sealed);
    fflush(stdout);
    if (!fgets(line, sizeof line, stdin)) return 1;
    void *h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!h) { printf("error %s\n", dlerror()); fflush(stdout); return 1; }
    void *(*take)(size_t) = (void *(*)(size_t))dlsym(h, "take");
    void (*give)(void *) = (void (*)(void *))dlsym(h, "give");
    printf("loaded\n");
    fflush(stdout);
    for (;;) {
        give(take(64));
        usleep(1000);
    }
}
"#;

/// An agent that could take over no slot of the program (all sealed) is stopped
/// before memlive gives up on it, so that a later load starts it anew. Left
/// started, it would make every later load fail. Here the program then opens a
/// library with slots of its own, and the second load traces its allocations.
#[test]
fn an_agent_that_takes_no_slot_leaves_the_program_as_it_was() {
    if !able() {
        return;
    }
    let (Some(exe), Some(lib)) = (
        build_with("sealed_all", SEALED_ALL, &["-Wl,-z,relro,-z,now"]),
        build_library("sealed_all_lib", TAKE_GIVE, &[]),
    ) else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    let mut cmd = Command::new(&exe);
    cmd.arg(&lib);
    let (child, mut stdin, lines) = spawn(cmd);
    let pid = child.0.id();
    if wait_for(&lines, "ready") == 0 {
        return skip(Need::Kernel, "the program could not seal its mappings (mseal may be unsupported)");
    }
    let first = Agent::inject(pid, &AgentConfig::default()).err().map(|e| format!("{e:#}"));
    assert!(
        first.as_deref().is_some_and(|e| e.contains("no calls")),
        "the agent took slots over in a program whose slots are all sealed: {first:?}"
    );
    writeln!(stdin).unwrap();
    wait_for(&lines, "loaded");
    let agent = Agent::inject(pid, &AgentConfig::default())
        .unwrap_or_else(|e| panic!("loading the agent again, once the program has a slot of its own: {e:#}"));
    let (tx, rx) = mlv_core::pipeline();
    let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    let mut allocs = 0;
    let deadline = Instant::now() + Duration::from_secs(5);
    while allocs < 100 && Instant::now() < deadline {
        if let Ok(Message::Events(batch)) = rx.recv_timeout(Duration::from_millis(50)) {
            allocs += batch.iter().filter(|e| matches!(e.body, Body::Alloc { .. })).count();
        }
    }
    assert!(allocs >= 100, "only {allocs} allocations of the library arrived through the agent");
    drop(rx);
    drop(reader);
    std::thread::sleep(Duration::from_millis(300));
    assert!(runs(pid), "the program ended");
}

/// A library that interposes dlclose, as a profiler or a sanitizer may:
/// it counts the calls and passes them on to the C library's.
const DLCLOSE_COUNTER: &str = r#"
#define _GNU_SOURCE
#include <dlfcn.h>
static int closes;
int dlclose(void *handle) {
    static int (*next)(void *);
    if (!next) next = (int (*)(void *))dlsym(RTLD_NEXT, "dlclose");
    closes++;
    return next(handle);
}
int counted_closes(void) { return closes; }
"#;

/// Linked with `DLCLOSE_COUNTER`, which its calls of dlclose are bound to.
/// Says "ready", then at each line opens the library named by its
/// argument, closes it, and says "closed R N": what dlclose returned, and
/// how many calls the interposed dlclose has counted.
const DLCLOSER: &str = r#"
#include <dlfcn.h>
#include <stdio.h>
int counted_closes(void);
int main(int argc, char **argv) {
    if (argc < 2) return 1;
    printf("ready\n");
    fflush(stdout);
    char line[16];
    while (fgets(line, sizeof line, stdin)) {
        void *h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
        if (!h) { printf("error %s\n", dlerror()); fflush(stdout); return 1; }
        int r = dlclose(h);
        printf("closed %d %d\n", r, counted_closes());
        fflush(stdout);
    }
    return 0;
}
"#;

/// The program's calls of dlclose, bound to a library that interposes it, still
/// reach that library while the agent is loaded, not the C library's dlclose,
/// which `RTLD_NEXT` gives a library opened late, where the interposer would
/// count none of them.
#[test]
fn an_interposed_dlclose_keeps_its_calls_under_the_agent() {
    if !able() {
        return;
    }
    let Some(counter) = build_library("dlclose_counter", DLCLOSE_COUNTER, &[]) else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    let dir = counter.parent().expect("a directory").display().to_string();
    let (Some(exe), Some(lib)) = (
        build_with("dlcloser", DLCLOSER, &[&format!("-L{dir}"), "-ldlclose_counter", &format!("-Wl,-rpath,{dir}")]),
        build_library("dlcloser_lib", TAKE_GIVE, &[]),
    ) else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    let mut cmd = Command::new(&exe);
    cmd.arg(&lib);
    let (child, mut stdin, lines) = spawn(cmd);
    let pid = child.0.id();
    assert_eq!(next_line(&lines), "ready");
    let mut close = |when: &str, want: u32| {
        writeln!(stdin).unwrap();
        let said = next_line(&lines);
        assert!(runs(pid), "{when}: the program died");
        assert_eq!(said, format!("closed 0 {want}"), "{when}: what dlclose returned, and the interposer's count");
    };
    close("before the agent", 1);
    let agent = Agent::inject(pid, &AgentConfig::default()).expect("loading the agent");
    let (tx, rx) = mlv_core::pipeline();
    let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    close("with the agent loaded", 2);
    drop(rx);
    drop(reader);
    close("after the agent detached", 3);
}

/// Main says "tick N" every 20 ms. Two other threads, which block SIGTERM
/// (so that only main can take it), read what comes in: at "setuid" the one
/// that reads it sets the program's user id to the one it has, which the C
/// library does by having every other thread take a signal of its own
/// (SIGSETXID) and waiting until each has, then says "setuid done". It
/// writes with plain `write` calls, which take no lock, and reads with
/// `read`, so that one thread stopped anywhere holds up neither the others'
/// output nor their reading.
const SIGNALS: &str = r#"
#define _GNU_SOURCE
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
static void say(const char *text) {
    if (write(1, text, strlen(text)) < 0) _exit(1);
}
static void *commands(void *arg) {
    (void)arg;
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &s, 0);
    char in[64], out[64];
    for (;;) {
        ssize_t n = read(0, in, sizeof in - 1);
        if (n <= 0) return 0;
        in[n] = 0;
        if (strstr(in, "setuid")) {
            int r = setuid(getuid());
            snprintf(out, sizeof out, "setuid done %d\n", r);
            say(out);
        }
    }
}
int main(void) {
    pthread_t t;
    pthread_create(&t, 0, commands, 0);
    pthread_create(&t, 0, commands, 0);
    char out[64];
    for (unsigned long n = 0;; n++) {
        snprintf(out, sizeof out, "tick %lu\n", n);
        say(out);
        usleep(20000);
    }
}
"#;

/// A thread parked in the stub when memlive is killed (`kill -9`) leaves the
/// program its signals. Were they left blocked, every signal but the faults'
/// for good once memlive was dead, the C library's SIGSETXID, which setuid has
/// every thread take, would be waited for for ever, and so would a SIGTERM that
/// only that thread could take. Here setuid returns and SIGTERM ends the
/// program.
#[test]
fn a_thread_parked_when_memlive_dies_leaves_the_program_its_signals() {
    if !able() {
        return;
    }
    let Some(exe) = build_with("signals", SIGNALS, &["-pthread"]) else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    let (child, mut stdin, lines) = spawn(Command::new(&exe));
    let pid = child.0.id();
    wait_for(&lines, "tick");
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["--exact", "stand_in_for_memlive", "--nocapture", "--test-threads=1"])
        .env(STAND_IN, format!("inject {pid}"))
        .env("MLV_INJECT_PAUSE", "1");
    let (mut helper, _helper_stdin, said) = spawn(cmd);
    wait_for(&said, "parked");
    helper.0.kill().unwrap();
    helper.0.wait().unwrap();
    std::thread::sleep(Duration::from_millis(200));
    writeln!(stdin, "setuid").unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut done = false;
    while !done && Instant::now() < deadline {
        if let Ok(line) = lines.recv_timeout(Duration::from_millis(100)) {
            done = line.starts_with("setuid done");
        }
    }
    assert!(done, "setuid did not return: a thread of the program never took the C library's SIGSETXID");
    // SAFETY: a plain system call.
    unsafe { libc::kill(pid as i32, libc::SIGTERM) };
    let deadline = Instant::now() + Duration::from_secs(5);
    while runs(pid) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(!runs(pid), "SIGTERM did not end the program");
}

/// A non-PIE program that takes the addresses of `malloc` and `free`, as
/// python3 does: for those addresses to be the same everywhere, its
/// undefined symbols for them carry the PLT stubs it calls them through
/// (canonical PLT entries), and the dynamic loader's lookup returns those.
/// Says "ready", then for each line it reads (waiting idle in `read`, with
/// no allocation) allocates 2000 times, through the pointers and directly,
/// and says "allocated".
const CANONICAL_PLT: &str = r#"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
void *(*volatile take)(size_t);
void (*volatile give)(void *);
static void *volatile kept;
int main(void) {
    char line[16];
    /* Taken in code, as python3 does: non-PIE code holds the address as a
       constant, which the linker can only make the PLT stub's (a static
       initializer would be relocated to the C library's at run time). */
    take = malloc;
    give = free;
    printf("ready\n");
    fflush(stdout);
    while (read(0, line, sizeof line) > 0) {
        for (int i = 0; i < 1000; i++) {
            kept = take(64 + i);
            give(kept);
            kept = malloc(64 + i);
            free(kept);
        }
        printf("allocated\n");
        fflush(stdout);
    }
    return 0;
}
"#;

/// A program whose executable has canonical PLT entries for `malloc` and
/// `free` (a non-PIE executable that takes their addresses, as python3)
/// survives the agent and is traced: the functions the agent calls after
/// recording are the C library's, not those stubs, which jump through the
/// slots the agent points at itself and so led back into it until the
/// stack ran out (an idle python3 died so at its first allocation after
/// `memlive record -p`). The program is idle while the agent loads, and
/// allocates again once it is detached, through the slots given back.
#[test]
fn a_program_with_canonical_plt_entries_survives_the_agent() {
    if !able() {
        return;
    }
    // Frame pointers kept, for the safe-point walk; code and executable
    // not position-independent, for the canonical PLT entries.
    let flags = ["-fno-omit-frame-pointer", "-fno-pie", "-no-pie"];
    let Some(exe) = build_with("plt", CANONICAL_PLT, &flags) else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    let (child, mut stdin, lines) = spawn(Command::new(&exe));
    let pid = child.0.id();
    assert_eq!(next_line(&lines), "ready");
    let agent = Agent::inject(pid, &AgentConfig::default()).expect("loading the agent");
    let (tx, rx) = mlv_core::pipeline();
    let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    writeln!(stdin, "go").unwrap();
    let said = lines.recv_timeout(Duration::from_secs(20));
    assert!(runs(pid), "the program died at its first allocations after the agent was loaded");
    assert_eq!(said.as_deref(), Ok("allocated"));
    let mut allocs = 0;
    let deadline = Instant::now() + Duration::from_secs(10);
    while allocs < 2000 && Instant::now() < deadline {
        if let Ok(Message::Events(batch)) = rx.recv_timeout(Duration::from_millis(50)) {
            allocs += batch.iter().filter(|e| matches!(e.body, Body::Alloc { .. })).count();
        }
    }
    assert!(allocs >= 2000, "only {allocs} of the program's 2000 allocations arrived through the agent");
    // No longer read: the reader's last sends fail at once.
    drop(rx);
    drop(reader);
    writeln!(stdin, "go").unwrap();
    let said = lines.recv_timeout(Duration::from_secs(20));
    assert!(runs(pid), "the program died at its allocations after the agent was detached");
    assert_eq!(said.as_deref(), Ok("allocated"), "the program did not allocate after the agent was detached");
}

/// python3, idle while the agent loads, then allocating, then allocating
/// again once the agent is detached: Ubuntu's is a non-PIE executable with
/// canonical PLT entries for `malloc` and `free` (see the test above), and
/// died at its first allocation. Each line it reads makes 1000 blocks of
/// 1000 bytes, which its own allocator takes from `malloc`. Skipped where
/// there is no python3.
#[test]
fn an_idle_python3_survives_the_agent() {
    if !able() {
        return;
    }
    if Command::new("python3").args(["-c", "pass"]).status().is_err() {
        return skip(Need::Python3, "python3 was not found");
    }
    let script = "import sys\nprint('ready', flush=True)\nfor line in sys.stdin:\n    \
                  x = [bytearray(1000) for _ in range(1000)]\n    print('allocated', flush=True)\n";
    let mut cmd = Command::new("python3");
    cmd.args(["-c", script]);
    let (child, mut stdin, lines) = spawn(cmd);
    let pid = child.0.id();
    assert_eq!(next_line(&lines), "ready");
    let agent = Agent::inject(pid, &AgentConfig::default()).expect("loading the agent");
    let (tx, rx) = mlv_core::pipeline();
    let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    writeln!(stdin, "go").unwrap();
    let said = lines.recv_timeout(Duration::from_secs(20));
    assert!(runs(pid), "python3 died at its first allocations after the agent was loaded");
    assert_eq!(said.as_deref(), Ok("allocated"));
    let mut allocs = 0;
    let deadline = Instant::now() + Duration::from_secs(10);
    while allocs < 1000 && Instant::now() < deadline {
        if let Ok(Message::Events(batch)) = rx.recv_timeout(Duration::from_millis(50)) {
            allocs += batch.iter().filter(|e| matches!(e.body, Body::Alloc { .. })).count();
        }
    }
    assert!(allocs >= 1000, "only {allocs} of python3's 1000 blocks arrived through the agent");
    drop(rx);
    drop(reader);
    writeln!(stdin, "go").unwrap();
    let said = lines.recv_timeout(Duration::from_secs(20));
    assert!(runs(pid), "python3 died at its allocations after the agent was detached");
    assert_eq!(said.as_deref(), Ok("allocated"), "python3 did not allocate after the agent was detached");
}

/// A non-PIE program with canonical PLT entries for `malloc` and `free`, as
/// [`CANONICAL_PLT`], that for each line it reads starts a thread which
/// allocates 2000 times (through the pointers and directly), waits for it
/// to end and says "allocated".
const CANONICAL_PLT_THREAD: &str = r#"
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
void *(*volatile take)(size_t);
void (*volatile give)(void *);
static void *volatile kept;
static void *worker(void *arg) {
    (void)arg;
    for (int i = 0; i < 1000; i++) {
        kept = take(64 + i);
        give(kept);
        kept = malloc(64 + i);
        free(kept);
    }
    return 0;
}
int main(void) {
    char line[16];
    take = malloc;
    give = free;
    printf("ready\n");
    fflush(stdout);
    while (read(0, line, sizeof line) > 0) {
        pthread_t t;
        pthread_create(&t, 0, worker, 0);
        pthread_join(t, 0);
        printf("allocated\n");
        fflush(stdout);
    }
    return 0;
}
"#;

/// Loads the agent into the program `cmd` starts while it waits for a
/// line, sends it one, and asserts that it says "allocated" and lives and
/// that `allocs` allocations come through the agent; then detaches the
/// agent and has the program allocate again.
fn a_new_thread_allocates(cmd: Command, what: &str, allocs: usize) {
    let (child, mut stdin, lines) = spawn(cmd);
    let pid = child.0.id();
    assert_eq!(next_line(&lines), "ready");
    let agent = Agent::inject(pid, &AgentConfig::default()).expect("loading the agent");
    let (tx, rx) = mlv_core::pipeline();
    let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    writeln!(stdin, "go").unwrap();
    let said = lines.recv_timeout(Duration::from_secs(20));
    assert!(runs(pid), "{what} died when a thread it started after the load allocated");
    assert_eq!(said.as_deref(), Ok("allocated"), "{what}");
    let mut seen = 0;
    let deadline = Instant::now() + Duration::from_secs(10);
    while seen < allocs && Instant::now() < deadline {
        if let Ok(Message::Events(batch)) = rx.recv_timeout(Duration::from_millis(50)) {
            seen += batch.iter().filter(|e| matches!(e.body, Body::Alloc { .. })).count();
        }
    }
    assert!(seen >= allocs, "only {seen} of {what}'s {allocs} allocations arrived through the agent");
    drop(rx);
    drop(reader);
    writeln!(stdin, "go").unwrap();
    let said = lines.recv_timeout(Duration::from_secs(20));
    assert!(runs(pid), "{what} died at its allocations after the agent was detached");
    assert_eq!(said.as_deref(), Ok("allocated"), "{what}, after the agent was detached");
}

/// A thread that a program with canonical PLT entries starts after the agent is
/// loaded allocates through it and lives. The thread's first call into the
/// agent has the dynamic loader make the thread's block of the agent's
/// thread-local storage with the loader's own malloc, which the lookup that
/// gives the canonical entries binds to the executable's stub, through the slot
/// the agent points at itself; an agent that, called inside the making of the
/// block it needs, had the loader make it again would recurse until the stack
/// ran out.
#[test]
fn a_thread_started_after_the_load_survives_canonical_plt_entries() {
    if !able() {
        return;
    }
    // Frame pointers kept, for the safe-point walk; code and executable
    // not position-independent, for the canonical PLT entries.
    let flags = ["-fno-omit-frame-pointer", "-fno-pie", "-no-pie", "-pthread"];
    let Some(exe) = build_with("plt_thread", CANONICAL_PLT_THREAD, &flags) else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    a_new_thread_allocates(Command::new(&exe), "the program", 2000);
}

/// python3 starting a thread after the agent is loaded: Ubuntu's python3
/// has canonical PLT entries for `malloc` and `free` and died so (see the
/// test above). Each line it reads starts a thread that makes 1000 blocks
/// of 1000 bytes, which its own allocator takes from `malloc`. Skipped
/// where there is no python3.
#[test]
fn a_python3_thread_started_after_the_load_survives_the_agent() {
    if !able() {
        return;
    }
    if Command::new("python3").args(["-c", "pass"]).status().is_err() {
        return skip(Need::Python3, "python3 was not found");
    }
    let script = "import sys, threading\nprint('ready', flush=True)\ndef work():\n    x = [bytearray(1000) for _ in \
                  range(1000)]\nfor line in sys.stdin:\n    t = threading.Thread(target=work)\n    t.start()\n    \
                  t.join()\n    print('allocated', flush=True)\n";
    let mut cmd = Command::new("python3");
    cmd.args(["-c", script]);
    a_new_thread_allocates(cmd, "python3", 1000);
}

/// Whether every mapping of the agent's rings in `/proc/PID/smaps` text
/// `smaps` is left out of core dumps (`dd` among its flags), and how many
/// there are.
fn rings_left_out_of_dumps(smaps: &str) -> (bool, usize) {
    let (mut all, mut found, mut rings) = (true, 0, false);
    for line in smaps.lines() {
        if let Some(flags) = line.strip_prefix("VmFlags:") {
            if rings {
                found += 1;
                all &= flags.split_whitespace().any(|f| f == "dd");
            }
        } else if line.split_whitespace().next().is_some_and(|w| w.contains('-') && !w.ends_with(':')) {
            rings = line.contains("memlive-agent-rings");
        }
    }
    (all, found)
}

/// The rings are left out of core dumps, in the program and in memlive
/// (`MADV_DONTDUMP`, which `/proc/PID/smaps` shows as `dd`): a dump takes a
/// shared memory file for anonymous shared memory, which it dumps by
/// default, and makes every page of it that it reads. Most pages of the
/// rings are never touched otherwise.
#[test]
fn the_rings_are_left_out_of_core_dumps() {
    if !able() {
        return;
    }
    let Some(exe) = build("churn", CHURN) else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    let (child, _stdin, lines) = spawn(Command::new(&exe));
    let pid = child.0.id();
    let _ = pair_ns(&lines, 1);
    let agent = Agent::inject(pid, &AgentConfig::default()).expect("loading the agent");
    let (tx, rx) = mlv_core::pipeline();
    let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    std::thread::spawn(move || for _ in rx {});
    for (who, path) in [("the program", format!("/proc/{pid}/smaps")), ("memlive", "/proc/self/smaps".to_string())] {
        let (all, found) = rings_left_out_of_dumps(&std::fs::read_to_string(&path).unwrap());
        assert!(found > 0, "{who} maps no rings");
        assert!(all, "{who}'s mapping of the rings is not left out of core dumps");
    }
    drop(reader);
}

// ----- the dynamic loader's locks and the safe point -----

/// A library for the programs below: `take` and `give` allocate and free
/// through its own slots for malloc and free.
const TAKE_GIVE: &str = r#"
#include <stdlib.h>
void *take(size_t n) { return malloc(n); }
void give(void *p) { free(p); }
"#;

/// Builds the C library `source` as `lib{name}.so`, with `flags` besides
/// `-O2 -fPIC -shared`: its path, or `None` if gcc could not build it.
fn build_library(name: &str, source: &str, flags: &[&str]) -> Option<std::path::PathBuf> {
    let dir = build_dir(name);
    std::fs::create_dir_all(&dir).ok()?;
    let (src, lib) = (dir.join(format!("{name}.c")), dir.join(format!("lib{name}.so")));
    std::fs::write(&src, source).ok()?;
    Command::new("gcc")
        .args(["-O2", "-fPIC", "-shared", "-o"])
        .arg(&lib)
        .arg(&src)
        .args(flags)
        .status()
        .ok()?
        .success()
        .then_some(lib)
}

/// Opens a library, allocates and frees a block through it, and closes it,
/// in each of two threads, for ever. The libraries are the arguments after
/// the first, opened lazily bound (`RTLD_LAZY`), so that each slot of
/// theirs is filled at its first call. The threads start at once with the
/// argument "now", else at a line "go". Main says every 100 ms how many
/// times each thread has opened its library: "opened A B".
const OPENERS: &str = r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
static const char *libs[2];
static _Atomic unsigned long opened[2];
static _Atomic int go;
static void *opener(void *arg) {
    long i = (long)arg;
    while (!atomic_load(&go)) usleep(1000);
    for (;;) {
        void *h = dlopen(libs[i], RTLD_LAZY | RTLD_LOCAL);
        if (!h) { fprintf(stderr, "dlopen: %s\n", dlerror()); exit(1); }
        void *(*take)(size_t) = (void *(*)(size_t))dlsym(h, "take");
        void (*give)(void *) = (void (*)(void *))dlsym(h, "give");
        give(take(64));
        dlclose(h);
        atomic_fetch_add(&opened[i], 1);
    }
    return 0;
}
static void *starter(void *arg) {
    (void)arg;
    char line[16];
    while (fgets(line, sizeof line, stdin))
        if (strncmp(line, "go", 2) == 0) atomic_store(&go, 1);
    return 0;
}
int main(int argc, char **argv) {
    if (argc < 4) return 1;
    libs[0] = argv[2];
    libs[1] = argv[3];
    atomic_store(&go, strcmp(argv[1], "now") == 0);
    pthread_t t;
    pthread_create(&t, 0, opener, (void *)0);
    pthread_create(&t, 0, opener, (void *)1);
    pthread_create(&t, 0, starter, 0);
    for (;;) {
        usleep(100000);
        printf("opened %lu %lu\n", (unsigned long)opened[0], (unsigned long)opened[1]);
        fflush(stdout);
    }
}
"#;

/// The numbers after `word` in the program's next line that has it, the
/// lines that arrived before passed over.
fn counts(lines: &Receiver<String>, word: &str) -> Vec<u64> {
    while lines.try_recv().is_ok() {}
    loop {
        let line = next_line(lines);
        let mut words = line.split_whitespace();
        if words.by_ref().any(|w| w == word) {
            return words.filter_map(|w| w.parse().ok()).collect();
        }
    }
}

/// Asserts that each count the program says after `word` grows within two
/// seconds: the threads that make them go on.
fn goes_on(lines: &Receiver<String>, word: &str, when: &str) {
    let before = counts(lines, word);
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        std::thread::sleep(Duration::from_millis(200));
        let now = counts(lines, word);
        if now.len() == before.len() && now.iter().zip(&before).all(|(n, b)| n > b) {
            return;
        }
        assert!(Instant::now() < deadline, "{when}: the threads stopped ({word} {before:?}, then {now:?} 2 s later)");
    }
}

/// Builds `OPENERS` and its two libraries: the program's path and the
/// libraries', or `None` if gcc could not build them.
fn openers() -> Option<(std::path::PathBuf, std::path::PathBuf, std::path::PathBuf)> {
    // Frame pointers kept, for the safe-point walk; the libraries bound
    // lazily, whatever the toolchain's default.
    let exe = build_with("openers", OPENERS, &["-fno-omit-frame-pointer", "-pthread"])?;
    let a = build_library("open_a", TAKE_GIVE, &["-Wl,-z,lazy"])?;
    let b = build_library("open_b", TAKE_GIVE, &["-Wl,-z,lazy"])?;
    Some((exe, a, b))
}

/// Loading the agent while other threads of the program open and close
/// libraries leaves them running. The agent's passes over the loaded objects
/// run with the dynamic loader's lock of its list of objects held, and asked
/// the loader, inside, the agent's own address (`dladdr`), which takes its
/// other lock; a thread opening or closing a library holds that one and then
/// waits for the first, so the two waited for each other for ever, and the
/// injected call that did not return was abandoned with the list's lock held,
/// so that every later load in the program waited for ever too.
#[test]
fn the_agent_loads_while_threads_open_and_close_libraries() {
    if !able() {
        return;
    }
    let Some((exe, a, b)) = openers() else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    let mut cmd = Command::new(&exe);
    cmd.arg("now").arg(&a).arg(&b);
    let (child, _stdin, lines) = spawn(cmd);
    let pid = child.0.id();
    goes_on(&lines, "opened", "before the agent");
    let agent = Agent::inject(pid, &AgentConfig::default())
        .unwrap_or_else(|e| panic!("loading the agent while threads open libraries: {e:#}"));
    let (tx, rx) = mlv_core::pipeline();
    let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    std::thread::spawn(move || for _ in rx {});
    goes_on(&lines, "opened", "with the agent loaded");
    drop(reader);
    goes_on(&lines, "opened", "after the agent detached");
    assert!(runs(pid), "the program ended");
}

/// Threads that open and close libraries run on while the agent records and
/// after it has stopped by itself, memlive killed. The agent's dlopen wrapper
/// points each new library's slots at the agent, and its stop writes every slot
/// back, both in passes over the loaded objects made while other threads open
/// and close theirs, which could wait on the dynamic loader for ever as the
/// load could (see [`the_agent_loads_while_threads_open_and_close_libraries`]).
/// The libraries are bound lazily: a slot of a library the agent wrote before
/// the loader relocated it would send the program nowhere.
#[test]
fn threads_opening_libraries_run_on_under_the_agent_and_after_it_stops() {
    if !able() {
        return;
    }
    let Some((exe, a, b)) = openers() else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    let mut cmd = Command::new(&exe);
    cmd.arg("wait").arg(&a).arg(&b);
    let (child, mut stdin, lines) = spawn(cmd);
    let pid = child.0.id();
    wait_for(&lines, "opened");
    // Loaded while the threads wait, then set going.
    let (mut helper, said) = stand_in(&format!("inject {pid}"));
    wait_for(&said, "ready");
    writeln!(stdin, "go").unwrap();
    goes_on(&lines, "opened", "with the agent recording");
    let stopped = kill_and_wait(&mut helper, pid, 4096);
    goes_on(&lines, "opened", &format!("after the agent stopped by itself, {stopped:.1} s after memlive was killed"));
    assert!(runs(pid), "the program ended");
}

/// Main allocates and frees blocks larger than the per-thread cache takes
/// (4 to 20 KiB), for ever, so that it spends its time inside malloc's
/// internal functions, holding its arena's lock: malloc and free reach them
/// by a jump, which leaves no return address into malloc on the stack. A
/// second thread opens and closes the library named by the argument every
/// 20 ms; a third says every 100 ms how many times: "opened N".
const INSIDE_MALLOC: &str = r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
static const char *lib;
static _Atomic unsigned long opened;
static void *opener(void *arg) {
    (void)arg;
    for (;;) {
        void *h = dlopen(lib, RTLD_NOW | RTLD_LOCAL);
        if (h) dlclose(h);
        atomic_fetch_add(&opened, 1);
        usleep(20000);
    }
    return 0;
}
static void *printer(void *arg) {
    (void)arg;
    for (;;) {
        usleep(100000);
        printf("opened %lu\n", (unsigned long)opened);
        fflush(stdout);
    }
    return 0;
}
int main(int argc, char **argv) {
    if (argc < 2) return 1;
    lib = argv[1];
    pthread_t t;
    pthread_create(&t, 0, opener, 0);
    pthread_create(&t, 0, printer, 0);
    for (unsigned long n = 0;; n++) {
        void *p = malloc(4096 + (n & 1023) * 16);
        __asm__ volatile("" : : "r"(p) : "memory");
        free(p);
    }
}
"#;

/// A thread stopped inside malloc's internal functions, holding its arena's
/// lock, is not chosen for the injected calls. A `dlopen` made there takes the
/// dynamic loader's lock, then waits for the arena's, which its own thread
/// holds, for ever; the call, abandoned after ten seconds, leaves the loader's
/// lock held, and the program's other threads wait for ever at their next
/// `dlopen`. Looking for return addresses into malloc is not enough: a jump
/// into its internal functions leaves none. Such a thread computes, in no
/// system call, which is what passes it over here; glibc's malloc makes a
/// system call that waits only to wait for a lock, in a function avoided by
/// itself. The walk of the stack below a wait is checked by the tests of
/// threads waiting inside a malloc library, a `dl_iterate_phdr` callback, a
/// constructor and a signal handler. Ten loads and detaches, the thread that
/// opens libraries going on after each.
#[test]
fn a_thread_inside_mallocs_internals_is_not_chosen_for_the_calls() {
    if !able() {
        return;
    }
    let (Some(exe), Some(lib)) = (
        build_with("inside_malloc", INSIDE_MALLOC, &["-fno-omit-frame-pointer", "-pthread"]),
        build_library("inside_malloc_lib", TAKE_GIVE, &[]),
    ) else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    let mut cmd = Command::new(&exe);
    cmd.arg(&lib);
    let (child, _stdin, lines) = spawn(cmd);
    let pid = child.0.id();
    goes_on(&lines, "opened", "before the agent");
    let mut loaded = 0;
    for load in 1..=10 {
        match Agent::inject(pid, &AgentConfig::default()) {
            Ok(agent) => {
                let (tx, rx) = mlv_core::pipeline();
                let reader =
                    agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
                std::thread::spawn(move || for _ in rx {});
                std::thread::sleep(Duration::from_millis(200));
                drop(reader);
                loaded += 1;
            }
            Err(e) => {
                // Refused (no thread at a safe point in time) is fine; a
                // call that never returned is the bug.
                let e = format!("{e:#}");
                assert!(!e.contains("did not return") && !e.contains("wedged"), "load {load}: {e}");
                eprintln!("load {load} refused: {e}");
            }
        }
        goes_on(&lines, "opened", &format!("after load {load}"));
        assert!(runs(pid), "the program ended at load {load}");
    }
    eprintln!("{loaded} loads of 10 went through");
    assert!(loaded > 0, "no load went through");
}

/// Holds the dynamic loader's lock of its list of objects for a while, from
/// a thread inside a `dl_iterate_phdr` callback, so that a `dlopen` made
/// meanwhile, which takes the loader's lock of loading first, waits for it.
/// Lines on its input: "hold N" starts that thread, which says "holding"
/// once inside, holds the lock for N seconds, then says "released"; "open"
/// has a new thread `dlopen` the math library while the main thread waits
/// up to five seconds for it, then says "opened", or "HANG" if it has not
/// returned ("failed" if it failed); any other line, "ok". The main thread
/// waits in `read` meanwhile: the thread an injection chooses.
const LOADER_HOLDER: &str = r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
static int hold_secs;
static int inside(struct dl_phdr_info *info, size_t size, void *data) {
    (void)info; (void)size; (void)data;
    printf("holding\n");
    fflush(stdout);
    sleep(hold_secs);
    return 1;
}
static void *holder(void *arg) {
    dl_iterate_phdr(inside, 0);
    printf("released\n");
    fflush(stdout);
    return arg;
}
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static int opened;
static void *opener(void *arg) {
    void *h = dlopen("libm.so.6", RTLD_NOW);
    pthread_mutex_lock(&mu);
    opened = h ? 1 : -1;
    pthread_cond_signal(&cv);
    pthread_mutex_unlock(&mu);
    return arg;
}
int main(void) {
    printf("ready\n");
    fflush(stdout);
    char line[64];
    while (fgets(line, sizeof line, stdin)) {
        if (strncmp(line, "hold ", 5) == 0) {
            hold_secs = atoi(line + 5);
            pthread_t t;
            pthread_create(&t, 0, holder, 0);
            pthread_detach(t);
            continue;
        }
        if (strncmp(line, "open", 4) == 0) {
            opened = 0;
            pthread_t t;
            pthread_create(&t, 0, opener, 0);
            pthread_detach(t);
            struct timespec until;
            clock_gettime(CLOCK_REALTIME, &until);
            until.tv_sec += 5;
            pthread_mutex_lock(&mu);
            while (!opened && pthread_cond_timedwait(&cv, &mu, &until) == 0) {}
            int r = opened;
            pthread_mutex_unlock(&mu);
            printf(r == 1 ? "opened\n" : r == 0 ? "HANG\n" : "failed\n");
        } else {
            printf("ok\n");
        }
        fflush(stdout);
    }
    return 0;
}
"#;

/// The first of `words` that the program says, passing over its other
/// lines.
fn first_of<'a>(lines: &Receiver<String>, words: &[&'a str]) -> &'a str {
    loop {
        let line = next_line(lines);
        if let Some(w) = words.iter().find(|w| line.split_whitespace().any(|l| l == **w)) {
            return w;
        }
    }
}

/// A load whose `dlopen` does not return in time leaves the program its
/// dynamic loader: the thread that made the call is left inside it to
/// finish, and no other call is made through it. Closing the agent's memory
/// files through that thread, as the load's cleanup would, takes it out of
/// `dlopen` with the loader's lock held, and every later `dlopen` of the
/// program's, from any other thread, waits for ever.
/// Here a thread of the program holds the loader's other lock for four
/// seconds, which the injected `dlopen` waits for, and calls are left to
/// finish after one second rather than ten.
#[test]
fn a_load_that_did_not_return_in_time_leaves_the_program_its_loader() {
    if !able() {
        return;
    }
    let Some(exe) = build_with("loader_holder", LOADER_HOLDER, &["-pthread"]) else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    let (child, mut stdin, lines) = spawn(Command::new(&exe));
    let pid = child.0.id();
    wait_for(&lines, "ready");
    writeln!(stdin, "hold 4").unwrap();
    wait_for(&lines, "holding");
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["--exact", "stand_in_for_memlive", "--nocapture", "--test-threads=1"])
        .env(STAND_IN, format!("inject+stay {pid}"))
        .env("MLV_INJECT_DEADLINE_MS", "1000");
    let (_helper, _helper_stdin, said) = spawn(cmd);
    let failed = loop {
        let line = next_line(&said);
        assert!(!line.split_whitespace().any(|w| w == "ready"), "the agent loaded while the loader's lock was held");
        if line.split_whitespace().any(|w| w == "failed") {
            break line;
        }
    };
    assert!(failed.contains("did not return"), "the load failed otherwise: {failed}");
    wait_for(&lines, "released");
    // The thread left inside `dlopen` finishes it now, parks, and leaves
    // the stub with its own state: the program reads its input again.
    writeln!(stdin, "ping").unwrap();
    wait_for(&lines, "ok");
    writeln!(stdin, "open").unwrap();
    let opened = first_of(&lines, &["opened", "HANG", "failed"]);
    assert_eq!(opened, "opened", "a dlopen of another thread after the load was left to finish");
    assert!(runs(pid), "the program died");
}

/// Waits for lines; "sandbox" starts a worker thread that puts itself
/// alone (no `SECCOMP_FILTER_FLAG_TSYNC`) under a seccomp filter that kills
/// the process at an `mmap` of executable memory, as a sandbox that keeps
/// writable memory from being run does, says "sandboxed", then allocates
/// every millisecond; "spin N" keeps the main thread computing, with no
/// system call, for N seconds, then says "spun"; any other line, "ok".
const LATE_SANDBOX: &str = r#"
#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <stddef.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#if defined(__x86_64__)
#define ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define ARCH AUDIT_ARCH_AARCH64
#else
#define ARCH 0
#endif
static void *volatile kept;
static void *worker(void *arg) {
    (void)arg;
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ARCH, 0, 5),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_mmap, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2])),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, PROT_EXEC, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = { .len = sizeof f / sizeof f[0], .filter = f };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) { perror("no_new_privs"); exit(1); }
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) != 0) { perror("seccomp"); exit(1); }
    printf("sandboxed\n");
    fflush(stdout);
    for (;;) { kept = malloc(64); free(kept); usleep(1000); }
    return 0;
}
static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}
int main(void) {
    printf("ready\n");
    fflush(stdout);
    char line[64];
    while (fgets(line, sizeof line, stdin)) {
        if (strncmp(line, "sandbox", 7) == 0) {
            pthread_t t;
            pthread_create(&t, 0, worker, 0);
            continue;
        }
        if (strncmp(line, "spin ", 5) == 0) {
            double end = now() + atoi(line + 5);
            volatile unsigned long n = 0;
            /* clock_gettime is a vDSO call: no system call. */
            while (now() < end) n++;
            printf("spun\n");
        } else {
            printf("ok\n");
        }
        fflush(stdout);
    }
    return 0;
}
"#;

/// A thread that has put itself under seccomp since the load is passed over
/// for the detach's calls, made as memlive ends. Chosen when the others
/// are busy, such a thread's filter would kill the program with SIGSYS as
/// the parking page is mapped executable. With no other thread at a safe point, nothing is called, and
/// the agent stops by itself at the program's next call into it, having
/// seen the stop word.
#[test]
fn a_thread_put_under_seccomp_after_the_load_is_passed_over_at_the_detach() {
    if !able() {
        return;
    }
    let Some(exe) = build_with("late_sandbox", LATE_SANDBOX, &["-pthread"]) else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    let (child, mut stdin, lines) = spawn(Command::new(&exe));
    let pid = child.0.id();
    wait_for(&lines, "ready");
    let agent = Agent::inject(pid, &AgentConfig::default()).expect("loading the agent");
    let (tx, rx) = mlv_core::pipeline();
    let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    std::thread::spawn(move || for _ in rx {});
    writeln!(stdin, "sandbox").unwrap();
    wait_for(&lines, "sandboxed");
    // The main thread computes through the detach: the sandboxed thread is
    // the only one blocked in a system call.
    writeln!(stdin, "spin 4").unwrap();
    std::thread::sleep(Duration::from_millis(200));
    drop(reader);
    wait_for(&lines, "spun");
    assert!(runs(pid), "the program died at the detach");
    writeln!(stdin, "again").unwrap();
    wait_for(&lines, "ok");
    assert!(runs(pid), "the program died after the detach");
}

/// Waits at most `limit` for `ready` to hold; `what` is said if it does not.
fn until(what: &str, limit: Duration, ready: impl Fn() -> bool) {
    let deadline = Instant::now() + limit;
    while !ready() {
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The threads of process `pid`, each with its state letter ('T' for one
/// stopped by job control, 'D' for one in a wait nothing interrupts) and its
/// tracer's thread id (0 for none), as /proc shows them.
fn threads_of(pid: u32) -> Vec<(u32, char, u32)> {
    let Ok(dir) = std::fs::read_dir(format!("/proc/{pid}/task")) else { return Vec::new() };
    let mut threads: Vec<(u32, char, u32)> = dir
        .flatten()
        .filter_map(|e| {
            let tid: u32 = e.file_name().to_str()?.parse().ok()?;
            // The state follows the name, which is in parentheses.
            let stat = std::fs::read(format!("/proc/{pid}/task/{tid}/stat")).ok()?;
            let close = stat.iter().rposition(|&b| b == b')')?;
            let state = *stat.get(close + 2)? as char;
            let status = std::fs::read(format!("/proc/{pid}/task/{tid}/status")).ok()?;
            let status = String::from_utf8_lossy(&status);
            let tracer = status.lines().find_map(|l| l.strip_prefix("TracerPid:"))?.trim().parse().ok()?;
            Some((tid, state, tracer))
        })
        .collect();
    threads.sort();
    threads
}

/// Says "tick N" every 50 ms, N counting from 1, from a second thread,
/// while the main thread waits in `pause`: both at a safe point.
const TICKER: &str = r#"
#include <pthread.h>
#include <stdio.h>
#include <unistd.h>
static void *ticker(void *arg) {
    (void)arg;
    for (unsigned long n = 1;; n++) {
        usleep(50000);
        printf("tick %lu\n", n);
        fflush(stdout);
    }
    return 0;
}
int main(void) {
    pthread_t t;
    pthread_create(&t, 0, ticker, 0);
    for (;;) pause();
}
"#;

/// A program stopped by job control (with SIGSTOP here; Ctrl-Z in a
/// terminal sends SIGTSTP) is refused, and stays stopped: no thread of it
/// runs until it is continued, and none is traced. A thread attached to
/// reports the stop as a stop of its own; resumed from there, it would run
/// on, out of the stop, and the program would tick while stopped.
#[test]
fn a_stopped_program_is_refused_and_stays_stopped() {
    if !able() {
        return;
    }
    let Some(exe) = build_with("ticker", TICKER, &["-pthread"]) else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    let (child, _stdin, lines) = spawn(Command::new(&exe));
    let pid = child.0.id();
    wait_for(&lines, "tick");
    // SAFETY: a plain system call, to a child of the test.
    unsafe { libc::kill(pid as libc::pid_t, libc::SIGSTOP) };
    let stopped = || threads_of(pid).iter().all(|&(_, state, _)| state == 'T');
    until("the program did not stop", Duration::from_secs(10), stopped);
    // Lines said before the stop, still on their way, passed over.
    std::thread::sleep(Duration::from_millis(200));
    while lines.try_recv().is_ok() {}
    let e = Agent::inject(pid, &AgentConfig::default()).err().expect("the agent was loaded into a stopped program");
    assert!(e.is::<mlv_proc::inject::JobStopped>(), "refused otherwise: {e:#}");
    std::thread::sleep(Duration::from_secs(1));
    assert!(lines.try_recv().is_err(), "the program ticked while stopped");
    assert!(stopped(), "a thread of the program runs: {:?}", threads_of(pid));
    assert!(threads_of(pid).iter().all(|&(_, _, tracer)| tracer == 0), "traced: {:?}", threads_of(pid));
    // SAFETY: as above.
    unsafe { libc::kill(pid as libc::pid_t, libc::SIGCONT) };
    wait_for(&lines, "tick");
}

/// Starts a thread that waits in `nanosleep` in a loop of its own, says
/// "ready", then waits for a child of its own started with CLONE_VFORK, whose
/// parent waits until it ends, in a wait nothing interrupts: the child
/// sleeps for as many milliseconds as the argument says. Then says
/// "returned", and waits in `pause`.
const VFORK_WAITER: &str = r#"
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
static void *napper(void *arg) {
    (void)arg;
    struct timespec t = {0, 1000000};
    for (;;) nanosleep(&t, 0);
    return 0;
}
int main(int argc, char **argv) {
    if (argc < 2) return 1;
    long ms = atol(argv[1]);
    pthread_t t;
    pthread_create(&t, 0, napper, 0);
    printf("ready\n");
    fflush(stdout);
    /* Its own copy of the memory (no CLONE_VM), on the stack it returns to. */
    if (syscall(SYS_clone, CLONE_VFORK | SIGCHLD, 0, 0, 0, 0) == 0) {
        struct timespec s = {ms / 1000, (ms % 1000) * 1000000};
        syscall(SYS_nanosleep, &s, 0);
        _exit(0);
    }
    printf("returned\n");
    fflush(stdout);
    for (;;) pause();
}
"#;

/// A thread that cannot be stopped in time, here a main thread waiting for
/// its child started with CLONE_VFORK, is let go once the load is over: no
/// thread of the program is traced after it, and when its wait ends the main
/// thread goes on. The load goes through the other thread. Traced still, with
/// the interrupt pending, by a thread that lives on, the main thread would
/// stop as its wait ended, and stay stopped as long as that thread lived.
#[test]
fn a_thread_that_cannot_be_stopped_goes_on_after_the_load() {
    if !able() {
        return;
    }
    let Some(exe) = build_with("vfork_waiter", VFORK_WAITER, &["-pthread"]) else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    let mut cmd = Command::new(&exe);
    cmd.arg("2000");
    let (child, _stdin, lines) = spawn(cmd);
    let pid = child.0.id();
    wait_for(&lines, "ready");
    let waits = || threads_of(pid).iter().any(|&(tid, state, _)| tid == pid && state == 'D');
    until("the main thread does not wait for its child", Duration::from_secs(10), waits);
    let agent = Agent::inject(pid, &AgentConfig::default()).expect("loading the agent through the other thread");
    let (tx, rx) = mlv_core::pipeline();
    let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    std::thread::spawn(move || for _ in rx {});
    assert!(waits(), "the main thread's wait ended before the load did: the test proves nothing");
    assert!(threads_of(pid).iter().all(|&(_, _, tracer)| tracer == 0), "traced: {:?}", threads_of(pid));
    // The child sleeps for two seconds from the start of the wait.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let line = lines
            .recv_timeout(left)
            .unwrap_or_else(|_| panic!("the main thread did not go on once its wait was over: {:?}", threads_of(pid)));
        if line == "returned" {
            break;
        }
    }
    drop(reader);
    assert!(runs(pid), "the program ended");
    assert!(threads_of(pid).iter().all(|&(_, _, tracer)| tracer == 0), "traced: {:?}", threads_of(pid));
}

/// A malloc of its own, for a program to link to: blocks carved from one
/// large mapping, each after a header that keeps its size; free does
/// nothing. One lock guards it. `hold_next(ms)` has the next allocation
/// hold that lock while it waits in `nanosleep` for `ms` milliseconds,
/// saying "holding" first: an allocator that waits in a system call with a
/// lock held, as jemalloc or tcmalloc can, waiting for another of their
/// locks.
const HOLD_MALLOC: &str = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static char *arena, *next_free, *end;
static volatile long hold_ms;
void hold_next(long ms) { hold_ms = ms; }
static void *carve(size_t n, size_t align) {
    if (align < 16) align = 16;
    pthread_mutex_lock(&lock);
    if (!arena) {
        size_t len = (size_t)1 << 30;
        void *a = mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        if (a == MAP_FAILED) { pthread_mutex_unlock(&lock); return 0; }
        arena = next_free = a;
        end = arena + len;
    }
    if (hold_ms) {
        long ms = hold_ms;
        hold_ms = 0;
        if (write(1, "holding\n", 8)) {}
        struct timespec t = {ms / 1000, (ms % 1000) * 1000000};
        while (nanosleep(&t, &t) != 0 && errno == EINTR) {}
    }
    uintptr_t p = ((uintptr_t)next_free + 16 + align - 1) & ~(uintptr_t)(align - 1);
    if (n > (uintptr_t)end - p) { pthread_mutex_unlock(&lock); return 0; }
    ((size_t *)p)[-1] = n;
    next_free = (char *)(p + n);
    pthread_mutex_unlock(&lock);
    return (void *)p;
}
void *malloc(size_t n) { return carve(n, 16); }
void free(void *p) { (void)p; }
/* Never reused, the mapping's pages are still zero. */
void *calloc(size_t k, size_t n) { return n && k > SIZE_MAX / n ? 0 : carve(k * n, 16); }
void *realloc(void *old, size_t n) {
    void *p = carve(n, 16);
    if (p && old) { size_t was = ((size_t *)old)[-1]; memcpy(p, old, was < n ? was : n); }
    return p;
}
void *memalign(size_t a, size_t n) { return carve(n, a); }
void *aligned_alloc(size_t a, size_t n) { return carve(n, a); }
int posix_memalign(void **out, size_t a, size_t n) {
    void *p = carve(n, a);
    if (!p) return ENOMEM;
    *out = p;
    return 0;
}
void *valloc(size_t n) { return carve(n, 4096); }
void *pvalloc(size_t n) { return carve((n + 4095) & ~(size_t)4095, 4096); }
size_t malloc_usable_size(void *p) { return p ? ((size_t *)p)[-1] : 0; }
"#;

/// Linked to the malloc of [`HOLD_MALLOC`]: starts a thread that waits in
/// `nanosleep` in a loop of its own, then has the main thread's next
/// allocation hold the allocator's lock for as many milliseconds as the
/// argument says (the library says "holding"); then says "released", and
/// allocates every millisecond, saying "allocated N" every 100 times.
const MALLOC_HOLDER: &str = r#"
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
void hold_next(long ms);
static void *napper(void *arg) {
    (void)arg;
    struct timespec t = {0, 1000000};
    for (;;) nanosleep(&t, 0);
    return 0;
}
int main(int argc, char **argv) {
    if (argc < 2) return 1;
    pthread_t t;
    pthread_create(&t, 0, napper, 0);
    hold_next(atol(argv[1]));
    void *volatile p = malloc(64);
    printf("released\n");
    fflush(stdout);
    struct timespec ms = {0, 1000000};
    for (unsigned long n = 1;; n++) {
        p = malloc(64);
        free(p);
        nanosleep(&ms, 0);
        if (n % 100 == 0) {
            printf("allocated %lu\n", n);
            fflush(stdout);
        }
    }
}
"#;

/// A thread that waits in a system call inside the library that provides
/// the program's malloc, when that is not the C library, is not chosen for
/// the calls. Here the program's malloc is a library of its own, which holds
/// its lock while it waits in `nanosleep` for three seconds, in the main
/// thread. Chosen, that thread would make the injected `dlopen`, whose
/// allocations wait for the lock it holds itself, for ever. Its stack shows
/// only the library's code below the wait, which no list of the C library's
/// functions names. The agent is loaded through the other thread once the
/// lock is let go, and the program allocates through it.
#[test]
fn a_thread_inside_a_malloc_library_is_not_chosen_for_the_calls() {
    if !able() {
        return;
    }
    let Some(lib) = build_library("holdmalloc", HOLD_MALLOC, &["-pthread"]) else {
        return skip(Need::Gcc, "gcc could not build the library");
    };
    let dir = lib.parent().expect("the library's directory").display().to_string();
    let flags = ["-pthread", &format!("-L{dir}"), "-lholdmalloc", &format!("-Wl,-rpath,{dir}")];
    let Some(exe) = build_with("malloc_holder", MALLOC_HOLDER, &flags) else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    let mut cmd = Command::new(&exe);
    cmd.arg("3000");
    let (child, _stdin, lines) = spawn(cmd);
    let pid = child.0.id();
    wait_for(&lines, "holding");
    let agent = Agent::inject(pid, &AgentConfig::default()).expect("loading the agent");
    let (tx, rx) = mlv_core::pipeline();
    let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    std::thread::spawn(move || for _ in rx {});
    wait_for(&lines, "released");
    wait_for(&lines, "allocated");
    wait_for(&lines, "allocated");
    drop(reader);
    wait_for(&lines, "allocated");
    assert!(runs(pid), "the program ended");
}

/// Says "ready" and waits in the system call that its argument names, for
/// ever. Says "unsupported" if the kernel does not have it.
const WAITER: &str = r#"
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/io_uring.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>
static char block[1 << 20];
int main(int argc, char **argv) {
    const char *how = argc > 1 ? argv[1] : "";
    int two[2], of_a_file[2];
    char file[32];
    printf("ready\n");
    fflush(stdout);
    int memory = memfd_create("waiter", 0);
    snprintf(file, sizeof file, "/proc/self/fd/%d", memory);
    for (int i = 0; i < 2; i++) of_a_file[i] = open(file, O_RDWR);
    if (!strcmp(how, "epoll_pwait2")) {
        struct epoll_event event;
        syscall(SYS_epoll_pwait2, epoll_create1(0), &event, 1, NULL, NULL, 8);
    } else if (!strcmp(how, "io_uring_enter")) {
        struct io_uring_params params = {0};
        int ring = syscall(SYS_io_uring_setup, 4, &params);
        syscall(SYS_io_uring_enter, ring, 0, 1, IORING_ENTER_GETEVENTS, NULL, 0);
    } else if (!strcmp(how, "write")) {
        if (pipe(two) == 0) while (write(two[1], block, sizeof block) > 0) {}
    } else if (!strcmp(how, "sendto")) {
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, two) == 0) while (send(two[0], block, sizeof block, 0) > 0) {}
    } else if (!strcmp(how, "connect")) {
        struct sockaddr_un address = {.sun_family = AF_UNIX};
        snprintf(address.sun_path + 1, sizeof address.sun_path - 1, "memlive-waiter-%d", getpid());
        int listener = socket(AF_UNIX, SOCK_STREAM, 0);
        if (bind(listener, (struct sockaddr *)&address, sizeof address) == 0 && listen(listener, 0) == 0)
            while (connect(socket(AF_UNIX, SOCK_STREAM, 0), (struct sockaddr *)&address, sizeof address) == 0) {}
    } else if (!strcmp(how, "flock")) {
        for (int i = 0; i < 2; i++) flock(of_a_file[i], LOCK_EX);
    } else if (!strcmp(how, "fcntl")) {
        struct flock whole = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
        for (int i = 0; i < 2; i++) fcntl(of_a_file[i], F_OFD_SETLKW, &whole);
    }
    perror("unsupported");
    pause();
    return 0;
}
"#;

/// The agent is loaded through a thread that waits in any of these calls, not
/// only in the ones that most programs wait in: systemd's event loop waits in
/// `epoll_pwait2`, and a program that writes to a pager in `write`. The program
/// is traced with uprobes otherwise.
#[test]
fn a_thread_that_waits_in_any_call_is_chosen() {
    if !able() {
        return;
    }
    let Some(exe) = build("waiter", WAITER) else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    let mut refused = Vec::new();
    for how in ["epoll_pwait2", "io_uring_enter", "write", "sendto", "connect", "flock", "fcntl"] {
        let mut cmd = Command::new(&exe);
        cmd.arg(how);
        let (child, _stdin, lines) = spawn(cmd);
        assert_eq!(next_line(&lines), "ready");
        let says_more = || lines.recv_timeout(Duration::from_millis(100));
        if let Ok(said) = says_more() {
            skip_part(Need::Kernel, format!("waiting in {how}: {said}"));
            continue;
        }
        if let Err(e) = Agent::inject(child.0.id(), &AgentConfig::default()) {
            refused.push(format!("{how}: {e:#}"));
        }
        // The wait goes on afterwards.
        let after = says_more();
        assert!(after.is_err() && runs(child.0.id()), "waiting in {how}, the program ended or said {after:?}");
    }
    assert!(refused.is_empty(), "{refused:#?}");
}

/// A child of the test: killed and reaped when dropped.
struct Reaped(libc::pid_t);

impl Drop for Reaped {
    fn drop(&mut self) {
        // SAFETY: plain system calls on the test's own child.
        unsafe {
            libc::kill(self.0, libc::SIGKILL);
            libc::waitpid(self.0, std::ptr::null_mut(), 0);
        }
    }
}

/// A thread that has a tracer already (a debugger, say: here a child of the
/// test that attached to every thread of the program) cannot be stopped:
/// when no thread can, the load says why, as the stop of every thread does,
/// rather than that no thread was at a safe point.
#[test]
fn a_load_with_no_thread_that_can_be_stopped_says_why() {
    if !able() {
        return;
    }
    let Some(exe) = build_with("ticker", TICKER, &["-pthread"]) else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    let (child, _stdin, lines) = spawn(Command::new(&exe));
    let pid = child.0.id();
    wait_for(&lines, "tick");
    let tids: Vec<libc::pid_t> = threads_of(pid).iter().map(|&(tid, _, _)| tid as libc::pid_t).collect();
    // SAFETY: the child makes system calls only, on a list made before the
    // fork, and never returns.
    let tracer = unsafe { libc::fork() };
    assert!(tracer >= 0, "fork: {}", std::io::Error::last_os_error());
    if tracer == 0 {
        for &tid in &tids {
            // SAFETY: attaches without stopping; the kernel detaches when
            // this process ends.
            unsafe { libc::ptrace(libc::PTRACE_SEIZE, tid, 0, 0) };
        }
        loop {
            // SAFETY: waits for the signal that kills it.
            unsafe { libc::pause() };
        }
    }
    let _tracer = Reaped(tracer);
    until("the child did not attach", Duration::from_secs(10), || {
        threads_of(pid).iter().all(|&(_, _, t)| t == tracer as u32)
    });
    let e = Agent::inject(pid, &AgentConfig::default()).err().expect("the agent was loaded into a traced program");
    let text = format!("{e:#}");
    assert!(text.contains("could not stop any thread") && text.contains("already traced"), "{text}");
}

/// Main computes for ever, in no system call; a second thread waits in
/// `nanosleep` inside a `dl_iterate_phdr` callback of its own, with the
/// dynamic loader's lock of its list of objects held, saying "inside" first.
const IN_CALLBACK: &str = r#"
#define _GNU_SOURCE
#include <link.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>
static int inside(struct dl_phdr_info *info, size_t size, void *data) {
    (void)info; (void)size; (void)data;
    if (write(1, "inside\n", 7)) {}
    struct timespec t = {0, 1000000};
    for (;;) nanosleep(&t, 0);
    return 0;
}
static void *waiter(void *arg) {
    (void)arg;
    dl_iterate_phdr(inside, 0);
    return 0;
}
int main(void) {
    pthread_t t;
    pthread_create(&t, 0, waiter, 0);
    for (volatile unsigned long n = 0;; n++) {}
}
"#;

/// A library whose constructor says "constructing", then waits in
/// `nanosleep` for ever: a thread that opens it waits inside `dlopen`, with
/// the dynamic loader's lock held.
const WAITING_CONSTRUCTOR: &str = r#"
#include <time.h>
#include <unistd.h>
__attribute__((constructor)) static void construct(void) {
    if (write(1, "constructing\n", 13)) {}
    struct timespec t = {0, 1000000};
    for (;;) nanosleep(&t, 0);
}
"#;

/// Main computes for ever, in no system call; a second thread opens the
/// library its argument names.
const OPENS_ONE: &str = r#"
#include <dlfcn.h>
#include <pthread.h>
static const char *lib;
static void *opener(void *arg) {
    (void)arg;
    dlopen(lib, RTLD_NOW);
    return 0;
}
int main(int argc, char **argv) {
    if (argc < 2) return 1;
    lib = argv[1];
    pthread_t t;
    pthread_create(&t, 0, opener, 0);
    for (volatile unsigned long n = 0;; n++) {}
}
"#;

/// Main computes for ever, in no system call, once it has sent SIGUSR1 to
/// a second thread waiting in `pause`. The signal's handler says
/// "handling", then waits in `nanosleep` for ever: the thread waits inside
/// the handler, with the code the signal interrupted below it.
const IN_HANDLER: &str = r#"
#include <pthread.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
static void handler(int sig) {
    (void)sig;
    if (write(1, "handling\n", 9)) {}
    struct timespec t = {0, 1000000};
    for (;;) nanosleep(&t, 0);
}
static void *waiter(void *arg) {
    (void)arg;
    for (;;) pause();
    return 0;
}
int main(void) {
    signal(SIGUSR1, handler);
    pthread_t t;
    pthread_create(&t, 0, waiter, 0);
    usleep(100000);
    pthread_kill(t, SIGUSR1);
    for (volatile unsigned long n = 0;; n++) {}
}
"#;

/// Starts `cmd`, a program whose main thread computes and whose other thread
/// waits in a system call with code below it that a thread chosen for the
/// calls must not have a frame in, once it says `word`: the load is refused,
/// no thread being at a safe point, and the program runs on, untraced.
fn refused_below(cmd: Command, word: &str, what: &str) {
    let (child, _stdin, lines) = spawn(cmd);
    let pid = child.0.id();
    wait_for(&lines, word);
    let e = match Agent::inject(pid, &AgentConfig::default()) {
        Ok(_) => panic!("the agent was loaded through a thread waiting {what}"),
        Err(e) => format!("{e:#}"),
    };
    assert!(e.contains("no thread of the program was at a safe point"), "refused otherwise: {e}");
    assert!(runs(pid), "the program ended");
    let threads = threads_of(pid);
    assert!(threads.iter().all(|&(_, _, tracer)| tracer == 0), "traced: {threads:?}");
    // It waits a millisecond at a time: between two waits, it runs.
    until("the waiting thread does not wait", Duration::from_secs(10), || {
        threads_of(pid).iter().any(|&(_, state, _)| state == 'S')
    });
}

/// A thread waiting in a system call inside a `dl_iterate_phdr` callback,
/// which holds the dynamic loader's lock of its list, is not chosen for the
/// calls: the walk of its stack meets the C library's `dl_iterate_phdr`
/// below the program's callback.
#[test]
fn a_thread_waiting_in_a_dl_iterate_phdr_callback_is_not_chosen() {
    if !able() {
        return;
    }
    let Some(exe) = build_with("in_callback", IN_CALLBACK, &["-pthread"]) else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    refused_below(Command::new(&exe), "inside", "in a dl_iterate_phdr callback");
}

/// A thread waiting in a system call inside a library's constructor, which
/// `dlopen` runs with the dynamic loader's lock held, is not chosen for the
/// calls: the walk of its stack meets the loader's code below the
/// constructor.
#[test]
fn a_thread_waiting_in_a_constructor_is_not_chosen() {
    if !able() {
        return;
    }
    let (Some(exe), Some(lib)) = (
        build_with("opens_one", OPENS_ONE, &["-pthread"]),
        build_library("waiting_constructor", WAITING_CONSTRUCTOR, &[]),
    ) else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    let mut cmd = Command::new(&exe);
    cmd.arg(&lib);
    refused_below(cmd, "constructing", "in a constructor");
}

/// A thread waiting in a system call inside a signal handler is not chosen
/// for the calls: past the handler's return (`rt_sigreturn`) lies the code
/// the signal interrupted, malloc's as well as any, and the walk of the
/// stack goes no further. The C library describes the signal's frame with
/// an expression the walk does not follow, which ends it as well; the unit
/// test `a_return_into_a_signal_handlers_return_ends_the_walk` checks the
/// return alone.
#[test]
fn a_thread_waiting_in_a_signal_handler_is_not_chosen() {
    if !able() {
        return;
    }
    let Some(exe) = build_with("in_handler", IN_HANDLER, &["-pthread"]) else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    refused_below(Command::new(&exe), "handling", "in a signal handler");
}

/// Waits for as many seconds as its second argument says, in the way that the
/// first one names. Says "waiting" before, and "waited" after with the seconds
/// that it took, followed by "in time" if the wait says that the time was over,
/// or by its error.
const TIMED_WAITS: &str = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ipc.h>
#include <sys/select.h>
#include <sys/sem.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}
static int futex(int op, struct timespec *limit) {
    static int word;
    long r = syscall(SYS_futex, &word, op | FUTEX_PRIVATE_FLAG, 0, limit, 0, FUTEX_BITSET_MATCH_ANY);
    if (r == -1 && errno == ETIMEDOUT) return 0;
    return r == -1 ? errno : -1;
}
static int epoll(int ms) {
    struct epoll_event event;
    return epoll_wait(epoll_create1(0), &event, 1, ms) ? errno : 0;
}
static int a_signal(struct timespec *limit) {
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR2);
    return sigtimedwait(&set, 0, limit) == -1 && errno == EAGAIN ? 0 : errno;
}
static int semaphore(struct timespec *limit) {
    struct sembuf down = {0, -1, 0};
    int id = semget(IPC_PRIVATE, 1, 0600);
    int e = semtimedop(id, &down, 1, limit) == -1 && errno == EAGAIN ? 0 : errno;
    semctl(id, 0, IPC_RMID);
    return e;
}
int main(int argc, char **argv) {
    if (argc != 3) return 2;
    const char *how = argv[1];
    int seconds = atoi(argv[2]);
    struct timespec limit = {seconds, 0}, rest = limit, until;
    struct timeval tv = {seconds, 0};
    void *volatile kept = malloc(1000);
    printf("waiting\n");
    fflush(stdout);
    double from = now();
    clock_gettime(CLOCK_MONOTONIC, &until);
    until.tv_sec += seconds;
    int e = -1;
    if (!strcmp(how, "sleep")) e = nanosleep(&limit, 0) ? errno : 0;
    else if (!strcmp(how, "sleep-and-rest")) e = nanosleep(&limit, &rest) ? errno : 0;
    else if (!strcmp(how, "sleep-until")) e = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &until, 0);
    else if (!strcmp(how, "poll")) e = poll(0, 0, seconds * 1000) ? errno : 0;
    else if (!strcmp(how, "ppoll")) e = ppoll(0, 0, &limit, 0) ? errno : 0;
    else if (!strcmp(how, "select")) e = select(0, 0, 0, 0, &tv) ? errno : 0;
    else if (!strcmp(how, "futex")) e = futex(FUTEX_WAIT, &limit);
    else if (!strcmp(how, "futex-until")) e = futex(FUTEX_WAIT_BITSET, &until);
    else if (!strcmp(how, "epoll")) e = epoll(seconds * 1000);
    else if (!strcmp(how, "signal")) e = a_signal(&limit);
    else if (!strcmp(how, "semaphore")) e = semaphore(&limit);
    printf("waited %.3f %s\n", now() - from, e ? strerror(e) : "in time");
    free(kept);
    return 0;
}
"#;

/// A thread's wait with a time limit lasts as long as without memlive, though
/// the thread loads the agent and detaches it, and a stop comes in between, as
/// for a heap walk: not less, with EINTR, and not longer. So it does in a program
/// that was stopped with SIGSTOP and continued during the same wait, before
/// memlive came, unless that ended the wait.
#[test]
fn a_wait_lasts_as_long_with_the_agent_loaded_as_without() {
    if !able() {
        return;
    }
    let Some(exe) = build("timed_waits", TIMED_WAITS) else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    // All times are longer on the emulated arm64 machine. Loading the agent holds a
    // thread for a second there, which `select` and `ppoll` do not count as waited,
    // and these programs are loaded one after the other: they have to wait until
    // memlive is done with the last.
    let scale: u32 = common::storm_seconds(1).parse().expect("a number of seconds");
    let seconds = if scale > 1 { 40.0 } else { 4.0 };
    // A wait that memlive made start again when it loaded the agent is longer.
    let late = 0.8 * f64::from(scale);
    let waits = |how: &str, stopped_before: bool| -> Result<(), String> {
        let mut cmd = Command::new(&exe);
        cmd.args([how, &seconds.to_string()]);
        let (child, _stdin, lines) = spawn(cmd);
        let pid = child.0.id();
        wait_for(&lines, "waiting");
        let sleep = |ms| std::thread::sleep(scale * Duration::from_millis(ms));
        sleep(500);
        if stopped_before {
            for signal in [libc::SIGSTOP, libc::SIGCONT] {
                // SAFETY: a plain system call, to a child of the test.
                unsafe { libc::kill(pid as libc::pid_t, signal) };
                sleep(200);
            }
        }
        sleep(500);
        let agent = Agent::inject(pid, &AgentConfig::default()).map_err(|e| format!("loading the agent: {e:#}"))?;
        let (tx, rx) = mlv_core::pipeline();
        let clock = mlv_proc::clock::monotonic_ns;
        let reader = agent.start(pid, tx, clock, None).map_err(|e| format!("starting the reader: {e:#}"))?;
        std::thread::spawn(move || for _ in rx {});
        sleep(300);
        drop(mlv_proc::stop::Stopped::all(pid, Duration::from_secs(1)).map_err(|e| format!("a stop: {e:#}"))?);
        sleep(300);
        drop(reader);
        let line = lines.recv_timeout(Duration::from_secs(60)).map_err(|_| "it does not end".to_string())?;
        let took = after::<f64>(&line, "waited").ok_or_else(|| format!("it said {line:?}"))?;
        let right = line.ends_with("in time") && (seconds..seconds + late).contains(&took);
        right.then_some(()).ok_or(line)
    };
    let hows = ["sleep", "sleep-and-rest", "sleep-until", "poll", "ppoll", "select", "futex", "futex-until"];
    // SIGSTOP ends these with EINTR by itself. memlive has them made again on
    // x86-64 only.
    let ended_by_a_stop: &[&str] = if cfg!(target_arch = "x86_64") { &["epoll", "signal", "semaphore"] } else { &[] };
    let wrong: Vec<String> = std::thread::scope(|s| {
        let running: Vec<_> = hows
            .iter()
            .flat_map(|&how| [(how, false), (how, true)])
            .chain(ended_by_a_stop.iter().map(|&how| (how, false)))
            .map(|(how, before)| (how, before, s.spawn(move || waits(how, before))))
            .collect();
        running
            .into_iter()
            .filter_map(|(how, before, thread)| {
                let what = thread.join().expect("the thread of a program").err()?;
                Some(format!("{how}{}: {what}", if before { ", stopped before" } else { "" }))
            })
            .collect()
    });
    assert!(wrong.is_empty(), "of waits of {seconds} s:\n{}", wrong.join("\n"));
}
