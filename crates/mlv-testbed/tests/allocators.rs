//! The C++ testbed built against other allocators (jemalloc and mimalloc as
//! shared libraries, tcmalloc linked into the program) matches its own
//! accounting per site and per thread, traced by the preload agent (launched,
//! no root) and by uprobes (as root, attached and launched).
//!
//! Each needs its allocator's development files, which the build script
//! looks for; without them the case is skipped. The uprobe tests need
//! root: run the test binary with sudo (`cargo test -p mlv-testbed
//! --no-run` prints it).
//!
//! Rust programs whose global allocator is an allocator crate's (`rust/`, built
//! by the build script from crates.io) are traced as memlive itself chooses,
//! launched and attached: these tests run this build's `memlive record`, which
//! must have been built (`cargo build --release`).

mod common;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use common::Pipeline;
use mlv_core::{Message, Model};
use mlv_trace::agent::{Agent, AgentConfig};
use mlv_trace::{TraceConfig, Tracer};

const SITES: [&str; 5] = ["make_node", "make_buffer", "make_vector", "make_string", "grow_block"];

/// The variants of heap-workers built here, by allocator.
#[allow(clippy::vec_init_then_push, reason = "each is there or not by its cfg")]
fn programs() -> Vec<(&'static str, &'static str)> {
    let mut all = Vec::new();
    #[cfg(heap_workers_jemalloc)]
    all.push(("jemalloc", env!("MLV_HEAP_WORKERS_JEMALLOC")));
    #[cfg(heap_workers_mimalloc)]
    all.push(("mimalloc", env!("MLV_HEAP_WORKERS_MIMALLOC")));
    #[cfg(heap_workers_tcmalloc)]
    all.push(("tcmalloc", env!("MLV_HEAP_WORKERS_TCMALLOC")));
    if all.is_empty() {
        eprintln!("skipped: no other allocator's development files were found (libjemalloc-dev, ...)");
    }
    all
}

fn site_of(model: &Model, stack: u32) -> Option<&'static str> {
    let site = model.heap().stack(stack)?.site()?;
    SITES.iter().copied().find(|s| site.strip_prefix(s).is_some_and(|rest| rest.starts_with(['(', '['])))
}

/// Live (bytes, blocks).
type Live = (i64, i64);

/// Live bytes and blocks per site, and per thread over the five sites.
fn measured(model: &Model) -> (BTreeMap<&'static str, Live>, BTreeMap<u32, Live>) {
    let (mut sites, mut threads) = (BTreeMap::new(), BTreeMap::new());
    for (_, al) in model.heap().allocations() {
        let Some(site) = site_of(model, al.stack) else { continue };
        let s = sites.entry(site).or_insert((0, 0));
        (s.0, s.1) = (s.0 + al.size as i64, s.1 + 1);
        let t = threads.entry(al.tid).or_insert((0, 0));
        (t.0, t.1) = (t.0 + al.size as i64, t.1 + 1);
    }
    (sites, threads)
}

/// A running testbed: its input, and its output line by line.
struct Testbed {
    child: std::process::Child,
    stdin: ChildStdin,
    lines: Receiver<String>,
}

impl Testbed {
    fn new(mut child: std::process::Child) -> Testbed {
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                let _ = tx.send(line);
            }
        });
        Testbed { child, stdin, lines }
    }

    fn line(&self) -> String {
        self.lines.recv_timeout(Duration::from_secs(60)).expect("heap-workers stopped talking")
    }
}

impl Drop for Testbed {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Runs the testbed's three phases (after its "early" line) and compares,
/// at each quiet point, the model's live heap per site and per thread
/// with the program's own accounting. `snapshots` reads /proc ten times a
/// second, as memlive does without root; `from_start` checks that nothing
/// was unknown or lost.
fn phases(name: &str, t: &mut Testbed, rx: &Receiver<Message>, snapshots: bool, from_start: bool) {
    let mut p = Pipeline::new();
    let pid = t.child.id();
    p.feed(vec![common::snapshot(pid)], false);
    writeln!(t.stdin, "go").unwrap();
    let mut last_snapshot = Instant::now();
    for phase in 1..=3 {
        let (mut truth_sites, mut truth_threads) = (BTreeMap::new(), BTreeMap::new());
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            assert!(Instant::now() < deadline, "{name}: phase {phase} never went quiet");
            p.pump(rx, Duration::from_millis(5));
            if snapshots && last_snapshot.elapsed() >= Duration::from_millis(100) {
                last_snapshot = Instant::now();
                p.feed(vec![common::snapshot(pid)], false);
            }
            let Ok(line) = t.lines.try_recv() else { continue };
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
        if snapshots {
            p.feed(vec![common::snapshot(pid)], false);
        }
        p.settle(rx, Duration::from_millis(1000));
        let heap = p.model.heap();
        let (sites, threads) = measured(&p.model);
        eprintln!(
            "{name}, phase {phase}: {} live blocks traced, {} events, {} frees of unknown blocks",
            heap.len(),
            p.events,
            heap.frees_of_unknown
        );
        assert_eq!(p.model.lost_events(), 0, "{name}: calls were lost");
        if from_start {
            assert_eq!(heap.frees_of_unknown, 0, "{name}: a free named a block whose allocation was not seen");
        }
        assert_eq!(sites, truth_sites, "{name}: per-site live heap (bytes, blocks), phase {phase}");
        assert_eq!(threads, truth_threads, "{name}: per-thread live heap of the five sites, phase {phase}");
        writeln!(t.stdin).unwrap();
    }
}

fn command(program: &str) -> Command {
    let mut cmd = Command::new(program);
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped());
    cmd
}

/// memlive tells programs on another allocator apart: uprobes go on its
/// functions, and the preload agent, which follows a malloc library, cannot
/// come before a malloc the program defines itself (tcmalloc here). A
/// program on the C library's malloc is not one of them.
#[test]
fn programs_on_other_allocators_are_told_apart() {
    for (name, program) in programs() {
        let objects = mlv_proc::launch::loaded_objects(std::path::Path::new(program));
        let other = mlv_trace::other_allocator(program, &objects);
        eprintln!("{name}: {other:?}");
        let expected = match name {
            "tcmalloc" => "a malloc of its own",
            "jemalloc" => "libjemalloc.so.2",
            _ => "libmimalloc.so.3",
        };
        assert_eq!(other.as_deref(), Some(expected), "{name}");
        assert_eq!(mlv_trace::defines_malloc(program), name == "tcmalloc", "{name}");
    }
    #[cfg(heap_workers)]
    {
        let plain = env!("MLV_HEAP_WORKERS");
        let objects = mlv_proc::launch::loaded_objects(std::path::Path::new(plain));
        assert!(objects.iter().any(|(name, _)| name.starts_with("libc.so")), "{objects:?}");
        assert_eq!(mlv_trace::other_allocator(plain, &objects), None);
    }
}

/// Without root, launched: the preload agent calls the program's malloc
/// library after recording, and stands in for the C++ operators new and
/// delete it defines, so that every allocation is seen. A malloc linked into
/// the program (tcmalloc here) is bound before the agent, which memlive then
/// does not use.
#[test]
fn the_agent_follows_malloc_libraries() {
    if !mlv_trace::agent::built_in() {
        eprintln!("skipped: memlive was built without the preload agent");
        return;
    }
    for (name, program) in programs() {
        if mlv_trace::defines_malloc(program) {
            continue;
        }
        let agent = Agent::create(&AgentConfig::default()).expect("creating the agent");
        let mut cmd = command(program);
        for (k, v) in agent.env() {
            cmd.env(k, v);
        }
        let held = mlv_proc::launch::spawn_held(cmd, agent.fds()).expect("forking heap-workers");
        let pid = held.pid();
        agent.set_target(pid);
        let (tx, rx) = mlv_core::pipeline();
        let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
        let mut t = Testbed::new(held.release().expect("starting heap-workers"));
        assert!(t.line().starts_with("early "));
        phases(name, &mut t, &rx, false, true);
        drop(t);
        drop(reader);
    }
}

/// As root, attached to a running program: the probes go on its malloc
/// library, or on the malloc it defines.
#[test]
fn uprobes_trace_programs_on_other_allocators_when_attached() {
    if !common::is_root() {
        eprintln!("skipped: needs root for eBPF (run the test binary with sudo)");
        return;
    }
    for (name, program) in programs() {
        let mut t = Testbed::new(command(program).spawn().expect("starting heap-workers"));
        assert!(t.line().starts_with("early "));
        let (tx, rx) = mpsc::sync_channel(1 << 16);
        let tracer = Tracer::start(t.child.id(), TraceConfig::default(), tx, None).expect("starting eBPF tracing");
        let probed = tracer.allocator.clone().unwrap_or_else(|e| panic!("{name}: {e}"));
        eprintln!("{name}: probed {probed}");
        phases(name, &mut t, &rx, false, false);
        drop(t);
        drop(tracer);
    }
}

/// As root, launched with uprobes (`--alloc-via uprobes`): the files are
/// probed before the program runs, as memlive resolves them (its malloc
/// libraries and C library, and its own file for an allocator linked in),
/// so that every allocation is seen.
#[test]
fn uprobes_trace_programs_on_other_allocators_from_the_start() {
    if !common::is_root() {
        eprintln!("skipped: needs root for eBPF (run the test binary with sudo)");
        return;
    }
    for (name, program) in programs() {
        let objects = mlv_proc::launch::loaded_objects(std::path::Path::new(program));
        let path = |p: &std::path::PathBuf| p.to_string_lossy().into_owned();
        let mut files: Vec<String> =
            objects.iter().map(|(_, p)| path(p)).filter(|p| mlv_trace::is_malloc_library(p)).collect();
        files.extend(objects.iter().find(|(n, _)| n.starts_with("libc.so")).map(|(_, p)| path(p)));
        let held = mlv_proc::launch::spawn_held(command(program), Vec::new()).expect("forking heap-workers");
        let (tx, rx) = mpsc::sync_channel(1 << 16);
        let cfg = TraceConfig {
            allocator_objects: files,
            program: Some(program.to_string()),
            from_start: true,
            ..TraceConfig::default()
        };
        let tracer = Tracer::start(held.pid(), cfg, tx, None).expect("starting eBPF tracing");
        let probed = tracer.allocator.clone().unwrap_or_else(|e| panic!("{name}: {e}"));
        eprintln!("{name}: probed {probed}");
        let mut t = Testbed::new(held.release().expect("starting heap-workers"));
        assert!(t.line().starts_with("early "));
        phases(name, &mut t, &rx, false, true);
        drop(t);
        drop(tracer);
    }
}

/// Rust programs whose global allocator is an allocator crate's
/// (`rust/allocs.rs`), by the allocator each links in.
#[allow(clippy::vec_init_then_push, reason = "each is there or not by its cfg")]
fn rust_programs() -> Vec<(&'static str, &'static str)> {
    let mut all = Vec::new();
    #[cfg(rust_on_mimalloc)]
    all.push(("mimalloc", env!("MLV_ON_MIMALLOC")));
    #[cfg(rust_on_jemalloc)]
    all.push(("jemalloc", env!("MLV_ON_JEMALLOC")));
    if all.is_empty() {
        eprintln!("skipped: the Rust programs on allocator crates were not built (the build script said why)");
    }
    all
}

/// What each site holds (bytes, blocks), by site.
type Sites = BTreeMap<&'static str, Live>;

const RUST_SITES: [&str; 5] = ["make_node", "make_buffer", "make_zeroed", "make_aligned", "grow_block"];

/// The `memlive` binary of this build, in the target directory this test
/// runs from, so that the tests below take the path memlive itself
/// chooses. One older than the sources would test other code: building
/// it is the caller's part (`cargo build --release`).
fn memlive() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    let found = exe
        .ancestors()
        .map(|d| d.join("memlive"))
        .find(|p| p.is_file())
        .expect("no memlive binary in this build's target directory: build it first (cargo build --release)");
    let built = found.metadata().unwrap().modified().unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    // The sources the binary is built from: all but this crate's.
    let mut dirs = vec![root.join("src")];
    let crates = std::fs::read_dir(root.join("crates")).unwrap().flatten().map(|e| e.path());
    dirs.extend(crates.filter(|c| !c.ends_with("mlv-testbed")).map(|c| c.join("src")));
    let mut newest = None;
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let t = entry.metadata().unwrap().modified().unwrap();
                if newest.as_ref().is_none_or(|(n, _)| t > *n) {
                    newest = Some((t, path));
                }
            }
        }
    }
    if let Some((t, path)) = newest {
        assert!(
            built >= t,
            "{} is older than {}: build it first (cargo build --release)",
            found.display(),
            path.display()
        );
    }
    found
}

/// A file of the test's in /tmp, where memlive under sudo, which writes
/// with the user's identity, may write too; removed when dropped.
struct Temp(PathBuf);

impl Temp {
    fn new(what: &str) -> Temp {
        // The tests run side by side in one process: each file gets a
        // number of its own.
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("memlive-r94-{}-{n}-{what}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        Temp(path)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// The site among [`RUST_SITES`] that a stack names: the function's last
/// path segment (`on_mimalloc::allocs::make_node`).
fn rust_site(model: &Model, stack: u32) -> Option<&'static str> {
    let site = model.heap().stack(stack)?.site()?;
    let function = site.split(['(', '[', ' ']).next()?;
    let last = function.rsplit("::").next()?;
    RUST_SITES.iter().copied().find(|s| *s == last)
}

/// The program's own account of what each site holds.
fn reported(path: &Path) -> BTreeMap<&'static str, Live> {
    let text = std::fs::read_to_string(path).expect("the program's report");
    text.lines()
        .map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let site = RUST_SITES.iter().copied().find(|s| *s == f[1]).unwrap();
            (site, (f[2].parse().unwrap(), f[3].parse().unwrap()))
        })
        .collect()
}

/// What each site holds at the end of the recording at `path`, and the
/// events lost.
fn recorded(path: &Path) -> (BTreeMap<&'static str, Live>, u64) {
    let mut player = mlv_format::Player::new(mlv_format::Reader::open(path).expect("the recording"));
    player.seek_index(player.total_events()).unwrap();
    let model = player.model();
    let mut sites = BTreeMap::new();
    for (_, al) in model.heap().allocations() {
        let Some(site) = rust_site(model, al.stack) else { continue };
        let s = sites.entry(site).or_insert((0, 0));
        (s.0, s.1) = (s.0 + al.size as i64, s.1 + 1);
    }
    (sites, model.lost_events())
}

/// `memlive record` of a Rust program on an allocator crate, launched
/// (`record -- PROGRAM`) or attached to (`record -p PID`), as memlive
/// chooses to trace it: what `record` printed, the program's own account
/// of what each site holds when it exits, and the recording's.
fn record_rust(program: &str, attach: bool) -> (String, Sites, (Sites, u64)) {
    let (report, recording) = (Temp::new("report"), Temp::new("recording.mlvr"));
    let mut record = Command::new(memlive());
    record.arg("record").arg("-o").arg(&recording.0).stdin(Stdio::null()).stderr(Stdio::piped());
    let printed = if attach {
        let mut t = Testbed::new(command(program).arg(&report.0).spawn().expect("starting the program"));
        assert_eq!(t.line(), "ready");
        let mut recorder = record.arg("-p").arg(t.child.id().to_string()).spawn().expect("starting memlive record");
        // Its first line says what it records with, once it does.
        let mut stderr = BufReader::new(recorder.stderr.take().unwrap());
        let mut printed = String::new();
        while !printed.contains("events:") {
            assert!(stderr.read_line(&mut printed).unwrap() > 0, "memlive record ended: {printed}");
        }
        writeln!(t.stdin, "go").unwrap();
        std::io::Read::read_to_string(&mut stderr, &mut printed).unwrap();
        assert!(recorder.wait().unwrap().success(), "{printed}");
        printed
    } else {
        let out = record.arg("--").arg(program).arg(&report.0).output().expect("running memlive record");
        let printed = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "{printed}");
        printed
    };
    let truth = reported(&report.0);
    (printed, truth, recorded(&recording.0))
}

/// As root, through memlive's own choice of path: a Rust program whose
/// allocator crate links mimalloc or jemalloc into it is traced with
/// uprobes on that allocator's functions, launched and attached, not with
/// the agent, which would see none of its calls; what each site holds at
/// the end matches the program's own account.
#[test]
fn rust_programs_on_allocator_crates_are_traced_as_memlive_chooses() {
    if !common::is_root() {
        eprintln!("skipped: needs root for eBPF (run the test binary with sudo)");
        return;
    }
    for (name, program) in rust_programs() {
        for attach in [false, true] {
            let how = if attach { "attached" } else { "launched" };
            let (printed, truth, (sites, lost)) = record_rust(program, attach);
            eprintln!("{name}, {how}: {}", printed.lines().next().unwrap_or(""));
            // eBPF, not the agent, which would see none of the crate's calls.
            assert!(printed.contains("events: eBPF") && !printed.contains("agent"), "{name}, {how}: {printed}");
            assert_eq!(lost, 0, "{name}, {how}: events were lost: {printed}");
            assert_eq!(sites, truth, "{name}, {how}: per-site live heap (bytes, blocks)");
        }
    }
}

/// Without root, the same programs: launched, the agent traces what passes
/// through malloc, and memlive says that the allocator linked into the
/// program is not traced; attached, nothing is traced, for want of root.
#[test]
fn rust_programs_on_allocator_crates_say_what_is_not_traced_without_root() {
    if common::is_root() {
        eprintln!("skipped: runs without root");
        return;
    }
    for (name, program) in rust_programs() {
        let (printed, _, _) = record_rust(program, false);
        assert!(
            printed.contains(&format!("the allocations of {name}, linked into the program")),
            "{name}, launched: {printed}"
        );
        let (printed, _, _) = record_rust(program, true);
        assert!(printed.contains("eBPF needs root"), "{name}, attached: {printed}");
    }
}

/// The same programs stripped of their symbol tables, as packaged programs
/// often are: no symbol names the crate's functions, so neither uprobes nor
/// the agent see its calls. memlive finds the allocator by its messages,
/// launched as the user or as root, and attached as root, and says that its
/// allocations are not traced, and why.
#[test]
fn stripped_rust_programs_say_what_is_not_traced() {
    for (name, program) in rust_programs() {
        let stripped = Temp::new(&format!("{name}-stripped"));
        // strip comes with the linker Rust builds with (binutils).
        let out = Command::new("strip").arg("-o").arg(&stripped.0).arg(program).output().expect("running strip");
        assert!(out.status.success(), "strip: {}", String::from_utf8_lossy(&out.stderr));
        let said = format!("the allocations of {name}, linked into the program");
        // Attached, only root traces allocations, with the agent here.
        let ways: &[bool] = if common::is_root() { &[false, true] } else { &[false] };
        for &attach in ways {
            let (printed, _, _) = record_rust(stripped.0.to_str().unwrap(), attach);
            let how = if attach { "attached" } else { "launched" };
            assert!(
                printed.contains(&said) && printed.contains("no symbol table"),
                "{name}, stripped, {how}: {printed}"
            );
        }
    }
}
