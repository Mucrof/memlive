//! A multi-threaded C++ program launched with the preload agent, without root,
//! has every allocation captured from its first instruction. At each quiet
//! point, memlive's live heap per site and per thread matches the program's
//! own accounting, and no free ever names a block memlive did not see
//! allocated, while the mappings are followed from /proc snapshots as `memlive
//! run` does without root.
//!
//! Needs g++ (the program is built by this crate's build script) and an
//! memlive built with the agent; otherwise the test says it skips and
//! passes.

mod common;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use common::Pipeline;
use mlv_core::{Model, Source};
use mlv_testkit::{Need, built, skip, skip_part};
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

#[test]
fn every_allocation_is_captured_from_the_first_instruction() {
    let Some(heap_workers) = built!("MLV_HEAP_WORKERS") else { return };
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    // MLV_AGENT_SMALL=1 uses tiny rings, so that threads keep finding their
    // ring full and must wait for the reader: nothing may be lost then.
    let small = std::env::var("MLV_AGENT_SMALL").is_ok_and(|v| v == "1");
    let cfg = if small {
        AgentConfig { slots: 2, ring_bytes: 4096, fallback_bytes: 4096, ..AgentConfig::default() }
    } else {
        AgentConfig::default()
    };
    // The agent walks stacks with the call frame information, as `--unwind
    // auto` does: with a C++ library that keeps no frame pointers first in
    // LD_LIBRARY_PATH (Fedora's), the sites must stay exact.
    // MLV_AGENT_UNWIND=fp walks by frame pointers alone.
    let unwind = std::env::var("MLV_AGENT_UNWIND").map_or(true, |v| v != "fp");
    let cfg = AgentConfig { unwind, ..cfg };
    let agent = Agent::create(&cfg).expect("creating the agent");
    let mut cmd = Command::new(heap_workers);
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped());
    for (k, v) in agent.env() {
        cmd.env(k, v);
    }
    let held = mlv_proc::launch::spawn_held(cmd, agent.fds()).expect("forking heap-workers");
    let pid = held.pid();
    agent.set_target(pid);
    let (tx, rx) = mlv_core::pipeline();
    let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    let mut child = Reap(held.release().expect("starting heap-workers"));

    let mut stdin = child.0.stdin.take().unwrap();
    let (line_tx, lines) = mpsc::channel::<String>();
    let stdout = child.0.stdout.take().unwrap();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let _ = line_tx.send(line);
        }
    });
    let next_line = || lines.recv_timeout(Duration::from_secs(60)).expect("heap-workers stopped talking");
    let early: usize = next_line().strip_prefix("early ").expect("early line").parse().unwrap();
    let mut p = Pipeline::new();
    writeln!(stdin, "go").unwrap();

    // Without root, `memlive run` follows the mappings by reading
    // /proc/<pid>/maps ten times a second, and the model reconciles each
    // snapshot: a glibc arena that grew in between must keep its blocks.
    let mut last_snapshot = Instant::now();
    for phase in 1..=3 {
        let mut truth_sites = BTreeMap::new();
        let mut truth_threads = BTreeMap::new();
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            assert!(Instant::now() < deadline, "phase {phase} never went quiet");
            p.pump(&rx, Duration::from_millis(5));
            if last_snapshot.elapsed() >= Duration::from_millis(100) {
                last_snapshot = Instant::now();
                p.feed(vec![common::snapshot(pid)], false);
            }
            let Ok(line) = lines.try_recv() else { continue };
            let f: Vec<&str> = line.split_whitespace().collect();
            match f.as_slice() {
                ["site", name, bytes, count] => {
                    let name = SITES.iter().copied().find(|s| s == name).unwrap();
                    truth_sites.insert(name, (bytes.parse::<i64>().unwrap(), count.parse::<i64>().unwrap()));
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
        p.feed(vec![common::snapshot(pid)], false);
        p.settle_agent(&rx, Duration::from_millis(300));
        let heap = p.model.heap();
        let (sites, threads) = measured(&p.model);
        eprintln!(
            "phase {phase}: {} live blocks traced, {} events, {} lost, {} inferred frees, {} frees of unknown blocks",
            heap.len(),
            p.events,
            p.model.lost_events(),
            heap.inferred_frees,
            heap.frees_of_unknown
        );
        assert_eq!(p.model.lost_events(), 0, "calls were dropped");
        assert_eq!(heap.frees_of_unknown, 0, "a free named a block whose allocation was not seen");
        assert_eq!(heap.inferred_frees, 0, "a free was missed");
        assert!(heap.all_known(), "tracing started with the program");
        // Its threads free each other's blocks, whose allocations can come
        // after the frees from another ring: no free may stay wrong.
        assert!(heap.checks_frees(), "every free is checked");
        assert_eq!(heap.error_count(), 0, "wrong frees in a right program: {:?}", heap.errors());
        assert_eq!(sites, truth_sites, "per-site live heap (bytes, blocks), phase {phase}");
        assert_eq!(threads, truth_threads, "per-thread live heap of the five sites, phase {phase}");
        writeln!(stdin).unwrap();
    }
    // The early blocks, allocated before "go", were seen allocated too.
    assert!(p.model.heap().total().allocs as usize > early);
    assert!(p.model.tracer_cost().is_some(), "the agent reported its cost");
    drop(stdin);
    let _ = child.0.wait();
    drop(reader);
    // The last records and the final cost report arrive as the reader stops.
    p.settle(&rx, Duration::from_millis(100));
    let cost = p.model.tracer_cost().unwrap();
    eprintln!("agent cost: {:.0} ns per call, {:.1}% of a core", cost.ns_per_call, cost.cores * 100.0);
    assert!(p.events > 0);
    let _ = Source::Agent;
}

/// With rings of 4 KiB that drop records when full (`--on-full drop`), the busy
/// testbed loses records. They are counted, the heap is marked degraded until a
/// complete heap walk after the last loss heals it, and a replay of the
/// session's recording shows the same ledger.
#[test]
fn records_full_rings_dropped_are_counted_live_and_in_replay() {
    use mlv_core::ledger::Heal;
    use mlv_core::{Layer, Loss};
    let Some(heap_workers) = built!("MLV_HEAP_WORKERS") else { return };
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let cfg = AgentConfig {
        slots: 2,
        ring_bytes: 4096,
        fallback_bytes: 4096,
        drop_when_full: true,
        ..AgentConfig::default()
    };
    let agent = Agent::create(&cfg).expect("creating the agent");
    let mut cmd = Command::new(heap_workers);
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped());
    for (k, v) in agent.env() {
        cmd.env(k, v);
    }
    let held = mlv_proc::launch::spawn_held(cmd, agent.fds()).expect("forking heap-workers");
    let pid = held.pid();
    agent.set_target(pid);
    let (tx, rx) = mlv_core::pipeline();
    let walker =
        mlv_proc::heapwalk::HeapWalker::spawn(pid, false, |_| Vec::new(), tx.clone(), mlv_proc::clock::monotonic_ns);
    let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    let mut child = Reap(held.release().expect("starting heap-workers"));
    let mut stdin = child.0.stdin.take().unwrap();
    let (line_tx, lines) = mpsc::channel::<String>();
    let stdout = child.0.stdout.take().unwrap();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let _ = line_tx.send(line);
        }
    });
    let mut p = Pipeline::new();
    p.record("dropped");
    writeln!(stdin, "go").unwrap();
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut last_snapshot = Instant::now();
    loop {
        assert!(Instant::now() < deadline, "phase 1 never went quiet");
        p.pump(&rx, Duration::from_millis(5));
        if last_snapshot.elapsed() >= Duration::from_millis(100) {
            last_snapshot = Instant::now();
            p.feed(vec![common::snapshot(pid)], false);
        }
        if lines.try_recv().is_ok_and(|l| l == "quiet 1") {
            break;
        }
    }
    // The agent's reader reports its losses once a second.
    p.settle(&rx, Duration::from_millis(1500));
    let dropped = p.model.ledger().count(Loss::AgentRing);
    let heap = p.model.heap();
    eprintln!(
        "{dropped} records dropped; {} inferred frees, {} frees of blocks never seen; ledger: {}",
        heap.inferred_frees,
        heap.frees_of_unknown,
        p.model.ledger().summary()
    );
    assert!(dropped > 0, "rings of 4 KiB that drop when full lost nothing");
    let st = *p.model.ledger().layer(Layer::Heap).expect("the heap lost records");
    assert!(st.degraded_since.is_some(), "the heap is degraded: {st:?}");
    assert_eq!(st.lost, dropped);
    assert!(!heap.checks_frees(), "the checks of frees stop once records are lost");
    // A complete walk of the quiet program, after the last loss, heals it.
    walker.requester().send(mlv_core::walk::WalkBound::Budget).unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while p.model.heap().last_walk.is_none() {
        assert!(Instant::now() < deadline, "no heap walk came");
        p.pump(&rx, Duration::from_millis(20));
    }
    p.settle(&rx, Duration::from_millis(100));
    let st = *p.model.ledger().layer(Layer::Heap).unwrap();
    assert_eq!((st.degraded_since, st.healed.map(|(_, how)| how)), (None, Some(Heal::Walked)), "{st:?}");
    drop(stdin);
    let _ = child.0.wait();
    drop(reader);
    drop(walker);
    p.settle(&rx, Duration::from_millis(100));
    let (replayed, keyframes) = p.replayed();
    assert!(keyframes > 0, "the replay starts from a keyframe");
    assert_eq!(replayed.ledger(), p.model.ledger(), "the replay shows the same losses and healing");
}

/// As root, working for the user who ran sudo, every file memlive writes (a
/// recording, the rewind buffer or the flight recorder's rolling file, a save
/// of the flight recorder, an export, a started program's output) refuses, or
/// for the flight recorder goes beside, what a program of that user can plant
/// at its path: a link to one of root's files,
/// a link to nothing in root's directory, a hard link to root's file (one only
/// root may write, and one anyone may: the checks of the open file refuse that
/// one), and a directory of the user's replaced by a link to root's. Root's
/// files keep their bytes, mode and owner, and nothing appears in root's
/// directory. At a path of the user's own, each file is written, and is theirs;
/// a file of root's there, even one anyone may write, is refused.
#[test]
fn output_files_refuse_what_is_planted_at_their_paths() {
    use std::io::Write as _;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};

    use mlv_format::output::{self, Existing};
    use mlv_format::{Header, Writer, WriterConfig};

    if !common::is_root() {
        return skip(Need::Root, "it checks the files memlive writes as root (run the test binary with sudo)");
    }
    let id = |k: &str| std::env::var(k).ok().and_then(|v| v.parse::<u32>().ok());
    // The user sudo works for, or nobody.
    let owner = (id("SUDO_UID").filter(|&u| u != 0).unwrap_or(65534), id("SUDO_GID").unwrap_or(65534));
    let base = std::env::temp_dir().join(format!("memlive-launch-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let (root_dir, user_dir) = (base.join("root"), base.join("user"));
    std::fs::create_dir_all(&root_dir).unwrap();
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&root_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::create_dir(&user_dir).unwrap();
    std::os::unix::fs::chown(&user_dir, Some(owner.0), Some(owner.1)).unwrap();
    std::fs::set_permissions(&user_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let victim = root_dir.join("victim");
    std::fs::write(&victim, b"root's own bytes").unwrap();
    std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o644)).unwrap();
    let open_victim = root_dir.join("open-victim");
    std::fs::write(&open_victim, b"anyone may write this").unwrap();
    std::fs::set_permissions(&open_victim, std::fs::Permissions::from_mode(0o666)).unwrap();
    let unmade = root_dir.join("new");
    let untouched = || {
        for (file, bytes, mode) in
            [(&victim, &b"root's own bytes"[..], 0o644), (&open_victim, &b"anyone may write this"[..], 0o666)]
        {
            let m = std::fs::symlink_metadata(file).unwrap();
            assert_eq!(std::fs::read(file).unwrap(), bytes);
            assert_eq!((m.mode() & 0o7777, m.uid(), m.gid()), (mode, 0, 0), "root's file keeps its mode and owner");
        }
        assert_eq!(std::fs::read_dir(&root_dir).unwrap().count(), 2, "nothing is made in root's directory");
    };

    let header = Header {
        version: mlv_format::file::VERSION,
        origin: mlv_format::Origin { tool: "test".into(), ..Default::default() },
        target_pid: 42,
        ..Default::default()
    };
    let events: Vec<mlv_core::Event> = (1..=100u64)
        .map(|i| {
            let body = mlv_core::Body::Alloc { addr: 0x10_0000 + i * 64, size: 48, stack: 0 };
            mlv_core::Event::new(i * 1000, mlv_core::Source::Agent, body)
        })
        .collect();
    let cfg = move |exclusive| WriterConfig { exclusive, owner: Some(owner), ..WriterConfig::default() };
    // The flight recorder's saves are copies of a rolling recording.
    let mut rolling = Writer::create(&user_dir.join("rolling"), &header, cfg(true)).unwrap();
    for e in &events {
        rolling.push(e.clone()).unwrap();
    }
    let fail = |e: &dyn std::fmt::Display| format!("{e:#}");
    type Writes = Box<dyn FnMut(&Path) -> Result<(), String>>;
    let header_ = header.clone();
    let mut writers: Vec<(&str, Writes)> = vec![
        (
            "a recording (record -o, --record)",
            Box::new(move |p| Writer::create(p, &header_, cfg(false)).and_then(|w| w.finish()).map_err(|e| fail(&e))),
        ),
        (
            "the rewind buffer or the rolling file",
            Box::new(move |p| Writer::create(p, &header, cfg(true)).and_then(|w| w.finish()).map_err(|e| fail(&e))),
        ),
        (
            "a save of the flight recorder",
            Box::new(move |p| {
                let (reply, outcome) = std::sync::mpsc::channel();
                rolling.start_save_since(p, 1, u64::MAX, reply).map_err(|e| fail(&e))?;
                let saved = outcome.recv().map_err(|e| fail(&e))?.map_err(|e| fail(&e))?.path;
                if saved == p {
                    return Ok(());
                }
                assert_eq!(std::fs::metadata(&saved).unwrap().uid(), owner.0, "a save beside it is the user's");
                std::fs::remove_file(&saved).unwrap();
                Err(format!("saved to {} instead", saved.display()))
            }),
        ),
        (
            "an export",
            Box::new(move |p| {
                let mut f = output::open(p, Existing::Replace, Some(owner)).map_err(|e| fail(&e))?;
                f.write_all(b"exported").map_err(|e| fail(&e))
            }),
        ),
        (
            "a program's output",
            Box::new(move |p| {
                let mut f = output::open_program_output(p, Some(owner)).map_err(|e| fail(&e))?;
                f.write_all(b"printed").map_err(|e| fail(&e))
            }),
        ),
    ];

    let out = user_dir.join("out");
    let linked_dir = user_dir.join("dir");
    // Plants `how` and returns the path to write to.
    let plant = |how: &str| -> PathBuf {
        let _ = std::fs::remove_file(&out);
        let _ = std::fs::remove_file(&linked_dir);
        let (path, link) = match how {
            "a link to root's file" => {
                std::os::unix::fs::symlink(&victim, &out).unwrap();
                (out.clone(), Some(&out))
            }
            "a dangling link into root's directory" => {
                std::os::unix::fs::symlink(&unmade, &out).unwrap();
                (out.clone(), Some(&out))
            }
            // Root may make one to any file; a user only where
            // fs.protected_hardlinks is off.
            "a hard link to root's file" => {
                std::fs::hard_link(&victim, &out).unwrap();
                (out.clone(), None)
            }
            "a hard link to a file of root's anyone may write" => {
                std::fs::hard_link(&open_victim, &out).unwrap();
                (out.clone(), None)
            }
            "a directory linked to root's, at root's file" => {
                std::os::unix::fs::symlink(&root_dir, &linked_dir).unwrap();
                (linked_dir.join("victim"), Some(&linked_dir))
            }
            "a directory linked to root's, at a new name" => {
                std::os::unix::fs::symlink(&root_dir, &linked_dir).unwrap();
                (linked_dir.join("new"), Some(&linked_dir))
            }
            _ => unreachable!(),
        };
        // The user's link, as one of their programs would make it.
        if let Some(link) = link {
            std::os::unix::fs::lchown(link, Some(owner.0), Some(owner.1)).unwrap();
        }
        path
    };
    let plants = [
        "a link to root's file",
        "a dangling link into root's directory",
        "a hard link to root's file",
        "a hard link to a file of root's anyone may write",
        "a directory linked to root's, at root's file",
        "a directory linked to root's, at a new name",
    ];
    for (what, write) in writers.iter_mut() {
        for how in plants {
            let path = plant(how);
            match write(&path) {
                Ok(()) => panic!("{what} written through {how}"),
                Err(e) => eprintln!("{what}, through {how}: refused: {e}"),
            }
            untouched();
        }
    }
    // At the user's own path: written, and theirs. A file of the user's
    // that exists is replaced (refused by the exclusive kind, and left by the
    // flight recorder); one of root's is refused.
    for (i, (what, write)) in writers.iter_mut().enumerate() {
        let path = user_dir.join(format!("good-{i}"));
        write(&path).unwrap_or_else(|e| panic!("{what} at a path of the user's: {e}"));
        let m = std::fs::metadata(&path).unwrap();
        assert_eq!((m.uid(), m.mode() & 0o777), (owner.0, 0o600), "{what}: the user's, private");
        let again = write(&path);
        assert_eq!(again.is_ok(), ![1, 2].contains(&i), "{what} at a file of the user's that exists: {again:?}");
        // Even one anyone may write: the user would gain a file of root's.
        let roots = user_dir.join(format!("roots-{i}"));
        std::fs::write(&roots, b"root's").unwrap();
        std::fs::set_permissions(&roots, std::fs::Permissions::from_mode(0o666)).unwrap();
        let refused = write(&roots).expect_err("a file of root's in the user's directory");
        let m = std::fs::metadata(&roots).unwrap();
        assert_eq!((&std::fs::read(&roots).unwrap()[..], m.uid()), (&b"root's"[..], 0), "{what}: {refused}");
        eprintln!("{what}, at a file of root's anyone may write: refused: {refused}");
    }
    untouched();
    drop(writers);
    std::fs::remove_dir_all(&base).unwrap();
}

/// A program's output may also be a character device or a named pipe, opened
/// with the identity of the user memlive works for and written as it is.
/// `/dev/null`, a terminal of the user's and a named pipe of theirs with a
/// reader are written, what is written comes out at the other end, and each
/// keeps its owner and mode (`/dev/null` stays root's). Refused: a terminal of
/// root's, which the user may not write; a named pipe that nothing reads, at
/// once; and a block device, even one the user may open (a loop device on a
/// file of the test's own, so that nothing of the machine's could be written if
/// the check failed).
#[test]
fn a_programs_output_may_be_a_terminal_null_or_a_pipe() {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::path::Path;

    use mlv_format::output;

    if !common::is_root() {
        return skip(Need::Root, "it checks the program output memlive opens as root (run the test binary with sudo)");
    }
    let id = |k: &str| std::env::var(k).ok().and_then(|v| v.parse::<u32>().ok());
    // The user sudo works for, or nobody.
    let owner = (id("SUDO_UID").filter(|&u| u != 0).unwrap_or(65534), id("SUDO_GID").unwrap_or(65534));
    let write = |p: &Path| -> Result<std::fs::File, String> {
        let mut f = output::open_program_output(p, Some(owner)).map_err(|e| format!("{e:#}"))?;
        f.write_all(b"printed").map_err(|e| format!("{e:#}"))?;
        Ok(f)
    };
    let kept = |p: &Path| {
        let m = std::fs::metadata(p).unwrap();
        (m.uid(), m.gid(), m.mode())
    };

    let null = Path::new("/dev/null");
    let before = kept(null);
    write(null).unwrap_or_else(|e| panic!("/dev/null: {e}"));
    assert_eq!(kept(null), before, "/dev/null keeps its owner and mode");

    let (master, tty) = pty();
    std::os::unix::fs::chown(&tty, Some(owner.0), None).unwrap();
    std::fs::set_permissions(&tty, std::fs::Permissions::from_mode(0o620)).unwrap();
    let before = kept(&tty);
    let f = write(&tty).unwrap_or_else(|e| panic!("a terminal of the user's: {e}"));
    assert_eq!(read_for_a_while(&master, 7), b"printed", "what is written comes out of the terminal");
    drop(f);
    assert_eq!(kept(&tty), before, "the terminal keeps its owner and mode");
    let (_root_master, roots) = pty();
    std::fs::set_permissions(&roots, std::fs::Permissions::from_mode(0o600)).unwrap();
    let refused = write(&roots).expect_err("a terminal of root's");
    eprintln!("a terminal of root's: refused: {refused}");

    let base = std::env::temp_dir().join(format!("memlive-launch-streams-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir(&base).unwrap();
    std::os::unix::fs::chown(&base, Some(owner.0), Some(owner.1)).unwrap();
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
    let fifo = base.join("fifo");
    let c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: a valid path.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    std::os::unix::fs::chown(&fifo, Some(owner.0), Some(owner.1)).unwrap();
    let before = kept(&fifo);
    let started = Instant::now();
    let refused = write(&fifo).expect_err("a named pipe that nothing reads");
    assert!(refused.contains("no program is reading") && started.elapsed() < Duration::from_secs(1), "{refused}");
    let mut reader = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(&fifo).unwrap();
    drop(write(&fifo).unwrap_or_else(|e| panic!("a named pipe of the user's, read: {e}")));
    let mut got = Vec::new();
    std::io::Read::read_to_end(&mut reader, &mut got).unwrap();
    assert_eq!(got, b"printed", "what is written comes out of the pipe");
    assert_eq!(kept(&fifo), before, "the pipe keeps its owner and mode");

    match Disk::new(owner, &base) {
        Some(disk) => {
            let refused = write(&disk.node).expect_err("a block device");
            assert!(refused.contains("block device"), "{refused}");
            eprintln!("a block device the user may open: refused: {refused}");
            drop(disk);
        }
        None => skip_part(Need::System, "the block device: no loop device, or no file system for its node"),
    }
    std::fs::remove_dir_all(&base).unwrap();
}

/// A new pseudo-terminal: its master end, and the path of the other.
fn pty() -> (std::os::fd::OwnedFd, std::path::PathBuf) {
    use std::os::fd::FromRawFd;
    // SAFETY: calls on a descriptor of our own; ptsname_r writes into the
    // buffer it is given, of the size given.
    unsafe {
        let fd = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        assert!(fd >= 0, "posix_openpt: {}", std::io::Error::last_os_error());
        let master = std::os::fd::OwnedFd::from_raw_fd(fd);
        assert_eq!((libc::grantpt(fd), libc::unlockpt(fd)), (0, 0));
        let mut name = [0 as libc::c_char; 64];
        assert_eq!(libc::ptsname_r(fd, name.as_mut_ptr(), name.len()), 0);
        let path = std::ffi::CStr::from_ptr(name.as_ptr()).to_str().unwrap().into();
        (master, path)
    }
}

/// Reads up to `n` bytes from `fd`, waiting at most 5 s for them.
fn read_for_a_while(fd: &std::os::fd::OwnedFd, n: usize) -> Vec<u8> {
    use std::os::fd::AsRawFd;
    let mut got = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while got.len() < n && Instant::now() < deadline {
        let mut poll = libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: one pollfd, ours.
        if unsafe { libc::poll(&mut poll, 1, 100) } <= 0 {
            continue;
        }
        let mut buf = [0u8; 64];
        // SAFETY: a buffer of the size given.
        let r = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if r <= 0 {
            break;
        }
        got.extend_from_slice(&buf[..r as usize]);
    }
    got
}

/// A block device the user may open: a loop device on a file of the test's
/// own, reached through a node the user owns, in a directory of a file
/// system that allows device nodes (/tmp is mounted without). Detached and
/// removed when dropped.
struct Disk {
    device: Option<String>,
    dir: std::path::PathBuf,
    node: std::path::PathBuf,
}

impl Disk {
    fn new(owner: (u32, u32), scratch: &std::path::Path) -> Option<Disk> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let backing = scratch.join("disk");
        std::fs::write(&backing, vec![0u8; 1 << 20]).ok()?;
        let dir = std::path::Path::new("/var/tmp").join(format!("memlive-launch-disk-{}", std::process::id()));
        let mut disk = Disk { device: None, node: dir.join("disk"), dir };
        let out = Command::new("losetup").args(["--find", "--show"]).arg(&backing).output().ok()?;
        if !out.status.success() {
            eprintln!("losetup: {}", String::from_utf8_lossy(&out.stderr).trim());
            return None;
        }
        let device = String::from_utf8(out.stdout).ok()?.trim().to_string();
        disk.device = Some(device.clone());
        std::fs::create_dir(&disk.dir).ok()?;
        std::fs::set_permissions(&disk.dir, std::fs::Permissions::from_mode(0o755)).ok()?;
        let c = std::ffi::CString::new(disk.dir.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: statvfs fills the structure it is given.
        let mut fs: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(c.as_ptr(), &mut fs) } != 0 || fs.f_flag & libc::ST_NODEV != 0 {
            return None;
        }
        let rdev = std::fs::metadata(&device).ok()?.rdev();
        let c = std::ffi::CString::new(disk.node.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: a valid path; the node is made for the device just bound.
        if unsafe { libc::mknod(c.as_ptr(), libc::S_IFBLK | 0o600, rdev) } != 0 {
            return None;
        }
        std::os::unix::fs::chown(&disk.node, Some(owner.0), Some(owner.1)).ok()?;
        Some(disk)
    }
}

impl Drop for Disk {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
        if let Some(device) = &self.device {
            let _ = Command::new("losetup").arg("-d").arg(device).status();
        }
    }
}
