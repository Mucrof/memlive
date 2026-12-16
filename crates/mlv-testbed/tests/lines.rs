//! Source lines and inlined functions: `lines` (`cpp/lines.c`), built with
//! `-O2 -g`, whose blocks only lines tell apart, recorded with `memlive
//! record` without root, then replayed once its binary is gone, its names
//! and lines coming from the recording. Its helper the compiler inlined is
//! the site of its blocks, at the helper's line; split by line, the two
//! lines that allocate in `build` are sites of their own; and `go tool pprof
//! -list` shows each line with its bytes from memlive's pprof export.
//!
//! The program ends a few milliseconds after its start: its stacks are
//! named because it waits at its exit until memlive has read its mappings,
//! which the second test checks with a reader that comes late.

mod common;

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use mlv_core::site::SiteRule;
use mlv_core::{Body, FrameName, Message, Model};
use mlv_testkit::{Need, built, skip};
use mlv_trace::agent::{Agent, AgentConfig};

/// A directory of the test's own, removed when dropped.
struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Live (bytes, blocks) per site, as this thread tells sites apart.
fn per_site(model: &Model) -> BTreeMap<String, (u64, u64)> {
    let heap = model.heap();
    let mut sites = BTreeMap::new();
    for (_, al) in heap.allocations() {
        let Some(site) = heap.stack(al.stack).and_then(|s| s.site_label().map(String::from)) else { continue };
        let live = sites.entry(site).or_insert((0, 0));
        *live = (live.0 + al.size, live.1 + 1);
    }
    sites
}

/// The line of `cpp/lines.c` that holds `text`. The file is taken in when
/// the test is built: the test can run where the sources are not, as in
/// another machine that has only the build.
fn line_of(text: &str) -> u32 {
    let source = include_str!("../cpp/lines.c");
    let at = source.lines().position(|l| l.contains(text));
    at.map(|i| i as u32 + 1).unwrap_or_else(|| panic!("no {text} in lines.c"))
}

#[test]
fn lines_and_inlined_helpers_tell_sites_apart_in_a_replay_and_in_pprof() {
    let Some(program) = built!("MLV_LINES") else { return };
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let dir = Dir(std::env::temp_dir().join(format!("memlive-lines-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&dir.0);
    std::fs::create_dir(&dir.0).unwrap();
    // A copy of the program, removed once recorded, as on a machine the
    // recording was taken to.
    let copy = dir.0.join("lines");
    std::fs::copy(program, &copy).unwrap();
    let recording = dir.0.join("lines.mlvr");
    let out = Command::new(common::memlive())
        .args(["record", "-o"])
        .arg(&recording)
        .arg("--")
        .arg(&copy)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(out.status.success(), "record: {}", String::from_utf8_lossy(&out.stderr));
    std::fs::remove_file(&copy).unwrap();
    let (helper, first, second) = (line_of("malloc(n)"), line_of("malloc(1000)"), line_of("malloc(3000)"));

    let mut player = mlv_format::Player::new(mlv_format::Reader::open(&recording).unwrap());
    player.seek_index(player.total_events()).unwrap();
    let heap = player.model().heap();
    // Each block's site: a function, whether it was inlined, its line.
    let mut sites = BTreeMap::new();
    for (_, al) in heap.allocations() {
        let Some(site) = heap.stack(al.stack).and_then(|st| st.site_line()) else { continue };
        if site.file.is_some_and(|f| f.ends_with("cpp/lines.c")) {
            sites.insert(al.size, (site.function.to_string(), site.inlined, site.line));
        }
    }
    let expected = BTreeMap::from([
        (48, ("make_node".to_string(), true, helper)),
        (1000, ("build".to_string(), false, first)),
        (3000, ("build".to_string(), false, second)),
    ]);
    assert_eq!(sites, expected);
    // A site is a function, or a function at a line once split.
    let by_function = per_site(player.model());
    assert_eq!((by_function.get("make_node"), by_function.get("build")), (Some(&(192, 4)), Some(&(8000, 4))));
    SiteRule::split_by_line(true);
    let by_line = per_site(player.model());
    SiteRule::split_by_line(false);
    for (site, live) in [(helper, (192, 4)), (first, (2000, 2)), (second, (6000, 2))] {
        let function = if site == helper { "make_node" } else { "build" };
        let name = format!("{function} lines.c:{site}");
        assert_eq!(by_line.get(&name), Some(&live), "{name}: {by_line:?}");
    }

    let profile = dir.0.join("lines.pb.gz");
    let out = Command::new(common::memlive())
        .arg("export")
        .arg(&recording)
        .args(["--format", "pprof", "-o"])
        .arg(&profile)
        .output()
        .unwrap();
    assert!(out.status.success(), "export: {}", String::from_utf8_lossy(&out.stderr));
    let listed = Command::new("go")
        .args(["tool", "pprof", "-sample_index=inuse_space", "-list", "^(build|make_node)$"])
        .arg(&profile)
        .output();
    let Ok(listed) = listed else {
        return skip(Need::Pprof, "go tool pprof lists the profile's lines (the golang-go package)");
    };
    let text = String::from_utf8_lossy(&listed.stdout);
    assert!(listed.status.success(), "pprof: {}{text}", String::from_utf8_lossy(&listed.stderr));
    // Each line that allocates, with its bytes: flat, cumulative, line.
    for (line, bytes) in [(helper, "192B"), (first, "1.95kB"), (second, "5.86kB")] {
        let row = text.lines().find(|r| r.split_whitespace().nth(2) == Some(&format!("{line}:")));
        let columns: Vec<&str> = row.map(|r| r.split_whitespace().take(2).collect()).unwrap_or_default();
        assert_eq!(columns, [bytes, bytes], "line {line} in:\n{text}");
    }
}

/// A program that ends before memlive's reader has come to the record of
/// its start, as on a busy machine: here the reader starts 200 ms after the
/// program, which needs a few milliseconds. The program waits at its exit
/// until the reader has read its mappings, and the stacks of its blocks are
/// named from them, by `build` and the helper inlined in it. Without the
/// wait, it is gone by then, and its frames are named by their addresses.
#[test]
fn a_program_waits_at_its_exit_until_memlive_has_read_its_mappings() {
    let Some(program) = built!("MLV_LINES") else { return };
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let agent = Agent::create(&AgentConfig::default()).expect("creating the agent");
    let mut cmd = Command::new(program);
    cmd.stdin(Stdio::null()).stdout(Stdio::null());
    for (k, v) in agent.env() {
        cmd.env(k, v);
    }
    let held = mlv_proc::launch::spawn_held(cmd, agent.fds()).expect("forking the program");
    let pid = held.pid();
    agent.set_target(pid);
    let mut child = held.release().expect("starting the program");
    // Less than the second of memlive's silence after which the program
    // waits no more.
    std::thread::sleep(Duration::from_millis(200));
    assert!(child.try_wait().unwrap().is_none(), "the program ended before memlive came to its start");
    let (tx, rx) = mlv_core::pipeline();
    let _reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    let until = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < until, "the program still waits at its exit");
        std::thread::sleep(Duration::from_millis(5));
    };
    assert!(status.success(), "{status}");
    // The stack of each size of block, and the names of the stacks, until
    // all three are named.
    let (mut stacks, mut names) = (HashMap::new(), HashMap::<u32, Vec<FrameName>>::new());
    while !(stacks.len() == 3 && stacks.values().all(|s| names.contains_key(s))) {
        let left = until.checked_duration_since(Instant::now()).expect("every stack named in time");
        let Ok(Message::Events(batch)) = rx.recv_timeout(left) else { continue };
        for e in batch {
            match e.body {
                Body::Alloc { size: size @ (48 | 1000 | 3000), stack, .. } => {
                    stacks.insert(size, stack);
                }
                Body::StackNames { id, names: n } => {
                    names.insert(id, n);
                }
                _ => {}
            }
        }
    }
    for (size, stack) in stacks {
        let frames = &names[&stack];
        let functions: Vec<&str> = frames[0].lines().iter().map(|l| &*l.function).collect();
        let expected: &[&str] = if size == 48 { &["make_node", "build"] } else { &["build"] };
        assert_eq!(functions, expected, "the block of {size} bytes, of stack {frames:?}");
    }
}
