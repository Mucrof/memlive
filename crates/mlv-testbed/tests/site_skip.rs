//! A program that allocates through wrappers of its own (`xmalloc`, and
//! `xstrdup` through it) has its blocks told apart by the wrappers' callers
//! once memlive counts the wrappers as part of allocating, as `--site-skip
//! xmalloc --site-skip xstrdup` asks: live, in a model the preload agent
//! feeds, and in the replay and the export of a recording `memlive record`
//! made without the option. Without it, every block is xmalloc's. No root
//! needed.

mod common;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::Pipeline;
use mlv_core::Model;
use mlv_core::site::SiteRule;
use mlv_testkit::{Need, built, skip};
use mlv_trace::agent::{Agent, AgentConfig};

/// The wrappers, as `--site-skip` names them.
const WRAPPERS: [&str; 2] = ["xmalloc", "xstrdup"];

/// What the program's two callers of the wrappers keep: (bytes, blocks).
const CALLERS: [(&str, (u64, u64)); 2] = [("load_table", (12288, 3)), ("parse_config", (560, 15))];

/// Makes the wrappers' prefixes this process's site rule, as memlive does
/// with `--site-skip`: every model the tests make or read starts with it.
/// Each test sets the same one; the first stays.
fn skip_the_wrappers() {
    let _ = SiteRule::set_for_process(SiteRule::skipping(WRAPPERS));
}

/// Live (bytes, blocks) per site.
fn per_site(model: &Model) -> BTreeMap<String, (u64, u64)> {
    let heap = model.heap();
    let mut sites = BTreeMap::new();
    for (_, al) in heap.allocations() {
        let Some(site) = heap.stack(al.stack).and_then(|s| s.site()) else { continue };
        let live = sites.entry(site.to_string()).or_insert((0, 0));
        *live = (live.0 + al.size, live.1 + 1);
    }
    sites
}

/// Whether `sites` holds what the callers keep, as their sites.
fn callers_are_sites(sites: &BTreeMap<String, (u64, u64)>) -> bool {
    CALLERS.iter().all(|(site, live)| sites.get(*site) == Some(live))
}

/// The wrappers' blocks, all of them, as xmalloc's.
const AS_XMALLOC: (u64, u64) = (12288 + 560, 18);

struct Reap(std::process::Child);

impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The program, and whether the agent is built in; `None` once the test
/// says it skips.
fn program() -> Option<&'static str> {
    let program = built!("MLV_WRAPPERS")?;
    if !mlv_trace::agent::built_in() {
        skip(Need::Agent, "memlive was built without the preload agent");
        return None;
    }
    Some(program)
}

#[test]
fn the_callers_of_a_programs_wrappers_are_its_sites_live() {
    skip_the_wrappers();
    let Some(program) = program() else { return };
    let agent = Agent::create(&AgentConfig::default()).expect("the agent");
    let mut cmd = Command::new(program);
    cmd.stdout(Stdio::piped()).stderr(Stdio::null());
    for (k, v) in agent.env() {
        cmd.env(k, v);
    }
    let held = mlv_proc::launch::spawn_held(cmd, agent.fds()).expect("forking wrappers");
    let pid = held.pid();
    agent.set_target(pid);
    let (tx, rx) = mlv_core::pipeline();
    let _reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("the agent reader");
    let mut child = Reap(held.release().expect("starting wrappers"));
    let mut ready = String::new();
    BufReader::new(child.0.stdout.take().unwrap()).read_line(&mut ready).unwrap();
    assert_eq!(ready.trim(), "ready");
    // The blocks come first, their stacks' names later.
    let mut p = Pipeline::new();
    let deadline = Instant::now() + Duration::from_secs(30);
    while !callers_are_sites(&per_site(&p.model)) {
        assert!(Instant::now() < deadline, "the callers as sites: {:?}", per_site(&p.model));
        p.settle(&rx, Duration::from_millis(100));
    }
    // The same model under the built-in rule names every block xmalloc's.
    p.model.set_site_rule(SiteRule::builtin());
    let sites = per_site(&p.model);
    assert_eq!(sites.get("xmalloc"), Some(&AS_XMALLOC), "{sites:?}");
    assert!(CALLERS.iter().all(|(site, _)| !sites.contains_key(*site)), "{sites:?}");
}

/// A directory of the test's own, removed when dropped.
struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Live (bytes, blocks) per site in `memlive export --format csv` of
/// `recording` at its end, with `extra` arguments.
fn exported(recording: &Path, extra: &[&str]) -> BTreeMap<String, (u64, u64)> {
    let out = Command::new(common::memlive())
        .arg("export")
        .arg(recording)
        .args(["--format", "csv", "-o", "-"])
        .args(extra)
        .output()
        .unwrap();
    assert!(out.status.success(), "export: {}", String::from_utf8_lossy(&out.stderr));
    let mut sites = BTreeMap::new();
    // type,start,end,size,perms,kind,name,tid,site
    for line in String::from_utf8(out.stdout).unwrap().lines().filter(|l| l.starts_with("block,")) {
        let fields: Vec<&str> = line.split(',').collect();
        let live = sites.entry(fields[8].to_string()).or_insert((0, 0));
        *live = (live.0 + fields[3].parse::<u64>().unwrap(), live.1 + 1);
    }
    sites
}

#[test]
fn a_replay_and_an_export_tell_sites_by_their_own_rule() {
    skip_the_wrappers();
    let Some(program) = program() else { return };
    let dir = Dir(std::env::temp_dir().join(format!("memlive-site-skip-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&dir.0);
    std::fs::create_dir(&dir.0).unwrap();
    let recording = dir.0.join("wrappers.mlvr");
    // Recorded under the built-in rule.
    let out = Command::new(common::memlive())
        .args(["record", "--duration", "3s", "-o"])
        .arg(&recording)
        .arg("--")
        .arg(program)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(out.status.success(), "record: {}", String::from_utf8_lossy(&out.stderr));
    // Replayed in this process, under its rule: keyframes and the events
    // after them name the callers.
    let mut player = mlv_format::Player::new(mlv_format::Reader::open(&recording).unwrap());
    player.seek_index(player.total_events()).unwrap();
    let sites = per_site(player.model());
    assert!(callers_are_sites(&sites), "{sites:?}");
    // Exported, by the rule each export is given.
    let sites = exported(&recording, &["--site-skip", "xmalloc", "--site-skip", "xstrdup"]);
    assert!(callers_are_sites(&sites), "{sites:?}");
    let sites = exported(&recording, &[]);
    assert_eq!(sites.get("xmalloc"), Some(&AS_XMALLOC), "{sites:?}");
    // Only xmalloc: xstrdup's strings are xstrdup's.
    let sites = exported(&recording, &["--site-skip", "xmalloc"]);
    assert_eq!(sites.get("xstrdup"), Some(&(80, 5)), "{sites:?}");
    assert_eq!(sites.get("parse_config"), Some(&(480, 10)), "{sites:?}");
}
