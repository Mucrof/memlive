//! Messages that stay: two warnings given at start, by setting up a launch with
//! options the agent cannot honour, are printed by `record` as they come, and
//! kept in the recording, whose replay lists them. Help's list and the report
//! after exit are checked in mv-tui
//! (`warnings_given_at_start_are_listed_in_help`,
//! `the_report_lists_every_message_and_loss`).
#![cfg(feature = "collect")]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use mv_core::ledger::NoteKind;
use mv_core::{Collector, Model};

const MVIEWER: &str = env!("CARGO_BIN_EXE_mviewer");

const STATE: &str = "--alloc state needs eBPF (root); the agent reports every call instead";
const MIN_ALLOC: &str =
    "the agent reports every call: --min-alloc applies to eBPF, and to what `mviewer record --level filtered` keeps";

/// A directory of the test's own, removed when dropped.
struct Dir(PathBuf);

impl Dir {
    fn new(what: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("mviewer-r92-{what}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        Dir(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The model at the end of the recording at `path`.
fn replayed(path: &Path) -> Model {
    let reader = mv_format::Reader::open(path).expect("opening the recording");
    let mut player = mv_format::Player::new(reader);
    player.seek_index(player.total_events()).expect("replaying to the end");
    player.model().clone()
}

#[test]
fn two_warnings_given_at_start_are_printed_and_kept() {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 || !mv_trace::agent::built_in() {
        eprintln!("skipped: the warnings are those of the agent, which a launch without root uses");
        return;
    }
    let dir = Dir::new("record");
    let path = dir.0.join("r.mvr");
    let log = dir.0.join("messages.log");
    let out = Command::new(MVIEWER)
        .arg("record")
        .arg("-o")
        .arg(&path)
        .arg("--log")
        .arg(&log)
        .args(["--alloc", "state", "--min-alloc", "64", "--", "sleep", "1"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let printed = String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned();
    assert!(out.status.success(), "{printed}");
    for w in [STATE, MIN_ALLOC] {
        assert!(printed.contains(&format!("warning: setting up: {w}")), "record prints {w:?}:\n{printed}");
        let logged = std::fs::read_to_string(&log).unwrap();
        assert!(
            logged.lines().any(|l| l.contains(&format!("): warning: setting up: {w}"))),
            "the log has {w:?}:\n{logged}"
        );
    }
    let model = replayed(&path);
    let warnings: Vec<&str> = model
        .ledger()
        .notes()
        .iter()
        .filter(|n| n.kind == NoteKind::Warning(Collector::Setup))
        .map(|n| &*n.text)
        .collect();
    assert_eq!(warnings, [STATE, MIN_ALLOC], "the replay lists both");
    assert!(model.ledger().method().is_some_and(|(_, m)| m.starts_with("agent (malloc")), "{:?}", model.ledger());
}

/// `serve` shows nothing, so it keeps no log: `--log` is refused there,
/// before anything starts, rather than ignored.
#[test]
fn serve_refuses_a_log() {
    let out = Command::new(MVIEWER)
        .args(["serve", "--log", "/nonexistent/messages.log", "--", "true"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let printed = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{printed}");
    assert!(printed.contains("--log belongs to `attach`, `run`, `top` and `record`"), "{printed}");
}
