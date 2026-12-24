//! Messages that stay: two warnings given at start, by setting up a launch with
//! options the agent cannot honour, are printed by `record` as they come, and
//! kept in the recording, whose replay lists them. Help's list and the report
//! after exit are checked in mlv-tui
//! (`warnings_given_at_start_are_listed_in_help`,
//! `the_report_lists_every_message_and_loss`).
#![cfg(feature = "collect")]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use mlv_core::ledger::{Loss, NoteKind};
use mlv_core::{Collector, Model};
use mlv_testkit::{Need, skip};

const MEMLIVE: &str = env!("CARGO_BIN_EXE_memlive");

const STATE: &str = "--alloc state needs eBPF (root), so the agent reports every call instead";
const MIN_ALLOC: &str = "--min-alloc does not work with the agent, which reports every call. It only works with \
                         uprobes, and with `memlive record --level filtered`";

/// A directory of the test's own, removed when dropped.
struct Dir(PathBuf);

impl Dir {
    fn new(what: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("memlive-messages-{what}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        Dir(dir)
    }

    /// The C program `source`, built here as `name` (without optimization,
    /// which could remove what it does); `None` once the test skips without
    /// gcc.
    fn program(&self, name: &str, source: &str) -> Option<PathBuf> {
        let (src, exe) = (self.0.join(format!("{name}.c")), self.0.join(name));
        std::fs::write(&src, source).unwrap();
        let built = Command::new("gcc").args(["-O0", "-pthread", "-o"]).arg(&exe).arg(&src).status();
        if built.is_ok_and(|s| s.success()) {
            Some(exe)
        } else {
            skip(Need::Gcc, format!("gcc could not build {name}"));
            None
        }
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The model at the end of the recording at `path`.
fn replayed(path: &Path) -> Model {
    let reader = mlv_format::Reader::open(path).expect("opening the recording");
    let mut player = mlv_format::Player::new(reader);
    player.seek_index(player.total_events()).expect("replaying to the end");
    player.model().clone()
}

#[test]
fn two_warnings_given_at_start_are_printed_and_kept() {
    if mlv_testkit::is_root() {
        return skip(Need::User, "the warnings are those of the agent, which a launch without root uses");
    }
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let dir = Dir::new("record");
    let path = dir.0.join("r.mlvr");
    let log = dir.0.join("messages.log");
    let out = Command::new(MEMLIVE)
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

/// Threads that allocate and free as fast as they can for a tenth of a
/// second, then the program's end at once: with `--on-full drop` their
/// rings overflow, and the agent's reader, which counts what was dropped
/// once a second, says so as it stops, after the program's end.
const BURST: &str = r#"
#include <pthread.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}
static void *work(void *arg) {
    void *volatile keep[64] = {0};
    double end = now() + 0.1;
    for (unsigned i = 0; now() < end;) {
        for (int k = 0; k < 1000; k++, i++) {
            free(keep[i % 64]);
            keep[i % 64] = malloc(16 + i % 200);
        }
    }
    return arg;
}
int main(void) {
    pthread_t t[4];
    for (int i = 0; i < 4; i++) pthread_create(&t[i], 0, work, 0);
    for (int i = 0; i < 4; i++) pthread_join(t[i], 0);
    _exit(0);
}
"#;

/// What collection says after the program's end, here the losses of the agent
/// reader's last round, is printed and logged by `record` as the recording
/// keeps it: what `record` reports lost is the recording's ledger, whole.
#[test]
fn losses_said_after_the_programs_end_are_printed_and_logged() {
    if mlv_testkit::is_root() {
        return skip(Need::User, "the losses are those of the agent's rings, which a launch without root uses");
    }
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let dir = Dir::new("late");
    let Some(program) = dir.program("burst", BURST) else { return };
    let (path, log) = (dir.0.join("r.mlvr"), dir.0.join("messages.log"));
    let out = Command::new(MEMLIVE)
        .arg("record")
        .arg("-o")
        .arg(&path)
        .arg("--log")
        .arg(&log)
        .args(["--on-full", "drop", "--"])
        .arg(&program)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let printed = String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned();
    assert!(out.status.success(), "{printed}");
    let model = replayed(&path);
    let ledger = model.ledger();
    assert!(ledger.count(Loss::AgentRing) > 0, "the rings never overflowed, which the test needs:\n{printed}");
    let total = format!("lost: {}", ledger.summary());
    assert!(printed.lines().any(|l| l == total), "record says {total:?}:\n{printed}");
    let note = ledger.notes().iter().find(|n| n.kind == NoteKind::Loss(Loss::AgentRing)).expect("the loss's message");
    let said = format!("lost: {}", note.text);
    assert!(printed.lines().any(|l| l == said), "record says {said:?}:\n{printed}");
    let logged = std::fs::read_to_string(&log).unwrap();
    assert!(logged.lines().any(|l| l.ends_with(&format!("): {said}"))), "the log has {said:?}:\n{logged}");
}

/// `serve` shows nothing, so it keeps no log: it does not take `--log`,
/// which is refused before anything starts, with where it belongs.
#[test]
fn serve_refuses_a_log() {
    let out = Command::new(MEMLIVE)
        .args(["serve", "--log", "/nonexistent/messages.log", "--", "true"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let printed = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{printed}");
    assert!(printed.contains("unexpected argument '--log'"), "{printed}");
    assert!(printed.contains("--log only works with attach, top, ram, run and record"), "{printed}");
}
