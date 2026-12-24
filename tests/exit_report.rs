//! The report after a run, from the interface: in a terminal of its own,
//! memlive watches a program that leaks, which ends, or which quitting ends;
//! the terminal then shows what leaked, site by site, the recording kept has
//! it, and a replay says the same. So does a viewer of `memlive serve`, whose
//! scan is made by serve. `record` and the scan itself are tested in
//! mlv-testbed (`tests/leaks.rs`).
#![cfg(feature = "collect")]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use mlv_core::leaks::Outcome;
use mlv_testkit::terminal::Terminal;
use mlv_testkit::{Need, skip};

const MEMLIVE: &str = env!("CARGO_BIN_EXE_memlive");

/// A program that keeps a block and loses three, and ends a little later: by
/// itself, or with an argument once it gets SIGTERM, which it handles if the
/// argument is "handles".
const PROGRAM: &str = r#"
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
static volatile sig_atomic_t told;
static void tell(int sig) { told = sig; }
void *volatile kept;
__attribute__((noinline)) void keeps(void) { kept = malloc(100); }
__attribute__((noinline)) void forgets(void) {
    for (int i = 0; i < 3; i++) kept = malloc(1000);
    kept = 0;
}
int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "handles")) signal(SIGTERM, tell);
    forgets();
    keeps();
    if (argc == 1) told = usleep(300000) == 0;
    while (!told) usleep(1000);
    return 0;
}
"#;

/// A directory of the test's own, removed when dropped.
struct Dir(PathBuf);

impl Dir {
    fn new(what: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("memlive-exit-report-{what}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        // As root, memlive writes its files as the user who ran sudo.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o1777)).unwrap();
        Dir(dir)
    }

    /// The program, built here; `None` once the test skips.
    fn program(&self) -> Option<PathBuf> {
        if !mlv_trace::agent::built_in() {
            skip(Need::Agent, "memlive was built without the preload agent");
            return None;
        }
        let (src, exe) = (self.0.join("loses.c"), self.0.join("loses"));
        std::fs::write(&src, PROGRAM).unwrap();
        let built = Command::new("gcc").args(["-O1", "-g", "-o"]).arg(&exe).arg(&src).status();
        if built.is_ok_and(|s| s.success()) {
            return Some(exe);
        }
        skip(Need::Gcc, "gcc could not build the program");
        None
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// memlive in a terminal of its own.
fn start(args: &[&str]) -> Terminal {
    let mut cmd = Command::new(MEMLIVE);
    cmd.env("MEMLIVE_GRAPHICS", "off").env("TERM", "xterm-256color").args(args);
    Terminal::start(&mut cmd, (160, 40), Duration::from_secs(30))
}

/// Presses `q`, and returns what memlive printed once it had given the terminal
/// back.
fn quit(mut session: Terminal) -> String {
    session.write(b"q");
    session.ends();
    let written = String::from_utf8_lossy(&session.written);
    let (_, after) = written.rsplit_once("\x1b[?1049l").expect("the interface gave the terminal back");
    after.replace('\r', "")
}

/// The report's lines, from its heading on, with the pid left out.
fn report(printed: &str) -> Vec<String> {
    let lines = printed.lines().skip_while(|l| !l.contains("memlive: the heap of pid"));
    let mut lines: Vec<String> = lines.map(String::from).collect();
    if let Some(first) = lines.first_mut() {
        let name = first.split_once('(').map(|(_, rest)| rest.to_string()).expect("the program's name");
        *first = name;
    }
    let end = lines.iter().position(|l| l.starts_with("  (\"Leaked\"")).expect("what leaked means");
    lines.truncate(end);
    lines
}

fn expect_leaks(printed: &str) -> Vec<String> {
    let lines = report(printed);
    assert!(lines[0].ends_with("which exited with code 0:"), "{printed}");
    assert_eq!(
        lines[1],
        "  leaked: 2.9 KiB in 3 blocks that nothing points to any more, out of 3.0 KiB in 4 blocks still live"
    );
    let row = |site: &str| lines.iter().find(|l| l.contains(site)).map(|l| l.split_whitespace().collect::<Vec<_>>());
    let forgets = row("forgets loses.c:").expect("the site that leaks");
    assert_eq!(forgets[..5], ["2.9", "KiB", "2.9", "KiB", "3"], "{printed}");
    let keeps = row("keeps loses.c:").expect("the site that does not");
    assert_eq!(keeps[..4], ["-", "100", "B", "1"], "{printed}");
    lines
}

/// The leaked bytes and blocks a replay of `path` ends with.
fn recorded(path: &Path) -> (u64, u64) {
    let mut player = mlv_format::Player::new(mlv_format::Reader::open(path).expect("opening the recording"));
    player.seek_index(player.total_events()).expect("replaying to the end");
    match player.model().exit_scan().map(|s| &s.outcome) {
        Some(Outcome::Found(leaks)) => (leaks.leaked.bytes, leaks.leaked.blocks),
        other => panic!("{other:?}"),
    }
}

/// Once the program has ended, the interface says what leaked, its Sites tab
/// has the bytes by site, and memlive prints the report after the user quits;
/// the recording kept has the same, and so does the report of its replay.
#[test]
fn the_interface_reports_what_leaked_once_the_user_quits() {
    let dir = Dir::new("run");
    let Some(program) = dir.program() else { return };
    let recording = dir.0.join("r.mlvr");
    let mut session = start(&["run", "--record", recording.to_str().unwrap(), "--", program.to_str().unwrap()]);
    session.until_text("2.9 KiB in 3 blocks leaked");
    session.write(b"3");
    session.until_text("leaked: scan at the exit");
    // The names of the sites can come later.
    session.until_text("forgets");
    session.until_text("keeps");
    let lines = expect_leaks(&quit(session));
    assert_eq!(recorded(&recording), (3000, 3));
    let mut replay = start(&["replay", recording.to_str().unwrap()]);
    replay.until_text("REPLAY");
    assert_eq!(expect_leaks(&quit(replay)), lines, "the replay says the same");
}

/// Quitting ends the program memlive started, and the report says what its
/// heap held then: with a leak scan if it exits when told to, and without one
/// if the signal ends it.
#[test]
fn quitting_ends_the_program_and_reports_it() {
    let dir = Dir::new("quit");
    let Some(program) = dir.program() else { return };
    let recording = dir.0.join("r.mlvr");
    let recorded = ["--record", recording.to_str().unwrap()];
    for (how, options) in [("handles", &[][..]), ("dies", &[]), ("dies", &recorded)] {
        let mut session = start(&[&["run"], options, &["--", program.to_str().unwrap(), how]].concat());
        session.write(b"3");
        session.until_text("keeps");
        let printed = quit(session);
        if how == "handles" {
            expect_leaks(&printed);
            continue;
        }
        let end = "which memlive ended when it closed:\n  3.0 KiB in 4 blocks still live; no leak scan: memlive ended the \
                   program before it could exit by itself\n";
        assert!(printed.contains(end), "{printed}");
    }
}

/// A viewer of `memlive serve` gets what leaked from serve, which looks
/// through the copy.
#[test]
fn a_viewer_reports_what_serve_found() {
    let dir = Dir::new("serve");
    let Some(program) = dir.program() else { return };
    let (socket, recording) = (dir.0.join("s.sock"), dir.0.join("r.mlvr"));
    let serve = Command::new(MEMLIVE)
        .args(["serve", "--socket"])
        .arg(&socket)
        .arg("--")
        .arg(&program)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("starting memlive serve");
    struct Reap(Child);
    impl Drop for Reap {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let _serve = Reap(serve);
    let deadline = Instant::now() + Duration::from_secs(30);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "serve never listened");
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut viewer = start(&["view", "--record", recording.to_str().unwrap(), socket.to_str().unwrap()]);
    viewer.write(b"3");
    viewer.until_text("leaked: scan at the exit");
    // The names of the sites can come later.
    viewer.until_text("forgets");
    viewer.until_text("keeps");
    expect_leaks(&quit(viewer));
    assert_eq!(recorded(&recording), (3000, 3));
}
