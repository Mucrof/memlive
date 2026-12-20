//! The report after a run, from the interface: in a terminal of its own,
//! memlive watches a program that leaks, which ends, or which quitting ends;
//! the terminal then shows what leaked, site by site, the recording kept has
//! it, and a replay says the same. So does a viewer of `memlive serve`, whose
//! scan is made by serve. `record` and the scan itself are tested in
//! mlv-testbed (`tests/leaks.rs`).
#![cfg(feature = "collect")]

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use mlv_core::leaks::Outcome;
use mlv_testkit::{Need, skip};

const MEMLIVE: &str = env!("CARGO_BIN_EXE_memlive");

/// Held while a test makes its terminal and starts memlive in it: openpty
/// makes its descriptors without close-on-exec, and a program another test
/// starts meanwhile would keep a copy.
static SPAWNING: Mutex<()> = Mutex::new(());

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

/// memlive in a terminal of its own, ended when dropped.
struct Session {
    memlive: Child,
    terminal: File,
    seen: String,
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.memlive.kill();
        let _ = self.memlive.wait();
    }
}

impl Session {
    fn start(args: &[&str]) -> Session {
        let spawning = SPAWNING.lock().unwrap_or_else(|e| e.into_inner());
        let (mut master, mut slave) = (0, 0);
        let size = libc::winsize { ws_row: 40, ws_col: 160, ws_xpixel: 0, ws_ypixel: 0 };
        // SAFETY: valid out-pointers; the descriptors are owned below.
        let (terminal, slave) = unsafe {
            assert_eq!(libc::openpty(&mut master, &mut slave, std::ptr::null_mut(), std::ptr::null(), &size), 0);
            libc::fcntl(master, libc::F_SETFL, libc::O_NONBLOCK);
            libc::fcntl(master, libc::F_SETFD, libc::FD_CLOEXEC);
            libc::fcntl(slave, libc::F_SETFD, libc::FD_CLOEXEC);
            (File::from_raw_fd(master), OwnedFd::from_raw_fd(slave))
        };
        let mut cmd = Command::new(MEMLIVE);
        cmd.env("MEMLIVE_GRAPHICS", "off").env("TERM", "xterm-256color").args(args);
        cmd.stdin(slave.try_clone().unwrap()).stdout(slave.try_clone().unwrap()).stderr(slave);
        let memlive = cmd.spawn().expect("starting memlive");
        drop(spawning);
        Session { memlive, terminal, seen: String::new() }
    }

    fn read(&mut self) {
        let mut buf = [0u8; 65536];
        while let Ok(n) = self.terminal.read(&mut buf) {
            if n == 0 {
                break;
            }
            self.seen.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
    }

    /// Reads the terminal until it has shown `text`.
    fn until(&mut self, text: &str) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while !plain(&self.seen).contains(text) {
            assert!(Instant::now() < deadline, "never saw {text:?}: {}", plain(&self.seen));
            std::thread::sleep(Duration::from_millis(20));
            self.read();
        }
    }

    /// Presses `q`, and returns what memlive printed once it had given the
    /// terminal back.
    fn quit(mut self) -> String {
        self.terminal.write_all(b"q").unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        let status = loop {
            self.read();
            if let Some(status) = self.memlive.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "memlive did not end");
            std::thread::sleep(Duration::from_millis(20));
        };
        self.read();
        assert!(status.success(), "{status}: {}", plain(&self.seen));
        let (_, after) = self.seen.rsplit_once("\x1b[?1049l").expect("the interface gave the terminal back");
        after.replace('\r', "")
    }
}

/// `text` without the escape sequences that move the cursor and color it.
fn plain(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text.chars();
    while let Some(c) = rest.next() {
        if c != '\x1b' {
            out.push(c);
        } else if rest.next() == Some('[') {
            let _ = rest.find(|c| ('@'..='~').contains(c));
        }
    }
    out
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
    let mut session =
        Session::start(&["run", "--record", recording.to_str().unwrap(), "--", program.to_str().unwrap()]);
    session.until("2.9 KiB in 3 blocks leaked");
    session.terminal.write_all(b"3").unwrap();
    session.until("leaked: scan at the exit");
    let lines = expect_leaks(&session.quit());
    assert_eq!(recorded(&recording), (3000, 3));
    let mut replay = Session::start(&["replay", recording.to_str().unwrap()]);
    replay.until("REPLAY");
    assert_eq!(expect_leaks(&replay.quit()), lines, "the replay says the same");
}

/// Quitting ends the program memlive started, and the report says what its
/// heap held then: with a leak scan if it exits when told to, and without one
/// if the signal ends it.
#[test]
fn quitting_ends_the_program_and_reports_it() {
    let dir = Dir::new("quit");
    let Some(program) = dir.program() else { return };
    for how in ["handles", "dies"] {
        let mut session = Session::start(&["run", "--", program.to_str().unwrap(), how]);
        session.terminal.write_all(b"3").unwrap();
        session.until("keeps");
        let printed = session.quit();
        if how == "handles" {
            expect_leaks(&printed);
            continue;
        }
        let end =
            "which was killed by SIGTERM (15):\n  3.0 KiB in 4 blocks still live; no leak scan: SIGTERM ended it\n";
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
    let mut viewer = Session::start(&["view", "--record", recording.to_str().unwrap(), socket.to_str().unwrap()]);
    viewer.until("2.9 KiB in 3 blocks leaked");
    expect_leaks(&viewer.quit());
    assert_eq!(recorded(&recording), (3000, 3));
}
