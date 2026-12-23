//! The child processes of a program that memlive starts with `-f`, as the
//! interface shows them.
#![cfg(feature = "collect")]

use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use mlv_testkit::terminal::{Screen, Terminal};
use mlv_testkit::{Need, is_root, skip};

const MEMLIVE: &str = env!("CARGO_BIN_EXE_memlive");

/// How long what a test waits for may take.
const PATIENCE: Duration = Duration::from_secs(40);

/// A program that sleeps for as many seconds as it is told.
const SLEEPS: &str = r#"
#include <stdlib.h>
#include <unistd.h>
int main(int argc, char **argv) { return usleep(atof(argv[1]) * 1e6); }
"#;

/// That program, linked statically so that the agent cannot be in it. Its file is
/// removed when this is dropped.
struct Sleeps(PathBuf);

impl Drop for Sleeps {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Builds the program for the test `what`; `None` once the test is skipped.
fn sleeps(what: &str) -> Option<Sleeps> {
    let (need, why) = if is_root() {
        (Need::User, "as root, memlive traces the children with eBPF")
    } else if !mlv_trace::agent::built_in() {
        (Need::Agent, "memlive was built without the preload agent")
    } else if Command::new("python3").args(["-c", "pass"]).status().is_err() {
        (Need::Python3, "python3 was not found")
    } else {
        let program = Sleeps(std::env::temp_dir().join(format!("memlive-sleeps-{what}-{}", std::process::id())));
        let source = program.0.with_extension("c");
        std::fs::write(&source, SLEEPS).unwrap();
        let built = Command::new("gcc").args(["-static", "-o"]).arg(&program.0).arg(&source).status();
        std::fs::remove_file(&source).unwrap();
        if built.is_ok_and(|s| s.success()) {
            return Some(program);
        }
        (Need::StaticLibc, "gcc could not build a static program")
    };
    skip(need, why);
    None
}

/// `memlive run -f` on a Python program that starts `child` for so many
/// `seconds`. Python does not fork, so the agent has no word of the child.
fn memlive(child: &Sleeps, seconds: &str) -> Terminal {
    let script = "import subprocess, sys, time; time.sleep(0.5); subprocess.run(sys.argv[1:]); time.sleep(1000)";
    let mut cmd = Command::new(MEMLIVE);
    cmd.args(["run", "-f", "--", "python3", "-c", script]).arg(&child.0).arg(seconds);
    cmd.env("MEMLIVE_GRAPHICS", "off").env("TERM", "xterm-256color");
    Terminal::start(&mut cmd, (160, 40), PATIENCE)
}

/// What memlive printed since its interface gave the terminal back.
fn report(terminal: &mut Terminal) -> String {
    terminal.ends();
    let written = String::from_utf8_lossy(&terminal.written);
    written.rsplit_once("\x1b[?1049l").expect("the interface gives the terminal back").1.to_string()
}

/// The pid of the child that memlive says it follows, once it says so.
fn followed(screen: &Screen) -> Option<libc::pid_t> {
    let text = screen.text();
    let (pid, _) = text.split_once("following child process ")?.1.split_once(" (")?;
    pid.parse().ok()
}

/// The one process that `report` names as still running, after `before`.
fn goes_on(report: &str, before: &str) -> libc::pid_t {
    let named = format!("{before}, but 1 process that it started still runs: ");
    let (_, runs) = report.split_once(&named).unwrap_or_else(|| panic!("no process is named: {report}"));
    runs.split(' ').next().unwrap().parse().expect(runs)
}

/// Ends the process `pid`, which sleeps for a thousand seconds.
fn end(pid: libc::pid_t) {
    // SAFETY: a signal to a process that a test had started.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
}

/// A child whose program the agent is not in is followed all the same, and its
/// session says why its allocations are missing. It goes on when memlive ends
/// the program that started it, and memlive names it.
#[test]
fn a_child_without_the_agent_is_followed() {
    let Some(program) = sleeps("followed") else { return };
    let mut terminal = memlive(&program, "1000");
    terminal.until("the child is followed", |screen| followed(screen).is_some());
    let child = followed(&terminal.screen).unwrap();
    terminal.write(b"q");
    let report = report(&mut terminal);
    end(child);
    assert!(report.contains("allocations are not traced: the agent did not start in this program"), "{report}");
    assert!(!report.contains("not followed"), "{report}");
    assert_eq!(goes_on(&report, "memlive ended python3"), child);
}

/// So does `record`, which ends the program too.
#[test]
fn record_names_what_goes_on() {
    let recording = std::env::temp_dir().join(format!("memlive-goes-on-{}.mlvr", std::process::id()));
    // The sleep keeps the shell's output, which is to end with memlive.
    let mut memlive = Command::new(MEMLIVE)
        .args(["record", "--duration", "2s", "--program-output", "/dev/null", "-o"])
        .arg(&recording)
        .args(["--", "sh", "-c", "sleep 1000 & wait"])
        .stderr(Stdio::piped())
        .spawn()
        .expect("starting memlive");
    let mut said = String::new();
    memlive.stderr.take().unwrap().read_to_string(&mut said).unwrap();
    memlive.wait().unwrap();
    let _ = std::fs::remove_file(&recording);
    end(goes_on(&said, "memlive ended sh"));
}

/// A child that ends soon is said to have ended, not to have had no room.
#[test]
fn a_child_that_ends_soon_is_said_to_have_ended() {
    let Some(program) = sleeps("ended") else { return };
    let mut terminal = memlive(&program, "0.4");
    terminal.until_text("it ended before memlive could look at it");
    terminal.write(b"q");
    let report = report(&mut terminal);
    assert!(report.contains("1 child process was not followed, for one of these reasons"), "{report}");
}

/// memlive needs a moment to follow a child. One that has just started when memlive
/// ends has no recording, and memlive says so.
#[test]
fn a_child_without_a_recording_is_told() {
    let dir = std::env::temp_dir().join(format!("memlive-late-child-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let done = dir.join("done");
    let mut cmd = Command::new(MEMLIVE);
    cmd.args(["run", "-f", "--record"]).arg(dir.join("shell.mlvr"));
    // memlive has the time to follow the first child, but not the second one.
    cmd.args(["--", "sh", "-c", r#"sleep 1; /bin/echo; echo > "$0"; exec sleep 1000"#]).arg(&done);
    cmd.env("MEMLIVE_GRAPHICS", "off").env("TERM", "xterm-256color");
    let mut terminal = Terminal::start(&mut cmd, (160, 40), PATIENCE);
    terminal.until("the second child has ended", |_| done.exists());
    terminal.write(b"q");
    let report = report(&mut terminal);
    let files = std::fs::read_dir(&dir).unwrap().map(|file| file.unwrap().path());
    let recordings = files.filter(|path| path.extension().is_some_and(|e| e == "mlvr")).count();
    std::fs::remove_dir_all(&dir).unwrap();
    let told = report.contains("1 child process has no recording: it had just started when memlive ended");
    assert_eq!(recordings, if told { 2 } else { 3 }, "{report}");
}
