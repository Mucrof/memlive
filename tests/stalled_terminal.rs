//! A terminal that stops reading, as when the connection under it goes quiet,
//! holds nobody up. The program that memlive watches runs on, whether memlive
//! launched it, attached to it (as root) or shows it through `memlive view`. A
//! signal ends memlive as it does elsewhere. Quitting waits for the terminal,
//! which would be left as the interface had it, but no longer for anything
//! else. `memlive record`, which prints as it goes, ends on a signal too.
#![cfg(feature = "collect")]

use std::fs::File;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use mlv_testkit::terminal::Terminal;
use mlv_testkit::{Need, is_root, programs, skip};

const MEMLIVE: &str = env!("CARGO_BIN_EXE_memlive");

/// How long what a test waits for may take on a slow machine.
const PATIENCE: Duration = Duration::from_secs(120);

/// More blocks than a program gets to allocate and free once memlive takes no
/// more of its events: the buffers between the two are full before.
const NOT_BUFFERED: u64 = 4_000_000;

/// A directory of the test's own, removed when dropped. Anyone may make files in
/// it: as root, memlive makes its own as the user who ran sudo.
struct Dir(PathBuf);

impl Dir {
    fn new(what: &str) -> Dir {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("memlive-stalled-{what}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).expect("a directory");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o1777)).expect("a directory for anyone");
        Dir(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A process killed when dropped.
struct Killed(Child);

impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// What the program that allocates says, in a file.
struct Said(PathBuf);

impl Said {
    /// How many blocks the program had so far.
    fn blocks(&self) -> u64 {
        let text = std::fs::read_to_string(&self.0).unwrap_or_default();
        let whole = text.rfind('\n').map_or("", |end| &text[..end]);
        whole.lines().last().map_or(0, |line| line.parse().expect("a number"))
    }

    /// Waits until the program has had `more` blocks from now on. A slow machine
    /// takes minutes for all of them, so only a hundredth has to come within
    /// `PATIENCE`: a program that memlive holds up does not get that far.
    fn goes_on_for(&self, more: u64, when: &str) {
        let from = self.blocks();
        for part in 1..=100 {
            let deadline = Instant::now() + PATIENCE;
            while self.blocks() < from + more * part / 100 {
                assert!(Instant::now() < deadline, "{when}, the program stopped after {} blocks", self.blocks() - from);
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

/// `memlive ARGS` in a terminal of its own, once it shows a program that runs.
fn memlive(args: &[&str]) -> Terminal {
    let mut cmd = Command::new(MEMLIVE);
    cmd.args(args).env("MEMLIVE_GRAPHICS", "off").env("TERM", "xterm-256color");
    // SAFETY: plain system calls between fork and exec.
    unsafe {
        cmd.pre_exec(|| match libc::setsid() != -1 && libc::ioctl(0, libc::TIOCSCTTY, 0) != -1 {
            true => Ok(()),
            false => Err(std::io::Error::last_os_error()),
        });
    }
    let mut terminal = Terminal::start(&mut cmd, (120, 40), PATIENCE);
    terminal.until_text("LIVE");
    terminal
}

/// Waits until memlive has ended, without reading its terminal.
fn ends_unread(terminal: &mut Terminal) {
    let deadline = Instant::now() + PATIENCE;
    let status = loop {
        if let Some(status) = terminal.program.try_wait().expect("memlive's end") {
            break status;
        }
        assert!(Instant::now() < deadline, "memlive did not end");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(status.success(), "{status}");
}

/// What memlive wrote since its interface gave the terminal back, which it must
/// have done.
fn after_the_interface(terminal: &mut Terminal) -> String {
    terminal.read();
    let written = String::from_utf8_lossy(&terminal.written);
    let (_, after) = written.rsplit_once("\x1b[?1049l").expect("the terminal is not given back");
    after.to_string()
}

fn tell_to_end(terminal: &Terminal) {
    // SAFETY: plain signal delivery to our own child, not waited for yet.
    assert_eq!(unsafe { libc::kill(terminal.program.id() as libc::pid_t, libc::SIGTERM) }, 0);
}

/// SIGTERM ends memlive while its terminal reads nothing. Read on later, the
/// terminal finds itself given back, with what memlive said at the end.
#[test]
fn a_launched_program_runs_on() {
    let Some(program) = programs::allocates() else { return };
    let dir = Dir::new("run");
    let said = Said(dir.0.join("said"));
    let mut terminal = memlive(&["run", "--program-output", said.0.to_str().unwrap(), "--", program]);
    terminal.stop_reading();
    said.goes_on_for(NOT_BUFFERED, "on a terminal that does not read");
    tell_to_end(&terminal);
    ends_unread(&mut terminal);
    let report = after_the_interface(&mut terminal);
    assert!(report.contains("allocations"), "{report:?}");
}

#[test]
fn a_program_seen_through_view_runs_on() {
    let Some(program) = programs::allocates() else { return };
    let dir = Dir::new("view");
    let said = Said(dir.0.join("said"));
    let output = said.0.to_str().unwrap();
    let mut terminal = memlive(&["view", "--", MEMLIVE, "serve", "--stdio", "--program-output", output, "--", program]);
    terminal.stop_reading();
    said.goes_on_for(NOT_BUFFERED, "on a terminal that does not read");
    tell_to_end(&terminal);
    ends_unread(&mut terminal);
    // Without a report: the program had not ended when `view` left.
    after_the_interface(&mut terminal);
}

/// A program that memlive attached to runs on, also once memlive has gone.
#[test]
fn an_attached_program_runs_on() {
    if !is_root() {
        return skip(Need::Root, "the agent is loaded into a running program as root");
    }
    let Some(program) = programs::allocates() else { return };
    let dir = Dir::new("attach");
    let said = Said(dir.0.join("said"));
    let output = File::create(&said.0).expect("a file for the program");
    let running = Command::new(program).stdin(Stdio::null()).stdout(output).spawn().expect("starting the program");
    let running = Killed(running);
    let mut terminal = memlive(&["attach", "--alloc-via", "agent", &running.0.id().to_string()]);
    // Only the agent has the program wait for memlive, not uprobes.
    let maps = std::fs::read_to_string(format!("/proc/{}/maps", running.0.id())).expect("the program's mappings");
    assert!(maps.contains("memlive-agent"), "the agent is not in the program");
    terminal.stop_reading();
    said.goes_on_for(NOT_BUFFERED, "on a terminal that does not read");
    tell_to_end(&terminal);
    ends_unread(&mut terminal);
    after_the_interface(&mut terminal);
    said.goes_on_for(NOT_BUFFERED, "after memlive ended");
}

/// Its user having quit, memlive stops the program, and waits for the terminal
/// alone. The terminal is given back once it reads again.
#[test]
fn quitting_waits_for_the_terminal() {
    let Some(program) = programs::allocates() else { return };
    let dir = Dir::new("quit");
    let said = Said(dir.0.join("said"));
    let mut terminal = memlive(&["run", "--program-output", said.0.to_str().unwrap(), "--", program]);
    let children = format!("/proc/{0}/task/{0}/children", terminal.program.id());
    let runs = || std::fs::read_to_string(&children).is_ok_and(|c| !c.trim().is_empty());
    assert!(runs(), "memlive has no child");
    terminal.stop_reading();
    terminal.write(b"q");
    let deadline = Instant::now() + PATIENCE;
    while runs() {
        assert!(Instant::now() < deadline, "the program still runs");
        std::thread::sleep(Duration::from_millis(20));
    }
    // Well past the time after which it gives up when told to leave.
    std::thread::sleep(Duration::from_secs(3));
    assert!(terminal.program.try_wait().expect("memlive's state").is_none(), "memlive left the terminal as it was");
    terminal.ends();
    let report = after_the_interface(&mut terminal);
    assert!(report.contains("allocations"), "{report:?}");
}

/// A flight recorder says when it has saved something, and waits for a terminal
/// that does not read. Told to end, it waits no more.
#[test]
fn a_recording_ends_on_a_signal() {
    let Some(program) = programs::allocates() else { return };
    let dir = Dir::new("record");
    let recording = dir.0.join("saved.mlvr");
    let mut cmd = Command::new(MEMLIVE);
    cmd.args(["record", "--keep-last", "5s", "--after", "100ms", "-o"]).arg(&recording).args(["--", program]);
    let mut terminal = Terminal::start(&mut cmd, (120, 40), PATIENCE);
    terminal.until_text("to save now: kill -USR1");
    terminal.stop_reading();
    let pid = terminal.program.id();
    // SAFETY: plain signal delivery to our own child, not waited for yet.
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGUSR1) }, 0);
    // In a write to its terminal: the first number is the call's.
    let write = format!("{} 0x2 ", libc::SYS_write);
    let deadline = Instant::now() + PATIENCE;
    while !std::fs::read_to_string(format!("/proc/{pid}/syscall")).is_ok_and(|call| call.starts_with(&write)) {
        assert!(Instant::now() < deadline, "memlive does not wait for its terminal");
        std::thread::sleep(Duration::from_millis(20));
    }
    tell_to_end(&terminal);
    ends_unread(&mut terminal);
}
