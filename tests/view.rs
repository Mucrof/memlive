//! `memlive view`, with the interface on a terminal of the test's: what it says
//! once serve went away, and how it leaves. And `memlive serve --stdio`: its
//! streams carry the wire and nothing else, and a program it starts ends with
//! the viewer.
#![cfg(feature = "collect")]

use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use mlv_format::wire::{self, Hello, ToViewer};
use mlv_testkit::terminal::Terminal;

const MEMLIVE: &str = env!("CARGO_BIN_EXE_memlive");

/// How long what a test waits for may take.
const PATIENCE: Duration = Duration::from_secs(40);

/// A directory of the test's own, removed when dropped. Anyone may make files in
/// it: as root, memlive makes its own as the user who ran sudo.
struct Dir(PathBuf);

impl Dir {
    fn new(what: &str) -> Dir {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("memlive-view-{what}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).expect("a directory");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o1777)).expect("a directory for anyone");
        Dir(dir)
    }

    fn file(&self, name: &str) -> String {
        self.0.join(name).to_str().expect("a path in UTF-8").to_string()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A program that does nothing for ten minutes and a bit, found by that bit. It
/// is killed when dropped, if the test failed to have it stopped.
struct Sleeper(String);

impl Sleeper {
    fn new(nth: u32) -> Sleeper {
        Sleeper(format!("600.{}{nth}", std::process::id()))
    }

    /// The processes that run it, or are about to.
    fn pids(&self) -> Vec<u32> {
        let processes = std::fs::read_dir("/proc").expect("/proc").flatten();
        let pids = processes.filter_map(|p| p.file_name().to_str()?.parse().ok());
        pids.filter(|pid| {
            let args = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            args.starts_with(b"sleep\0") && args.split(|&b| b == 0).any(|a| a == self.0.as_bytes())
        })
        .collect()
    }

    fn until(&self, runs: bool) {
        let deadline = Instant::now() + PATIENCE;
        while self.pids().is_empty() == runs {
            assert!(Instant::now() < deadline, "sleep {} runs: {:?}", self.0, self.pids());
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Sleeper {
    fn drop(&mut self) {
        for pid in self.pids() {
            // SAFETY: plain signal delivery, to a pid that is never 0.
            unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
        }
    }
}

/// `memlive serve --stdio ARGS`, with the test as its viewer.
struct Serve {
    serve: Child,
    requests: Option<ChildStdin>,
    answers: ChildStdout,
}

impl Drop for Serve {
    fn drop(&mut self) {
        let _ = self.serve.kill();
        let _ = self.serve.wait();
    }
}

impl Serve {
    fn start(args: &[&str]) -> Serve {
        let mut serve = Command::new(MEMLIVE)
            .args(["serve", "--stdio"])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("starting memlive serve");
        let (requests, answers) = (serve.stdin.take(), serve.stdout.take().expect("a pipe"));
        Serve { serve, requests, answers }
    }

    /// Its greeting.
    fn hello(&mut self) -> Hello {
        match wire::read_greeting(&mut self.answers) {
            Ok(ToViewer::Hello(hello)) => hello,
            other => panic!("no greeting: {other:?}"),
        }
    }

    fn go_ahead(&mut self) {
        wire::write_frame(self.requests.as_mut().expect("not closed"), &wire::go_ahead()).expect("serve listens");
    }

    /// Leaves, and reads all that still comes, whose frames must be whole but
    /// for the last. Gives how serve ended and what it said.
    fn leave(mut self) -> (ExitStatus, String) {
        drop(self.requests.take());
        loop {
            match wire::read_frame::<ToViewer>(&mut self.answers) {
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => break,
                Err(e) => panic!("something else is on the wire: {e}"),
            }
        }
        let mut said = String::new();
        self.serve.stderr.take().expect("a pipe").read_to_string(&mut said).expect("what serve said");
        (self.serve.wait().expect("serve's end"), said)
    }
}

/// Nothing is on serve's standard output but the wire: not what the program
/// prints on either of its streams. The program runs once the viewer has agreed
/// to the version it was greeted with, not before, and no longer than the
/// viewer stays.
#[test]
fn standard_output_carries_the_wire_and_nothing_else() {
    let sleeper = Sleeper::new(1);
    let script = format!("echo printed; echo printed >&2; exec sleep {}", sleeper.0);
    let mut serve = Serve::start(&["--", "sh", "-c", &script]);
    let hello = serve.hello();
    assert_eq!((hello.version, hello.processes), (wire::VERSION, 1));
    std::thread::sleep(Duration::from_millis(500));
    assert!(sleeper.pids().is_empty(), "the program runs before the viewer agreed");
    serve.go_ahead();
    let process = loop {
        match wire::read_frame::<ToViewer>(&mut serve.answers).expect("a frame") {
            ToViewer::Process(process) => break process,
            ToViewer::Events { .. } | ToViewer::Warning { .. } => {}
            other => panic!("{other:?}"),
        }
    };
    assert!(process.launched && process.cmdline.contains("echo printed"), "{process:?}");
    sleeper.until(true);
    std::thread::sleep(Duration::from_millis(500));
    let (status, said) = serve.leave();
    assert!(status.success(), "{status}: {said}");
    assert!(!said.contains("printed"), "{said}");
    sleeper.until(false);
}

/// A viewer of another version leaves at the greeting: the program it asked for
/// must not have run for a moment. Serve says so.
#[test]
fn nothing_is_started_for_a_viewer_that_leaves_at_the_greeting() {
    let dir = Dir::new("left");
    let ran = dir.file("ran");
    let mut serve = Serve::start(&["--", "touch", &ran]);
    serve.hello();
    let (status, said) = serve.leave();
    assert!(status.success() && said.contains("touch was never started"), "{status}: {said}");
    assert!(!Path::new(&ran).exists());
}

/// What the program prints is kept where the user asks, on either stream.
#[test]
fn the_programs_output_goes_to_a_file() {
    let dir = Dir::new("output");
    let file = dir.file("output");
    let mut serve = Serve::start(&["--program-output", &file, "--", "sh", "-c", "echo to one; echo to the other >&2"]);
    serve.hello();
    serve.go_ahead();
    let deadline = Instant::now() + PATIENCE;
    let printed = loop {
        let printed = std::fs::read_to_string(&file).unwrap_or_default();
        if printed.lines().count() == 2 || Instant::now() > deadline {
            break printed;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(printed, "to one\nto the other\n");
    let (status, said) = serve.leave();
    assert!(status.success(), "{status}: {said}");
}

/// A terminal changes bytes on their way, as ssh's -t makes one: serve refuses
/// it rather than garble the wire.
#[test]
fn serve_refuses_a_terminal() {
    let mut cmd = Command::new(MEMLIVE);
    cmd.args(["serve", "--stdio", "--", "true"]);
    let mut serve = Terminal::start(&mut cmd, (200, 10), PATIENCE);
    let status = serve.status();
    let text = serve.screen.text();
    assert!(!status.success() && text.contains("standard input is a terminal"), "{status}: {text}");
}

/// The interface of `memlive view ARGS`, in a terminal of its own.
fn view(dir: &Dir, args: &[&str]) -> Terminal {
    let mut cmd = Command::new(MEMLIVE);
    cmd.arg("view").args(args);
    cmd.env("MEMLIVE_GRAPHICS", "off").env("TERM", "xterm-256color").env("XDG_RUNTIME_DIR", &dir.0);
    Terminal::start(&mut cmd, (160, 40), PATIENCE)
}

/// Where `text` first is in what a program wrote to its terminal.
fn at(written: &[u8], text: &str) -> usize {
    let found = written.windows(text.len()).position(|w| w == text.as_bytes());
    found.unwrap_or_else(|| panic!("{text:?} was never written:\n{}", String::from_utf8_lossy(written)))
}

/// What `memlive export` gives of `recording`, which must be whole: finished,
/// with its index.
fn exported(recording: &str) -> String {
    let export = Command::new(MEMLIVE)
        .args(["export", recording, "--format", "jsonl", "-o", "-"])
        .output()
        .expect("starting memlive export");
    let said = String::from_utf8_lossy(&export.stderr);
    assert!(export.status.success() && !said.contains("recovered"), "{said}");
    String::from_utf8_lossy(&export.stdout).into_owned()
}

/// When the connection goes, the viewer says why, and that the view is no
/// longer live. What was collected stays to be looked at, and to be kept: the
/// recording has the reason too. `serve` is told to end, as a machine that shuts
/// down tells it; the program it started ends with it.
fn loses_its_connection(sleeper: &Sleeper, serve: u32, mut view: Terminal, recording: &str, why: &str) {
    // The first mappings come a moment after the interface shows.
    view.until_text("LIVE");
    view.write(b"2");
    view.until_text("r-xp");
    // SAFETY: plain signal delivery to a process the test started.
    assert_eq!(unsafe { libc::kill(serve as libc::pid_t, libc::SIGTERM) }, 0);
    view.until_text(&format!("{why}: nothing more will come"));
    view.until_text("COLLECTION ENDED");
    sleeper.until(false);
    assert!(view.screen.text().contains("r-xp"), "{}", view.screen.text());
    view.write(b"q");
    view.ends();
    assert!(exported(recording).contains(why), "the recording has no word of it");
}

#[test]
fn a_serve_that_goes_away_is_said_and_what_was_seen_is_kept() {
    let (dir, sleeper) = (Dir::new("away"), Sleeper::new(5));
    let (recording, socket) = (dir.file("seen.mlvr"), dir.file("sock"));
    let mut serve = serve_at(&socket, &sleeper);
    let view = view(&dir, &["--record", &recording, &socket]);
    loses_its_connection(&sleeper, serve.0.id(), view, &recording, "memlive serve went away");
    assert!(serve.0.wait().expect("serve's end").success());
}

/// Told to end by a signal, as by a terminal that closes, the viewer leaves as
/// when its user quits: it gives the terminal back, finishes its recording and
/// closes the connection, which ends serve and the program.
#[test]
fn a_signal_ends_the_view_as_quitting_does() {
    for signal in [libc::SIGTERM, libc::SIGHUP] {
        let (dir, sleeper) = (Dir::new(&format!("signal-{signal}")), Sleeper::new(60 + signal as u32));
        let (recording, socket) = (dir.file("seen.mlvr"), dir.file("sock"));
        let mut serve = serve_at(&socket, &sleeper);
        let mut view = view(&dir, &["--record", &recording, &socket]);
        view.until_text("LIVE");
        sleeper.until(true);
        // SAFETY: plain signal delivery to our own child.
        assert_eq!(unsafe { libc::kill(view.program.id() as libc::pid_t, signal) }, 0);
        view.ends();
        sleeper.until(false);
        assert!(serve.0.wait().expect("serve's end").success());
        at(&view.written, "\x1b[?1049l");
        exported(&recording);
    }
}

/// `memlive serve` on `socket`, where it listens once this returns, with
/// `sleeper` to start.
fn serve_at(socket: &str, sleeper: &Sleeper) -> Ended {
    let mut cmd = Command::new(MEMLIVE);
    cmd.args(["serve", "--socket", socket, "--", "sleep", &sleeper.0]);
    let streams = cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    let serve = Ended(streams.spawn().expect("starting memlive serve"));
    let deadline = Instant::now() + PATIENCE;
    while !Path::new(socket).exists() {
        assert!(Instant::now() < deadline, "serve never listened");
        std::thread::sleep(Duration::from_millis(20));
    }
    serve
}

/// A process killed when dropped, if the test failed before it ended.
struct Ended(Child);

impl Drop for Ended {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
