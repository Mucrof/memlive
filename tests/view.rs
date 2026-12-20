//! `memlive view`, with the interface on a terminal of the test's: on a socket,
//! and with a command that starts `memlive serve --stdio`. The streams of that
//! command carry the wire and nothing else, what it says reaches the terminal
//! while the interface does not have it, and each way for the two to end leaves
//! no program behind. Through ssh too, with a server that the test runs itself.
#![cfg(feature = "collect")]

use std::io::{ErrorKind, Read, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use mlv_format::wire::{self, Hello, ToViewer};
use mlv_testkit::terminal::Terminal;
use mlv_testkit::{Need, is_root, skip};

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

/// The interface of `memlive view ARGS`, in a terminal that is its own in every
/// respect: what asks for a password finds it as /dev/tty.
fn view(dir: &Dir, args: &[&str]) -> Terminal {
    let mut cmd = Command::new(MEMLIVE);
    cmd.arg("view").args(args);
    cmd.env("MEMLIVE_GRAPHICS", "off").env("TERM", "xterm-256color").env("XDG_RUNTIME_DIR", &dir.0);
    // SAFETY: plain system calls between fork and exec.
    unsafe {
        cmd.pre_exec(|| match libc::setsid() != -1 && libc::ioctl(0, libc::TIOCSCTTY, 0) != -1 {
            true => Ok(()),
            false => Err(std::io::Error::last_os_error()),
        });
    }
    Terminal::start(&mut cmd, (160, 40), PATIENCE)
}

/// Where `text` first is in what a program wrote to its terminal.
fn at(written: &[u8], text: &str) -> usize {
    let found = written.windows(text.len()).position(|w| w == text.as_bytes());
    found.unwrap_or_else(|| panic!("{text:?} was never written:\n{}", String::from_utf8_lossy(written)))
}

/// What the command says goes to the terminal as it comes before the interface
/// takes that, and after it gave it back, and is never drawn over it. Quitting
/// stops the program started on the other side.
#[test]
fn what_the_command_says_stays_out_of_the_interface() {
    let (dir, sleeper) = (Dir::new("said"), Sleeper::new(2));
    let script = format!(
        "echo said before >&2; (sleep 2; printf 'said\\033[31m mean\\r\\nwhile' >&2) & \
         {MEMLIVE} serve --stdio -- sleep {}; echo said after >&2",
        sleeper.0
    );
    let mut view = view(&dir, &["--", "sh", "-c", &script]);
    view.until_text("LIVE");
    view.until_text(&format!("sleep {}", sleeper.0));
    sleeper.until(true);
    // The command has said something by then, which nothing shows.
    std::thread::sleep(Duration::from_secs(3));
    view.read();
    assert!(!view.screen.text().contains("said"), "{}", view.screen.text());
    view.write(b"q");
    view.ends();
    sleeper.until(false);
    let order = ["said before", "\x1b[?1049h", "\x1b[?1049l", "said\\u{1b}[31m mean\nwhile", "said after"];
    let written = String::from_utf8_lossy(&view.written).replace("\r\n", "\n");
    let places: Vec<usize> = order.iter().map(|text| at(written.as_bytes(), text)).collect();
    assert!(places.is_sorted(), "{order:?} at {places:?}:\n{written}");
}

/// What `memlive export` gives of `recording`, which must be whole: finished,
/// with its index.
fn exported(recording: &str) -> String {
    let export = Command::new(MEMLIVE)
        .args(["export", recording, "--format", "jsonl", "-o", "-"])
        .output()
        .expect("starting memlive export");
    let said = String::from_utf8_lossy(&export.stderr);
    assert!(export.status.success() && !said.contains("was not closed properly"), "{said}");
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
    view.until_text("NO MORE DATA");
    sleeper.until(false);
    assert!(view.screen.text().contains("r-xp"), "{}", view.screen.text());
    view.write(b"q");
    view.ends();
    assert!(exported(recording).contains(why), "the recording has no word of it");
}

#[test]
fn a_command_that_ends_is_said_and_what_was_seen_is_kept() {
    let (dir, sleeper) = (Dir::new("lost"), Sleeper::new(3));
    let recording = dir.file("seen.mlvr");
    let view = view(&dir, &["--record", &recording, "--", MEMLIVE, "serve", "--stdio", "--", "sleep", &sleeper.0]);
    sleeper.until(true);
    let pid = view.program.id();
    let serve = std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children")).expect("view's children");
    let serve = serve.trim().parse().expect("one command");
    let why = "the connection to memlive serve was lost (memlive ended: interrupted, so memlive serve stopped)";
    loses_its_connection(&sleeper, serve, view, &recording, why);
}

#[test]
fn a_serve_that_goes_away_is_said_and_what_was_seen_is_kept() {
    let (dir, sleeper) = (Dir::new("away"), Sleeper::new(5));
    let (recording, socket) = (dir.file("seen.mlvr"), dir.file("sock"));
    let mut serve = serve_at(&socket, &sleeper);
    let view = view(&dir, &["--record", &recording, &socket]);
    loses_its_connection(&sleeper, serve.0.id(), view, &recording, "memlive serve has ended");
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

/// A command that fails is told with all it said, how it ended and what may
/// help. One that answers with something else is told from memlive's serve, and
/// a memlive of another version is named with both versions.
#[test]
fn a_command_that_serves_nothing_is_explained() {
    let dir = Dir::new("failed");
    let greeting = |version: u32| {
        let hello = Hello { version, monotonic_ns: 1, follows: false, processes: 1 };
        let file = dir.file(&format!("greeting-{version}"));
        std::fs::write(&file, wire::encode_frame(&ToViewer::Hello(hello)).expect("a frame")).expect("a file");
        file
    };
    let (older, newer) = (greeting(wire::VERSION - 1), greeting(wire::VERSION + 1));
    let versions = |theirs: u32| format!("uses version {theirs} of the protocol, this side version {}", wire::VERSION);
    let sudo = "echo 'sudo: a password is required' >&2; exit 1";
    let blank = format!("echo; exec {MEMLIVE} serve --stdio -- true");
    let cases: &[(&[&str], &[&str])] = &[
        (
            &["sh", "-c", sudo],
            &[
                "sudo: a password is required\n",
                "sh ended with exit status 1 before memlive could collect",
                "can't ask",
            ],
        ),
        (&["sh", "-c", "kill -9 $$"], &["sh was ended by signal 9 before memlive could collect"]),
        (&["sh", "-c", "echo Welcome to the machine; cat"], &["starts with: Welcome to the machine\n", ".bashrc"]),
        (&["sh", "-c", &blank], &["did not return an answer", "true was never started"]),
        (&["cat", &older], &[&versions(wire::VERSION - 1), "the other side is older"]),
        (&["cat", &newer], &[&versions(wire::VERSION + 1), "this side is older"]),
        (&["/nowhere/such-a-program"], &["such-a-program: command not found"]),
        (&["ssh", "box", MEMLIVE, "serve", "1234"], &["Add --stdio after serve"]),
        (&[MEMLIVE, "serve", "--stdio", "such-a-program"], &["such-a-program: command not found\n"]),
    ];
    for (command, says) in cases {
        let output = Command::new(MEMLIVE)
            .args(["view", "--"])
            .args(*command)
            .stdin(Stdio::null())
            .output()
            .expect("starting memlive view");
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success() && output.stdout.is_empty(), "{command:?}: {}\n{said}", output.status);
        for what in *says {
            assert!(said.contains(what), "{command:?} does not say {what:?}:\n{said}");
        }
    }
}

/// Writes `text` to `name` in `dir`, for its owner alone, as ssh wants it.
fn private(dir: &Dir, name: &str, text: &str) {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(dir.0.join(name));
    file.and_then(|mut f| f.write_all(text.as_bytes())).expect("a file");
}

/// A program on another machine, as far as ssh knows: its client asks for the
/// host's key to be confirmed and for the key's passphrase, on the terminal,
/// before the interface takes that, and its server runs `memlive serve --stdio`
/// as it runs any command. The server is the test's own, with keys of its own,
/// and the client reads none of the user's files.
#[test]
fn a_program_is_watched_through_ssh() {
    const SSHD: &str = "/usr/sbin/sshd";
    if is_root() {
        return skip(Need::User, "sshd lets a user in who runs it, and root only as the system's settings say");
    }
    let installed = |program: &str| Command::new(program).arg("-V").stderr(Stdio::null()).status().is_ok();
    if !installed("ssh") || !Path::new(SSHD).exists() {
        return skip(Need::Ssh, "ssh and /usr/sbin/sshd (the openssh-server package) carry the connection");
    }
    let (dir, sleeper) = (Dir::new("ssh"), Sleeper::new(4));
    let key = |name: &str, passphrase: &str| {
        let made = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", passphrase, "-C", "a test", "-f", &dir.file(name)])
            .status();
        assert!(made.expect("starting ssh-keygen").success());
    };
    key("host", "");
    key("user", "open sesame");
    private(
        &dir,
        "sshd_config",
        &format!(
            "HostKey {}\nAuthorizedKeysFile {}\nStrictModes no\nUsePAM no\nPidFile none\n",
            dir.file("host"),
            dir.file("user.pub")
        ),
    );
    private(
        &dir,
        "ssh_config",
        &format!(
            "Host box\n IdentityFile {}\n IdentitiesOnly yes\n IdentityAgent none\n UserKnownHostsFile {}\n \
             GlobalKnownHostsFile /dev/null\n StrictHostKeyChecking ask\n ProxyCommand {SSHD} -i -f {} -E {}\n",
            dir.file("user"),
            dir.file("known_hosts"),
            dir.file("sshd_config"),
            dir.file("sshd.log")
        ),
    );
    let config = dir.file("ssh_config");
    let mut view =
        view(&dir, &["--", "ssh", "-F", &config, "box", MEMLIVE, "serve", "--stdio", "--", "sleep", &sleeper.0]);
    let log = || std::fs::read_to_string(dir.file("sshd.log")).unwrap_or_default();
    for (asked, answer) in [("continue connecting", "yes\r"), ("passphrase for key", "open sesame\r")] {
        let seen = view.shows_within(PATIENCE, |screen| screen.text().contains(asked));
        assert!(seen, "never asked {asked:?}:\n{}\nsshd: {}", view.screen.text(), log());
        assert!(sleeper.pids().is_empty());
        view.write(answer.as_bytes());
    }
    let live = view.shows_within(PATIENCE, |screen| screen.text().contains("LIVE"));
    assert!(live, "never live:\n{}\nsshd: {}", view.screen.text(), log());
    view.until_text(&format!("sleep {}", sleeper.0));
    sleeper.until(true);
    view.write(b"q");
    view.ends();
    sleeper.until(false);
}
