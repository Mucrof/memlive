//! A program that `memlive record` starts runs as it does alone: with the input, the
//! output and the terminal that memlive was started with. memlive ends as the program
//! does.
#![cfg(feature = "collect")]

use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use mlv_core::ExitInfo;
use mlv_format::wire;
use mlv_testkit::terminal::Terminal;
use mlv_testkit::{Need, skip};

const MEMLIVE: &str = env!("CARGO_BIN_EXE_memlive");

/// How long a test waits for what is to happen.
const PATIENCE: Duration = Duration::from_secs(30);

/// What memlive says when the program goes on after Ctrl-C.
const OFFER: &str = "To end the program now, press Ctrl-C again within 10 seconds";

/// A directory of the test's own, removed when dropped. Anyone may write in it:
/// as root, memlive writes its files as the user who ran sudo.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("memlive-foreground-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o1777)).unwrap();
        Dir(dir)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    /// A copy of the shell, which belongs to no package: a crash reporter such as
    /// Ubuntu's apport then writes no report of its crash. `cp` makes it. If this process
    /// did, what the other tests start meanwhile would have the copy open for writing
    /// until it executes, and the kernel executes no such file (ETXTBSY).
    fn shell(&self) -> PathBuf {
        let shell = self.file("shell");
        assert!(Command::new("cp").arg("/bin/sh").arg(&shell).status().unwrap().success());
        shell
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A memlive that is killed when dropped. Its program ends then too: it reads from a
/// pipe of the test's, or ends by itself.
struct Reap(Child);

impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// `memlive record OPTIONS -o PATH -- PROGRAM`.
fn record<S: AsRef<OsStr>>(options: &[&str], path: &Path, program: &[S]) -> Command {
    let mut cmd = Command::new(MEMLIVE);
    cmd.arg("record").args(options).arg("-o").arg(path).arg("--").args(program);
    cmd
}

/// `memlive record` of a shell that runs `script`, with `argument` as its $0, once the
/// shell has printed "ready". memlive leads the session of a terminal of its own.
fn in_terminal(options: &[&str], path: &Path, script: &str, argument: &Path) -> Terminal {
    let program = [OsStr::new("sh"), OsStr::new("-c"), OsStr::new(script), argument.as_os_str()];
    let mut memlive = start(&mut record(options, path, &program));
    until_printed(&mut memlive, "ready");
    memlive
}

/// Waits until the program has printed `line`. memlive prints the program's command
/// line, which holds the same word.
fn until_printed(memlive: &mut Terminal, line: &str) {
    memlive.until(line, |screen| screen.text().lines().any(|l| l.trim_start_matches("^C") == line));
}

/// Runs `cmd` as the leader of a session of its own, in a terminal that types SIGINT and
/// SIGQUIT to it.
fn start(cmd: &mut Command) -> Terminal {
    // SAFETY: only system calls between fork and exec.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            // The tests may be a shell's job in the background, where these are
            // ignored.
            libc::signal(libc::SIGINT, libc::SIG_DFL);
            libc::signal(libc::SIGQUIT, libc::SIG_DFL);
            Ok(())
        });
    }
    Terminal::start(cmd, (250, 60), PATIENCE)
}

/// All that a terminal was sent.
fn written(terminal: &Terminal) -> String {
    String::from_utf8_lossy(&terminal.written).into_owned()
}

/// How the program ended, as the recording at `path` says. The recording must be whole.
fn recorded_end(path: &Path) -> Option<ExitInfo> {
    let reader = mlv_format::Reader::open(path).unwrap_or_else(|e| panic!("{e:#}"));
    assert!(!reader.was_recovered() && reader.holes().is_empty(), "the recording is not whole");
    let mut player = mlv_format::Player::new(reader);
    player.seek_index(player.total_events()).unwrap();
    player.model().exited()
}

fn sleep(ms: u64) {
    std::thread::sleep(Duration::from_millis(ms));
}

/// The program reads what memlive was given to read, and prints where memlive was to
/// print. memlive says what it has to say on standard error, and how it records before
/// the program says anything.
#[test]
fn the_program_keeps_its_input_and_its_output() {
    let dir = Dir::new("pipes");
    let script = "read line; echo \"got $line\"; echo trouble >&2; exit 3";
    for output in [None, Some(dir.file("output"))] {
        let mut cmd = Command::new(MEMLIVE);
        cmd.arg("record").arg("-o").arg(dir.file("r.mlvr"));
        if let Some(output) = &output {
            cmd.arg("--program-output").arg(output);
        }
        cmd.args(["--", "sh", "-c", script]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut memlive = cmd.spawn().unwrap();
        memlive.stdin.take().unwrap().write_all(b"a line\n").unwrap();
        let done = memlive.wait_with_output().unwrap();
        let (printed, said) = (String::from_utf8_lossy(&done.stdout), String::from_utf8_lossy(&done.stderr));
        assert_eq!(done.status.code(), Some(3), "{said}");
        assert!(said.contains("the program exited with code 3\n"), "{said}");
        let (opening, rest) = said.split_once("Press Ctrl-C to interrupt the program\n").expect(&said);
        assert!(opening.starts_with("recording pid "), "{said}");
        match output {
            None => {
                assert_eq!(printed, "got a line\n");
                assert!(rest.starts_with("trouble\n"), "{said}");
            }
            Some(output) => {
                assert_eq!(printed, "");
                assert_eq!(std::fs::read_to_string(output).unwrap(), "got a line\ntrouble\n");
                assert!(!said.contains("\ntrouble\n"), "{said}");
            }
        }
    }
}

/// A pipe on either side of memlive ends as it does with the program alone: once the
/// program lets go of it, although the program and memlive go on.
#[test]
fn a_pipe_ends_when_the_program_lets_go_of_it() {
    let dir = Dir::new("let-go");
    let script = "echo out; exec <&- >&-; until [ -e \"$0\" ]; do sleep 0.05; done";
    let go = dir.file("go");
    let program = [OsStr::new("sh"), OsStr::new("-c"), OsStr::new(script), go.as_os_str()];
    let mut cmd = record(&["--duration", "20s"], &dir.file("r.mlvr"), &program);
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    let started = Instant::now();
    let mut memlive = Reap(cmd.spawn().unwrap());
    let mut printed = String::new();
    memlive.0.stdout.take().unwrap().read_to_string(&mut printed).unwrap();
    assert_eq!(printed, "out\n");
    let mut input = memlive.0.stdin.take().unwrap();
    while input.write_all(b"more\n").is_ok() {
        sleep(10);
    }
    let took = started.elapsed();
    assert!(took < Duration::from_secs(10), "the pipes ended with memlive only, after {took:?}");
    assert!(memlive.0.try_wait().unwrap().is_none(), "memlive ended with the pipes");
    std::fs::write(&go, b"").unwrap();
    assert!(memlive.0.wait().unwrap().success());
}

/// memlive exits with the program's exit status, or ends by the signal that ended the
/// program. It writes no core file then: that would replace the program's.
#[test]
fn memlive_ends_as_the_program_does() {
    let dir = Dir::new("status");
    let shell = dir.shell();
    let ends = |script: &str| -> ExitStatus {
        let program = [shell.as_os_str(), OsStr::new("-c"), OsStr::new(script)];
        record(&[], &dir.file("r.mlvr"), &program).stdin(Stdio::null()).output().unwrap().status
    };
    for code in [0, 3, 255] {
        assert_eq!(ends(&format!("exit {code}")).code(), Some(code));
    }
    for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGSEGV, libc::SIGKILL] {
        let status = ends(&format!("kill -{signal} $$"));
        assert_eq!(status.signal(), Some(signal), "{status}");
        assert!(!status.core_dumped(), "{status}");
    }
}

/// Errors of memlive's own have the statuses that `env` and `timeout` give theirs.
#[test]
fn memlives_own_errors_are_told_apart() {
    let dir = Dir::new("errors");
    let recording = dir.file("r.mlvr");
    let ends = |cmd: &mut Command| {
        let done = cmd.stdin(Stdio::null()).output().unwrap();
        (done.status.code(), String::from_utf8_lossy(&done.stderr).into_owned())
    };
    let (closed, script) = (dir.file("closed"), dir.file("script"));
    std::fs::write(&closed, "#!/bin/sh\n").unwrap();
    std::fs::write(&script, "#!/nowhere/interpreter\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let missing = dir.file("missing");
    let refused = [
        (OsStr::new("no-such-program"), 127, "Error: no-such-program: command not found\n"),
        (missing.as_os_str(), 127, "missing: No such file or directory"),
        (script.as_os_str(), 127, "cannot start the program: No such file or directory"),
        (closed.as_os_str(), 126, "closed: Permission denied"),
        (dir.0.as_os_str(), 126, ": it is a directory\n"),
    ];
    for (program, status, why) in refused {
        let (code, said) = ends(&mut record(&[], &recording, &[program]));
        assert!(code == Some(status) && said.contains(why), "{program:?}: {code:?}, {said}");
    }
    let nowhere = dir.file("none/r.mlvr");
    let (code, said) = ends(&mut record(&[], &nowhere, &["true"]));
    assert!(code == Some(125) && said.contains("cannot start the recording at"), "{code:?}, {said}");
    let (code, said) = ends(&mut record(&["--no-such-option"], &recording, &["true"]));
    assert!(code == Some(125) && said.contains("--no-such-option"), "{code:?}, {said}");
    // The recording of a process that memlive did not start has no such rule.
    let (code, said) = ends(Command::new(MEMLIVE).args(["record", "-p", "999999999", "-o"]).arg(&recording));
    assert!(code == Some(1), "{code:?}, {said}");
    let (code, said) = ends(Command::new(MEMLIVE).args(["record", "-p", "1", "--no-such-option"]));
    assert!(code == Some(2), "{code:?}, {said}");
}

/// Ctrl-C reaches the program from the terminal, and memlive records until the program
/// has ended, however long it takes to shut down.
#[test]
fn ctrl_c_lets_the_program_end_by_itself() {
    let dir = Dir::new("ctrl-c");
    let recording = dir.file("r.mlvr");
    let script = "trap 'sleep 1.5; echo bye; exit 4' INT; echo ready; while :; do sleep 0.1; done";
    let mut memlive = in_terminal(&[], &recording, script, &dir.0);
    memlive.write(b"\x03");
    let status = memlive.status();
    let said = written(&memlive);
    assert_eq!(status.code(), Some(4), "{said}");
    assert!(said.contains("bye\r\n") && !said.contains(OFFER), "{said}");
    assert_eq!(recorded_end(&recording).and_then(|e| e.code), Some(4));
}

/// A program that goes on after Ctrl-C is ended by another one, but only once memlive
/// has said so. The first ones may come in a row: some programs ask for that.
#[test]
fn a_program_that_ignores_ctrl_c_is_ended_by_the_next_one() {
    let dir = Dir::new("ignored");
    let recording = dir.file("r.mlvr");
    let mut memlive = in_terminal(&[], &recording, "trap '' INT; echo ready; exec sleep 600", &dir.0);
    memlive.write(b"\x03");
    sleep(300);
    memlive.write(b"\x03");
    memlive.until_text(OFFER);
    sleep(500);
    assert!(memlive.program.try_wait().unwrap().is_none(), "memlive ended:\n{}", written(&memlive));
    memlive.write(b"\x03");
    let status = memlive.status();
    assert!(status.success(), "{status}:\n{}", written(&memlive));
    assert_eq!(recorded_end(&recording), None);
}

/// Ctrl-C is one key of many for a program that reads single keys. memlive never offers
/// to end it, and ends when the program does.
#[test]
fn a_program_that_reads_keys_has_ctrl_c_for_itself() {
    let dir = Dir::new("keys");
    let go = dir.file("go");
    let script = r#"stty -icanon; trap 'n=$((n+1)); echo "pressed $n"' INT; echo ready
        until [ -e "$0" ]; do sleep 0.1; done; stty icanon; exit 6"#;
    let mut memlive = in_terminal(&[], &dir.file("r.mlvr"), script, &go);
    // memlive looks at the terminal several times a second.
    sleep(1000);
    for n in 1..=3 {
        memlive.write(b"\x03");
        until_printed(&mut memlive, &format!("pressed {n}"));
        sleep(700);
    }
    std::fs::write(&go, b"").unwrap();
    let status = memlive.status();
    let said = written(&memlive);
    assert!(status.code() == Some(6) && !said.contains(OFFER), "{status}:\n{said}");
}

/// Ctrl-\ is the program's too. By its default action, it would end memlive in the middle
/// of the recording.
#[test]
fn a_typed_sigquit_is_the_programs() {
    let dir = Dir::new("quit");
    let recording = dir.file("r.mlvr");
    let script = "trap 'echo threads; exit 7' QUIT; echo ready; while :; do sleep 0.1; done";
    let mut memlive = in_terminal(&[], &recording, script, &dir.0);
    memlive.write(b"\x1c");
    let status = memlive.status();
    assert_eq!(status.code(), Some(7), "{status}:\n{}", written(&memlive));
    assert_eq!(recorded_end(&recording).and_then(|e| e.code), Some(7));
}

/// A program that saves its work when its terminal is closed has the time for it.
#[test]
fn a_closed_terminal_gives_the_program_time_to_end() {
    let dir = Dir::new("closed");
    let (recording, saved) = (dir.file("r.mlvr"), dir.file("saved"));
    let script = r#"trap 'sleep 0.7; echo work >"$0"; exit 5' HUP; echo ready; while :; do sleep 0.1; done"#;
    let mut memlive = in_terminal(&[], &recording, script, &saved);
    drop(std::mem::replace(&mut memlive.terminal, File::open("/dev/null").unwrap()));
    assert_eq!(memlive.status().code(), Some(5));
    assert_eq!(std::fs::read_to_string(&saved).unwrap_or_default(), "work\n");
    assert_eq!(recorded_end(&recording).and_then(|e| e.code), Some(5));
}

/// The settings of the terminal that `memlive` runs in: whether it has lines and echo.
fn reads_lines(memlive: &Terminal) -> bool {
    // SAFETY: termios is plain data, which tcgetattr fills on success.
    let mut settings: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: a valid descriptor and out-parameter.
    assert_eq!(unsafe { libc::tcgetattr(memlive.terminal.as_raw_fd(), &mut settings) }, 0);
    settings.c_lflag & libc::ICANON != 0 && settings.c_lflag & libc::ECHO != 0
}

/// A program that memlive ends cannot give the terminal its settings back. memlive does:
/// the shell does so only for a program that a signal ended, and memlive exits.
#[test]
fn the_terminal_gets_its_settings_back() {
    let dir = Dir::new("settings");
    let script = "stty raw -echo; echo ready; exec sleep 600";
    let mut memlive = in_terminal(&["--duration", "1s"], &dir.file("r.mlvr"), script, &dir.0);
    assert!(!reads_lines(&memlive));
    let status = memlive.status();
    assert!(status.success(), "{status}");
    assert!(reads_lines(&memlive), "the terminal stays as the program left it");
}

/// While a program draws the terminal's lines itself, what memlive has to say waits: it
/// would land in the middle of the program's screen.
#[test]
fn memlive_does_not_write_over_what_the_program_shows() {
    let dir = Dir::new("draws");
    let script = r#"stty -icanon; exec "$0" record -o "$1" -- sh -c 'echo ready; sleep 1; echo done; stty icanon'"#;
    let mut cmd = Command::new("sh");
    cmd.args(["-c", script, MEMLIVE]).arg(dir.file("r.mlvr"));
    // A failure that memlive tells at once.
    cmd.env("MEMLIVE_PANIC", "pages");
    let mut memlive = start(&mut cmd);
    memlive.ends();
    let said = written(&memlive);
    let (_, after) = said.split_once("ready\r\n").expect(&said);
    let (during, after) = after.split_once("done\r\n").expect(&said);
    assert!(during.is_empty() && after.contains("the page scanner failed"), "{said}");
}

/// Ctrl-Z stops memlive and its program, for as long as the user likes. When they go on,
/// the program may run before memlive does, and finds that memlive has not read anything
/// for longer than the agent waits. It records on all the same, and loses nothing.
#[test]
fn a_recording_goes_on_after_ctrl_z() {
    let dir = Dir::new("ctrl-z");
    let recording = dir.file("r.mlvr");
    let script = "import time\nprint('ready', flush=True)\nend = time.monotonic() + 8\n\
                  while time.monotonic() < end: bytearray(3000)";
    let program = ["python3", "-S", "-c", script];
    if Command::new(program[0]).arg("--version").output().is_err() {
        return skip(Need::Python3, "python3 does not run");
    }
    let mut memlive = start(&mut record(&["--level", "snapshots"], &recording, &program));
    until_printed(&mut memlive, "ready");
    let leader = memlive.program.id() as libc::pid_t;
    let said = written(&memlive);
    let (_, pid) = said.split_once("recording pid ").expect(&said);
    let program: libc::pid_t = pid.split(' ').next().unwrap().parse().expect(&said);
    // SAFETY: signals to the processes that this test started.
    let send = |pid, signal| assert_eq!(unsafe { libc::kill(pid, signal) }, 0);
    send(-leader, libc::SIGSTOP);
    sleep(5500);
    send(program, libc::SIGCONT);
    sleep(50);
    send(leader, libc::SIGCONT);
    memlive.ends();
    let said = written(&memlive);
    assert!(!said.contains("stopped recording by itself") && !said.contains("lost"), "{said}");
}

/// `memlive serve` starts its program in the terminal too, and ends it with the last
/// viewer. An interactive shell has put itself into the terminal's foreground by then,
/// and the kernel stops a program that changes the terminal from the background.
#[test]
fn serve_gives_the_terminal_back_from_the_background() {
    if Command::new("bash").arg("--version").stdout(Stdio::null()).status().is_err() {
        return skip(Need::System, "there is no bash here");
    }
    let dir = Dir::new("serve");
    let socket = dir.file("serve.sock");
    // The outer shell starts jobs, as one at a prompt does.
    let script = r#""$0" serve --socket "$1" -- env PS1='prompt: ' bash --norc -i
        echo "status $?"; stty -a | grep -o -- '-\?icanon'"#;
    let mut cmd = Command::new("bash");
    let mut shell = start(cmd.args(["--norc", "-mc", script, MEMLIVE]).arg(&socket));
    shell.until("serve waits for a viewer", |_| socket.exists());
    let mut viewer = UnixStream::connect(&socket).unwrap();
    wire::write_frame(&mut viewer, &wire::go_ahead()).unwrap();
    until_printed(&mut shell, "prompt:");
    drop(viewer);
    shell.ends();
    let written = written(&shell);
    assert!(written.contains("status 0\r\nicanon\r\n"), "{written}");
}
