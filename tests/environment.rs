//! Failures in the environment: each ends in a message the user can read, a
//! warning of the session's ledger kept in the log of `--log` and in the
//! recording, rather than in a hang or a panic, and leaves a recording that
//! opens. Terminals of a few cells are drawn in mlv-tui
//! (`terminals_of_up_to_four_by_four_cells_draw_every_tab_and_mode`). The tests
//! that need root, or gcc for their programs, are passed over without; run this
//! test binary with sudo for those of root.
#![cfg(feature = "collect")]

use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use mlv_core::contents::{Capture, PageCopy};
use mlv_core::ledger::NoteKind;
use mlv_core::{Collector, Model};
use mlv_testkit::person::keeps_files;
use mlv_testkit::{Need, is_root, skip};

const MEMLIVE: &str = env!("CARGO_BIN_EXE_memlive");

/// Keeps N blocks of 32 bytes, says "ready", and sleeps: a heap whose walk
/// takes long, and a heap to copy.
const BIG_HEAP: &str = r#"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
int main(int argc, char **argv) {
    long n = argc > 1 ? atol(argv[1]) : 1000;
    void **p = malloc(n * sizeof *p);
    for (long i = 0; i < n; i++) p[i] = malloc(32);
    printf("ready\n");
    fflush(stdout);
    for (;;) pause();
}
"#;

/// Damages its heap where the heap walker finds it, the size of a block's
/// chunk leading past the end of the heap, says "ready", and sleeps; it
/// allocates nothing after, so it runs on. The pointers are volatile: the
/// compiler drops allocations nothing reads, and a write before a block.
const DAMAGED_HEAP: &str = r#"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
void *volatile kept[100];
int main(void) {
    for (int i = 0; i < 100; i++) kept[i] = malloc(32);
    printf("damaging\n"); /* stdout's buffer is allocated here */
    size_t *volatile size = (size_t *)kept[50] - 1;
    *size = ((size_t)1 << 40) | 1;
    printf("ready\n");
    fflush(stdout);
    for (;;) pause();
}
"#;

/// Allocates and frees without end: events without end.
const CHURN: &str = r#"
#include <stdlib.h>
#include <unistd.h>
int main(void) {
    void *p[64] = {0};
    for (unsigned long i = 0;; i++) {
        free(p[i % 64]);
        p[i % 64] = malloc(16 + i % 2000);
        if (i % 100000 == 0) usleep(1000);
    }
}
"#;

/// Threads and mappings that come and go without end: entries of /proc
/// that vanish between their listing and their reading.
const THREADS: &str = r#"
#include <pthread.h>
#include <stdlib.h>
#include <sys/mman.h>
static void *work(void *arg) {
    char *m = mmap(0, 1 << 16, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    m[0] = 1;
    munmap(m, 1 << 16);
    free(malloc(100));
    return arg;
}
int main(void) {
    for (;;) {
        pthread_t t[16];
        for (int i = 0; i < 16; i++) pthread_create(&t[i], 0, work, 0);
        for (int i = 0; i < 16; i++) pthread_join(t[i], 0);
    }
}
"#;

/// A directory of the test's own, removed when dropped. Anyone may write
/// in it: as root, memlive writes its files as the user who ran sudo.
struct Dir(PathBuf);

impl Dir {
    fn new(what: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("memlive-environment-{what}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o1777)).unwrap();
        Dir(dir)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    /// The C program `source`, built here as `name`; `None` once the test
    /// skips without gcc. Without optimization, so that it makes every call
    /// and write its source makes: at `-O1`, gcc 15 removes blocks that
    /// nothing reads, with what is written into them, and so the damage of
    /// `DAMAGED_HEAP`.
    fn program(&self, name: &str, source: &str) -> Option<PathBuf> {
        let (src, exe) = (self.join(&format!("{name}.c")), self.join(name));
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

/// The model at the end of the recording at `path`, which must open.
fn replayed(path: &Path) -> Model {
    let reader = mlv_format::Reader::open(path).expect("opening the recording");
    let mut player = mlv_format::Player::new(reader);
    player.seek_index(player.total_events()).expect("replaying to the end");
    player.model().clone()
}

/// Whether the ledger of `model` holds a note of `kind` whose text holds
/// `text`.
fn noted(model: &Model, kind: NoteKind, text: &str) -> bool {
    model.ledger().notes().iter().any(|n| n.kind == kind && n.text.contains(text))
}

/// The log at `path`, once a line of it holds `text`; panics after 20 s.
fn logged(path: &Path, text: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let log = std::fs::read_to_string(path).unwrap_or_default();
        if log.lines().any(|l| l.contains(text)) {
            return log;
        }
        assert!(Instant::now() < deadline, "the log has no {text:?}:\n{log}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// What a command printed, both streams.
fn printed(out: &Output) -> String {
    String::from_utf8_lossy(&[&out.stdout[..], &out.stderr[..]].concat()).into_owned()
}

/// Whether process `pid` runs (neither gone nor a zombie).
fn runs(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .is_ok_and(|s| s.rsplit_once(')').is_some_and(|(_, rest)| !rest.trim_start().starts_with(['Z', 'X'])))
}

/// The processes that run (see [`runs`]) with `arg` among their arguments.
fn running_with(arg: &str) -> Vec<u32> {
    let Ok(procs) = std::fs::read_dir("/proc") else { return Vec::new() };
    procs
        .flatten()
        .filter_map(|p| p.file_name().to_str()?.parse().ok())
        .filter(|&pid| {
            let args = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            args.split(|&b| b == 0).any(|a| a == arg.as_bytes()) && runs(pid)
        })
        .collect()
}

/// The name of process `pid` (empty once it is gone).
fn comm(pid: u32) -> String {
    std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default().trim_end().to_string()
}

/// Whether every thread of process `pid` is stopped (SIGSTOP).
fn stopped(pid: u32) -> bool {
    let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) else { return false };
    tasks.flatten().all(|t| {
        std::fs::read_to_string(t.path().join("stat"))
            .is_ok_and(|s| s.rsplit_once(')').is_some_and(|(_, rest)| rest.trim_start().starts_with('T')))
    })
}

/// Whether `signal` waits to be taken by process `pid`.
fn pending(pid: u32, signal: i32) -> bool {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    status
        .lines()
        .filter_map(|l| l.strip_prefix("ShdPnd:"))
        .any(|m| u64::from_str_radix(m.trim(), 16).is_ok_and(|m| m & (1 << (signal - 1)) != 0))
}

/// The children of process `pid`, without the one that only keeps files open.
fn children(pid: u32) -> Vec<u32> {
    let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) else { return Vec::new() };
    tasks
        .flatten()
        .filter_map(|t| std::fs::read_to_string(t.path().join("children")).ok())
        .flat_map(|c| c.split_whitespace().filter_map(|p| p.parse().ok()).collect::<Vec<u32>>())
        .filter(|&child| !keeps_files(child))
        .collect()
}

/// Waits up to 30 s for process `pid` to have a thread stopped by a tracer
/// (memlive stops them to walk the heap, to copy memory and to load the
/// agent), then waits `delay` and kills it. Returns whether it did.
fn kill_when_stopped(pid: u32, delay: Duration) -> JoinHandle<bool> {
    std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) else { return false };
            let traced = tasks.flatten().any(|t| {
                std::fs::read_to_string(t.path().join("stat"))
                    .is_ok_and(|s| s.rsplit_once(')').is_some_and(|(_, rest)| rest.trim_start().starts_with('t')))
            });
            if traced {
                std::thread::sleep(delay);
                // SAFETY: a plain system call.
                return unsafe { libc::kill(pid as i32, libc::SIGKILL) } == 0;
            }
            std::thread::sleep(Duration::from_micros(100));
        }
        false
    })
}

/// memlive in a terminal of its own (a pseudo-terminal whose session it
/// leads, as a shell's job does), killed with its program when dropped
/// (a test that failed).
struct Session {
    memlive: Child,
    /// The program memlive started, once found (0 before, and once gone).
    program: u32,
    /// The terminal's other end.
    terminal: Option<File>,
    /// What memlive wrote to its terminal so far.
    seen: Vec<u8>,
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.memlive.kill();
        let _ = self.memlive.wait();
        // Never 0: that would kill the test's own process group.
        if self.program != 0 {
            // SAFETY: a plain system call.
            unsafe { libc::kill(self.program as i32, libc::SIGKILL) };
        }
    }
}

/// A new terminal of 100 by 30: the end the test reads and writes, which
/// does not block, and the end a program gets. Neither is inherited across
/// exec: a copy of the test's end in memlive would keep the terminal from
/// hanging up.
fn terminal() -> (File, OwnedFd) {
    let (mut master, mut slave) = (0, 0);
    let size = libc::winsize { ws_row: 30, ws_col: 100, ws_xpixel: 0, ws_ypixel: 0 };
    // SAFETY: valid out-pointers; the descriptors are owned below.
    unsafe {
        assert_eq!(libc::openpty(&mut master, &mut slave, std::ptr::null_mut(), std::ptr::null(), &size), 0);
        libc::fcntl(master, libc::F_SETFL, libc::O_NONBLOCK);
        libc::fcntl(master, libc::F_SETFD, libc::FD_CLOEXEC);
        libc::fcntl(slave, libc::F_SETFD, libc::FD_CLOEXEC);
        (File::from_raw_fd(master), OwnedFd::from_raw_fd(slave))
    }
}

/// Runs `cmd` on `terminal` as the leader of a session of its own, whose
/// controlling terminal it is. Ctrl-C ends it, also when these tests are a
/// shell's job in the background, which starts with SIGINT ignored.
fn on_terminal(cmd: &mut Command, terminal: OwnedFd) {
    cmd.stdin(Stdio::from(terminal.try_clone().unwrap()))
        .stdout(Stdio::from(terminal.try_clone().unwrap()))
        .stderr(Stdio::from(terminal));
    // SAFETY: only system calls between fork and exec.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            libc::signal(libc::SIGINT, libc::SIG_DFL);
            Ok(())
        });
    }
}

/// Whether `seen` holds `what`.
fn contains(seen: &[u8], what: &[u8]) -> bool {
    seen.windows(what.len()).any(|w| w == what)
}

/// The interface is up: it took the alternate screen.
fn interface_up(seen: &[u8]) -> bool {
    contains(seen, b"\x1b[?1049h")
}

/// `record` is about to start its program: it says so, with what Ctrl-C does.
fn recording(seen: &[u8]) -> bool {
    contains(seen, b"Press Ctrl-C to interrupt the program")
}

impl Session {
    /// `memlive ARGS` in a terminal of 100 by 30, once the program it
    /// starts runs and what memlive wrote to the terminal is `up`. The
    /// questions about images are not asked: nothing answers them here, and
    /// they would wait two seconds for an answer.
    fn start<S: AsRef<OsStr>>(args: &[S], up: fn(&[u8]) -> bool) -> Session {
        Session::start_in(None, args, up)
    }

    /// As [`Session::start`], with memlive started in `dir`, if given.
    fn start_in<S: AsRef<OsStr>>(dir: Option<&Path>, args: &[S], up: fn(&[u8]) -> bool) -> Session {
        let (master, slave) = terminal();
        let mut cmd = Command::new(MEMLIVE);
        cmd.args(args).env("MEMLIVE_GRAPHICS", "off");
        if let Some(dir) = dir {
            cmd.current_dir(dir);
        }
        on_terminal(&mut cmd, slave);
        let memlive = cmd.spawn().expect("starting memlive");
        let mut session = Session { memlive, program: 0, terminal: Some(master), seen: Vec::new() };
        let pid = session.memlive.id();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            session.drain();
            if let Some(&program) = children(pid).first()
                && up(&session.seen)
            {
                session.program = program;
                break;
            }
            assert!(Instant::now() < deadline, "memlive did not start: {}", session.screen());
            assert!(session.memlive.try_wait().unwrap().is_none(), "memlive ended: {}", session.screen());
            std::thread::sleep(Duration::from_millis(50));
        }
        session
    }

    /// Reads what memlive wrote to its terminal so far, without waiting.
    fn drain(&mut self) {
        let Some(terminal) = self.terminal.as_mut() else { return };
        let mut buf = [0u8; 65536];
        while let Ok(n) = terminal.read(&mut buf) {
            if n == 0 {
                break;
            }
            self.seen.extend_from_slice(&buf[..n]);
        }
    }

    /// What memlive wrote, as text, for a failure's message.
    fn screen(&self) -> String {
        String::from_utf8_lossy(&self.seen).into_owned()
    }

    /// Types `keys` into the terminal, and gives the interface a moment.
    fn keys(&mut self, keys: &str) {
        self.terminal.as_mut().expect("the terminal").write_all(keys.as_bytes()).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        self.drain();
    }

    /// Waits up to 30 s for memlive to end, reading its terminal meanwhile
    /// if it is still there; panics if it does not.
    fn ended(&mut self, after: &str) -> ExitStatus {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            self.drain();
            if let Some(status) = self.memlive.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < deadline, "memlive still runs 30 s after {after}: {}", self.screen());
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Waits up to 10 s for the program to be gone.
    fn program_gone(&mut self, after: &str) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while runs(self.program) {
            assert!(Instant::now() < deadline, "the program still runs after {after}");
            std::thread::sleep(Duration::from_millis(50));
        }
        self.program = 0;
    }
}

/// The first line of the file at `path` that holds "ready", waited for up
/// to 30 s: the program allocated what it was asked to.
fn ready(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !std::fs::read_to_string(path).is_ok_and(|s| s.contains("ready")) {
        assert!(Instant::now() < deadline, "the program never said it was ready");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The interface asks the terminal where its cursor is, and waits for the
/// answer, or it drew its first frame, which names the program.
fn asking_or_drawn(seen: &[u8]) -> bool {
    contains(seen, b"\x1b[6n") || (interface_up(seen) && contains(seen, b"sleep"))
}

/// Without a terminal, no interface can be shown. memlive says so, and what to
/// do. It starts no program for nothing, and no escape sequence gets into what
/// its output goes to.
#[test]
fn without_a_terminal_no_program_is_started_and_the_error_says_what_to_do() {
    let dir = Dir::new("no-terminal");
    let started = dir.join("started");
    let touch = ["--", "touch", started.to_str().unwrap()];
    let own = std::process::id().to_string();
    let record = ", or use `memlive record`, which saves everything to a file\n";
    let cases = [
        ([&["run"][..], &touch].concat(), record),
        (vec!["attach", &own], record),
        (vec!["top"], record),
        (vec!["replay", "none.mlvr"], ", or use `memlive export`, which writes the data of a recording to a file\n"),
        (vec!["demo"], "\n"),
        ([&["view", "--", MEMLIVE, "serve", "--stdio"][..], &touch].concat(), "\n"),
    ];
    for (args, instead) in cases {
        let ends = format!("Run memlive in a terminal (with ssh, add -t){instead}");
        for (why, on_terminal) in
            [("its output does not go to a terminal", false), ("there is no terminal to read keys from", true)]
        {
            let (mut master, slave) = terminal();
            let mut cmd = Command::new(MEMLIVE);
            cmd.args(&args).stdin(Stdio::null());
            // SAFETY: a system call between fork and exec: without the terminal
            // that this test may have been started in.
            unsafe { cmd.pre_exec(|| if libc::setsid() < 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }) };
            // Drawing goes to a pipe, or to a terminal that gives no keys.
            cmd.stdout(if on_terminal { Stdio::from(slave) } else { Stdio::piped() });
            let Output { status, mut stdout, stderr } = cmd.stderr(Stdio::piped()).output().unwrap();
            let mut buf = [0; 4096];
            while let Ok(n @ 1..) = master.read(&mut buf) {
                stdout.extend_from_slice(&buf[..n]);
            }
            let said = String::from_utf8_lossy(&stderr);
            assert_eq!((status.code(), stdout), (Some(1), Vec::new()), "{args:?}: {said}");
            let wanted = format!("Error: memlive cannot show its interface, because {why}. {ends}");
            assert!(said.contains(&wanted), "{args:?} does not say {wanted:?}:\n{said}");
        }
    }
    assert!(!started.exists(), "the program was started");
}

/// A terminal that hangs up ends `memlive run --record` and `memlive
/// record` as quitting does, and the recording and the log say why the
/// session ended. The interface's terminal hangs up as soon as it asks the
/// terminal where its cursor is, if it asks, and it must not then wait for
/// the answer for ever; `record` prints its report to a terminal that is
/// gone, and must not use Rust's printing, which panics when a write
/// fails. It passes the hang-up on to its program, and ends as that does.
#[test]
fn a_terminal_that_hangs_up_is_said_in_the_recording_and_the_log() {
    let dir = Dir::new("hangup");
    for (mode, up) in [("run", asking_or_drawn as fn(&[u8]) -> bool), ("record", recording)] {
        let (path, log) = (dir.join(&format!("{mode}.mlvr")), dir.join(&format!("{mode}.log")));
        let output = if mode == "run" { "--record" } else { "-o" };
        let args = [OsStr::new(mode), OsStr::new(output), path.as_os_str(), OsStr::new("--log"), log.as_os_str()];
        let program = [OsStr::new("--"), OsStr::new("sleep"), OsStr::new("600")];
        let mut session = Session::start(&[&args[..], &program[..]].concat(), up);
        // Closing the terminal's other end hangs it up: its descriptors go
        // dead, and the kernel sends SIGHUP to memlive, which leads its
        // session.
        drop(session.terminal.take());
        let status = session.ended("the terminal hung up");
        let signal = (mode == "record").then_some(libc::SIGHUP);
        assert_eq!(status.signal(), signal, "{mode}: memlive ended with {status}");
        assert!(status.success() || mode == "record", "{mode}: memlive ended with {status}");
        session.program_gone("memlive left");
        const WHY: &str = "memlive stopped, because its terminal was closed";
        let model = replayed(&path);
        let notes = model.ledger().notes();
        assert!(noted(&model, NoteKind::Warning(Collector::Interface), WHY), "{mode}: {notes:?}");
        logged(&log, &format!("warning: the interface: {WHY}"));
    }
}

/// How memlive is told to leave in
/// `a_signal_as_memlive_starts_its_program_is_acted_on`.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Told {
    /// Ctrl-C, typed into its terminal.
    CtrlC,
    Sigterm,
    /// Its terminal's other end closed.
    HangUp,
}

impl Told {
    /// Why memlive stopped, as the log and the recording say it, if they
    /// do: Ctrl-C is its user's choice.
    fn why(self) -> Option<&'static str> {
        match self {
            Told::CtrlC => None,
            Told::Sigterm => Some("memlive stopped, because it received SIGTERM"),
            Told::HangUp => Some("memlive stopped, because its terminal was closed"),
        }
    }

    fn signal(self) -> libc::c_int {
        match self {
            Told::CtrlC => libc::SIGINT,
            Told::Sigterm => libc::SIGTERM,
            Told::HangUp => libc::SIGHUP,
        }
    }
}

/// `memlive MODE` in a terminal of its own, recording to `path` and
/// logging to `log`, on a shell whose first deed makes `marker`, and which
/// then sleeps for `time` seconds, an argument no other process has.
struct Early {
    session: Session,
    path: PathBuf,
    log: PathBuf,
    marker: PathBuf,
    time: String,
}

impl Early {
    fn start(dir: &Dir, mode: &str, n: usize) -> Early {
        let name = |what: &str| dir.join(&format!("{mode}-{n}.{what}"));
        let (path, log, marker) = (name("mlvr"), name("log"), name("marker"));
        let time = format!("600.{}{n}", std::process::id());
        let output = if mode == "run" { "--record" } else { "-o" };
        // A shell that runs at all makes the marker: SIGTERM, which memlive
        // sends a program it stops, is ignored until then.
        let script = r#"trap "" TERM; touch "$1"; trap - TERM; exec sleep "$2""#;
        let (terminal, slave) = terminal();
        let mut cmd = Command::new(MEMLIVE);
        cmd.args([mode, output]).arg(&path).arg("--log").arg(&log);
        cmd.args(["--", "sh", "-c", script, "sh"]).arg(&marker).arg(&time);
        cmd.env("MEMLIVE_GRAPHICS", "off");
        on_terminal(&mut cmd, slave);
        let memlive = cmd.spawn().expect("starting memlive");
        let session = Session { memlive, program: 0, terminal: Some(terminal), seen: Vec::new() };
        Early { session, path, log, marker, time }
    }

    /// Stops memlive (SIGSTOP) while the dynamic loader of its program,
    /// its first child, lists the libraries the program loads: memlive,
    /// which reaps that child before it goes on, is then preparing the
    /// program, which nothing has started. False when memlive got past
    /// that before it stopped.
    fn stop_while_listing(&mut self) -> bool {
        let pid = self.session.memlive.id();
        let deadline = Instant::now() + Duration::from_secs(30);
        let listing = loop {
            if let Some(&child) = children(pid).first() {
                // The program, held: forked by memlive's launcher thread
                // once the listing is done.
                if comm(child) == "mlv-launch" {
                    return false;
                }
                break child;
            }
            assert!(Instant::now() < deadline, "memlive started nothing: {}", self.session.screen());
            assert!(self.session.memlive.try_wait().unwrap().is_none(), "memlive ended: {}", self.session.screen());
            std::thread::sleep(Duration::from_micros(50));
        };
        // SAFETY: a plain system call, to the memlive this test started.
        unsafe { libc::kill(pid as i32, libc::SIGSTOP) };
        let deadline = Instant::now() + Duration::from_secs(10);
        while !stopped(pid) {
            assert!(Instant::now() < deadline, "memlive did not stop");
            std::thread::sleep(Duration::from_micros(100));
        }
        children(pid) == [listing]
    }

    /// Tells memlive to leave as `told` says, and lets it go on if it was
    /// stopped: the signal is the first thing it takes then.
    fn tell(&mut self, told: Told) {
        let pid = self.session.memlive.id();
        match told {
            Told::CtrlC => {
                self.session.terminal.as_mut().expect("the terminal").write_all(b"\x03").unwrap();
                // The terminal sends SIGINT to its foreground process group,
                // memlive's, a moment after.
                let deadline = Instant::now() + Duration::from_secs(10);
                while !pending(pid, libc::SIGINT) {
                    assert!(Instant::now() < deadline, "Ctrl-C sent memlive no SIGINT");
                    std::thread::sleep(Duration::from_micros(100));
                }
            }
            // SAFETY: a plain system call, to the memlive this test started.
            Told::Sigterm => unsafe {
                libc::kill(pid as i32, libc::SIGTERM);
            },
            // The kernel sends SIGHUP to memlive, which leads the terminal's
            // session, and SIGCONT.
            Told::HangUp => drop(self.session.terminal.take()),
        }
        // SAFETY: as above.
        unsafe { libc::kill(pid as i32, libc::SIGCONT) };
    }

    /// Waits for memlive to end by `signal`, or with success without one, then
    /// for the program, and whatever held it, to be gone; reads all memlive wrote.
    fn ended(&mut self, what: &str, signal: Option<libc::c_int>) {
        let status = self.session.ended(what);
        self.session.drain();
        let as_told = status.signal() == signal && (signal.is_some() || status.success());
        assert!(as_told, "{what}: memlive ended with {status}: {}", self.session.screen());
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let left = running_with(&self.time);
            if left.is_empty() {
                return;
            }
            if Instant::now() >= deadline {
                for &pid in &left {
                    // SAFETY: a plain system call, to a process that runs
                    // this test's own sleep.
                    unsafe { libc::kill(pid as i32, libc::SIGKILL) };
                }
                panic!("{what}: the program still runs 10 s after memlive left: {left:?}");
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// A signal that comes as memlive starts its program. Ctrl-C, SIGTERM or a
/// hang-up while `run --record` or `record` prepares the program has the
/// program never run and nothing recorded: memlive says so, in the log
/// too. `run` ends with success, and `record` by the same signal, as its
/// program would have: a script that Ctrl-C interrupts stops then. The signal
/// comes while memlive is stopped as
/// the program's dynamic loader lists its libraries, and is taken there
/// for certain. SIGTERM or a hang-up once the program runs (the marker it
/// makes first is there) ends the session as quitting does: the program is
/// stopped, and the recording and the log say why. `record` passes the hang-up on
/// to its program, and ends as that does. By its default action,
/// either signal would end memlive with nothing said.
#[test]
fn a_signal_as_memlive_starts_its_program_is_acted_on() {
    let dir = Dir::new("early");
    let mut n = 0;
    for mode in ["run", "record"] {
        for told in [Told::CtrlC, Told::Sigterm, Told::HangUp] {
            let mut early = loop {
                n += 1;
                assert!(n <= 40, "memlive never stopped while its program's loader listed its libraries");
                let mut early = Early::start(&dir, mode, n);
                if early.stop_while_listing() {
                    break early;
                }
                // Dropped: memlive is killed, and the program it held ends.
            };
            let what = format!("{mode}, {told:?} as it prepared the program");
            early.tell(told);
            early.ended(&what, (mode == "record").then_some(told.signal()));
            assert!(!early.marker.exists(), "{what}: the program ran");
            assert!(!early.path.exists(), "{what}: memlive recorded");
            const SAID: &str = "interrupted before sh was started";
            if told != Told::HangUp {
                assert!(contains(&early.session.seen, SAID.as_bytes()), "{what}: {}", early.session.screen());
            }
            let log = logged(&early.log, &format!("warning: the interface: {SAID}"));
            if let Some(why) = told.why() {
                assert!(log.contains(why), "{what}: {log}");
            }
        }
        for told in [Told::Sigterm, Told::HangUp] {
            n += 1;
            let mut early = Early::start(&dir, mode, n);
            let what = format!("{mode}, {told:?} once the program ran");
            let deadline = Instant::now() + Duration::from_secs(30);
            while !early.marker.exists() {
                assert!(Instant::now() < deadline, "{what}: the program never ran: {}", early.session.screen());
                early.session.drain();
                std::thread::sleep(Duration::from_millis(1));
            }
            early.tell(told);
            let passed_on = mode == "record" && told == Told::HangUp;
            early.ended(&what, passed_on.then_some(libc::SIGHUP));
            let why = told.why().expect("a reason");
            let model = replayed(&early.path);
            let notes = model.ledger().notes();
            assert!(noted(&model, NoteKind::Warning(Collector::Interface), why), "{what}: {notes:?}");
            let log = logged(&early.log, &format!("warning: the interface: {why}"));
            assert!(!log.contains("interrupted before"), "{what}: {log}");
        }
    }
}

/// A terminal that hangs up without a word to memlive: the shell that leads
/// its session ignores SIGHUP (`trap "" HUP`), so the kernel's SIGHUP, which
/// goes to the leader, never reaches `record`. It goes on recording while
/// what it prints goes to a dead terminal, finishes its recording as its
/// program ends, and exits with success: a write that fails is no panic.
#[test]
fn record_goes_on_when_its_terminal_hangs_up_without_a_sighup() {
    let dir = Dir::new("hangup-unsaid");
    let (path, status) = (dir.join("r.mlvr"), dir.join("status"));
    let (mut terminal, slave) = terminal();
    let script = r#"trap "" HUP; "$0" record -o "$1" -- sleep 3; echo $? > "$2""#;
    let mut cmd = Command::new("sh");
    cmd.args(["-c", script]).arg(MEMLIVE).arg(&path).arg(&status);
    on_terminal(&mut cmd, slave);
    let mut shell = cmd.spawn().expect("starting sh");
    let (mut seen, mut buf) = (Vec::new(), [0u8; 4096]);
    let deadline = Instant::now() + Duration::from_secs(30);
    while !recording(&seen) {
        assert!(Instant::now() < deadline, "record did not start: {}", String::from_utf8_lossy(&seen));
        match terminal.read(&mut buf) {
            Ok(n) if n > 0 => seen.extend_from_slice(&buf[..n]),
            _ => std::thread::sleep(Duration::from_millis(50)),
        }
    }
    drop(terminal);
    let deadline = Instant::now() + Duration::from_secs(30);
    while shell.try_wait().unwrap().is_none() {
        assert!(Instant::now() < deadline, "record still runs 30 s after its terminal hung up");
        std::thread::sleep(Duration::from_millis(50));
    }
    let code = std::fs::read_to_string(&status).unwrap_or_default();
    assert_eq!(code.trim(), "0", "record's exit status");
    // It went on until its program ended by itself: no SIGHUP stopped it.
    let model = replayed(&path);
    assert_eq!(model.exited().and_then(|e| e.code), Some(0), "the program's end is recorded");
}

/// What a heap walk left out is printed by `record` and logged as it
/// comes, as the warnings that come as events are (found by this file's walk
/// test): as root, `record -p` walks the heap of the program it attaches to as
/// it starts, and the walk leaves out the main arena of a program that damaged
/// it.
#[test]
fn what_a_heap_walk_left_out_is_printed_and_logged() {
    if !is_root() {
        return skip(Need::Root, "`record -p` walks the heap as it starts as root only");
    }
    let dir = Dir::new("left-out");
    let Some(program) = dir.program("damaged-heap", DAMAGED_HEAP) else { return };
    let (path, log, out) = (dir.join("r.mlvr"), dir.join("messages.log"), dir.join("out"));
    let mut target = Command::new(&program).stdout(File::create(&out).unwrap()).spawn().unwrap();
    ready(&out);
    let run = Command::new(MEMLIVE)
        .arg("record")
        .arg("-p")
        .arg(target.id().to_string())
        .arg("-o")
        .arg(&path)
        .arg("--log")
        .arg(&log)
        .args(["--duration", "3s"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let _ = target.kill();
    let _ = target.wait();
    let text = printed(&run);
    assert!(run.status.success(), "{text}");
    const WHY: &str = "the heap walk left out the main arena from";
    assert!(text.contains(&format!("warning: the heap walker: {WHY}")), "record prints it:\n{text}");
    logged(&log, &format!("warning: the heap walker: {WHY}"));
    let model = replayed(&path);
    assert!(noted(&model, NoteKind::Warning(Collector::Walker), WHY), "{:?}", model.ledger().notes());
}

/// A program that ends as its session stops, after the poller last looked
/// at it (two seconds before, at most, as root, where eBPF traces), still
/// has its end in the recording.
#[test]
fn a_program_that_ends_as_the_session_stops_has_its_end_recorded() {
    let dir = Dir::new("end");
    let path = dir.join("r.mlvr");
    let args = [OsStr::new("run"), OsStr::new("--record"), path.as_os_str(), OsStr::new("--")];
    let mut session = Session::start(&[&args[..], &[OsStr::new("sleep"), OsStr::new("600")]].concat(), interface_up);
    // SAFETY: a plain system call.
    unsafe { libc::kill(session.program as i32, libc::SIGKILL) };
    session.keys("q");
    let status = session.ended("q");
    assert!(status.success(), "memlive ended with {status}: {}", session.screen());
    session.program_gone("memlive left");
    let model = replayed(&path);
    assert_eq!(model.exited().and_then(|e| e.signal), Some(libc::SIGKILL), "the program's end is recorded");
}

/// A shell's children that end before memlive follows them, three runs of
/// `/bin/true`, and one that lives on, `sleep`: under `run -f --record`,
/// each gets a recording, which opens and holds the child's end. memlive
/// follows a child a tenth of a second or more after its fork, and a run of
/// `true` lasts milliseconds. A child gone from /proc by then is shown from
/// what was traced of it since its fork, and its recording says so.
/// Without that session, such a child would be shown nowhere, and its
/// events dropped.
#[test]
fn children_that_end_before_they_are_followed_are_recorded() {
    let dir = Dir::new("children");
    let path = dir.join("r.mlvr");
    let script = "/bin/true; /bin/true; /bin/true; sleep 1; exit 0";
    let mut args = vec![OsStr::new("run"), OsStr::new("-f"), OsStr::new("--record"), path.as_os_str()];
    args.extend(["--", "sh", "-c", script].map(OsStr::new));
    let mut session = Session::start(&args, interface_up);
    session.program_gone("its children ended");
    // On a slow machine memlive comes to the last children later.
    let recordings = || {
        let files = std::fs::read_dir(&dir.0).unwrap().flatten();
        files.filter(|file| file.file_name().to_string_lossy().starts_with("r-")).count()
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    while recordings() < 4 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    // A child found gone has its end marked a moment after.
    std::thread::sleep(Duration::from_secs(1));
    session.keys("q");
    let status = session.ended("q");
    assert!(status.success(), "memlive ended with {status}: {}", session.screen());
    let children: Vec<u32> = replayed(&path).children().latest().map(|c| c.pid).collect();
    assert_eq!(children.len(), 4, "the shell's children: {children:?}");
    let mut found_gone = 0;
    for pid in children {
        let recording = dir.join(&format!("r-{pid}.mlvr"));
        assert!(recording.exists(), "child {pid} has no recording: {}", session.screen());
        let model = replayed(&recording);
        assert!(model.exited().is_some(), "child {pid} has no end in its recording");
        if noted(&model, NoteKind::Warning(Collector::Setup), "ended before memlive could follow it") {
            found_gone += 1;
        }
    }
    assert!(found_gone > 0, "every child still ran when memlive came to follow it: {}", session.screen());
}

/// Ctrl+S saves the rewind buffer under the name it offers, in the
/// directory memlive started in. Quitting at once after, memlive waits for
/// the copy, lists it as it ends, and the copy replays.
#[test]
fn ctrl_s_saves_the_rewind_buffer_where_memlive_started() {
    let dir = Dir::new("save");
    let mut session = Session::start_in(Some(&dir.0), &["run", "--", "sleep", "600"], interface_up);
    std::thread::sleep(Duration::from_millis(500));
    session.keys("\x13");
    let pid = session.program;
    let name = format!("sleep-{pid}.mlvr");
    assert!(contains(&session.seen, name.as_bytes()), "the name offered: {}", session.screen());
    session.keys("\rq");
    let status = session.ended("q");
    assert!(status.success(), "memlive ended with {status}: {}", session.screen());
    session.program_gone("memlive left");
    let screen = session.screen();
    let words = screen.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(words.contains(&format!(" of pid {pid} (sleep), +")), "listed at the end: {screen}");
    let command = format!("memlive replay {name}");
    assert!(words.contains(&format!(", to {name}. To replay them: {command}")), "listed at the end: {screen}");
    assert!(screen.lines().any(|line| line.contains(&command)), "the command is cut: {screen}");
    let model = replayed(&dir.join(&name));
    assert!(model.events_applied() > 0 && model.vmas().count() > 0, "the session's start, replayed");
}

/// The program killed while `W` walks its heap: the walk fails, and says
/// that the program ended, rather than naming as left out the parts it
/// could no longer read.
#[test]
fn a_program_killed_during_a_heap_walk_is_said_so() {
    killed_during_a_heap_walk(Duration::from_millis(50), &["the program ended during the walk"]);
}

/// Killed as soon as its first thread stands still, the program is gone before the walk
/// has found where the heap begins, or before the walk begins. The walk says that, and
/// not that the program has no heap.
#[test]
fn a_program_killed_as_a_heap_walk_begins_is_said_so() {
    killed_during_a_heap_walk(Duration::ZERO, &["the program ended during the walk", "the process has exited"]);
}

/// `W`, and the program killed so long `after` memlive stopped its first thread. The
/// walk fails for one of the reasons `whys`.
fn killed_during_a_heap_walk(after: Duration, whys: &[&str]) {
    let dir = Dir::new(&format!("walk-{}", after.as_millis()));
    let Some(program) = dir.program("big-heap", BIG_HEAP) else { return };
    let (path, log, out) = (dir.join("r.mlvr"), dir.join("messages.log"), dir.join("out"));
    let mut session = Session::start(
        &[
            OsStr::new("run"),
            OsStr::new("--alloc"),
            OsStr::new("off"),
            OsStr::new("--record"),
            path.as_os_str(),
            OsStr::new("--log"),
            log.as_os_str(),
            OsStr::new("--program-output"),
            out.as_os_str(),
            OsStr::new("--"),
            program.as_os_str(),
            // A walk of three million blocks keeps the threads stopped
            // for about 1.6 s on the development machine, long past the kill.
            OsStr::new("3000000"),
        ],
        interface_up,
    );
    ready(&out);
    let killer = kill_when_stopped(session.program, after);
    session.keys("W");
    assert!(killer.join().unwrap(), "the walk never stopped the program's threads");
    session.program_gone("SIGKILL");
    const FAILED: &str = "memlive could not walk the heap: ";
    let said = logged(&log, &format!("warning: the heap walker: {FAILED}"));
    let why = whys.iter().map(|why| format!("{FAILED}{why}")).find(|why| said.contains(why));
    let why = why.unwrap_or_else(|| panic!("none of {whys:?} is in the log:\n{said}"));
    session.keys("q");
    let status = session.ended("q");
    assert!(status.success(), "memlive ended with {status}: {}", session.screen());
    let model = replayed(&path);
    assert!(noted(&model, NoteKind::Warning(Collector::Walker), &why), "{:?}", model.ledger().notes());
    let walker = model.ledger().notes().iter().filter(|n| n.kind == NoteKind::Warning(Collector::Walker));
    assert_eq!(walker.count(), 1, "nothing else of the walker's: {:?}", model.ledger().notes());
    assert_eq!(model.exited().and_then(|e| e.signal), Some(libc::SIGKILL), "the program's end is recorded");
}

/// The program killed while `X` copies its heap: the copy says how much
/// the program's end left unread, or that nothing was kept. The kill is
/// sent as soon as the copy has stopped the program's threads, but it can
/// come too late: a busy machine can keep the killer off the processors,
/// and a killed program takes a moment to end. The copy then reads every
/// page and has nothing to say, and the test starts over with a new
/// program, five times at most.
#[test]
fn a_program_killed_during_a_copy_of_its_memory_is_said_so() {
    let dir = Dir::new("capture");
    let Some(program) = dir.program("big-heap", BIG_HEAP) else { return };
    let cut = (1..=5).any(|n| killed_during_a_copy(&dir, &program, n));
    assert!(cut, "each of five copies read every page before the program ended");
}

/// Try `n` of [`a_program_killed_during_a_copy_of_its_memory_is_said_so`]:
/// true once it has checked what the copy said, false if the copy read
/// every page before the program ended.
fn killed_during_a_copy(dir: &Dir, program: &Path, n: u32) -> bool {
    let (path, log, out) =
        (dir.join(&format!("r{n}.mlvr")), dir.join(&format!("{n}.log")), dir.join(&format!("out{n}")));
    let mut session = Session::start(
        &[
            OsStr::new("run"),
            OsStr::new("--alloc"),
            OsStr::new("off"),
            OsStr::new("--record"),
            path.as_os_str(),
            OsStr::new("--log"),
            log.as_os_str(),
            OsStr::new("--program-output"),
            out.as_os_str(),
            OsStr::new("--"),
            program.as_os_str(),
            // About 46 MiB of heap, under the 64 MiB a copy keeps.
            OsStr::new("1000000"),
        ],
        interface_up,
    );
    ready(&out);
    let maps = std::fs::read_to_string(format!("/proc/{}/maps", session.program)).unwrap();
    let heap = maps.lines().find(|l| l.ends_with("[heap]")).expect("a heap");
    let (start, end) = heap.split_whitespace().next().unwrap().split_once('-').unwrap();
    let last = u64::from_str_radix(end, 16).unwrap() - 0x1000;
    // Selects the heap, from its first page to its last.
    session.keys("g");
    session.keys(&format!("0x{start}\r"));
    session.keys("v");
    session.keys("g");
    session.keys(&format!("{last:#x}\r"));
    let killer = kill_when_stopped(session.program, Duration::ZERO);
    session.keys("X");
    assert!(killer.join().unwrap(), "the copy never stopped the program's threads: {}", session.screen());
    session.program_gone("SIGKILL");
    // The copy ends in a warning, or whole if the kill came too late. Only
    // the recording says that it was whole.
    let deadline = Instant::now() + Duration::from_secs(20);
    let log_text = loop {
        let text = std::fs::read_to_string(&log).unwrap_or_default();
        if text.lines().any(|l| l.contains("warning: saving contents: ")) {
            break text;
        }
        if copied_whole(&path, "mark 1") {
            session.keys("q");
            let status = session.ended("q");
            assert!(status.success(), "memlive ended with {status}: {}", session.screen());
            return false;
        }
        assert!(Instant::now() < deadline, "no warning of the copy, and no copy whole in the recording:\n{text}");
        std::thread::sleep(Duration::from_millis(200));
    };
    let cut = "mark 1: the program ended while memlive copied its contents";
    assert!(log_text.contains(cut) || log_text.contains("contents not saved at mark 1"), "{log_text}");
    session.keys("q");
    let status = session.ended("q");
    assert!(status.success(), "memlive ended with {status}: {}", session.screen());
    let model = replayed(&path);
    let notes = model.ledger().notes();
    assert!(notes.iter().any(|n| n.kind == NoteKind::Warning(Collector::Capture)), "{notes:?}");
    assert_eq!(model.exited().and_then(|e| e.signal), Some(libc::SIGKILL), "the program's end is recorded");
    true
}

/// Whether the recording at `path`, which memlive may still be writing,
/// holds the copy taken at mark `label` with every page of it read. A
/// recording still written ends in a chunk being written; reading it stops
/// before that chunk.
fn copied_whole(path: &Path, label: &str) -> bool {
    let Ok(reader) = mlv_format::Reader::open(path) else { return false };
    let mut player = mlv_format::Player::new(reader);
    if player.seek_index(player.total_events()).is_err() {
        return false;
    }
    let unread = |c: &Capture| c.bytes_by_state().0[PageCopy::Unreadable as usize];
    player.model().captures().iter().any(|(_, c)| &*c.label == label && unread(c) == 0)
}

/// Entries of /proc that vanish as they are read, threads and mappings
/// that come and go, then the whole program killed: `record` says how it
/// ended, warns of nothing, and its recording opens. As root, eBPF reads
/// the threads' names from /proc as they start.
#[test]
fn entries_of_proc_that_vanish_end_in_the_programs_end() {
    let dir = Dir::new("proc");
    let Some(program) = dir.program("threads", THREADS) else { return };
    let path = dir.join("r.mlvr");
    let mut child = Command::new(MEMLIVE)
        .arg("record")
        .arg("-o")
        .arg(&path)
        .arg("--")
        .arg(&program)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // memlive must not outlive a test that fails.
    fn give_up(mut memlive: Child, why: String) -> ! {
        let _ = memlive.kill();
        let _ = memlive.wait();
        panic!("{why}");
    }
    std::thread::sleep(Duration::from_secs(3));
    let threads = children(child.id());
    if threads.len() != 1 {
        give_up(child, format!("the program does not run: {threads:?}"));
    }
    // SAFETY: a plain system call.
    unsafe { libc::kill(threads[0] as i32, libc::SIGKILL) };
    let deadline = Instant::now() + Duration::from_secs(30);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            give_up(child, "record still runs 30 s after its program was killed".into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let out = child.wait_with_output().unwrap();
    let text = printed(&out);
    assert_eq!(out.status.signal(), Some(libc::SIGKILL), "{text}");
    assert!(text.contains("the program was killed by SIGKILL (9)"), "{text}");
    assert!(!text.contains("warning") && !text.contains("failed"), "nothing went wrong: {text}");
    let model = replayed(&path);
    assert_eq!(model.exited().and_then(|e| e.signal), Some(libc::SIGKILL));
    let wrong = |k: NoteKind| matches!(k, NoteKind::Warning(_) | NoteKind::Fault(_));
    let notes = model.ledger().notes();
    assert!(!notes.iter().any(|n| wrong(n.kind)), "{notes:?}");
}

/// What a recording that stopped early because writing failed holds: it
/// ends properly all the same, so it opens by its index, its chunks follow
/// one another with nothing torn between them, and its last event is the
/// recorder's warning saying `why`. Returns the file's size.
fn ended_properly_after_a_failure(path: &Path, why: &str) -> u64 {
    let reader = mlv_format::Reader::open(path).expect("the recording opens");
    assert!(!reader.was_recovered(), "it ends properly, with its index");
    let chunks = reader.chunks();
    for pair in chunks.windows(2) {
        assert_eq!(pair[0].end(), pair[1].offset, "chunks one after the other: {pair:?}");
    }
    let model = replayed(path);
    assert!(model.events_applied() > 1000, "it holds what was written: {}", model.events_applied());
    let last = model.ledger().notes().last().expect("a note");
    assert!(last.kind == NoteKind::Warning(Collector::Recorder) && last.text.contains(why), "{last:?}");
    std::fs::metadata(path).unwrap().len()
}

/// A recording on a disk that fills up (as root: a tmpfs of 1 MiB):
/// `record` warns as the recorder stops, in what it prints and in its log,
/// goes on until the program ends, says the recording is incomplete and
/// exits 1. The recording ends properly in room it kept for its end, after
/// every chunk written whole, which fill the disk.
#[test]
fn a_disk_that_fills_up_stops_the_recording_with_a_warning() {
    if !is_root() {
        return skip(Need::Root, "it fills a small tmpfs, which only root may mount");
    }
    let dir = Dir::new("full");
    let Some(program) = dir.program("churn", CHURN) else { return };
    let disk = dir.join("disk");
    std::fs::create_dir(&disk).unwrap();
    let mounted = Command::new("mount").args(["-t", "tmpfs", "-o", "size=1m,mode=1777", "tmpfs"]).arg(&disk).status();
    assert!(mounted.is_ok_and(|s| s.success()), "mounting a tmpfs");
    struct Mounted(PathBuf);
    impl Drop for Mounted {
        fn drop(&mut self) {
            let _ = Command::new("umount").arg(&self.0).status();
        }
    }
    let _mounted = Mounted(disk.clone());
    let (path, log) = (disk.join("r.mlvr"), dir.join("messages.log"));
    let out = Command::new(MEMLIVE)
        .arg("record")
        .arg("-o")
        .arg(&path)
        .arg("--log")
        .arg(&log)
        .args(["--duration", "8s", "--"])
        .arg(&program)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let text = printed(&out);
    const WHY: &str = "recording stopped: writing the recording failed: No space left on device";
    assert!(text.contains(&format!("warning: the recorder: {WHY}")), "record warns:\n{text}");
    assert!(text.contains("is incomplete") && text.contains("closed properly, but it only has the first"), "{text}");
    assert_eq!(out.status.code(), Some(125), "an incomplete recording is a failure: {text}");
    logged(&log, &format!("warning: the recorder: {WHY}"));
    let len = ended_properly_after_a_failure(&path, WHY);
    assert!(len > 3 << 18, "the chunks fill the disk: {len} bytes of 1 MiB");
}

/// A recording that reaches the file size limit (`RLIMIT_FSIZE`) ends as
/// on a full disk, and needs no root. The limit is lowered once `record`
/// runs: the agent's rings are files in memory, sized past a small limit
/// when the program starts.
#[test]
fn a_recording_that_reaches_the_file_size_limit_ends_properly() {
    let dir = Dir::new("fsize");
    let Some(program) = dir.program("churn", CHURN) else { return };
    let (path, log) = (dir.join("r.mlvr"), dir.join("messages.log"));
    let child = Command::new(MEMLIVE)
        .arg("record")
        .arg("-o")
        .arg(&path)
        .arg("--log")
        .arg(&log)
        .args(["--duration", "8s", "--"])
        .arg(&program)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while std::fs::metadata(&path).map_or(0, |m| m.len()) == 0 {
        assert!(Instant::now() < deadline, "no recording after 20 s");
        std::thread::sleep(Duration::from_millis(10));
    }
    let limit = std::fs::metadata(&path).unwrap().len() + (256 << 10);
    let pid = child.id() as libc::pid_t;
    let mut old = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: prlimit with valid rlimits, on a process of this test's user.
    unsafe {
        assert_eq!(libc::prlimit(pid, libc::RLIMIT_FSIZE, std::ptr::null(), &mut old), 0);
        let new = libc::rlimit { rlim_cur: limit, rlim_max: old.rlim_max };
        assert_eq!(libc::prlimit(pid, libc::RLIMIT_FSIZE, &new, std::ptr::null_mut()), 0);
    }
    let out = child.wait_with_output().unwrap();
    let text = printed(&out);
    const WHY: &str = "recording stopped: writing the recording failed: the file would be larger than";
    assert!(text.contains(&format!("warning: the recorder: {WHY}")), "record warns:\n{text}");
    assert!(text.contains("is incomplete") && text.contains("closed properly, but it only has the first"), "{text}");
    assert_eq!(out.status.code(), Some(125), "an incomplete recording is a failure: {text}");
    logged(&log, &format!("warning: the recorder: {WHY}"));
    let len = ended_properly_after_a_failure(&path, WHY);
    assert!(len <= limit && len > limit - (128 << 10), "{len} bytes under a limit of {limit}");
}

/// A file size limit (`RLIMIT_FSIZE`) below the agent's rings, files in
/// memory that memlive sizes as it starts a program: the write past it
/// fails, and memlive says why and exits, rather than end with SIGXFSZ and
/// a core dump.
#[test]
fn a_file_size_limit_below_the_agents_rings_is_an_error_not_a_crash() {
    let dir = Dir::new("fsize-start");
    let mut cmd = Command::new(MEMLIVE);
    cmd.arg("record")
        .arg("-o")
        .arg(dir.join("r.mlvr"))
        .args(["--alloc-via", "agent", "--duration", "2s", "--", "sleep", "5"])
        .stdin(Stdio::null());
    // SAFETY: only system calls between fork and exec.
    unsafe {
        cmd.pre_exec(|| {
            let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            if libc::getrlimit(libc::RLIMIT_FSIZE, &mut limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            limit.rlim_cur = 1 << 20;
            if libc::setrlimit(libc::RLIMIT_FSIZE, &limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let out = cmd.output().unwrap();
    let text = printed(&out);
    assert_eq!(out.status.signal(), None, "memlive ended by a signal: {text}");
    assert!(!out.status.success() && text.contains("ulimit -f"), "{text}");
}

/// A program ends before the agent can start in it if its C library is not
/// found: memlive says that the agent did not start, and gives that as the
/// reason why it has no leak scan.
#[test]
fn a_program_that_ends_before_the_agent_starts_is_said_so() {
    let dir = Dir::new("absent");
    let Some(program) = dir.program("absent", "int main(void) { return 0; }\n") else { return };
    let mut file = std::fs::read(&program).unwrap();
    let library = b"libc.so.6\0";
    let at = file.windows(library.len()).position(|w| w == library).expect("the name of its C library");
    file[at..at + 4].copy_from_slice(b"gone");
    std::fs::write(&program, &file).unwrap();
    let path = dir.join("r.mlvr");
    let out = Command::new(MEMLIVE)
        .args(["record", "--alloc-via", "agent", "-o"])
        .arg(&path)
        .arg("--")
        .arg(&program)
        .output()
        .unwrap();
    let (text, absent) = (printed(&out), "the agent did not start in the program");
    assert!(text.contains(&format!("no leak scan: {absent}")), "{text}");
    assert!(noted(&replayed(&path), NoteKind::Warning(Collector::Agent), absent), "{text}");
}

/// The program killed while the agent is loaded into it (as root, with
/// `record -p`): memlive says the program ended, and its recording opens.
#[test]
fn a_program_killed_during_the_loading_of_the_agent_is_said_so() {
    if !is_root() {
        return skip(Need::Root, "loading the agent into a running program needs root (run the test binary with sudo)");
    }
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let dir = Dir::new("inject");
    let Some(program) = dir.program("big-heap", BIG_HEAP) else { return };
    let (path, log, out) = (dir.join("r.mlvr"), dir.join("messages.log"), dir.join("out"));
    let mut target = Command::new(&program).arg("1000").stdout(File::create(&out).unwrap()).spawn().unwrap();
    ready(&out);
    let killer = kill_when_stopped(target.id(), Duration::ZERO);
    let run = Command::new(MEMLIVE)
        .arg("record")
        .arg("-p")
        .arg(target.id().to_string())
        .arg("-o")
        .arg(&path)
        .arg("--log")
        .arg(&log)
        .args(["--alloc-via", "agent"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let _ = target.wait();
    let text = printed(&run);
    assert!(killer.join().unwrap(), "loading the agent never stopped the program: {text}");
    assert!(run.status.success(), "{text}");
    const WHY: &str = "the program ended while memlive was loading the agent into it";
    assert!(text.contains(&format!("warning: setting up: {WHY}")), "record says so:\n{text}");
    logged(&log, &format!("warning: setting up: {WHY}"));
    let model = replayed(&path);
    assert!(noted(&model, NoteKind::Warning(Collector::Setup), WHY), "{:?}", model.ledger().notes());
    assert!(model.exited().is_some(), "the program's end is recorded");
}

/// eBPF refused to root (without CAP_BPF, CAP_PERFMON and CAP_SYS_ADMIN, as
/// in a container): `--via auto` warns and polls /proc, in what it prints,
/// its log and its recording; `--via ebpf` says why it cannot start, and
/// starts no recording.
#[test]
fn ebpf_refused_is_said_and_polling_takes_over() {
    if !is_root() {
        return skip(Need::Root, "the test takes eBPF away from root, where it is not refused already");
    }
    let dir = Dir::new("ebpf");
    for via in ["auto", "ebpf"] {
        let (path, log) = (dir.join(&format!("{via}.mlvr")), dir.join(&format!("{via}.log")));
        let mut cmd = Command::new(MEMLIVE);
        cmd.arg("record")
            .arg("-o")
            .arg(&path)
            .arg("--log")
            .arg(&log)
            .args(["--via", via, "--duration", "2s", "--", "sleep", "10"])
            .stdin(Stdio::null());
        // SAFETY: only system calls between fork and exec.
        unsafe {
            cmd.pre_exec(|| {
                for cap in [39, 38, 21] {
                    // CAP_BPF, CAP_PERFMON, CAP_SYS_ADMIN: out of the
                    // bounding set, they are not root's after exec.
                    if libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let out = cmd.output().unwrap();
        let text = printed(&out);
        if via == "auto" {
            const WHY: &str = "eBPF is not available, so memlive reads /proc instead";
            assert!(out.status.success(), "{text}");
            assert!(text.contains(&format!("warning: setting up: {WHY}")), "{text}");
            logged(&log, &format!("warning: setting up: {WHY}"));
            let model = replayed(&path);
            assert!(noted(&model, NoteKind::Warning(Collector::Setup), WHY), "{:?}", model.ledger().notes());
        } else {
            assert!(!out.status.success(), "{text}");
            assert!(text.contains("eBPF"), "says what failed: {text}");
            assert!(!path.exists(), "and leaves no recording, as it never started");
        }
    }
}
