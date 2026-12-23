//! Told to stop by SIGTERM, or by the SIGHUP of a terminal that closes,
//! memlive leaves as when the user quits. Here `memlive run`, which then
//! stops its program and exits with success, in a terminal of its own (a
//! pseudo-terminal whose session it leads, as a shell's job does, which gets
//! SIGHUP when an SSH session ends): told by SIGTERM, and by the terminal
//! hanging up, when its descriptors go dead, which the interface's input
//! library would otherwise read in a loop without end, also when the hangup
//! cuts an escape sequence short, and when SIGHUP is ignored, as `nohup`
//! leaves it.
#![cfg(feature = "collect")]

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use mlv_testkit::person::keeps_files;

/// Held while a test makes its terminal and starts memlive in it. openpty's
/// descriptors are inherited until marked close-on-exec, and a memlive that
/// another test started in between would keep this terminal's other end
/// open: closing it here would then not hang the terminal up.
static SPAWNING: Mutex<()> = Mutex::new(());

/// memlive and the program it runs, killed when dropped (a test that
/// failed).
struct Session {
    memlive: Child,
    /// 0 until found, and once it ended.
    program: u32,
    /// The terminal's other end.
    terminal: Option<File>,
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

/// Whether process `pid` runs (neither gone nor a zombie).
fn runs(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .is_ok_and(|s| s.rsplit_once(')').is_some_and(|(_, rest)| !rest.trim_start().starts_with(['Z', 'X'])))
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

/// Reads what memlive wrote to its terminal so far, without waiting.
fn drain(terminal: &mut File, seen: &mut Vec<u8>) {
    let mut buf = [0u8; 65536];
    while let Ok(n) = terminal.read(&mut buf) {
        if n == 0 {
            break;
        }
        seen.extend_from_slice(&buf[..n]);
    }
}

/// `memlive run -- sleep 600` in a terminal of its own, once its interface
/// is up and the program runs.
fn start() -> Session {
    start_with(false)
}

/// [`start`], with SIGHUP ignored when `nohup` is set, as the `nohup`
/// command starts a program.
fn start_with(nohup: bool) -> Session {
    let spawning = SPAWNING.lock().unwrap_or_else(|e| e.into_inner());
    let (mut master, mut slave) = (0, 0);
    let size = libc::winsize { ws_row: 30, ws_col: 100, ws_xpixel: 0, ws_ypixel: 0 };
    // SAFETY: valid out-pointers; the descriptors are owned below.
    let (master, slave) = unsafe {
        assert_eq!(libc::openpty(&mut master, &mut slave, std::ptr::null_mut(), std::ptr::null(), &size), 0);
        libc::fcntl(master, libc::F_SETFL, libc::O_NONBLOCK);
        // Close-on-exec, so that memlive does not inherit a copy of the
        // terminal's master end: were it to, closing the one here would not
        // hang the terminal up (the master would stay open in memlive). The
        // slave becomes memlive's standard streams below, through dup2,
        // which clears the flag on them.
        libc::fcntl(master, libc::F_SETFD, libc::FD_CLOEXEC);
        libc::fcntl(slave, libc::F_SETFD, libc::FD_CLOEXEC);
        (File::from_raw_fd(master), OwnedFd::from_raw_fd(slave))
    };
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_memlive"));
    // No questions to the terminal about what it can draw: nothing answers
    // them here, and the input a test sends would be read as an answer.
    cmd.env("MEMLIVE_GRAPHICS", "off");
    cmd.args(["run", "--", "sleep", "600"])
        .stdin(Stdio::from(slave.try_clone().unwrap()))
        .stdout(Stdio::from(slave.try_clone().unwrap()))
        .stderr(Stdio::from(slave));
    // SAFETY: only system calls between fork and exec.
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(move || {
            // Its own session, the terminal its controlling one.
            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if nohup && libc::signal(libc::SIGHUP, libc::SIG_IGN) == libc::SIG_ERR {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let memlive = cmd.spawn().expect("starting memlive");
    drop(spawning);
    let mut session = Session { program: 0, memlive, terminal: Some(master) };
    let pid = session.memlive.id();
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut seen = Vec::new();
    loop {
        drain(session.terminal.as_mut().unwrap(), &mut seen);
        // The interface switched to the alternate screen, and the program runs.
        let up = seen.windows(8).any(|w| w == b"\x1b[?1049h");
        if let Some(&program) = children(pid).first()
            && up
        {
            session.program = program;
            break;
        }
        assert!(Instant::now() < deadline, "memlive did not start: {}", String::from_utf8_lossy(&seen));
        assert!(session.memlive.try_wait().unwrap().is_none(), "memlive ended: {}", String::from_utf8_lossy(&seen));
        std::thread::sleep(Duration::from_millis(50));
    }
    // A few frames.
    std::thread::sleep(Duration::from_millis(500));
    session
}

/// Waits for memlive to end, reading its terminal meanwhile if it is still
/// there; then checks that it ended with success and stopped its program.
fn ended(mut session: Session, why: &str) {
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut seen = Vec::new();
    let status = loop {
        if let Some(t) = session.terminal.as_mut() {
            drain(t, &mut seen);
        }
        if let Some(status) = session.memlive.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "memlive still runs 20 s after {why}");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(status.success(), "after {why}, memlive ended with {status}");
    let deadline = Instant::now() + Duration::from_secs(5);
    while runs(session.program) {
        assert!(Instant::now() < deadline, "the program still runs after memlive left on {why}");
        std::thread::sleep(Duration::from_millis(50));
    }
    session.program = 0;
}

#[test]
fn sigterm_leaves_as_quitting_does() {
    let session = start();
    // SAFETY: a plain system call.
    unsafe { libc::kill(session.memlive.id() as i32, libc::SIGTERM) };
    ended(session, "SIGTERM");
}

#[test]
fn a_terminal_that_hangs_up_leaves_as_quitting_does() {
    let mut session = start();
    // Closing the terminal's other end hangs it up: its descriptors go dead,
    // and the kernel sends SIGHUP to memlive, which leads its session.
    let terminal = session.terminal.take().unwrap();
    assert!(terminal.as_raw_fd() >= 0);
    drop(terminal);
    ended(session, "the terminal hung up");
}

/// Under `nohup`, SIGHUP stays ignored, so memlive learns of the hangup
/// from its terminal alone: it leaves as quitting does all the same. What
/// it prints after, restoring the terminal first, must then not reach the
/// dead terminal: a failed print panics, and a second panic in the panic
/// hook would abort memlive with its program still running.
#[test]
fn a_terminal_that_hangs_up_under_nohup_leaves_as_quitting_does() {
    let mut session = start_with(true);
    drop(session.terminal.take().unwrap());
    ended(session, "the terminal hung up under nohup");
}

/// A terminal that hangs up while the input library waits for the rest of
/// an escape sequence, such as a mouse report cut short, leaves that
/// library reading end-of-file at once and for ever: memlive leaves all
/// the same.
#[test]
fn a_terminal_that_hangs_up_inside_an_escape_sequence_leaves_as_quitting_does() {
    let mut session = start();
    let mut terminal = session.terminal.take().unwrap();
    // The first half of a mouse report, and time for the interface to read
    // it and wait for the rest.
    terminal.write_all(b"\x1b[<35;10").unwrap();
    std::thread::sleep(Duration::from_millis(500));
    drop(terminal);
    ended(session, "the terminal hung up inside an escape sequence");
}
