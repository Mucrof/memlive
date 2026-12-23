//! The interface takes all the input its terminal holds, at once: after a
//! paste of 64 KiB, mouse movements that change nothing and then `q`,
//! `memlive run` leaves as quitting does, with no input after it. crossterm,
//! which reads the terminal for the interface, reads at most 1 KiB of it at
//! each readiness and returns at the first event it makes of them: the rest
//! of a paste that has all arrived would wait for the next input, and the
//! `q` with it.
//!
//! What another program writes over the screen, memlive does not see. Ctrl+L
//! has it draw all of the screen again.
//!
//! memlive asks the terminal whether it shows images. tmux and GNU screen take
//! one of these questions for the title of the window, so it is not asked there.
#![cfg(feature = "collect")]

use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use mlv_testkit::terminal::{Screen, Terminal};
use mlv_testkit::{Need, is_root, skip};

/// memlive and the program it runs, killed when dropped (a test that
/// failed).
struct Session {
    memlive: Child,
    /// 0 until found, and once it ended.
    program: u32,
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

/// The children of process `pid`.
fn children(pid: u32) -> Vec<u32> {
    let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) else { return Vec::new() };
    tasks
        .flatten()
        .filter_map(|t| std::fs::read_to_string(t.path().join("children")).ok())
        .flat_map(|c| c.split_whitespace().filter_map(|p| p.parse().ok()).collect::<Vec<u32>>())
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

#[test]
fn a_large_paste_is_all_taken_at_once() {
    let (mut master, mut slave) = (0, 0);
    let size = libc::winsize { ws_row: 30, ws_col: 100, ws_xpixel: 0, ws_ypixel: 0 };
    // SAFETY: valid out-pointers; the descriptors are owned below. Both
    // close on exec: the slave becomes memlive's standard streams through
    // dup2, which clears the flag on them.
    let (mut terminal, slave) = unsafe {
        assert_eq!(libc::openpty(&mut master, &mut slave, std::ptr::null_mut(), std::ptr::null(), &size), 0);
        libc::fcntl(master, libc::F_SETFL, libc::O_NONBLOCK);
        libc::fcntl(master, libc::F_SETFD, libc::FD_CLOEXEC);
        libc::fcntl(slave, libc::F_SETFD, libc::FD_CLOEXEC);
        (File::from_raw_fd(master), OwnedFd::from_raw_fd(slave))
    };
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_memlive"));
    // No questions to the terminal about what it can draw: the paste would
    // be read as their answers.
    cmd.env("MEMLIVE_GRAPHICS", "off");
    cmd.args(["run", "--", "sleep", "600"])
        .stdin(Stdio::from(slave.try_clone().unwrap()))
        .stdout(Stdio::from(slave.try_clone().unwrap()))
        .stderr(Stdio::from(slave));
    // SAFETY: only system calls between fork and exec.
    unsafe {
        cmd.pre_exec(|| {
            // Its own session, the terminal its controlling one.
            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut session = Session { memlive: cmd.spawn().expect("starting memlive"), program: 0 };
    let pid = session.memlive.id();
    let mut seen = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        drain(&mut terminal, &mut seen);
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
    // Movements of the pointer, as the terminal reports them once memlive
    // asked for the mouse, then `q`.
    let mut paste = Vec::new();
    for i in 0.. {
        if paste.len() >= 64 << 10 {
            break;
        }
        write!(paste, "\x1b[<35;{};{}M", 1 + i % 100, 1 + i / 100 % 30).unwrap();
    }
    paste.push(b'q');
    // Written as the terminal takes it, while what memlive draws is read:
    // memlive's frames would otherwise wait for room, and its input with
    // them.
    let mut written = 0;
    let deadline = Instant::now() + Duration::from_secs(30);
    while written < paste.len() {
        match terminal.write(&paste[written..]) {
            Ok(n) => written += n,
            Err(e) if e.kind() == ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(1)),
            Err(e) => panic!("writing the paste: {e}"),
        }
        drain(&mut terminal, &mut seen);
        assert!(Instant::now() < deadline, "the terminal took {written} of the paste's {} bytes", paste.len());
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        drain(&mut terminal, &mut seen);
        if let Some(status) = session.memlive.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "memlive still runs 20 s after a paste that ends in q");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(status.success(), "after a paste that ends in q, memlive ended with {status}");
    let deadline = Instant::now() + Duration::from_secs(5);
    while runs(session.program) {
        assert!(Instant::now() < deadline, "the program still runs after memlive left");
        std::thread::sleep(Duration::from_millis(50));
    }
    session.program = 0;
}

/// sudo starts memlive without the variables that tell of a screen. Here a shell
/// that has the variable stands for sudo.
#[test]
fn a_screen_around_sudo_is_not_asked_for_images() {
    if is_root() {
        return skip(Need::User, "above root's memlive may be a real sudo, and a tmux around that");
    }
    let asked = |screen: Option<&str>| {
        let mut shell = Command::new("sh");
        let memlive = "env -u STY SUDO_UID=1000 \"$0\" run -- sleep 600; exit";
        shell.args(["-c", memlive, env!("CARGO_BIN_EXE_memlive")]);
        for var in ["TMUX", "STY", "KONSOLE_VERSION", "WEZTERM_EXECUTABLE", "TERM_PROGRAM", "MEMLIVE_GRAPHICS"] {
            shell.env_remove(var);
        }
        shell.env("TERM", "xterm-256color").envs(screen.map(|name| ("STY", name)));
        let mut terminal = Terminal::start(&mut shell, (100, 30), Duration::from_secs(30));
        terminal.until_text("Mappings");
        let asked = terminal.written.windows(3).any(|w| w == b"\x1b_G");
        terminal.write(b"q");
        terminal.status();
        asked
    };
    assert!(asked(None), "a terminal that may be kitty is asked");
    assert!(!asked(Some("4242.pts-0.host")), "the screen takes the question for a title");
}

#[test]
fn ctrl_l_draws_the_screen_again() {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_memlive"));
    cmd.args(["run", "--", "sleep", "600"]);
    let mut terminal = Terminal::start(&mut cmd, (100, 30), Duration::from_secs(30));
    terminal.until_text("Mappings");
    let tabs = terminal.screen.rows.iter().position(|row| row.iter().collect::<String>().contains("Mappings"));
    let tabs = tabs.expect("the row was just seen");
    let row = |screen: &Screen| screen.rows[tabs].iter().collect::<String>();
    let before = row(&terminal.screen);

    let noise = "#".repeat(100);
    terminal.others_write(&format!("\x1b[{};1H{noise}", tabs + 1));
    terminal.until("what another program wrote", |screen| row(screen) == noise);
    // It stays while memlive draws what changes.
    assert!(!terminal.shows_within(Duration::from_secs(2), |screen| row(screen) != noise));
    terminal.write(b"\x0c");
    terminal.until("the tabs again", |screen| row(screen) == before);
    terminal.write(b"q");
    assert!(terminal.status().success());
}
