//! `memlive core` as a user runs it: the first screen of a crash names the
//! signal, its address and the thread, and a file that cannot be shown is
//! refused with a message and an exit status, before the terminal is touched.
//!
//! The core files are made here; `mlv-testbed` opens those gdb and the kernel
//! write.
#![cfg(feature = "collect")]

use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use mlv_testkit::corefile::{
    Function, HEAP, Image, PAGE, PROGRAM, STACK, add_functions, first_frame, frame, gdb, kernel, program, put, thread,
};

const MEMLIVE: &str = env!("CARGO_BIN_EXE_memlive");

/// A directory of the test's own, removed when dropped.
struct Dir(PathBuf);

impl Dir {
    fn new(what: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("memlive-core-{what}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        Dir(dir)
    }

    fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// memlive on a terminal of its own, killed when dropped.
struct Session {
    memlive: Child,
    terminal: File,
    seen: Vec<u8>,
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.memlive.kill();
        let _ = self.memlive.wait();
    }
}

impl Session {
    fn open(file: &Path) -> Session {
        Session::open_with(file, &[])
    }

    fn open_with(file: &Path, options: &[&OsStr]) -> Session {
        let (mut master, mut slave) = (0, 0);
        let size = libc::winsize { ws_row: 44, ws_col: 140, ws_xpixel: 0, ws_ypixel: 0 };
        // SAFETY: valid out-pointers; the descriptors are owned below. Both
        // close on exec: the slave becomes memlive's standard streams through
        // dup2, which clears the flag on them.
        let (terminal, slave) = unsafe {
            assert_eq!(libc::openpty(&mut master, &mut slave, std::ptr::null_mut(), std::ptr::null(), &size), 0);
            libc::fcntl(master, libc::F_SETFL, libc::O_NONBLOCK);
            libc::fcntl(master, libc::F_SETFD, libc::FD_CLOEXEC);
            libc::fcntl(slave, libc::F_SETFD, libc::FD_CLOEXEC);
            (File::from_raw_fd(master), OwnedFd::from_raw_fd(slave))
        };
        let mut command = Command::new(MEMLIVE);
        command
            .env("MEMLIVE_GRAPHICS", "off")
            .arg("core")
            .arg(file)
            .args(options)
            .stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::from(slave.try_clone().unwrap()))
            .stderr(Stdio::from(slave));
        // SAFETY: only system calls between fork and exec.
        unsafe {
            command.pre_exec(|| {
                // Its own session, the terminal its controlling one.
                if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        Session { memlive: command.spawn().expect("starting memlive"), terminal, seen: Vec::new() }
    }

    /// Reads what memlive draws until all of `words` came. The spaces between
    /// words are not drawn again where the screen is blank, so a word is as much
    /// as comes in one piece.
    fn wait_for(&mut self, words: &[&str]) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let mut buf = [0u8; 65536];
            while let Ok(n @ 1..) = self.terminal.read(&mut buf) {
                self.seen.extend_from_slice(&buf[..n]);
            }
            let text = String::from_utf8_lossy(&self.seen);
            let missing: Vec<&&str> = words.iter().filter(|w| !text.contains(**w)).collect();
            if missing.is_empty() {
                return;
            }
            let ended = self.memlive.try_wait().unwrap();
            assert!(ended.is_none() && Instant::now() < deadline, "{missing:?} never came, {ended:?}:\n{text}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn leave(mut self) {
        self.terminal.write_all(b"q").unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let mut buf = [0u8; 65536];
            while let Ok(1..) = self.terminal.read(&mut buf) {}
            if let Some(status) = self.memlive.try_wait().unwrap() {
                assert!(status.success(), "{status}");
                return;
            }
            assert!(Instant::now() < deadline, "memlive did not leave");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// The first screen of a null pointer's core file names the signal, the address
/// and the thread, and the map starts at that thread's stack; `q` leaves.
#[test]
fn the_first_screen_says_what_happened() {
    let dir = Dir::new("shown");
    let file = dir.file("core.11", &kernel(b"/no/such/prog").bytes());
    let mut session = Session::open(&file);
    session.wait_for(&["SIGSEGV", "(11)", "0x10", "SEGV_MAPERR", "12", "prog+0x1008", "0x7f0000002000", "core.11"]);
    // Its program is not there to say where the stack goes on.
    session.wait_for(&["called", "known:", "prog:", "path", "here"]);
    session.leave();
}

/// Where the program's unwind information is known, what had called the code
/// the thread was in is on the first screen too.
#[test]
fn the_first_screen_says_what_had_called_it() {
    let function = |i: u32, keeps| Function { start: 0x1000 + 0x100 * i, len: 0x100, keeps, signal: false };
    let mut file = program(1, 0xc3);
    add_functions(&mut file, &[function(0, frame(16)), function(1, frame(32)), function(2, first_frame())], true);
    let mut image = kernel(b"/no/such/prog");
    image.loads[0].bytes = file[..PAGE as usize].to_vec();
    image.notes.retain(|n| ![1, 0x401].contains(&n.1));
    thread(&mut image, 12, 11, PROGRAM + PAGE + 8, STACK + 0x1000, HEAP);
    for (at, code) in [(8, 0x1120u64), (40, 0x1220)] {
        put(image.at(STACK + 0x1000 + at), 0, &(PROGRAM + code).to_le_bytes());
    }
    let dir = Dir::new("called");
    let mut session = Session::open(&dir.file("core", &image.bytes()));
    session.wait_for(&["prog+0x1008", "called", "prog+0x1120", "prog+0x1220"]);
    session.leave();
}

/// One cut short says so, and one that gdb wrote of a running program that there
/// was no signal.
#[test]
fn a_cut_file_and_one_without_a_signal_open_too() {
    let dir = Dir::new("others");
    let whole = kernel(b"/no/such/prog").bytes();
    let mut session = Session::open(&dir.file("cut", &whole[..whole.len() - 8192]));
    session.wait_for(&["SIGSEGV", "short:", "missing"]);
    session.leave();
    let mut image = gdb(b"/no/such/prog");
    without_signal(&mut image);
    let mut session = Session::open(&dir.file("gdb", &image.bytes()));
    session.wait_for(&["signal:", "gdb", "stopped"]);
    session.leave();
}

/// A program that is not at its path is found in a directory given with
/// `--files`, which the first screen names where it is missing, and Help says
/// where it was. What is no directory is refused.
#[test]
fn the_program_is_looked_for_where_the_user_says() {
    let dir = Dir::new("files");
    let core = dir.file("core", &kernel(b"/no/such/prog").bytes());
    let mut session = Session::open(&core);
    session.wait_for(&["SIGSEGV", "--files"]);
    session.leave();
    let build = dir.0.join("build");
    std::fs::create_dir(&build).unwrap();
    let there = dir.file("build/prog", &program(1, 0xc3));
    let mut session = Session::open_with(&core, &["--files".as_ref(), build.as_ref()]);
    session.wait_for(&["SIGSEGV"]);
    session.terminal.write_all(b"7").unwrap();
    session.wait_for(&["code", "read", there.to_str().unwrap()]);
    session.leave();
    let options = [core.as_os_str(), "--files".as_ref(), there.as_ref()];
    let refused = Command::new(MEMLIVE).arg("core").args(options).stdin(Stdio::null()).output().unwrap();
    let said = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(refused.status.code(), Some(1), "{said}");
    assert!(said.contains("--files needs a directory, but ") && said.contains("build/prog is not one"), "{said}");
}

/// Clears the signal of every thread.
fn without_signal(image: &mut Image) {
    image.notes.retain(|n| n.1 != 0x5349_4749);
    for (_, _, status) in image.notes.iter_mut().filter(|n| n.1 == 1) {
        put(status, 0, &[0; 4]);
        put(status, 12, &[0; 2]);
    }
}

fn refusal(file: &Path) -> String {
    let Output { status, stdout, stderr } =
        Command::new(MEMLIVE).arg("core").arg(file).stdin(Stdio::null()).output().unwrap();
    let said = String::from_utf8_lossy(&stderr).into_owned();
    assert_eq!((status.code(), stdout.len()), (Some(1), 0), "{said}");
    assert!(said.starts_with("Error: cannot open "), "{said}");
    said
}

/// A file that is no core file memlive reads ends in a message that says what
/// it is, and how to unpack it if it is packed.
#[test]
fn other_files_are_refused_with_a_message() {
    let dir = Dir::new("refused");
    assert!(refusal(&dir.0.join("none")).contains("No such file"));
    assert!(refusal(&dir.0).contains("not a regular file"));
    assert!(refusal(Path::new("/dev/zero")).contains("not a regular file"));
    assert!(refusal(&dir.file("empty", b"")).contains("empty"));
    assert!(refusal(&dir.file("text", b"hello, this is no core file at all")).contains("it is not a core file"));
    assert!(refusal(Path::new(MEMLIVE)).contains("not a core file"));
    let packed = refusal(&dir.file("core.zst", b"\x28\xb5\x2f\xfd and what follows"));
    assert!(packed.contains("zstd -d") && packed.contains("core.zst"), "{packed}");
    let mut other = kernel(b"/no/such/prog").bytes();
    put(&mut other, 18, &243u16.to_le_bytes());
    assert!(refusal(&dir.file("riscv", &other)).contains("RISC-V"));
    let fifo = dir.0.join("fifo");
    let name = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    // SAFETY: a valid C string.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    assert!(refusal(&fifo).contains("not a regular file"), "without waiting for a writer");
}

/// A file that claims far more than it holds is opened, or refused, in a few MiB
/// of memory: nothing is set aside for what is only said to be there.
#[test]
fn a_lying_file_takes_little_memory() {
    let dir = Dir::new("lying");
    let honest = kernel(b"/no/such/prog").bytes();
    let peak = |file: &Path| {
        let mut session = Session::open(file);
        session.wait_for(&["SIGSEGV"]);
        std::thread::sleep(Duration::from_millis(500));
        let status = std::fs::read_to_string(format!("/proc/{}/status", session.memlive.id())).unwrap();
        let peak = status.lines().find_map(|l| l.strip_prefix("VmHWM:")).expect("its peak");
        let kib: u64 = peak.trim().trim_end_matches(" kB").parse().unwrap();
        session.leave();
        kib >> 10
    };
    let usual = peak(&dir.file("honest", &honest));
    // The stack claims 2^45 bytes, in the file and in memory.
    let mut lying = honest.clone();
    let header = (64..).step_by(56).find(|&at| lying[at + 16..at + 24] == STACK.to_le_bytes()).unwrap();
    put(&mut lying, header + 32, &(1u64 << 45).to_le_bytes());
    put(&mut lying, header + 40, &(1u64 << 45).to_le_bytes());
    let lied = peak(&dir.file("lying", &lying));
    assert!(lied <= usual + 16, "{lied} MiB, where an honest file takes {usual} MiB");
}
