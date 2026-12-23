//! A program whose dynamic loader is not glibc's, such as musl's, is launched
//! once: memlive asks only glibc's loader for the libraries a program will map
//! (`LD_TRACE_LOADED_OBJECTS`), since any other would run the program itself,
//! and does not preload the agent, built for glibc, into it; it says so. There
//! is no musl here, so the program names a stand-in loader built here with gcc,
//! which appends a line to a file each time it is executed and runs nothing
//! else.
#![cfg(feature = "collect")]

use std::fs::File;
use std::io::Read;
use std::os::fd::{FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use mlv_testkit::{Need, is_root, skip};

const MEMLIVE: &str = env!("CARGO_BIN_EXE_memlive");

/// The stand-in loader: no C library, system calls made directly. `LOG`
/// names the file it appends to.
const STAND_IN: &str = r#"
#include <fcntl.h>
#include <sys/syscall.h>
static long sys(long n, long a, long b, long c, long d) {
#if defined(__x86_64__)
    register long r10 __asm__("r10") = d;
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10) : "rcx", "r11", "memory");
    return r;
#elif defined(__aarch64__)
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    __asm__ volatile("svc 0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory");
    return x0;
#endif
}
__attribute__((noreturn)) void _start(void) {
    static const char line[] = "executed\n";
    long fd = sys(SYS_openat, AT_FDCWD, (long)LOG, O_WRONLY | O_APPEND | O_CREAT, 0644);
    if (fd >= 0) {
        sys(SYS_write, fd, (long)line, sizeof line - 1, 0);
        sys(SYS_close, fd, 0, 0, 0);
    }
    for (;;) sys(SYS_exit_group, fd >= 0 ? 0 : 1, 0, 0, 0);
}
"#;

/// A directory of the test's own, removed when dropped.
struct Dir(PathBuf);

impl Dir {
    fn new(what: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("memlive-loader-{what}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        Dir(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What the test runs: the program, its stand-in loader, and the file the
/// loader appends to.
struct Built {
    program: PathBuf,
    loader: PathBuf,
    log: PathBuf,
}

/// Builds the stand-in loader and a program naming it into `dir`; `None`
/// once the test skips without gcc.
fn build(dir: &Dir) -> Option<Built> {
    let gcc = |args: &[&str]| Command::new("gcc").args(args).status().is_ok_and(|s| s.success());
    let path = |name: &str| dir.0.join(name);
    let s = |p: &Path| p.to_str().expect("a temporary path in UTF-8").to_string();
    let (loader_c, loader, log) = (path("loader.c"), path("loader"), path("executions"));
    let (program_c, program) = (path("program.c"), path("program"));
    std::fs::write(&loader_c, STAND_IN).unwrap();
    std::fs::write(&program_c, "int main(void) { return 0; }\n").unwrap();
    let built =
        gcc(&[
            "-O2",
            "-static",
            "-no-pie",
            "-nostdlib",
            "-fno-stack-protector",
            &format!("-DLOG=\"{}\"", s(&log)),
            "-o",
            &s(&loader),
            &s(&loader_c),
        ]) && gcc(&["-O2", &format!("-Wl,--dynamic-linker={}", s(&loader)), "-o", &s(&program), &s(&program_c)]);
    if !built {
        skip(Need::Gcc, "gcc could not build the stand-in loader and its program");
        return None;
    }
    Some(Built { program, loader, log })
}

/// How many times the program was executed.
fn executions(built: &Built) -> usize {
    std::fs::read_to_string(&built.log).map_or(0, |s| s.lines().count())
}

/// What memlive says of the agent for a program on the stand-in loader.
fn not_used(built: &Built) -> String {
    let loader = built.loader.display();
    let why = format!("the agent only works with glibc, but the program uses another dynamic loader, {loader}");
    if is_root() {
        format!("memlive uses uprobes instead of the agent to trace allocations: {why}")
    } else {
        format!("allocations are not traced: {why}, and uprobes need root")
    }
}

/// A process killed and reaped when dropped.
struct Reap(Child);

impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// `memlive record -- PROGRAM` executes the program once, and says that the
/// agent is not used, and why.
#[test]
fn record_executes_a_program_on_another_loader_once() {
    let dir = Dir::new("record");
    let Some(built) = build(&dir) else { return };
    let mut cmd = Command::new(MEMLIVE);
    cmd.arg("record")
        .arg("-o")
        .arg(dir.0.join("r.mlvr"))
        .arg("--")
        .arg(&built.program)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    // As root, the recording is root's, in a directory root made.
    for var in ["SUDO_UID", "SUDO_GID", "PKEXEC_UID", "DOAS_USER"] {
        cmd.env_remove(var);
    }
    let mut memlive = Reap(cmd.spawn().expect("starting memlive"));
    let mut stderr = memlive.0.stderr.take().unwrap();
    let reader = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = stderr.read_to_string(&mut text);
        text
    });
    let deadline = Instant::now() + Duration::from_secs(60);
    while memlive.0.try_wait().unwrap().is_none() {
        assert!(Instant::now() < deadline, "memlive record did not end with its program");
        std::thread::sleep(Duration::from_millis(50));
    }
    let printed = reader.join().unwrap();
    assert_eq!(executions(&built), 1, "the program was executed more than once:\n{printed}");
    let said = format!("warning: setting up: {}", not_used(&built));
    assert!(printed.contains(&said), "memlive did not say {said:?}:\n{printed}");
}

/// `memlive run -- PROGRAM`, in a terminal of its own, executes the program
/// once.
#[test]
fn run_executes_a_program_on_another_loader_once() {
    let dir = Dir::new("run");
    let Some(built) = build(&dir) else { return };
    let (mut master, mut slave) = (0, 0);
    let size = libc::winsize { ws_row: 30, ws_col: 100, ws_xpixel: 0, ws_ypixel: 0 };
    // SAFETY: valid out-pointers; the descriptors are owned below.
    let (mut terminal, slave) = unsafe {
        assert_eq!(libc::openpty(&mut master, &mut slave, std::ptr::null_mut(), std::ptr::null(), &size), 0);
        libc::fcntl(master, libc::F_SETFL, libc::O_NONBLOCK);
        // Close-on-exec, so that memlive keeps no copy of the master end.
        libc::fcntl(master, libc::F_SETFD, libc::FD_CLOEXEC);
        libc::fcntl(slave, libc::F_SETFD, libc::FD_CLOEXEC);
        (File::from_raw_fd(master), OwnedFd::from_raw_fd(slave))
    };
    let mut cmd = Command::new(MEMLIVE);
    cmd.arg("run")
        .arg("--")
        .arg(&built.program)
        .stdin(Stdio::from(slave.try_clone().unwrap()))
        .stdout(Stdio::from(slave.try_clone().unwrap()))
        .stderr(Stdio::from(slave));
    // As root, the program is root's: the directory is, where the loader writes.
    for var in ["SUDO_UID", "SUDO_GID", "PKEXEC_UID", "DOAS_USER"] {
        cmd.env_remove(var);
    }
    // SAFETY: only system calls between fork and exec.
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(|| {
            // Its own session, the terminal its controlling one.
            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut memlive = Reap(cmd.spawn().expect("starting memlive"));
    let mut seen = Vec::new();
    let mut drain = |terminal: &mut File| {
        let mut buf = [0u8; 65536];
        while let Ok(n) = terminal.read(&mut buf) {
            if n == 0 {
                break;
            }
            seen.extend_from_slice(&buf[..n]);
        }
        seen.windows(8).any(|w| w == b"\x1b[?1049h")
    };
    // The interface is up (the alternate screen) and the program was
    // executed; then a second more, for anything that would follow.
    let deadline = Instant::now() + Duration::from_secs(30);
    while !(drain(&mut terminal) && executions(&built) > 0) {
        assert!(Instant::now() < deadline, "memlive run did not start the program and its interface");
        assert!(memlive.0.try_wait().unwrap().is_none(), "memlive ended");
        std::thread::sleep(Duration::from_millis(50));
    }
    std::thread::sleep(Duration::from_secs(1));
    // SAFETY: a plain system call.
    unsafe { libc::kill(memlive.0.id() as i32, libc::SIGTERM) };
    let deadline = Instant::now() + Duration::from_secs(20);
    while memlive.0.try_wait().unwrap().is_none() {
        drain(&mut terminal);
        assert!(Instant::now() < deadline, "memlive still runs 20 s after SIGTERM");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(executions(&built), 1, "the program was executed more than once");
}
