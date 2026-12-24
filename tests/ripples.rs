//! `O` with the interface on a terminal of the test's: in `memlive run`, through
//! serve, and in a core file. The program is mlv-testkit's `structures.c`, which has
//! a tree of 255 blocks on 8 levels in a variable.
#![cfg(feature = "collect")]

use std::io::{BufRead, BufReader};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use mlv_testkit::terminal::Terminal;
use mlv_testkit::{Need, is_root, programs, skip};

const MEMLIVE: &str = env!("CARGO_BIN_EXE_memlive");

/// The program, where memlive can trace it.
fn structures() -> Option<&'static str> {
    if !is_root() && !mlv_trace::agent::built_in() {
        skip(Need::Agent, "memlive was built without the preload agent");
        return None;
    }
    programs::structures()
}

/// Runs memlive with `args`, and once `ready` is on the screen, has it follow the
/// pointers from the variable `tree`.
fn follows_the_tree(args: &[&str], ready: &str) {
    let mut cmd = Command::new(MEMLIVE);
    cmd.args(args).env("MEMLIVE_GRAPHICS", "off").env("TERM", "xterm-256color");
    let mut memlive = Terminal::start(&mut cmd, (160, 44), Duration::from_secs(40));
    memlive.until_text(ready);
    std::thread::sleep(Duration::from_secs(1));
    memlive.write(b"gtree\r");
    memlive.until_text("variable tree");
    memlive.write(b"O");
    memlive.until_text("ripples from variable tree");
    // By hand, a step at a time, and back.
    memlive.until_text(" of 8: ");
    memlive.write(b",,,,,,,,");
    memlive.until_text("0 of 8: this variable");
    memlive.write(b"...");
    memlive.until_text("3 of 8: 4 blocks, ");
    memlive.until_text("in all  7 blocks, ");
    // The rest comes by itself.
    memlive.write(b" ");
    memlive.until_text("after 8 steps");
    memlive.until_text("in all  255 blocks, ");
    memlive.until_text("all this variable leads to");
    memlive.write(b"O");
    memlive.until("the ripples gone", |screen| !screen.text().contains("ripples from"));
    memlive.write(b"q");
    memlive.ends();
}

#[test]
fn a_tree_lights_up_step_by_step() {
    let Some(program) = structures() else { return };
    follows_the_tree(&["run", "--", program], "LIVE");
}

#[test]
fn a_tree_lights_up_through_serve() {
    let Some(program) = structures() else { return };
    follows_the_tree(&["view", "--", MEMLIVE, "serve", "--stdio", "--", program], "LIVE");
}

/// memlive finds the blocks in glibc's records there, and the pointers in the
/// memory that the file holds.
#[test]
fn a_tree_lights_up_in_a_core_file() {
    let Some(program) = programs::structures() else { return };
    let dir = Dir::new();
    let Some(file) = core_file(program, &dir) else { return };
    follows_the_tree(&["core", file.to_str().unwrap()], "the heap has ");
}

/// A directory of the test's own, removed with what is in it.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Dir {
        let dir = std::env::temp_dir().join(format!("memlive-ripples-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("making a directory");
        Dir(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The program, killed and reaped when dropped.
struct Reap(Child);

impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The core file that `gcore` writes of the program once it is ready; `None` once
/// the test skipped for want of it.
fn core_file(program: &str, dir: &Dir) -> Option<PathBuf> {
    let mut command = Command::new(program);
    command.stdin(Stdio::piped()).stdout(Stdio::piped());
    // SAFETY: a plain system call between fork and exec: gdb is no parent of the
    // program, which Yama asks for.
    unsafe {
        command.pre_exec(|| {
            libc::prctl(libc::PR_SET_PTRACER, libc::PR_SET_PTRACER_ANY, 0, 0, 0);
            Ok(())
        })
    };
    let mut program = Reap(command.spawn().expect("starting the program"));
    let mut lines = BufReader::new(program.0.stdout.take().expect("piped")).lines();
    assert!(lines.any(|line| line.expect("reading what it says") == "ready"));
    let pid = program.0.id();
    let mut gcore = Command::new("gcore");
    let Ok(out) = gcore.arg("-o").arg(dir.0.join("core")).arg(pid.to_string()).stdin(Stdio::null()).output() else {
        skip(Need::Gdb, "gcore writes the core file of a running program");
        return None;
    };
    let said = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    if said.contains("ptrace: Operation not permitted") {
        skip(Need::Ptrace, "gcore may not trace the program");
        return None;
    }
    let file = dir.0.join(format!("core.{pid}"));
    assert!(file.exists(), "gcore wrote no core file:\n{said}");
    Some(file)
}
