//! What `memlive record` leaves behind, and what it says of it: every crash that
//! a flight recorder saves is kept.
#![cfg(feature = "collect")]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use mlv_core::Body;
use mlv_format::{Player, Reader};

const MEMLIVE: &str = env!("CARGO_BIN_EXE_memlive");

/// A directory of the test's own, removed when dropped. Anyone may write in it:
/// as root, memlive writes its files as the user who ran sudo.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("memlive-record-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o1777)).unwrap();
        Dir(dir)
    }

    fn files(&self) -> Vec<String> {
        let files = std::fs::read_dir(&self.0).unwrap();
        let mut names: Vec<String> = files.map(|f| f.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A `memlive record` that runs, and its program: both end with the test, even
/// one that fails while they wait for it. They stay in the process group of the
/// test, so that a signal which `timeout` or Ctrl-C sends there ends them too.
struct Recording(Option<Child>);

impl Drop for Recording {
    fn drop(&mut self) {
        if let Some(mut memlive) = self.0.take() {
            for program in children(memlive.id()) {
                // SAFETY: a plain system call; the pid is that of memlive's
                // program, which nothing but memlive reaps.
                unsafe { libc::kill(program as libc::pid_t, libc::SIGKILL) };
            }
            let _ = memlive.kill();
            let _ = memlive.wait();
        }
    }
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

/// Starts `memlive record` with `args`, to run `program`.
fn record(args: &[&str], output: &Path, program: &[&str]) -> Recording {
    let mut cmd = Command::new(MEMLIVE);
    cmd.arg("record").args(args).arg("-o").arg(output).arg("--").args(program);
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    Recording(Some(cmd.spawn().unwrap()))
}

/// Waits for `memlive` to end: whether it went well, and what it said.
fn ended(mut memlive: Recording) -> (bool, String) {
    let out = memlive.0.take().unwrap().wait_with_output().unwrap();
    (out.status.success(), String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned())
}

/// Whether the recording at `path` ends with its program killed by SIGSEGV.
fn holds_a_crash(path: &Path) -> bool {
    let mut player = Player::new(Reader::open(path).unwrap_or_else(|e| panic!("{e:#}")));
    let mut crashed = false;
    player
        .for_each_event(|e| crashed |= matches!(&e.body, Body::Exit(info) if info.signal == Some(libc::SIGSEGV)))
        .unwrap();
    crashed
}

/// A supervisor starts the flight recorder again after each crash, always with
/// the same `-o`: every crash is kept, in a file that memlive names.
#[test]
fn the_flight_recorder_keeps_every_crash() {
    let dir = Dir::new("crashes");
    // A copy of the shell, which belongs to no package: a crash reporter such
    // as Ubuntu's apport then writes no report of it.
    let victim = dir.0.join("victim");
    std::fs::copy("/bin/sh", &victim).unwrap();
    let output = dir.0.join("crash.mlvr");
    for (n, name) in ["crash.mlvr", "crash-2.mlvr", "crash-3.mlvr"].into_iter().enumerate() {
        let kept: Vec<Vec<u8>> =
            (1..=n).map(|n| std::fs::read(mlv_format::output::numbered(&output, n as u32)).unwrap()).collect();
        let program = [victim.to_str().unwrap(), "-c", "kill -SEGV $$"];
        let (done, said) = ended(record(&["--keep-last", "30s"], &output, &program));
        assert!(done, "{said}");
        let saved = dir.0.join(name);
        assert!(said.contains(&format!("saves them to {} (", saved.display())), "{said}");
        assert!(said.contains(&format!("memlive replay {} (the program was killed", saved.display())), "{said}");
        assert_eq!(said.contains("crash.mlvr exists already"), n > 0, "{said}");
        assert!(holds_a_crash(&saved), "{name}");
        for (n, kept) in kept.iter().enumerate() {
            let earlier = mlv_format::output::numbered(&output, n as u32 + 1);
            assert!(&std::fs::read(&earlier).unwrap() == kept, "{} was replaced", earlier.display());
        }
    }
    assert_eq!(dir.files(), ["crash-2.mlvr", "crash-3.mlvr", "crash.mlvr", "victim"]);
}
