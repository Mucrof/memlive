//! A program with file capabilities (`setcap`), launched by a user without
//! them, runs in glibc's secure mode (`AT_SECURE`): measured with glibc
//! 2.43, its loader then runs the program under `LD_TRACE_LOADED_OBJECTS`
//! rather than list its libraries, and ignores LD_PRELOAD without a word.
//! So `memlive run` and `record --` neither ask its loader, which would
//! execute it an extra time, nor preload the agent, and say why, as for a
//! setuid program. Root gives the program its capability; memlive then runs
//! as the user who ran sudo.
#![cfg(feature = "collect")]

use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use mlv_testkit::{Need, skip};

const MEMLIVE: &str = env!("CARGO_BIN_EXE_memlive");

/// Appends a line to `LOG` each time its main runs.
const PROGRAM: &str = r#"
#include <stdio.h>
int main(void) {
    FILE *f = fopen(LOG, "a");
    if (!f) return 1;
    fputs("ran\n", f);
    return fclose(f) != 0;
}
"#;

/// A directory of the test's own, removed when dropped. In cargo's
/// directory for tests, not /tmp: a file system mounted `nosuid`, as /tmp
/// is here, ignores file capabilities.
struct Dir(PathBuf);

impl Dir {
    fn new(what: &str, owner: (u32, u32)) -> Dir {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("memlive-caps-{what}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::os::unix::fs::chown(&dir, Some(owner.0), Some(owner.1)).unwrap();
        Dir(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The user who ran sudo, for memlive to run as; None if not under sudo
/// as root.
fn invoking_user() -> Option<(u32, u32)> {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return None;
    }
    let var = |k: &str| std::env::var(k).ok()?.parse::<u32>().ok();
    Some((var("SUDO_UID")?, var("SUDO_GID")?)).filter(|&(uid, _)| uid != 0)
}

/// Gives `path` CAP_NET_RAW, permitted and effective, as `setcap
/// cap_net_raw+ep` does (VFS_CAP_REVISION_2, little-endian words).
fn give_capability(path: &Path) {
    let mut caps = Vec::new();
    for word in [0x0200_0001u32, 1 << 13, 0, 0, 0] {
        caps.extend_from_slice(&word.to_le_bytes());
    }
    let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: NUL-terminated strings and a buffer of the length given.
    let set =
        unsafe { libc::setxattr(c.as_ptr(), c"security.capability".as_ptr(), caps.as_ptr().cast(), caps.len(), 0) };
    assert_eq!(set, 0, "setting the capability: {}", std::io::Error::last_os_error());
}

/// `memlive record -- PROGRAM`, run as the user who ran sudo, on a program
/// with a file capability: the program runs once, and memlive says why the
/// agent is not used.
#[test]
fn a_program_with_file_capabilities_is_executed_once_and_said_untraced() {
    let Some(user) = invoking_user() else {
        return skip(Need::Sudo, "it gives a file capabilities as root, then runs memlive as the user who ran sudo");
    };
    let dir = Dir::new("record", user);
    let (source, program, log) = (dir.0.join("program.c"), dir.0.join("program"), dir.0.join("executions"));
    std::fs::write(&source, PROGRAM).unwrap();
    let define = format!("-DLOG=\"{}\"", log.display());
    let built = Command::new("gcc").args(["-O2", &define, "-o"]).arg(&program).arg(&source).status();
    if !built.is_ok_and(|s| s.success()) {
        return skip(Need::Gcc, "gcc could not build the test program");
    }
    give_capability(&program);
    let mut cmd = Command::new(MEMLIVE);
    cmd.arg("record")
        .arg("-o")
        .arg(dir.0.join("r.mlvr"))
        .arg("--")
        .arg(&program)
        .uid(user.0)
        .gid(user.1)
        .env("HOME", &dir.0)
        .env_remove("XDG_RUNTIME_DIR")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    for var in ["SUDO_UID", "SUDO_GID", "SUDO_USER", "PKEXEC_UID", "DOAS_USER"] {
        cmd.env_remove(var);
    }
    let mut memlive = cmd.spawn().expect("starting memlive");
    let mut stderr = memlive.stderr.take().unwrap();
    let reader = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = stderr.read_to_string(&mut text);
        text
    });
    let deadline = Instant::now() + Duration::from_secs(60);
    while memlive.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            let _ = memlive.kill();
            let _ = memlive.wait();
            panic!("memlive record did not end with its program");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let printed = reader.join().unwrap();
    let executions = std::fs::read_to_string(&log).map_or(0, |s| s.lines().count());
    assert_eq!(executions, 1, "the program was executed {executions} times:\n{printed}");
    let said = "warning: setting up: allocations are not traced: the program has file capabilities (setcap), so for a \
                user without them the loader runs it in secure mode, which ignores LD_PRELOAD, and uprobes need root";
    assert!(printed.contains(said), "memlive did not say {said:?}:\n{printed}");
}
