//! How a program ended that memlive did not reap: the flight recorder of
//! `memlive record -p PID --keep-last 5s`, attached to a program that is then
//! killed by SIGSEGV, saves its last seconds, and the file says how the program
//! ended, although its parent, not memlive, reaped it. Without that status,
//! the default triggers would never fire for an attached program. A program
//! memlive started and the kernel reaped, memlive ignoring SIGCHLD, is seen
//! to end as well.
#![cfg(feature = "collect")]

use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};
use std::sync::Mutex;

use mlv_core::Body;
use mlv_format::{Player, Reader};

const MEMLIVE: &str = env!("CARGO_BIN_EXE_memlive");

/// Held while a test starts a process. The copy of the shell that the
/// flight recorder's test makes is open for writing until it is made, and
/// a child forked meanwhile keeps it open until it executes, which has the
/// kernel refuse to execute the copy (ETXTBSY).
static SPAWNING: Mutex<()> = Mutex::new(());

/// Linux keeps the status of a reaped process for the holders of a pidfd
/// of it from 6.15 on: before, a parent that reaps at once leaves none.
fn kernel_keeps_status() -> bool {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let version: Vec<u32> = release.split(['.', '-']).take(2).filter_map(|v| v.parse().ok()).collect();
    version >= vec![6, 15]
}

#[test]
fn the_flight_recorder_saves_an_attached_program_s_crash_and_names_it() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("memlive-exits-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    // Anyone may write in it: as root, memlive writes its files as the user
    // who ran sudo.
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o1777)).unwrap();
    // The test's own child, which kills itself with SIGSEGV after three
    // seconds; the test reaps it at once, as a shell or a service manager
    // would. It is a copy of the shell, which belongs to no package: a
    // crash reporter such as Ubuntu's apport then writes no report of it.
    let shell = dir.join("victim");
    let victim = {
        let _spawning = SPAWNING.lock().unwrap_or_else(|e| e.into_inner());
        std::fs::copy("/bin/sh", &shell).unwrap();
        Command::new(&shell).args(["-c", "sleep 3; kill -SEGV $$"]).spawn().unwrap()
    };
    let pid = victim.id();
    let reaper = std::thread::spawn(move || {
        let mut victim = victim;
        victim.wait().unwrap()
    });
    let saved = dir.join("crash.mlvr");
    let out = Command::new(MEMLIVE)
        .args(["record", "-p", &pid.to_string(), "--keep-last", "5s", "-o"])
        .arg(&saved)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(reaper.join().unwrap().signal(), Some(libc::SIGSEGV));
    let printed = String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned();
    assert!(out.status.success(), "{printed}");
    let mut player = Player::new(Reader::open(&saved).unwrap_or_else(|e| panic!("{e:#}: {printed}")));
    let mut exits = Vec::new();
    player
        .for_each_event(|e| {
            if let Body::Exit(info) = &e.body {
                exits.push(*info);
            }
        })
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(exits.len(), 1, "the save ends with the program's end: {printed}");
    if kernel_keeps_status() || exits[0].known() {
        assert_eq!(exits[0].signal, Some(libc::SIGSEGV), "{printed}");
        assert!(printed.contains("flight recorder: the program was killed by SIGSEGV (11)"), "{printed}");
    } else {
        // The crash trigger fires all the same, and says what is unknown.
        assert!(printed.contains("flight recorder: the program ended (memlive does not know how)"), "{printed}");
    }
}

/// A program memlive started and another reaped: started with SIGCHLD
/// ignored, as whatever starts it may leave it, memlive has its children
/// reaped by the kernel as they end, and `wait` tells it nothing. `record`
/// takes the end from the program's pidfd, with its status where the
/// kernel keeps it, says how the program ended, and ends the recording
/// with it. Where the status stays unknown, memlive says so instead of
/// ending with one of its own making.
#[test]
fn a_started_program_the_kernel_reaps_is_seen_to_end() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::CommandExt;
    let dir = std::env::temp_dir().join(format!("memlive-reaped-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    // Anyone may write in it: as root, memlive writes its files as the user
    // who ran sudo.
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o1777)).unwrap();
    let saved = dir.join("reaped.mlvr");
    let mut cmd = Command::new(MEMLIVE);
    // Bounded: a memlive that misses the end records until then.
    cmd.args(["record", "--duration", "30s", "-o"])
        .arg(&saved)
        .args(["--", "sh", "-c", "sleep 0.2; exit 3"])
        .stdin(Stdio::null());
    // SAFETY: signal is async-signal-safe, as code between fork and exec
    // must be.
    unsafe {
        cmd.pre_exec(|| {
            libc::signal(libc::SIGCHLD, libc::SIG_IGN);
            Ok(())
        });
    }
    let memlive = {
        let _spawning = SPAWNING.lock().unwrap_or_else(|e| e.into_inner());
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap()
    };
    let out = memlive.wait_with_output().unwrap();
    let printed = String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned();
    let mut player = Player::new(Reader::open(&saved).unwrap_or_else(|e| panic!("{e:#}: {printed}")));
    let mut exits = Vec::new();
    player
        .for_each_event(|e| {
            if let Body::Exit(info) = &e.body {
                exits.push(*info);
            }
        })
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(exits.len(), 1, "the recording ends with the program's end: {printed}");
    if kernel_keeps_status() {
        assert_eq!(exits[0].code, Some(3), "{printed}");
        assert!(printed.contains("the program exited with code 3"), "{printed}");
        assert_eq!(out.status.code(), Some(3), "memlive ends as its program: {printed}");
    } else {
        assert!(printed.contains("the program ended (memlive does not know how)"), "{printed}");
        assert!(printed.contains("could not find out the program's exit status"), "{printed}");
        assert_eq!(out.status.code(), Some(125), "{printed}");
    }
}
