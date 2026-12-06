//! How a program that memlive did not start ended: the flight recorder of
//! `memlive record -p PID --keep-last 5s`, attached to a program that is then
//! killed by SIGSEGV, saves its last seconds, and the file says how the program
//! ended, although its parent, not memlive, reaped it. Before, the end carried
//! no status, and the default triggers never fired for an attached program.
#![cfg(feature = "collect")]

use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};

use mlv_core::Body;
use mlv_format::{Player, Reader};

const MEMLIVE: &str = env!("CARGO_BIN_EXE_memlive");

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
    let dir = std::env::temp_dir().join(format!("memlive-r93-{}", std::process::id()));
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
    std::fs::copy("/bin/sh", &shell).unwrap();
    let victim = Command::new(&shell).args(["-c", "sleep 3; kill -SEGV $$"]).spawn().unwrap();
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
        assert!(printed.contains("flight recorder: the program ended (how is unknown)"), "{printed}");
    }
}
