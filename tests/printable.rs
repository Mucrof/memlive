//! Text from the program, printed by `record`, `serve` and `doctor`, reaches
//! the terminal without what the terminal would act on: a program named with
//! OSC 0, which retitles a terminal, and given OSC 52, which sets its
//! clipboard, and a right-to-left override in its command line, is printed with
//! those characters escaped.
#![cfg(feature = "collect")]

use std::io::BufRead;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use mlv_format::wire;

const MEMLIVE: &str = env!("CARGO_BIN_EXE_memlive");

/// OSC 0 with a new title: as the name of the program's file, it is the
/// process's name too (at most 15 bytes).
const TITLE: &str = "\u{1b}]0;pwned\u{7}";

/// OSC 52, which sets the clipboard to "pwned".
const CLIPBOARD: &str = "\u{1b}]52;c;cHduZWQ=\u{7}";

/// A right-to-left override, which shows what follows it reversed.
const REVERSED: &str = "\u{202e}txt.exe";

/// A directory of the test's own, removed when dropped. Anyone may write
/// in it: as root, memlive writes its files as the user who ran sudo.
struct Dir(PathBuf);

impl Dir {
    fn new(what: &str) -> Dir {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("memlive-printable-{what}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o1777)).unwrap();
        Dir(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The shell, under a name made of OSC 0, running for `secs` seconds (a
/// command of its own, so that it is not replaced by `sleep`), with OSC 52
/// and the override among its arguments.
fn hostile(dir: &Path, secs: u32) -> (PathBuf, Vec<String>) {
    let program = dir.join(TITLE);
    std::os::unix::fs::symlink("/bin/sh", &program).unwrap();
    (program, vec!["-c".into(), format!("sleep {secs}; true"), CLIPBOARD.into(), REVERSED.into()])
}

/// What memlive printed holds nothing a terminal would act on but line
/// breaks, and names the program, escaped.
fn check(what: &str, printed: &[u8]) {
    let text = String::from_utf8_lossy(printed);
    let acted_on: Vec<char> = text.chars().filter(|&c| c != '\n' && mlv_core::text::is_unsafe(c)).collect();
    assert!(acted_on.is_empty(), "{what} printed {acted_on:?}:\n{text}");
    assert!(text.contains("\\u{1b}]0;pwned\\u{7}"), "{what} names the program, escaped:\n{text}");
}

#[test]
fn record_prints_the_program_escaped() {
    let dir = Dir::new("record");
    let (program, args) = hostile(&dir.0, 1);
    let out = Command::new(MEMLIVE)
        .arg("record")
        .arg("-o")
        .arg(dir.0.join("r.mlvr"))
        .arg("--")
        .arg(&program)
        .args(&args)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let printed = [out.stdout, out.stderr].concat();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&printed));
    check("record", &printed);
    assert!(String::from_utf8_lossy(&printed).contains("\\u{1b}]52;c;cHduZWQ=\\u{7} \\u{202e}txt.exe"));
}

#[test]
fn doctor_prints_the_program_escaped() {
    let dir = Dir::new("doctor");
    let (program, args) = hostile(&dir.0, 3);
    let mut child = Command::new(&program).args(&args).spawn().unwrap();
    let out = Command::new(MEMLIVE).arg("doctor").arg(child.id().to_string()).output().unwrap();
    let _ = child.kill();
    let _ = child.wait();
    let printed = [out.stdout, out.stderr].concat();
    check("doctor", &printed);
    assert!(String::from_utf8_lossy(&printed).contains("\\u{1b}]52;c;cHduZWQ=\\u{7} \\u{202e}txt.exe"));
}

/// `serve -- PROGRAM` names the program when it says what it serves, and
/// when the program ends.
#[test]
fn serve_prints_the_program_escaped() {
    let dir = Dir::new("serve");
    let (program, args) = hostile(&dir.0, 1);
    let socket = dir.0.join("serve.sock");
    let mut serve = Command::new(MEMLIVE)
        .arg("serve")
        .arg("--socket")
        .arg(&socket)
        .arg("--")
        .arg(&program)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (tx, lines) = mpsc::channel();
    let stderr = serve.stderr.take().unwrap();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(stderr).split(b'\n') {
            let Ok(mut line) = line else { return };
            line.push(b'\n');
            if tx.send(line).is_err() {
                return;
            }
        }
    });
    // A viewer, which serve waits for before it starts the program, and
    // which takes what serve sends until it goes.
    let mut viewer = (0..250)
        .find_map(|_| {
            std::thread::sleep(Duration::from_millis(20));
            UnixStream::connect(&socket).ok()
        })
        .expect("serve listens");
    wire::write_frame(&mut viewer, &wire::go_ahead()).unwrap();
    let mut reader = viewer.try_clone().unwrap();
    let drain = std::thread::spawn(move || std::io::copy(&mut reader, &mut std::io::sink()));
    let mut printed = Vec::new();
    loop {
        let line = lines.recv_timeout(Duration::from_secs(60)).expect("serve says when the program ends");
        printed.extend_from_slice(&line);
        if String::from_utf8_lossy(&line).contains("exited with code") {
            break;
        }
    }
    // The viewer goes, and serve ends with it.
    viewer.shutdown(std::net::Shutdown::Both).unwrap();
    while let Ok(line) = lines.recv_timeout(Duration::from_secs(60)) {
        printed.extend_from_slice(&line);
    }
    let status = serve.wait().unwrap();
    let _ = drain.join();
    let mut stdout = Vec::new();
    std::io::Read::read_to_end(&mut serve.stdout.take().unwrap(), &mut stdout).unwrap();
    printed.extend_from_slice(&stdout);
    assert!(status.success(), "{}", String::from_utf8_lossy(&printed));
    check("serve", &printed);
}
