//! Told to stop by SIGTERM, `mviewer serve` stops, also while a viewer
//! reads nothing (found by a review): its stream waited for that viewer
//! under a lock that ending serve took too, and serve went on for as long
//! as the viewer stayed connected. Here serve starts a program that
//! allocates in a loop, which the preload agent traces without root, a
//! viewer connects and reads nothing, and SIGTERM ends serve and the
//! program well before serve would let that viewer go by itself.
#![cfg(feature = "collect")]

use std::io::Read;
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Serve, and the program it started, killed when dropped (a test that
/// failed).
struct Serve {
    serve: Child,
    program: Vec<u32>,
}

impl Drop for Serve {
    fn drop(&mut self) {
        let _ = self.serve.kill();
        let _ = self.serve.wait();
        for &pid in &self.program {
            // SAFETY: plain signal delivery, to a pid that is never 0.
            unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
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

#[test]
fn serve_ends_on_sigterm_while_a_viewer_reads_nothing() {
    let dir = std::env::temp_dir().join(format!("mviewer-serve-sigterm-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("serve.sock");
    let busy = "while True:\n    x = [bytearray(5000) for _ in range(1000)]";
    let serve = Command::new(env!("CARGO_BIN_EXE_mviewer"))
        .arg("serve")
        .arg("--socket")
        .arg(&socket)
        .args(["--", "python3", "-c", busy])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("starting mviewer serve");
    let mut s = Serve { serve, program: Vec::new() };
    let deadline = Instant::now() + Duration::from_secs(60);
    // The viewer, which starts the program and reads nothing.
    let viewer = loop {
        if let Ok(viewer) = UnixStream::connect(&socket) {
            break viewer;
        }
        assert!(Instant::now() < deadline, "serve never listened");
        std::thread::sleep(Duration::from_millis(20));
    };
    while s.program.is_empty() {
        s.program = children(s.serve.id());
        assert!(Instant::now() < deadline, "serve started no program");
        std::thread::sleep(Duration::from_millis(20));
    }
    // The viewer's connection fills within a second, and the stream waits
    // for room with it.
    std::thread::sleep(Duration::from_secs(3));
    // SAFETY: plain signal delivery to the serve this test started.
    assert_eq!(unsafe { libc::kill(s.serve.id() as libc::pid_t, libc::SIGTERM) }, 0);
    let told = Instant::now();
    let status = loop {
        if let Some(status) = s.serve.try_wait().unwrap() {
            break status;
        }
        assert!(told.elapsed() < Duration::from_secs(20), "serve went on for 20 s after SIGTERM");
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut said = String::new();
    s.serve.stderr.take().unwrap().read_to_string(&mut said).unwrap();
    assert!(status.success(), "{status}: {said}");
    assert!(said.contains("interrupted; collection stopped"), "{said}");
    let program = s.program[0];
    let stopped = Instant::now() + Duration::from_secs(10);
    while std::path::Path::new(&format!("/proc/{program}")).exists() {
        assert!(Instant::now() < stopped, "the program was not stopped with serve");
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(viewer);
    let _ = std::fs::remove_dir_all(&dir);
}
