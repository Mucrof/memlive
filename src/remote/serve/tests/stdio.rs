//! Tests of serve over the streams of a viewer that started it.

use std::fs::File;
use std::io::Write;
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use super::viewers::BUSY;
use super::*;
use crate::remote::serve::stdio::Wire;
use crate::remote::serve::viewer::STALL;

/// Serve started by the test as its one viewer, with the command's arguments
/// after `--stdio`: its thread, where it reads requests, and what it answers.
fn serve_stdio(args: &[&str]) -> (std::thread::JoinHandle<Result<()>>, File, File) {
    let file = |end: OwnedFd| File::from(end);
    let (input, requests) = std::io::pipe().unwrap();
    let (answers, output) = std::io::pipe().unwrap();
    let wire = Wire::of(file(input.into()), file(output.into()));
    let args = [&["memlive", "serve", "--stdio"][..], args].concat();
    let (ServeTarget::Program(command), opts, poll, launch) = serve_args(&args) else { panic!("a program") };
    let server = std::thread::spawn(move || serve_on(Some(wire), Served::Started(&command, &launch), &poll, opts));
    (server, file(requests.into()), file(answers.into()))
}

/// A connection that hangs without closing, as when the network goes: serve
/// waits for the viewer no longer than for any that reads nothing. Then it ends,
/// and the program does, which waited for room in its ring.
#[test]
fn a_connection_that_hangs_does_not_hold_the_program_for_ever() {
    let (server, mut requests, mut answers) = serve_stdio(&["--", "python3", "-c", BUSY]);
    let Ok(ToViewer::Hello(_)) = wire::read_greeting(&mut answers) else { panic!("no greeting") };
    wire::write_frame(&mut requests, &wire::go_ahead()).unwrap();
    let pid = loop {
        if let ToViewer::Process(p) = wire::read_frame(&mut answers).unwrap() {
            break p.pid;
        }
    };
    // Enough of its stream to know that it allocates; then nothing is read.
    let mut seen = 0;
    while seen < 100_000 {
        if let ToViewer::Events { events, .. } = wire::read_frame(&mut answers).unwrap() {
            seen += events.len();
        }
    }
    let stopped = Instant::now();
    while !server.is_finished() {
        assert!(stopped.elapsed() < STALL + PATIENCE, "serve still waits for its viewer");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(stopped.elapsed() >= STALL / 2, "let go after {:?}", stopped.elapsed());
    server.join().unwrap().unwrap();
    assert!(!Path::new(&format!("/proc/{pid}")).exists(), "the program goes on");
    drop(requests);
}

/// What is on standard input may be anything: what no viewer sends ends serve
/// with an error, before the program it was to start has run.
#[test]
fn what_is_no_viewer_is_refused() {
    let dir = std::env::temp_dir().join(format!("memlive-test-{}-no-viewer", std::process::id()));
    let ran = dir.to_str().unwrap();
    let (server, mut requests, _answers) = serve_stdio(&["--", "mkdir", ran]);
    requests.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
    let error = server.join().unwrap().unwrap_err().to_string();
    assert!(error.contains("not from `memlive view`"), "{error}");
    assert!(!dir.exists(), "the program ran");
}
