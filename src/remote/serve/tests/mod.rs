//! Tests of serve, with real programs and connections, and what they
//! share.

use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use clap::Parser;
use mlv_core::Body;
use mlv_format::wire::{self, Hello, ToViewer};

use super::*;
use crate::cli::{LaunchArgs, PollArgs, ServeArgs, ServeTarget};

mod ended;
mod first;
mod follow;
mod requests;
mod stdio;
mod viewers;

/// How long a test waits for serve, to listen or to send a frame: a
/// test that fails then fails, rather than waiting for ever.
const PATIENCE: Duration = Duration::from_secs(60);

/// The next frame from serve.
fn frame(reader: &mut UnixStream) -> ToViewer {
    wire::read_frame::<ToViewer>(reader).expect("a frame from serve in time")
}

/// Reads frames until `f` finds what it looks for.
fn wait_for<T>(reader: &mut UnixStream, mut f: impl FnMut(ToViewer) -> Option<T>) -> T {
    loop {
        if let Some(t) = f(frame(reader)) {
            return t;
        }
    }
}

/// The connection of a viewer that goes on past the greeting. Its reads give up
/// after [`PATIENCE`].
fn connect(socket: &Path) -> UnixStream {
    let stream = connect_only(socket);
    // It fails if serve refused the connection, which shows as it is read.
    let _ = wire::write_frame(&mut &stream, &wire::go_ahead());
    stream
}

/// A connection to serve on which nothing has been sent.
fn connect_only(socket: &Path) -> UnixStream {
    let deadline = std::time::Instant::now() + PATIENCE;
    let stream = loop {
        std::thread::sleep(Duration::from_millis(20));
        if let Ok(stream) = UnixStream::connect(socket) {
            break stream;
        }
        assert!(std::time::Instant::now() < deadline, "the server listens");
    };
    stream.set_read_timeout(Some(PATIENCE)).unwrap();
    stream
}

/// The greeting and the processes served, as a viewer reads them.
fn greeting(reader: &mut UnixStream) -> (Hello, Vec<wire::Process>) {
    let ToViewer::Hello(hello) = frame(reader) else {
        panic!("no greeting first");
    };
    let processes = (0..hello.processes)
        .map(|_| match frame(reader) {
            ToViewer::Process(p) => p,
            other => panic!("not a process: {other:?}"),
        })
        .collect();
    (hello, processes)
}

/// Held by the tests that ask for scans: one counts the threads named
/// for scans in this process, which another such test would add to.
static SCANS: Mutex<()> = Mutex::new(());

/// A program a test starts, which outlives the test: killed and reaped
/// when dropped, also when the test fails.
struct Program(std::process::Child);

impl Program {
    /// `sleep`, for longer than any test takes.
    fn sleep() -> Program {
        Program(std::process::Command::new("sleep").arg("1000").spawn().expect("starting sleep"))
    }

    /// `sh` running `script`.
    fn shell(script: &str) -> Program {
        Program(std::process::Command::new("sh").args(["-c", script]).spawn().expect("starting sh"))
    }

    fn pid(&self) -> u32 {
        self.0.id()
    }

    /// The first child the program started, once it has one.
    fn child(&self) -> Killed {
        let pid = self.pid();
        let deadline = std::time::Instant::now() + PATIENCE;
        loop {
            let children = std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children")).unwrap_or_default();
            if let Some(child) = children.split_whitespace().find_map(|c| c.parse().ok()) {
                return Killed(child);
            }
            assert!(std::time::Instant::now() < deadline, "{pid} started no child");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// A process a test's program started, killed when dropped (its parent
/// reaps it, or init once its parent is gone).
struct Killed(u32);

impl Drop for Killed {
    fn drop(&mut self) {
        // SAFETY: plain signal delivery, to a pid that is never 0.
        unsafe { libc::kill(self.0 as libc::pid_t, libc::SIGKILL) };
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The top of the stack, once the first snapshot of the mappings came.
fn stack_of(reader: &mut UnixStream) -> u64 {
    wait_for(reader, |frame| match frame {
        ToViewer::Events { events, .. } => events.iter().find_map(|e| match &e.body {
            Body::Map { vma: v, .. } if v.name.as_deref() == Some("[stack]") => Some(v.end - 4096),
            _ => None,
        }),
        _ => None,
    })
}

/// The process or program `args` name, serve's own options, and how to
/// collect and launch.
fn serve_args(args: &[&str]) -> (ServeTarget, ServeArgs, PollArgs, LaunchArgs) {
    let crate::cli::Command::Serve { pid, serve, poll, launch, command } = crate::cli::Cli::parse_from(args).command
    else {
        panic!("parsed as another command");
    };
    (crate::cli::serve_target(pid, command).unwrap(), serve, poll, launch)
}

/// Serve against a child of the test, at a socket in a directory of its
/// own that any user may enter: the server's thread and the socket.
fn serve_sleep(what: &str) -> (Program, u32, PathBuf, std::thread::JoinHandle<Result<()>>) {
    use std::os::unix::fs::PermissionsExt;
    let child = Program::sleep();
    let dir = std::env::temp_dir().join(format!("memlive-test-{}-{what}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let socket = dir.join("serve.sock");
    let pid = child.pid().to_string();
    let args = ["memlive", "serve", "-p", &pid, "--socket", socket.to_str().unwrap(), "--via", "poll"];
    let (ServeTarget::Pid(pid), opts, poll, _) = serve_args(&args) else { panic!("a pid") };
    let target = crate::collectors::summary(&mlv_proc::target::inspect(pid).unwrap(), false);
    let server = std::thread::spawn(move || serve(Served::Running(pid, target), &poll, opts));
    (child, pid, socket, server)
}

/// A viewer of serve's own making, and the other end of its connection.
fn viewer_pair() -> (Arc<Viewer>, UnixStream) {
    let (ours, theirs) = UnixStream::pair().unwrap();
    theirs.set_read_timeout(Some(PATIENCE)).unwrap();
    (Viewer::start(&ours, None).unwrap(), theirs)
}
