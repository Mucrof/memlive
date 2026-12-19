//! Tests of viewers that read slowly or not at all, of how many viewers
//! serve serves, and of who may view.

use std::os::unix::net::UnixStream;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use mlv_format::wire::{self, Reply, Request, ToServer, ToViewer};

use super::*;
use crate::remote::serve::viewer::{ROOM, STALL};

/// A program that allocates and frees in a loop, which the preload agent
/// traces without root: a stream of some MiB a second.
pub(super) const BUSY: &str = "while True:\n    x = [bytearray(5000) for _ in range(1000)]";

/// A viewer that reads nothing holds up nobody: a viewer that connects
/// meanwhile is greeted at once; the one that reads nothing is let go once
/// it has read nothing for [`STALL`] while the stream waited for room with
/// it; and the stream goes on to the viewer that reads. Serve does not
/// write to a viewer under the stream's lock, which would wait for ever.
#[test]
fn a_viewer_that_reads_nothing_holds_up_nobody() {
    let socket = std::env::temp_dir().join(format!("memlive-test-{}-stall.sock", std::process::id()));
    let args = ["memlive", "serve", "--socket", socket.to_str().unwrap(), "--", "python3", "-c", BUSY];
    let (ServeTarget::Program(command), opts, poll, launch) = serve_args(&args) else { panic!("a program") };
    let server = std::thread::spawn(move || serve(Served::Started(&command, &launch), &poll, opts));
    // The viewer that reads, in a thread of its own: when each frame of
    // events came.
    let reads = connect(&socket);
    let (came, events) = mpsc::channel::<Instant>();
    let reader = {
        let mut reads = reads.try_clone().unwrap();
        std::thread::spawn(move || {
            while let Ok(frame) = wire::read_frame::<ToViewer>(&mut reads) {
                if matches!(frame, ToViewer::Events { .. }) && came.send(Instant::now()).is_err() {
                    break;
                }
            }
        })
    };
    events.recv_timeout(PATIENCE).expect("events for the viewer that reads");
    // The viewer that reads nothing, not even its greeting: its
    // connection, then its outbox, fill within a second or two.
    let mut stalled = connect(&socket);
    std::thread::sleep(Duration::from_secs(1));
    // One more is greeted at once, and goes.
    let mut third = connect(&socket);
    third.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    greeting(&mut third);
    drop(third);
    // The one that reads nothing is let go: its connection is shut
    // down, and writing to it fails.
    let deadline = Instant::now() + PATIENCE;
    stalled.set_nonblocking(true).unwrap();
    let focus = wire::encode_frame(&ToServer::For { pid: 0, request: Request::Focus { start: 0, end: 0 } }).unwrap();
    let gone = loop {
        use std::io::Write;
        match stalled.write(&focus) {
            Err(e) if e.kind() != std::io::ErrorKind::WouldBlock => break Instant::now(),
            _ => {}
        }
        assert!(Instant::now() < deadline, "the viewer that reads nothing was never let go");
        std::thread::sleep(Duration::from_millis(50));
    };
    // The stream goes on to the viewer that reads.
    loop {
        let at = events.recv_timeout(PATIENCE).expect("events after the other viewer was let go");
        if at > gone {
            break;
        }
    }
    let _ = reads.shutdown(std::net::Shutdown::Both);
    reader.join().unwrap();
    drop((reads, stalled));
    server.join().unwrap().unwrap();
}

/// Viewers that read nothing hold the stream for [`STALL`] in all, not for
/// [`STALL`] each: the streams wait for room with each viewer in turn, and
/// the time is counted from when each viewer last read, not from the start
/// of its wait, so a second viewer that stopped reading as early as the
/// first is let go with it, not [`STALL`] after it.
#[test]
fn viewers_that_read_nothing_hold_the_stream_for_one_stall_in_all() {
    let (first, _first_end) = viewer_pair();
    let (second, _second_end) = viewer_pair();
    // More than their connections and outboxes hold, which neither
    // reads.
    let frame = ToViewer::Warning { pid: 0, text: "x".repeat(1 << 20) };
    for _ in 0..(ROOM >> 20) + 4 {
        assert!(first.send(&frame) && second.send(&frame));
    }
    let start = Instant::now();
    // As a stream waits for each of its viewers in turn.
    for viewer in [&first, &second] {
        viewer.wait_for_room();
    }
    let held = start.elapsed();
    assert!(first.gone.load(Ordering::Relaxed) && second.gone.load(Ordering::Relaxed));
    assert!(held < STALL + STALL / 2, "the stream waited {held:?} for two viewers that read nothing");
}

/// An answer waits for the frame being written at most, not behind the
/// streams' frames: with four frames of stream waiting, the first of them
/// being written, a reply put into the outbox after them comes second.
#[test]
fn answers_go_ahead_of_the_streams() {
    let (viewer, mut theirs) = viewer_pair();
    let frame = ToViewer::Warning { pid: 0, text: "x".repeat(1 << 20) };
    for _ in 0..4 {
        assert!(viewer.send(&frame));
    }
    // The first is being written, more than the connection holds.
    std::thread::sleep(Duration::from_millis(200));
    assert!(viewer.answer(&ToViewer::Reply { id: 7, reply: Reply::Memory(Ok(vec![1, 2, 3])) }));
    let order: Vec<bool> = (0..5)
        .map(|_| matches!(wire::read_frame::<ToViewer>(&mut theirs).unwrap(), ToViewer::Reply { id: 7, .. }))
        .collect();
    assert_eq!(order, [false, true, false, false, false]);
}

/// A viewer that went leaves no connection behind. Serve's end of it must
/// not stay in the target's list of viewers until a frame is next sent to
/// them, which a quiet target may never do, or viewers that came and went
/// would keep a descriptor each. Serve's ends of its connections are the
/// sockets with its path in /proc/net/unix, but the one it listens on.
#[test]
fn a_viewer_that_went_leaves_no_connection_behind() {
    let quiet = Program::sleep();
    let pid = quiet.pid();
    let socket = std::env::temp_dir().join(format!("memlive-test-{}-churn.sock", std::process::id()));
    let pid_arg = pid.to_string();
    let path_arg = socket.to_str().unwrap();
    let args = ["memlive", "serve", "-p", &pid_arg, "--socket", path_arg, "--via", "poll", "--no-smaps", "--no-pages"];
    let (_, opts, poll, _) = serve_args(&args);
    let target = crate::collectors::summary(&mlv_proc::target::inspect(pid).unwrap(), false);
    let server = std::thread::spawn(move || serve(Served::Running(pid, target), &poll, opts));
    let ends = || {
        let unix = std::fs::read_to_string("/proc/self/net/unix").unwrap();
        unix.lines().filter(|l| l.ends_with(&format!(" {path_arg}"))).count().saturating_sub(1)
    };
    let mut stays = connect(&socket);
    greeting(&mut stays);
    // Once the first look at the target has been sent, nothing more
    // is: it sleeps.
    std::thread::sleep(Duration::from_secs(1));
    for _ in 0..5 {
        let mut goes = connect(&socket);
        greeting(&mut goes);
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    while ends() > 1 {
        assert!(Instant::now() < deadline, "serve keeps {} connections for the one viewer left", ends());
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(stays);
    server.join().unwrap().unwrap();
}

/// Serve serves at most [`MAX_VIEWERS`] viewers at once: one more is
/// refused before any greeting, told why if it reads; once one goes,
/// another is served.
#[test]
fn serve_serves_at_most_max_viewers() {
    let (_program, _pid, socket, server) = serve_sleep("viewers");
    let mut viewers: Vec<UnixStream> = (0..MAX_VIEWERS)
        .map(|_| {
            let mut v = connect(&socket);
            greeting(&mut v);
            v
        })
        .collect();
    let mut refused = connect(&socket);
    match frame(&mut refused) {
        ToViewer::Warning { text, .. } => assert!(text.contains("the most it serves"), "{text}"),
        other => panic!("one viewer too many was served: {other:?}"),
    }
    assert!(wire::read_frame::<ToViewer>(&mut refused).is_err(), "then its connection closes");
    drop(viewers.pop());
    let deadline = Instant::now() + PATIENCE;
    loop {
        let mut v = connect(&socket);
        match frame(&mut v) {
            ToViewer::Hello(_) => break,
            ToViewer::Warning { .. } => assert!(Instant::now() < deadline, "no room once a viewer went"),
            other => panic!("not a greeting: {other:?}"),
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(viewers);
    server.join().unwrap().unwrap();
    let _ = std::fs::remove_dir_all(socket.parent().unwrap());
}

/// The socket is its owner's alone from the start (made with a umask,
/// mode 0600), and a process of another user that connects all the
/// same, once the mode was opened to all, is refused by the credentials
/// the kernel gives for it, before any greeting, while the user's
/// viewer is served on. The other user is `nobody`, through sudo when it
/// needs no password.
#[test]
fn only_the_user_and_root_may_view() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let (_program, pid, socket, server) = serve_sleep("peers");
    let stream = connect(&socket);
    let m = std::fs::symlink_metadata(&socket).unwrap();
    // SAFETY: geteuid has no preconditions.
    assert_eq!((m.mode() & 0o777, m.uid()), (0o600, unsafe { libc::geteuid() }));
    let mut reader = stream.try_clone().unwrap();
    greeting(&mut reader);
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o666)).unwrap();
    let as_nobody = |args: &[&str]| {
        std::process::Command::new("sudo").args(["-n", "-u", "nobody"]).args(args).current_dir("/").output()
    };
    if as_nobody(&["true"]).is_ok_and(|out| out.status.success()) {
        let script = format!(
            "import socket\ns = socket.socket(socket.AF_UNIX)\ns.connect({:?})\nprint('read', len(s.recv(65536)))",
            socket.to_str().unwrap()
        );
        let out = as_nobody(&["python3", "-I", "-c", &script]).unwrap();
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{said}{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(said.trim(), "read 0", "nobody is refused before the greeting");
    } else {
        mlv_testkit::skip_part(
            mlv_testkit::Need::PasswordlessSudo,
            "connecting as another user: sudo asks for a password to run as nobody",
        );
    }
    // The user's viewer is served on.
    let stack = stack_of(&mut reader);
    let read = ToServer::For { pid, request: Request::Read { id: 3, addr: stack, len: 32 } };
    assert!(wire::write_frame(&mut stream.try_clone().unwrap(), &read).is_ok());
    let reply = wait_for(&mut reader, |frame| match frame {
        ToViewer::Reply { id, reply } => Some((id, reply)),
        _ => None,
    });
    assert!(matches!(reply, (3, Reply::Memory(Ok(ref bytes))) if bytes.len() == 32), "{reply:?}");
    drop((stream, reader));
    server.join().unwrap().unwrap();
    let _ = std::fs::remove_dir_all(socket.parent().unwrap());
}
