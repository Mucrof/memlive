//! Tests of what serve does until its first viewer is there.

use std::io::Write;
use std::time::Instant;

use super::*;

/// Serve at a socket of its own, with the command `program` to start: the
/// server's thread and the socket.
fn serve_program(what: &str, program: &[&str]) -> (PathBuf, std::thread::JoinHandle<Result<()>>) {
    let socket = std::env::temp_dir().join(format!("memlive-test-{}-{what}.sock", std::process::id()));
    let args = [&["memlive", "serve", "--socket", socket.to_str().unwrap(), "--"][..], program].concat();
    let (ServeTarget::Program(command), opts, poll, launch) = serve_args(&args) else { panic!("a program") };
    let server = std::thread::spawn(move || serve(Served::Started(&command, &launch), &poll, opts));
    (socket, server)
}

/// A program starts for a viewer that can show it, and for nothing else that
/// connects: a viewer of another version, which leaves at the greeting, a
/// program that is no viewer, and one that connects and stays silent. The
/// viewer that comes after them is the first, and sees the program from its
/// start.
#[test]
fn a_program_starts_only_for_a_viewer_that_can_show_it() {
    let dir = std::env::temp_dir().join(format!("memlive-test-{}-started-for", std::process::id()));
    let (socket, server) = serve_program("for", &["mkdir", dir.to_str().unwrap()]);
    let of_another_version = |mut stream: UnixStream| {
        assert!(matches!(frame(&mut stream), ToViewer::Hello(_)));
    };
    of_another_version(connect_only(&socket));
    connect_only(&socket).write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
    let mut silent = connect_only(&socket);
    assert!(matches!(frame(&mut silent), ToViewer::Hello(_)));
    assert!(wire::read_frame::<ToViewer>(&mut silent).is_err(), "serve waits no longer for the silent one");
    assert!(!dir.exists(), "the program ran without a viewer");
    let mut viewer = connect(&socket);
    greeting(&mut viewer);
    wait_for(&mut viewer, |frame| match frame {
        ToViewer::Events { events, .. } => {
            events.iter().any(|e| matches!(e.body, Body::HeapTraced { from_start: true })).then_some(())
        }
        _ => None,
    });
    wait_for(&mut viewer, |frame| match frame {
        ToViewer::Events { events, .. } => events.iter().any(|e| matches!(e.body, Body::Exit { .. })).then_some(()),
        _ => None,
    });
    assert!(dir.exists(), "the program did not run for the viewer");
    drop(viewer);
    server.join().unwrap().unwrap();
    std::fs::remove_dir(&dir).unwrap();
}

/// A second serve at the socket of one that still waits for its viewer is
/// refused, and leaves the first as it was: it does not count as a viewer, and
/// the viewer that comes later finds the first serve.
#[test]
fn a_second_serve_leaves_the_socket_of_the_first() {
    let (_program, pid, socket, server) = serve_sleep("twice");
    while !socket.exists() {
        std::thread::sleep(Duration::from_millis(10));
    }
    let other = Program::sleep();
    let args = ["memlive", "serve", "-p", &other.pid().to_string(), "--socket", socket.to_str().unwrap()];
    let (ServeTarget::Pid(other_pid), opts, poll, _) = serve_args(&args) else { panic!("a pid") };
    let target = crate::collectors::summary(&mlv_proc::target::inspect(other_pid).unwrap(), false);
    let refused = serve(Served::Running(other_pid, target), &poll, opts).unwrap_err();
    assert!(format!("{refused:#}").contains("uses this socket already"), "{refused:#}");
    let mut viewer = connect(&socket);
    let (_, processes) = greeting(&mut viewer);
    assert_eq!(processes[0].pid, pid);
    drop(viewer);
    server.join().unwrap().unwrap();
    assert!(!socket.exists(), "serve left its socket");
    let _ = std::fs::remove_dir_all(socket.parent().unwrap());
}

/// A process that ends before anyone views it ends its serve, which would
/// otherwise wait for a viewer without end, and offer it a socket behind which
/// there is nothing.
#[test]
fn serve_ends_with_its_process_before_the_first_viewer() {
    let (mut program, pid, socket, server) = serve_sleep("ended-before");
    while !socket.exists() {
        std::thread::sleep(Duration::from_millis(10));
    }
    program.0.kill().unwrap();
    let ended = Instant::now();
    while !server.is_finished() {
        assert!(ended.elapsed() < PATIENCE, "serve still waits for a viewer");
        std::thread::sleep(Duration::from_millis(10));
    }
    let error = server.join().unwrap().unwrap_err().to_string();
    assert_eq!(error, format!("process {pid} ended before memlive could collect anything"));
    assert!(!socket.exists(), "serve left its socket");
    let _ = std::fs::remove_dir_all(socket.parent().unwrap());
}

/// The first viewer reads why it gets nothing when the program does not start:
/// what serve prints is in another terminal.
#[test]
fn the_first_viewer_is_told_why_the_program_did_not_start() {
    use std::os::unix::fs::PermissionsExt;
    let program = std::env::temp_dir().join(format!("memlive-test-{}-not-a-program", std::process::id()));
    std::fs::write(&program, "#!/no/interpreter/here\n").unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    let (socket, server) = serve_program("why", &[program.to_str().unwrap()]);
    let mut viewer = connect(&socket);
    assert!(matches!(frame(&mut viewer), ToViewer::Hello(_)));
    let ToViewer::Warning { text, .. } = frame(&mut viewer) else { panic!("no reason") };
    let error = format!("{:#}", server.join().unwrap().unwrap_err());
    assert_eq!(text, error);
    assert!(!socket.exists(), "serve left its socket");
    std::fs::remove_file(&program).unwrap();
}
