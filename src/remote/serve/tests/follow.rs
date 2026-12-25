//! Tests of following the target's children for a viewer.

use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use mlv_core::Body;
use mlv_format::wire::{self, ToServer, ToViewer};
use mlv_proc::target;

use super::*;

/// `serve -f -- PROGRAM`: the viewer asks for a child it saw forked, and
/// serve serves it on the same connection, from its parent's model at the
/// fork, its allocations traced from there by the preload agent without
/// root.
#[test]
fn serve_follows_a_forked_child_from_its_fork_for_the_viewer() {
    let socket = std::env::temp_dir().join(format!("memlive-test-{}-forks.sock", std::process::id()));
    // Python forks a child, which allocates and sleeps, for longer
    // than the test takes: it ends with its parent, which serve stops
    // at the end. (A child that executes a program, as one a shell
    // starts, is not a copy.)
    let script = "import ctypes, os, time\nlibc = ctypes.CDLL(None)\nx = bytearray(300000)\npid = os.fork()\nif \
                  pid == 0:\n    libc.prctl(1, 9)\n    y = [bytearray(5000) for _ in range(100)]\n    \
                  time.sleep(1000)\n    os._exit(0)\nos.waitpid(pid, 0)";
    let args = ["memlive", "serve", "-f", "--socket", socket.to_str().unwrap(), "--", "python3", "-c", script];
    let (ServeTarget::Program(command), opts, poll, launch) = serve_args(&args) else { panic!("a program") };
    let server = std::thread::spawn(move || serve(Served::Started(&command, &launch), &poll, opts));
    let stream = connect(&socket);
    let mut reader = stream.try_clone().unwrap();
    let (hello, processes) = greeting(&mut reader);
    assert!(hello.follows);
    let parent = processes[0].pid;
    // The fork, in the parent's stream.
    let child = wait_for(&mut reader, |frame| match frame {
        ToViewer::Events { pid, events } if pid == parent => events.iter().find_map(|e| match &e.body {
            Body::Fork { child, .. } => Some(*child),
            _ => None,
        }),
        _ => None,
    });
    let follow = ToServer::Follow { child, parent };
    assert!(wire::write_frame(&mut stream.try_clone().unwrap(), &follow).is_ok());
    let served = wait_for(&mut reader, |frame| match frame {
        ToViewer::Process(p) if p.pid == child => Some(Ok(p)),
        ToViewer::NotFollowed { pid, why } if pid == child => Some(Err(why)),
        _ => None,
    })
    .expect("serve follows the child");
    assert!(served.from_fork, "{served:?}");
    assert_eq!(served.parent, Some(parent));
    let inherited = wire::decode_model(&served.model).unwrap();
    assert!(inherited.heap().total().live_bytes >= 300_000, "the child starts with its parent's heap");
    // The child's own allocations come in its own stream. Those it made before the
    // viewer asked are in the model already.
    let own = |size: u64| (5000..5100).contains(&size);
    let mut blocks = inherited.heap().allocations().filter(|(_, block)| own(block.size)).count();
    while blocks < 100 {
        if let ToViewer::Events { pid, events } = frame(&mut reader)
            && pid == child
        {
            blocks += events.iter().filter(|e| matches!(e.body, Body::Alloc { size, .. } if own(size))).count();
        }
    }
    drop((stream, reader));
    server.join().unwrap().unwrap();
}

/// Serve follows only a child of a process it collects from, as the kernel
/// says: while nothing follows children from their fork, as when polling
/// without root, a viewer could otherwise name any process as a child, and
/// serve, which may be root, would read and stop it for the viewer. A
/// process that is not the target's child is refused, with why, and so is
/// the target's child named with a parent serve does not collect from; the
/// target's child is followed.
#[test]
fn serve_follows_only_a_child_the_kernel_confirms() {
    let shell = Program::shell("sleep 1000 & wait");
    let pid = shell.pid();
    let child = shell.child();
    let other = Program::sleep();
    let socket = std::env::temp_dir().join(format!("memlive-test-{}-confirms.sock", std::process::id()));
    let pid_arg = pid.to_string();
    let args = ["memlive", "serve", "-p", &pid_arg, "-f", "--socket", socket.to_str().unwrap(), "--via", "poll"];
    let (_, opts, poll, _) = serve_args(&args);
    let target = crate::collectors::summary(&mlv_proc::target::inspect(pid).unwrap(), false);
    let server = std::thread::spawn(move || serve(Served::Running(pid, target), &poll, opts));
    let stream = connect(&socket);
    let mut reader = stream.try_clone().unwrap();
    let (hello, _) = greeting(&mut reader);
    assert!(hello.follows);
    let ask = |child, parent| {
        assert!(wire::write_frame(&mut stream.try_clone().unwrap(), &ToServer::Follow { child, parent }).is_ok())
    };
    let answer = |reader: &mut UnixStream, child: u32| {
        wait_for(reader, |frame| match frame {
            ToViewer::Process(p) if p.pid == child => Some(Ok(p)),
            ToViewer::NotFollowed { pid, why } if pid == child => Some(Err(why)),
            _ => None,
        })
    };
    // Not the target's child: the test's.
    ask(other.pid(), pid);
    let why = answer(&mut reader, other.pid()).expect_err("serve followed a process that is not a child");
    assert_eq!(why, format!("its parent is process {}, not {pid}", std::process::id()));
    // The target's child, named as the child of a process serve does
    // not collect from.
    ask(child.0, other.pid());
    let why = answer(&mut reader, child.0).expect_err("serve followed a child of a process it does not serve");
    assert!(why.contains("does not collect from its parent"), "{why}");
    // The target's child, as the kernel says.
    ask(child.0, pid);
    let followed = answer(&mut reader, child.0).expect("serve follows the target's child");
    assert_eq!(followed.parent, Some(pid));
    drop((stream, reader));
    server.join().unwrap().unwrap();
}

/// Serve follows as many processes as the interface shows, the target with
/// them, and refuses more, saying why: each has collectors of its own, and
/// a viewer could otherwise name any number.
#[test]
fn serve_follows_no_more_processes_than_the_interface_shows() {
    let shell = Program::shell(&format!("for i in $(seq {MAX_PROCESSES}); do sleep 1000 & done; wait"));
    let pid = shell.pid();
    let deadline = Instant::now() + PATIENCE;
    let children: Vec<Killed> = loop {
        let children = std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children")).unwrap_or_default();
        let children: Vec<u32> = children.split_whitespace().filter_map(|c| c.parse().ok()).collect();
        if children.len() == MAX_PROCESSES {
            break children.into_iter().map(Killed).collect();
        }
        assert!(Instant::now() < deadline, "{pid} started {} children", children.len());
        std::thread::sleep(Duration::from_millis(10));
    };
    let socket = std::env::temp_dir().join(format!("memlive-test-{}-follows.sock", std::process::id()));
    let pid_arg = pid.to_string();
    let args = ["memlive", "serve", "-p", &pid_arg, "-f", "--socket", socket.to_str().unwrap(), "--via", "poll"];
    let (_, opts, poll, _) = serve_args(&args);
    let target = crate::collectors::summary(&mlv_proc::target::inspect(pid).unwrap(), false);
    let server = std::thread::spawn(move || serve(Served::Running(pid, target), &poll, opts));
    let stream = connect(&socket);
    let mut reader = stream.try_clone().unwrap();
    greeting(&mut reader);
    for child in &children {
        let follow = ToServer::Follow { child: child.0, parent: pid };
        assert!(wire::write_frame(&mut stream.try_clone().unwrap(), &follow).is_ok());
    }
    let (mut followed, mut refused) = (0, Vec::new());
    while followed + refused.len() < children.len() {
        match wire::read_frame::<ToViewer>(&mut reader).expect("an answer to each follow") {
            ToViewer::Process(p) if p.parent == Some(pid) => followed += 1,
            ToViewer::NotFollowed { why, .. } => refused.push(why),
            _ => {}
        }
    }
    assert_eq!((followed, refused), (MAX_PROCESSES - 1, vec![FOLLOWS_ENOUGH.to_string()]));
    drop((stream, reader, children));
    server.join().unwrap().unwrap();
}

/// Serve follows no child of another user than the program's, as the
/// agent's reader follows none: serve, root maybe, would read what that
/// user may not. A child that made itself undumpable, whose files in /proc
/// are root's as a set-user-ID program's are, is refused, saying whose it
/// is.
#[test]
fn serve_follows_no_child_of_another_user() {
    let shell = Program::shell(
        "python3 -c 'import ctypes, time; ctypes.CDLL(None).prctl(4, 0, 0, 0, 0); time.sleep(1000)' & wait",
    );
    let pid = shell.pid();
    let child = shell.child();
    let deadline = Instant::now() + PATIENCE;
    while target::owner(child.0) != Some(0) {
        assert!(Instant::now() < deadline, "the child never made itself undumpable");
        std::thread::sleep(Duration::from_millis(10));
    }
    let socket = std::env::temp_dir().join(format!("memlive-test-{}-owner.sock", std::process::id()));
    let pid_arg = pid.to_string();
    let args = ["memlive", "serve", "-p", &pid_arg, "-f", "--socket", socket.to_str().unwrap(), "--via", "poll"];
    let (_, opts, poll, _) = serve_args(&args);
    let target = crate::collectors::summary(&mlv_proc::target::inspect(pid).unwrap(), false);
    let server = std::thread::spawn(move || serve(Served::Running(pid, target), &poll, opts));
    let stream = connect(&socket);
    let mut reader = stream.try_clone().unwrap();
    let (hello, _) = greeting(&mut reader);
    assert!(hello.follows);
    let follow = ToServer::Follow { child: child.0, parent: pid };
    assert!(wire::write_frame(&mut stream.try_clone().unwrap(), &follow).is_ok());
    let why = wait_for(&mut reader, |frame| match frame {
        ToViewer::Process(p) if p.pid == child.0 => Some(Ok(p)),
        ToViewer::NotFollowed { pid, why } if pid == child.0 => Some(Err(why)),
        _ => None,
    })
    .expect_err("serve followed a child of another user");
    // SAFETY: getuid has no preconditions.
    let user = unsafe { libc::getuid() };
    assert_eq!(why, format!("it belongs to user 0, but the program belongs to user {user}"));
    drop((stream, reader));
    server.join().unwrap().unwrap();
}
