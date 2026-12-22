//! Told to stop by SIGTERM, `memlive serve` stops, also while a viewer reads
//! nothing. The failure this guards against: the viewer's stream waits for it
//! under a lock that ending serve takes too, and serve goes on for as long as
//! the viewer stays connected. Here serve starts a program that allocates in a
//! loop, which the preload agent traces without root, a viewer connects, asks
//! for the program and reads nothing, and SIGTERM ends serve and the program
//! well before serve would let that viewer go by itself. Told before its first viewer, serve
//! stops at once, and the program it holds never runs.
#![cfg(feature = "collect")]

use std::io::Read;
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use mlv_format::wire;
use mlv_testkit::{Need, is_root, skip};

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

/// Whether process `pid` runs (neither gone nor a zombie).
fn runs(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .is_ok_and(|s| s.rsplit_once(')').is_some_and(|(_, rest)| !rest.trim_start().starts_with(['Z', 'X'])))
}

/// The processes that run with `arg` among their arguments.
fn running_with(arg: &str) -> Vec<u32> {
    let Ok(procs) = std::fs::read_dir("/proc") else { return Vec::new() };
    procs
        .flatten()
        .filter_map(|p| p.file_name().to_str()?.parse().ok())
        .filter(|&pid| {
            let args = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            args.split(|&b| b == 0).any(|a| a == arg.as_bytes()) && runs(pid)
        })
        .collect()
}

#[test]
fn serve_ends_on_sigterm_while_a_viewer_reads_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("memlive-serve-sigterm-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // Anyone may make a socket in it: as root, memlive makes its socket as
    // the user who ran sudo.
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o1777)).unwrap();
    let socket = dir.join("serve.sock");
    let busy = "while True:\n    x = [bytearray(5000) for _ in range(1000)]";
    let serve = Command::new(env!("CARGO_BIN_EXE_memlive"))
        .arg("serve")
        .arg("--socket")
        .arg(&socket)
        .args(["--", "python3", "-c", busy])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("starting memlive serve");
    let mut s = Serve { serve, program: Vec::new() };
    let deadline = Instant::now() + Duration::from_secs(60);
    // The viewer, which starts the program and reads nothing.
    let mut viewer = loop {
        if let Ok(viewer) = UnixStream::connect(&socket) {
            break viewer;
        }
        assert!(Instant::now() < deadline, "serve never listened");
        std::thread::sleep(Duration::from_millis(20));
    };
    wire::write_frame(&mut viewer, &wire::go_ahead()).unwrap();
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
    assert!(said.contains("interrupted, so memlive serve stopped"), "{said}");
    let program = s.program[0];
    let stopped = Instant::now() + Duration::from_secs(10);
    while std::path::Path::new(&format!("/proc/{program}")).exists() {
        assert!(Instant::now() < stopped, "the program was not stopped with serve");
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(viewer);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Told to stop before its first viewer connects, serve stops at once, with
/// success: the program it holds never runs, and its socket goes. SIGTERM
/// comes the moment serve's first child appears, while serve prepares the
/// program, before it listens.
#[test]
fn serve_ends_on_sigterm_before_its_first_viewer() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("memlive-serve-early-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // Anyone may make a socket in it: as root, memlive makes its socket as
    // the user who ran sudo.
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o1777)).unwrap();
    let socket = dir.join("serve.sock");
    // The program's own argument, which finds it, and the copy of serve
    // that holds it.
    let time = format!("600.{}", std::process::id());
    let serve = Command::new(env!("CARGO_BIN_EXE_memlive"))
        .arg("serve")
        .arg("--socket")
        .arg(&socket)
        .args(["--", "sleep", &time])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("starting memlive serve");
    let mut s = Serve { serve, program: Vec::new() };
    let deadline = Instant::now() + Duration::from_secs(30);
    while children(s.serve.id()).is_empty() {
        assert!(Instant::now() < deadline, "serve started nothing");
        assert!(s.serve.try_wait().unwrap().is_none(), "serve ended");
        std::thread::sleep(Duration::from_micros(100));
    }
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
    assert!(said.contains("interrupted before a viewer connected; sleep was never started"), "{said}");
    let gone = Instant::now() + Duration::from_secs(10);
    loop {
        // Killed when dropped, should this fail.
        s.program = running_with(&time);
        if s.program.is_empty() {
            break;
        }
        assert!(Instant::now() < gone, "the program serve held still runs: {:?}", s.program);
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(!socket.exists(), "serve left its socket");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The arguments of clone3, up to `set_tid_size` (Linux 5.5 on).
#[repr(C)]
#[derive(Default)]
struct CloneArgs {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
    set_tid: u64,
    set_tid_size: u64,
}

/// A process of the test's own under pid `pid` (clone3's `set_tid`, which
/// needs root), as a process started later may be given the pid of one
/// that ended: root's, here. It waits for signals; killed and reaped when
/// dropped, and killed when the thread that made it ends.
struct Successor(u32);

impl Successor {
    fn start(pid: u32) -> Successor {
        let tid = [pid as libc::pid_t];
        let args = CloneArgs {
            exit_signal: libc::SIGCHLD as u64,
            set_tid: tid.as_ptr() as u64,
            set_tid_size: 1,
            ..CloneArgs::default()
        };
        // SAFETY: clone3 without CLONE_VM, so the child runs on a copy of
        // this process's memory; it makes nothing but system calls.
        let ret = unsafe { libc::syscall(libc::SYS_clone3, &args as *const CloneArgs, size_of::<CloneArgs>()) };
        if ret == 0 {
            // SAFETY: plain system calls, in the child alone.
            unsafe {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                loop {
                    libc::pause();
                }
            }
        }
        assert!(ret > 0, "clone3: {}", std::io::Error::last_os_error());
        assert_eq!(ret as u32, pid);
        Successor(pid)
    }
}

impl Drop for Successor {
    fn drop(&mut self) {
        // SAFETY: plain system calls on the test's own child.
        unsafe {
            libc::kill(self.0 as libc::pid_t, libc::SIGKILL);
            libc::waitpid(self.0 as libc::pid_t, std::ptr::null_mut(), 0);
        }
    }
}

/// `sudo memlive serve PID` holds the process from its start, and waits
/// for a first viewer before it collects anything. Should the process end
/// meanwhile, and its pid go to another process, root's here, serve starts
/// nothing for that one, also if a viewer is there already as serve sees the
/// end: it neither stops it to walk its heap nor, with `--alloc-via agent`,
/// loads the agent into it. Serve is stopped (SIGSTOP) here until both have
/// happened. As root only.
#[test]
fn serve_collects_nothing_of_a_process_given_the_pid_before_the_first_viewer() {
    if !is_root() {
        return skip(Need::Root, "it gives a pid to another of root's processes (run the test binary with sudo)");
    }
    let dir = std::env::temp_dir().join(format!("memlive-serve-first-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for (run, args) in [&[][..], &["--alloc-via", "agent"][..]].into_iter().enumerate() {
        // A socket of its own: one that ends early leaves its socket.
        let socket = dir.join(format!("serve-{run}.sock"));
        let mut target = Command::new("sleep").arg("600").spawn().expect("starting sleep");
        let pid = target.id();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_memlive"));
        cmd.args(["serve", "-p", &pid.to_string(), "--socket"])
            .arg(&socket)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        // Root's own socket, in a directory root made.
        for var in ["SUDO_UID", "SUDO_GID", "PKEXEC_UID", "DOAS_USER"] {
            cmd.env_remove(var);
        }
        let mut s = Serve { serve: cmd.spawn().expect("starting memlive serve"), program: Vec::new() };
        let deadline = Instant::now() + Duration::from_secs(60);
        while !socket.exists() {
            assert!(Instant::now() < deadline, "serve never listened");
            std::thread::sleep(Duration::from_millis(20));
        }
        // The program ends, its parent reaps it, the pid goes to root's
        // process, and a viewer connects, before serve sees any of it.
        let signal = |signal| {
            // SAFETY: plain signal delivery to the serve this test started.
            assert_eq!(unsafe { libc::kill(s.serve.id() as libc::pid_t, signal) }, 0);
        };
        signal(libc::SIGSTOP);
        target.kill().unwrap();
        target.wait().unwrap();
        let successor = Successor::start(pid);
        let mut viewer = UnixStream::connect(&socket).expect("connecting to serve");
        wire::write_frame(&mut viewer, &wire::go_ahead()).unwrap();
        signal(libc::SIGCONT);
        // Whatever serve stops shows a tracer in its status, and the agent
        // shows in its mappings.
        let watched = Instant::now() + Duration::from_secs(3);
        while Instant::now() < watched {
            let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
            let tracer = status.lines().find_map(|l| l.strip_prefix("TracerPid:")).map(str::trim);
            assert_eq!(tracer, Some("0"), "serve {args:?} traced the process given the pid");
            let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
            let agent = maps.contains("libmlv_agent") || maps.contains("memlive-agent");
            assert!(!agent, "serve {args:?} loaded the agent into the process given the pid:\n{maps}");
        }
        let status = loop {
            if let Some(status) = s.serve.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "serve {args:?} went on");
            std::thread::sleep(Duration::from_millis(50));
        };
        let mut said = String::new();
        s.serve.stderr.take().unwrap().read_to_string(&mut said).unwrap();
        assert!(
            !status.success() && said.contains("ended before memlive could collect anything"),
            "{args:?} {status}: {said}"
        );
        drop((viewer, successor));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A process served that comes to run as another user, one its own user may not
/// read, is read no more: a process of a user's that executed a set-user-ID
/// program must not stay readable through root's serve for that user. Here a
/// process of nobody's makes itself undumpable, which gives its files in /proc
/// to root as a set-user-ID program's are, and a read of its memory that serve
/// made before is refused after, saying why. As root only.
#[test]
fn serve_reads_nothing_of_a_process_that_came_to_run_as_another_user() {
    use mlv_format::wire::{Reply, Request, ToServer, ToViewer};
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::process::CommandExt;
    if !is_root() {
        return skip(Need::Root, "it serves a process of another user (run the test binary with sudo)");
    }
    let dir = std::env::temp_dir().join(format!("memlive-serve-owner-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("serve.sock");
    let script = "import ctypes, sys, time\nprint('ready', flush=True)\nsys.stdin.readline()\n\
                  ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)\nprint('undumpable', flush=True)\ntime.sleep(600)";
    let mut program = Command::new("python3")
        .args(["-c", script])
        .uid(65534)
        .gid(65534)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("starting python3 as nobody");
    let pid = program.id();
    let (mut tell, mut said) = (program.stdin.take().unwrap(), BufReader::new(program.stdout.take().unwrap()).lines());
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_memlive"));
    cmd.args(["serve", "-p", &pid.to_string(), "--socket"]).arg(&socket).stdin(Stdio::null()).stdout(Stdio::null());
    for var in ["SUDO_UID", "SUDO_GID", "PKEXEC_UID", "DOAS_USER"] {
        cmd.env_remove(var);
    }
    let mut s = Serve { serve: cmd.spawn().expect("starting memlive serve"), program: vec![pid] };
    assert_eq!(said.next().unwrap().unwrap(), "ready");
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut viewer = loop {
        if let Ok(viewer) = UnixStream::connect(&socket) {
            break viewer;
        }
        assert!(Instant::now() < deadline, "serve never listened");
        std::thread::sleep(Duration::from_millis(20));
    };
    viewer.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    let mut reader = viewer.try_clone().unwrap();
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    let stack = maps
        .lines()
        .find(|l| l.ends_with("[stack]"))
        .and_then(|l| u64::from_str_radix(l.split('-').next()?, 16).ok())
        .expect("the stack of python3");
    let mut read = |id| {
        let request = ToServer::For { pid, request: Request::Read { id, addr: stack, len: 16 } };
        wire::write_frame(&mut viewer, &request).unwrap();
        loop {
            match wire::read_frame::<ToViewer>(&mut reader).expect("a frame from serve in time") {
                ToViewer::Reply { id: of, reply } if of == id => return reply,
                _ => continue,
            }
        }
    };
    assert!(matches!(read(1), Reply::Memory(Ok(ref bytes)) if bytes.len() == 16), "serve read nothing before");
    writeln!(tell, "go").unwrap();
    assert_eq!(said.next().unwrap().unwrap(), "undumpable");
    match read(2) {
        Reply::Memory(Err(why)) => assert!(why.contains("another user"), "{why}"),
        other => panic!("serve read the process as another user's: {other:?}"),
    }
    drop(read);
    let _ = s.serve.kill();
    let _ = s.serve.wait();
    let _ = program.kill();
    let _ = program.wait();
    let _ = std::fs::remove_dir_all(&dir);
}
