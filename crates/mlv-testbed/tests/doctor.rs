//! `memlive doctor PID` names how attaching as root would trace a program's
//! allocations, and why, on six programs prepared for each answer: a program
//! linked with glibc takes the agent; a static one, one with a malloc of its
//! own, one on a Rust allocator crate, one stopped by job control and one a
//! debugger traces cannot take it, and uprobes trace them where eBPF is
//! built in. It answers as the user too: reading a program's files and
//! threads in /proc needs no root. Of a process that memlive cannot attach
//! to it says why, and nothing about how it would trace it.

mod common;

use std::io::Write;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use mlv_testkit::{Need, built, built_part, skip};

/// The line of `memlive doctor PID` that says how attaching as root traces
/// the allocations, and the frame pointers' line that follows it under
/// uprobes.
fn answer(pid: u32) -> (String, Option<String>) {
    let out = Command::new(common::memlive()).args(["doctor", &pid.to_string()]).output().expect("running doctor");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let line = |label: &str| text.lines().find(|l| l.contains(label)).map(str::to_string);
    (
        line("allocations, if you attach as root").unwrap_or_else(|| panic!("no answer for {pid}:\n{text}")),
        line("frame pointers"),
    )
}

/// A program kept running until dropped, its stdin held open.
struct Running(Child);

impl Running {
    fn new(mut cmd: Command) -> Running {
        let child = cmd.stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("starting");
        // The program has mapped its libraries and started.
        std::thread::sleep(Duration::from_millis(300));
        Running(child)
    }

    fn pid(&self) -> u32 {
        self.0.id()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// `sleep 60`, a program linked with glibc that does nothing for a minute.
fn sleep() -> Command {
    let mut cmd = Command::new("sleep");
    cmd.arg("60");
    cmd
}

/// Checks the reason given for `pid`, and that it is uprobes, which then
/// say whether the program keeps frame pointers, or nothing where memlive has no
/// eBPF.
fn cannot_take_the_agent(pid: u32, why: &str, what: &str) {
    let (line, frame_pointers) = answer(pid);
    assert!(line.contains(why), "{what}: {line}");
    if line.contains("traced with eBPF uprobes") {
        assert!(frame_pointers.is_some(), "{what}: uprobes walk stacks by frame pointers, which doctor checks");
    } else {
        assert!(line.contains("memlive cannot use uprobes either: "), "{what}: {line}");
    }
}

#[test]
fn doctor_names_how_attaching_traces_six_programs() {
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    // Linked with glibc: the agent.
    let plain = Running::new(sleep());
    let (line, _) = answer(plain.pid());
    assert!(line.contains("traced with the agent, which memlive loads into the program"), "glibc: {line}");

    // Statically linked: no loader to open the agent with.
    if let Some(program) = built!("MLV_HEAP_CASES_STATIC") {
        let mut cmd = Command::new(program);
        cmd.arg("threads");
        let p = Running::new(cmd);
        cannot_take_the_agent(p.pid(), "it is statically linked", "static");
        // Built without frame pointers, as its own functions are, whatever
        // the C library's are that make up most of the file. aarch64's
        // compilers keep them always, and describe frames by neither.
        if let (_, Some(line)) = answer(p.pid()) {
            assert!(line.contains(" none, so call stacks can be cut off"), "static: {line}");
            assert!(!line.contains("memlive run"), "the agent is never in a static program: {line}");
        }
    }

    // A malloc of its own, linked into the executable: tcmalloc.
    if let Some(program) = built_part!("MLV_HEAP_WORKERS_TCMALLOC") {
        let mut cmd = Command::new(program);
        cmd.env("MLV_HEAP_LOOP", "1");
        let p = Running::new(cmd);
        cannot_take_the_agent(p.pid(), mlv_trace::agent::OWN_MALLOC, "tcmalloc");
    }

    // A Rust allocator crate, called directly, never through malloc.
    if let Some(program) = built_part!("MLV_ON_MIMALLOC") {
        let report = std::env::temp_dir().join(format!("memlive-doctor-{}.txt", std::process::id()));
        let mut cmd = Command::new(program);
        cmd.arg(&report);
        let p = Running::new(cmd);
        cannot_take_the_agent(p.pid(), "the program has mimalloc linked into it", "a Rust allocator crate");
        drop(p);
        let _ = std::fs::remove_file(report);
    }

    // Stopped by job control: calls into it would set a thread running.
    let stopped = Running::new(sleep());
    // SAFETY: a signal to our own child.
    unsafe { libc::kill(stopped.pid() as i32, libc::SIGSTOP) };
    std::thread::sleep(Duration::from_millis(100));
    cannot_take_the_agent(stopped.pid(), "the program is stopped (by SIGSTOP, or by Ctrl-Z", "stopped");

    // Traced by another tracer, here this test, as a debugger would.
    let traced = Running::new(sleep());
    // SAFETY: attaching to our own child, without stopping it.
    let seized = unsafe { libc::ptrace(libc::PTRACE_SEIZE, traced.pid() as i32, 0, 0) };
    assert_eq!(seized, 0, "tracing the child: {}", std::io::Error::last_os_error());
    cannot_take_the_agent(traced.pid(), "is already traced by", "traced");
    // The test's own end lets go of it, killed by `Running`.
    let _ = std::io::stdout().flush();
}

#[test]
fn doctor_makes_nothing_up_about_what_it_cannot_see() {
    let doctor = |pid: u32| {
        let out = Command::new(common::memlive()).args(["doctor", &pid.to_string()]).output().expect("running doctor");
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        (out.status.success(), text(&out.stdout), text(&out.stderr))
    };
    let traced = |text: &str| text.contains("allocations, if you attach") || text.contains("Names of the functions");

    // It has ended, and its parent, this test, has not asked how.
    let mut ended = Command::new("true").spawn().expect("starting true");
    let pid = ended.id();
    let stat = format!("/proc/{pid}/stat");
    while !std::fs::read_to_string(&stat).unwrap().contains(") Z") {
        std::thread::sleep(Duration::from_millis(5));
    }
    let (_, out, _) = doctor(pid);
    assert!(out.contains("true has ended, so there is nothing left to watch"), "{out}");
    assert!(!traced(&out), "{out}");

    // Now there is no such process.
    ended.wait().unwrap();
    let (fine, out, err) = doctor(pid);
    assert!(!fine && out.is_empty(), "{out}");
    assert_eq!(err, format!("Error: there is no process with ID {pid}\n"));

    // One of this test's threads is no process.
    let (tell, told) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        // SAFETY: a plain system call.
        let _ = tell.send(unsafe { libc::gettid() } as u32);
        std::thread::sleep(Duration::from_secs(10));
    });
    let (_, out, _) = doctor(told.recv().unwrap());
    assert!(out.contains(&format!("is a thread of process {}", std::process::id())), "{out}");
    assert!(!traced(&out), "{out}");

    // The first process, unless this test may see it.
    if std::fs::read("/proc/1/maps").is_err() {
        let (_, out, _) = doctor(1);
        assert!(out.contains("the process belongs to another user"), "{out}");
        assert!(!traced(&out), "{out}");
    }
}
