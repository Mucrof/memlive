//! How attaching traces allocations: as root, through the preload agent loaded
//! into the running program by default, with eBPF uprobes when asked for or
//! where the agent is not loaded; and what memlive says when nothing traces
//! them. Each of those tests records a small C program, built here with gcc,
//! with `memlive record -p` for a few seconds. The tests of a pid given away
//! record `sleep`, and give its pid to another process once it has ended, or
//! record a program that had ended before (a zombie) and give its pid away
//! then. Most need root (run the test binary with sudo); the attach without
//! root runs only without it, and the test of a program whose first thread
//! has exited either way.
#![cfg(feature = "collect")]

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use mlv_core::{Body, Model};
use mlv_testkit::{Need, is_root, skip};

const MEMLIVE: &str = env!("CARGO_BIN_EXE_memlive");

/// Allocates and frees a block of 4 KiB every 2 ms, for ever. Frame
/// pointers kept, so that the agent finds a thread at a safe point to load
/// through.
const ALLOCATING: &str = r#"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
int main(void) {
    printf("ready\n");
    fflush(stdout);
    for (;;) {
        char *volatile p = malloc(4096);
        p[0] = 1;
        usleep(2000);
        free(p);
    }
}
"#;

/// Keeps 300 blocks from its start on, then allocates and frees one more
/// every 2 ms, for ever.
const KEEPING: &str = r#"
#include <stdlib.h>
#include <unistd.h>
char *volatile kept[300];
int main(void) {
    for (int i = 0; i < 300; i++) kept[i] = malloc(7000);
    for (;;) {
        char *volatile p = malloc(100);
        free(p);
        usleep(2000);
    }
}
"#;

/// A directory of the test's own, removed when dropped.
struct Dir(PathBuf);

impl Dir {
    fn new(what: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("memlive-attach-{what}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        Dir(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A process killed and reaped when dropped.
struct Reap(Child);

impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The allocating program, built into `dir` and started, once it has said
/// it runs; `None` once the test skips without gcc.
fn allocating(dir: &Dir) -> Option<Reap> {
    let (src, exe) = (dir.0.join("allocating.c"), dir.0.join("allocating"));
    std::fs::write(&src, ALLOCATING).unwrap();
    let built = Command::new("gcc").args(["-O2", "-fno-omit-frame-pointer", "-o"]).arg(&exe).arg(&src).status();
    if !built.is_ok_and(|s| s.success()) {
        skip(Need::Gcc, "gcc could not build the test program");
        return None;
    }
    let mut program = Reap(Command::new(&exe).stdout(Stdio::piped()).spawn().expect("starting the program"));
    let mut line = String::new();
    BufReader::new(program.0.stdout.take().unwrap()).read_line(&mut line).unwrap();
    assert_eq!(line, "ready\n");
    Some(program)
}

/// `memlive record -p PID` into `out` with `args`, for `seconds` at most.
/// Without sudo's variables, so that the recording is root's, in a
/// directory root made.
fn record_command(pid: u32, out: &Path, seconds: u32, args: &[&str]) -> Command {
    record_command_of(Path::new(MEMLIVE), pid, out, seconds, args)
}

/// As [`record_command`], with the memlive at the path `memlive`.
fn record_command_of(memlive: &Path, pid: u32, out: &Path, seconds: u32, args: &[&str]) -> Command {
    let mut cmd = Command::new(memlive);
    cmd.args(["record", "-p", &pid.to_string(), "-o"])
        .arg(out)
        .args(["--duration", &format!("{seconds}s")])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for var in ["SUDO_UID", "SUDO_GID", "PKEXEC_UID", "DOAS_USER"] {
        cmd.env_remove(var);
    }
    cmd
}

/// Whether `record` told the program's end: its line "the program exited
/// with code 3", "the program was killed by SIGKILL (9)" or "the program
/// ended (how is unknown)".
fn told_the_end(printed: &str) -> bool {
    printed.lines().any(|l| l.starts_with("the program "))
}

/// `memlive record -p PID` into `out` with `args`, for `seconds`: whether
/// it succeeded, and what it printed.
fn record(pid: u32, out: &Path, seconds: u32, args: &[&str]) -> (bool, String) {
    let mut memlive = Reap(record_command(pid, out, seconds, args).spawn().expect("starting memlive"));
    let readers: Vec<_> = [
        Box::new(memlive.0.stdout.take().unwrap()) as Box<dyn Read + Send>,
        Box::new(memlive.0.stderr.take().unwrap()),
    ]
    .into_iter()
    .map(|mut stream| {
        std::thread::spawn(move || {
            let mut text = String::new();
            let _ = stream.read_to_string(&mut text);
            text
        })
    })
    .collect();
    // Never waits for ever: a minute beyond the duration at most.
    let deadline = Instant::now() + Duration::from_secs(u64::from(seconds) + 60);
    let status = loop {
        if let Some(status) = memlive.0.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "memlive record did not end");
        std::thread::sleep(Duration::from_millis(50));
    };
    let printed: String = readers.into_iter().map(|r| r.join().unwrap()).collect();
    (status.success(), printed)
}

/// Whether the agent was ever loaded into process `pid`: its library and
/// rings stay mapped after it detaches.
fn agent_mapped(pid: u32) -> bool {
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    maps.lines().any(|l| l.contains("libmlv_agent.so") || l.contains("memlive-agent-rings"))
}

/// The model at the end of the recording at `path`.
fn replayed(path: &Path) -> Model {
    let reader = mlv_format::Reader::open(path).expect("opening the recording");
    let mut player = mlv_format::Player::new(reader);
    player.seek_index(player.total_events()).expect("replaying to the end");
    player.model().clone()
}

/// How the recording says changes were collected.
fn method(model: &Model) -> String {
    model.ledger().method().map(|(_, m)| m.to_string()).unwrap_or_default()
}

/// Whether the root tests can run here, else why not.
fn able_as_root() -> bool {
    if !is_root() {
        skip(Need::Root, "eBPF needs root (run the test binary with sudo)");
        return false;
    }
    if !mlv_trace::built_in() {
        skip(Need::Ebpf, "memlive was built without eBPF");
        return false;
    }
    true
}

/// The length of the mappings of the process that gets the program's pid
/// in [`the_pid_given_away`]: a mark that nothing else maps.
const MARK: u64 = 0x5a5a000;

/// The arguments of clone3, up to `cgroup` (Linux 5.7 on).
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
    cgroup: u64,
}

/// A process of the test's own given pid `pid`, which must be free
/// (clone3's `set_tid`, which needs root), as a process started after the
/// program ended may get it: it keeps a mapping of [`MARK`] bytes, and maps
/// and unmaps as many every 20 ms, for 20 s at most. Killed and reaped
/// when dropped.
struct Taker(libc::pid_t);

impl Taker {
    fn take(pid: u32) -> std::io::Result<Taker> {
        let tid = [pid as libc::pid_t];
        let args = CloneArgs {
            exit_signal: libc::SIGCHLD as u64,
            set_tid: tid.as_ptr() as u64,
            set_tid_size: 1,
            ..CloneArgs::default()
        };
        // SAFETY: a fork with the pid chosen. The child makes system calls
        // only, as after any fork of a program with threads, and exits.
        let ret = unsafe { libc::syscall(libc::SYS_clone3, &args as *const CloneArgs, size_of::<CloneArgs>()) };
        if ret < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if ret == 0 {
            // SAFETY: system calls on the child's own memory.
            unsafe {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                let (len, anon) = (MARK as usize, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS);
                libc::mmap(std::ptr::null_mut(), len, libc::PROT_NONE, anon, -1, 0);
                let pause = libc::timespec { tv_sec: 0, tv_nsec: 20_000_000 };
                for _ in 0..1000 {
                    let p = libc::mmap(std::ptr::null_mut(), len, libc::PROT_NONE, anon, -1, 0);
                    if p != libc::MAP_FAILED {
                        libc::munmap(p, len);
                    }
                    libc::nanosleep(&pause, std::ptr::null_mut());
                }
                libc::_exit(0);
            }
        }
        Ok(Taker(ret as libc::pid_t))
    }
}

impl Drop for Taker {
    fn drop(&mut self) {
        // SAFETY: a child of the test's own, killed and reaped.
        unsafe {
            libc::kill(self.0, libc::SIGKILL);
            libc::waitpid(self.0, std::ptr::null_mut(), 0);
        }
    }
}

/// The lines `child` prints, on either stream, as they come.
fn lines_of(child: &mut Child) -> mpsc::Receiver<String> {
    let (tx, rx) = mpsc::channel();
    let streams: [Box<dyn Read + Send>; 2] =
        [Box::new(child.stdout.take().unwrap()), Box::new(child.stderr.take().unwrap())];
    for stream in streams {
        let tx = tx.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(stream).lines().map_while(Result::ok) {
                let _ = tx.send(line);
            }
        });
    }
    rx
}

/// Waits until `memlive` says that it records. The lines that it prints after
/// that, and what it printed until then.
fn recording(memlive: &mut Reap) -> (mpsc::Receiver<String>, String) {
    let lines = lines_of(&mut memlive.0);
    let mut printed = String::new();
    let deadline = Instant::now() + Duration::from_secs(60);
    while !printed.contains("recording pid") {
        match lines.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(line) => printed += &(line + "\n"),
            Err(_) => panic!("memlive did not start recording:\n{printed}"),
        }
    }
    (lines, printed)
}

/// Waits until `memlive` ends, for a minute at most.
fn ended(memlive: &mut Reap) -> ExitStatus {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = memlive.0.try_wait().unwrap() {
            return status;
        }
        assert!(Instant::now() < deadline, "memlive record did not end");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// `record -p` with `args`, once the program has ended and another process
/// has its pid (as root): the recording ends with the program, and holds
/// nothing of the other process: no exec, and no map or unmap of its mark,
/// whether eBPF traced it or the poller found it (a recording keeps the
/// reconciler's corrections in place of the poller's snapshots). With
/// `zombie`, the program has ended before memlive starts, and its parent
/// (the test) reaps it only once memlive records.
fn the_pid_given_away(what: &str, args: &[&str], zombie: bool) {
    let dir = Dir::new(what);
    let mut program = Reap(match zombie {
        true => Command::new("true").spawn().expect("starting true"),
        false => Command::new("sleep").arg("1000").spawn().expect("starting sleep"),
    });
    let pid = program.0.id();
    let ends_by = Instant::now() + Duration::from_secs(10);
    while zombie && !is_zombie(pid) {
        assert!(Instant::now() < ends_by, "true did not end");
        std::thread::sleep(Duration::from_millis(1));
    }
    let out = dir.0.join("r.mlvr");
    let mut memlive = Reap(record_command(pid, &out, 10, args).spawn().expect("starting memlive"));
    let (lines, mut printed) = recording(&mut memlive);
    // The program ends, if it has not, its parent (the test) reaps it, and
    // another process gets its pid at once.
    if !zombie {
        std::thread::sleep(Duration::from_millis(500));
        program.0.kill().unwrap();
    }
    program.0.wait().unwrap();
    let taker = Taker::take(pid).expect("giving the pid away");
    assert_eq!(taker.0 as u32, pid);
    let status = ended(&mut memlive);
    drop(taker);
    printed.extend(lines.iter().map(|l| l + "\n"));
    assert!(status.success(), "{printed}");
    let mut player = mlv_format::Player::new(mlv_format::Reader::open(&out).expect("opening the recording"));
    let mut taken = Vec::new();
    player
        .for_each_event(|e| match &e.body {
            Body::Map { vma, .. } if vma.end - vma.start == MARK => taken.push(format!("{e:?}")),
            Body::Unmap { len, .. } if *len == MARK => taken.push(format!("{e:?}")),
            Body::Exec { .. } => taken.push(format!("{e:?}")),
            _ => {}
        })
        .expect("reading the recording");
    assert!(taken.is_empty(), "the other process was taken for the program: {taken:#?}\n{printed}");
    assert!(told_the_end(&printed), "the recording did not end with the program:\n{printed}");
}

/// Polling alone, memlive pins the program (a pidfd) and reads /proc of
/// its pid no more once the program has ended. It read on, and took the
/// process that got the pid for the program, as long as that one ran.
#[test]
fn another_process_given_the_pid_is_not_taken_for_the_program_when_polling() {
    if !is_root() {
        return skip(Need::Root, "giving a pid away needs root (run the test binary with sudo)");
    }
    the_pid_given_away("pid-poll", &["--via", "poll"], false);
}

/// Traced with eBPF, as root attaches by default, the program leaves the
/// kernel side's targets with its last thread. It stayed, and eBPF traced
/// the process that got its pid until the tracer stopped.
#[test]
fn another_process_given_the_pid_is_not_taken_for_the_program_by_ebpf() {
    if !able_as_root() {
        return;
    }
    let format = std::fs::read_to_string("/sys/kernel/tracing/events/sched/sched_process_exit/format")
        .or_else(|_| std::fs::read_to_string("/sys/kernel/debug/tracing/events/sched/sched_process_exit/format"));
    if !format.is_ok_and(|f| f.contains("group_dead")) {
        return skip(Need::Kernel, "this kernel's sched_process_exit does not say which thread is a process's last");
    }
    the_pid_given_away("pid-ebpf", &["--no-heap-walk"], false);
}

/// A program whose last thread had exited before eBPF traced it, a zombie when
/// memlive attached, leaves the kernel side's targets as its pin tells its
/// end: the kernel side's exit handler ran before the program was a target. It
/// stayed one until the tracer stopped, and eBPF traced the process that got
/// its pid.
#[test]
fn another_process_given_the_pid_of_a_program_that_ended_before_tracing_is_not_traced() {
    if !able_as_root() {
        return;
    }
    the_pid_given_away("pid-zombie", &["--no-heap-walk"], true);
}

/// The state of process `pid` in `/proc/<pid>/stat`: `T` when job control
/// stopped it, `Z` once it has ended and its parent has not reaped it yet.
fn state(pid: u32) -> Option<char> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rsplit_once(')')?.1.trim_start().chars().next()
}

/// Whether process `pid` is a zombie: it has ended, and its parent has not
/// reaped it yet.
fn is_zombie(pid: u32) -> bool {
    state(pid) == Some('Z')
}

/// Whether the agent can be loaded into a running program by this memlive,
/// here, else why not.
fn able_to_load_the_agent() -> bool {
    if !mlv_trace::agent::built_in() {
        skip(Need::Agent, "memlive was built without the preload agent");
        return false;
    }
    true
}

/// Attached as root with no `--alloc-via`, memlive loads the agent into the
/// program, which then traces its allocations.
#[test]
fn a_root_attach_loads_the_agent_by_default() {
    if !able_as_root() || !able_to_load_the_agent() {
        return;
    }
    let dir = Dir::new("default");
    let Some(program) = allocating(&dir) else { return };
    let pid = program.0.id();
    let out = dir.0.join("r.mlvr");
    let (ok, printed) = record(pid, &out, 3, &[]);
    assert!(ok, "{printed}");
    assert!(agent_mapped(pid), "the agent was not loaded into the program:\n{printed}");
    let model = replayed(&out);
    let heap = model.heap();
    assert!(heap.total().allocs > 100, "{} allocations recorded:\n{printed}", heap.total().allocs);
    let method = method(&model);
    assert!(method.contains("agent (malloc), loaded into the program"), "{method}");
}

/// The blocks that another allocator than glibc's gave out before memlive
/// attached are not known, and no heap walk finds them: memlive says so, in its
/// messages and in the report on the heap, and never that every block was freed.
#[test]
fn blocks_of_another_allocator_from_before_an_attach_are_said_to_be_unknown() {
    if !able_as_root() || !able_to_load_the_agent() {
        return;
    }
    let dir = Dir::new("jemalloc");
    let (src, exe) = (dir.0.join("keeping.c"), dir.0.join("keeping"));
    std::fs::write(&src, KEEPING).unwrap();
    let built = Command::new("gcc").args(["-O2", "-o"]).arg(&exe).arg(&src).arg("-ljemalloc").output();
    if !built.is_ok_and(|b| b.status.success()) {
        return skip(Need::Jemalloc, "gcc could not build a program with -ljemalloc");
    }
    let program = Reap(Command::new(&exe).stdout(Stdio::null()).spawn().expect("starting the program"));
    let (ok, printed) = record(program.0.id(), &dir.0.join("r.mlvr"), 2, &[]);
    assert!(ok, "{printed}");
    let left_out = "the heap walk left out what libjemalloc.so.2 allocated: memlive can only walk the heap of \
                    glibc's malloc\n";
    assert!(printed.contains(&format!("warning: the heap walker: {left_out}")), "{printed}");
    let unknown = format!("\n  memlive does not know all blocks from before tracing started: {left_out}");
    assert!(printed.contains(&unknown), "{printed}");
    assert!(!printed.contains("every block was freed"), "{printed}");
}

/// With `--alloc-via uprobes`, attaching as root traces the program's
/// allocations with eBPF uprobes and leaves the agent out of it.
#[test]
fn a_root_attach_traces_allocations_with_uprobes_when_asked() {
    if !able_as_root() {
        return;
    }
    let dir = Dir::new("uprobes");
    let Some(program) = allocating(&dir) else { return };
    let pid = program.0.id();
    let out = dir.0.join("r.mlvr");
    let (ok, printed) = record(pid, &out, 3, &["--alloc-via", "uprobes"]);
    assert!(ok, "{printed}");
    assert!(!agent_mapped(pid), "the agent was loaded into the program:\n{printed}");
    let model = replayed(&out);
    let heap = model.heap();
    assert!(heap.since_ns.is_some(), "allocations were not traced:\n{printed}");
    assert!(heap.total().allocs > 100, "{} allocations recorded:\n{printed}", heap.total().allocs);
    let method = method(&model);
    assert!(method.starts_with("eBPF + malloc") && !method.contains("agent"), "{method}");
}

/// Two memlives trace one program with uprobes, and the second leaves the probes of
/// the first alone, whatever the first is called. The kernel would free probes that
/// share an event although they are in use, and crash when the program next reached
/// one. So the test ends before the second memlive starts if there are any.
#[test]
fn a_second_memlive_leaves_the_uprobes_of_the_first_alone() {
    if !able_as_root() {
        return;
    }
    let dir = Dir::new("two");
    let Some(program) = allocating(&dir) else { return };
    let pid = program.0.id();
    let renamed = dir.0.join("renamed");
    std::fs::copy(MEMLIVE, &renamed).expect("copying memlive");
    let uprobes = ["--alloc-via", "uprobes"];
    let out = dir.0.join("first.mlvr");
    let first = record_command_of(&renamed, pid, &out, 60, &uprobes).spawn();
    let mut first = Reap(first.expect("starting memlive"));
    let (lines, mut printed) = recording(&mut first);

    // The event of each of its probes.
    let group = format!(":memlive_{}_", first.0.id());
    let probes = || {
        let text = std::fs::read_to_string("/sys/kernel/tracing/uprobe_events").expect("reading the uprobes");
        let its = text.lines().filter(|l| l.contains(&group));
        its.filter_map(|l| Some(l.split(' ').next()?.to_string())).collect::<Vec<_>>()
    };
    let before = probes();
    assert!(!before.is_empty(), "there are no uprobes:\n{printed}");
    let events: HashSet<&String> = before.iter().collect();
    assert_eq!(events.len(), before.len(), "some of these probes share an event: {before:#?}");

    let (ok, said) = record(pid, &dir.0.join("second.mlvr"), 1, &uprobes);
    assert!(ok, "{said}");
    assert_eq!(probes(), before, "the second memlive removed uprobes of the first:\n{said}");
    std::thread::sleep(Duration::from_millis(500));
    let stopped = mlv_proc::clock::monotonic_ns();
    // SAFETY: a child of the test's own that was not waited for.
    unsafe { libc::kill(first.0.id() as i32, libc::SIGINT) };
    let status = ended(&mut first);
    printed.extend(lines.iter().map(|l| l + "\n"));
    assert!(status.success(), "{printed}");
    assert!(probes().is_empty(), "it left uprobes behind:\n{printed}");

    let mut player = mlv_format::Player::new(mlv_format::Reader::open(&out).expect("opening the recording"));
    let mut last = 0;
    let allocations = |e: &mlv_core::Event| {
        if let Body::Alloc { .. } = e.body {
            last = e.ts_ns;
        }
    };
    player.for_each_event(allocations).expect("reading the recording");
    let silent = Duration::from_nanos(stopped.saturating_sub(last));
    assert!(silent < Duration::from_secs(1), "it saw no allocation in its last {silent:?}:\n{printed}");
}

/// Attached as root without eBPF (`--via poll`), the agent loaded into the
/// program traces its allocations all the same: it needs no eBPF. With
/// `--alloc-via uprobes`, nothing traces them, and memlive says so.
#[test]
fn a_root_attach_without_ebpf_traces_allocations_through_the_agent() {
    if !is_root() {
        return skip(Need::Root, "it attaches as root (run the test binary with sudo)");
    }
    if !able_to_load_the_agent() {
        return;
    }
    let dir = Dir::new("poll");
    let Some(program) = allocating(&dir) else { return };
    let pid = program.0.id();
    let out = dir.0.join("r.mlvr");
    let (ok, printed) = record(pid, &out, 2, &["--via", "poll"]);
    assert!(ok, "{printed}");
    assert!(agent_mapped(pid), "the agent was not loaded into the program:\n{printed}");
    assert!(!printed.contains("allocations are not traced"), "{printed}");
    let heap = replayed(&out).heap().total().allocs;
    assert!(heap > 100, "{heap} allocations recorded:\n{printed}");
    // A program of its own, which no agent was ever loaded into.
    drop(program);
    let Some(program) = allocating(&dir) else { return };
    let pid = program.0.id();
    let out = dir.0.join("uprobes.mlvr");
    let (ok, printed) = record(pid, &out, 2, &["--via", "poll", "--alloc-via", "uprobes"]);
    assert!(ok, "{printed}");
    assert!(!agent_mapped(pid), "the agent was loaded into the program:\n{printed}");
    assert!(
        printed
            .contains("warning: setting up: allocations are not traced: memlive needs eBPF for this, and --via poll"),
        "{printed}"
    );
    assert!(replayed(&out).heap().since_ns.is_none(), "allocations were traced:\n{printed}");
}

/// Why the agent is not loaded into a program stopped by job control.
const STOPPED: &str = "warning: setting up: memlive could not load the agent into the program (the program is stopped \
                       (by SIGSTOP, or by Ctrl-Z in its terminal), and memlive would have to run one of its threads)";

/// A program stopped by job control (SIGSTOP, or Ctrl-Z in its terminal) is
/// left stopped when memlive attaches to it as root: the agent is not loaded
/// into it, memlive says why, and uprobes trace its allocations. Without
/// eBPF (`--via poll`), the same warning says that nothing traces them, and
/// nothing says it again.
#[test]
fn a_stopped_program_is_left_stopped_and_traced_with_uprobes() {
    if !able_as_root() || !able_to_load_the_agent() {
        return;
    }
    let dir = Dir::new("stopped");
    let Some(program) = allocating(&dir) else { return };
    let pid = program.0.id();
    // SAFETY: kill has no memory preconditions; the pid is the test's own child.
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGSTOP) }, 0);
    let deadline = Instant::now() + Duration::from_secs(10);
    while state(pid) != Some('T') {
        assert!(Instant::now() < deadline, "the program did not stop");
        std::thread::sleep(Duration::from_millis(1));
    }
    let out = dir.0.join("r.mlvr");
    let (ok, printed) = record(pid, &out, 2, &[]);
    assert!(ok, "{printed}");
    assert!(printed.contains(&format!("{STOPPED}, so it traces the allocations with uprobes")), "{printed}");
    assert_eq!(state(pid), Some('T'), "the program was set running:\n{printed}");
    assert!(!agent_mapped(pid), "the agent was loaded into the program:\n{printed}");
    let model = replayed(&out);
    assert!(model.heap().since_ns.is_some(), "allocations were not traced:\n{printed}");
    let method = method(&model);
    assert!(method.starts_with("eBPF + malloc") && !method.contains("agent"), "{method}");
    let out = dir.0.join("poll.mlvr");
    let (ok, printed) = record(pid, &out, 1, &["--via", "poll"]);
    assert!(ok, "{printed}");
    assert!(printed.contains(&format!("{STOPPED}, so allocations are not traced")), "{printed}");
    assert_eq!(printed.matches("allocations are not traced").count(), 1, "said again:\n{printed}");
    assert_eq!(state(pid), Some('T'), "the program was set running:\n{printed}");
    assert!(!agent_mapped(pid), "the agent was loaded into the program:\n{printed}");
}

/// Without root, `--alloc-via agent` cannot load the agent into a running
/// program: memlive says so, and that allocations are not traced.
#[test]
fn an_attach_without_root_says_the_agent_needs_root() {
    if is_root() {
        return skip(Need::User, "it checks what memlive does without root");
    }
    let dir = Dir::new("user");
    let Some(program) = allocating(&dir) else { return };
    let pid = program.0.id();
    let out = dir.0.join("r.mlvr");
    let (ok, printed) = record(pid, &out, 1, &["--alloc-via", "agent"]);
    assert!(ok, "{printed}");
    assert!(
        printed.contains(
            "warning: setting up: allocations are not traced: memlive can only load the agent into a running program as \
             root (use sudo)"
        ),
        "{printed}"
    );
    assert!(!agent_mapped(pid));
    assert!(replayed(&out).heap().since_ns.is_none(), "allocations were traced:\n{printed}");
}

/// Its first thread exits, and its other thread runs on, allocating and
/// freeing a block of 4 KiB every 2 ms: a process whose pid shows a zombie
/// in /proc although it runs.
const FIRST_THREAD_GONE: &str = r#"
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
static void *worker(void *arg) {
    (void)arg;
    for (;;) {
        char *volatile p = malloc(4096);
        p[0] = 1;
        usleep(2000);
        free(p);
    }
    return NULL;
}
int main(void) {
    pthread_t t;
    pthread_create(&t, NULL, worker, NULL);
    printf("ready\n");
    fflush(stdout);
    pthread_exit(NULL);
}
"#;

/// The program of [`FIRST_THREAD_GONE`], built into `dir` and started, once
/// its first thread has exited; `None` once the test skips without gcc.
/// Frame pointers kept, so that the agent finds a thread at a safe point
/// to load through.
fn first_thread_gone(dir: &Dir) -> Option<(Reap, PathBuf)> {
    let (src, exe) = (dir.0.join("gone.c"), dir.0.join("gone"));
    std::fs::write(&src, FIRST_THREAD_GONE).unwrap();
    let built =
        Command::new("gcc").args(["-O2", "-pthread", "-fno-omit-frame-pointer", "-o"]).arg(&exe).arg(&src).status();
    if !built.is_ok_and(|s| s.success()) {
        skip(Need::Gcc, "gcc could not build the test program");
        return None;
    }
    let mut program = Reap(Command::new(&exe).stdout(Stdio::piped()).spawn().expect("starting the program"));
    let mut line = String::new();
    BufReader::new(program.0.stdout.take().unwrap()).read_line(&mut line).unwrap();
    assert_eq!(line, "ready\n");
    let pid = program.0.id();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !is_zombie(pid) {
        assert!(Instant::now() < deadline, "the first thread did not exit");
        std::thread::sleep(Duration::from_millis(5));
    }
    Some((program, exe))
}

/// A program whose first thread has exited while another runs on is recorded
/// until the recording's end, its pin saying it has not ended, and its memory
/// is read through the thread that runs: the first thread's files in /proc
/// show none of it.
#[test]
fn a_program_whose_first_thread_exited_is_recorded_while_another_runs() {
    let dir = Dir::new("first-thread");
    let Some((program, exe)) = first_thread_gone(&dir) else { return };
    let started = Instant::now();
    let (ok, printed) = record(program.0.id(), &dir.0.join("r.mlvr"), 2, &["--via", "poll"]);
    assert!(ok, "{printed}");
    assert!(!told_the_end(&printed), "taken for ended after {:?}:\n{printed}", started.elapsed());
    assert!(started.elapsed() >= Duration::from_secs(2), "recorded for {:?} only:\n{printed}", started.elapsed());
    let model = replayed(&dir.0.join("r.mlvr"));
    assert!(model.vmas().any(|v| v.name.as_deref() == exe.to_str()), "no mapping of the program:\n{printed}");
    assert!(model.counters().rss > 0, "no memory counters:\n{printed}");
}

/// Attached as root after its first thread has exited, memlive loads the
/// agent into the program through the thread that runs, which then traces
/// its allocations: the first thread has let go of the memory, the
/// descriptors and the files in /proc they share.
#[test]
fn the_agent_loads_into_a_program_whose_first_thread_exited() {
    if !able_as_root() || !able_to_load_the_agent() {
        return;
    }
    let dir = Dir::new("first-thread-agent");
    let Some((program, _)) = first_thread_gone(&dir) else { return };
    let (pid, out) = (program.0.id(), dir.0.join("r.mlvr"));
    let (ok, printed) = record(pid, &out, 3, &[]);
    assert!(ok, "{printed}");
    let maps = std::fs::read_to_string(mlv_proc::target::memory_file(pid, "maps")).unwrap();
    assert!(maps.contains("memlive-agent-rings"), "the agent was not loaded into the program:\n{printed}");
    let model = replayed(&out);
    let heap = model.heap();
    assert!(heap.total().allocs > 100, "{} allocations recorded:\n{printed}", heap.total().allocs);
    let method = method(&model);
    assert!(method.contains("agent (malloc), loaded into the program"), "{method}");
}
