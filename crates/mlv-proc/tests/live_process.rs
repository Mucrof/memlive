//! Tests against a real child process.

use std::ffi::OsString;
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use mlv_core::ledger::{UNSEEN_CHILDREN, UNSEEN_EXEC};
use mlv_core::{Body, Event, Message, Model, PendingCall, PendingChange, Source};
use mlv_proc::poller::{AgentPresence, PendingCalls};
use mlv_proc::target::{self, MapsRead};
use mlv_proc::{PollConfig, Poller, SharedMaps, launch};

fn sleeper() -> std::process::Child {
    launch::launch(&OsString::from("sleep"), &[OsString::from("30")], None).expect("starting sleep")
}

#[test]
fn reads_a_live_child() {
    let mut child = sleeper();
    let pid = child.id();
    // Right after the launch /proc/<pid>/cmdline can briefly lag behind the
    // exec under load, so wait for it to settle.
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut info = target::inspect(pid).unwrap();
    while !info.cmdline.contains("30") && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
        info = target::inspect(pid).unwrap();
    }
    assert!(info.cmdline.contains("30"), "cmdline is {:?}", info.cmdline);
    let MapsRead::Live(vmas) = target::read_maps(pid).unwrap() else { panic!("child is gone") };
    assert!(vmas.iter().any(|v| v.name.as_deref() == Some("[stack]")));
    // Our own child: memory contents are readable even with ptrace_scope=1.
    target::can_read_memory(pid).unwrap();
    assert!(!target::read_threads(pid).unwrap().is_empty());
    launch::terminate(&mut child);
}

/// A capture of memory contents copies what is in RAM, exactly, says what the
/// other pages were, and lets the program go on.
#[test]
fn captures_a_child_s_memory_while_its_threads_are_stopped() {
    use mlv_core::contents::{Missing, PageCopy};
    use mlv_core::pages::PAGE_SIZE;
    use mlv_proc::capture::{CaptureRequest, capture};
    let mut child = sleeper();
    let pid = child.id();
    // The program's own file, once its code ran: it is asleep, past the
    // dynamic loader, which maps the C library.
    let state = || {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        stat.rsplit(')').next().unwrap().split_whitespace().next().unwrap().to_string()
    };
    let deadline = Instant::now() + Duration::from_secs(2);
    let image = loop {
        let MapsRead::Live(vmas) = target::read_maps(pid).unwrap() else { panic!("child is gone") };
        let found = vmas.iter().find(|v| v.offset == 0 && v.name.as_deref().is_some_and(|n| n.ends_with("/sleep")));
        let libc = vmas.iter().any(|v| v.name.as_deref().is_some_and(|n| n.contains("libc.so")));
        match found {
            Some(v) if libc && state() == "S" => break (v.clone(), vmas),
            _ if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            _ => panic!("sleep never went to sleep"),
        }
    };
    let (file, vmas) = image;
    // Every mapping of the program's file: the pages it touched are in
    // its page tables and copied; the others are not read, although the
    // kernel may hold them in its page cache (it read the ELF header
    // through the file, not through the mapping).
    let path = file.name.clone().unwrap();
    let mine: Vec<_> = vmas.iter().filter(|v| v.name == file.name).collect();
    let end = mine.iter().map(|v| v.end).max().unwrap();
    let req = CaptureRequest { start: file.start, end, label: "mark 1".into() };
    let before = mlv_proc::clock::monotonic_ns();
    let (ts, c) = capture(pid, None, &req, mlv_proc::clock::monotonic_ns).unwrap();
    assert!(ts >= before && c.stopped_ns > 0, "stamped when the threads stopped, for {} ns", c.stopped_ns);
    assert_eq!(&*c.label, "mark 1");
    // Its code, which nothing writes (unlike the relocated data the
    // dynamic loader makes read-only afterwards), is the file's bytes.
    let bytes = std::fs::read(&*path).unwrap();
    let mut compared = 0;
    for v in mine.iter().filter(|v| v.perms.exec) {
        for page in (v.start..v.end).step_by(PAGE_SIZE as usize) {
            if let Ok(got) = c.read(page, PAGE_SIZE) {
                let at = (v.offset + page - v.start) as usize;
                let want = &bytes[at..(at + PAGE_SIZE as usize).min(bytes.len())];
                assert!(got == want, "page {page:#x} differs from the file at {at:#x}");
                compared += 1;
            }
        }
    }
    assert!(compared > 0, "the code that ran is in RAM");
    assert_eq!(c.copied(), c.bytes.len() as u64);
    // The stack: its top is in RAM, most of the rest was never touched.
    let stack = vmas.iter().find(|v| v.name.as_deref() == Some("[stack]")).unwrap();
    let req = CaptureRequest { start: stack.start, end: stack.end, label: "mark 2".into() };
    let (_, c) = capture(pid, None, &req, mlv_proc::clock::monotonic_ns).unwrap();
    let (by, unmapped) = c.bytes_by_state();
    assert!(by[PageCopy::Copied as usize] > 0 && by[PageCopy::NotInRam as usize] > 0, "{by:?}");
    assert_eq!((by.iter().sum::<u64>(), unmapped), (stack.end - stack.start, 0));
    assert!(c.read(stack.end - 8, 8).is_ok());
    assert_eq!(c.read(stack.start, 8), Err(Missing::Page(PageCopy::NotInRam)), "never touched, and not read");
    // The program goes on: once its interrupted sleep restarts, it sleeps
    // again, rather than staying stopped by a tracer ("t").
    let deadline = Instant::now() + Duration::from_secs(1);
    while state() != "S" && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(state(), "S", "the threads were let go");
    launch::terminate(&mut child);
}

#[test]
fn poller_builds_the_model_and_reports_exit() {
    let child = sleeper();
    let pid = child.id();
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let cfg = PollConfig {
        interval: Duration::from_millis(20),
        smaps_interval: Some(Duration::from_millis(20)),
        ..Default::default()
    };
    let poller = Poller::spawn(pid, cfg, Some(child), tx);
    let mut model = Model::default();
    let deadline = Instant::now() + Duration::from_secs(5);
    // The first snapshot can catch the child while the dynamic loader is
    // still mapping libraries, so wait until the model has converged on what
    // /proc shows now (and an smaps sample has arrived).
    let ranges = |m: &Model| m.vmas().map(|v| (v.start, v.end)).collect::<Vec<_>>();
    let truth = || match target::read_maps(pid).unwrap() {
        MapsRead::Live(v) => v.iter().map(|v| (v.start, v.end)).collect::<Vec<_>>(),
        MapsRead::Gone => panic!("child is gone"),
    };
    // Compared with one reading of /proc at a time: a program still
    // starting can map more between two readings (it did, under load).
    let mut now = truth();
    while (ranges(&model) != now || !model.has_usage()) && Instant::now() < deadline {
        if let Ok(Message::Events(evs)) = rx.recv_timeout(Duration::from_millis(100)) {
            evs.into_iter().for_each(|e| model.apply(e));
        }
        now = truth();
    }
    assert_eq!(ranges(&model), now);
    assert!(model.has_usage());
    assert!(model.counters().rss > 0);

    // Kill the child behind the poller's back; it must notice and report it.
    unsafe { libc::kill(pid as i32, libc::SIGKILL) };
    let mut exit = None;
    while exit.is_none() && Instant::now() < deadline + Duration::from_secs(5) {
        if let Ok(Message::Events(evs)) = rx.recv_timeout(Duration::from_millis(100)) {
            exit = evs.into_iter().find_map(|e| match e.body {
                Body::Exit(info) => Some(info),
                _ => None,
            });
        }
    }
    assert_eq!(exit.and_then(|e| e.signal), Some(libc::SIGKILL));
    drop(poller);
}

/// With nobody to tell any more (the sequencer failed, dropping what it
/// read from), the poller watches for the program's end as after a fault of
/// its own: a launched program goes on until the session ends. A review
/// found it ended at once.
#[test]
fn a_launched_program_outlives_a_stream_that_is_gone() {
    let child = sleeper();
    let pid = child.id();
    let (tx, rx) = mpsc::sync_channel(1);
    drop(rx);
    let cfg = PollConfig { interval: Duration::from_millis(20), ..Default::default() };
    let poller = Poller::spawn(pid, cfg, Some(child), tx);
    // Its state in /proc: None once it has ended and been waited for.
    let state = || {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        stat.rsplit_once(") ").and_then(|(_, rest)| rest.chars().next())
    };
    std::thread::sleep(Duration::from_millis(500));
    assert!(state().is_some_and(|s| s != 'Z'), "the program was ended: {:?}", state());
    drop(poller);
    assert_eq!(state(), None, "the session's end ends it");
}

/// A program memlive did not start is pinned (a pidfd): its end wakes the
/// poller between ticks, rather than at its next look at /proc, a second
/// away beside eBPF, by when another process may have its pid.
#[test]
fn an_attached_program_s_end_is_told_between_ticks() {
    let mut child = sleeper();
    let pid = child.id();
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let cfg = PollConfig { interval: Duration::from_secs(5), ..Default::default() };
    let poller = Poller::spawn(pid, cfg, None, tx);
    // The first tick, then the end.
    assert!(matches!(rx.recv_timeout(Duration::from_secs(5)), Ok(Message::Events(_))), "a first tick");
    child.kill().unwrap();
    child.wait().unwrap();
    let deadline = Instant::now() + Duration::from_secs(1);
    let told = loop {
        match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(Message::Events(evs)) if evs.iter().any(|e| matches!(e.body, Body::Exit(_))) => break true,
            Ok(_) => {}
            Err(_) => break false,
        }
    };
    drop(poller);
    assert!(told, "the end was not told within a second of it");
}

/// A program of more threads than the poller reads the names of at each
/// tick: a thread renamed is seen within a few ticks all the same, its name
/// read again in its turn. Here the program is this test's own process, its
/// 300 threads blocked until the end: threads that woke to look would take
/// the processors from the poller, and from the tests run beside this one,
/// on a slow machine.
#[test]
fn a_thread_renamed_among_hundreds_is_seen_in_its_turn() {
    use std::sync::{Arc, Condvar, Mutex};
    let stop = Arc::new((Mutex::new(false), Condvar::new()));
    let wait = |stop: Arc<(Mutex<bool>, Condvar)>| {
        let (stopped, told) = &*stop;
        let mut stopped = stopped.lock().unwrap();
        while !*stopped {
            stopped = told.wait(stopped).unwrap();
        }
    };
    let (rename_tx, rename_rx) = mpsc::channel::<()>();
    let (tid_tx, tid_rx) = mpsc::channel::<u32>();
    let mut threads = vec![std::thread::spawn({
        let stop = stop.clone();
        move || {
            // SAFETY: gettid has no preconditions.
            tid_tx.send(unsafe { libc::gettid() } as u32).unwrap();
            rename_rx.recv().unwrap();
            // SAFETY: names the calling thread from a valid C string.
            unsafe { libc::prctl(libc::PR_SET_NAME, c"renamed-one".as_ptr()) };
            wait(stop);
        }
    })];
    threads.extend((0..299).map(|_| {
        std::thread::spawn({
            let stop = stop.clone();
            move || wait(stop)
        })
    }));
    let tid = tid_rx.recv().unwrap();
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let cfg = PollConfig { interval: Duration::from_millis(20), smaps_interval: None, ..Default::default() };
    let poller = Poller::spawn(std::process::id(), cfg, None, tx);
    // What the poller says of the thread: its start, then its new name.
    let said = |want: &dyn Fn(&Body) -> bool| {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok(Message::Events(evs)) = rx.recv_timeout(Duration::from_millis(100))
                && evs.iter().any(|e| want(&e.body))
            {
                return true;
            }
        }
        false
    };
    let started = said(&|b| matches!(b, Body::ThreadStart { tid: t, .. } if *t == tid));
    rename_tx.send(()).unwrap();
    let renamed = said(&|b| matches!(b, Body::ThreadRename { tid: t, name } if *t == tid && &**name == "renamed-one"));
    drop(poller);
    *stop.0.lock().unwrap() = true;
    stop.1.notify_all();
    threads.into_iter().for_each(|t| t.join().unwrap());
    assert!(started, "the thread's start was not reported");
    assert!(renamed, "the thread's new name was not reported");
}

/// A program memlive launched wakes the poller as it ends, through a pidfd
/// of its own: beside eBPF ticks are seconds apart, and a session that ends
/// with the program would otherwise go on that long.
#[test]
fn a_launched_program_s_end_is_told_between_ticks() {
    let child = launch::launch(&OsString::from("sleep"), &[OsString::from("0.5")], None).expect("starting sleep");
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let cfg = PollConfig { interval: Duration::from_secs(10), ..Default::default() };
    let poller = Poller::spawn(child.id(), cfg, Some(child), tx);
    let deadline = Instant::now() + Duration::from_secs(5);
    let told = loop {
        match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(Message::Events(evs)) if evs.iter().any(|e| matches!(e.body, Body::Exit(_))) => break true,
            Ok(_) => {}
            Err(_) => break false,
        }
    };
    drop(poller);
    assert!(told, "the end was not told within 5 s, half a tick");
}

/// A program for the tests of a program asleep, Python unless said
/// otherwise, started with its input and output piped.
struct Sleeper {
    child: std::process::Child,
    out: std::io::BufReader<std::process::ChildStdout>,
}

impl Sleeper {
    fn start(script: &str, args: &[&str]) -> Sleeper {
        let mut python = std::process::Command::new("python3");
        python.args(["-c", script]).args(args);
        Sleeper::run(python)
    }

    fn run(mut program: std::process::Command) -> Sleeper {
        let mut child = program
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("starting the program");
        let out = std::io::BufReader::new(child.stdout.take().unwrap());
        Sleeper { child, out }
    }

    /// The words of the next line the program prints that begins with
    /// `word`, after it.
    fn said(&mut self, word: &str) -> Vec<String> {
        use std::io::BufRead;
        loop {
            let mut line = String::new();
            assert!(self.out.read_line(&mut line).unwrap() > 0, "the program said nothing more");
            let mut words = line.split_whitespace().map(String::from);
            if words.next().as_deref() == Some(word) {
                return words.collect();
            }
        }
    }

    fn tell(&mut self, line: &str) {
        use std::io::Write;
        writeln!(self.child.stdin.as_mut().unwrap(), "{line}").unwrap();
    }
}

impl Drop for Sleeper {
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

/// Waits until process `pid` sleeps: its processor time stood still for
/// `quiet`.
fn asleep(pid: u32, quiet: Duration) {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut cpu = target::cpu_time(pid);
    loop {
        std::thread::sleep(quiet);
        let now = target::cpu_time(pid);
        if now == cpu {
            return;
        }
        assert!(Instant::now() < deadline, "the program never slept");
        cpu = now;
    }
}

/// Waits up to `within` for an event of `rx` that `want` takes, keeping
/// every event in `seen`.
fn told(rx: &mpsc::Receiver<Message>, seen: &mut Vec<Body>, within: Duration, want: impl Fn(&Body) -> bool) -> bool {
    let deadline = Instant::now() + within;
    loop {
        if seen.iter().any(&want) {
            return true;
        }
        match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(Message::Events(evs)) => seen.extend(evs.into_iter().map(|e| e.body)),
            Ok(_) => {}
            Err(_) => return false,
        }
    }
}

/// A main thread that ended with `pthread_exit` while another runs on stays
/// in /proc, a zombie, until the process ends: the poller tells its end,
/// and a poller that starts after the end lists the thread that runs alone.
#[test]
fn a_main_thread_that_ended_is_told_ended() {
    let Some(exe) = mlv_testkit::programs::leader_exits() else { return };
    let mut program = Sleeper::run(std::process::Command::new(exe));
    program.said("ready");
    let pid = program.child.id();
    let cfg = PollConfig { interval: Duration::from_millis(50), smaps_interval: None, ..Default::default() };
    let main = |b: &Body| matches!(b, Body::ThreadStart { tid, .. } if *tid == pid);
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let poller = Poller::spawn(pid, cfg.clone(), None, tx);
    let mut seen = Vec::new();
    assert!(told(&rx, &mut seen, Duration::from_secs(5), main), "the main thread was not listed: {seen:?}");
    program.tell("end");
    let ended = told(&rx, &mut seen, Duration::from_secs(5), |b| matches!(b, Body::ThreadExit { tid } if *tid == pid));
    drop(poller);
    assert!(ended, "the main thread's end was not told: {seen:?}");
    let other = target::read_thread_ids(pid).unwrap().into_iter().find(|&t| t != pid).expect("the other thread");
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let poller = Poller::spawn(pid, cfg, None, tx);
    let mut seen = Vec::new();
    let listed =
        told(&rx, &mut seen, Duration::from_secs(5), |b| matches!(b, Body::ThreadStart { tid, .. } if *tid == other));
    drop(poller);
    assert!(listed, "the thread that runs was not listed: {seen:?}");
    assert!(!seen.iter().any(main), "the main thread was listed after its end: {seen:?}");
}

/// While a program sleeps, its processor time stands still, and the poller
/// does not read its threads again: a thread starts, exits or names itself
/// only as the program runs. Here a program asleep is woken to have a
/// thread rename itself, then to start another: each change is seen within
/// a few ticks.
#[test]
fn threads_of_a_program_that_slept_are_read_as_soon_as_it_runs() {
    let script = r#"
import ctypes, sys, threading
prctl = ctypes.CDLL(None).prctl
go, never = threading.Event(), threading.Event()
def second():
    print("second", threading.get_native_id(), flush=True)
    go.wait()
    prctl(15, b"renamed", 0, 0, 0)
    print("renamed", flush=True)
    never.wait()
def third():
    prctl(15, b"third", 0, 0, 0)
    print("third", threading.get_native_id(), flush=True)
    never.wait()
threading.Thread(target=second, daemon=True).start()
for line in sys.stdin:
    if line.strip() == "rename":
        go.set()
    elif line.strip() == "thread":
        threading.Thread(target=third, daemon=True).start()
"#;
    let mut program = Sleeper::start(script, &[]);
    let pid = program.child.id();
    let second: u32 = program.said("second")[0].parse().unwrap();
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let cfg = PollConfig { interval: Duration::from_millis(50), smaps_interval: None, ..Default::default() };
    let poller = Poller::spawn(pid, cfg, None, tx);
    let mut seen = Vec::new();
    let started =
        told(&rx, &mut seen, Duration::from_secs(5), |b| matches!(b, Body::ThreadStart { tid, .. } if *tid == second));
    assert!(started, "the second thread's start was not told: {seen:?}");
    // Asleep for ten ticks, the threads read since: they are read no more.
    asleep(pid, Duration::from_millis(500));
    program.tell("rename");
    program.said("renamed");
    let renamed = told(
        &rx,
        &mut seen,
        Duration::from_secs(2),
        |b| matches!(b, Body::ThreadRename { tid, name } if *tid == second && &**name == "renamed"),
    );
    asleep(pid, Duration::from_millis(500));
    program.tell("thread");
    let third: u32 = program.said("third")[0].parse().unwrap();
    // Its first name, if read before it named itself, then the one it gave.
    let named = told(&rx, &mut seen, Duration::from_secs(2), |b| match b {
        Body::ThreadStart { tid, name } | Body::ThreadRename { tid, name } => *tid == third && &**name == "third",
        _ => false,
    });
    drop(poller);
    assert!(renamed, "the rename was not told within 2 s: {seen:?}");
    assert!(named, "the third thread was not told within 2 s: {seen:?}");
}

/// A child can come to a program while it sleeps: an orphan, whose parent
/// ended, is given to the nearest "subreaper" above it
/// (`PR_SET_CHILD_SUBREAPER`) without that one running. The poller reads
/// the main thread's children, where the kernel lists such a child, at each
/// tick, the program's other threads only once it has run: here the child
/// is told although the program's processor time stood still.
#[test]
fn an_orphan_given_to_a_program_asleep_is_told() {
    let script = r#"
import ctypes, os, signal, sys, time
ctypes.CDLL(None).prctl(36, 1, 0, 0, 0)
if os.fork() == 0:
    grandchild = os.fork()
    if grandchild == 0:
        while True:
            signal.pause()
    print("grandchild", grandchild, flush=True)
    time.sleep(1)
    os._exit(0)
for line in sys.stdin:
    pass
"#;
    let mut program = Sleeper::start(script, &[]);
    let pid = program.child.id();
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let cfg = PollConfig { interval: Duration::from_millis(50), smaps_interval: None, ..Default::default() };
    let poller = Poller::spawn(pid, cfg, None, tx);
    let grandchild: u32 = program.said("grandchild")[0].parse().unwrap();
    struct Kill(u32);
    impl Drop for Kill {
        fn drop(&mut self) {
            // SAFETY: a plain system call; the pid is the grandchild's, which
            // nothing reaps but the program, alive until this test ends.
            unsafe { libc::kill(self.0 as libc::pid_t, libc::SIGKILL) };
        }
    }
    let _grandchild = Kill(grandchild);
    let mut seen = Vec::new();
    asleep(pid, Duration::from_millis(200));
    let cpu = target::cpu_time(pid);
    let adopted =
        told(&rx, &mut seen, Duration::from_secs(5), |b| matches!(b, Body::Fork { child, .. } if *child == grandchild));
    let still = target::cpu_time(pid) == cpu;
    drop(poller);
    assert!(adopted, "the orphan was not told: {seen:?}");
    assert!(still, "the program ran meanwhile, which says nothing of a program asleep");
}

/// A program asleep reads no file, but others change what the poller reads
/// of it: another process mapping the pages of a file it maps shares them,
/// which halves its proportional share; a file renamed renames its mapping,
/// which the model replaces, dropping its usage. A usage sample like the last
/// one is not sent again while the model keeps it whole: each change reaches
/// the model all the same, the last with a sample like the one before. Of a
/// program at rest, smaps is read only as a whole read comes due, here every
/// half second: the shares change then.
#[test]
fn the_usage_of_a_program_asleep_follows_what_others_do_to_it() {
    use mlv_core::pages::PAGE_SIZE;
    let Some(exe) = mlv_testkit::programs::maps_a_file() else { return };
    let dir = std::env::temp_dir().join(format!("mlv-usage-asleep-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("pages");
    std::fs::write(&path, vec![7u8; 64 * PAGE_SIZE as usize]).unwrap();
    let mut command = std::process::Command::new(exe);
    command.arg(&path);
    let mut program = Sleeper::run(command);
    program.said("mapped");
    let pid = program.child.id();
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let every = Duration::from_millis(50);
    let whole_at_rest = Some(Duration::from_millis(500));
    let cfg = PollConfig { interval: every, smaps_interval: Some(every), whole_at_rest, ..Default::default() };
    let poller = Poller::spawn(pid, cfg, None, tx);
    let mut model = Model::default();
    // The usage of the file's mapping in the model, once `want` takes it,
    // within 3 s; the events are applied in time order, as the sequencer
    // gives them.
    let mut usage_until = |want: &dyn Fn(&mlv_core::Vma, Option<&mlv_core::VmaUsage>) -> bool| {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let file =
                |n: &str| n.starts_with(dir.to_str().unwrap()) && (n.ends_with("/pages") || n.ends_with("/renamed"));
            let found = model.vmas().find(|v| v.name.as_deref().is_some_and(file));
            if let Some(v) = found
                && want(v, model.usage(v))
            {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            if let Ok(Message::Events(mut evs)) = rx.recv_timeout(Duration::from_millis(100)) {
                evs.sort_by_key(|e| e.ts_ns);
                evs.into_iter().for_each(|e| model.apply(e));
            }
        }
    };
    let pages = 64 * PAGE_SIZE;
    let alone = usage_until(&|_, u| u.is_some_and(|u| u.rss == pages && u.pss == pages));
    asleep(pid, Duration::from_millis(300));
    let cpu = target::cpu_time(pid);
    // Another process maps the pages too: this one.
    let file = std::fs::File::open(&path).unwrap();
    // SAFETY: a shared read-only mapping of the file, unmapped below.
    let ours = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            pages as usize,
            libc::PROT_READ,
            libc::MAP_SHARED,
            std::os::fd::AsRawFd::as_raw_fd(&file),
            0,
        )
    };
    assert_ne!(ours, libc::MAP_FAILED);
    for page in 0..64 {
        // SAFETY: inside the mapping.
        unsafe { std::ptr::read_volatile(ours.cast::<u8>().add(page * PAGE_SIZE as usize)) };
    }
    let shared = usage_until(&|_, u| u.is_some_and(|u| u.rss == pages && u.pss == pages / 2));
    // The file renamed: the program's mapping is named anew.
    let renamed_path = dir.join("renamed");
    std::fs::rename(&path, &renamed_path).unwrap();
    let renamed = usage_until(&|v, u| v.name.as_deref().is_some_and(|n| n.ends_with("/renamed")) && u.is_some());
    let still = target::cpu_time(pid) == cpu;
    drop(poller);
    // SAFETY: the mapping made above.
    unsafe { libc::munmap(ours, pages as usize) };
    std::fs::remove_dir_all(&dir).ok();
    assert!(alone, "the program's usage of the file was not told");
    assert!(shared, "the pages shared with another process were not told");
    assert!(renamed, "the renamed mapping had no usage");
    assert!(still, "the program ran meanwhile, which says nothing of a program asleep");
}

/// Of a program at rest, smaps is read again within a tick once its
/// resident memory changes, or once it runs, though a whole read is far
/// off: another process shrinks a file it maps, which takes the pages beyond
/// the end out of it; it forks, which shares its own pages with the child
/// and halves their proportional share, but changes no count.
#[test]
fn the_usage_of_a_program_at_rest_follows_as_its_memory_changes_or_it_runs() {
    use mlv_core::pages::PAGE_SIZE;
    let Some(exe) = mlv_testkit::programs::maps_a_file() else { return };
    let dir = std::env::temp_dir().join(format!("mlv-usage-at-rest-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("pages");
    std::fs::write(&path, vec![7u8; 64 * PAGE_SIZE as usize]).unwrap();
    let mut command = std::process::Command::new(exe);
    command.arg(&path);
    let mut program = Sleeper::run(command);
    let own = u64::from_str_radix(&program.said("mapped")[1], 16).unwrap();
    let pid = program.child.id();
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let every = Duration::from_millis(50);
    let whole_at_rest = Some(Duration::from_secs(60));
    let cfg = PollConfig { interval: every, smaps_interval: Some(every), whole_at_rest, ..Default::default() };
    let poller = Poller::spawn(pid, cfg, None, tx);
    let mut model = Model::default();
    // Whether the usage of the file's mapping and of the program's own
    // pages come to be what `want` takes within `within`.
    let mut usage_until = |within: Duration, want: &dyn Fn(&mlv_core::VmaUsage, &mlv_core::VmaUsage) -> bool| {
        let deadline = Instant::now() + within;
        loop {
            let file = model.vmas().find(|v| v.name.as_deref().is_some_and(|n| n.ends_with("/pages")));
            let file = file.and_then(|v| model.usage(v));
            if let (Some(f), Some(o)) = (file, model.vma_at(own).and_then(|v| model.usage(v)))
                && want(f, o)
            {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            if let Ok(Message::Events(mut evs)) = rx.recv_timeout(Duration::from_millis(100)) {
                evs.sort_by_key(|e| e.ts_ns);
                evs.into_iter().for_each(|e| model.apply(e));
            }
        }
    };
    let pages = 64 * PAGE_SIZE;
    let first = usage_until(Duration::from_secs(3), &|f, o| f.rss == pages && o.rss == pages && o.pss == pages);
    asleep(pid, Duration::from_millis(300));
    std::thread::sleep(Duration::from_millis(300));
    let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    file.set_len(pages / 2).unwrap();
    let shrunk = usage_until(Duration::from_secs(1), &|f, _| f.rss == pages / 2);
    asleep(pid, Duration::from_millis(300));
    std::thread::sleep(Duration::from_millis(300));
    program.tell("f");
    let forked = usage_until(Duration::from_secs(1), &|_, o| o.rss == pages && o.pss == pages / 2);
    drop(poller);
    std::fs::remove_dir_all(&dir).ok();
    assert!(first, "the program's usage was not told");
    assert!(shrunk, "the file's pages taken out of the program were not told");
    assert!(forked, "the pages shared with the child were not told");
}

/// The calls in progress are asked for before the mappings are read and after,
/// and each goes once with the snapshot: one may return meanwhile, and one
/// may be entered. This process is the one polled, and who tells the calls
/// maps a file named for the question as it is asked, so that the snapshot
/// shows when it was read. A name, not an address: another test may unmap
/// memory after the mappings were read, and the next mapping may go into
/// the hole, which the snapshot still shows mapped.
#[test]
fn a_snapshot_comes_with_the_calls_in_progress_around_it() {
    /// When it was asked, and what it mapped then.
    #[derive(Debug, Default)]
    struct Asked(Mutex<Vec<(u64, usize)>>);
    /// The name of the file mapped as the `nth` question is asked.
    fn named(nth: usize) -> String {
        format!("mlv-asked-{}", ["first", "second"].get(nth).unwrap_or(&"more"))
    }
    impl PendingCalls for Asked {
        fn pending(&self, _: u32) -> Vec<PendingCall> {
            let mut asked = self.0.lock().unwrap();
            let now = mlv_proc::clock::monotonic_ns();
            let name = std::ffi::CString::new(named(asked.len())).unwrap();
            // SAFETY: a new file of this process's own, mapped where the
            // kernel chooses; nothing else uses either.
            let p = unsafe {
                let fd = libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC);
                assert!(fd >= 0, "memfd_create failed");
                assert_eq!(libc::ftruncate(fd, 4096), 0);
                let p = libc::mmap(std::ptr::null_mut(), 4096, libc::PROT_READ, libc::MAP_SHARED, fd, 0);
                libc::close(fd);
                p
            };
            assert_ne!(p, libc::MAP_FAILED);
            asked.push((now, p as usize));
            let call = |tid| PendingCall { tid, entry_ns: 1, change: PendingChange::Somewhere(4096) };
            if asked.len() % 2 == 1 { vec![call(1), call(2)] } else { vec![call(2), call(3)] }
        }
    }
    let asked = Arc::new(Asked::default());
    let cfg = PollConfig {
        interval: Duration::from_secs(10),
        smaps_interval: None,
        pending: Some(asked.clone()),
        ..Default::default()
    };
    let (tx, rx) = mpsc::sync_channel(64);
    let poller = Poller::spawn(std::process::id(), cfg, None, tx);
    let (read, snapshot) = loop {
        let Message::Events(events) = rx.recv_timeout(Duration::from_secs(5)).expect("a snapshot") else { continue };
        let snapshot = |e: Event| if let Body::VmaSync(s) = e.body { Some((e.ts_ns, s)) } else { None };
        if let Some(found) = events.into_iter().find_map(snapshot) {
            break found;
        }
    };
    drop(poller);
    assert_eq!(snapshot.calls.iter().map(|c| c.tid).collect::<Vec<_>>(), [1, 2, 3]);
    let asked = asked.0.lock().unwrap();
    let [(before, _), (after, _)] = asked[..] else { panic!("asked {} times", asked.len()) };
    let shown = |nth| {
        let name = named(nth);
        snapshot.vmas.iter().any(|v| v.name.as_deref().is_some_and(|n| n.contains(name.as_str())))
    };
    assert!(shown(0), "the calls were asked for only after the mappings were read");
    assert!(!shown(1), "the calls were asked for again before the mappings were read");
    assert!(snapshot.started_ns <= before && after <= read, "its times do not span the questions");
    for &(_, p) in asked.iter() {
        // SAFETY: what `pending` mapped.
        unsafe { libc::munmap(p as *mut _, 4096) };
    }
}

/// Events may tell one change of a mapping and not the next, which undoes it
/// (the agent tells the program's own calls, not the C library's): what they
/// left wrong is corrected by the next snapshot, though it shows what the
/// last one did, the program asleep since.
#[test]
fn a_snapshot_like_the_last_corrects_what_events_got_wrong() {
    let mut child = sleeper();
    let pid = child.id();
    asleep(pid, Duration::from_millis(300));
    let maps = Arc::new(SharedMaps::default());
    let (tx, unsorted) = mpsc::sync_channel(1 << 12);
    let (sorted, rx) = mpsc::sync_channel(1 << 12);
    let _ = mlv_proc::sequencer::spawn_from(unsorted, sorted, 20_000_000, Default::default(), maps.clone());
    let cfg = PollConfig { publish_maps: Some(maps), smaps_interval: None, ..Default::default() };
    let poller = Poller::spawn(pid, cfg, None, tx.clone());
    let mut seen = Vec::new();
    let synced = |b: &Body| matches!(b, Body::Synced { .. });
    assert!(told(&rx, &mut seen, Duration::from_secs(5), synced), "no snapshot was compared");
    let mapped = seen.iter().find_map(|b| match b {
        Body::Map { vma, .. } if vma.perms.write => Some((vma.start, vma.len())),
        _ => None,
    });
    let (start, len) = mapped.expect("sleep maps memory it writes");
    // Nothing more is compared while nothing changes, but for a snapshot
    // that was on its way.
    let more = || told(&rx, &mut Vec::new(), Duration::from_millis(600), synced);
    assert!(!(more() && more()), "snapshots of a program asleep keep being compared");
    let wrong = Event::new(mlv_proc::clock::monotonic_ns(), Source::Agent, Body::unmap(start, len));
    tx.send(Message::Events(vec![wrong])).unwrap();
    let again = |b: &Body| matches!(b, Body::Map { vma, .. } if vma.start == start && vma.len() == len);
    let corrected = told(&rx, &mut Vec::new(), Duration::from_secs(5), again);
    drop(poller);
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(corrected, "the mapping stays unmapped");
}

/// A shell that executes another program: the poller reports the exec
/// once, with the new program's name.
#[test]
fn poller_reports_the_program_a_process_executes() {
    let args = ["-c", "sleep 0.4; exec sleep 3"].map(OsString::from);
    let child = launch::launch(&OsString::from("sh"), &args, None).expect("starting sh");
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let cfg = PollConfig { interval: Duration::from_millis(20), ..Default::default() };
    let poller = Poller::spawn(child.id(), cfg, Some(child), tx);
    let mut execs = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if let Ok(Message::Events(evs)) = rx.recv_timeout(Duration::from_millis(100)) {
            execs.extend(evs.into_iter().filter_map(|e| match e.body {
                Body::Exec { name } => Some(name.to_string()),
                _ => None,
            }));
        }
    }
    drop(poller);
    assert_eq!(execs, vec!["sleep".to_string()]);
}

/// Every build puts a new file in the place of the program that runs, and some
/// move the old one away first. The program runs on, so nothing was executed. Only
/// when it executes the file that is there now is that told.
#[test]
fn a_program_runs_on_when_its_file_is_replaced_or_moved() {
    let dir = std::env::temp_dir().join(format!("mlv-replaced-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = |name: &str| dir.join(name).display().to_string();
    let (program, old, new, go) = (file("program"), file("old"), file("new"), file("go"));
    // With `cp`, for a file that this process writes itself stays open in what the
    // other tests start meanwhile, and cannot be executed until they are done.
    let copy = |to: &str| assert!(std::process::Command::new("cp").args(["/bin/sh", to]).status().unwrap().success());
    copy(&program);
    let script = format!("until [ -e {go} ]; do sleep 0.02; done; exec {program} -c 'sleep 5'");
    let child = launch::launch(&OsString::from(&program), &["-c".into(), script.into()], None).expect("starting it");
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let cfg = PollConfig { interval: Duration::from_millis(20), smaps_interval: None, ..Default::default() };
    let poller = Poller::spawn(child.id(), cfg, Some(child), tx);
    // The programs executed until the mappings show the program's file as `file`.
    let executed_until = |file: &str| {
        let mut seen = Vec::new();
        let shown = |b: &Body| match b {
            Body::VmaSync(snapshot) => snapshot.vmas.iter().any(|v| v.name.as_deref() == Some(file)),
            _ => false,
        };
        assert!(told(&rx, &mut seen, Duration::from_secs(20), shown), "no tick saw {file}: {seen:?}");
        let executed =
            seen.iter().filter_map(|b| if let Body::Exec { name } = b { Some(name.to_string()) } else { None });
        executed.collect::<Vec<String>>()
    };
    let none = Vec::<String>::new();
    assert_eq!(executed_until(&program), none, "at the start");
    std::fs::rename(&program, &old).unwrap();
    assert_eq!(executed_until(&old), none, "the file was moved");
    std::fs::rename(&old, &program).unwrap();
    assert_eq!(executed_until(&program), none, "it was moved back");
    copy(&new);
    std::fs::rename(&new, &program).unwrap();
    assert_eq!(executed_until(&format!("{program} (deleted)")), none, "another file was put in its place");
    std::fs::write(&go, b"").unwrap();
    assert_eq!(executed_until(&program), ["program"], "the program executed the new file");
    drop(poller);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Between two ticks, a shell runs a command and then executes a program,
/// which ends: /proc still tells both as the poller collects the exit status.
/// Where children are followed, the agent tells them; and a program that did
/// neither is said to have done neither.
#[test]
fn what_no_tick_saw_is_told_at_a_launched_program_s_end() {
    let dir = std::env::temp_dir().join(format!("mlv-unseen-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let said = |go: &str, script: &str, children: bool| {
        let go = dir.join(go);
        let script = format!("until [ -e {} ]; do :; done; {script}", go.display());
        let child = launch::launch(&OsString::from("sh"), &["-c".into(), script.into()], None).expect("starting sh");
        let pid = child.id();
        // One tick at the start, and the next at the end.
        let cfg = PollConfig {
            interval: Duration::from_secs(60),
            smaps_interval: None,
            launched: Some("sh".into()),
            unseen_children: children,
            ..Default::default()
        };
        let (tx, rx) = mpsc::sync_channel(1 << 16);
        let poller = Poller::spawn(pid, cfg, Some(child), tx);
        let mut seen = Vec::new();
        let named = |b: &Body| matches!(b, Body::ThreadStart { tid, name } if *tid == pid && &**name == "sh");
        assert!(told(&rx, &mut seen, Duration::from_secs(20), named), "no tick saw the shell: {seen:?}");
        std::fs::write(&go, b"").unwrap();
        assert!(told(&rx, &mut seen, Duration::from_secs(20), |b| matches!(b, Body::Exit(_))), "{seen:?}");
        drop(poller);
        seen.into_iter()
            .filter_map(|b| if let Body::Warning { text, .. } = b { Some(text.to_string()) } else { None })
            .collect::<Vec<String>>()
    };
    let exec = format!(
        "when the program ended, its name was sleep, not sh, so {UNSEEN_EXEC}, which ended before memlive could look \
         at it: what memlive shows is what sh did"
    );
    let both = "sleep 0; exec sleep 0";
    assert_eq!(said("both", both, true), [exec.as_str(), UNSEEN_CHILDREN]);
    assert_eq!(said("followed", both, false), [exec]);
    assert_eq!(said("neither", "exit 0", true), Vec::<String>::new());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn rejects_missing_and_kernel_processes() {
    assert!(target::inspect(u32::MAX - 1).is_err());
    // pid 2 is kthreadd on Linux: no user address space.
    if let Err(e) = target::inspect(2) {
        let msg = format!("{e:#}");
        assert!(msg.contains("kernel thread") || msg.contains("permission"), "{msg}");
    }
}

/// The kernel writes paths and thread names as bytes, which need not be
/// UTF-8: a file named in Latin-1, a thread that renamed itself.
#[test]
fn names_that_are_not_utf8_do_not_stop_reading() {
    use std::io::BufRead;
    let dir = std::env::temp_dir().join(format!("mlv-latin1-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let script = r#"
import ctypes, mmap, os, sys, time
d = sys.argv[1].encode()
p = d + b"/caf\xe9"
with open(p, "wb") as f:
    f.write(b"x" * 4096)
f = open(p, "rb")
m = mmap.mmap(f.fileno(), 4096, prot=mmap.PROT_READ)
ctypes.CDLL(None).prctl(15, b"n\xff", 0, 0, 0)
print("ready", flush=True)
time.sleep(30)
"#;
    let mut child = std::process::Command::new("python3")
        .args(["-c", script, dir.to_str().unwrap()])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("python3");
    let mut line = String::new();
    std::io::BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "ready");
    let pid = child.id();
    let info = target::inspect(pid);
    let maps = target::read_maps(pid);
    let threads = target::read_threads(pid);
    let alive = target::is_alive(pid);
    child.kill().ok();
    child.wait().ok();
    std::fs::remove_dir_all(&dir).ok();
    assert!(info.is_ok(), "{:?}", info.err());
    assert!(alive);
    let Ok(MapsRead::Live(vmas)) = maps else { panic!("maps not read") };
    assert!(vmas.iter().any(|v| v.name.as_deref().is_some_and(|n| n.ends_with("/caf\u{fffd}"))));
    assert_eq!(&*threads.unwrap()[&pid], "n\u{fffd}");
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
/// that ended. It waits for signals; killed and reaped when dropped, and
/// killed when the thread that made it ends.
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

    /// Who traces it: 0 for nobody.
    fn tracer(&self) -> String {
        let status = std::fs::read_to_string(format!("/proc/{}/status", self.0)).unwrap();
        status.lines().find_map(|l| l.strip_prefix("TracerPid:")).unwrap().trim().to_string()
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

/// A pin that guards its pid (`Pin::guard`) keeps memlive from stopping
/// the process given the pid once the pinned one has ended: the stop of
/// every thread, as heap walks, pointer scans and copies of memory make
/// it, and the injection's stop of one fail, and leave it untraced. As
/// root only, which may give a process the pid it chooses.
#[test]
fn nothing_stops_the_process_given_a_guarded_pid() {
    if !mlv_testkit::is_root() {
        return mlv_testkit::skip(
            mlv_testkit::Need::Root,
            "giving a process the pid it chooses needs root (run the test binary with sudo)",
        );
    }
    let mut first = std::process::Command::new("sleep").arg("600").spawn().expect("starting sleep");
    let pid = first.id();
    let pin = std::sync::Arc::new(target::Pin::new(pid).unwrap());
    pin.guard();
    first.kill().unwrap();
    first.wait().unwrap();
    let next = Successor::start(pid);
    let ended = |e: &anyhow::Error| e.to_string().contains("has ended");
    let all = mlv_proc::stop::Stopped::all(pid, Duration::from_secs(2));
    assert!(all.as_ref().err().is_some_and(ended), "every thread: {:?}", all.map(|s| s.threads().len()));
    {
        let one = mlv_proc::inject::on_tracer_thread(|| {
            mlv_proc::inject::Thread::stop(pid, pid, Duration::from_secs(2)).map(|t| t.tid())
        })
        .expect("the thread that stops one");
        assert!(one.as_ref().err().is_some_and(ended), "one thread: {one:?}");
    }
    assert_eq!(next.tracer(), "0");
    // The pin refused, not the process: once the pin is gone, the stop is
    // made.
    drop(pin);
    let all = mlv_proc::stop::Stopped::all(pid, Duration::from_secs(2));
    assert!(all.is_ok(), "{:?}", all.err());
    assert_ne!(next.tracer(), "0");
    drop(all);
}

/// Everything the poller says of the program `sh -c SCRIPT`, until it has ended.
fn polled_to_the_end(script: &str, cfg: PollConfig) -> Vec<Event> {
    let sh = launch::launch(&OsString::from("sh"), &["-c".into(), script.into()], None).expect("starting sh");
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let poller = Poller::spawn(sh.id(), cfg, Some(sh), tx);
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut events = Vec::new();
    while !events.iter().any(|e: &Event| matches!(e.body, Body::Exit(_))) {
        let Ok(Message::Events(more)) = rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) else {
            panic!("the end was not told: {events:?}");
        };
        events.extend(more);
    }
    drop(poller);
    events
}

/// What the poller warned of, except that it looks at the program less often, which
/// is up to the machine.
fn warnings(events: &[Event]) -> Vec<&str> {
    let texts = events.iter().filter_map(|e| match &e.body {
        Body::Warning { text, .. } => Some(&**text),
        _ => None,
    });
    texts.filter(|text| !text.starts_with("reading /proc takes about ")).collect()
}

/// An agent that has started in `starts` programs from the moment `since` on, and
/// may have seen the program come to its exit.
#[derive(Debug)]
struct Agent {
    starts: u32,
    since: Instant,
    came_to_exit: Option<bool>,
}

impl Agent {
    fn started(starts: u32, after: Duration, came_to_exit: Option<bool>) -> Arc<dyn AgentPresence> {
        Arc::new(Agent { starts, since: Instant::now() + after, came_to_exit })
    }
}

impl AgentPresence for Agent {
    fn starts(&self) -> u32 {
        if Instant::now() < self.since { 0 } else { self.starts }
    }

    fn came_to_exit(&self, _: u32) -> Option<bool> {
        self.came_to_exit
    }
}

/// A program that another executed just before the end is seen by its name alone.
/// The poller says so, and only as surely as it knows.
#[test]
fn a_program_that_no_tick_saw_is_told_at_the_end() {
    // The agent by its starts, the milliseconds until then, and whether it came to the exit.
    let said = |script: &str, agent: Option<(u32, u64, Option<bool>)>| {
        // The first tick sees the shell, and the pidfd tells the end. On a machine that
        // starts the shell slowly, a tick can see the next program: then another try.
        let mut tries = (0..20).map(|_| {
            let agent = agent.map(|(starts, after, came)| Agent::started(starts, Duration::from_millis(after), came));
            polled_to_the_end(script, PollConfig { interval: Duration::from_millis(200), agent, ..Default::default() })
        });
        let events = tries.find(|events| !events.iter().any(|e| matches!(e.body, Body::Exec { .. })));
        let events = events.expect("a try in which no tick saw the program");
        let scan = events.iter().find_map(|e| match &e.body {
            Body::ExitScan(scan) => Some(scan.describe()),
            _ => None,
        });
        (warnings(&events).join("; "), scan.is_some_and(|why| why.contains("was probably true, which the agent")))
    };
    // The exec lies in the middle between two ticks.
    let exec = "sleep 0.5; exec true";
    let before = format!("when the program ended, its name was true, not sh, so {UNSEEN_EXEC}, which ");
    let agent = |came_to_exit| Some((1, 0, came_to_exit));
    // Nor does an agent that never started tell anything of the program.
    for agent in [None, Some((0, 0, None))] {
        let (without, scan) = said(exec, agent);
        assert!(without.starts_with(&format!("{before}ended before memlive could look at it")), "{without}");
        assert!(!scan);
    }
    // The agent can start in the shell after the last tick that saw it.
    for agent in [agent(Some(false)), Some((1, 450, Some(false)))] {
        let (absent, scan) = said(exec, agent);
        assert!(absent.starts_with(&format!("{before}the agent did not start in")), "{absent}");
        assert!(scan, "why there is no leak scan is not told");
    }
    let (unknown, scan) = said(exec, agent(None));
    assert!(unknown.starts_with(&before), "{unknown}");
    assert!(!scan);
    // The agent was in the last program, which only had another name.
    assert_eq!(said(exec, agent(Some(true))), (String::new(), false));
    assert_eq!(said("sleep 0.5; exit 3", agent(Some(false))), (String::new(), false), "no other name");
}

/// A program that the poller sees executed, and in which the agent does not start
/// within a second or until it ends, is told once.
#[test]
fn a_program_without_the_agent_is_told() {
    // The agent can also start in the shell after the first tick, and the second
    // see the next program.
    for (time, interval, after) in [("0.4", 20, 0), ("1.5", 20, 0), ("0.4", 300, 100)] {
        let agent = Some(Agent::started(1, Duration::from_millis(after), Some(false)));
        let cfg = PollConfig { interval: Duration::from_millis(interval), agent, ..Default::default() };
        let events = polled_to_the_end(&format!("sleep 0.2; exec sleep {time}"), cfg);
        let missing = "the program executed sleep. The agent did not start in it, so its allocations are not traced";
        assert_eq!(warnings(&events), [missing], "a program of {time} s, looked at every {interval} ms");
    }
}

/// A launched program can execute another one before the poller first looks at it.
/// What the poller finds then is not the program that memlive started.
#[test]
fn a_program_executed_before_the_first_look_is_told() {
    let events = |launched: &str, starts| {
        let cfg = PollConfig {
            interval: Duration::from_millis(20),
            launched: Some(launched.into()),
            agent: Some(Agent::started(starts, Duration::ZERO, Some(false))),
            ..Default::default()
        };
        polled_to_the_end("sleep 0.4", cfg)
    };
    // As if a program `first` had executed the shell.
    let found = events("first", 1);
    let execs: Vec<&str> = found
        .iter()
        .filter_map(|e| match &e.body {
            Body::Exec { name } => Some(&**name),
            _ => None,
        })
        .collect();
    let missing = "the program executed sh. The agent did not start in it, so its allocations are not traced";
    assert_eq!((execs, warnings(&found)), (vec!["sh"], vec![missing]));
    // The shell is the program that memlive started, or one that the agent never
    // started in, whose name says nothing then.
    for (launched, starts) in [("sh", 1), ("first", 0)] {
        let found = events(launched, starts);
        assert!(!found.iter().any(|e| matches!(e.body, Body::Exec { .. })), "{launched}, {starts}: {found:?}");
    }
}

/// A program that memlive may no longer look at, as after it executed one that is
/// set to run as another user, is told with its new name.
#[test]
fn a_program_that_hides_is_told() {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        return mlv_testkit::skip(mlv_testkit::Need::User, "root may look at every program");
    }
    // PR_SET_NAME, PR_SET_DUMPABLE
    let hide =
        "import ctypes, time; time.sleep(0.5); p = ctypes.CDLL(None).prctl; p(15, b'hidden'); p(4, 0); time.sleep(0.5)";
    let cfg = PollConfig { interval: Duration::from_millis(20), ..Default::default() };
    let events = polled_to_the_end(&format!("exec python3 -c \"{hide}\""), cfg);
    let warnings = warnings(&events);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(
        warnings[0].starts_with("the program is now called hidden, and memlive may no longer look"),
        "{warnings:?}"
    );
}

/// A snapshot never mixes the mappings of a program with those of the one that it
/// executes meanwhile, however often it does.
#[test]
fn a_snapshot_is_of_one_program() {
    let dir = std::env::temp_dir().join(format!("mlv-exec-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (a, b) = (dir.join("a"), dir.join("b"));
    // Two shells that execute each other.
    std::fs::write(&a, format!("exec bash {}\n", b.display())).unwrap();
    std::fs::write(&b, format!("exec dash {}\n", a.display())).unwrap();
    let child = launch::launch(&OsString::from("dash"), &[a.into_os_string()], None).expect("starting dash");
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let cfg = PollConfig { interval: Duration::from_millis(1), smaps_interval: None, ..Default::default() };
    let poller = Poller::spawn(child.id(), cfg, Some(child), tx);
    let started = Instant::now();
    let (mut program, mut execs, mut snapshots) = (None, 0, 0);
    // A slow machine takes longer to execute so many programs.
    while started.elapsed() < Duration::from_secs(if execs > 100 && snapshots > 100 { 3 } else { 60 }) {
        let Ok(Message::Events(events)) = rx.recv_timeout(Duration::from_secs(10)) else { break };
        for e in events {
            match e.body {
                Body::Exec { name } => (program, execs) = (Some(name), execs + 1),
                Body::VmaSync(snapshot) => {
                    let shells = ["dash", "bash"].into_iter().filter(|shell| {
                        let file = format!("/{shell}");
                        snapshot.vmas.iter().any(|v| v.name.as_deref().is_some_and(|name| name.ends_with(&file)))
                    });
                    let shells: Vec<&str> = shells.collect();
                    // Early in its start, a program can have no mapping of its own.
                    if let (Some(program), [first, ..]) = (&program, &shells[..]) {
                        assert_eq!(shells.len(), 1, "a snapshot of two programs");
                        assert_eq!(*first, &**program, "after {execs} programs, a snapshot of another one");
                        snapshots += 1;
                    }
                }
                _ => {}
            }
        }
    }
    drop(poller);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(execs > 100 && snapshots > 100, "{execs} programs, {snapshots} snapshots");
}
