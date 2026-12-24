//! The leak scan at a program's exit and the report after the run, on a
//! program that counts what it leaks and what it keeps: what memlive finds is
//! what the program counted, site by site, in what `record` prints and in a
//! replay of the recording; a program that ends in a way memlive does not
//! hold it at has the reason said instead. The program is never held longer
//! than its memory takes to copy, nor when memlive is gone, nor when memlive
//! does not follow it.
//!
//! The programs are memlive's children or the test's, which may stop them
//! without root; attaching to one needs root. Needs gcc and the preload agent.

mod common;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::memlive;
use mlv_core::leaks::{Leaks, Lost, Outcome};
use mlv_core::units::format_size;
use mlv_core::{Body, Message, Model, Source};
use mlv_proc::clock::monotonic_ns;
use mlv_proc::exit_copy::{self, AtExit, ExitingThread};
use mlv_testkit::{Need, built, skip};
use mlv_trace::Streams;
use mlv_trace::agent::{Agent, AgentConfig};

/// Bytes and blocks by site.
type Sites = BTreeMap<String, (u64, u64)>;

/// A directory of the test's own, removed when dropped.
struct Dir(PathBuf);

impl Dir {
    fn new(what: &str) -> Dir {
        // Two tests at once may run the program the same way.
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("memlive-leaks-{what}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        // As root, memlive writes its files as the user who ran sudo.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o1777)).unwrap();
        Dir(dir)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Ends memlive however the test ends.
struct Reap(Child);

impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The testbed's program, where memlive can put its agent into it.
fn program() -> Option<&'static str> {
    if !mlv_trace::agent::built_in() {
        skip(Need::Agent, "memlive was built without the preload agent");
        return None;
    }
    built!("MLV_LEAKS")
}

/// `memlive record` of the program with the arguments `how`.
fn record(dir: &Dir, program: &str, options: &[&str], how: &[&str]) -> Command {
    let mut cmd = Command::new(memlive());
    cmd.arg("record").arg("-o").arg(dir.file("r.mlvr")).arg("--program-output").arg(dir.file("said"));
    cmd.args(options).arg("--").arg(program).args(how);
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    cmd
}

/// What a run printed, what the program said, and the model a replay of the
/// recording ends with.
struct Run {
    printed: String,
    said: String,
    model: Model,
    end: Option<(u64, u64)>,
}

impl Run {
    fn of(what: &str, program: &str, options: &[&str], how: &[&str]) -> Run {
        let mut tries = 5;
        loop {
            let dir = Dir::new(what);
            let out = record(&dir, program, options, how).output().expect("starting memlive");
            let run = Run::ended(&dir, out);
            // The exit is held for a tenth of a second at most, which a
            // machine that gives memlive no processor may take up.
            let late = ["longer", "did not get to it", "did not stop in time"];
            let late = run.why().is_some_and(|why| late.iter().any(|late| why.contains(late)));
            tries -= 1;
            if !late || tries == 0 {
                return run;
            }
            eprintln!("again: {:?}", run.why());
        }
    }

    fn ended(dir: &Dir, out: std::process::Output) -> Run {
        let printed = String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned();
        // memlive ends as the program does. These say that memlive failed.
        assert!(!matches!(out.status.code(), Some(125..=127)), "{printed}");
        let reader = mlv_format::Reader::open(&dir.file("r.mlvr")).expect("opening the recording");
        let mut player = mlv_format::Player::new(reader);
        player.seek_index(player.total_events()).expect("replaying to the end");
        let model = player.model().clone();
        let said = std::fs::read_to_string(dir.file("said")).unwrap_or_default();
        // When the program called exit, by its own account, and when it ended.
        let called = said.lines().find_map(|l| l.strip_prefix("exits at ")?.parse::<u64>().ok());
        let exited = model.event_log().iter().find(|e| matches!(e.body, Body::Exit(_))).map(|e| e.ts_ns);
        Run { printed, said, model, end: called.zip(exited) }
    }

    /// What the program says of its sites: `leaked`, or `kept`.
    fn counted(&self, what: &str) -> Sites {
        let mut sites = Sites::new();
        for line in self.said.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if let [kind, site, bytes, blocks] = f[..]
                && kind == what
            {
                sites.insert(site.into(), (bytes.parse().unwrap(), blocks.parse().unwrap()));
            }
        }
        sites
    }

    /// What the leak scan found, as the replay has it.
    fn found(&self) -> &Leaks {
        match self.model.exit_scan().map(|s| &s.outcome) {
            Some(Outcome::Found(leaks)) => leaks,
            other => panic!("{other:?}\n{}", self.printed),
        }
    }

    /// Why there is no leak scan, as the replay has it.
    fn why(&self) -> Option<&str> {
        match &self.model.exit_scan()?.outcome {
            Outcome::Nothing(why) => Some(why),
            _ => None,
        }
    }

    /// What leaked by the replay, by site.
    fn leaked(&self) -> Sites {
        let mut sites = Sites::new();
        for (stack, held) in &self.found().stacks {
            let site = self.model.heap().stack(*stack).and_then(|s| s.site()).unwrap_or("?");
            let t = sites.entry(site.to_string()).or_default();
            (t.0, t.1) = (t.0 + held.bytes, t.1 + held.blocks);
        }
        sites
    }

    /// What the program lost by the replay, by site, and what leaked with it.
    fn lost(&self) -> BTreeMap<String, [(u64, u64); 2]> {
        let mut sites: BTreeMap<String, [(u64, u64); 2]> = BTreeMap::new();
        for from in self.found().lost.iter().flat_map(|lost| &lost.stacks) {
            let site = self.model.heap().stack(from.stack).and_then(|s| s.site()).unwrap_or("?");
            let of = sites.entry(site.to_string()).or_default();
            for (t, held) in of.iter_mut().zip([from.blocks, from.with_them]) {
                *t = (t.0 + held.bytes, t.1 + held.blocks);
            }
        }
        sites
    }

    /// The rows of the report that list a site that leaked: its function and
    /// the leaked bytes as printed.
    fn printed_leaks(&self) -> BTreeMap<String, String> {
        let table = self.printed.lines().skip_while(|l| !l.trim_start().starts_with("leaked  ")).skip(1);
        table
            .take_while(|l| !l.contains("peak: "))
            .filter_map(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                let leaks = f.len() > 5 && f[0] != "-";
                leaks.then(|| (f[5].to_string(), format!("{} {}", f[0], f[1])))
            })
            .collect()
    }
}

fn held(sites: &Sites) -> (u64, u64) {
    sites.values().fold((0, 0), |t, s| (t.0 + s.0, t.1 + s.1))
}

/// However the program comes to its exit, what leaked by memlive is what the
/// program counted, site by site: as `record` prints it, and in a replay. The
/// blocks it keeps, in its data, on its stacks and in its other blocks, are
/// not among them.
#[test]
fn what_leaked_is_what_the_program_counted() {
    let Some(program) = program() else { return };
    for how in ["return", "exit", "handler", "last-thread"] {
        let run = Run::of(how, program, &[], &[how]);
        let leaked = run.counted("leaked");
        assert!(leaked.len() >= 6, "{}", run.said);
        assert_eq!(run.leaked(), leaked, "{how}: the replay's\n{}", run.printed);
        let printed: BTreeMap<String, String> =
            leaked.iter().map(|(site, (bytes, _))| (site.clone(), format_size(*bytes))).collect();
        assert_eq!(run.printed_leaks(), printed, "{how}\n{}", run.printed);
        let found = run.found();
        assert_eq!((found.leaked.bytes, found.leaked.blocks), held(&leaked), "{how}");
        // Of the list whose head is gone it lost the head, and of the ring one
        // block, which stands for all: the rest leaked with these two.
        let with_others = [("leak_list", (40, 1), (360, 9)), ("leak_ring", (48, 1), (96, 2))];
        let expected: BTreeMap<String, [(u64, u64); 2]> = leaked
            .iter()
            .map(|(site, all)| match with_others.iter().find(|w| w.0 == site) {
                Some(&(_, lost, with_it)) => (site.clone(), [lost, with_it]),
                None => (site.clone(), [*all, (0, 0)]),
            })
            .collect();
        assert_eq!(run.lost(), expected, "{how}\n{}", run.printed);
        let (bytes, blocks) = (found.leaked.bytes - 456, found.leaked.blocks - 11);
        let said = format!(
            "the program lost {blocks} of these blocks ({}); only they still lead to the 11 other blocks\n",
            format_size(bytes)
        );
        assert!(run.printed.contains(&said), "{how}\n{}", run.printed);
        let kept = held(&run.counted("kept"));
        assert!(found.live.bytes >= held(&leaked).0 + kept.0, "{how}: {found:?}");
        assert!(found.complete, "{how}: every block was traced");
    }
}

/// A program that frees what it allocates leaks nothing, and the report says
/// that rather than nothing.
#[test]
fn a_program_that_frees_everything_leaks_nothing() {
    let Some(program) = program() else { return };
    let run = Run::of("freed", program, &[], &["freed"]);
    assert_eq!(run.found(), &Leaks { complete: true, lost: Some(Lost::default()), ..Leaks::default() });
    assert!(run.printed.contains("nothing leaked: every block was freed"), "{}", run.printed);
}

/// A program that ends in a way memlive does not hold it at, or that it was
/// told not to, has its live blocks listed, with the reason why there is no
/// figure of leaks.
#[test]
fn without_a_leak_scan_the_report_says_why() {
    let Some(program) = program() else { return };
    let off: &[&str] = &["--no-leak-scan"];
    for (how, options, why) in [
        ("_exit", &[][..], "it ended with _exit or quick_exit, which skip the exit handlers"),
        ("quick_exit", &[], "it ended with _exit or quick_exit, which skip the exit handlers"),
        ("abort", &[], "SIGABRT ended it"),
        ("segv", &[], "SIGSEGV ended it"),
        ("exit", off, "you used --no-leak-scan"),
    ] {
        let run = Run::of(how.trim_start_matches('_'), program, options, &[how]);
        assert!(run.printed.contains(&format!("; no leak scan: {why}\n")), "{how}\n{}", run.printed);
        let (all, leaked) = (held(&run.counted("kept")), held(&run.counted("leaked")));
        let live = run.model.heap().total();
        assert!(live.live_bytes >= all.0 + leaked.0, "{how}: {live:?}");
        assert!(run.printed.contains(&format!("{} still live", run.model_live())), "{how}\n{}", run.printed);
        assert!(!run.printed.contains("leaked:"), "{how}\n{}", run.printed);
    }
}

impl Run {
    /// The live blocks of the replay's end, in the report's words.
    fn model_live(&self) -> String {
        let t = self.model.heap().total();
        format!("{} in {} blocks", format_size(t.live_bytes), t.live_count)
    }
}

/// A program memlive ends, its recording over, is looked through if it exits
/// when told to, as servers do.
#[test]
fn a_program_told_to_end_is_scanned_as_it_exits() {
    let Some(program) = program() else { return };
    let run = Run::of("term", program, &["--duration", "1"], &["term"]);
    assert_eq!(run.leaked(), run.counted("leaked"), "{}", run.printed);
}

/// As root, where uprobes trace the allocations nothing holds the program at
/// its exit, and that is the reason given; the agent loaded into a program
/// that already runs holds it as one memlive started it with. The blocks from
/// before are known from a walk of the heap, so they are counted by their
/// number: a walk does not know the sizes asked for.
#[test]
fn a_program_attached_to_is_scanned_where_the_agent_is_in_it() {
    let Some(program) = program() else { return };
    if !common::is_root() {
        return skip(Need::Root, "attaching to the allocator");
    }
    let mut said = Vec::new();
    for via in ["uprobes", "agent"] {
        let dir = Dir::new(&format!("attached-{via}"));
        let go = dir.file("go");
        let output = std::fs::File::create(dir.file("said")).unwrap();
        let mut target = Reap(Command::new(program).arg("wait").arg(&go).stdout(output).spawn().unwrap());
        let pid = waiting(&dir).to_string();
        let mut memlive = Command::new(memlive())
            .args(["record", "--alloc-via", via, "-p", &pid, "-o"])
            .arg(dir.file("r.mlvr"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // It says what it records once it has attached.
        let mut errors = BufReader::new(memlive.stderr.take().unwrap());
        let mut printed = String::new();
        while !printed.contains("recording pid") {
            assert!(errors.read_line(&mut printed).unwrap() > 0, "{printed}");
        }
        // The walk of its heap, once the events of its start are applied.
        std::thread::sleep(Duration::from_secs(1));
        std::fs::write(&go, "").unwrap();
        assert!(target.0.wait().unwrap().success());
        errors.read_to_string(&mut printed).unwrap();
        let out = memlive.wait_with_output().unwrap();
        said.push(Run::ended(&dir, std::process::Output { stderr: printed.into_bytes(), ..out }));
    }
    let [uprobes, agent] = &said[..] else { unreachable!() };
    let why = "memlive traced the allocations with uprobes, and only the agent can stop a program at its exit";
    assert_eq!(uprobes.why(), Some(why), "{}", uprobes.printed);
    // The thread that keeps a block runs on the stack of the one that leaked
    // five and ended: in its frames lie words the other left there, which no
    // scan can tell from its own.
    let (_, blocks) = held(&agent.counted("leaked"));
    let found = agent.found().leaked.blocks;
    assert!((blocks - 5..=blocks).contains(&found), "{found} of {blocks}: {}", agent.printed);
}

/// What a program held as it executed another is told with the other's end.
#[test]
fn a_program_replaced_by_another_is_told_too() {
    let Some(program) = program() else { return };
    let run = Run::of("exec", program, &[], &["exec"]);
    assert_eq!(run.found().leaked.blocks, 0);
    assert!(run.printed.contains("nothing leaked: every block was freed"), "{}", run.printed);
    let counted = held(&run.counted("leaked")).0 + held(&run.counted("kept")).0;
    let replaced: Vec<u64> = run.model.heap().replaced().map(|r| r.total.live_bytes).collect();
    assert!(replaced.len() == 1 && replaced[0] >= counted, "{replaced:?} of {counted}");
    let line =
        run.printed.lines().find(|l| l.trim_start().starts_with("before that: ")).expect("the first program's line");
    assert!(line.contains(&format_size(replaced[0])) && line.contains("when it executed"), "{line}");
}

/// A program that ends before memlive reads /proc a second time is read at its
/// exit: all of its blocks are in memory that is mapped, and its peak counts
/// what it wrote.
#[test]
fn a_program_of_a_few_milliseconds_is_read_at_its_exit() {
    let Some(program) = program() else { return };
    let run = Run::of("short", program, &["--hz", "1"], &["big", "24", "12000"]);
    let heap = run.model.heap();
    assert!(heap.total().live_bytes >= 23 << 20, "{}", run.printed);
    let unmapped = heap.allocations().filter(|(at, _)| run.model.vma_at(*at).is_none()).count();
    assert_eq!(unmapped, 0, "blocks outside of every mapping");
    let peak = run.model.counters().rss_peak;
    assert!(peak >= 24 << 20, "a peak of {}", format_size(peak));
}

/// The program waits for the copy of its memory, and for nothing else of
/// memlive's: not for the events on their way, nor for the scan.
#[test]
fn the_exit_takes_as_long_as_the_copy() {
    let Some(program) = program() else { return };
    let run = Run::of("big", program, &[], &["big", "24", "12000"]);
    let (called, ended) = run.end.expect("when it called exit and when it ended");
    let scan = run.model.exit_scan().expect("a leak scan");
    let took = ended - called;
    eprintln!("{} copied in {} us, the exit took {} us", scan.copied_bytes, scan.stopped_ns / 1000, took / 1000);
    assert!(scan.copied_bytes >= 24 << 20 && run.found().leaked.blocks == 0);
    // What a busy machine adds: the test's own, to the program and memlive.
    assert!(took < scan.stopped_ns + 50_000_000, "the exit took {took} ns, the copy {} ns", scan.stopped_ns);
}

/// A heap that cannot be copied in the time is given up before that time is
/// over, and the reason gives its size. The mappings and counters are told
/// all the same.
#[test]
fn a_heap_too_large_to_copy_is_given_up() {
    let Some(program) = program() else { return };
    let dir = Dir::new("large");
    let go = dir.file("go");
    let mut child = Reap(Command::new(program).arg("wait").arg(&go).stdout(Stdio::null()).spawn().unwrap());
    let pid = child.0.id();
    let budget = Duration::from_millis(100);
    let read = |budget: Duration, waits: &dyn Fn() -> bool| {
        exit_copy::read(pid, None, &ExitingThread::default(), budget, monotonic_ns, waits)
    };
    let has_state = |read: &AtExit| {
        let state = read.state.as_ref().expect("its mappings and counters are read first");
        assert!(state.counters.is_some_and(|c| c.rss > 0) && state.vmas.len() > 10, "{state:?}");
    };
    std::thread::sleep(Duration::from_millis(200));
    let small = read(budget, &|| true);
    has_state(&small);
    let whole = small.copy.expect("a small heap fits").image.len();
    assert!(whole >= 1 << 12, "{whole}");
    // Letting the threads go again is in the budget, and is counted to take this long:
    // no time is left to stop them.
    let t = Instant::now();
    let why = read(Duration::from_millis(5), &|| true).copy.expect_err("there is no time for a copy");
    assert!(why.contains("ms"), "{why}");
    assert!(t.elapsed() < budget, "{:?}", t.elapsed());
    // Its threads stand still in time, but then the time is over.
    let late = read(budget, &|| {
        std::thread::sleep(budget);
        true
    });
    has_state(&late);
    late.copy.expect_err("there is no time left for a copy");
    std::fs::write(&go, "").unwrap();
    assert!(child.0.wait().unwrap().success(), "the program goes on");
}

/// The pid of the program that waits for a file (see `cpp/leaks.c`), once it
/// has allocated all it does.
fn waiting(dir: &Dir) -> u32 {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let said = std::fs::read_to_string(dir.file("said")).unwrap_or_default();
        if let Some(pid) = said.lines().find_map(|l| l.strip_prefix("pid ")?.parse().ok()) {
            return pid;
        }
        assert!(Instant::now() < deadline, "the program never came to wait: {said}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The process ended, as its pidfd tells, within `time`.
fn ends_within(pid: u32, time: Duration) -> bool {
    // SAFETY: pidfd_open takes a pid and flags.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as libc::c_int;
    if fd < 0 {
        return true;
    }
    let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    // SAFETY: one valid pollfd; the descriptor is this function's to close.
    unsafe {
        let n = libc::poll(&mut p, 1, time.as_millis() as libc::c_int);
        libc::close(fd);
        n == 1
    }
}

/// memlive killed while the program waits for it at its exit: the program
/// ends at once, long before its wait would be over.
#[test]
fn a_memlive_killed_during_the_hold_is_not_waited_for() {
    let Some(program) = program() else { return };
    let dir = Dir::new("killed");
    let go = dir.file("go");
    let mut memlive = Reap(record(&dir, program, &[], &["wait", go.to_str().unwrap()]).spawn().unwrap());
    let pid = waiting(&dir);
    let deadline = Instant::now() + Duration::from_secs(20);
    // memlive does nothing from now on, as when it is slow to come to the
    // program; what it did before holds its heartbeat for a second.
    let signal = |sig| assert_eq!(unsafe { libc::kill(memlive.0.id() as libc::pid_t, sig) }, 0);
    signal(libc::SIGSTOP);
    std::fs::write(&go, "").unwrap();
    // The program sleeps in short turns until it finds the file, then says so,
    // and at its exit waits on a futex.
    let waits = || {
        let call = std::fs::read_to_string(format!("/proc/{pid}/syscall")).unwrap_or_default();
        call.split(' ').next() == Some(&libc::SYS_futex.to_string())
    };
    while !waits() {
        assert!(Instant::now() < deadline, "the program did not wait at its exit");
        std::thread::sleep(Duration::from_micros(200));
    }
    signal(libc::SIGKILL);
    let t = Instant::now();
    assert!(ends_within(pid, Duration::from_secs(5)), "the program still waits");
    let took = t.elapsed();
    let _ = memlive.0.wait();
    eprintln!("the program ended {took:?} after memlive was killed");
    // Its wait alone would have gone on for a quarter of a second.
    assert!(took < Duration::from_millis(150), "{took:?}");
}

/// A program whose threads memlive cannot stop, since a debugger has them,
/// ends as it would, and has the reason why there is no leak scan.
#[test]
fn a_program_under_a_debugger_is_not_scanned() {
    let Some(program) = program() else { return };
    let dir = Dir::new("traced");
    let go = dir.file("go");
    let memlive = record(&dir, program, &[], &["wait", go.to_str().unwrap()]).spawn().unwrap();
    let pid = waiting(&dir) as libc::pid_t;
    let null = std::ptr::null_mut::<libc::c_void>();
    // SAFETY: plain ptrace and wait calls on a descendant of the test.
    unsafe {
        assert_eq!(libc::ptrace(libc::PTRACE_SEIZE, pid, null, null), 0, "{}", std::io::Error::last_os_error());
        std::fs::write(&go, "").unwrap();
        // It ends for its tracer first, then for memlive.
        let mut status = 0;
        assert_eq!(libc::waitpid(pid, &mut status, libc::__WALL), pid);
        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0, "{status:#x}");
    }
    let run = Run::ended(&dir, memlive.wait_with_output().unwrap());
    let why = run.why().expect("no leak scan");
    assert!(why.starts_with("memlive could not stop its threads: "), "{why}");
}

/// What the streams of the children a program forked brought, by child: the
/// first children, as many as memlive follows at once.
#[derive(Default)]
struct Children(Mutex<Vec<(u32, Receiver<Message>)>>);

const FOLLOWED: usize = 15;

impl Streams for Children {
    fn open(&self, _parent: u32, child: u32, _copy: bool, _source: Source) -> Option<SyncSender<Message>> {
        let mut streams = self.0.lock().unwrap();
        if streams.len() == FOLLOWED {
            return None;
        }
        let (tx, rx) = mpsc::sync_channel(1 << 10);
        streams.push((child, rx));
        Some(tx)
    }
}

/// The program forking `n` children that leak a block and exit, one after the
/// other, under the agent, which follows them into `children` if given.
/// Returns how long they took, by the program's clock.
fn fork_children(program: &str, n: usize, exit_scan: bool, children: Option<Arc<Children>>) -> Duration {
    let dir = Dir::new(&format!("children-{n}-{exit_scan}"));
    let said = std::fs::File::create(dir.file("said")).unwrap();
    let agent = Agent::create(&AgentConfig { exit_scan, ..AgentConfig::default() }).expect("creating the agent");
    let args = ["children".into(), n.to_string().into()];
    let mut cmd = mlv_proc::launch::command(&program.into(), &args, Some(said)).expect("the program");
    cmd.envs(agent.env());
    let held = mlv_proc::launch::spawn_held(cmd, agent.fds()).expect("starting it");
    agent.set_target(held.pid());
    let (tx, rx) = mpsc::sync_channel(1 << 10);
    if children.is_some() {
        agent.follow_forks();
    }
    let streams = children.map(|c| c as Arc<dyn Streams>);
    let reader = agent.start(held.pid(), tx, monotonic_ns, streams).expect("reading the agent");
    // The events of the parent, which nobody looks at.
    let drain = std::thread::spawn(move || rx.iter().count());
    let mut child = held.release().expect("letting it go");
    // A wait for the program would also return as the thread that copies it
    // stops it, which is one of this process.
    assert!(ends_within(child.id(), Duration::from_secs(60)), "the program still runs");
    let status = child.wait().unwrap();
    assert!(status.success(), "{status}");
    drop(reader);
    drain.join().unwrap();
    let said = std::fs::read_to_string(dir.file("said")).unwrap();
    let us = said.split_whitespace().last().and_then(|us| us.parse().ok()).expect("how long it took");
    Duration::from_micros(us)
}

/// A child memlive does not follow finds no one to wait for at its exit, and
/// ends as it would without the scan. One that asked in vain would wait for a
/// quarter of a second, one that was served for a millisecond or so. The other
/// tests, which run beside this one, can slow either run of a round down, but
/// not every time: the quickest of each count.
#[test]
fn a_child_that_is_not_followed_does_not_wait() {
    let Some(program) = program() else { return };
    let (mut without, mut with) = (Duration::MAX, Duration::MAX);
    let as_quick = |without: Duration, with: Duration| with < without * 3 / 2 + Duration::from_millis(50);
    for _ in 0..8 {
        without = without.min(fork_children(program, 200, false, None));
        with = with.min(fork_children(program, 200, true, None));
        // No test takes so much of the machine that this comes from it.
        let waits = with > Duration::from_secs(5);
        if waits || as_quick(without, with) {
            break;
        }
    }
    eprintln!("200 children took {without:?}, {with:?} with the scan on");
    assert!(as_quick(without, with), "{with:?} for {without:?}");
}

/// A program that starts a thousand short children is held up by those memlive
/// follows alone, each of which is copied, or told why not.
#[test]
fn many_short_children_are_hardly_held_up() {
    let Some(program) = program() else { return };
    let [quiet, followed] = [(); 2].map(|()| Arc::new(Children::default()));
    let without = fork_children(program, 1000, false, Some(quiet));
    let with = fork_children(program, 1000, true, Some(followed.clone()));
    let mut copied = Vec::new();
    for (child, rx) in followed.0.lock().unwrap().iter() {
        let events = rx.try_iter().flat_map(|m| match m {
            Message::Events(events) => events,
            _ => Vec::new(),
        });
        let scans = events.filter_map(|e| match e.body {
            Body::ExitScan(scan) => Some(scan),
            _ => None,
        });
        let scan = scans.last().unwrap_or_else(|| panic!("child {child} is not told of"));
        match &scan.outcome {
            Outcome::Copied => copied.push(scan.stopped_ns),
            other => eprintln!("child {child}: {other:?}"),
        }
    }
    let stopped = Duration::from_nanos(copied.iter().sum());
    eprintln!("1000 children took {without:?}, {with:?} with the scan on; {} copied in {stopped:?}", copied.len());
    assert!(!copied.is_empty());
    assert!(with < without * 3 / 2 + Duration::from_millis(500), "{with:?} for {without:?}");
}
