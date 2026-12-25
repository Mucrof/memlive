//! A program that turns against memlive, and memlive that holds.
//!
//! The preload agent's shared memory is the program's to write, and to
//! truncate if it can. `untrusted rings` writes bad sizes and garbage into the
//! header of the agent's rings, bytes that are no record into its thread's ring
//! and into the fallback ring, a head far past its tail into a free ring; asks
//! again and again to have its memory copied as at its exit; and then tries to
//! shrink and grow the memory file. memlive, launching the program (`run`) or
//! loading the agent into it (`attach`), goes on reading the agent, counts what
//! it could not read as lost, and makes one copy. `untrusted forge` writes
//! records that name processes as its children which are not, or not as the
//! records say: memlive follows only the children the kernel confirms, and
//! counts the records of the others as lost, also when a later process has the
//! pid of the program, or a child is setuid. `untrusted images` and `forks`
//! write records that would have the reader read one ring inside another
//! without end, and a new child in every record: memlive reads on, and its
//! memory stays small.
//!
//! The files the program maps are the program's to replace: a C library
//! replaced on disk, or replaced by links to `/dev/zero`, to a FIFO and to a
//! file of memlive's own, is read as the file the program maps or refused,
//! quickly and without growing memlive, and the agent is loaded through the C
//! library of the program's own namespace when it has loaded another; a program
//! whose path is not UTF-8 has its stacks and their names.
//!
//! Needs gcc (the programs are built by this crate's build script, or
//! here) and a memlive built with the agent; the tests of `attach` and of
//! eBPF need root too (the agent is loaded with ptrace and pidfd_getfd).
//! Without them the tests say they skip and pass.

mod common;

use std::collections::HashMap;
use std::ffi::OsStr;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use mlv_core::{Body, Loss, Message, Source};
use mlv_ebpf_common::agent::{HEADER_BYTES, RING_HEADER_BYTES};
use mlv_proc::mapped::{self, Mapping};
use mlv_testkit::{Need, built, skip};
use mlv_trace::agent::{Agent, AgentConfig, AgentReader};

/// The size of the blocks the program allocates once it has done its
/// damage, which the test looks for.
const MARKER: u64 = 12345;

/// The programs that look into the agent's memory have a copy of its layout, in
/// `rings.h`.
const _: () = assert!(HEADER_BYTES == 4032 && RING_HEADER_BYTES == 128, "the layout changed: so must the copies");

/// Held by the tests that measure the memory of this process, and by one that takes
/// much of it: the tests of this file run in one process, at the same time.
static MEMORY: Mutex<()> = Mutex::new(());

fn alone_with_the_memory() -> MutexGuard<'static, ()> {
    MEMORY.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The program, built by this crate's build script from `cpp/untrusted.c`.
/// Each test that runs it first asks `built!`, which skips the test when the
/// build could not make it.
#[allow(clippy::option_env_unwrap, reason = "each test that runs the program asks built! first")]
fn untrusted_program() -> &'static str {
    option_env!("MLV_UNTRUSTED").expect("the test skips without the program")
}

struct Reap(Child);

impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The lines of a program's output, from a thread of their own.
fn lines_of(child: &mut Child) -> Receiver<String> {
    let (tx, rx) = mpsc::channel::<String>();
    let stdout = child.stdout.take().expect("piped");
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    rx
}

/// What memlive made of the program's damage.
#[derive(Debug, Default)]
struct Seen {
    /// The program's lines, from the first after "waiting".
    said: Vec<String>,
    /// Records counted lost by the agent's reader, and the kinds they were
    /// counted as, each a message of the ledger.
    lost: u64,
    kinds: Vec<Loss>,
    warnings: Vec<String>,
    /// Allocations of the marker's size.
    markers: usize,
    /// Copies of the program's memory made, or given up, as at its exit.
    copies: usize,
}

/// Reads the program's lines and memlive's messages until the program is
/// done and the reader has seen its ten blocks of the marker's size, and
/// counted and said the losses: a record at least in the fallback ring, in
/// the free ring and in the thread's ring.
fn watch(lines: &Receiver<String>, rx: &Receiver<Message>) -> Seen {
    let mut seen = Seen::default();
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut done = false;
    let said = |seen: &Seen| seen.kinds.iter().any(|k| matches!(k, Loss::AgentDamaged | Loss::AgentBroken));
    while !(done && seen.markers >= 10 && seen.lost >= 3 && said(&seen)) {
        assert!(Instant::now() < deadline, "the program or the reader stopped short: {seen:?}");
        while let Ok(line) = lines.try_recv() {
            done |= line == "done";
            assert_ne!(line, "no rings", "the program found no ring of its own");
            seen.said.push(line);
        }
        match rx.recv_timeout(Duration::from_millis(20)) {
            Ok(Message::Events(events)) => {
                for e in events.into_iter().filter(|e| e.src == Source::Agent) {
                    match e.body {
                        Body::Lost { loss, count } => {
                            seen.lost += count;
                            seen.kinds.push(loss);
                        }
                        Body::Alloc { size: MARKER, .. } => seen.markers += 1,
                        Body::ExitScan(_) => seen.copies += 1,
                        Body::Warning { text, .. } => seen.warnings.push(text.to_string()),
                        _ => {}
                    }
                }
            }
            Ok(_) | Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => panic!("the reader stopped: {seen:?}"),
        }
    }
    seen
}

/// The checks common to `run` and `attach`, once the reader has seen what
/// [`watch`] waits for: the memory file kept its size, the reader read the
/// program's calls after the damage, each once, and the program was stopped
/// for a copy of its memory once, however often it asked. Then the reader stops
/// (detaching the agent, when it was loaded into the program), and the
/// program ends as it would have.
fn check(seen: &Seen, mut child: Reap, stdin: ChildStdin, reader: AgentReader) {
    eprintln!("{seen:?}");
    for size in ["0", "twice"] {
        let said = seen.said.iter().find(|l| l.starts_with(&format!("truncate {size}:")));
        let said = said.unwrap_or_else(|| panic!("no truncation to {size}: {seen:?}"));
        assert!(said.ends_with("Operation not permitted"), "the memory file was resized: {said}");
    }
    assert_eq!(seen.markers, 10, "the program's blocks after the damage: {seen:?}");
    assert_eq!(seen.copies, 1, "copies of the program's memory: {seen:?}");
    drop(reader);
    drop(stdin);
    let status = child.0.wait().expect("waiting for the program");
    assert!(status.success(), "the program ended with {status}");
}

/// `run`: the program launched with the agent preloaded.
#[test]
fn a_program_that_damages_the_agents_memory_leaves_run_going() {
    if built!("MLV_UNTRUSTED").is_none() {
        return;
    }
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let agent = Agent::create(&AgentConfig { exit_scan: true, ..AgentConfig::default() }).expect("creating the agent");
    let mut cmd = Command::new(untrusted_program());
    cmd.arg("rings").stdin(Stdio::piped()).stdout(Stdio::piped());
    for (k, v) in agent.env() {
        cmd.env(k, v);
    }
    let held = mlv_proc::launch::spawn_held(cmd, agent.fds()).expect("forking the program");
    let pid = held.pid();
    agent.set_target(pid);
    let (tx, rx) = mlv_core::pipeline();
    let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    let mut child = Reap(held.release().expect("starting the program"));
    let stdin = child.0.stdin.take().expect("piped");
    let lines = lines_of(&mut child.0);
    let seen = watch(&lines, &rx);
    check(&seen, child, stdin, reader);
}

/// `untrusted stop`: the program says in the agent's header that its agent
/// stopped by itself, sealed slots and losses no agent reaches with it. The
/// reader reports the sealed slots, which the report of each second had
/// pending, and the losses as large as they are: what that report had pending
/// is not dropped, and the count of losses does not wrap.
#[test]
fn a_program_that_says_its_agent_stopped_has_every_loss_reported() {
    if built!("MLV_UNTRUSTED").is_none() {
        return;
    }
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let agent = Agent::create(&AgentConfig::default()).expect("creating the agent");
    let mut cmd = Command::new(untrusted_program());
    cmd.arg("stop").stdin(Stdio::piped()).stdout(Stdio::piped());
    for (k, v) in agent.env() {
        cmd.env(k, v);
    }
    let held = mlv_proc::launch::spawn_held(cmd, agent.fds()).expect("forking the program");
    let pid = held.pid();
    agent.set_target(pid);
    let (tx, rx) = mlv_core::pipeline();
    let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    let mut child = Reap(held.release().expect("starting the program"));
    let stdin = child.0.stdin.take().expect("piped");
    let lines = lines_of(&mut child.0);
    // The reader's last word on the stop is its warning that the agent
    // stopped.
    let stopped = |w: &String| w.starts_with("the agent stopped recording by itself");
    let (mut losses, mut warnings) = (Vec::new(), Vec::<String>::new());
    let deadline = Instant::now() + Duration::from_secs(30);
    while !warnings.iter().any(stopped) {
        assert!(Instant::now() < deadline, "the reader did not report the stop: {losses:?} {warnings:#?}");
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(Message::Events(events)) => {
                for e in events.into_iter().filter(|e| e.src == Source::Agent) {
                    match e.body {
                        Body::Lost { loss, count } => losses.push((loss, count)),
                        Body::Warning { text, .. } => warnings.push(text.to_string()),
                        _ => {}
                    }
                }
            }
            Ok(_) | Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => panic!("the reader stopped: {losses:?} {warnings:#?}"),
        }
    }
    let mut said: Vec<String> = Vec::new();
    let until = Instant::now() + Duration::from_secs(5);
    while !said.iter().any(|l| l == "done") && Instant::now() < until {
        if let Ok(line) = lines.recv_timeout(Duration::from_millis(50)) {
            said.push(line);
        }
    }
    eprintln!("{said:?} {losses:?} {warnings:#?}");
    assert!(said.iter().any(|l| l == "done"), "the program did not write the header: {said:?}");
    assert!(losses.contains(&(Loss::AgentSealed, 7)), "the sealed slots: {losses:?}");
    assert!(
        warnings.iter().any(|w| w.starts_with("7 of the program's")),
        "no warning of the sealed slots: {warnings:#?}"
    );
    assert!(losses.contains(&(Loss::AgentStopped, u64::MAX)), "the losses the header gives: {losses:?}");
    drop(reader);
    drop(stdin);
    let status = child.0.wait().expect("waiting for the program");
    assert!(status.success(), "the program ended with {status}");
}

/// `attach`: the agent loaded into the program as it runs, as root.
#[test]
fn a_program_that_damages_the_agents_memory_leaves_attach_going() {
    if built!("MLV_UNTRUSTED").is_none() {
        return;
    }
    if !common::is_root() {
        return skip(Need::Root, "loading the agent into a running program needs root (run the test binary with sudo)");
    }
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let mut child = Reap(
        Command::new(untrusted_program())
            .arg("rings")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("starting the program"),
    );
    let stdin = child.0.stdin.take().expect("piped");
    let lines = lines_of(&mut child.0);
    assert_eq!(lines.recv_timeout(Duration::from_secs(30)).as_deref(), Ok("waiting"));
    let pid = child.0.id();
    let agent = Agent::inject(pid, &AgentConfig { exit_scan: true, ..AgentConfig::default() })
        .expect("loading the agent into the program");
    let (tx, rx) = mlv_core::pipeline();
    let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    let seen = watch(&lines, &rx);
    check(&seen, child, stdin, reader);
}

/// `untrusted` with `args`, launched with the agent preloaded (`run`), once
/// it said "waiting": the program, its input, its lines, the reader, and
/// what the reader sends. With `children`, its children are followed.
fn launched(
    args: &[&str],
    children: Option<&Arc<Children>>,
) -> (Reap, ChildStdin, Receiver<String>, AgentReader, Receiver<Message>) {
    let agent = Agent::create(&AgentConfig::default()).expect("creating the agent");
    let mut cmd = Command::new(untrusted_program());
    cmd.args(args).stdin(Stdio::piped()).stdout(Stdio::piped());
    for (k, v) in agent.env() {
        cmd.env(k, v);
    }
    let held = mlv_proc::launch::spawn_held(cmd, agent.fds()).expect("forking the program");
    let pid = held.pid();
    agent.set_target(pid);
    if children.is_some() {
        agent.follow_forks();
    }
    let streams = children.map(|c| c.clone() as Arc<dyn mlv_trace::Streams>);
    let (tx, rx) = mlv_core::pipeline();
    let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, streams).expect("starting the agent reader");
    let mut child = Reap(held.release().expect("starting the program"));
    let stdin = child.0.stdin.take().expect("piped");
    let lines = lines_of(&mut child.0);
    assert_eq!(lines.recv_timeout(Duration::from_secs(30)).as_deref(), Ok("waiting"));
    (child, stdin, lines, reader, rx)
}

/// What the agent's reader sent: the program's blocks of the marker's
/// size, the programs it said were started anew, the records lost, by
/// kind, and the warnings.
#[derive(Debug, Default)]
struct Tally {
    markers: u64,
    traced: u64,
    lost: HashMap<Loss, u64>,
    warnings: Vec<String>,
}

impl Tally {
    /// Takes in what the reader sent within 20 ms; false once it stopped.
    fn take(&mut self, rx: &Receiver<Message>) -> bool {
        match rx.recv_timeout(Duration::from_millis(20)) {
            Ok(Message::Events(events)) => {
                for e in events.into_iter().filter(|e| e.src == Source::Agent) {
                    match e.body {
                        Body::Alloc { size: MARKER, .. } => self.markers += 1,
                        Body::HeapTraced { .. } => self.traced += 1,
                        Body::Lost { loss, count } => *self.lost.entry(loss).or_default() += count,
                        Body::Warning { text, .. } => self.warnings.push(text.to_string()),
                        _ => {}
                    }
                }
                true
            }
            Ok(_) | Err(mpsc::RecvTimeoutError::Timeout) => true,
            Err(mpsc::RecvTimeoutError::Disconnected) => false,
        }
    }

    fn lost(&self, loss: Loss) -> u64 {
        self.lost.get(&loss).copied().unwrap_or(0)
    }
}

/// `untrusted images`: 64 records that say the program started a program
/// in each of 255 rings and in the fallback ring. Reading such a record reads
/// the process's other rings first, for what the program before wrote. If a ring
/// could be read inside its own reading, each record would lead into the next,
/// until memlive's stack overflowed and it aborted. Every record is read, each a
/// program started anew, and the program's blocks after them.
#[test]
fn records_that_the_program_started_anew_in_every_ring_leave_run_going() {
    started_anew(64, 256);
}

/// The same with one record in every ring that there is. Each record is older than
/// that of the ring before it, so that each ring leads into the next.
#[test]
fn records_that_lead_from_ring_to_ring_leave_run_going() {
    started_anew(1, 4096);
}

/// `untrusted images` with so many `records` in each of so many rings, at most.
fn started_anew(records: u64, most: u64) {
    if built!("MLV_UNTRUSTED").is_none() {
        return;
    }
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let _alone = alone_with_the_memory();
    let (records_of_each, most) = (records.to_string(), most.to_string());
    let (mut child, stdin, lines, reader, rx) = launched(&["images", &records_of_each, &most], None);
    let (mut rings, mut done, mut seen) = (0u64, false, Tally::default());
    let deadline = Instant::now() + Duration::from_secs(60);
    while !(done && seen.markers >= 10 && seen.traced >= rings * records) {
        assert!(Instant::now() < deadline, "the program or the reader stopped short: {rings} rings, {seen:?}");
        while let Ok(line) = lines.try_recv() {
            assert!(!line.starts_with("no "), "the program said {line}");
            done |= line == "done";
            if let Some(n) = line.strip_prefix("images ").and_then(|r| r.split(' ').next()) {
                rings = n.parse().expect("a number of rings");
            }
        }
        assert!(seen.take(&rx), "the reader stopped: {seen:?}");
    }
    eprintln!("{rings} rings of {records} records each: {seen:?}");
    assert!(rings > 2, "the program took no ring");
    assert_eq!((seen.markers, seen.lost(Loss::AgentDamaged)), (10, 0), "{seen:?}");
    drop(rx);
    drop(reader);
    drop(stdin);
    let status = child.0.wait().expect("waiting for the program");
    assert!(status.success(), "the program ended with {status}");
}

/// `untrusted times`: five records of times that lie before the program's start
/// or in the future. An event of the far future would be held back until the end
/// of the session, and stretch its recording over years. Each gets a time of the
/// session instead, and those of the other records stay as they are.
#[test]
fn records_of_impossible_times_get_a_time_of_the_session() {
    if built!("MLV_UNTRUSTED").is_none() {
        return;
    }
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    const FORGED: u64 = 54321;
    let start = mlv_proc::clock::monotonic_ns();
    let (mut child, stdin, lines, reader, rx) = launched(&["times"], None);
    let (mut done, mut markers, mut forged) = (false, 0, Vec::new());
    let deadline = Instant::now() + Duration::from_secs(60);
    while !(done && markers >= 10 && forged.len() >= 5) {
        assert!(Instant::now() < deadline, "the program or the reader stopped short: {markers} blocks, {forged:?}");
        while let Ok(line) = lines.try_recv() {
            assert!(!line.starts_with("no "), "the program said {line}");
            done |= line == "done";
        }
        let Ok(Message::Events(events)) = rx.recv_timeout(Duration::from_millis(20)) else { continue };
        let now = mlv_proc::clock::monotonic_ns();
        for e in events.iter().filter(|e| e.src == Source::Agent) {
            assert!((start..=now).contains(&e.ts_ns), "not between {start} and {now}: {e:?}");
            match e.body {
                Body::Alloc { size: MARKER, .. } => markers += 1,
                Body::Alloc { size: FORGED, .. } => forged.push(e.ts_ns - start),
                _ => {}
            }
        }
    }
    eprintln!("the forged records, in ns after the start: {forged:?}");
    assert_eq!((markers, forged.len()), (10, 5));
    drop(rx);
    drop(reader);
    drop(stdin);
    let status = child.0.wait().expect("waiting for the program");
    assert!(status.success(), "the program ended with {status}");
}

/// `untrusted forks`: a million records that each name a new pid as the
/// program's child. Each is refused, no process having that pid, and
/// counted; the reader kept every pid it refused, or set apart as a child
/// not followed, for ever, with why it refused it, and grew by 81 MiB for
/// these, and more for every record after, as long as the program went on. Now
/// it forgets those that are gone: over the second half of the records, once
/// the first half is refused, it does not grow.
#[test]
fn records_that_each_name_a_new_child_leave_the_reader_small() {
    if built!("MLV_UNTRUSTED").is_none() {
        return;
    }
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let _alone = alone_with_the_memory();
    let count = 1_000_000;
    let (mut child, mut stdin, lines, reader, rx) = launched(&["forks", &count.to_string()], None);
    let (mut half, mut done, mut seen) = (None, false, Tally::default());
    let deadline = Instant::now() + Duration::from_secs(120);
    while !(done && seen.markers >= 10 && seen.lost(Loss::AgentRefused) >= count) {
        assert!(Instant::now() < deadline, "the program or the reader stopped short: {seen:?}");
        while let Ok(line) = lines.try_recv() {
            assert!(!line.starts_with("no "), "the program said {line}");
            done |= line == "done";
            if line == "half" {
                half = Some(None);
            }
        }
        assert!(seen.take(&rx), "the reader stopped: {seen:?}");
        // The first half refused: what the reader holds once it has read
        // that many, its buffers and the rings' pages among it.
        if half == Some(None) && seen.lost(Loss::AgentRefused) >= count / 2 {
            half = Some(Some(memory().0));
            writeln!(stdin, "go on").expect("writing to the program");
        }
    }
    let Some(Some(at_half)) = half else { panic!("the program never said it wrote half: {seen:?}") };
    let grown = memory().0.saturating_sub(at_half);
    eprintln!(
        "{count} children named, {} records refused; the test grew by {} kB over the second half",
        seen.lost(Loss::AgentRefused),
        grown >> 10
    );
    assert_eq!(seen.lost(Loss::AgentRefused), count, "{seen:?}");
    assert!(grown < 4 << 20, "the test grew by {} kB over the second half", grown >> 10);
    drop(rx);
    drop(reader);
    drop(stdin);
    let status = child.0.wait().expect("waiting for the program");
    assert!(status.success(), "the program ended with {status}");
}

/// The children the agent's reader follows, as it opens their streams: the
/// parent and the child, and the stream, kept open.
#[derive(Default)]
struct Children {
    opened: Mutex<Vec<(u32, u32, Receiver<Message>)>>,
}

impl mlv_trace::Streams for Children {
    fn open(&self, parent: u32, child: u32, _copy: bool, _source: Source) -> Option<SyncSender<Message>> {
        let (tx, rx) = mpsc::sync_channel(1 << 12);
        self.opened.lock().unwrap().push((parent, child, rx));
        Some(tx)
    }
}

/// How `untrusted forge` gets the agent.
#[derive(Clone, Copy, PartialEq)]
enum Load {
    Run,
    Attach,
}

/// `untrusted forge` under the agent, with children followed: of the
/// processes its records name as its children, memlive follows only those
/// the kernel shows to be its children since the agent's start, in records
/// they wrote themselves, and counts the records of the others as lost,
/// saying which and why. The others are a process of the test's (a
/// sibling), process 1, the program's own parent, a process that does not
/// exist, and the program's second child in a record written as the
/// program's; and when the agent is loaded into the running program, its
/// first child, which is older than the agent. Neither the sibling nor
/// process 1 is touched.
fn forged_children(load: Load) {
    let sibling = Reap(Command::new("sleep").arg("600").spawn().expect("starting sleep"));
    let sibling_pid = sibling.0.id();
    let mut cmd = Command::new(untrusted_program());
    cmd.args(["forge", &sibling_pid.to_string()]).stdin(Stdio::piped()).stdout(Stdio::piped());
    let children = Arc::new(Children::default());
    let streams = Some(children.clone() as Arc<dyn mlv_trace::Streams>);
    let (tx, rx) = mlv_core::pipeline();
    let (mut child, reader, lines) = match load {
        Load::Run => {
            let agent = Agent::create(&AgentConfig::default()).expect("creating the agent");
            for (k, v) in agent.env() {
                cmd.env(k, v);
            }
            let held = mlv_proc::launch::spawn_held(cmd, agent.fds()).expect("forking the program");
            agent.set_target(held.pid());
            agent.follow_forks();
            let reader =
                agent.start(held.pid(), tx, mlv_proc::clock::monotonic_ns, streams).expect("starting the agent reader");
            let mut child = Reap(held.release().expect("starting the program"));
            let lines = lines_of(&mut child.0);
            assert_eq!(lines.recv_timeout(Duration::from_secs(30)).as_deref(), Ok("waiting"));
            (child, reader, lines)
        }
        Load::Attach => {
            let mut child = Reap(cmd.spawn().expect("starting the program"));
            let lines = lines_of(&mut child.0);
            assert_eq!(lines.recv_timeout(Duration::from_secs(30)).as_deref(), Ok("waiting"));
            let agent = Agent::inject(child.0.id(), &AgentConfig::default()).expect("loading the agent");
            agent.follow_forks();
            let reader = agent
                .start(child.0.id(), tx, mlv_proc::clock::monotonic_ns, streams)
                .expect("starting the agent reader");
            (child, reader, lines)
        }
    };
    let stdin = child.0.stdin.take().expect("piped");
    let (pid, test) = (child.0.id(), std::process::id());

    let (mut first_second, mut done, mut markers, mut lost) = (None, false, 0, 0);
    let mut warnings: Vec<String> = Vec::new();
    let refusals = |first: u32, second: u32| {
        let mut r = vec![
            format!(" 1 (its parent is process 0, not {pid})"),
            format!(" {sibling_pid} (its parent is process {test}, not {pid})"),
            format!(" {test} (its parent is process "),
            " 4194311 (there is no such process)".to_string(),
            format!(" {second} (the record about it comes from process {pid})"),
        ];
        if load == Load::Attach {
            r.push(format!(" {first} (it started before the program's agent)"));
        }
        r
    };
    // The records of refused processes: those that name them, and an
    // allocation said to be process 1's.
    let want_lost = if load == Load::Attach { 7 } else { 6 };
    let said = |warnings: &[String], first: u32, second: u32| {
        refusals(first, second).iter().all(|r| warnings.iter().any(|w| w.contains(r.as_str())))
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some((first, second)) = first_second
            && done
            && markers >= 10
            && lost >= want_lost
            && said(&warnings, first, second)
        {
            break;
        }
        assert!(Instant::now() < deadline, "{first_second:?} done {done} markers {markers} lost {lost}: {warnings:#?}");
        while let Ok(line) = lines.try_recv() {
            assert!(!line.starts_with("no "), "the program said {line}");
            done |= line == "done";
            if let Some(rest) = line.strip_prefix("children ") {
                let ids: Vec<u32> = rest.split(' ').map(|n| n.parse().expect("a pid")).collect();
                first_second = Some((ids[0], ids[1]));
            }
        }
        match rx.recv_timeout(Duration::from_millis(20)) {
            Ok(Message::Events(events)) => {
                for e in events.into_iter().filter(|e| e.src == Source::Agent) {
                    match e.body {
                        Body::Lost { loss: Loss::AgentRefused, count } => lost += count,
                        Body::Alloc { size: MARKER, .. } => markers += 1,
                        Body::Warning { text, .. } => warnings.push(text.to_string()),
                        _ => {}
                    }
                }
            }
            Ok(_) | Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => panic!("the reader stopped"),
        }
    }
    let (first, second) = first_second.expect("the program named its children");
    eprintln!("{warnings:#?}");
    assert_eq!(lost, want_lost, "the records of the processes refused");
    let mut followed: Vec<(u32, u32)> = children.opened.lock().unwrap().iter().map(|(p, c, _)| (*p, *c)).collect();
    followed.sort_unstable();
    let mut want = vec![(pid, second)];
    if load == Load::Run {
        want.push((pid, first));
    }
    want.sort_unstable();
    assert_eq!(followed, want, "the children followed (first {first}, second {second})");
    let state = std::fs::read_to_string(format!("/proc/{sibling_pid}/stat")).expect("the sibling runs");
    let state = state.rsplit_once(')').and_then(|(_, rest)| rest.split_whitespace().next()).unwrap_or("?").to_string();
    assert_eq!(state, "S", "the sibling, asleep as it was");
    // The pipeline first: a reader waiting for room in it would never stop.
    drop(rx);
    drop(reader);
    drop(stdin);
    let status = child.0.wait().expect("waiting for the program");
    assert!(status.success(), "the program ended with {status}");
    drop(sibling);
}

#[test]
fn processes_named_as_children_are_followed_once_the_kernel_confirms_them_under_run() {
    if built!("MLV_UNTRUSTED").is_none() {
        return;
    }
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    forged_children(Load::Run);
}

#[test]
fn processes_named_as_children_are_followed_once_the_kernel_confirms_them_under_attach() {
    if built!("MLV_UNTRUSTED").is_none() {
        return;
    }
    if !common::is_root() {
        return skip(Need::Root, "loading the agent into a running program needs root (run the test binary with sudo)");
    }
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    forged_children(Load::Attach);
}

/// Starts `cmd` as process `pid`, which no process has, by setting the pid
/// the kernel gave last (as root); `None` when others keep taking it first.
fn spawn_with_pid(pid: u32, cmd: &mut Command) -> Option<Child> {
    for _ in 0..1000 {
        std::fs::write("/proc/sys/kernel/ns_last_pid", (pid - 1).to_string()).ok()?;
        let mut child = cmd.spawn().ok()?;
        if child.id() == pid {
            return Some(child);
        }
        let _ = child.kill();
        let _ = child.wait();
        if Path::new(&format!("/proc/{pid}")).exists() {
            return None;
        }
    }
    None
}

/// When process `pid` started, in clock ticks since boot (field 22 of its
/// stat file).
fn start_tick(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rsplit_once(')')?.1.split_whitespace().nth(22 - 3)?.parse().ok()
}

/// Reads what the reader sends and the program's lines until the program
/// said "done", a warning holds `why` and a refused record was counted, or
/// `child` is followed: whether it was, and what was sent. Gives up after
/// 30 s.
fn refused_or_followed(
    why: &str,
    child: u32,
    children: &Children,
    lines: &Receiver<String>,
    rx: &Receiver<Message>,
) -> (bool, Tally) {
    let (mut seen, mut done) = (Tally::default(), false);
    let followed = || children.opened.lock().unwrap().iter().any(|(_, c, _)| *c == child);
    let said = |seen: &Tally| seen.warnings.iter().any(|w| w.contains(why)) && seen.lost(Loss::AgentRefused) > 0;
    let deadline = Instant::now() + Duration::from_secs(30);
    while !(done && said(&seen)) && !followed() && Instant::now() < deadline {
        while let Ok(line) = lines.try_recv() {
            assert!(!line.starts_with("no "), "the program said {line}");
            done |= line == "done";
        }
        assert!(seen.take(rx), "the reader stopped: {seen:?}");
    }
    (followed(), seen)
}

/// `untrusted orphan`, as root: the program forks a child and ends, and a
/// process started next under the program's pid starts one of its own,
/// which the program's child then names, in a record written as that
/// process's, as a child of the program's pid. The kernel confirms it as a
/// child of that pid, but not of the process followed under it, which ended: it
/// is refused. Without the program's start recorded, any process running
/// under its pid would pass for it.
#[test]
fn a_child_of_a_later_process_with_the_programs_pid_is_refused() {
    if built!("MLV_UNTRUSTED").is_none() {
        return;
    }
    if !common::is_root() {
        return skip(Need::Root, "starting a process under a given pid needs root (run the test binary with sudo)");
    }
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let children = Arc::new(Children::default());
    let (mut child, mut stdin, lines, reader, rx) = launched(&["orphan"], Some(&children));
    let pid = child.0.id();
    let line = lines.recv_timeout(Duration::from_secs(30)).expect("the program's child");
    assert!(line.starts_with("child "), "the program said {line}");
    // Its start, while it is a zombie, not reaped yet.
    let started = start_tick(pid).expect("the program's start");
    let status = child.0.wait().expect("waiting for the program");
    assert!(status.success(), "the program ended with {status}");
    // The kernel gives a process's start to the clock tick (10 ms), by
    // which the reader tells processes with one pid apart: a process
    // started under the program's pid within the tick the program started
    // in would pass for it, which a program cannot bring about without the
    // privilege to choose pids, nor the pid come back to it that soon.
    std::thread::sleep(Duration::from_millis(20));
    let mut cmd = Command::new("sh");
    cmd.args(["-c", "sleep 600 & echo $!; wait"]).stdout(Stdio::piped());
    let Some(later) = spawn_with_pid(pid, &mut cmd) else {
        return skip(Need::System, format!("other processes took pid {pid} first"));
    };
    let mut later = Reap(later);
    assert_ne!(start_tick(pid), Some(started), "the later process started in the program's tick");
    let line = lines_of(&mut later.0).recv_timeout(Duration::from_secs(30)).expect("the pid of sleep");
    let grandchild: u32 = line.parse().expect("a pid");
    writeln!(stdin, "forge {grandchild} {pid}").expect("writing to the program's child");
    let why = format!("{grandchild} (memlive does not follow its parent, process {pid})");
    let (followed, seen) = refused_or_followed(&why, grandchild, &children, &lines, &rx);
    // SAFETY: a plain system call.
    unsafe { libc::kill(grandchild as i32, libc::SIGKILL) };
    eprintln!("{seen:?}");
    assert!(!followed, "process {grandchild}, a child of the later process {pid}, was followed");
    assert!(seen.warnings.iter().any(|w| w.contains(&why)), "no warning says {why}: {seen:?}");
    drop(rx);
    drop(reader);
    drop(stdin);
}

/// `untrusted setuid`, as user nobody, with the agent loaded into it as
/// root: the program starts a copy of sleep that is setuid root, which it
/// may no longer read, and names it as its child in a record written as
/// the child's own. The kernel confirms it as the program's child, started
/// after the agent, but its files in /proc are root's: it is refused, and
/// memlive, root here, does not follow it.
#[test]
fn a_setuid_child_of_the_program_is_refused() {
    if built!("MLV_UNTRUSTED").is_none() {
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::CommandExt;
    if !common::is_root() {
        return skip(Need::Root, "loading the agent into a running program needs root (run the test binary with sudo)");
    }
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    // Where user nobody can run the programs, and a setuid one works.
    let dir = PathBuf::from(format!("/var/tmp/mlv-untrusted-{}-setuid", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).expect("making a directory");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("opening it to all");
    let (program, sleep) = (dir.join("untrusted"), dir.join("sleep"));
    std::fs::copy(untrusted_program(), &program).expect("copying the program");
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).expect("making it runnable");
    let found = ["/usr/bin/sleep", "/bin/sleep"].into_iter().find(|p| Path::new(p).exists()).expect("sleep");
    std::fs::copy(found, &sleep).expect("copying sleep");
    std::fs::set_permissions(&sleep, std::fs::Permissions::from_mode(0o4755)).expect("making sleep setuid");
    let mut child = Reap(
        Command::new(&program)
            .arg("setuid")
            .arg(&sleep)
            .uid(65534)
            .gid(65534)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("starting the program"),
    );
    let lines = lines_of(&mut child.0);
    assert_eq!(lines.recv_timeout(Duration::from_secs(30)).as_deref(), Ok("waiting"));
    let pid = child.0.id();
    let agent = Agent::inject(pid, &AgentConfig::default()).expect("loading the agent into the program");
    agent.follow_forks();
    let children = Arc::new(Children::default());
    let streams = Some(children.clone() as Arc<dyn mlv_trace::Streams>);
    let (tx, rx) = mlv_core::pipeline();
    let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, streams).expect("starting the agent reader");
    let stdin = child.0.stdin.take().expect("piped");
    let line = lines.recv_timeout(Duration::from_secs(30)).expect("the program's child");
    let setuid: u32 = line.strip_prefix("child ").and_then(|p| p.parse().ok()).unwrap_or_else(|| panic!("{line}"));
    let why = format!("{setuid} (it belongs to user 0, but the program belongs to user 65534)");
    let (followed, seen) = refused_or_followed(&why, setuid, &children, &lines, &rx);
    eprintln!("{seen:?}");
    assert!(!followed, "the setuid child {setuid} was followed");
    assert!(seen.warnings.iter().any(|w| w.contains(&why)), "no warning says {why}: {seen:?}");
    assert_eq!(seen.lost(Loss::AgentRefused), 1, "{seen:?}");
    drop(rx);
    drop(reader);
    drop(stdin);
    let status = child.0.wait().expect("waiting for the program");
    assert!(status.success(), "the program ended with {status}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A directory of its own for a test, emptied first.
fn scratch(what: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("mlv-untrusted-{}-{what}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("making a directory for the test");
    dir
}

/// The mapping at offset 0 of the first C library `pid` maps.
fn c_library(pid: u32) -> Option<Mapping> {
    mapped::read(pid).ok()?.into_iter().find(|m| m.is_file() && m.offset == 0 && mapped::is_libc(m.file_name()))
}

/// A copy of this process's C library in `dir`, under its own name, which
/// a program run with `LD_LIBRARY_PATH=dir` maps instead of the system's.
fn copy_c_library(dir: &Path) -> PathBuf {
    let ours = c_library(std::process::id()).expect("this process maps a C library");
    let copy = dir.join(OsStr::from_bytes(ours.file_name()));
    std::fs::copy(ours.path(), &copy).expect("copying the C library");
    copy
}

/// Builds the C program `source` (a shared library with `shared`) at `out`.
fn build(source: &str, out: &Path, flags: &[&str]) -> bool {
    let src = out.with_extension("c");
    std::fs::write(&src, source).expect("writing the source");
    Command::new("gcc").args(flags).arg("-o").arg(out).arg(&src).status().is_ok_and(|s| s.success())
}

/// `untrusted MODE` started with its libraries looked for in `libraries`
/// first, once it says it is waiting; with its input, and its output's
/// lines. None if it said something else first (which is printed).
fn spawn_waiting(mode: &str, libraries: Option<&Path>) -> Option<(Reap, ChildStdin, Receiver<String>)> {
    let mut cmd = Command::new(untrusted_program());
    cmd.arg(mode).stdin(Stdio::piped()).stdout(Stdio::piped());
    if let Some(dir) = libraries {
        cmd.env("LD_LIBRARY_PATH", dir);
    }
    let mut child = Reap(cmd.spawn().expect("starting the program"));
    let stdin = child.0.stdin.take().expect("piped");
    let lines = lines_of(&mut child.0);
    match lines.recv_timeout(Duration::from_secs(30)) {
        Ok(line) if line == "waiting" => Some((child, stdin, lines)),
        said => {
            eprintln!("the program said {said:?}");
            None
        }
    }
}

/// Tells the waiting program to allocate its ten blocks of the marker's
/// size, and the number of those the agent's reader reported once the
/// program said it was done (at most 30 s later).
fn markers_seen(stdin: &mut ChildStdin, lines: &Receiver<String>, rx: Option<&Receiver<Message>>) -> usize {
    stdin.write_all(b"go\n").expect("telling the program to go on");
    let deadline = Instant::now() + Duration::from_secs(30);
    let (mut done, mut markers) = (false, 0);
    while !(done && (rx.is_none() || markers >= 10)) && Instant::now() < deadline {
        done |= lines.try_recv().is_ok_and(|l| l == "done");
        let Some(rx) = rx else {
            std::thread::sleep(Duration::from_millis(10));
            continue;
        };
        if let Ok(Message::Events(events)) = rx.recv_timeout(Duration::from_millis(10)) {
            markers += events
                .iter()
                .filter(|e| e.src == Source::Agent && matches!(e.body, Body::Alloc { size: MARKER, .. }))
                .count();
        }
    }
    assert!(done, "the program did not go on");
    markers
}

/// Puts a link to `target` at `path`, in one step, as a program can.
fn replace_with_link(path: &Path, target: &Path) {
    let link = path.with_extension("link");
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(target, &link).expect("making a link");
    std::fs::rename(&link, path).expect("putting the link in place");
}

/// This process's resident memory now, and its peak since the last
/// [`reset_peak`], in bytes.
fn memory() -> (u64, u64) {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let kib = |key: &str| {
        status.lines().find_map(|l| l.strip_prefix(key)?.trim().strip_suffix("kB")?.trim().parse::<u64>().ok())
    };
    (kib("VmRSS:").unwrap_or(0) << 10, kib("VmHWM:").unwrap_or(0) << 10)
}

fn reset_peak() {
    let _ = std::fs::write("/proc/self/clear_refs", "5");
}

/// A C library replaced, on the path the program mapped it from, by links
/// that lead out of the file: to /dev/zero, which reads without end, to a
/// FIFO, which blocks its reader, and to a large file of memlive's own (the
/// host's, for a program in a container). The function every reader opens
/// the program's files with, and the heap walker's reading of the C
/// library through it, each answer within a second and grow memlive by
/// less than 50 MiB, having refused the link or read the file the program
/// maps (root reads it through /proc/PID/map_files), never the link's.
#[test]
fn links_put_in_place_of_a_mapped_c_library_are_never_followed() {
    if built!("MLV_UNTRUSTED").is_none() {
        return;
    }
    let _alone = alone_with_the_memory();
    let dir = scratch("links");
    let library = copy_c_library(&dir);
    let fifo = dir.join("fifo");
    let c = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0, "making a FIFO");
    let large = dir.join("large");
    std::fs::File::create(&large).and_then(|f| f.set_len(256 << 20)).expect("making a large file");
    let Some((mut child, mut stdin, lines)) = spawn_waiting("idle", Some(&dir)) else {
        panic!("the program did not start");
    };
    let pid = child.0.id();
    let mapping = c_library(pid).expect("the program maps a C library");
    assert!(mapping.path().starts_with(&dir), "the program maps {}, not the copy", mapping.name());
    let refusals = [mapped::NOT_REGULAR, mapped::ANOTHER_FILE];
    for (what, target) in [("/dev/zero", PathBuf::from("/dev/zero")), ("a FIFO", fifo), ("a large file", large)] {
        replace_with_link(&library, &target);
        let (before, _) = memory();
        reset_peak();
        let started = Instant::now();
        // In a thread of its own: a reader that hangs fails the test rather
        // than stopping it.
        let (tx, rx) = mpsc::channel();
        let m = mapping.clone();
        std::thread::spawn(move || {
            let opened = mapped::open(pid, &m, mapped::MAX_FILE_BYTES).map(|f| f.id().1);
            let vmas = match mlv_proc::target::read_maps(pid) {
                Ok(mlv_proc::target::MapsRead::Live(vmas)) => vmas,
                _ => Vec::new(),
            };
            let checked = mlv_proc::heapwalk::check_glibc(pid, &vmas).map(|g| g.version);
            let _ = tx.send((opened, checked));
        });
        let answer = rx.recv_timeout(Duration::from_secs(1));
        let took = started.elapsed();
        let (opened, checked) = answer.unwrap_or_else(|_| panic!("{what}: no answer within a second"));
        let grown = memory().1.saturating_sub(before);
        eprintln!("{what}: {took:.1?}, {} KiB more at most; opened {opened:?}; walker {checked:?}", grown >> 10);
        assert!(grown < 50 << 20, "{what}: memlive grew by {} MiB", grown >> 20);
        match opened {
            Ok(inode) => assert_eq!(inode, mapping.inode, "{what}: another file than the one mapped was read"),
            Err(e) => assert!(refusals.contains(&&*e.to_string()), "{what}: {e}"),
        }
        if let Err(e) = &checked {
            assert!(refusals.iter().any(|why| format!("{e:#}").contains(why)), "{what}: {e:#}");
        }
        assert!(child.0.try_wait().unwrap().is_none(), "the program ended");
    }
    // The program goes on as it would have.
    markers_seen(&mut stdin, &lines, None);
    drop(stdin);
    assert!(child.0.wait().unwrap().success(), "the program failed");
    std::fs::remove_dir_all(&dir).ok();
}

/// Not a C library: the functions the agent's loading calls, by their
/// names, elsewhere than the C library has them. Read in place of the C
/// library mapped, it would send the program into other code.
const NOT_A_C_LIBRARY: &str = r#"
char filler[1 << 16] = {1};
int close(int fd) { return fd; }
int memfd_create(const char *name, unsigned flags) { (void)name; (void)flags; return -1; }
void *dlopen(const char *file, int mode) { (void)file; (void)mode; return 0; }
void *dlsym(void *handle, const char *name) { (void)handle; (void)name; return 0; }
char *dlerror(void) { return 0; }
"#;

/// `attach` to a program whose C library, a copy, was replaced on disk
/// after it mapped it (as an upgrade replaces a long-running daemon's): the
/// agent is loaded through the C library mapped, which root reads through
/// /proc/PID/map_files, or is refused with a message; the program goes on
/// either way.
#[test]
fn attaching_to_a_program_whose_c_library_was_replaced_loads_the_agent_or_says_why() {
    if built!("MLV_UNTRUSTED").is_none() {
        return;
    }
    if !common::is_root() {
        return skip(Need::Root, "loading the agent into a running program needs root (run the test binary with sudo)");
    }
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let dir = scratch("replaced");
    let library = copy_c_library(&dir);
    let other = dir.join("other.so");
    if !build(NOT_A_C_LIBRARY, &other, &["-shared", "-fPIC", "-fno-builtin", "-O2"]) {
        return skip(Need::Gcc, "gcc could not build the library");
    }
    let Some((mut child, mut stdin, lines)) = spawn_waiting("idle", Some(&dir)) else {
        panic!("the program did not start");
    };
    let pid = child.0.id();
    let m = c_library(pid).expect("the program maps a C library");
    assert!(m.path().starts_with(&dir), "the program maps {}, not the copy", m.name());
    std::fs::rename(&other, &library).expect("replacing the C library");
    let map_files = std::fs::metadata(format!("/proc/{pid}/map_files/{:x}-{:x}", m.start, m.end)).is_ok();
    match Agent::inject(pid, &AgentConfig::default()) {
        Ok(agent) => {
            let (tx, rx) = mlv_core::pipeline();
            let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
            assert_eq!(markers_seen(&mut stdin, &lines, Some(&rx)), 10, "the program's blocks through the agent");
            // The pipeline first: a reader waiting for room in it would
            // never stop.
            drop(rx);
            drop(reader);
        }
        Err(e) => {
            let why = format!("{e:#}");
            eprintln!("the agent was not loaded: {why}");
            assert!(!map_files, "root reads the C library mapped through map_files, yet: {why}");
            assert!(why.contains("cannot confirm that"), "{why}");
            markers_seen(&mut stdin, &lines, None);
        }
    }
    drop(stdin);
    assert!(child.0.wait().unwrap().success(), "the program failed");
    std::fs::remove_dir_all(&dir).ok();
}

/// `attach` to a program that loaded a second C library in a namespace of
/// its own (`dlmopen`), which maps lower, and so first: the agent is loaded
/// through the C library of the program's own namespace, and sees the
/// program's allocations.
#[test]
fn the_agent_is_loaded_through_the_c_library_of_the_programs_own_namespace() {
    if built!("MLV_UNTRUSTED").is_none() {
        return;
    }
    if !common::is_root() {
        return skip(Need::Root, "loading the agent into a running program needs root (run the test binary with sudo)");
    }
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let Some((mut child, mut stdin, lines)) = spawn_waiting("dlmopen", None) else {
        return skip(Need::Platform, "the C library could not be loaded in a namespace of its own");
    };
    let pid = child.0.id();
    let loads = mapped::read(pid)
        .unwrap()
        .iter()
        .filter(|m| m.is_file() && m.offset == 0 && mapped::is_libc(m.file_name()))
        .count();
    assert_eq!(loads, 2, "two C libraries mapped");
    let agent = Agent::inject(pid, &AgentConfig::default()).expect("loading the agent into the program");
    let (tx, rx) = mlv_core::pipeline();
    let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    assert_eq!(markers_seen(&mut stdin, &lines, Some(&rx)), 10, "the program's blocks through the agent");
    // The pipeline first: a reader waiting for room in it would never stop.
    drop(rx);
    drop(reader);
    drop(stdin);
    assert!(child.0.wait().unwrap().success(), "the program failed");
}

/// A program without frame pointers whose functions allocate 12347 bytes
/// and up, through leaf, middle and outer, once told to.
const CHAIN: &str = r#"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
__attribute__((noinline)) void *leaf(int n) { void *p = malloc(12345 + n); __asm__ volatile("" : : "r"(p) : "memory"); return p; }
__attribute__((noinline)) void *middle(int n) { void *p = leaf(n * 2); __asm__ volatile("" ::: "memory"); return p; }
__attribute__((noinline)) void *outer(int n) { void *p = middle(n + 1); __asm__ volatile("" ::: "memory"); return p; }
int main(void) {
    puts("waiting");
    fflush(stdout);
    char c;
    if (read(0, &c, 1) != 1) return 1;
    void *keep[16] = {0};
    for (int i = 0; i < 100; i++) { free(keep[i & 15]); keep[i & 15] = outer(i & 7); usleep(1000); }
    puts("done");
    fflush(stdout);
    while (read(0, &c, 1) > 0) {}
    return 0;
}
"#;

/// How the program's allocations are traced.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Via {
    Ebpf,
    Run,
    Attach,
}

/// A program run from a directory whose name is not UTF-8, so that its
/// path in its maps is not either: its allocations have whole stacks, and
/// their frames are named (their sites). As root, through eBPF, whose
/// stacks are unwound with the call frame information of the program's
/// file; otherwise through the preload agent.
#[test]
fn a_program_whose_path_is_not_utf8_has_its_stacks_and_sites() {
    let root = common::is_root();
    if !root && !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "without root, the program runs under the preload agent, which this memlive lacks");
    }
    not_utf8(if root { Via::Ebpf } else { Via::Run });
}

/// The same with the agent loaded into the running program, as root:
/// attach refused it, having read the maps as text to find a thread with
/// stack to spare, which failed on the path.
#[test]
fn a_program_whose_path_is_not_utf8_has_its_stacks_and_sites_under_attach() {
    if !common::is_root() {
        return skip(Need::Root, "loading the agent into a running program needs root (run the test binary with sudo)");
    }
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    not_utf8(Via::Attach);
}

/// See [`a_program_whose_path_is_not_utf8_has_its_stacks_and_sites`].
fn not_utf8(via: Via) {
    let dir = scratch(&format!("utf8-{via:?}"));
    let bin = dir.join(OsStr::from_bytes(b"\xff\xfe-not-utf8"));
    std::fs::create_dir_all(&bin).unwrap();
    let exe = bin.join("chain");
    if !build(CHAIN, &dir.join("chain"), &["-O2", "-fomit-frame-pointer"]) {
        return skip(Need::Gcc, "gcc could not build the program");
    }
    std::fs::rename(dir.join("chain"), &exe).unwrap();
    let (tx, rx) = mlv_core::pipeline();
    let mut tx = Some(tx);
    let mut cmd = Command::new(&exe);
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped());
    // The collector, and the program, live until the end of the test.
    let (child, mut collector): (Child, Box<dyn std::any::Any>) = match via {
        Via::Ebpf => {
            let child = cmd.spawn().expect("starting the program");
            let tracer =
                mlv_trace::Tracer::start(child.id(), mlv_trace::TraceConfig::default(), tx.take().unwrap(), None)
                    .expect("eBPF");
            (child, Box::new(tracer))
        }
        Via::Run => {
            let agent = Agent::create(&AgentConfig::default()).expect("creating the agent");
            for (k, v) in agent.env() {
                cmd.env(k, v);
            }
            let held = mlv_proc::launch::spawn_held(cmd, agent.fds()).expect("forking the program");
            agent.set_target(held.pid());
            let reader = agent
                .start(held.pid(), tx.take().unwrap(), mlv_proc::clock::monotonic_ns, None)
                .expect("starting the reader");
            (held.release().expect("starting the program"), Box::new(reader))
        }
        Via::Attach => (cmd.spawn().expect("starting the program"), Box::new(())),
    };
    let mut child = Reap(child);
    let mut stdin = child.0.stdin.take().expect("piped");
    let lines = lines_of(&mut child.0);
    assert_eq!(lines.recv_timeout(Duration::from_secs(30)).as_deref(), Ok("waiting"));
    if via == Via::Attach {
        let pid = child.0.id();
        let agent = Agent::inject(pid, &AgentConfig::default()).expect("loading the agent into the program");
        let reader =
            agent.start(pid, tx.take().unwrap(), mlv_proc::clock::monotonic_ns, None).expect("starting the reader");
        collector = Box::new(reader);
    }
    stdin.write_all(b"g").unwrap();
    let mut frames: HashMap<_, Vec<u64>> = HashMap::new();
    let mut names: HashMap<_, Vec<mlv_core::FrameName>> = HashMap::new();
    let mut stacks = Vec::new();
    let whole = |names: &HashMap<_, Vec<mlv_core::FrameName>>, stacks: &Vec<_>| {
        stacks.len() >= 50 && stacks.iter().all(|s| names.contains_key(s))
    };
    let deadline = Instant::now() + Duration::from_secs(15);
    while !whole(&names, &stacks) && Instant::now() < deadline {
        if let Ok(Message::Events(events)) = rx.recv_timeout(Duration::from_millis(20)) {
            for e in events {
                match e.body {
                    Body::Stack { id, frames: f, .. } => drop(frames.insert(id, f)),
                    Body::StackNames { id, names: n } => drop(names.insert(id, n)),
                    Body::Alloc { size: 12345..=12400, stack, .. } => stacks.push(stack),
                    _ => {}
                }
            }
        }
    }
    assert!(stacks.len() >= 50, "allocations through leaf seen: {}", stacks.len());
    for s in &stacks {
        let f = frames.get(s).map(Vec::as_slice).unwrap_or_default();
        let n = names.get(s).map(Vec::as_slice).unwrap_or_default();
        let named = |i: usize, what: &str| n.get(i).is_some_and(|f| f.function().contains(what));
        let sites = named(0, "leaf") && named(1, "middle") && named(2, "outer");
        assert!(f.len() >= 3 && sites, "a stack not whole, or not named: {f:x?} {n:?}");
    }
    eprintln!("{} allocations, their stacks whole and named", stacks.len());
    drop(stdin);
    let _ = child.0.wait();
    // The pipeline first: a collector waiting for room in it would never
    // stop.
    drop(rx);
    drop(collector);
    std::fs::remove_dir_all(&dir).ok();
}
