//! How soon memlive's readers see a call after a pause. A reader that read
//! nothing for a while sleeps until a record comes, and the first record
//! wakes it, so that a call arrives at once rather than at the reader's next
//! look. `mlv-testbed pauses` makes calls after pauses: one alone after a
//! second without any, then bursts between pauses of every length around the
//! time a reader takes to go to sleep, where a wakeup would be lost if the
//! reader and the program raced. The call alone must arrive within [`bound`]
//! of being made, and every call within the bound past its reader's next
//! look ([`PACE`]). A change of the program's resident memory that no
//! call makes must arrive within the bound too: eBPF's programs wake the
//! reader for it.

use std::io::{BufRead, BufReader, Write};
use std::os::fd::RawFd;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use mlv_core::{Body, Event, Message};
use mlv_ebpf_common::agent::Header;
use mlv_testkit::{Need, skip};
use mlv_trace::agent::{Agent, AgentConfig};
use mlv_trace::{AllocMode, TraceConfig, Tracer};

/// The size of the blocks `mlv-testbed pauses` allocates, and how many
/// pages it maps at a time.
const BLOCK: u64 = 777;
const PAGES: u64 = 3;

/// How long a reader leaves a record unread at most while records come, and
/// for a round after them: it reads every 10 ms then at the slowest, and no
/// record wakes it, so that a program writing a record every few
/// milliseconds costs no more than before. A call made that soon after the
/// reader's last look waits for its next one.
const PACE: Duration = Duration::from_millis(10);

/// How soon a call must arrive. A reader asleep sleeps half a second at a
/// time, or until a record comes, and one that looked at a fixed pace
/// waited up to 10 ms: 5 ms tells a call that woke the reader, on a machine
/// at full speed. A slow machine (MLV_STORM_SCALE, which the emulated arm64
/// one sets) stalls its processors for tens of milliseconds: there the bound
/// is 25 ms times the scale.
fn bound() -> Duration {
    match std::env::var("MLV_STORM_SCALE").ok().and_then(|s| s.parse::<u32>().ok()).filter(|&s| s > 1) {
        Some(scale) => Duration::from_millis(25) * scale,
        None => Duration::from_millis(5),
    }
}

/// What a run of `mlv-testbed pauses` said (each line's word and time), and
/// each event that arrived, with when it arrived.
struct Run {
    said: Vec<(String, u64)>,
    arrived: Vec<(Event, u64)>,
}

/// Tells the program to begin, and gathers what it says and the events that
/// arrive until it is done, and a second more for the last ones.
fn watch(mut child: Child, rx: &Receiver<Message>) -> Run {
    let stdout = child.stdout.take().unwrap();
    let (line_tx, lines) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let _ = line_tx.send(line);
        }
    });
    let mut said: Vec<(String, u64)> = Vec::new();
    let mut arrived = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut begun = false;
    let mut done_at = None;
    while done_at.is_none_or(|t: Instant| t.elapsed() < Duration::from_secs(1)) {
        assert!(Instant::now() < deadline, "the program never said it was done");
        if let Ok(Message::Events(batch)) = rx.recv_timeout(Duration::from_millis(1)) {
            let now = mlv_proc::clock::monotonic_ns();
            arrived.extend(batch.into_iter().map(|e| (e, now)));
        }
        while let Ok(line) = lines.try_recv() {
            let (word, t) = line.split_once(' ').expect("a word and a time");
            said.push((word.to_string(), t.parse().expect("a time")));
            match word {
                // The reader is reading by now, its first round behind it.
                "ready" if !begun => {
                    begun = true;
                    writeln!(child.stdin.as_mut().unwrap(), "go").unwrap();
                }
                "done" => done_at = Some(Instant::now()),
                _ => {}
            }
        }
    }
    drop(child.stdin.take());
    let _ = child.wait();
    Run { said, arrived }
}

impl Run {
    /// When the program said `word` (the first time).
    fn time_of(&self, word: &str) -> u64 {
        self.said.iter().find(|(w, _)| w == word).unwrap_or_else(|| panic!("the program never said {word}")).1
    }

    /// The calls the events picked by `call` stand for, each with how long it
    /// took to arrive; none before the program said `ready`.
    fn delays(&self, call: impl Fn(&Body) -> bool) -> Vec<(u64, Duration)> {
        let ready = self.time_of("ready");
        self.arrived
            .iter()
            .filter(|(e, _)| e.ts_ns > ready && call(&e.body))
            .map(|(e, at)| (e.ts_ns, Duration::from_nanos(at.saturating_sub(e.ts_ns))))
            .collect()
    }
}

/// Fails unless the call alone, the first after `lone`, arrived within the
/// bound, and every call within the bound past the reader's pace; says
/// which came late, and when.
fn assert_in_time(what: &str, delays: &[(u64, Duration)], run: &Run, lone: u64) {
    let (_, first) = delays.iter().find(|(t, _)| *t >= lone).unwrap_or_else(|| panic!("no {what} after {lone}"));
    let worst = delays.iter().map(|(_, d)| *d).max().unwrap_or_default();
    eprintln!("{what}: the lone one in {first:?}; {} in all, the slowest in {worst:?}", delays.len());
    assert!(*first <= bound(), "the lone one of the {what} arrived in {first:?}, over {:?}", bound());
    let limit = bound() + PACE;
    let late: Vec<_> = delays.iter().filter(|(_, d)| *d > limit).collect();
    assert!(late.is_empty(), "{what} arrived later than {limit:?}: {late:?}; the program said {:?}", run.said);
}

/// Runs `mlv-testbed pauses` with the agent, whose reader reads its records,
/// and `beside` meanwhile on a thread of its own, given the header of the
/// agent's rings. Returns what the program said and what arrived, and what
/// `beside` returned.
fn run_with_agent<T: Send + 'static>(beside: impl FnOnce(&'static Header) -> T + Send + 'static) -> (Run, T) {
    let agent = Agent::create(&AgentConfig::default()).expect("creating the agent");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mlv-testbed"));
    cmd.arg("pauses").stdin(Stdio::piped()).stdout(Stdio::piped());
    for (k, v) in agent.env() {
        cmd.env(k, v);
    }
    let held = mlv_proc::launch::spawn_held(cmd, agent.fds()).expect("forking the program");
    let pid = held.pid();
    agent.set_target(pid);
    let header = header(agent.fds()[0].0);
    let (tx, rx) = mlv_core::pipeline();
    let _reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    let beside = std::thread::spawn(move || beside(header));
    let run = watch(held.release().expect("starting the program"), &rx);
    (run, beside.join().expect("the thread beside the program"))
}

/// The header of the agent's rings, mapped from their memory file `fd` as
/// the program maps it. It stays mapped until the test ends.
fn header(fd: RawFd) -> &'static Header {
    let rw = libc::PROT_READ | libc::PROT_WRITE;
    // SAFETY: a new shared mapping of the file's start, checked below.
    let p = unsafe { libc::mmap(std::ptr::null_mut(), size_of::<Header>(), rw, libc::MAP_SHARED, fd, 0) };
    assert_ne!(p, libc::MAP_FAILED, "mapping the agent's header: {}", std::io::Error::last_os_error());
    // SAFETY: the file begins with the header, which the mapping, on a page
    // boundary, holds whole; what changes in it changes through atomics.
    unsafe { &*p.cast::<Header>() }
}

/// How long the word `sleeping` stays set before the test wakes the reader
/// late (see [`wake_late`]): long enough for the reader to be asleep.
const ASLEEP: Duration = Duration::from_millis(300);

/// Plays a thread held up between its record and its look at the word
/// `sleeping`: once the word has been set for [`ASLEEP`], clears it and
/// wakes the reader, as such a thread does, though the reader has nothing
/// new to read. Returns when, or `None` if the word was never set that long
/// in the program's first seconds.
fn wake_late(header: &Header) -> Option<u64> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut set_since = None;
    while Instant::now() < deadline {
        if header.sleeping.load(Ordering::Relaxed) == 0 {
            set_since = None;
        } else if set_since.get_or_insert_with(Instant::now).elapsed() >= ASLEEP {
            let at = mlv_proc::clock::monotonic_ns();
            if header.sleeping.swap(0, Ordering::AcqRel) != 0 {
                header.wake.fetch_add(1, Ordering::Release);
                // SAFETY: a futex wake on an aligned word of the mapping.
                unsafe { libc::syscall(libc::SYS_futex, header.wake.as_ptr(), libc::FUTEX_WAKE, i32::MAX) };
                return Some(at);
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    None
}

/// The agent's reader woken late, for nothing. A thread held up between its
/// record and its look at the word `sleeping` can clear the word, and wake
/// the reader, long after the reader read the record and went back to
/// sleep; finding nothing, the reader must set the word again. Here the
/// test plays such a thread once the reader has slept a while in the second
/// the program rests: the next call still arrives within the bound, and
/// every call as in the test below.
#[test]
fn the_agent_s_reader_woken_late_for_nothing_is_woken_by_the_next_call() {
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let (run, woken) = run_with_agent(wake_late);
    let woken = woken.expect("the reader never slept long enough to be woken late");
    let delays = run.delays(|b| matches!(b, Body::Alloc { size: BLOCK, .. }));
    assert_eq!(delays.len(), 1 + 6 * (1 + 2 + 7 + 64), "every allocation of {BLOCK} bytes");
    assert_in_time("allocations after a late wake", &delays, &run, woken);
}

/// The agent's reader: the allocation the program makes after a second
/// alone arrives within the bound, each of the bursts' within the bound past
/// the reader's pace, and none is missed.
#[test]
fn a_call_after_a_pause_reaches_the_agent_s_reader_at_once() {
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let (run, ()) = run_with_agent(|_| ());
    let delays = run.delays(|b| matches!(b, Body::Alloc { size: BLOCK, .. }));
    // One call alone, then bursts of 1, 2, 7 and 64 calls in turn, 24 of them.
    assert_eq!(delays.len(), 1 + 6 * (1 + 2 + 7 + 64), "every allocation of {BLOCK} bytes");
    assert_in_time("allocations", &delays, &run, run.time_of("lone"));
}

/// eBPF's reader: the mapping the program makes after a second alone
/// arrives within the bound, and so does the change of its resident memory
/// alone, a page written for the first time, which writes no record of its
/// own. Each of the bursts' mappings arrives within the bound past the
/// reader's pace, and none is missed.
#[test]
fn a_call_after_a_pause_reaches_ebpf_s_reader_at_once() {
    if !mlv_testkit::is_root() {
        return skip(Need::Root, "eBPF needs root (run the test binary with sudo)");
    }
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mlv-testbed"));
    let child = cmd.arg("pauses").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().expect("starting the program");
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let cfg = TraceConfig { alloc: AllocMode::Off, ..TraceConfig::default() };
    let tracer = Tracer::start(child.id(), cfg, tx, None).expect("starting eBPF tracing");
    assert!(tracer.missing.is_empty(), "{:?}", tracer.missing);
    let run = watch(child, &rx);
    let delays = run.delays(|b| matches!(b, Body::Map { vma, .. } if vma.len() == PAGES * 4096));
    assert_eq!(delays.len(), 1 + 6 * (1 + 2 + 7 + 64), "every mapping of {PAGES} pages");
    assert_in_time("mappings", &delays, &run, run.time_of("lone"));
    let touched = run.time_of("touched");
    let (_, at) = run
        .arrived
        .iter()
        .find(|(e, _)| e.ts_ns >= touched && matches!(e.body, Body::Rss { .. }))
        .expect("the change of the resident memory never arrived");
    let delay = Duration::from_nanos(at - touched);
    eprintln!("resident memory: arrived in {delay:?}");
    assert!(delay <= bound(), "the change of the resident memory arrived in {delay:?}, over {:?}", bound());
}
