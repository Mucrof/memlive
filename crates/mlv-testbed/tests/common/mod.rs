#![allow(dead_code, reason = "each test uses a part of the pipeline")]

//! The collection pipeline memlive runs, in-process, for the tests that
//! trace a testbed program with eBPF (they need root).

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use mlv_core::reconcile::Reconciler;
use mlv_core::sequencer::Sequencer;
use mlv_core::{Body, Event, Message, Model, Source, VmaSnapshot};
use mlv_proc::clock::monotonic_ns;
use mlv_proc::poller::{PendingCalls, read_maps_and_calls};
use mlv_proc::target::MapsRead;
use mlv_trace::{TraceConfig, Tracer};

pub fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

/// A snapshot of the mappings of `pid`, as the poller makes it.
pub fn snapshot(pid: u32) -> Event {
    snapshot_beside(pid, None)
}

/// As [`snapshot`], of a program that may be in the middle of a call, which
/// `pending` tells.
pub fn snapshot_beside(pid: u32, pending: Option<&dyn PendingCalls>) -> Event {
    let started_ns = monotonic_ns();
    let (maps, calls) = read_maps_and_calls(pid, pending);
    let MapsRead::Live(vmas) = maps.expect("reading maps") else { panic!("target gone") };
    Event::new(monotonic_ns(), Source::ProcPoll, Body::VmaSync(Box::new(VmaSnapshot { vmas, started_ns, calls })))
}

/// A shell that executes `program` with `args` once it reads a line: from then
/// on the process has other memory. Its input and output are pipes.
#[allow(dead_code)]
pub fn shell_to_execute(program: &std::path::Path, args: &[&str]) -> std::process::Command {
    let mut shell = std::process::Command::new("sh");
    shell.args(["-c", "read line; exec \"$0\" \"$@\""]).arg(program).args(args);
    shell.stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped());
    shell
}

/// Starts `program` with `args` and traces it with `cfg` from its first instruction, as
/// memlive does: the files it will map are known before. Its input and output are pipes.
pub fn launch_traced(program: &str, args: &[&str], cfg: TraceConfig) -> (Child, Tracer, Receiver<Message>) {
    let objects = mlv_proc::launch::loaded_objects(Path::new(program));
    let path = |p: &Path| p.to_string_lossy().into_owned();
    let mut allocator_objects: Vec<String> =
        objects.iter().map(|(_, p)| path(p)).filter(|p| mlv_trace::is_malloc_library(p)).collect();
    allocator_objects.extend(objects.iter().find(|(n, _)| n.starts_with("libc.so")).map(|(_, p)| path(p)));
    let code_to_map = std::iter::once(program.to_string()).chain(objects.iter().map(|(_, p)| path(p))).collect();
    let mut cmd = Command::new(program);
    cmd.args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    let held = mlv_proc::launch::spawn_held(cmd, Vec::new()).expect("forking the program");
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let cfg =
        TraceConfig { allocator_objects, code_to_map, program: Some(program.to_string()), from_start: true, ..cfg };
    let tracer = Tracer::start(held.pid(), cfg, tx, None).expect("starting eBPF tracing");
    (held.release().expect("starting the program"), tracer, rx)
}

/// Sequencer, reconciler and model, as in memlive.
pub struct Pipeline {
    seq: Sequencer,
    rec: Reconciler,
    pub model: Model,
    /// Every address-space change and sync that reached the model.
    pub history: Vec<Event>,
    pub events: usize,
    /// Those of them that are allocations and frees.
    calls: usize,
    /// How often the agent said what it cost.
    reports: usize,
    /// Copies the model at each fork, as the interface does for a child
    /// followed from its fork (see `Model::inherit`).
    pub snapshot_forks: bool,
    /// Those copies, by child.
    pub forks: Vec<(u32, Model)>,
    /// Where what reaches the model is recorded too, if asked (see
    /// [`Pipeline::record`]).
    recording: Option<(PathBuf, mlv_format::Writer)>,
    /// Begin the messages that the test expects.
    pub expected: Vec<&'static str>,
}

impl Pipeline {
    pub fn new() -> Pipeline {
        Pipeline::from_model(Model::default())
    }

    /// A pipeline whose model starts as `model` (a forked child's).
    pub fn from_model(model: Model) -> Pipeline {
        Pipeline {
            seq: Sequencer::new(mlv_core::sequencer::window_ns()),
            rec: Reconciler::default(),
            model,
            history: Vec::new(),
            events: 0,
            calls: 0,
            reports: 0,
            snapshot_forks: false,
            forks: Vec::new(),
            recording: None,
            expected: Vec::new(),
        }
    }

    /// Records from now on what reaches the model, as memlive's recorder
    /// does, with keyframes every few hundred events, so that a test can
    /// compare a replay with what it saw live.
    pub fn record(&mut self, name: &str) {
        let path = std::env::temp_dir().join(format!("memlive-test-{}-{name}.mlvr", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let header = mlv_format::Header { version: mlv_format::file::VERSION, ..Default::default() };
        let cfg = mlv_format::WriterConfig {
            keyframe_every: Duration::from_millis(1),
            keyframe_every_events: 500,
            ..mlv_format::WriterConfig::default()
        };
        assert_eq!(self.model.events_applied(), 0, "a recording starts with the session");
        let writer = mlv_format::Writer::create(&path, &header, cfg).expect("creating the recording");
        self.recording = Some((path, writer));
    }

    /// The model a replay of the recording shows at its end, and the
    /// keyframes the replay could start from.
    pub fn replayed(&mut self) -> (Model, usize) {
        let (path, writer) = self.recording.take().expect("recording");
        writer.finish().expect("closing the recording");
        let reader = mlv_format::Reader::open(&path).expect("opening the recording");
        let keyframes = reader.chunks().iter().filter(|c| c.kind == mlv_format::ChunkKind::Keyframe).count();
        let mut player = mlv_format::Player::new(reader);
        player.seek_index(player.total_events()).expect("replaying to the end");
        let model = player.model().clone();
        let _ = std::fs::remove_file(&path);
        (model, keyframes)
    }

    /// Where the model has never known what is mapped (see
    /// `Reconciler::unknown`).
    pub fn unknown(&self) -> &[(u64, u64)] {
        self.rec.unknown()
    }

    pub fn feed(&mut self, events: Vec<Event>, flush: bool) {
        self.events += events.len();
        self.calls += events.iter().filter(|e| matches!(e.body, Body::Alloc { .. } | Body::Free { .. })).count();
        self.reports += events.iter().filter(|e| matches!(e.body, Body::TracerCost { .. })).count();
        let mut released = Vec::new();
        self.seq.push_batch(events, monotonic_ns(), &mut released);
        if flush {
            self.seq.flush(&mut released);
        } else {
            self.seq.release(monotonic_ns(), &mut released);
        }
        let mut out = Vec::new();
        released.into_iter().for_each(|e| self.rec.pass(e, &mut out));
        self.history
            .extend(out.iter().filter(|e| e.body.changes_vmas() || matches!(e.body, Body::Synced { .. })).cloned());
        for e in out {
            let fork = match &e.body {
                Body::Fork { child, .. } if self.snapshot_forks && !self.model.children().lists(*child) => Some(*child),
                _ => None,
            };
            let (tid, ts) = (e.tid, e.ts_ns);
            if let Some((_, w)) = &mut self.recording {
                w.push(e.clone()).expect("recording an event");
            }
            self.model.apply(e);
            if let Some(child) = fork {
                self.forks.push((child, self.model.inherit(child, tid, ts)));
            }
        }
    }

    /// Processes what arrives during `time` (stack pointer samples and
    /// memory counters keep arriving even when the target is quiet), then
    /// releases everything the sequencer holds. Panics on a tracer warning.
    pub fn settle(&mut self, rx: &Receiver<Message>, time: Duration) {
        self.pump(rx, time);
        self.feed(Vec::new(), true);
    }

    /// As [`Pipeline::settle`], for a program that is quiet, but until all has come: no
    /// allocation or free arrived during a whole `time`, and the stack of each live block
    /// has its names. A slow machine needs seconds for that.
    pub fn settle_all(&mut self, rx: &Receiver<Message>, time: Duration) {
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        loop {
            let before = self.calls;
            self.pump(rx, time);
            let heap = self.model.heap();
            let named = heap.allocations().all(|(_, al)| heap.stack(al.stack).is_none_or(|s| s.is_named()));
            if (named && self.calls == before) || std::time::Instant::now() > deadline {
                break;
            }
        }
        self.feed(Vec::new(), true);
    }

    /// As [`Pipeline::settle_all`], for a program with the agent, and until the agent's next
    /// report has come. It makes one each second, with the calls that it dropped and its
    /// cost: without it, a test would find no losses because it looks too early.
    pub fn settle_agent(&mut self, rx: &Receiver<Message>, time: Duration) {
        self.settle_all(rx, time);
        let before = self.reports;
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        while self.reports == before {
            assert!(std::time::Instant::now() < deadline, "the agent made no report");
            self.pump(rx, Duration::from_millis(50));
        }
        self.feed(Vec::new(), true);
    }

    /// Processes what arrives during `time`, keeping in the sequencer what
    /// is younger than its window, as memlive does while the target runs.
    /// Sources with several rings (the agent has one per thread) deliver
    /// events out of order across rings; only the window sorts them.
    pub fn pump(&mut self, rx: &Receiver<Message>, time: Duration) {
        let end = std::time::Instant::now() + time;
        while let Some(left) = end.checked_duration_since(std::time::Instant::now()) {
            match rx.recv_timeout(left) {
                Ok(Message::Events(batch)) => {
                    if let Some(w) = said_besides(&batch, &self.expected) {
                        panic!("tracer warning: {w}");
                    }
                    self.feed(batch, false)
                }
                Ok(Message::Warning(w)) => panic!("tracer warning: {w}"),
                Ok(Message::KeyframeWanted(_)) => {}
                Err(_) => break,
            }
        }
        self.feed(Vec::new(), false);
    }
}

/// What a collector said in `batch`, a warning or its failure, which a test
/// takes for a failure unless it expects it. A warning about a mistake in the
/// kernel that the tests run on is left out, and so is one that memlive gives
/// for every C++ program on a processor that signs return addresses.
pub fn said(batch: &[Event]) -> Option<String> {
    said_besides(batch, &[])
}

/// As [`said`], besides the messages that begin with one of `expected`.
fn said_besides(batch: &[Event], expected: &[&str]) -> Option<String> {
    let of_the_machine = |text: &str| {
        mlv_trace::sandbox::warning().as_deref() == Some(text)
            || mlv_trace::signs_return_addresses() && text.starts_with(mlv_trace::operators::WOULD_END)
    };
    let is_expected = |text: &str| expected.iter().any(|expected| text.starts_with(expected));
    batch.iter().find_map(|e| match &e.body {
        Body::Warning { text, .. } if of_the_machine(text) || is_expected(text) => None,
        Body::Warning { text, .. } | Body::Fault { text, .. } => Some(text.to_string()),
        _ => None,
    })
}

/// How long a storm of the testbed runs: `seconds`, times MLV_STORM_SCALE
/// on a slow machine (the emulated arm64 one runs it about a tenth as fast,
/// and starts eBPF tracing in seconds).
#[allow(dead_code, reason = "not every test that includes this module runs a storm")]
pub fn storm_seconds(seconds: u64) -> String {
    let scale = std::env::var("MLV_STORM_SCALE").ok().and_then(|s| s.parse::<u64>().ok()).unwrap_or(1).max(1);
    (seconds * scale).to_string()
}

/// The `memlive` binary of this build, in the target directory the test
/// runs from, so that a test runs the code memlive itself runs. One older
/// than the sources would test other code: building it is the caller's
/// part (`cargo build --release`).
pub fn memlive() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    let found = exe
        .ancestors()
        .map(|d| d.join("memlive"))
        .find(|p| p.is_file())
        .expect("no memlive binary in this build's target directory: build it first (cargo build --release)");
    let built = found.metadata().unwrap().modified().unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    // The sources the binary is built from: all but those of the crates only
    // tests use, this one and mlv-testkit.
    let mut dirs = vec![root.join("src")];
    let crates = std::fs::read_dir(root.join("crates")).unwrap().flatten().map(|e| e.path());
    dirs.extend(crates.filter(|c| !c.ends_with("mlv-testbed") && !c.ends_with("mlv-testkit")).map(|c| c.join("src")));
    let mut newest = None;
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let t = entry.metadata().unwrap().modified().unwrap();
                if newest.as_ref().is_none_or(|(n, _)| t > *n) {
                    newest = Some((t, path));
                }
            }
        }
    }
    if let Some((t, path)) = newest {
        assert!(
            built >= t,
            "{} is older than {}: build it first (cargo build --release)",
            found.display(),
            path.display()
        );
    }
    found
}
