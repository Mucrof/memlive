//! `memlive view`: the viewer's side. It runs the interface on what serve
//! sends, and asks serve for what only the collector can do.

use std::collections::HashMap;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use mlv_core::contents::CaptureRequest;
use mlv_core::focus::Focus;
use mlv_core::memory::MemoryReader;
use mlv_core::pointers::{PointerHit, PointerScanner, Reachability};
use mlv_core::search::{ContentSearcher, Pattern, Step};
use mlv_core::{Message, Model};
use mlv_format::Recorder;
use mlv_format::wire::{self, Reply, Request, ToServer, ToViewer};
use mlv_tui::{App, TargetSummary};

use crate::monotonic_ns;
use crate::record::{Kept, finish_recording, record_path_for, start_recording};
use crate::remote::lock;
use crate::rewind::RewindSize;

/// The viewer's end of the connection: sends requests and hands each
/// reply to the caller waiting for it.
struct Client {
    writer: Mutex<UnixStream>,
    next: AtomicU64,
    /// The callers waiting for a reply, by request; `None` once the
    /// connection closed, when no reply can come any more.
    waiting: Mutex<Option<HashMap<u64, mpsc::Sender<Reply>>>>,
}

impl Client {
    fn send(&self, r: &ToServer) -> bool {
        wire::write_frame(&mut *lock(&self.writer), r).is_ok()
    }

    fn ask(&self, pid: u32, request: Request) -> bool {
        self.send(&ToServer::For { pid, request })
    }

    /// Sends the request `make(id)` about `pid` and waits for its reply,
    /// at most `timeout`, and no longer than the connection lasts.
    fn call(&self, pid: u32, make: impl FnOnce(u64) -> Request, timeout: Duration) -> Result<Reply, String> {
        const GONE: &str = "the collector is gone";
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel();
        match lock(&self.waiting).as_mut() {
            Some(waiting) => waiting.insert(id, tx),
            None => return Err(GONE.into()),
        };
        let forget = || {
            if let Some(waiting) = lock(&self.waiting).as_mut() {
                waiting.remove(&id);
            }
        };
        if !self.ask(pid, make(id)) {
            forget();
            return Err(GONE.into());
        }
        rx.recv_timeout(timeout).map_err(|e| {
            forget();
            match e {
                mpsc::RecvTimeoutError::Timeout => "the collector did not answer in time".to_string(),
                mpsc::RecvTimeoutError::Disconnected => GONE.to_string(),
            }
        })
    }

    fn deliver(&self, id: u64, reply: Reply) {
        if let Some(tx) = lock(&self.waiting).as_mut().and_then(|waiting| waiting.remove(&id)) {
            let _ = tx.send(reply);
        }
    }

    /// The connection closed: every caller waiting for a reply is told at
    /// once, and later ones without asking.
    fn closed(&self) {
        lock(&self.waiting).take();
    }
}

/// The hex view's memory, read by the collector.
struct RemoteMemory(Arc<Client>, u32);

impl MemoryReader for RemoteMemory {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize, String> {
        let len = buf.len() as u32;
        match self.0.call(self.1, |id| Request::Read { id, addr, len }, Duration::from_secs(2))? {
            Reply::Memory(Ok(bytes)) => {
                let n = bytes.len().min(buf.len());
                buf[..n].copy_from_slice(&bytes[..n]);
                Ok(n)
            }
            Reply::Memory(Err(e)) => Err(e),
            _ => Err("an unexpected answer from the collector".into()),
        }
    }
}

/// Pointer scans, done by the collector.
struct RemotePointers(Arc<Client>, u32);

/// Scans stop the program and read all of its memory: give them time.
const SCAN_TIMEOUT: Duration = Duration::from_secs(120);

impl PointerScanner for RemotePointers {
    fn who_points(&self, start: u64, end: u64, limit: usize) -> Result<Vec<PointerHit>, String> {
        let limit = limit as u32;
        match self.0.call(self.1, |id| Request::WhoPoints { id, start, end, limit }, SCAN_TIMEOUT)? {
            Reply::Pointers(r) => r,
            _ => Err("an unexpected answer from the collector".into()),
        }
    }

    fn reachability(&self, blocks: &[(u64, u64)]) -> Result<Reachability, String> {
        // Serve takes no more (see `wire::read_request`).
        if blocks.len() > wire::MAX_REACH_BLOCKS {
            return Err(format!(
                "a leak scan through serve takes at most {} blocks: the program has {} known",
                wire::MAX_REACH_BLOCKS,
                blocks.len()
            ));
        }
        let blocks = blocks.to_vec();
        match self.0.call(self.1, |id| Request::Reach { id, blocks }, SCAN_TIMEOUT)? {
            Reply::Reach(r) => r,
            _ => Err("an unexpected answer from the collector".into()),
        }
    }
}

/// Contents looked for by the collector.
struct RemoteContents(Arc<Client>, u32);

impl ContentSearcher for RemoteContents {
    fn look(&self, what: &Pattern, from: u64, limit: usize) -> Result<Step, String> {
        let (what, limit) = (what.clone(), limit as u32);
        match self.0.call(self.1, |id| Request::Search { id, what, from, limit }, SCAN_TIMEOUT)? {
            Reply::Found(r) => r,
            _ => Err("an unexpected answer from the collector".into()),
        }
    }
}

/// Where the reader sends each process's stream, by pid.
type Routes = Arc<Mutex<HashMap<u32, mpsc::SyncSender<Message>>>>;

/// A process the collector announced, with its stream; or why a child the
/// viewer asked for cannot be followed.
type Arrived = (u32, Result<(wire::Process, mpsc::Receiver<Message>), String>);

/// What each session shows, which the collector must know: the range on
/// screen and the heat and sharing shown, by pid.
type Focuses = Arc<Mutex<Vec<(u32, Arc<Focus>)>>>;

/// What was last sent of a session's focus.
#[derive(Default)]
struct Sent {
    range: Option<(u64, u64)>,
    heat: (bool, bool),
    sharing: bool,
}

/// A session's recording, by pid: the recorder and where it writes.
type SessionRecording = (u32, Option<Recorder>, Option<(PathBuf, bool)>);

/// What every session of the viewer shares: the connection, the clock,
/// and how to record.
struct ViewContext {
    client: Arc<Client>,
    /// The collector's clock less the viewer's (on another machine).
    offset: i128,
    focuses: Focuses,
    /// `--record`, and `--no-dvr`, as for `run`.
    record: Option<PathBuf>,
    no_dvr: bool,
    rewind_limit: Option<u64>,
    /// The limits of the sessions' rewind buffers and how much each holds:
    /// a new buffer takes its share of what they leave (see
    /// [`RewindSize::sharing`]).
    buffers: Vec<(u64, Arc<mlv_format::recorder::RecordingStats>)>,
    /// Each session's recording, by pid, finished when the viewer quits or
    /// when the session is dropped.
    recordings: Vec<SessionRecording>,
    /// Recordings of dropped sessions, being finished.
    finishing: Vec<std::thread::JoinHandle<Option<Kept>>>,
}

impl ViewContext {
    /// A session for a process the collector serves, from the model it
    /// sent, with the requests it can answer.
    fn open(&mut self, p: wire::Process, collected: mpsc::Receiver<Message>) -> Result<mlv_tui::sessions::Session> {
        let pid = p.pid;
        let target = TargetSummary {
            pid,
            name: p.name.clone(),
            cmdline: p.cmdline.clone(),
            launched: p.launched,
            residency: p.residency.clone(),
            events: format!("{} · served", p.events),
            parent: p.parent,
            // The collector's machine, which the recording describes.
            arch: p.arch.clone(),
            page_size: p.page_size,
        };
        let model = match p.model.is_empty() {
            true => None,
            false => {
                // This session's recording numbers its events from here.
                let mut m = wire::decode_model(&p.model)?;
                m.restart_count();
                Some(m)
            }
        };
        let offset = self.offset;
        let clock = move || (monotonic_ns() as i128 + offset).max(0) as u64;
        let focus = Arc::new(Focus::default());
        lock(&self.focuses).push((pid, focus.clone()));
        let app = App::new(target.clone()).with_clock(clock).with_focus(focus);
        // `g` finds functions by name in the program's files, which are
        // there only when serve runs on this machine.
        #[cfg(feature = "collect")]
        let app = app.with_symbols(Arc::new(mlv_trace::inspect::ElfSymbols::of_process(pid)));
        let mut app = app;
        // memlive's own footprint shown is the viewer's: the collectors run
        // in serve.
        app.served = true;
        // A viewer that connects after collection began, and a child
        // followed from its fork, start from the collector's model.
        if let Some(m) = &model {
            app = app.with_model(m.clone());
        }
        if p.memory {
            app = app.with_memory(Box::new(RemoteMemory(self.client.clone(), pid)));
            app = app.with_contents(Arc::new(RemoteContents(self.client.clone(), pid)));
        }
        // Marks go into the collector's stream, and come back in it.
        let (marks_tx, marks_rx) = mlv_core::pipeline();
        let client = self.client.clone();
        std::thread::spawn(move || {
            for m in marks_rx {
                if let Message::Events(events) = m {
                    for e in events {
                        client.ask(pid, Request::Mark(e));
                    }
                }
            }
        });
        let record = record_path_for(self.record.as_ref(), self.no_dvr, pid, p.parent);
        let size = RewindSize::sharing(self.rewind_limit, &self.buffers);
        let (rx, recorder, limit) =
            start_recording(&target, record.as_ref(), size, collected, &mut app, marks_tx, model)?;
        if let (Some(limit), Some(r)) = (limit, &recorder) {
            self.buffers.push((limit, r.stats()));
        }
        self.recordings.push((pid, recorder, record));
        if p.walker {
            // W only: serve walks within its budget, and the wire has no
            // way to ask for a walk of the whole heap.
            let (walk_tx, walk_rx) = mpsc::sync_channel::<mlv_core::walk::WalkBound>(1);
            let client = self.client.clone();
            std::thread::spawn(move || {
                for _ in walk_rx {
                    client.ask(pid, Request::Walk);
                }
            });
            app = app.with_heap_walker(walk_tx, false);
        }
        if p.pointers {
            app = app.with_pointer_scanner(Arc::new(RemotePointers(self.client.clone(), pid)));
        }
        if p.capture {
            let (capture_tx, capture_rx) = mpsc::sync_channel::<CaptureRequest>(4);
            let client = self.client.clone();
            std::thread::spawn(move || {
                for req in capture_rx {
                    client.ask(pid, Request::Capture(req));
                }
            });
            app = app.with_capturer(capture_tx);
        }
        Ok((app, rx))
    }

    /// Finishes the recording of `pid`'s session, in the background.
    fn drop_session(&mut self, pid: u32) {
        lock(&self.focuses).retain(|(p, _)| *p != pid);
        if let Some(i) = self.recordings.iter().position(|r| r.0 == pid) {
            let (_, recorder, record) = self.recordings.remove(i);
            self.finishing.push(std::thread::spawn(move || finish_recording(recorder, record)));
        }
    }

    /// Finishes every recording; returns those kept.
    fn finish(self) -> Vec<Kept> {
        let mut kept: Vec<Kept> =
            self.recordings.into_iter().filter_map(|(_, r, rec)| finish_recording(r, rec)).collect();
        kept.extend(self.finishing.into_iter().filter_map(|t| t.join().ok().flatten()));
        kept
    }
}

/// Follows children through the collector: the interface asks for each
/// child it sees in its parent's stream, as it asks its own collectors
/// without serve, and the collector serves the child's stream once it
/// collects from it.
struct RemoteFollow<'a> {
    ctx: &'a mut ViewContext,
    arrived: mpsc::Receiver<Arrived>,
}

impl mlv_tui::Follow for RemoteFollow<'_> {
    fn follow(&mut self, child: u32, parent: u32, _name: &str, _inherited: Option<Model>) {
        // The collector keeps its own copy of the parent's model at the
        // fork, which the child's session starts from.
        self.ctx.client.send(&ToServer::Follow { child, parent });
    }

    fn decline(&mut self, child: u32) {
        self.ctx.client.send(&ToServer::Decline(child));
    }

    fn started(&mut self) -> Vec<(u32, Result<mlv_tui::sessions::Session, String>)> {
        let mut out = Vec::new();
        while let Ok((pid, arrived)) = self.arrived.try_recv() {
            let session = arrived.and_then(|(p, rx)| self.ctx.open(p, rx).map_err(|e| format!("{e:#}")));
            out.push((pid, session));
        }
        out
    }

    // The collector sees a child exit and stops collecting from it.
    fn exited(&mut self, _child: u32) {}

    fn unfollow(&mut self, child: u32) {
        self.ctx.client.send(&ToServer::Unfollow(child));
        self.ctx.drop_session(child);
    }
}

/// What a viewer makes of serve's warning `text` about a process whose
/// latest event so far is at `latest_ns`. A mark serve could not set is a
/// warning of the interface, which said the mark was set when it asked for
/// it: kept in the session's ledger and recording as a collector's warning
/// is, with the time of the latest event, so that the stream stays in order.
/// The rest, and a refused mark before any event, are shown as they come.
fn from_serve(text: String, latest_ns: Option<u64>) -> Message {
    match latest_ns {
        Some(ts) if text.starts_with(mlv_core::MARK_NOT_SET) => {
            Message::warning(ts, mlv_core::Collector::Interface, text)
        }
        _ => Message::Warning(text),
    }
}

/// `memlive view`: shows what a collector serves on `socket`, each process
/// in a session of its own (`P` switches), recorded as `run` records.
pub fn view(socket: &Path, record: Option<PathBuf>, no_dvr: bool, rewind_limit: Option<u64>) -> Result<()> {
    let stream = UnixStream::connect(socket).with_context(|| format!("connecting to {}", socket.display()))?;
    let mut reader = stream.try_clone()?;
    let greeting = wire::read_frame::<ToViewer>(&mut reader)
        .context("reading the collector's greeting (serve admits only the user who started it, and root)")?;
    let hello = match greeting {
        ToViewer::Hello(h) => h,
        // Refused, with why: serve has as many viewers as it serves.
        ToViewer::Warning { text, .. } => bail!("{}", mlv_core::text::printable(&text)),
        _ => bail!("the collector did not greet first"),
    };
    if hello.version != wire::VERSION {
        bail!("the collector speaks protocol version {}, this viewer {}", hello.version, wire::VERSION);
    }
    // The processes served now, the target first, each with its stream.
    // The collector joins this viewer to each in turn, so the stream of a
    // process joined first can send frames before the next process is
    // announced: those are kept, and routed first once routing starts.
    let routes: Routes = Arc::default();
    let mut initial = Vec::new();
    let mut early = Vec::new();
    while initial.len() < hello.processes as usize {
        match wire::read_frame::<ToViewer>(&mut reader).context("reading what the collector serves")? {
            ToViewer::Process(p) => {
                let (tx, rx) = mlv_core::pipeline();
                lock(&routes).insert(p.pid, tx);
                initial.push((p, rx));
            }
            frame @ (ToViewer::Events { .. } | ToViewer::Warning { .. }) if !initial.is_empty() => early.push(frame),
            _ => bail!("the collector did not say what it serves"),
        }
    }
    let client = Arc::new(Client {
        writer: Mutex::new(stream.try_clone()?),
        next: AtomicU64::new(1),
        waiting: Mutex::new(Some(HashMap::new())),
    });
    // What arrives: each process's stream for its session, the children
    // asked for, and replies for their callers.
    let (arrived_tx, arrived) = mpsc::channel::<Arrived>();
    // Set once the user quit.
    let done = Arc::new(AtomicBool::new(false));
    {
        let (client, routes, done) = (client.clone(), routes.clone(), done.clone());
        std::thread::Builder::new().name("mlv-view-reader".into()).spawn(move || {
            let route = |pid: u32, message: Message| {
                let tx = lock(&routes).get(&pid).cloned();
                // A session the interface dropped reads no more.
                if let Some(tx) = tx
                    && tx.send(message).is_err()
                {
                    lock(&routes).remove(&pid);
                }
            };
            // The time of each process's latest event, which stamps the
            // warnings of serve that a session keeps.
            let mut latest: HashMap<u32, u64> = HashMap::new();
            let mut early = early.into_iter().map(Ok);
            let end = loop {
                let frame = match early.next().unwrap_or_else(|| wire::read_frame::<ToViewer>(&mut reader)) {
                    Ok(frame) => frame,
                    Err(e) => break e,
                };
                match frame {
                    ToViewer::Events { pid, events } => {
                        if let Some(ts) = events.iter().map(|e| e.ts_ns).max() {
                            let t = latest.entry(pid).or_default();
                            *t = (*t).max(ts);
                        }
                        route(pid, Message::Events(events))
                    }
                    ToViewer::Warning { pid, text } => route(pid, from_serve(text, latest.get(&pid).copied())),
                    ToViewer::Reply { id, reply } => client.deliver(id, reply),
                    ToViewer::Process(p) => {
                        let (tx, rx) = mlv_core::pipeline();
                        lock(&routes).insert(p.pid, tx);
                        let _ = arrived_tx.send((p.pid, Ok((p, rx))));
                    }
                    ToViewer::NotFollowed { pid, why } => {
                        let _ = arrived_tx.send((pid, Err(why)));
                    }
                    ToViewer::Hello(_) => {}
                }
            };
            // The connection closed: no reply will come. Or what came is not
            // to be understood, nor what comes after it.
            let _ = reader.shutdown(std::net::Shutdown::Both);
            client.closed();
            if done.load(Ordering::Relaxed) {
                return;
            }
            // Not by this viewer: what is shown is all there will be. Each
            // session keeps that as a warning, and says that it is no longer
            // live. Its stream stays open, for the recording to be saved.
            let text = match end.kind() {
                std::io::ErrorKind::InvalidData => {
                    format!("memlive serve sent what this viewer cannot read ({end})")
                }
                _ => "memlive serve went away".into(),
            };
            let text = format!("{text}: {}", mlv_core::NOTHING_MORE);
            let streams: Vec<_> = lock(&routes).iter().map(|(&pid, tx)| (pid, tx.clone())).collect();
            for (pid, tx) in streams {
                let _ = tx.send(match latest.get(&pid) {
                    Some(&ts) => Message::warning(ts, mlv_core::Collector::Interface, text.as_str()),
                    None => Message::Warning(text.clone()),
                });
            }
        })?;
    }
    // The present is the collector's: on another machine (a socket
    // forwarded over SSH), its clock differs from ours by this much.
    let offset = hello.monotonic_ns as i128 - monotonic_ns() as i128;
    let mut ctx = ViewContext {
        client: client.clone(),
        offset,
        focuses: Arc::default(),
        record,
        no_dvr,
        rewind_limit,
        buffers: Vec::new(),
        recordings: Vec::new(),
        finishing: Vec::new(),
    };
    // What each session shows, and whether it shows write or access heat,
    // go to the collector when they change.
    {
        let (focuses, client, done) = (ctx.focuses.clone(), client.clone(), done.clone());
        std::thread::Builder::new().name("mlv-view-focus".into()).spawn(move || {
            let mut sent: HashMap<u32, Sent> = HashMap::new();
            while !done.load(Ordering::Relaxed) {
                let now: Vec<(u32, Arc<Focus>)> = lock(&focuses).clone();
                for (pid, focus) in now {
                    let last = sent.entry(pid).or_default();
                    let range = focus.get();
                    if range != last.range
                        && let Some((start, end)) = range
                    {
                        if !client.ask(pid, Request::Focus { start, end }) {
                            return;
                        }
                        last.range = range;
                    }
                    let heat = (focus.heat(), focus.access_heat());
                    if heat != last.heat {
                        last.heat = heat;
                        if !client.ask(pid, Request::Heat { writes: heat.0, accesses: heat.1 }) {
                            return;
                        }
                    }
                    if focus.sharing() != last.sharing {
                        last.sharing = focus.sharing();
                        if !client.ask(pid, Request::Sharing(last.sharing)) {
                            return;
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        })?;
    }
    let mut sessions = Vec::new();
    for (p, rx) in initial {
        sessions.push(ctx.open(p, rx)?);
    }
    let procs = mlv_tui::Processes::new(sessions);
    // From here on a signal to end leaves as quitting does.
    #[cfg(feature = "collect")]
    crate::signals::leave_on(&mlv_tui::LEAVE, &[libc::SIGTERM, libc::SIGHUP, libc::SIGINT]);
    let held = if hello.follows {
        let mut follow = RemoteFollow { ctx: &mut ctx, arrived };
        mlv_tui::run_holding(procs, Some(&mut follow))
    } else {
        mlv_tui::run_holding(procs, None)
    };
    // What the programs left in their heaps, and the copies saved with
    // Ctrl+S, told once the terminal is given back.
    let (result, ends) = match held {
        Ok(mut stopping) => (stopping.result.take().unwrap_or(Ok(())), std::mem::take(&mut stopping.ends)),
        Err(e) => (Err(e), Vec::new()),
    };
    done.store(true, Ordering::Relaxed);
    // Closing the connection ends the reader, and with the senders of the
    // routes, the streams the recorders read: they finish their files.
    let _ = stream.shutdown(std::net::Shutdown::Both);
    lock(&routes).clear();
    let kept = ctx.finish();
    let heaps = mlv_tui::messages::heap_reports(&ends);
    if !heaps.is_empty() {
        say!("{}", heaps.trim_end_matches('\n'));
    }
    for k in &kept {
        say!("{}", k.report);
    }
    for line in ends.iter().flat_map(|e| &e.saved) {
        say!("{line}");
    }
    if kept.len() > 1 {
        let files: Vec<String> = kept.iter().map(|k| k.path.display().to_string()).collect();
        say!("replay them together with: memlive replay {}", files.join(" "));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How long a test waits for serve, to listen or to send a frame: a
    /// test that fails then fails, rather than waiting for ever.
    const PATIENCE: Duration = Duration::from_secs(60);

    /// A viewer's end of a connection, with its reader as in `view`, which
    /// reads until the connection closes; and the collector's end.
    fn connected() -> (Arc<Client>, std::thread::JoinHandle<()>, UnixStream) {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let client = Arc::new(Client {
            writer: Mutex::new(ours.try_clone().unwrap()),
            next: AtomicU64::new(1),
            waiting: Mutex::new(Some(HashMap::new())),
        });
        let reader = {
            let (client, mut ours) = (client.clone(), ours);
            std::thread::spawn(move || {
                while let Ok(frame) = wire::read_frame::<ToViewer>(&mut ours) {
                    if let ToViewer::Reply { id, reply } = frame {
                        client.deliver(id, reply);
                    }
                }
                client.closed();
            })
        };
        (client, reader, theirs)
    }

    /// The viewer's side never waits for a reply that cannot come: a
    /// caller returns once the connection closes, well before its time
    /// limit, and a later one at once.
    #[test]
    fn a_call_ends_when_the_connection_closes() {
        let (client, reader, theirs) = connected();
        // A collector that reads the request and goes away without an
        // answer.
        let collector = std::thread::spawn(move || {
            let mut theirs = theirs;
            wire::read_frame::<ToServer>(&mut theirs).unwrap()
        });
        let read = |id| Request::Read { id, addr: 0x1000, len: 16 };
        let asked = std::time::Instant::now();
        assert_eq!(client.call(7, read, PATIENCE), Err("the collector is gone".to_string()));
        assert!(asked.elapsed() < PATIENCE / 2, "waited {:?}", asked.elapsed());
        assert!(matches!(collector.join().unwrap(), ToServer::For { pid: 7, request: Request::Read { .. } }));
        reader.join().unwrap();
        assert_eq!(client.call(7, read, PATIENCE), Err("the collector is gone".to_string()));
    }

    /// A search for contents goes to the collector step by step, as it was asked
    /// for, and what it answers comes back.
    #[test]
    fn contents_are_looked_for_by_the_collector() {
        let (client, reader, mut theirs) = connected();
        let what = Pattern::parse("\"user=").unwrap().unwrap();
        let found = Step {
            hits: vec![mlv_core::search::Hit { at: 0x7f00_0000_02a8, len: 5 }],
            next: Some(0x7f00_0010_0000),
            read: 1 << 20,
            ..Step::default()
        };
        let answers = [Ok(found.clone()), Err("the program has ended".to_string())];
        let collector = std::thread::spawn(move || {
            let mut asked = Vec::new();
            for answer in answers {
                let ToServer::For { pid, request } = wire::read_request(&mut theirs).unwrap() else { panic!() };
                let Request::Search { id, what, from, limit } = request else { panic!("{request:?}") };
                asked.push((pid, what, from, limit));
                wire::write_frame(&mut theirs, &ToViewer::Reply { id, reply: Reply::Found(answer) }).unwrap();
            }
            asked
        });
        let searcher = RemoteContents(client, 7);
        assert_eq!(searcher.look(&what, 0, 100), Ok(found));
        assert_eq!(searcher.look(&what, 0x7f00_0010_0000, 99), Err("the program has ended".into()));
        assert_eq!(collector.join().unwrap(), [(7, what.clone(), 0, 100), (7, what.clone(), 0x7f00_0010_0000, 99)]);
        reader.join().unwrap();
        assert_eq!(searcher.look(&what, 0, 1), Err("the collector is gone".into()));
    }

    /// A mark serve could not set is kept, as a warning of the interface,
    /// at the time of the process's latest event; serve's other warnings,
    /// and a refused mark before any event, are shown and not kept.
    #[test]
    fn a_mark_serve_could_not_set_is_kept_as_the_interfaces_warning() {
        let refused = format!("{}: serve is busy catching up with the program", mlv_core::MARK_NOT_SET);
        let kept = from_serve(refused.clone(), Some(42));
        assert_eq!(kept, Message::warning(42, mlv_core::Collector::Interface, refused.clone()));
        let Message::Events(events) = kept else { unreachable!() };
        let mut model = Model::default();
        model.apply_ref(&events[0]);
        assert_eq!(model.ledger().message_count(), 1);
        assert_eq!(model.ledger().notes()[0].kind, mlv_core::ledger::NoteKind::Warning(mlv_core::Collector::Interface));
        assert_eq!(from_serve(refused.clone(), None), Message::Warning(refused));
        let not_kept = format!("{} at mark 1: still copying the one asked for before", mlv_core::contents::NOT_KEPT);
        assert_eq!(from_serve(not_kept.clone(), Some(42)), Message::Warning(not_kept));
    }
}
