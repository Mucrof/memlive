//! `memlive view`: the viewer's side. It runs the interface on what serve
//! sends, and asks serve for what only the collector can do.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use mlv_core::contents::CaptureRequest;
use mlv_core::focus::Focus;
use mlv_core::leaks::KnownHeap;
use mlv_core::leaks::moment::HeapAsker;
use mlv_core::pointers::{PointerScanner, Pointers, Reachability};
use mlv_core::ripples::{LiveBlocks, Progress, RippleReader, Ripples};
use mlv_core::search::{ContentSearcher, Pattern, Step};
use mlv_core::{Message, Model};
use mlv_format::Recorder;
use mlv_format::wire::{self, Hello, NoGreeting, Reply, Request, ToServer, ToViewer};
use mlv_tui::{App, TargetSummary};

use crate::monotonic_ns;
use crate::record::{Kept, finish_recording, record_path_for, start_recording, without_recording};
use crate::remote::carrier::Carrier;
use crate::remote::memory::RemoteMemory;
use crate::remote::{Reached, described, lock};
use crate::rewind::Buffers;

/// Why no answer comes once the connection closed.
pub(super) const GONE: &str = "memlive serve has ended";

/// The viewer's end of the connection: sends requests and hands each
/// reply to the caller waiting for it.
pub(super) struct Client {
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

    /// Sends the request `make(id)` about `pid`: its id, and where its reply
    /// comes, or the end of that once the connection closes.
    pub(super) fn begin(
        &self,
        pid: u32,
        make: impl FnOnce(u64) -> Request,
    ) -> Result<(u64, mpsc::Receiver<Reply>), String> {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel();
        match lock(&self.waiting).as_mut() {
            Some(waiting) => waiting.insert(id, tx),
            None => return Err(GONE.into()),
        };
        if !self.ask(pid, make(id)) {
            self.forget(id);
            return Err(GONE.into());
        }
        Ok((id, rx))
    }

    /// Nobody waits for the reply to request `id` any more.
    fn forget(&self, id: u64) {
        if let Some(waiting) = lock(&self.waiting).as_mut() {
            waiting.remove(&id);
        }
    }

    /// Sends the request `make(id)` about `pid` and waits for its reply,
    /// at most `timeout`, and no longer than the connection lasts.
    fn call(&self, pid: u32, make: impl FnOnce(u64) -> Request, timeout: Duration) -> Result<Reply, String> {
        let (id, rx) = self.begin(pid, make)?;
        rx.recv_timeout(timeout).map_err(|e| {
            self.forget(id);
            match e {
                mpsc::RecvTimeoutError::Timeout => "memlive serve did not answer in time".to_string(),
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

    /// Closes the connection, as the viewer does when it quits.
    #[cfg(test)]
    pub(super) fn shut(&self) {
        let _ = lock(&self.writer).shutdown(std::net::Shutdown::Both);
    }
}

/// Pointer scans, done by the collector.
struct RemotePointers(Arc<Client>, u32);

/// Scans stop the program and read all of its memory: give them time.
const SCAN_TIMEOUT: Duration = Duration::from_secs(120);

impl PointerScanner for RemotePointers {
    fn who_points(&self, start: u64, end: u64, limit: usize) -> Result<Pointers, String> {
        let limit = limit as u32;
        match self.0.call(self.1, |id| Request::WhoPoints { id, start, end, limit }, SCAN_TIMEOUT)? {
            Reply::Pointers(r) => r,
            _ => Err("memlive serve sent an unexpected answer".into()),
        }
    }

    /// Among the blocks that serve's model has, which is nearer to the program
    /// than this one. Where that knows none by the program's calls, serve walks the
    /// heap, and the walk comes here with the program's events.
    fn reachability(&self, heap: &KnownHeap, asker: Option<&HeapAsker>) -> Result<Reachability, String> {
        let found = match self.0.call(self.1, |id| Request::Reach { id }, SCAN_TIMEOUT)? {
            Reply::Reach(r) => r?,
            _ => return Err("memlive serve sent an unexpected answer".into()),
        };
        if let Some(asker) = asker.filter(|_| !heap.traced) {
            asker.wait_for_walk(found.at_ns);
        }
        Ok(found)
    }
}

/// Contents looked for by the collector, and pointers followed there.
struct RemoteContents(Arc<Client>, u32);

impl ContentSearcher for RemoteContents {
    fn look(&self, what: &Pattern, from: u64, limit: usize) -> Result<Step, String> {
        let (what, limit) = (what.clone(), limit as u32);
        match self.0.call(self.1, |id| Request::Search { id, what, from, limit }, SCAN_TIMEOUT)? {
            Reply::Found(r) => r,
            _ => Err("memlive serve sent an unexpected answer".into()),
        }
    }
}

impl RippleReader for RemoteContents {
    /// Among the blocks that serve's model has. How far it has come is not known
    /// here, and it goes on to its end if it is given up.
    fn ripples(&self, _: &LiveBlocks, start: u64, end: u64, _: &Progress) -> Result<Ripples, String> {
        match self.0.call(self.1, |id| Request::Ripples { id, start, end }, SCAN_TIMEOUT)? {
            Reply::Ripples(Ok(found)) => match found.check() {
                Ok(()) => Ok(found),
                Err(why) => Err(format!("memlive serve sent {why}")),
            },
            Reply::Ripples(refused) => refused,
            _ => Err("memlive serve sent an unexpected answer".into()),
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
    /// How the collector is reached, for Help: " through ssh", or nothing.
    through: String,
    /// The collector's clock less the viewer's (on another machine).
    offset: i128,
    focuses: Focuses,
    /// `--record`, and `--no-dvr`, as for `run`.
    record: Option<PathBuf>,
    no_dvr: bool,
    rewind_limit: Option<u64>,
    /// The rewind buffers of the sessions.
    buffers: Buffers,
    /// Each session's recording, by pid, finished when the viewer quits or
    /// when the session is dropped.
    recordings: Vec<SessionRecording>,
    /// Recordings of dropped sessions, being finished.
    finishing: Vec<std::thread::JoinHandle<Option<Kept>>>,
    /// The children that the interface follows and whose streams have not arrived yet.
    starting: HashSet<u32>,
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
            events: format!("{} · served{}", p.events, self.through),
            parent: p.parent,
            // The collector's machine, which the recording describes.
            arch: p.arch.clone(),
            page_size: p.page_size,
            // It does not say which boot that is.
            boot: String::new(),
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
        let app = app.with_symbols(Arc::new(mlv_trace::inspect::ElfSymbols::of_served(pid)));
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
            app = app.with_memory(Box::new(RemoteMemory::new(self.client.clone(), pid)));
            app = app.with_contents(Arc::new(RemoteContents(self.client.clone(), pid)));
            app = app.with_ripples(Arc::new(RemoteContents(self.client.clone(), pid)));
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
        let size = self.buffers.next(self.rewind_limit);
        let (rx, recorder, limit) =
            start_recording(&target, record.as_ref(), size, collected, &mut app, marks_tx, model)?;
        self.buffers.add(pid, limit, recorder.as_ref());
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
        self.buffers.remove(pid);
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
        self.ctx.starting.insert(child);
    }

    fn decline(&mut self, child: u32) {
        self.ctx.client.send(&ToServer::Decline(child));
    }

    fn started(&mut self) -> Vec<(u32, Result<mlv_tui::sessions::Session, String>)> {
        let mut out = Vec::new();
        while let Ok((pid, arrived)) = self.arrived.try_recv() {
            self.ctx.starting.remove(&pid);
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

/// The collector's greeting, read first from `stream`, or why there is none to
/// go on with.
fn greeting(stream: &UnixStream, carrier: Option<&Carrier>) -> Result<Hello> {
    let hello = match (wire::read_greeting(&mut &*stream), carrier) {
        (Ok(ToViewer::Hello(hello)), _) => hello,
        // Refused, with why: serve has as many viewers as it serves.
        (Ok(ToViewer::Warning { text, .. }), _) => bail!("{}", mlv_core::text::printable(&text)),
        (Ok(_), _) => bail!("memlive serve did not answer as expected"),
        (Err(NoGreeting::Closed(_)), Some(carrier)) => return Err(carrier.ended_early()),
        (Err(NoGreeting::Closed(e)), None) => {
            let what = "cannot read the answer of memlive serve (only the user who started it, and root, can connect)";
            return Err(anyhow::Error::new(e).context(what));
        }
        (Err(NoGreeting::NotServe(start)), _) => bail!("{}", not_serve(stream, start, carrier)),
    };
    if hello.version != wire::VERSION {
        let older = if hello.version < wire::VERSION { "the other side" } else { "this side" };
        bail!(
            "the two sides have different versions of memlive. The other side uses version {} of the protocol, this \
             side version {}. Install the same memlive on both sides ({older} is older. This side is memlive {}, \
             built from commit {})",
            hello.version,
            wire::VERSION,
            env!("CARGO_PKG_VERSION"),
            env!("MEMLIVE_COMMIT")
        );
    }
    Ok(hello)
}

/// What to say when something other than a collector answers, which wrote
/// `start` first: the line it begins with, as far as it comes soon.
fn not_serve(stream: &UnixStream, mut start: Vec<u8>, carrier: Option<&Carrier>) -> String {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
    let _ = stream.take(1 << 10).read_to_end(&mut start);
    let text = String::from_utf8_lossy(&start);
    let line = text.lines().find(|line| !line.trim().is_empty()).unwrap_or(&text);
    let wrote = mlv_core::text::printable(&line.chars().take(300).collect::<String>()).into_owned();
    match carrier {
        Some(carrier) => format!(
            "{} did not return an answer from `memlive serve --stdio`. The output starts with: {wrote}\nIf a startup \
             file of the shell there (such as .bashrc) prints this, change it so that it only prints in a terminal",
            carrier.name()
        ),
        None => format!("the program that listens there is not `memlive serve`. It answered: {wrote}"),
    }
}

/// `memlive view`: shows what a collector serves, each process in a session of
/// its own (`P` switches), recorded as `run` records.
pub fn view(serve: Reached, record: Option<PathBuf>, no_dvr: bool, rewind_limit: Option<u64>) -> Result<()> {
    // Before serve starts a program for this viewer.
    if let Some(path) = &record {
        crate::record::check_recording_path(path)?;
    }
    // The socket is there for `Reached::Found` alone.
    let (carrier, stream, found): (_, _, Option<PathBuf>) = match serve {
        Reached::At(socket) => {
            let stream =
                UnixStream::connect(socket).with_context(|| format!("cannot connect to {}", socket.display()))?;
            (None, stream, None)
        }
        #[cfg(target_os = "linux")]
        Reached::Found => {
            let (stream, socket) = crate::remote::found::connect()?;
            (None, stream, Some(socket))
        }
        #[cfg(not(target_os = "linux"))]
        Reached::Found => bail!(
            "`memlive serve` only runs on Linux. To watch a program on another machine, run: memlive view -- ssh HOST \
             memlive serve --stdio PID"
        ),
        Reached::By(command) => {
            let (carrier, stream) = Carrier::start(command)?;
            (Some(carrier), stream, None)
        }
    };
    let hello = greeting(&stream, carrier.as_ref());
    let hello = match &found {
        Some(socket) => hello.with_context(|| format!("cannot show the session at {}", socket.display()))?,
        None => hello?,
    };
    // Before serve starts a program, and after what a command that failed says.
    mlv_tui::check_terminal()?;
    // The present is the collector's: on another machine, its clock differs
    // from ours by this much.
    let offset = hello.monotonic_ns as i128 - monotonic_ns() as i128;
    let mut reader = stream.try_clone()?;
    // A collector that is gone already shows as the next frame is read.
    let _ = wire::write_frame(&mut &stream, &wire::go_ahead());
    // The processes served now, the target first, each with its stream.
    // The collector joins this viewer to each in turn, so the stream of a
    // process joined first can send frames before the next process is
    // announced: those are kept, and routed first once routing starts.
    let routes: Routes = Arc::default();
    let mut initial = Vec::new();
    let mut early = Vec::new();
    while initial.len() < hello.processes as usize {
        let frame = match (wire::read_frame::<ToViewer>(&mut reader), &carrier) {
            (Err(e), Some(carrier)) if e.kind() != std::io::ErrorKind::InvalidData => return Err(carrier.ended_early()),
            (frame, _) => frame.context("cannot read which process memlive serve collects from")?,
        };
        match frame {
            ToViewer::Process(p) => {
                let (tx, rx) = mlv_core::pipeline();
                lock(&routes).insert(p.pid, tx);
                initial.push((p, rx));
            }
            frame @ (ToViewer::Events { .. } | ToViewer::Warning { .. }) if !initial.is_empty() => early.push(frame),
            // It could not collect, and says why.
            ToViewer::Warning { text, .. } => bail!("{}", mlv_core::text::printable(&text)),
            _ => bail!("memlive serve did not say which process it collects from"),
        }
    }
    if let (Some(socket), Some((p, _))) = (&found, initial.first()) {
        say!("watching {} through {}", described(p.pid, &p.cmdline), socket.display());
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
        let command = carrier.as_ref().map(Carrier::running);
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
            let text = match command {
                _ if end.kind() == std::io::ErrorKind::InvalidData => {
                    format!("memlive serve sent data that this viewer cannot read ({end})")
                }
                Some(command) => format!("the connection to memlive serve was lost ({})", command.how_it_ended()),
                None => "memlive serve has ended".into(),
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
    let mut ctx = ViewContext {
        client: client.clone(),
        through: carrier.as_ref().map(|c| format!(" through {}", c.name())).unwrap_or_default(),
        offset,
        focuses: Arc::default(),
        record,
        no_dvr,
        rewind_limit,
        buffers: Buffers::default(),
        recordings: Vec::new(),
        finishing: Vec::new(),
        starting: HashSet::new(),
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
    if let Some(carrier) = &carrier {
        carrier.quiet();
    }
    // From here on a signal to end leaves as quitting does. Until here, while
    // a command asks for a password, say, it ends the viewer at once.
    #[cfg(feature = "collect")]
    crate::signals::leave_on(&mlv_tui::LEAVE, &[libc::SIGTERM, libc::SIGHUP, libc::SIGINT]);
    let held = if hello.follows {
        let mut follow = RemoteFollow { ctx: &mut ctx, arrived };
        mlv_tui::run_holding(procs, Some(&mut follow))
    } else {
        mlv_tui::run_holding(procs, None)
    };
    done.store(true, Ordering::Relaxed);
    // Closing the connection ends the reader, and with the senders of the
    // routes, the streams the recorders read: they finish their files.
    let _ = stream.shutdown(std::net::Shutdown::Both);
    lock(&routes).clear();
    let late = ctx.record.as_ref().map_or(0, |_| ctx.starting.len());
    let kept = ctx.finish();
    // What the programs left in their heaps, and the copies saved with
    // Ctrl+S, told once the terminal is given back. That waits for a terminal
    // that has stopped reading, as the program at the other end would for a
    // connection still open.
    let (result, ends) = match held {
        Ok(mut stopping) => (stopping.result.take().unwrap_or(Ok(())), std::mem::take(&mut stopping.ends)),
        Err(e) => (Err(e), Vec::new()),
    };
    #[cfg(feature = "collect")]
    crate::signals::end_at_once(&[libc::SIGTERM, libc::SIGHUP]);
    if let Some(carrier) = &carrier {
        carrier.speak();
    }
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
        say!("To replay them together: memlive replay {}", files.join(" "));
    }
    if late > 0 {
        say!("{}", without_recording(late));
    }
    if let Some(carrier) = &carrier {
        carrier.finish();
    }
    result
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// How long a test waits for serve, to listen or to send a frame: a
    /// test that fails then fails, rather than waiting for ever.
    const PATIENCE: Duration = Duration::from_secs(60);

    /// A viewer's end of a connection, with its reader as in `view`, which
    /// reads until the connection closes; and the collector's end.
    pub(in crate::remote) fn connected() -> (Arc<Client>, std::thread::JoinHandle<()>, UnixStream) {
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
        assert_eq!(client.call(7, read, PATIENCE), Err("memlive serve has ended".to_string()));
        assert!(asked.elapsed() < PATIENCE / 2, "waited {:?}", asked.elapsed());
        assert!(matches!(collector.join().unwrap(), ToServer::For { pid: 7, request: Request::Read { .. } }));
        reader.join().unwrap();
        assert_eq!(client.call(7, read, PATIENCE), Err("memlive serve has ended".to_string()));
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
        assert_eq!(searcher.look(&what, 0, 1), Err("memlive serve has ended".into()));
    }

    /// Pointers are followed by the collector. What it sends is looked at before
    /// it is drawn.
    #[test]
    fn pointers_are_followed_by_the_collector() {
        let (client, reader, mut theirs) = connected();
        let reached = |start, step| mlv_core::ripples::Reached { start, end: start + 32, step };
        let of = |blocks: &[_]| Ripples { at_ns: 5, blocks: blocks.to_vec(), ..Ripples::default() };
        let found = of(&[reached(0x1000, 1), reached(0x2000, 0)]);
        let nonsense = of(&[reached(0x1000, 1000), reached(0x2000, 0)]);
        let answers = [Ok(found.clone()), Ok(nonsense), Err("the program has ended".to_string())];
        let collector = std::thread::spawn(move || {
            for answer in answers {
                let ToServer::For { pid: 7, request } = wire::read_request(&mut theirs).unwrap() else { panic!() };
                let Request::Ripples { id, start: 0x2000, end: 0x2020 } = request else { panic!("{request:?}") };
                wire::write_frame(&mut theirs, &ToViewer::Reply { id, reply: Reply::Ripples(answer) }).unwrap();
            }
        });
        let remote = RemoteContents(client, 7);
        let ask = || remote.ripples(&LiveBlocks::default(), 0x2000, 0x2020, &Progress::default());
        assert_eq!(ask(), Ok(found));
        assert_eq!(ask(), Err("memlive serve sent blocks that make no sense".into()));
        assert_eq!(ask(), Err("the program has ended".into()));
        collector.join().unwrap();
        reader.join().unwrap();
    }

    /// A child whose stream has not arrived when the viewer ends has no recording, and
    /// the viewer says so. The interface tells of one that serve could not follow.
    #[test]
    fn the_children_that_have_not_arrived_are_known() {
        use mlv_tui::Follow;
        let (client, reader, theirs) = connected();
        let mut ctx = ViewContext {
            client,
            through: String::new(),
            offset: 0,
            focuses: Arc::default(),
            record: None,
            no_dvr: true,
            rewind_limit: None,
            buffers: Buffers::default(),
            recordings: Vec::new(),
            finishing: Vec::new(),
            starting: HashSet::new(),
        };
        let (arrives, arrived) = mpsc::channel();
        let mut follow = RemoteFollow { ctx: &mut ctx, arrived };
        follow.follow(5, 1, "early", None);
        follow.follow(6, 1, "late", None);
        arrives.send((5, Err("it has ended".to_string()))).unwrap();
        assert_eq!(follow.started().len(), 1);
        assert_eq!(ctx.starting, HashSet::from([6]));
        drop(theirs);
        reader.join().unwrap();
    }

    /// A mark serve could not set is kept, as a warning of the interface,
    /// at the time of the process's latest event; serve's other warnings,
    /// and a refused mark before any event, are shown and not kept.
    #[test]
    fn a_mark_serve_could_not_set_is_kept_as_the_interfaces_warning() {
        let refused = format!("{}: memlive serve is still catching up with the program", mlv_core::MARK_NOT_SET);
        let kept = from_serve(refused.clone(), Some(42));
        assert_eq!(kept, Message::warning(42, mlv_core::Collector::Interface, refused.clone()));
        let Message::Events(events) = kept else { unreachable!() };
        let mut model = Model::default();
        model.apply_ref(&events[0]);
        assert_eq!(model.ledger().message_count(), 1);
        assert_eq!(model.ledger().notes()[0].kind, mlv_core::ledger::NoteKind::Warning(mlv_core::Collector::Interface));
        assert_eq!(from_serve(refused.clone(), None), Message::Warning(refused));
        let not_kept =
            format!("{} at mark 1: memlive serve is still copying the last contents", mlv_core::contents::NOT_KEPT);
        assert_eq!(from_serve(not_kept.clone(), Some(42)), Message::Warning(not_kept));
    }
}
