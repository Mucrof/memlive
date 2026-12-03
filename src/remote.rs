//! Collecting and viewing in two processes: `sudo mviewer serve PID` runs the
//! collectors, with the privileges eBPF and ptrace need, and serves their
//! stream on a Unix socket that belongs to the user who ran sudo; `mviewer view
//! SOCKET` runs the interface as that user. The interface then has the user's
//! terminal settings and environment, and writes its rewind buffer as the user,
//! in the user's runtime directory.
//!
//! `mviewer serve -- PROGRAM` starts a program instead, without root as
//! `run` does, and the program keeps serve's terminal: an interactive program,
//! a shell or Python's prompt, is then used in one terminal and watched from
//! another.
//!
//! One connection carries several processes: with `-f`, the viewer asks serve
//! to follow each child it sees in its parent's stream, as the interface asks
//! its own collectors without serve. Serve keeps a model of each process it
//! collects from, kept up to date with what it sends, so that a viewer that
//! connects later, a second one or one that comes back, starts from the state
//! the process is in and goes on from there; the model also gives a child
//! followed from its fork its parent's memory at the fork, as the interface
//! copies it without serve.
//!
//! The protocol is `mv_format::wire`. The viewer asks the collector for
//! what only the collector can do: scan the range on screen most often,
//! collect write heat, walk the heap, read memory for the hex view, scan
//! for pointers, put the user's marks into the stream, and copy memory
//! contents to keep at a mark.

use std::collections::HashMap;
use std::ffi::OsString;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, mpsc};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use mv_core::contents::CaptureRequest;
use mv_core::focus::Focus;
use mv_core::memory::MemoryReader;
use mv_core::pointers::{PointerHit, PointerScanner, Reachability};
use mv_core::{Body, Message, Model};
use mv_format::Recorder;
use mv_format::wire::{self, Hello, Reply, Request, ToServer, ToViewer};
#[cfg(feature = "collect")]
use mv_proc::target;
use mv_tui::{App, TargetSummary};

#[cfg(feature = "collect")]
use super::{Collectors, LaunchArgs, PollArgs, ProcessMemory, ProgramIo, launched_summary, prepare_launch, summary};
use super::{
    Kept, RewindSize, finish_recording, invoking_user, monotonic_ns, record_path_for, rewind_dir, start_recording,
};
#[cfg(feature = "collect")]
use crate::family::Family;

/// Where `serve` listens unless told otherwise: the runtime directory of
/// the user mviewer works for, which only that user can enter.
pub fn default_socket(pid: u32) -> PathBuf {
    rewind_dir().join(format!("mviewer-{pid}.sock"))
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// What `serve` collects for its viewers.
#[cfg(feature = "collect")]
pub enum Served<'a> {
    /// A process that runs already.
    Running(u32, TargetSummary),
    /// A program to start once the first viewer connects, on serve's own
    /// terminal, with how to trace it.
    Started(&'a [OsString], &'a LaunchArgs),
}

/// While a program serve started runs on its terminal, Ctrl-C (and Ctrl-\)
/// are the program's: they reach serve too, being sent to the terminal's
/// whole foreground process group, and serve goes on. Once the program has
/// ended, Ctrl-C ends serve.
#[cfg(feature = "collect")]
static PROGRAM_RUNS: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "collect")]
static INTERRUPTED: AtomicBool = AtomicBool::new(false);

/// The settings of the terminal on standard input, if it is one.
#[cfg(feature = "collect")]
fn saved_terminal() -> Option<libc::termios> {
    // SAFETY: termios is plain data, which tcgetattr fills on success.
    let mut t: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: a valid descriptor number and out-parameter.
    (unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut t) } == 0).then_some(t)
}

#[cfg(feature = "collect")]
extern "C" fn on_interrupt(_: libc::c_int) {
    if !PROGRAM_RUNS.load(Ordering::Relaxed) {
        INTERRUPTED.store(true, Ordering::Relaxed);
    }
}

// ----- serve ---------------------------------------------------------------

/// A viewer connected to serve.
#[cfg(feature = "collect")]
struct Viewer {
    writer: Mutex<UnixStream>,
    /// Its connection closed: nothing more is sent to it.
    gone: AtomicBool,
}

#[cfg(feature = "collect")]
impl Viewer {
    fn send(&self, frame: &ToViewer) -> bool {
        if self.gone.load(Ordering::Relaxed) {
            return false;
        }
        let sent = wire::write_frame(&mut *lock(&self.writer), frame).is_ok();
        if !sent {
            self.gone.store(true, Ordering::Relaxed);
        }
        sent
    }
}

/// What a process's stream goes through on serve.
#[cfg(feature = "collect")]
struct Stream {
    /// Every event sent so far applied: what a viewer that joins starts
    /// from.
    model: Model,
    /// The viewers it goes to.
    viewers: Vec<Arc<Viewer>>,
    /// The model at the fork of each child collected from its fork, until
    /// a viewer follows the child or declines it.
    forks: Vec<(u32, Model)>,
}

/// What the viewers' requests reach: handles on the collectors, which are
/// dropped before the collectors stop (they wait for these channels to
/// close).
#[cfg(feature = "collect")]
struct Handles {
    focus: Arc<Focus>,
    marks: mpsc::SyncSender<Message>,
    walker: Option<mpsc::SyncSender<()>>,
    capturer: Option<mpsc::SyncSender<CaptureRequest>>,
    pointers: Option<Arc<mv_proc::pointers::ProcessPointers>>,
}

/// A process serve collects from: the target, or a child it follows.
#[cfg(feature = "collect")]
struct Process {
    pid: u32,
    target: TargetSummary,
    from_fork: bool,
    can: (bool, bool, bool),
    memory: ProcessMemory,
    handles: Mutex<Option<Handles>>,
    /// The model and the viewers under one lock: a viewer that joins gets
    /// the model, then every event after it and none twice.
    stream: Mutex<Stream>,
    collectors: Mutex<Option<Collectors>>,
    /// Its stream ended, or it exited: what collects from it was released.
    ended: AtomicBool,
    forwarder: Mutex<Option<std::thread::JoinHandle<()>>>,
}

#[cfg(feature = "collect")]
impl Process {
    /// Starts serving `c`'s stream, from `model`.
    fn spawn(
        server: &Arc<Server>,
        mut c: Collectors,
        target: TargetSummary,
        model: Model,
        from_fork: bool,
    ) -> Result<Arc<Process>> {
        let pid = target.pid;
        let collected = c.collected.take().expect("not taken yet");
        let handles = Handles {
            focus: c.focus.clone(),
            marks: c.sender(),
            walker: c.walker.as_ref().map(|w| w.requester()),
            capturer: c.capturer.as_ref().map(|k| k.requester()),
            pointers: c.pointers.clone(),
        };
        let can = (c.walker.is_some(), c.pointers.is_some(), c.capturer.is_some());
        let p = Arc::new(Process {
            pid,
            target,
            from_fork,
            can,
            memory: ProcessMemory::new(pid),
            handles: Mutex::new(Some(handles)),
            stream: Mutex::new(Stream { model, viewers: Vec::new(), forks: Vec::new() }),
            collectors: Mutex::new(Some(c)),
            ended: AtomicBool::new(false),
            forwarder: Mutex::new(None),
        });
        let (server_, p_) = (server.clone(), p.clone());
        let forwarder = std::thread::Builder::new()
            .name("mv-serve-stream".into())
            .spawn(move || forward(&server_, &p_, collected))
            .context("starting the thread that serves a stream")?;
        *lock(&p.forwarder) = Some(forwarder);
        lock(&server.processes).push(p.clone());
        Ok(p)
    }

    /// Adds `viewer` to the stream: it gets the process's description and
    /// model, then every event from there on.
    fn join(&self, viewer: &Arc<Viewer>) {
        let mut s = lock(&self.stream);
        if s.viewers.iter().any(|v| Arc::ptr_eq(v, viewer)) {
            return;
        }
        let model = if s.model.events_applied() > 0 || self.from_fork {
            wire::encode_model(&s.model).unwrap_or_default()
        } else {
            Vec::new()
        };
        let t = &self.target;
        let frame = ToViewer::Process(wire::Process {
            pid: self.pid,
            parent: t.parent,
            name: t.name.clone(),
            cmdline: t.cmdline.clone(),
            launched: t.launched,
            residency: t.residency.clone(),
            events: t.events.clone(),
            arch: t.arch.clone(),
            page_size: t.page_size,
            memory: true,
            walker: self.can.0,
            pointers: self.can.1,
            capture: self.can.2,
            model,
            from_fork: self.from_fork,
        });
        if viewer.send(&frame) {
            s.viewers.push(viewer.clone());
        }
    }

    /// The model at `child`'s fork, if one was kept.
    fn take_fork(&self, child: u32) -> Option<Model> {
        let mut s = lock(&self.stream);
        let i = s.forks.iter().position(|(c, _)| *c == child)?;
        Some(s.forks.swap_remove(i).1)
    }

    /// Answers a request of a viewer.
    fn handle(&self, viewer: &Arc<Viewer>, request: Request) {
        let handles = lock(&self.handles);
        let Some(h) = handles.as_ref() else { return };
        match request {
            Request::Focus { start, end } => h.focus.set(start, end),
            Request::Heat { writes, accesses } => {
                h.focus.set_heat(writes);
                h.focus.set_access_heat(accesses);
            }
            Request::Sharing(on) => h.focus.set_sharing(on),
            Request::Walk => {
                if let Some(w) = &h.walker {
                    let _ = w.try_send(());
                }
            }
            Request::Mark(e) => {
                let _ = h.marks.try_send(Message::Events(vec![e]));
            }
            Request::Capture(req) => {
                let refused = match &h.capturer {
                    Some(k) => k.try_send(req.clone()).err().map(|_| "still copying the one asked for before"),
                    None => Some("this collector cannot stop the program"),
                };
                if let Some(why) = refused {
                    let note = format!("{} at {}: {why}", mv_core::contents::NOT_KEPT, req.label);
                    let _ = h.marks.try_send(Message::Warning(note));
                }
            }
            Request::Read { id, addr, len } => {
                let mut buf = vec![0u8; len.min(1 << 20) as usize];
                let read = self.memory.read(addr, &mut buf).map(|n| {
                    buf.truncate(n);
                    buf
                });
                viewer.send(&ToViewer::Reply { id, reply: Reply::Memory(read) });
            }
            // Scans take a while: in threads of their own, so that focus
            // and reads go on meanwhile.
            Request::WhoPoints { id, start, end, limit } => {
                let (viewer, pointers) = (viewer.clone(), h.pointers.clone());
                std::thread::spawn(move || {
                    let hits = match &pointers {
                        Some(p) => p.who_points(start, end, limit as usize),
                        None => Err("this collector cannot stop the program".into()),
                    };
                    viewer.send(&ToViewer::Reply { id, reply: Reply::Pointers(hits) });
                });
            }
            Request::Reach { id, blocks } => {
                let (viewer, pointers) = (viewer.clone(), h.pointers.clone());
                std::thread::spawn(move || {
                    let reach = match &pointers {
                        Some(p) => p.reachability(&blocks),
                        None => Err("this collector cannot stop the program".into()),
                    };
                    viewer.send(&ToViewer::Reply { id, reply: Reply::Reach(reach) });
                });
            }
        }
    }

    /// Stops what collects from the process, keeping its stream: a child
    /// that exited (detaching takes about a second with eBPF).
    fn release(&self) {
        if !self.ended.swap(true, Ordering::Relaxed) {
            let mut c = lock(&self.collectors);
            if let Some(c) = c.as_mut() {
                c.release_target();
            }
        }
    }

    /// Stops everything, once no viewer can ask for anything more.
    fn stop(&self) {
        drop(lock(&self.handles).take());
        if let Some(c) = lock(&self.collectors).take() {
            c.stop();
        }
        if let Some(f) = lock(&self.forwarder).take() {
            let _ = f.join();
        }
    }
}

/// Sends a process's stream to its viewers, applying it to its model on
/// the way, until its collectors stop.
#[cfg(feature = "collect")]
fn forward(server: &Arc<Server>, p: &Arc<Process>, collected: mpsc::Receiver<Message>) {
    let copies = |child: u32| server.family.as_ref().is_some_and(|f| f.copies(child));
    for message in collected {
        let mut exit = None;
        let mut s = lock(&p.stream);
        let frame = match message {
            // Only a recorder without a model asks it, which serve has not.
            Message::KeyframeWanted(_) => continue,
            Message::Events(events) => {
                for e in &events {
                    // A child collected from its fork starts from its
                    // parent's model then, as the interface copies it
                    // without serve (see `App::with_fork_snapshots`).
                    let fork = match &e.body {
                        Body::Fork { child, .. }
                            if copies(*child) && !s.model.children().iter().any(|c| c.pid == *child) =>
                        {
                            Some(*child)
                        }
                        _ => None,
                    };
                    s.model.apply_ref(e);
                    if let Some(child) = fork {
                        let copy = s.model.inherit(child, e.tid, e.ts_ns);
                        // At most one copy a stream the family has open.
                        s.forks.retain(|(c, _)| copies(*c));
                        s.forks.push((child, copy));
                    }
                    if let Body::Exit(info) = &e.body {
                        exit = Some(*info);
                    }
                }
                ToViewer::Events { pid: p.pid, events }
            }
            Message::Warning(text) => ToViewer::Warning { pid: p.pid, text },
        };
        s.viewers.retain(|v| v.send(&frame));
        drop(s);
        if let Some(info) = exit {
            if p.target.parent.is_some() {
                // A child: what collects from it can go, in the background.
                let p = p.clone();
                std::thread::spawn(move || p.release());
            } else if PROGRAM_RUNS.swap(false, Ordering::Relaxed) {
                let how = match (info.code, info.signal) {
                    (Some(code), _) => format!("exited with status {code}"),
                    (_, Some(signal)) => format!("was killed by signal {signal}"),
                    _ => "ended".to_string(),
                };
                let until = if server.stay { "Ctrl-C here" } else { "the last viewer quits (or Ctrl-C here)" };
                eprintln!("{} {how}; mviewer serve goes on until {until}", p.target.name);
            }
        }
    }
}

/// Everything serve collects from, and its viewers.
#[cfg(feature = "collect")]
struct Server {
    poll: PollArgs,
    /// With -f, the streams of the target's children from their fork.
    family: Option<Arc<Family>>,
    /// Serve started the program: it may stop and read its descendants
    /// without root.
    descendants: bool,
    /// Keep collecting when the last viewer goes (`--stay`).
    stay: bool,
    processes: Mutex<Vec<Arc<Process>>>,
    /// Children being started, with the viewers that wait for them.
    pending: Mutex<HashMap<u32, Vec<Arc<Viewer>>>>,
    viewers: Mutex<Vec<Arc<Viewer>>>,
}

#[cfg(feature = "collect")]
impl Server {
    fn find(&self, pid: u32) -> Option<Arc<Process>> {
        lock(&self.processes).iter().find(|p| p.pid == pid).cloned()
    }

    /// Greets a viewer that connected and adds it to every stream.
    fn welcome(self: &Arc<Server>, stream: UnixStream) -> Result<()> {
        let viewer = Arc::new(Viewer { writer: Mutex::new(stream.try_clone()?), gone: AtomicBool::new(false) });
        let processes = lock(&self.processes).clone();
        let hello = Hello {
            version: wire::VERSION,
            monotonic_ns: monotonic_ns(),
            follows: self.family.is_some(),
            processes: processes.len() as u32,
        };
        if !viewer.send(&ToViewer::Hello(hello)) {
            bail!("the viewer went away");
        }
        for p in &processes {
            p.join(&viewer);
        }
        lock(&self.viewers).push(viewer.clone());
        let server = self.clone();
        std::thread::Builder::new().name("mv-serve-requests".into()).spawn(move || {
            let mut reader = stream;
            while let Ok(request) = wire::read_frame::<ToServer>(&mut reader) {
                server.handle(&viewer, request);
            }
            viewer.gone.store(true, Ordering::Relaxed);
            lock(&server.viewers).retain(|v| !Arc::ptr_eq(v, &viewer));
            // Children only this viewer showed and that ended can go.
            let ended: Vec<u32> = lock(&server.processes).iter().map(|p| p.pid).collect();
            for pid in ended {
                server.unfollow(&viewer, pid);
            }
        })?;
        Ok(())
    }

    fn handle(self: &Arc<Server>, viewer: &Arc<Viewer>, request: ToServer) {
        match request {
            ToServer::For { pid, request } => {
                if let Some(p) = self.find(pid) {
                    p.handle(viewer, request);
                }
            }
            ToServer::Follow { child, parent } => self.follow(viewer, child, parent),
            ToServer::Decline(child) => {
                if self.find(child).is_none() && !lock(&self.pending).contains_key(&child) {
                    if let Some(f) = &self.family {
                        f.close(child);
                    }
                    for p in lock(&self.processes).iter() {
                        p.take_fork(child);
                    }
                }
            }
            ToServer::Unfollow(child) => self.unfollow(viewer, child),
        }
    }

    /// Serves `child` to `viewer`: a child serve follows already, or one it
    /// starts following now, as the interface does without serve (see
    /// `Follower` in main.rs).
    fn follow(self: &Arc<Server>, viewer: &Arc<Viewer>, child: u32, parent: u32) {
        if let Some(p) = self.find(child) {
            p.join(viewer);
            return;
        }
        let refuse = |why: &str| viewer.send(&ToViewer::NotFollowed { pid: child, why: why.into() });
        let Some(family) = self.family.clone() else {
            refuse("mviewer serve was started without -f");
            return;
        };
        {
            let mut pending = lock(&self.pending);
            if let Some(waiting) = pending.get_mut(&child) {
                waiting.push(viewer.clone());
                return;
            }
            // Without a stream from its fork, there was no room for it:
            // starting a tracer of its own would bring back what following
            // from the fork saves.
            if !family.followable(child) {
                refuse("its parent's tracer had no room for it at its fork");
                return;
            }
            pending.insert(child, vec![viewer.clone()]);
        }
        // A child followed from its fork has its events collected already,
        // and starts from its parent's model if it is a copy of it.
        let mut feed = family.take(child);
        let inherited =
            self.find(parent).and_then(|p| p.take_fork(child)).filter(|_| feed.as_ref().is_some_and(|f| f.copy));
        if let (Some(f), Some(model)) = (feed.as_mut(), &inherited) {
            f.seed = Some(model.address_space());
        }
        let server = self.clone();
        let spawned = std::thread::Builder::new().name("mv-serve-follow".into()).spawn(move || {
            let started = (|| {
                let info = target::inspect(child)?;
                let mut target = summary(&info, false);
                target.parent = Some(parent);
                let c =
                    Collectors::start(child, &server.poll, &mut target, None, server.descendants, Some(&family), feed)?;
                let from_fork = inherited.is_some();
                Process::spawn(&server, c, target, inherited.unwrap_or_default(), from_fork)
            })();
            let waiting = lock(&server.pending).remove(&child).unwrap_or_default();
            match started {
                Ok(p) => waiting.iter().for_each(|v| p.join(v)),
                Err(e) => {
                    family.close(child);
                    let why = format!("{e:#}");
                    for v in waiting {
                        v.send(&ToViewer::NotFollowed { pid: child, why: why.clone() });
                    }
                }
            }
        });
        if spawned.is_err() {
            lock(&self.pending).remove(&child);
            refuse("cannot start a thread");
        }
    }

    /// `viewer` no longer shows `child`: once no viewer does and the child
    /// has ended, serve forgets it.
    fn unfollow(&self, viewer: &Arc<Viewer>, child: u32) {
        let Some(p) = self.find(child).filter(|p| p.target.parent.is_some()) else { return };
        let unwatched = {
            let mut s = lock(&p.stream);
            s.viewers.retain(|v| !Arc::ptr_eq(v, viewer) && !v.gone.load(Ordering::Relaxed));
            s.viewers.is_empty()
        };
        if unwatched && p.ended.load(Ordering::Relaxed) {
            lock(&self.processes).retain(|q| !Arc::ptr_eq(q, &p));
            std::thread::spawn(move || p.stop());
        }
    }

    fn connected(&self) -> usize {
        lock(&self.viewers).iter().filter(|v| !v.gone.load(Ordering::Relaxed)).count()
    }
}

/// `mviewer serve`: collects for the viewers that connect to `socket`, from
/// the first one until the last goes away (with `stay`, until Ctrl-C). A
/// program to start is held before it executes until the first viewer
/// connects, so that it is traced from its first instruction; its pid
/// names the socket. With -f in `poll`, the viewers may ask serve to follow
/// the target's children.
#[cfg(feature = "collect")]
pub fn serve(what: Served, poll: &PollArgs, socket: Option<PathBuf>, stay: bool) -> Result<()> {
    let (pid, mut target, launch) = match what {
        Served::Running(pid, target) => (pid, target, None),
        Served::Started(command, args) => {
            let held = prepare_launch(command, ProgramIo::Terminal, poll, args)?;
            let pid = held.held.pid();
            (pid, launched_summary(pid, command), Some(held))
        }
    };
    let started = launch.is_some();
    let path = socket.unwrap_or_else(|| default_socket(pid));
    // A socket left by an earlier `serve` is replaced; nothing else is.
    if let Ok(m) = std::fs::symlink_metadata(&path) {
        if !m.file_type().is_socket() {
            bail!("{} exists and is not a socket", path.display());
        }
        std::fs::remove_file(&path)?;
    }
    let listener = UnixListener::bind(&path).with_context(|| format!("listening on {}", path.display()))?;
    // Only the user mviewer works for (and root) may connect: the socket is
    // theirs, and readable and writable by them alone.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    if let Some((uid, gid)) = invoking_user() {
        std::os::unix::fs::lchown(&path, Some(uid), Some(gid))?;
    }
    if started {
        eprintln!(
            "mviewer serves {}: it starts once a viewer connects, and keeps this terminal. From another one:\n  \
             mviewer view {}",
            target.name,
            path.display()
        );
    } else {
        eprintln!("mviewer serves pid {pid}; view it as yourself with:\n  mviewer view {}", path.display());
    }
    let (first, _) = listener.accept().context("waiting for a viewer")?;

    if started {
        PROGRAM_RUNS.store(true, Ordering::Relaxed);
    }
    // A handler rather than ignoring the signals: a program serve starts
    // gets their default actions back when it executes.
    // SAFETY: the handler only reads and stores atomics, which is
    // async-signal-safe.
    unsafe {
        libc::signal(libc::SIGINT, on_interrupt as *const () as libc::sighandler_t);
        if started {
            libc::signal(libc::SIGQUIT, on_interrupt as *const () as libc::sighandler_t);
        }
    }
    // The terminal's settings, to put back once the program is gone: an
    // interactive one stopped while it reads a line leaves it raw.
    let terminal = started.then(saved_terminal).flatten();
    // With -f, the tracer and the agent follow children from their fork.
    let family = poll.follow_forks.then(|| Arc::new(Family::default()));
    let c = Collectors::start(pid, poll, &mut target, launch, false, family.as_ref(), None)?;
    let server = Arc::new(Server {
        poll: poll.clone(),
        family,
        descendants: started,
        stay,
        processes: Mutex::new(Vec::new()),
        pending: Mutex::new(HashMap::new()),
        viewers: Mutex::new(Vec::new()),
    });
    let main = Process::spawn(&server, c, target.clone(), Model::default(), false)?;
    if let Err(e) = server.welcome(first) {
        eprintln!("{e:#}");
    }
    // Later viewers, a second one or one that comes back.
    listener.set_nonblocking(true)?;
    let accepting = Arc::new(AtomicBool::new(true));
    let acceptor = {
        let (server, accepting) = (server.clone(), accepting.clone());
        std::thread::Builder::new().name("mv-serve-accept".into()).spawn(move || {
            while accepting.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        if let Err(e) = server.welcome(stream) {
                            eprintln!("{e:#}");
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(100))
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(100)),
                }
            }
        })?
    };
    // Until the last viewer goes away (or, once a program serve started
    // has ended, until Ctrl-C; with --stay, until Ctrl-C only).
    while !INTERRUPTED.load(Ordering::Relaxed) && (stay || server.connected() > 0) {
        std::thread::sleep(Duration::from_millis(100));
        // With no viewer to follow them, children forked meanwhile are not
        // followed: their streams would fill, and the readers that fill
        // them would wait, and the program with them.
        if let Some(f) = &server.family
            && server.connected() == 0
        {
            for child in f.untaken() {
                f.close(child);
            }
        }
    }
    accepting.store(false, Ordering::Relaxed);
    let _ = acceptor.join();
    let _ = std::fs::remove_file(&path);
    for v in lock(&server.viewers).drain(..) {
        v.gone.store(true, Ordering::Relaxed);
        let _ = lock(&v.writer).shutdown(std::net::Shutdown::Both);
    }
    // No new child from here on, and no reader waits for one nobody reads.
    if let Some(f) = &server.family {
        f.close_all();
    }
    // A program serve started and still running is stopped with the
    // collectors, as quitting `run` stops its program. Children stop in
    // parallel with it (each takes about a second with eBPF).
    let running = PROGRAM_RUNS.swap(false, Ordering::Relaxed);
    let children: Vec<_> = lock(&server.processes)
        .drain(..)
        .filter(|p| !Arc::ptr_eq(p, &main))
        .map(|p| std::thread::spawn(move || p.stop()))
        .collect();
    main.stop();
    for c in children {
        let _ = c.join();
    }
    if let Some(settings) = terminal {
        // SAFETY: settings read from the same descriptor by tcgetattr.
        unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &settings) };
    }
    match (INTERRUPTED.load(Ordering::Relaxed), running) {
        (true, _) => eprintln!("interrupted; collection stopped"),
        (false, true) => eprintln!("the last viewer went away; {} was stopped, and collection with it", target.name),
        (false, false) => eprintln!("the last viewer went away; collection stopped"),
    }
    Ok(())
}

// ----- view ----------------------------------------------------------------

/// The viewer's end of the connection: sends requests and hands each
/// reply to the caller waiting for it.
struct Client {
    writer: Mutex<UnixStream>,
    next: AtomicU64,
    waiting: Mutex<HashMap<u64, mpsc::Sender<Reply>>>,
}

impl Client {
    fn send(&self, r: &ToServer) -> bool {
        wire::write_frame(&mut *lock(&self.writer), r).is_ok()
    }

    fn ask(&self, pid: u32, request: Request) -> bool {
        self.send(&ToServer::For { pid, request })
    }

    /// Sends the request `make(id)` about `pid` and waits for its reply.
    fn call(&self, pid: u32, make: impl FnOnce(u64) -> Request, timeout: Duration) -> Result<Reply, String> {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel();
        lock(&self.waiting).insert(id, tx);
        let forget = || {
            lock(&self.waiting).remove(&id);
        };
        if !self.ask(pid, make(id)) {
            forget();
            return Err("the collector is gone".into());
        }
        rx.recv_timeout(timeout).map_err(|_| {
            forget();
            "the collector did not answer in time".to_string()
        })
    }

    fn deliver(&self, id: u64, reply: Reply) {
        if let Some(tx) = lock(&self.waiting).remove(&id) {
            let _ = tx.send(reply);
        }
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
        let blocks = blocks.to_vec();
        match self.0.call(self.1, |id| Request::Reach { id, blocks }, SCAN_TIMEOUT)? {
            Reply::Reach(r) => r,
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
    /// a new buffer leaves room for what the others may still grow by.
    buffers: Vec<(u64, Arc<mv_format::recorder::RecordingStats>)>,
    /// Each session's recording, by pid, finished when the viewer quits or
    /// when the session is dropped.
    recordings: Vec<SessionRecording>,
    /// Recordings of dropped sessions, being finished.
    finishing: Vec<std::thread::JoinHandle<Option<Kept>>>,
}

impl ViewContext {
    fn reserved(&self) -> u64 {
        let held = |s: &mv_format::recorder::RecordingStats| s.bytes.load(Ordering::Relaxed);
        self.buffers.iter().map(|(limit, stats)| limit.saturating_sub(held(stats))).sum()
    }

    /// A session for a process the collector serves, from the model it
    /// sent, with the requests it can answer.
    fn open(&mut self, p: wire::Process, collected: mpsc::Receiver<Message>) -> Result<mv_tui::sessions::Session> {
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
        let app = app.with_symbols(Arc::new(mv_trace::inspect::ElfSymbols::of_process(pid)));
        let mut app = app;
        // A viewer that connects after collection began, and a child
        // followed from its fork, start from the collector's model.
        if let Some(m) = &model {
            app = app.with_model(m.clone());
        }
        if p.memory {
            app = app.with_memory(Box::new(RemoteMemory(self.client.clone(), pid)));
        }
        // Marks go into the collector's stream, and come back in it.
        let (marks_tx, marks_rx) = mv_core::pipeline();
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
        let size = RewindSize { asked: self.rewind_limit, reserved: self.reserved() };
        let (rx, recorder, limit) =
            start_recording(&target, record.as_ref(), size, collected, &mut app, marks_tx, model)?;
        if let (Some(limit), Some(r)) = (limit, &recorder) {
            self.buffers.push((limit, r.stats()));
        }
        self.recordings.push((pid, recorder, record));
        if p.walker {
            let (walk_tx, walk_rx) = mpsc::sync_channel::<()>(1);
            let client = self.client.clone();
            std::thread::spawn(move || {
                for () in walk_rx {
                    client.ask(pid, Request::Walk);
                }
            });
            app = app.with_heap_walker(walk_tx);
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

impl mv_tui::Follow for RemoteFollow<'_> {
    fn follow(&mut self, child: u32, parent: u32, _inherited: Option<Model>) {
        // The collector keeps its own copy of the parent's model at the
        // fork, which the child's session starts from.
        self.ctx.client.send(&ToServer::Follow { child, parent });
    }

    fn decline(&mut self, child: u32) {
        self.ctx.client.send(&ToServer::Decline(child));
    }

    fn started(&mut self) -> Vec<(u32, Result<mv_tui::sessions::Session, String>)> {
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

/// `mviewer view`: shows what a collector serves on `socket`, each process
/// in a session of its own (`P` switches), recorded as `run` records.
pub fn view(socket: &Path, record: Option<PathBuf>, no_dvr: bool, rewind_limit: Option<u64>) -> Result<()> {
    let stream = UnixStream::connect(socket).with_context(|| format!("connecting to {}", socket.display()))?;
    let mut reader = stream.try_clone()?;
    let hello = match wire::read_frame::<ToViewer>(&mut reader).context("reading the collector's greeting")? {
        ToViewer::Hello(h) => h,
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
                let (tx, rx) = mv_core::pipeline();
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
        waiting: Mutex::new(HashMap::new()),
    });
    // What arrives: each process's stream for its session, the children
    // asked for, and replies for their callers.
    let (arrived_tx, arrived) = mpsc::channel::<Arrived>();
    {
        let (client, routes) = (client.clone(), routes.clone());
        std::thread::Builder::new().name("mv-view-reader".into()).spawn(move || {
            let route = |pid: u32, message: Message| {
                let tx = lock(&routes).get(&pid).cloned();
                // A session the interface dropped reads no more.
                if let Some(tx) = tx
                    && tx.send(message).is_err()
                {
                    lock(&routes).remove(&pid);
                }
            };
            let mut early = early.into_iter();
            while let Some(frame) = early.next().or_else(|| wire::read_frame::<ToViewer>(&mut reader).ok()) {
                match frame {
                    ToViewer::Events { pid, events } => route(pid, Message::Events(events)),
                    ToViewer::Warning { pid, text } => route(pid, Message::Warning(text)),
                    ToViewer::Reply { id, reply } => client.deliver(id, reply),
                    ToViewer::Process(p) => {
                        let (tx, rx) = mv_core::pipeline();
                        lock(&routes).insert(p.pid, tx);
                        let _ = arrived_tx.send((p.pid, Ok((p, rx))));
                    }
                    ToViewer::NotFollowed { pid, why } => {
                        let _ = arrived_tx.send((pid, Err(why)));
                    }
                    ToViewer::Hello(_) => {}
                }
            }
            // The collector closed the connection (or this viewer is
            // quitting, and nobody reads this any more): what is shown is
            // all there will be, which a live view would not otherwise say.
            for tx in lock(&routes).values() {
                let _ = tx.try_send(Message::Warning("mviewer serve went away: nothing more will come".into()));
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
    let done = Arc::new(AtomicBool::new(false));
    {
        let (focuses, client, done) = (ctx.focuses.clone(), client.clone(), done.clone());
        std::thread::Builder::new().name("mv-view-focus".into()).spawn(move || {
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
    let result = if hello.follows {
        let mut follow = RemoteFollow { ctx: &mut ctx, arrived };
        mv_tui::run_processes(sessions, Some(&mut follow))
    } else {
        mv_tui::run_processes(sessions, None)
    };
    done.store(true, Ordering::Relaxed);
    // Closing the connection ends the reader, and with the senders of the
    // routes, the streams the recorders read: they finish their files.
    let _ = stream.shutdown(std::net::Shutdown::Both);
    lock(&routes).clear();
    let kept = ctx.finish();
    for k in &kept {
        eprintln!("{}", k.report);
    }
    if kept.len() > 1 {
        let files: Vec<String> = kept.iter().map(|k| k.path.display().to_string()).collect();
        eprintln!("replay them together with: mviewer replay {}", files.join(" "));
    }
    result
}

#[cfg(all(test, feature = "collect"))]
mod tests {
    use super::*;
    use clap::Parser;

    /// Reads frames until `f` finds what it looks for.
    fn wait_for<T>(reader: &mut UnixStream, mut f: impl FnMut(ToViewer) -> Option<T>) -> T {
        loop {
            if let Some(t) = f(wire::read_frame::<ToViewer>(reader).unwrap()) {
                return t;
            }
        }
    }

    fn connect(socket: &Path) -> UnixStream {
        (0..100)
            .find_map(|_| {
                std::thread::sleep(Duration::from_millis(20));
                UnixStream::connect(socket).ok()
            })
            .expect("the server listens")
    }

    /// The greeting and the processes served, as a viewer reads them.
    fn greeting(reader: &mut UnixStream) -> (Hello, Vec<wire::Process>) {
        let ToViewer::Hello(hello) = wire::read_frame::<ToViewer>(reader).unwrap() else {
            panic!("no greeting first");
        };
        let processes = (0..hello.processes)
            .map(|_| match wire::read_frame::<ToViewer>(reader).unwrap() {
                ToViewer::Process(p) => p,
                other => panic!("not a process: {other:?}"),
            })
            .collect();
        (hello, processes)
    }

    /// The top of the stack, once the first snapshot of the mappings came.
    fn stack_of(reader: &mut UnixStream) -> u64 {
        wait_for(reader, |frame| match frame {
            ToViewer::Events { events, .. } => events.iter().find_map(|e| match &e.body {
                Body::Map { vma: v, .. } if v.name.as_deref() == Some("[stack]") => Some(v.end - 4096),
                _ => None,
            }),
            _ => None,
        })
    }

    fn serve_args(args: &[&str]) -> (Option<u32>, Option<PathBuf>, PollArgs, LaunchArgs, Vec<OsString>, bool) {
        let super::super::Command::Serve { pid, socket, poll, launch, command, stay } =
            super::super::Cli::parse_from(args).command
        else {
            panic!("parsed as another command");
        };
        (pid, socket, poll, launch, command, stay)
    }

    /// `serve` against a child of the test (which may read its memory
    /// without root), with a viewer's end made by hand: the greeting, the
    /// stream, a read of memory, and the end when the viewer goes away.
    /// A second viewer that connects meanwhile starts from the model serve
    /// kept, and the first going away does not end serve while it stays.
    #[test]
    fn viewers_are_served_the_stream_and_their_requests() {
        let mut child = std::process::Command::new("sleep").arg("30").spawn().expect("starting sleep");
        let pid = child.id();
        let socket = std::env::temp_dir().join(format!("mviewer-test-{}.sock", std::process::id()));
        let args = ["mviewer", "serve", &pid.to_string(), "--socket", socket.to_str().unwrap(), "--via", "poll"];
        let (pid, path, poll, _, _, stay) = serve_args(&args);
        let pid = pid.expect("a pid");
        let target = super::super::summary(&mv_proc::target::inspect(pid).unwrap(), false);
        let server = std::thread::spawn(move || serve(Served::Running(pid, target), &poll, path, stay));
        let stream = connect(&socket);
        let mut reader = stream.try_clone().unwrap();
        let (hello, processes) = greeting(&mut reader);
        assert_eq!((hello.version, hello.follows, processes.len()), (wire::VERSION, false, 1));
        assert_eq!((processes[0].pid, processes[0].memory), (pid, true));
        // The facts of the collector's machine, for the viewer's recording.
        assert_eq!((processes[0].arch.as_str(), processes[0].page_size), (std::env::consts::ARCH, 4096));
        assert!(processes[0].model.is_empty(), "nothing collected before the first viewer");
        // The stream: the first snapshot of the mappings, among others.
        let stack = stack_of(&mut reader);
        let writer = Mutex::new(stream.try_clone().unwrap());
        let ask = |request| wire::write_frame(&mut *lock(&writer), &ToServer::For { pid, request }).is_ok();
        assert!(ask(Request::Read { id: 9, addr: stack, len: 64 }));
        let reply = wait_for(&mut reader, |frame| match frame {
            ToViewer::Reply { id, reply } => Some((id, reply)),
            _ => None,
        });
        assert!(matches!(reply, (9, Reply::Memory(Ok(ref bytes))) if bytes.len() == 64), "{reply:?}");
        // Without root this collector may not stop the program: a copy of
        // memory contents is refused, and the refusal says so.
        assert!(!processes[0].capture);
        let req = CaptureRequest { start: stack, end: stack + 4096, label: "mark 1".into() };
        assert!(ask(Request::Capture(req)));
        let refused = wait_for(&mut reader, |frame| match frame {
            ToViewer::Warning { text, .. } if text.starts_with(mv_core::contents::NOT_KEPT) => Some(text),
            _ => None,
        });
        assert!(refused.contains("mark 1") && refused.contains("cannot stop"), "{refused}");
        // A second viewer starts from what serve kept: the mappings.
        let second = UnixStream::connect(&socket).unwrap();
        let mut second_reader = second.try_clone().unwrap();
        let (_, processes) = greeting(&mut second_reader);
        let model = wire::decode_model(&processes[0].model).unwrap();
        assert!(model.vmas().any(|v| v.name.as_deref() == Some("[stack]")), "the second viewer starts from the model");
        // The first goes; serve goes on answering the second, then ends
        // with it.
        drop((stream, reader, writer));
        let read = ToServer::For { pid, request: Request::Read { id: 1, addr: stack, len: 16 } };
        assert!(wire::write_frame(&mut second.try_clone().unwrap(), &read).is_ok());
        let reply = wait_for(&mut second_reader, |frame| match frame {
            ToViewer::Reply { id, reply } => Some((id, reply)),
            _ => None,
        });
        assert!(matches!(reply, (1, Reply::Memory(Ok(ref bytes))) if bytes.len() == 16), "{reply:?}");
        drop((second, second_reader));
        server.join().unwrap().unwrap();
        let _ = child.kill();
        let _ = child.wait();
    }

    /// `serve -- PROGRAM`: the program starts once a viewer connects, traced
    /// from its first instruction without root; serve may stop it, so it keeps
    /// memory contents when asked; and it is stopped when the viewer goes away.
    #[test]
    fn a_program_serve_starts_waits_for_the_viewer_and_ends_with_it() {
        let socket = std::env::temp_dir().join(format!("mviewer-test-{}-started.sock", std::process::id()));
        let args = ["mviewer", "serve", "--socket", socket.to_str().unwrap(), "--", "sleep", "30"];
        let (pid, path, poll, launch, command, stay) = serve_args(&args);
        assert!(pid.is_none());
        assert_eq!(command, ["sleep", "30"]);
        let server = std::thread::spawn(move || serve(Served::Started(&command, &launch), &poll, path, stay));
        let stream = connect(&socket);
        let mut reader = stream.try_clone().unwrap();
        let (_, processes) = greeting(&mut reader);
        let p = &processes[0];
        assert!(p.launched && p.capture && p.walker, "{p:?}");
        assert_eq!(p.name, "sleep");
        let pid = p.pid;
        // Traced from its start, and its stack is there to copy.
        let (mut from_start, mut stack) = (false, None);
        while !from_start || stack.is_none() {
            if let ToViewer::Events { events, .. } = wire::read_frame::<ToViewer>(&mut reader).unwrap() {
                for e in &events {
                    match &e.body {
                        Body::HeapTraced { from_start: true } => from_start = true,
                        Body::Map { vma: v, .. } if v.name.as_deref() == Some("[stack]") => stack = Some(v.end - 4096),
                        _ => {}
                    }
                }
            }
        }
        let at = stack.unwrap();
        let req = CaptureRequest { start: at, end: at + 4096, label: "mark 1".into() };
        let capture = ToServer::For { pid, request: Request::Capture(req) };
        assert!(wire::write_frame(&mut stream.try_clone().unwrap(), &capture).is_ok());
        let capture = wait_for(&mut reader, |frame| match frame {
            ToViewer::Events { events, .. } => events.into_iter().find_map(|e| match e.body {
                Body::Contents(c) => Some(c),
                _ => None,
            }),
            _ => None,
        });
        assert_eq!((&*capture.label, capture.copied()), ("mark 1", 4096), "with their bytes");
        // The viewer goes away: the program is stopped with the collectors.
        drop((stream, reader));
        server.join().unwrap().unwrap();
        assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists(), "the program was stopped");
    }

    /// `serve -f -- PROGRAM`: the viewer asks for a child it saw forked, and
    /// serve serves it on the same connection, from its parent's model at the
    /// fork, its allocations traced from there by the preload agent without
    /// root.
    #[test]
    fn serve_follows_a_forked_child_from_its_fork_for_the_viewer() {
        let socket = std::env::temp_dir().join(format!("mviewer-test-{}-forks.sock", std::process::id()));
        // Python forks a child, which allocates and sleeps. (A child that
        // executes a program, as one a shell starts, is not a copy.)
        let script = "import os, time\nx = bytearray(300000)\npid = os.fork()\nif pid == 0:\n    y = [bytearray(5000) \
                      for _ in range(100)]\n    time.sleep(3)\n    os._exit(0)\nos.waitpid(pid, 0)";
        let args = ["mviewer", "serve", "-f", "--socket", socket.to_str().unwrap(), "--", "python3", "-c", script];
        let (_, path, poll, launch, command, stay) = serve_args(&args);
        let server = std::thread::spawn(move || serve(Served::Started(&command, &launch), &poll, path, stay));
        let stream = connect(&socket);
        let mut reader = stream.try_clone().unwrap();
        let (hello, processes) = greeting(&mut reader);
        assert!(hello.follows);
        let parent = processes[0].pid;
        // The fork, in the parent's stream.
        let child = wait_for(&mut reader, |frame| match frame {
            ToViewer::Events { pid, events } if pid == parent => events.iter().find_map(|e| match &e.body {
                Body::Fork { child, .. } => Some(*child),
                _ => None,
            }),
            _ => None,
        });
        let follow = ToServer::Follow { child, parent };
        assert!(wire::write_frame(&mut stream.try_clone().unwrap(), &follow).is_ok());
        let served = wait_for(&mut reader, |frame| match frame {
            ToViewer::Process(p) if p.pid == child => Some(Ok(p)),
            ToViewer::NotFollowed { pid, why } if pid == child => Some(Err(why)),
            _ => None,
        })
        .expect("serve follows the child");
        assert!(served.from_fork, "{served:?}");
        assert_eq!(served.parent, Some(parent));
        let inherited = wire::decode_model(&served.model).unwrap();
        assert!(inherited.heap().total().live_bytes >= 300_000, "the child starts with its parent's heap");
        // The child's own allocations, in its own stream.
        let mut bytes = 0;
        while bytes < 100 * 5000 {
            if let ToViewer::Events { pid, events } = wire::read_frame::<ToViewer>(&mut reader).unwrap()
                && pid == child
            {
                for e in &events {
                    if let Body::Alloc { size, .. } = e.body
                        && size >= 5000
                    {
                        bytes += size;
                    }
                }
            }
        }
        drop((stream, reader));
        server.join().unwrap().unwrap();
    }
}
