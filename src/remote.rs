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
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use mv_core::Message;
use mv_core::focus::Focus;
use mv_core::memory::MemoryReader;
use mv_core::pointers::{PointerHit, PointerScanner, Reachability};
use mv_format::wire::{self, Hello, Reply, ToServer, ToViewer};
use mv_tui::{App, TargetSummary};

use super::{
    Collectors, LaunchArgs, PollArgs, ProcessMemory, ProgramIo, RewindSize, finish_recording, invoking_user,
    launched_summary, monotonic_ns, prepare_launch, rewind_dir, rewind_path, start_recording,
};

/// Where `serve` listens unless told otherwise: the runtime directory of
/// the user mviewer works for, which only that user can enter.
pub fn default_socket(pid: u32) -> PathBuf {
    rewind_dir().join(format!("mviewer-{pid}.sock"))
}

/// Writes frames to the other end; shared by the threads that send.
type Writer = Arc<Mutex<UnixStream>>;

fn send(writer: &Writer, frame: &ToViewer) -> bool {
    writer.lock().map(|mut w| wire::write_frame(&mut *w, frame).is_ok()).unwrap_or(false)
}

fn request(writer: &Writer, frame: &ToServer) -> bool {
    writer.lock().map(|mut w| wire::write_frame(&mut *w, frame).is_ok()).unwrap_or(false)
}

/// What `serve` collects for its viewer.
pub enum Served<'a> {
    /// A process that runs already.
    Running(u32, TargetSummary),
    /// A program to start once the viewer connects, on serve's own
    /// terminal, with how to trace it.
    Started(&'a [OsString], &'a LaunchArgs),
}

/// While a program serve started runs on its terminal, Ctrl-C (and Ctrl-\)
/// are the program's: they reach serve too, being sent to the terminal's
/// whole foreground process group, and serve goes on. Once the program has
/// ended, Ctrl-C ends serve.
static PROGRAM_RUNS: AtomicBool = AtomicBool::new(false);
static INTERRUPTED: AtomicBool = AtomicBool::new(false);

/// The settings of the terminal on standard input, if it is one.
fn saved_terminal() -> Option<libc::termios> {
    // SAFETY: termios is plain data, which tcgetattr fills on success.
    let mut t: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: a valid descriptor number and out-parameter.
    (unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut t) } == 0).then_some(t)
}

extern "C" fn on_interrupt(_: libc::c_int) {
    if !PROGRAM_RUNS.load(Ordering::Relaxed) {
        INTERRUPTED.store(true, Ordering::Relaxed);
    }
}

/// `mviewer serve`: waits for one viewer on `socket`, then collects for it
/// until it goes away. A program to start is held before it executes until
/// then, so that it is traced from its first instruction; its pid names
/// the socket.
pub fn serve(what: Served, poll: &PollArgs, socket: Option<PathBuf>) -> Result<()> {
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
    let (stream, _) = listener.accept().context("waiting for a viewer")?;
    drop(listener);
    let _ = std::fs::remove_file(&path);

    if started {
        PROGRAM_RUNS.store(true, Ordering::Relaxed);
        // A handler rather than ignoring the signals: the program gets
        // their default actions back when it executes.
        // SAFETY: the handler only reads and stores atomics, which is
        // async-signal-safe.
        unsafe {
            libc::signal(libc::SIGINT, on_interrupt as *const () as libc::sighandler_t);
            libc::signal(libc::SIGQUIT, on_interrupt as *const () as libc::sighandler_t);
        }
    }
    // The terminal's settings, to put back once the program is gone: an
    // interactive one stopped while it reads a line leaves it raw.
    let terminal = started.then(saved_terminal).flatten();
    let mut c = Collectors::start(pid, poll, &mut target, launch, false, None, None)?;
    let writer: Writer = Arc::new(Mutex::new(stream.try_clone()?));
    let hello = Hello {
        version: wire::VERSION,
        pid,
        name: target.name.clone(),
        cmdline: target.cmdline.clone(),
        launched: target.launched,
        residency: target.residency.clone(),
        events: target.events.clone(),
        monotonic_ns: monotonic_ns(),
        memory: true,
        walker: c.walker.is_some(),
        pointers: c.pointers.is_some(),
        capture: c.capturer.is_some(),
    };
    if !send(&writer, &ToViewer::Hello(hello)) {
        c.stop();
        bail!("the viewer went away");
    }
    let gone = Arc::new(AtomicBool::new(false));
    let requests = {
        let (writer, gone, focus, tx) = (writer.clone(), gone.clone(), c.focus.clone(), c.sender());
        let walker = c.walker.as_ref().map(|w| w.requester());
        let capturer = c.capturer.as_ref().map(|k| k.requester());
        let pointers = c.pointers.clone();
        let mut reader = stream.try_clone()?;
        std::thread::Builder::new().name("mv-serve-requests".into()).spawn(move || {
            let memory = ProcessMemory::new(pid);
            while let Ok(request) = wire::read_frame::<ToServer>(&mut reader) {
                match request {
                    ToServer::Focus { start, end } => focus.set(start, end),
                    ToServer::Heat { writes, accesses } => {
                        focus.set_heat(writes);
                        focus.set_access_heat(accesses);
                    }
                    ToServer::Sharing(on) => focus.set_sharing(on),
                    ToServer::Walk => {
                        if let Some(w) = &walker {
                            let _ = w.try_send(());
                        }
                    }
                    ToServer::Mark(e) => {
                        let _ = tx.try_send(Message::Events(vec![e]));
                    }
                    ToServer::Capture(req) => {
                        let refused = match &capturer {
                            Some(k) => k.try_send(req.clone()).err().map(|_| "still copying the one asked for before"),
                            None => Some("this collector cannot stop the program"),
                        };
                        if let Some(why) = refused {
                            let note = format!("{} at {}: {why}", mv_core::contents::NOT_KEPT, req.label);
                            let _ = tx.try_send(Message::Warning(note));
                        }
                    }
                    ToServer::Read { id, addr, len } => {
                        let mut buf = vec![0u8; len.min(1 << 20) as usize];
                        let read = memory.read(addr, &mut buf).map(|n| {
                            buf.truncate(n);
                            buf
                        });
                        send(&writer, &ToViewer::Reply { id, reply: Reply::Memory(read) });
                    }
                    // Scans take a while: in threads of their own, so that
                    // focus and reads go on meanwhile.
                    ToServer::WhoPoints { id, start, end, limit } => {
                        let (writer, pointers) = (writer.clone(), pointers.clone());
                        std::thread::spawn(move || {
                            let hits = match &pointers {
                                Some(p) => p.who_points(start, end, limit as usize),
                                None => Err("this collector cannot stop the program".into()),
                            };
                            send(&writer, &ToViewer::Reply { id, reply: Reply::Pointers(hits) });
                        });
                    }
                    ToServer::Reach { id, blocks } => {
                        let (writer, pointers) = (writer.clone(), pointers.clone());
                        std::thread::spawn(move || {
                            let reach = match &pointers {
                                Some(p) => p.reachability(&blocks),
                                None => Err("this collector cannot stop the program".into()),
                            };
                            send(&writer, &ToViewer::Reply { id, reply: Reply::Reach(reach) });
                        });
                    }
                }
            }
            gone.store(true, Ordering::Relaxed);
        })?
    };
    // The stream, until the viewer goes away (or, once a program serve
    // started has ended, until Ctrl-C).
    let collected = c.collected.take().expect("not taken yet");
    while !gone.load(Ordering::Relaxed) && !INTERRUPTED.load(Ordering::Relaxed) {
        let frame = match collected.recv_timeout(Duration::from_millis(200)) {
            Ok(Message::Events(e)) => {
                if let Some(exit) = e.iter().find_map(|e| match &e.body {
                    mv_core::Body::Exit(info) => Some(*info),
                    _ => None,
                }) && PROGRAM_RUNS.swap(false, Ordering::Relaxed)
                {
                    let how = match (exit.code, exit.signal) {
                        (Some(code), _) => format!("exited with status {code}"),
                        (_, Some(signal)) => format!("was killed by signal {signal}"),
                        _ => "ended".to_string(),
                    };
                    eprintln!("{} {how}; mviewer serve goes on until the viewer quits (or Ctrl-C here)", target.name);
                }
                ToViewer::Events(e)
            }
            Ok(Message::Warning(w)) => ToViewer::Warning(w),
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };
        if !send(&writer, &frame) {
            break;
        }
    }
    let _ = stream.shutdown(std::net::Shutdown::Both);
    let _ = requests.join();
    drop(collected);
    // A program serve started and still running is stopped with the
    // collectors, as quitting `run` stops its program.
    let running = PROGRAM_RUNS.swap(false, Ordering::Relaxed);
    c.stop();
    if let Some(settings) = terminal {
        // SAFETY: settings read from the same descriptor by tcgetattr.
        unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &settings) };
    }
    match (INTERRUPTED.load(Ordering::Relaxed), running) {
        (true, _) => eprintln!("interrupted; collection stopped"),
        (false, true) => eprintln!("the viewer went away; {} was stopped, and collection with it", target.name),
        (false, false) => eprintln!("the viewer went away; collection stopped"),
    }
    Ok(())
}

/// The viewer's end of the connection: sends requests and hands each
/// reply to the caller waiting for it.
struct Client {
    writer: Writer,
    next: AtomicU64,
    waiting: Mutex<HashMap<u64, mpsc::Sender<Reply>>>,
}

impl Client {
    fn send(&self, r: &ToServer) -> bool {
        request(&self.writer, r)
    }

    /// Sends the request `make(id)` and waits for its reply.
    fn call(&self, make: impl FnOnce(u64) -> ToServer, timeout: Duration) -> Result<Reply, String> {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel();
        if let Ok(mut w) = self.waiting.lock() {
            w.insert(id, tx);
        }
        let forget = || {
            if let Ok(mut w) = self.waiting.lock() {
                w.remove(&id);
            }
        };
        if !self.send(&make(id)) {
            forget();
            return Err("the collector is gone".into());
        }
        rx.recv_timeout(timeout).map_err(|_| {
            forget();
            "the collector did not answer in time".to_string()
        })
    }

    fn deliver(&self, id: u64, reply: Reply) {
        if let Some(tx) = self.waiting.lock().ok().and_then(|mut w| w.remove(&id)) {
            let _ = tx.send(reply);
        }
    }
}

/// The hex view's memory, read by the collector.
struct RemoteMemory(Arc<Client>);

impl MemoryReader for RemoteMemory {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize, String> {
        let len = buf.len() as u32;
        match self.0.call(|id| ToServer::Read { id, addr, len }, Duration::from_secs(2))? {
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
struct RemotePointers(Arc<Client>);

/// Scans stop the program and read all of its memory: give them time.
const SCAN_TIMEOUT: Duration = Duration::from_secs(120);

impl PointerScanner for RemotePointers {
    fn who_points(&self, start: u64, end: u64, limit: usize) -> Result<Vec<PointerHit>, String> {
        let limit = limit as u32;
        match self.0.call(|id| ToServer::WhoPoints { id, start, end, limit }, SCAN_TIMEOUT)? {
            Reply::Pointers(r) => r,
            _ => Err("an unexpected answer from the collector".into()),
        }
    }

    fn reachability(&self, blocks: &[(u64, u64)]) -> Result<Reachability, String> {
        let blocks = blocks.to_vec();
        match self.0.call(|id| ToServer::Reach { id, blocks }, SCAN_TIMEOUT)? {
            Reply::Reach(r) => r,
            _ => Err("an unexpected answer from the collector".into()),
        }
    }
}

/// `mviewer view`: shows what a collector serves on `socket`.
pub fn view(socket: &Path, no_dvr: bool, rewind_limit: Option<u64>) -> Result<()> {
    let stream = UnixStream::connect(socket).with_context(|| format!("connecting to {}", socket.display()))?;
    let mut reader = stream.try_clone()?;
    let hello = match wire::read_frame::<ToViewer>(&mut reader).context("reading the collector's greeting")? {
        ToViewer::Hello(h) => h,
        _ => bail!("the collector did not greet first"),
    };
    if hello.version != wire::VERSION {
        bail!("the collector speaks protocol version {}, this viewer {}", hello.version, wire::VERSION);
    }
    // The present is the collector's: on another machine (a socket
    // forwarded over SSH), its clock differs from ours by this much.
    let offset = hello.monotonic_ns as i128 - monotonic_ns() as i128;
    let clock = move || (monotonic_ns() as i128 + offset).max(0) as u64;
    let target = TargetSummary {
        pid: hello.pid,
        name: hello.name.clone(),
        cmdline: hello.cmdline.clone(),
        launched: hello.launched,
        residency: hello.residency.clone(),
        events: format!("{} · served", hello.events),
        parent: None,
    };
    let client = Arc::new(Client {
        writer: Arc::new(Mutex::new(stream.try_clone()?)),
        next: AtomicU64::new(1),
        waiting: Mutex::new(HashMap::new()),
    });
    // What arrives: the stream for the interface, replies for their callers.
    let (in_tx, collected) = mv_core::pipeline();
    {
        let client = client.clone();
        std::thread::Builder::new().name("mv-view-reader".into()).spawn(move || {
            while let Ok(frame) = wire::read_frame::<ToViewer>(&mut reader) {
                let sent = match frame {
                    ToViewer::Events(e) => in_tx.send(Message::Events(e)).is_ok(),
                    ToViewer::Warning(w) => in_tx.send(Message::Warning(w)).is_ok(),
                    ToViewer::Reply { id, reply } => {
                        client.deliver(id, reply);
                        true
                    }
                    ToViewer::Hello(_) => true,
                };
                if !sent {
                    return;
                }
            }
            // The collector closed the connection (or this viewer is
            // quitting, and nobody reads this any more): what is shown is
            // all there will be, which a live view would not otherwise say.
            let _ = in_tx.try_send(Message::Warning("mviewer serve went away: nothing more will come".into()));
        })?;
    }
    // What the interface shows, and whether it shows write or access heat,
    // go to the collector when they change.
    let focus = Arc::new(Focus::default());
    let done = Arc::new(AtomicBool::new(false));
    {
        let (focus, client, done) = (focus.clone(), client.clone(), done.clone());
        std::thread::Builder::new().name("mv-view-focus".into()).spawn(move || {
            let (mut range, mut heat, mut sharing) = (None, (false, false), false);
            while !done.load(Ordering::Relaxed) {
                let now = focus.get();
                if now != range
                    && let Some((start, end)) = now
                {
                    if !client.send(&ToServer::Focus { start, end }) {
                        return;
                    }
                    range = now;
                }
                if (focus.heat(), focus.access_heat()) != heat {
                    heat = (focus.heat(), focus.access_heat());
                    if !client.send(&ToServer::Heat { writes: heat.0, accesses: heat.1 }) {
                        return;
                    }
                }
                if focus.sharing() != sharing {
                    sharing = focus.sharing();
                    if !client.send(&ToServer::Sharing(sharing)) {
                        return;
                    }
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        })?;
    }
    // Marks go into the collector's stream, and come back in it.
    let (marks_tx, marks_rx) = mv_core::pipeline();
    {
        let client = client.clone();
        std::thread::spawn(move || {
            for m in marks_rx {
                if let Message::Events(events) = m {
                    for e in events {
                        client.send(&ToServer::Mark(e));
                    }
                }
            }
        });
    }
    let mut app = App::new(target.clone())
        .with_clock(clock)
        .with_focus(focus)
        .with_symbols(Arc::new(mv_trace::inspect::ElfSymbols::of_process(hello.pid)));
    if hello.memory {
        app = app.with_memory(Box::new(RemoteMemory(client.clone())));
    }
    let record = (!no_dvr).then(|| (rewind_path(hello.pid), false));
    let size = RewindSize { asked: rewind_limit, reserved: 0 };
    let (rx, recorder, _) = start_recording(&target, record.as_ref(), size, collected, &mut app, marks_tx, None)?;
    if hello.walker {
        let (walk_tx, walk_rx) = mpsc::sync_channel::<()>(1);
        let client = client.clone();
        std::thread::spawn(move || {
            for () in walk_rx {
                client.send(&ToServer::Walk);
            }
        });
        app = app.with_heap_walker(walk_tx);
    }
    if hello.pointers {
        app = app.with_pointer_scanner(Arc::new(RemotePointers(client.clone())));
    }
    if hello.capture {
        let (capture_tx, capture_rx) = mpsc::sync_channel::<mv_core::contents::CaptureRequest>(4);
        let client = client.clone();
        std::thread::spawn(move || {
            for req in capture_rx {
                client.send(&ToServer::Capture(req));
            }
        });
        app = app.with_capturer(capture_tx);
    }
    let result = mv_tui::run(app, rx);
    done.store(true, Ordering::Relaxed);
    // Closing the connection ends the reader, and with it the stream the
    // recorder reads: it finishes the file.
    let _ = stream.shutdown(std::net::Shutdown::Both);
    if let Some(kept) = finish_recording(recorder, record) {
        eprintln!("{}", kept.report);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    /// `serve` against a child of the test (which may read its memory
    /// without root), with a viewer's end made by hand: the greeting, the
    /// stream, a read of memory, and the end when the viewer goes away.
    #[test]
    fn a_viewer_is_served_the_stream_and_its_requests() {
        let mut child = std::process::Command::new("sleep").arg("30").spawn().expect("starting sleep");
        let pid = child.id();
        let socket = std::env::temp_dir().join(format!("mviewer-test-{}.sock", std::process::id()));
        let args = ["mviewer", "serve", &pid.to_string(), "--socket", socket.to_str().unwrap(), "--via", "poll"];
        let super::super::Command::Serve { pid, socket: path, poll, .. } = super::super::Cli::parse_from(args).command
        else {
            panic!("parsed as another command");
        };
        let pid = pid.expect("a pid");
        let target = super::super::summary(&mv_proc::target::inspect(pid).unwrap(), false);
        let server = std::thread::spawn(move || serve(Served::Running(pid, target), &poll, path));
        let stream = (0..100)
            .find_map(|_| {
                std::thread::sleep(Duration::from_millis(20));
                UnixStream::connect(&socket).ok()
            })
            .expect("the server listens");
        let mut reader = stream.try_clone().unwrap();
        let ToViewer::Hello(hello) = wire::read_frame::<ToViewer>(&mut reader).unwrap() else {
            panic!("no greeting first");
        };
        assert_eq!((hello.pid, hello.version, hello.memory), (pid, wire::VERSION, true));
        // The stream: the first snapshot of the mappings, among others.
        let mut stack = None;
        while stack.is_none() {
            if let ToViewer::Events(events) = wire::read_frame::<ToViewer>(&mut reader).unwrap() {
                stack = events.iter().find_map(|e| match &e.body {
                    mv_core::Body::Map { vma: v, .. } if v.name.as_deref() == Some("[stack]") => Some(v.end - 4096),
                    _ => None,
                });
            }
        }
        let writer: Writer = Arc::new(Mutex::new(stream.try_clone().unwrap()));
        assert!(request(&writer, &ToServer::Read { id: 9, addr: stack.unwrap(), len: 64 }));
        let reply = loop {
            if let ToViewer::Reply { id, reply } = wire::read_frame::<ToViewer>(&mut reader).unwrap() {
                break (id, reply);
            }
        };
        assert!(matches!(reply, (9, Reply::Memory(Ok(ref bytes))) if bytes.len() == 64), "{reply:?}");
        // Without root this collector may not stop the program: a copy of
        // memory contents is refused, and the refusal says so.
        assert!(!hello.capture);
        let at = stack.unwrap();
        let req = mv_core::contents::CaptureRequest { start: at, end: at + 4096, label: "mark 1".into() };
        assert!(request(&writer, &ToServer::Capture(req)));
        let refused = (0..1000)
            .find_map(|_| match wire::read_frame::<ToViewer>(&mut reader).unwrap() {
                ToViewer::Warning(w) if w.starts_with(mv_core::contents::NOT_KEPT) => Some(w),
                _ => None,
            })
            .expect("a refusal");
        assert!(refused.contains("mark 1") && refused.contains("cannot stop"), "{refused}");
        // The viewer goes away: the server stops collecting and returns.
        drop((stream, reader, writer));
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
        let cli = super::super::Cli::parse_from(args).command;
        let super::super::Command::Serve { pid: None, socket: path, poll, launch, command } = cli else {
            panic!("parsed as another command");
        };
        assert_eq!(command, ["sleep", "30"]);
        let server = std::thread::spawn(move || serve(Served::Started(&command, &launch), &poll, path));
        let stream = (0..100)
            .find_map(|_| {
                std::thread::sleep(Duration::from_millis(20));
                UnixStream::connect(&socket).ok()
            })
            .expect("the server listens");
        let mut reader = stream.try_clone().unwrap();
        let ToViewer::Hello(hello) = wire::read_frame::<ToViewer>(&mut reader).unwrap() else {
            panic!("no greeting first");
        };
        assert!(hello.launched && hello.capture && hello.walker, "{hello:?}");
        assert_eq!(hello.name, "sleep");
        // Traced from its start, and its stack is there to copy.
        let (mut from_start, mut stack) = (false, None);
        while !from_start || stack.is_none() {
            if let ToViewer::Events(events) = wire::read_frame::<ToViewer>(&mut reader).unwrap() {
                for e in &events {
                    match &e.body {
                        mv_core::Body::HeapTraced { from_start: true } => from_start = true,
                        mv_core::Body::Map { vma: v, .. } if v.name.as_deref() == Some("[stack]") => {
                            stack = Some(v.end - 4096)
                        }
                        _ => {}
                    }
                }
            }
        }
        let writer: Writer = Arc::new(Mutex::new(stream.try_clone().unwrap()));
        let at = stack.unwrap();
        let req = mv_core::contents::CaptureRequest { start: at, end: at + 4096, label: "mark 1".into() };
        assert!(request(&writer, &ToServer::Capture(req)));
        let capture = (0..10_000)
            .find_map(|_| match wire::read_frame::<ToViewer>(&mut reader).unwrap() {
                ToViewer::Events(events) => events.into_iter().find_map(|e| match e.body {
                    mv_core::Body::Contents(c) => Some(c),
                    _ => None,
                }),
                _ => None,
            })
            .expect("the contents come back in the stream");
        assert_eq!((&*capture.label, capture.copied()), ("mark 1", 4096), "with their bytes");
        // The viewer goes away: the program is stopped with the collectors.
        drop((stream, reader, writer));
        server.join().unwrap().unwrap();
        assert!(!std::path::Path::new(&format!("/proc/{}", hello.pid)).exists(), "the program was stopped");
    }
}
