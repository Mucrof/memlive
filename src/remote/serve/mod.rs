//! `memlive serve`: the side that collects for viewers. It listens for
//! them, admits only the user and root, and follows children for them. Or it
//! serves the one viewer that started it (see [`stdio`]).

use std::collections::HashMap;
use std::ffi::OsString;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use mlv_core::Model;
use mlv_format::wire::{self, Hello, ToServer, ToViewer};
use mlv_proc::target;
use mlv_tui::TargetSummary;

use crate::cli::{LaunchArgs, PollArgs, ServeArgs};
use crate::collectors::{Collectors, Launch, ProgramIo, launched_summary, prepare_launch, summary};
use crate::family::{Claim, Family};
use crate::follow::{NO_ROOM, may_follow_alone};
use crate::left_running::Descendants;
use crate::monotonic_ns;
use crate::remote::serve::first::{first_to_connect, greet};
use crate::remote::serve::process::{ANOTHER_USER, Process, refuse};
use crate::remote::serve::socket::{Socket, admitted, listen};
use crate::remote::serve::stdio::Wire;
use crate::remote::serve::viewer::Viewer;
use crate::remote::{default_socket, lock};

mod first;
mod process;
mod socket;
mod stdio;
#[cfg(test)]
mod tests;
mod viewer;

/// What `serve` collects for its viewers.
pub enum Served<'a> {
    /// A process that runs already.
    Running(u32, TargetSummary),
    /// A program to start once the first viewer connects, with how to trace
    /// it: on serve's own terminal, or away from it under `--stdio`.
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

/// The most processes serve collects from at once, the target with the
/// children it follows: as many as the interface shows.
const MAX_PROCESSES: usize = mlv_tui::sessions::MAX_PROCESSES;

/// Why serve follows no more children (see [`MAX_PROCESSES`]).
const FOLLOWS_ENOUGH: &str = "memlive serve already collects from as many processes as a viewer can show";

/// The most viewers serve serves at once: each has threads of its own and
/// an outbox, and may make serve stop the program for its scans.
const MAX_VIEWERS: usize = 8;

/// Everything serve collects from, and its viewers.
struct Server {
    poll: PollArgs,
    /// With -f, the streams of the target's children from their fork.
    family: Option<Arc<Family>>,
    /// Serve started the program: it may stop and read its descendants
    /// without root.
    descendants: bool,
    /// Keep collecting when the last viewer goes (`--stay`).
    stay: bool,
    /// Who owned the target's files in /proc as serve pinned it (see
    /// [`target::owner`]): the user whose children serve follows.
    owner: Option<u32>,
    processes: Mutex<Vec<Arc<Process>>>,
    /// Children being started, with the viewers that wait for them.
    pending: Mutex<HashMap<u32, Vec<Arc<Viewer>>>>,
    viewers: Mutex<Vec<Arc<Viewer>>>,
}

/// The greeting of a viewer, for whom `processes` are described next.
fn hello(follows: bool, processes: usize) -> ToViewer {
    let processes = processes as u32;
    ToViewer::Hello(Hello { version: wire::VERSION, monotonic_ns: monotonic_ns(), follows, processes })
}

impl Server {
    fn find(&self, pid: u32) -> Option<Arc<Process>> {
        lock(&self.processes).iter().find(|p| p.pid == pid).cloned()
    }

    /// Greets a viewer that process `peer` connected, and adds it to every
    /// stream; nothing it is sent is written here (see [`Viewer`]). One
    /// past [`MAX_VIEWERS`] is told why it is refused, if it reads.
    fn welcome(self: &Arc<Server>, stream: UnixStream, peer: u32) -> Result<()> {
        if self.connected() >= MAX_VIEWERS {
            let text = format!("memlive serve already has {MAX_VIEWERS} viewers, and cannot take more");
            if stream.set_nonblocking(true).is_ok() {
                let _ = wire::write_frame(&mut &stream, &ToViewer::Warning { pid: 0, text: text.clone() });
            }
            bail!("refused the viewer of pid {peer}: {text}");
        }
        let viewer = Viewer::start(&stream, Some(peer))?;
        let processes = lock(&self.processes).clone();
        // An answer, which goes before any frame of a stream.
        if !viewer.answer(&hello(self.family.is_some(), processes.len())) {
            bail!("the viewer went away");
        }
        self.admit(viewer, stream, &processes, None)
    }

    /// Adds `viewer`, greeted with the count of `processes`, to their streams,
    /// and answers what it asks on `stream` from then on, `first` before the
    /// rest.
    fn admit(
        self: &Arc<Server>,
        viewer: Arc<Viewer>,
        stream: UnixStream,
        processes: &[Arc<Process>],
        first: Option<ToServer>,
    ) -> Result<()> {
        for p in processes {
            p.join(&viewer);
        }
        lock(&self.viewers).push(viewer.clone());
        let (server, requester) = (self.clone(), viewer.clone());
        let started = std::thread::Builder::new().name("mlv-serve-requests".into()).spawn(move || {
            let (viewer, mut reader) = (requester, stream);
            let mut first = first;
            // A request larger than serve takes ends the connection, as
            // one it cannot decode does: the viewer's own are never larger.
            while let Some(request) = first.take().or_else(|| wire::read_request(&mut reader).ok()) {
                // A viewer that reads none of its answers gets no more.
                viewer.wait_for_answer_room();
                server.handle(&viewer, request);
            }
            viewer.leave(None);
            // Its scan thread ends once the scan it makes, if any, is done.
            drop(lock(&viewer.scans).take());
            lock(&server.viewers).retain(|v| !Arc::ptr_eq(v, &viewer));
            // Out of every stream at once, with its connection: a stream takes
            // a viewer that went out of its list only as it next sends to it,
            // and a quiet target's kept every viewer that came and went.
            // Children only this viewer showed and that ended can go.
            let processes = lock(&server.processes).clone();
            for p in processes {
                lock(&p.stream).viewers.retain(|v| !Arc::ptr_eq(v, &viewer));
                server.unfollow(&viewer, p.pid);
            }
        });
        if let Err(e) = started {
            viewer.leave(None);
            return Err(e.into());
        }
        Ok(())
    }

    fn handle(self: &Arc<Server>, viewer: &Arc<Viewer>, request: ToServer) {
        match request {
            ToServer::For { pid, request } => match self.find(pid) {
                Some(p) => p.handle(viewer, request),
                None => refuse(
                    viewer,
                    pid,
                    request,
                    "memlive serve does not collect from this process, or no longer \
                                                      does",
                ),
            },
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
    /// [`crate::follow::Follower`]), once the kernel confirms it as a child
    /// of `parent` (see [`Server::confirm`]).
    fn follow(self: &Arc<Server>, viewer: &Arc<Viewer>, child: u32, parent: u32) {
        if let Some(p) = self.find(child) {
            p.join(viewer);
            return;
        }
        let refuse = |why: &str| viewer.answer(&ToViewer::NotFollowed { pid: child, why: why.into() });
        let Some(family) = self.family.clone() else {
            refuse("memlive serve was started without -f");
            return;
        };
        {
            let mut pending = lock(&self.pending);
            if let Some(waiting) = pending.get_mut(&child) {
                waiting.push(viewer.clone());
                return;
            }
            if !family.followable(child) {
                refuse(NO_ROOM);
                return;
            }
            // As many as the interface shows, the target with them: each has
            // collectors of its own, threads and descriptors, which a viewer
            // naming children without end would multiply. One that ended and
            // that no viewer shows any more makes room. A child started is
            // among the processes before it leaves those pending.
            let started = lock(&self.processes).iter().filter(|p| !pending.contains_key(&p.pid)).count();
            if started + pending.len() >= MAX_PROCESSES {
                // Nobody would read its stream.
                family.close(child);
                refuse(FOLLOWS_ENOUGH);
                return;
            }
            pending.insert(child, vec![viewer.clone()]);
        }
        let inherited = self.find(parent).and_then(|p| p.take_fork(child));
        let (server, of) = (self.clone(), family.clone());
        let spawned = std::thread::Builder::new().name("mlv-serve-follow".into()).spawn(move || {
            let started = (|| {
                let pin = Arc::new(server.confirm(child, parent).map_err(anyhow::Error::msg)?);
                pin.guard();
                // A child followed from its fork has its events collected already,
                // and starts from its parent's model if it is a copy of it.
                let mut feed = match family.claim(child) {
                    Claim::Stream(feed) => Some(*feed),
                    Claim::Alone => None,
                    Claim::NoRoom => bail!("{NO_ROOM}"),
                };
                let inherited = inherited.filter(|_| feed.as_ref().is_some_and(|f| f.copy));
                if let (Some(f), Some(model)) = (feed.as_mut(), &inherited) {
                    f.seed = Some(model.address_space());
                }
                if feed.is_none() {
                    may_follow_alone(child)?;
                }
                let info = target::inspect(child)?;
                let mut target = summary(&info, false);
                target.parent = Some(parent);
                let c =
                    Collectors::start(child, &server.poll, &mut target, None, server.descendants, Some(&family), feed)?;
                // The collectors started by its pid, which names another
                // process once the child has been reaped.
                if !pin.holds() {
                    c.stop();
                    bail!("it ended before memlive serve could follow it");
                }
                let from_fork = inherited.is_some();
                Process::spawn(&server, c, target, pin, inherited.unwrap_or_default(), from_fork, || {})
            })();
            let waiting = lock(&server.pending).remove(&child).unwrap_or_default();
            match started {
                Ok(p) => waiting.iter().for_each(|v| p.join(v)),
                Err(e) => {
                    family.close(child);
                    let why = format!("{e:#}");
                    for v in waiting {
                        v.answer(&ToViewer::NotFollowed { pid: child, why: why.clone() });
                    }
                }
            }
        });
        if spawned.is_err() {
            lock(&self.pending).remove(&child);
            of.close(child);
            refuse("cannot start a thread");
        }
    }

    /// `child`, pinned, if the kernel says that its parent is `parent`, a
    /// process serve collects from; otherwise why serve does not follow
    /// it. A viewer names the child, and serve, which may be root, reads
    /// and stops what it follows: any process a viewer named would be
    /// reached, even while nothing follows children from their fork. The
    /// parent is read by
    /// the child's pid after the pin was made, so it is the pinned child's
    /// if the pin still holds its pid after the read; and the pid the
    /// kernel gives is the parent serve collects from if that one has not
    /// ended by then, since a process keeps its pid until it has ended (a
    /// child whose parent ended has another parent by then, and is refused
    /// too). Its owner, which the pin keeps, is read by the pid before the
    /// pin is asked whether it holds.
    fn confirm(&self, child: u32, parent: u32) -> Result<target::Pin, String> {
        let Some(p) = self.find(parent) else {
            return Err(format!("memlive serve does not collect from its parent, process {parent}"));
        };
        let pin = target::Pin::new(child).map_err(|e| match e.raw_os_error() {
            Some(libc::ESRCH) => "there is no such process".to_string(),
            Some(libc::EINVAL | libc::ENOENT) => "it is a thread of a process, not a process".to_string(),
            _ => format!("memlive serve cannot open it: {e}"),
        })?;
        let named = target::read_status(child).map(|s| s.ppid).map_err(|e| format!("{e:#}"))?;
        if !pin.holds() {
            return Err("it has ended".into());
        }
        if named != parent {
            return Err(format!("its parent is process {named}, not {parent}"));
        }
        if p.pin.ended() {
            return Err(format!("its parent, process {parent}, has ended"));
        }
        // Nor a child of another user than the program's, which executed a
        // set-user-ID program, say: serve would read what that user may not,
        // and the agent's reader refuses such a child too. The children of a
        // program of root's are any user's.
        match (self.owner, pin.owner()) {
            (Some(0), _) => Ok(pin),
            (Some(program), Some(owner)) if owner == program => Ok(pin),
            (Some(program), Some(owner)) => Err(format!(
                "it belongs to user {owner}, but the program belongs to user \
                                                         {program}"
            )),
            _ => Err("memlive serve does not know who owns it".into()),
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

/// Welcomes the viewers that connect to `socket`, as long as `accepting` holds.
/// The socket's file goes at the end.
fn accept_more(
    server: &Arc<Server>,
    socket: Socket,
    accepting: &Arc<AtomicBool>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    let (server, accepting) = (server.clone(), accepting.clone());
    std::thread::Builder::new().name("mlv-serve-accept".into()).spawn(move || {
        while accepting.load(Ordering::Relaxed) {
            let Ok(Some(stream)) = socket.accept() else {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            };
            match admitted(&stream) {
                Err(why) => say!("{why}"),
                Ok(peer) => {
                    if let Err(e) = server.welcome(stream, peer) {
                        say!("{}", mlv_core::text::printable_lines(&format!("{e:#}")));
                    }
                }
            }
        }
    })
}

/// Starts to collect from the process that `pin` holds, for the first viewer.
fn collect(
    pin: &target::Pin,
    poll: &PollArgs,
    target: &mut TargetSummary,
    launch: Option<Launch>,
    family: Option<&Arc<Family>>,
) -> Result<Collectors> {
    let pid = pin.pid();
    // Ended while serve waited for its first viewer, the process may have given
    // its pid to another, root's maybe, which collecting by the pid would stop
    // for a heap walk, and load the agent into: nothing starts.
    if pin.ended() {
        bail!("process {pid} ended before memlive could collect anything");
    }
    // Nor for one that came to run as another user meanwhile, which its own may
    // not read. A program that serve holds has not run yet.
    if launch.is_none() && pin.changed_owner() {
        bail!("process {pid} changed to another user before memlive could collect anything: {ANOTHER_USER}");
    }
    let c = Collectors::start(pid, poll, target, launch, false, family, None)?;
    if !pin.holds() {
        c.stop();
        bail!("process {pid} ended before memlive could collect anything");
    }
    Ok(c)
}

/// `memlive serve`: collects for the viewers that connect to the socket of
/// `args`, from the first one until the last goes away (with `--stay`, until
/// Ctrl-C), or for the one that started serve (`--stdio`). A program to start
/// is held before it executes until the first viewer connects, so that it is
/// traced from its first instruction; its pid names the socket. With -f, the
/// viewers may ask serve to follow the target's children.
pub fn serve(what: Served, poll: &PollArgs, args: ServeArgs) -> Result<()> {
    // Before anything may print to standard output, which is the wire then.
    let wire = args.stdio.then(Wire::take).transpose()?;
    serve_on(wire, what, poll, args)
}

/// [`serve`], for the viewer at the other end of `wire`, if there is one.
fn serve_on(wire: Option<Wire>, what: Served, poll: &PollArgs, args: ServeArgs) -> Result<()> {
    let ServeArgs { socket, stdio, program_output, stay, follow_forks } = args;
    let started = matches!(what, Served::Started(..));
    let on_terminal = started && !stdio;
    // A handler rather than ignoring the signals: a program serve starts
    // gets their default actions back when it executes. In place before
    // serve starts the program: the wait for the first viewer, which may
    // be long, ends at a signal too.
    // SAFETY: the handler only reads and stores atomics, which is
    // async-signal-safe.
    unsafe {
        libc::signal(libc::SIGINT, on_interrupt as *const () as libc::sighandler_t);
        if on_terminal {
            libc::signal(libc::SIGQUIT, on_interrupt as *const () as libc::sighandler_t);
        }
    }
    // Told to stop, or its terminal closed, serve stops in any case.
    crate::signals::leave_on(&INTERRUPTED, &[libc::SIGTERM, libc::SIGHUP]);
    let mut runs_as = None;
    let (pid, mut target, launch) = match what {
        Served::Running(pid, target) => (pid, target, None),
        Served::Started(command, args) => {
            let io = if on_terminal { ProgramIo::Own(None) } else { ProgramIo::Away(program_output.as_deref()) };
            let held = prepare_launch(command, io, poll, args)?;
            let pid = held.held.pid();
            runs_as = held.person.clone();
            (pid, launched_summary(pid, command), Some(held))
        }
    };
    // Pinned from now on: the pid names another process once this one has
    // ended and been reaped, and the first viewer may take a while. Nothing
    // stops a thread by the pid once it has ended (see `Pin::guard`).
    let pin = match &runs_as {
        Some(person) => target::Pin::held(pid, person.identity.uid),
        None => target::Pin::new(pid),
    };
    let pin = Arc::new(pin.with_context(|| format!("cannot hold process {pid}"))?);
    pin.guard();
    // Until the first viewer is there, or serve is told to stop, a program
    // serve starts is held still, and one that runs is left alone.
    let untouched = match started {
        true => format!("{} was never started", mlv_core::text::printable(&target.name)),
        false => "nothing was collected".into(),
    };
    let (first, socket) = match wire {
        Some(wire) => {
            let stream = wire.connect().context("cannot create the viewer's connection")?;
            let told_to_stop = || INTERRUPTED.load(Ordering::Relaxed);
            match greet(stream, None, follow_forks, || !told_to_stop()) {
                Ok(first) => (first, None),
                Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                    bail!("the data on standard input is not from `memlive view` ({e})")
                }
                Err(_) => {
                    let why = match told_to_stop() {
                        true => "interrupted",
                        false => "the viewer left before anything started",
                    };
                    say!("{why}; {untouched}");
                    return Ok(());
                }
            }
        }
        None => {
            let path = socket.unwrap_or_else(|| default_socket(pid));
            let socket = listen(&path).with_context(|| format!("cannot listen on {}", path.display()))?;
            if let Some(person) = &runs_as {
                say!("{}", person.runs_it());
            }
            if started {
                say!(
                    "memlive starts {} in this terminal as soon as a viewer connects. In another terminal, run:\n  \
                     memlive view {}",
                    mlv_core::text::printable(&target.name),
                    path.display()
                );
            } else {
                say!(
                    "memlive collects from process {pid}. To see it, run this in another terminal (not as root):\n  \
                      memlive view {}",
                    path.display()
                );
            }
            let Some(first) = first_to_connect(&socket, &pin, follow_forks)? else {
                say!("interrupted before a viewer connected; {untouched}");
                return Ok(());
            };
            (first, Some(socket))
        }
    };

    if on_terminal {
        PROGRAM_RUNS.store(true, Ordering::Relaxed);
    }
    // The terminal's settings, to put back once the program is gone: an
    // interactive one stopped while it reads a line leaves it raw.
    let terminal = on_terminal.then(saved_terminal).flatten();
    // With -f, the tracer and the agent follow children from their fork.
    let family = follow_forks.then(|| Arc::new(Family::default()));
    let c = match collect(&pin, poll, &mut target, launch, family.as_ref()) {
        Ok(c) => c,
        Err(e) => {
            // The viewer that started serve shows what serve prints.
            if socket.is_some() {
                first.viewer.turn_away(format!("{e:#}"));
            }
            return Err(e);
        }
    };
    let server = Arc::new(Server {
        poll: poll.clone(),
        family,
        descendants: started,
        stay,
        owner: pin.owner(),
        processes: Mutex::new(Vec::new()),
        pending: Mutex::new(HashMap::new()),
        viewers: Mutex::new(Vec::new()),
    });
    // The first viewer joins before the stream forwards anything, and gets
    // every event from the start of collection. Joined later, it would
    // start from a model that holds the first events instead, as a viewer
    // that comes later does: the stream's thread may apply them first.
    let mut welcomed = Ok(());
    let main = Process::spawn(&server, c, target.clone(), pin, Model::default(), false, || {
        let processes = lock(&server.processes).clone();
        welcomed = server.admit(first.viewer, first.stream, &processes, Some(first.asked));
    })?;
    if let Err(e) = welcomed {
        say!("{}", mlv_core::text::printable_lines(&format!("{e:#}")));
    }
    // Later viewers, a second one or one that comes back.
    let accepting = Arc::new(AtomicBool::new(true));
    let acceptor = socket.map(|socket| accept_more(&server, socket, &accepting)).transpose()?;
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
    if let Some(acceptor) = acceptor {
        let _ = acceptor.join();
    }
    // Without waiting for any viewer: one that reads nothing holds no lock
    // this takes (see `Viewer`).
    for v in lock(&server.viewers).drain(..) {
        v.leave(None);
    }
    // No new child from here on, and no reader waits for one nobody reads.
    if let Some(f) = &server.family {
        f.close_all();
    }
    // A program serve started and still running is stopped with the
    // collectors, as quitting `run` stops its program. Children stop in
    // parallel with it (each takes about a second with eBPF).
    let running = PROGRAM_RUNS.swap(false, Ordering::Relaxed);
    crate::debuginfod::stop();
    let children: Vec<_> = lock(&server.processes)
        .drain(..)
        .filter(|p| !Arc::ptr_eq(p, &main))
        .map(|p| std::thread::spawn(move || p.stop()))
        .collect();
    let ended_with = started.then(|| Descendants::of(&main.pin));
    main.stop();
    for c in children {
        let _ = c.join();
    }
    if let Some(settings) = terminal {
        // SAFETY: settings read from the same descriptor by tcgetattr.
        unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &settings) };
    }
    match (INTERRUPTED.load(Ordering::Relaxed), running) {
        (true, _) => say!("interrupted, so memlive serve stopped"),
        // What serve prints reaches the one who just quit, as after `run`.
        _ if stdio => {}
        (false, true) => {
            let name = mlv_core::text::printable(&target.name);
            say!("the last viewer quit, so memlive serve stopped, and {name} with it")
        }
        (false, false) => say!("the last viewer quit, so memlive serve stopped"),
    }
    if let Some(still) = ended_with.and_then(|d| d.still_running(&target.name)) {
        say!("{still}");
    }
    Ok(())
}
