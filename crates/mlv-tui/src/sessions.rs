//! Several processes in one interface: the target and, when following forks,
//! its child processes, each in a session of its own (an [`App`] and the stream
//! of its collectors). One session is shown and `P` switches to the next. The
//! others go on applying their events, so that their collectors never wait for
//! the interface and their recordings go on; what costs the program or memlive
//! extra work while it is shown (write heat, access heat, the copy-on-write
//! scan) is collected only for the session shown.
//!
//! The processes share one clock: times count from the start of the first of
//! them, every timeline spans them all, and the moment the process shown shows
//! (the present, a pause, a moment of the past) is the one every process shows,
//! so that `P` shows the next process at the same moment.
//!
//! While the interface runs, each stream reaches it through a relay, a thread
//! that passes each message on and rings the interface's bell (the module
//! `bell`): the interface sleeps until something comes, rather than look at
//! every stream many times a second.

use std::ops::Range;
use std::sync::mpsc::{Receiver, TryRecvError, sync_channel};
use std::time::{Duration, Instant};

use mlv_core::{Body, Message, Model};
use ratatui::Frame;
use ratatui::buffer::Buffer;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventKind, MouseButton, MouseEvent, MouseEventKind};
use ratatui::layout::{Position, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use crate::app::mouse::Presses;
use crate::app::{App, Prompt, Trail};
use crate::history::{Mode, Moment};
use crate::messages::{SessionEnd, keep_heap};
use crate::share::screen::off_screen;
use crate::tour::{BACK, Band, NEXT, Tour, presses};
use crate::typing::{alone, ctrl};
use crate::ui::{self, dim};

mod again;

pub use again::CanStart;
pub(crate) use again::{ONLY_AFTER_RUN, Told};

/// How the messages begin that tell of a child process with a session of its own.
const OF_A_CHILD: [&str; 2] = ["following child process ", "child process "];

/// A session: its interface and the stream it shows.
pub type Session = (App, Receiver<Message>);

/// Tells the name that a child of a process has now, given the pids of both, or `None` if
/// it is not its child any more.
pub type NameOfChild = Box<dyn Fn(u32, u32) -> Option<String>>;

/// Starts and stops sessions for child processes. The binary implements
/// it: it owns the collectors.
pub trait Follow {
    /// Starts collecting for `child`, a child process of `parent`, in the
    /// background: starting collectors takes tens of milliseconds with
    /// eBPF, which the interface does not wait for. The session arrives
    /// through [`Follow::started`]. `name` is the child's name as its
    /// parent's events reported it (see `ChildProcess::name`), for a child
    /// that is gone before anything reads its own. `inherited` is the
    /// parent's model at the fork, for a child whose events are collected
    /// from its fork: its session starts from it.
    fn follow(&mut self, child: u32, parent: u32, name: &str, inherited: Option<Model>);
    /// `child` is not followed (there is no room for it): whatever was
    /// made ready for it goes.
    fn decline(&mut self, child: u32);
    /// Whether there is room to follow `child`: a child whose events are
    /// collected from its fork needs some there too.
    fn followable(&self, _child: u32) -> bool {
        true
    }
    /// The sessions started since the last call, by child, or why one
    /// could not be started (the child may be gone already).
    fn started(&mut self) -> Vec<(u32, Result<Session, String>)>;
    /// `child` exited: what collects for it can stop, but its session
    /// stays, and with it the recording it shows.
    fn exited(&mut self, child: u32);
    /// Stops collecting for `child`, whose session the interface dropped.
    fn unfollow(&mut self, child: u32);
}

/// Most processes shown at once. When a new child would be one more, the
/// oldest session of a process that ended at least [`KEEP_ENDED`] ago makes
/// room, if there is one; otherwise the child is reported only in its
/// parent's Events tab.
pub const MAX_PROCESSES: usize = 16;

/// How long the session of a process that ended is kept before it can make
/// room for another. A program that forks short-lived children by the
/// thousand a second would otherwise have every one of them followed in
/// turn, each session started and dropped at once.
pub const KEEP_ENDED: Duration = Duration::from_secs(5);

/// How long the program memlive started may take to end once told to, as the
/// session ends, and how long its end may take to reach the interface once it
/// was killed.
const TIME_TO_END: Duration = Duration::from_secs(1);
const TIME_TO_DIE: Duration = Duration::from_millis(250);

/// How long after a fork the new child is told of: by then it has executed its program,
/// if it is going to, and has that program's name.
const TIME_TO_EXEC: Duration = Duration::from_millis(300);

/// A child being followed whose session has not started yet.
struct Pending {
    child: u32,
    parent: u32,
    name: String,
    /// When the child was reported.
    seen_ns: u64,
}

/// One process and the stream of its collectors.
pub struct Process {
    pub app: App,
    rx: Receiver<Message>,
    /// The collectors are gone: the stream has ended.
    ended: bool,
    /// How many of the model's children were looked at.
    children_seen: u64,
    /// Its exit was passed on to the follower.
    exit_told: bool,
    /// When it was first seen to have ended (exited, or its stream gone).
    ended_at: Option<Instant>,
    /// The moment it was last brought to, while the clock is shared.
    synced: Option<Moment>,
}

impl Process {
    fn new(app: App, rx: Receiver<Message>) -> Process {
        // A session that starts from a model (a viewer that connected to
        // `memlive serve` later) leaves the children it lists already to
        // whoever followed them then.
        let children_seen = app.live().children().count();
        Process { app, rx, ended: false, children_seen, exit_told: false, ended_at: None, synced: None }
    }
}

/// The processes the interface shows, one at a time.
pub struct Processes {
    pub list: Vec<Process>,
    /// The process shown.
    pub active: usize,
    pending: Vec<Pending>,
    /// A child was not followed for lack of room, or `-f` was not given,
    /// and the user was told: once is enough.
    told_limit: bool,
    told_follow: bool,
    /// The child that is told about where `-f` was not given, and when.
    untold: Option<(Pending, Instant)>,
    /// Set where the processes are of this machine.
    pub name_of_child: Option<NameOfChild>,
    /// How long an ended process's session is kept before it can make room
    /// ([`KEEP_ENDED`]).
    pub keep_ended: Duration,
    /// What the heaps held of those that made room, for the report at the
    /// end.
    made_room: Vec<SessionEnd>,
    /// Sends a signal to the program memlive started, the first process of
    /// the list, if it started one: it ends with the session (see
    /// [`Processes::end_program`]).
    pub signal_program: Option<Box<dyn Fn(i32)>>,
    /// The signals that memlive has sent it.
    signalled: Vec<i32>,
    /// The program can be started again (`Ctrl+R`), if it can be started now.
    pub again: Option<CanStart>,
    /// The user asked for that: the interface ends, and with it this run.
    restarts: bool,
    /// Leads through the session, in rows of its own under it.
    pub tour: Option<Tour>,
    /// The processes share one clock (see the module's documentation).
    /// Recordings made on different boots of a machine cannot: their
    /// clocks have nothing in common.
    pub shared_clock: bool,
    /// The streams reach the interface through relays that ring its bell,
    /// those of children that start later too (see [`Processes::relay`]).
    relayed: bool,
    /// Measures memlive's own footprint for the sessions to show.
    footprint: crate::footprint::Sampler,
    /// Counts the measures of the footprint that changed what the header
    /// shows of it: a frame then redraws the header alone.
    footprint_shown: u64,
    /// The terminal's columns and rows, as drawn last.
    size: (u16, u16),
    /// The process bar as drawn last, for clicks: the columns that stand for a
    /// process, with its place in the list. Empty without a bar.
    bar: Vec<(Range<u16>, usize)>,
    presses: Presses,
    /// Where the tour's hint was drawn last.
    hint: Band,
}

/// What the screen shows, in short, as [`Processes::shown_key`] gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShownKey {
    active: usize,
    /// Each session's [`App::shown_key`], and when several are shown, the
    /// state their entries in the bar show.
    sessions: Vec<((u64, u64), u8)>,
    /// [`Tour::changes`].
    tour: u64,
}

/// Passes `rx`'s messages on through a thread that rings the interface's
/// bell after each, and once the stream has ended. The relay holds at most
/// one message more than the stream: the stages before still wait for the
/// interface when it falls behind.
fn relay(rx: Receiver<Message>) -> std::io::Result<Receiver<Message>> {
    let (tx, relayed) = sync_channel(1);
    std::thread::Builder::new().name("mlv-relay".into()).stack_size(64 << 10).spawn(move || {
        for msg in rx {
            if tx.send(msg).is_err() {
                return;
            }
            crate::bell::wake();
        }
        drop(tx);
        crate::bell::wake();
    })?;
    Ok(relayed)
}

impl Processes {
    pub fn new(sessions: Vec<Session>) -> Processes {
        let list = sessions.into_iter().map(|(app, rx)| Process::new(app, rx)).collect();
        let p = Processes {
            list,
            active: 0,
            pending: Vec::new(),
            told_limit: false,
            told_follow: false,
            untold: None,
            name_of_child: None,
            keep_ended: KEEP_ENDED,
            made_room: Vec::new(),
            signal_program: None,
            signalled: Vec::new(),
            again: None,
            restarts: false,
            tour: None,
            shared_clock: true,
            relayed: false,
            footprint: Default::default(),
            footprint_shown: 0,
            size: (0, 0),
            bar: Vec::new(),
            presses: Default::default(),
            hint: Band::default(),
        };
        p.sync_focus();
        p
    }

    /// Has every stream, and those of children that start later, reach the
    /// interface through a relay that rings its bell (see the module's
    /// documentation). The interface's loop does so as it starts.
    pub(crate) fn relay(&mut self) -> std::io::Result<()> {
        for p in &mut self.list {
            let (_, idle) = std::sync::mpsc::channel();
            p.rx = relay(std::mem::replace(&mut p.rx, idle))?;
        }
        self.relayed = true;
        Ok(())
    }

    /// The session shown.
    pub fn shown(&mut self) -> &mut App {
        &mut self.list[self.active].app
    }

    /// Applies the messages that arrived, until `deadline`: one message of
    /// each process in turn, the one shown first, so that a busy process
    /// does not keep the others' collectors waiting.
    pub fn ingest(&mut self, deadline: Instant) -> bool {
        let n = self.list.len();
        let mut applied = false;
        loop {
            let mut any = false;
            for k in 0..n {
                let p = &mut self.list[(self.active + k) % n];
                if p.ended {
                    continue;
                }
                match p.rx.try_recv() {
                    Ok(msg) => {
                        p.app.ingest(msg);
                        any = true;
                        applied = true;
                    }
                    Err(TryRecvError::Empty) => {}
                    Err(TryRecvError::Disconnected) => {
                        p.ended = true;
                        p.app.end_stream();
                    }
                }
                if Instant::now() >= deadline {
                    return applied;
                }
            }
            if !any {
                return applied;
            }
        }
    }

    /// Takes in the sessions of children that started, and asks `follow`
    /// to start one for each child the processes reported since the last
    /// call, while there is room. Without `follow`, says once that `-f`
    /// would follow them.
    pub fn follow_children(&mut self, mut follow: Option<&mut (dyn Follow + '_)>) {
        if let Some(f) = follow.as_deref_mut() {
            for (pid, result) in f.started() {
                let result = match result {
                    Ok((app, rx)) if self.relayed => match relay(rx) {
                        Ok(rx) => Ok((app, rx)),
                        Err(e) => {
                            // Its interface goes first: it holds senders its
                            // collectors wait for when they stop.
                            drop(app);
                            f.unfollow(pid);
                            Err(format!("cannot start a thread for its data: {e}"))
                        }
                    },
                    other => other,
                };
                self.take_session(pid, result);
            }
            // Children that exited need no collectors any more.
            for p in self.list.iter_mut().skip(1) {
                if !p.exit_told && p.app.live().exited().is_some() {
                    p.exit_told = true;
                    f.exited(p.app.target.pid);
                }
            }
        }
        for p in &mut self.list {
            if p.ended_at.is_none() && (p.ended || p.app.live().exited().is_some()) {
                p.ended_at = Some(Instant::now());
            }
        }
        // The children reported since the last call, by every process, with
        // the copy of the parent's model taken at the fork, if one was.
        let mut new: Vec<(Pending, Option<Model>)> = Vec::new();
        for p in &mut self.list {
            let children = p.app.live().children();
            if children.count() == p.children_seen || p.app.replay {
                continue;
            }
            let reported: Vec<Pending> = children
                .after(p.children_seen)
                .map(|c| Pending {
                    child: c.pid,
                    parent: p.app.target.pid,
                    name: c.name.to_string(),
                    seen_ns: c.seen_ns,
                })
                .collect();
            p.children_seen = children.count();
            new.extend(reported.into_iter().map(|c| {
                let inherited = p.app.take_fork(c.child);
                (c, inherited)
            }));
        }
        for (p, inherited) in new {
            let Some(follow) = follow.as_deref_mut() else {
                if !self.told_follow {
                    self.told_follow = true;
                    self.untold = Some((p, Instant::now() + TIME_TO_EXEC));
                }
                continue;
            };
            let known = |pid: u32| {
                self.list.iter().any(|q| q.app.target.pid == pid) || self.pending.iter().any(|q| q.child == pid)
            };
            if known(p.child) {
                continue;
            }
            if !follow.followable(p.child)
                || (self.list.len() + self.pending.len() >= MAX_PROCESSES && !self.make_room(follow))
            {
                follow.decline(p.child);
                self.count_not_followed(p.parent);
                if !self.told_limit {
                    self.told_limit = true;
                    let text = format!(
                        "not following child process {} ({}): memlive already shows {MAX_PROCESSES} processes. When \
                         one of them ends, there is room again after {} s",
                        p.child,
                        p.name,
                        KEEP_ENDED.as_secs()
                    );
                    self.list[self.active].app.set_status(text);
                }
                continue;
            }
            follow.follow(p.child, p.parent, &p.name, inherited);
            self.pending.push(p);
        }
        if let Some((p, _)) = self.untold.take_if(|(_, at)| *at <= Instant::now()) {
            let text = format!(
                "process {} started child process {}{}. To watch child processes too, start memlive with -f",
                p.parent,
                p.child,
                self.name_now(&p).map_or(String::new(), |name| format!(" ({name})"))
            );
            self.list[self.active].app.set_status(text);
        }
    }

    /// The name of the child `p`, as far as it is known to be its own. At the fork it has
    /// its parent's, and it keeps that one unless it executes another program.
    fn name_now(&self, p: &Pending) -> Option<String> {
        if let Some(name) = self.name_of_child.as_ref().and_then(|name| name(p.parent, p.child)) {
            return Some(name);
        }
        let parent = self.list.iter().find(|q| q.app.target.pid == p.parent)?;
        // The kernel cuts names at 15 bytes.
        (!parent.app.target.name.starts_with(&p.name)).then(|| p.name.clone())
    }

    /// A child's session started, or could not be.
    fn take_session(&mut self, pid: u32, result: Result<Session, String>) {
        let Some(k) = self.pending.iter().position(|p| p.child == pid) else { return };
        let p = self.pending.remove(k);
        let text = match result {
            Ok((mut app, rx)) => {
                let parent = self.list.iter().find(|q| q.app.target.pid == p.parent).map(|q| &q.app);
                if let Some(parent) = parent {
                    // A forked child starts with its parent's memory.
                    app.adopt_view(parent);
                }
                // What the child's session misses: nothing when it was
                // collected from its fork, otherwise what came before its
                // collectors ran.
                let late = parent.map_or(0, |a| a.present().saturating_sub(p.seen_ns)) as f64 / 1e9;
                let from = if app.from_fork {
                    "from its fork".to_string()
                } else {
                    format!("from {late:.2} s after its start")
                };
                let traced_only = app.traced_only;
                self.list.push(Process::new(app, rx));
                self.sync_focus();
                // The bar shows it too. Any other message is worth more.
                let of_a_child = |said: &str| OF_A_CHILD.iter().any(|begins| said.starts_with(begins));
                if self.shown().status().is_some_and(|said| !of_a_child(said)) {
                    return;
                }
                if traced_only {
                    format!(
                        "child process {pid} ({}) ended before memlive could follow it. Its session shows what \
                         memlive traced since the fork (P: switch processes)",
                        p.name
                    )
                } else {
                    format!("following child process {pid} ({}) {from} (P: switch processes)", p.name)
                }
            }
            Err(why) => {
                self.count_not_followed(p.parent);
                format!("cannot follow child process {pid} ({}): {why}", p.name)
            }
        };
        self.list[self.active].app.set_status(text);
    }

    /// Counts a child of `parent` that is not followed, in the stream of the
    /// parent, and so in its recording.
    fn count_not_followed(&mut self, parent: u32) {
        let parent = self.list.iter().position(|q| q.app.target.pid == parent).unwrap_or(0);
        self.list[parent].app.report(Body::Lost { loss: mlv_core::Loss::ChildNotFollowed, count: 1 });
    }

    /// Drops the oldest session of a child that ended at least
    /// [`KEEP_ENDED`] ago, unless it is shown, to make room for another;
    /// true if there was one.
    fn make_room(&mut self, follow: &mut dyn Follow) -> bool {
        let keep = self.keep_ended;
        let gone = |p: &Process| p.ended_at.is_some_and(|t| t.elapsed() >= keep);
        let Some(k) = (1..self.list.len()).find(|&k| k != self.active && gone(&self.list[k])) else { return false };
        // Its interface goes first: it holds senders its collectors wait
        // for when they stop. A recording kept goes on without it.
        let mut gone = self.list.remove(k);
        if gone.app.leave() {
            gone.app.hand_over(&gone.rx);
        }
        keep_heap(&mut self.made_room, gone.app.end());
        let pid = gone.app.target.pid;
        drop(gone);
        if self.active > k {
            self.active -= 1;
        }
        follow.unfollow(pid);
        true
    }

    /// The user quit, or wants the program started again: every session says
    /// "stopping…". Where the program memlive started still runs, the status line
    /// says that it is being ended: no key does anything until it has, which can take a
    /// second (see [`Processes::end_program`]).
    pub fn stopping(&mut self) {
        for p in &mut self.list {
            p.app.stopping = true;
        }
        if self.signal_program.is_some() && !self.program_ended() {
            let name = self.list[0].app.target.name.clone();
            let for_what = if self.restarts { " to start it again" } else { "" };
            let shown = self.shown();
            // One left open takes no more keys, and would hide the status.
            shown.prompt = None;
            shown.set_status(format!(
                "stopping {name}{for_what}. If it has not exited after a second, memlive kills it"
            ));
        }
    }

    /// The user quit: the program memlive started ends first, and the session
    /// takes in what it does until then, so that the report after the session
    /// has what its heap held as it ended. It is told to end, and killed if it
    /// has not in a second, as by the collectors when they stop.
    pub fn end_program(&mut self) {
        let Some(signal) = self.signal_program.take() else { return };
        for (sig, time) in [(libc::SIGTERM, TIME_TO_END), (libc::SIGKILL, TIME_TO_DIE)] {
            if self.program_ended() {
                return;
            }
            signal(sig);
            self.signalled.push(sig);
            let until = Instant::now() + time;
            while !self.program_ended() && Instant::now() < until {
                if !self.ingest(until) {
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
        }
    }

    /// The first process has ended, or its stream, which would have told.
    fn program_ended(&self) -> bool {
        let first = &self.list[0];
        first.ended || first.app.live().exited().is_some()
    }

    /// What each session's ledger said at the end, what its program's heap
    /// held, and the copies of its recording it saved, after
    /// [`Processes::leave`]; then the heaps of the programs whose sessions
    /// made room for others. Copies still being written are waited for (see
    /// [`App::finish_saving`]).
    pub fn ends(&mut self) -> Vec<SessionEnd> {
        for p in &mut self.list {
            p.app.finish_saving(&p.rx);
        }
        let mut ends: Vec<SessionEnd> = self.list.iter().map(|p| p.app.end()).collect();
        if let Some(heap) = ends[0].heap.as_mut() {
            heap.by_memlive(&self.signalled, if self.restarts { "to start it again" } else { "when it closed" });
        }
        ends.append(&mut self.made_room);
        ends
    }

    /// The interface is done: each session whose recording is kept and goes
    /// on hands its model over to the recorder (see [`App::leave`]), every
    /// one told first and then each one drained, so that it takes about as
    /// long as the slowest.
    pub fn leave(&mut self) {
        let leaving: Vec<bool> = self.list.iter_mut().map(|p| p.app.leave()).collect();
        for (p, left) in self.list.iter_mut().zip(leaving) {
            if left {
                p.app.hand_over(&p.rx);
            } else {
                p.app.send_rest(&p.rx);
            }
        }
    }

    /// Advances every session's clock, and measures memlive's footprint
    /// when due (see [`Processes::chrome_key`]); true when the session
    /// shown needs a redraw.
    pub fn tick(&mut self, elapsed: Duration) -> bool {
        let mut dirty = false;
        for (i, p) in self.list.iter_mut().enumerate() {
            dirty |= p.app.tick(elapsed) && i == self.active;
        }
        if self.shared_clock && self.list.len() > 1 {
            dirty |= self.share_clock();
        }
        if self.relayed && self.footprint.sample(Instant::now()) {
            for p in &mut self.list {
                p.app.footprint = self.footprint.now;
            }
            self.footprint_shown += 1;
        }
        dirty | self.with_tour(Tour::look).unwrap_or(false)
    }

    /// What `f` makes of the tour, if one leads through the session.
    fn with_tour<T>(&mut self, f: impl FnOnce(&mut Tour, &mut Processes) -> T) -> Option<T> {
        let mut tour = self.tour.take()?;
        let made = f(&mut tour, self);
        self.tour = Some(tour);
        Some(made)
    }

    /// Changes when what lies around the map tab's body changed without a
    /// key or an event: memlive's footprint in the header.
    pub fn chrome_key(&self) -> u64 {
        self.footprint_shown
    }

    /// What the next frame does with the map tab's body of the session
    /// shown (see [`crate::app::BodyPlan`]).
    pub fn plan_body(&self, plan: crate::app::BodyPlan) {
        self.list[self.active].app.body_plan.set(plan);
    }

    /// When what lies around the map tab's body goes stale by itself (see
    /// [`App::chrome_by`]).
    pub fn chrome_at(&self) -> Option<Instant> {
        self.list[self.active].app.chrome_at()
    }

    /// What the screen shows, in short: when it differs from what it was at
    /// the last frame, a frame is due at once.
    pub fn shown_key(&self) -> ShownKey {
        let moment = self.moment();
        let several = self.list.len() > 1;
        let sessions = self
            .list
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let state = if several { entry_state(p, i == self.active, moment) } else { 0 };
                (p.app.shown_key(), state)
            })
            .collect();
        ShownKey { active: self.active, sessions, tour: self.tour.as_ref().map_or(0, Tour::changes) }
    }

    /// Changes with anything any collector sends: the frame after one
    /// shows what changed and was not drawn at once (see
    /// [`App::shown_key`]).
    pub fn live_generation(&self) -> u64 {
        self.list.iter().map(|p| p.app.live_generation()).sum()
    }

    /// When the frame drawn last goes stale by itself (see
    /// [`App::redraw_by`]).
    pub fn redraw_at(&self) -> Option<Instant> {
        self.list[self.active].app.redraw_at()
    }

    /// When the loop must come back though nothing may wake it: for a
    /// session's tick (see [`App::tick_at`]), for children whose sessions
    /// are starting, to tell of a child, for the tour, and to measure memlive's
    /// footprint.
    pub fn tick_at(&self, now: Instant) -> Option<Instant> {
        let sessions = self.list.iter().filter_map(|p| p.app.tick_at(now));
        let pending = (!self.pending.is_empty()).then_some(now + crate::app::BUSY_POLL);
        let footprint = self.relayed.then(|| self.footprint.due());
        let tour = self.tour.as_ref().and_then(|tour| tour.look_at(now));
        let child = self.untold.as_ref().map(|(_, at)| *at);
        sessions.chain(pending).chain(footprint).chain(tour).chain(child).min()
    }

    /// Gives every process the span of time they share, and brings those
    /// not shown to the moment the one shown shows. True when one moved.
    fn share_clock(&mut self) -> bool {
        let origin = self.list.iter().filter_map(|p| p.app.timeline.start).min();
        let end = self.list.iter().map(|p| p.app.present()).max().unwrap_or(0);
        let moves = self.list.iter().any(|p| p.app.present_moves());
        let moment = self.list[self.active].app.moment();
        let mut moved = false;
        for (i, p) in self.list.iter_mut().enumerate() {
            p.app.timeline.origin = origin;
            p.app.shared_end = end;
            p.app.shared_moves = moves;
            if i != self.active && p.synced != Some(moment) {
                p.app.follow_moment(moment);
                moved = true;
            }
            p.synced = Some(moment);
        }
        moved
    }

    /// The moment every process shows, while the clock is shared.
    fn moment(&self) -> Option<Moment> {
        (self.shared_clock && self.list.len() > 1).then(|| self.list[self.active].app.moment())
    }

    /// Shows the next process (`by` = 1) or the previous one (-1), the way
    /// the one shown so far was shown (see [`App::adopt_look`]).
    pub fn switch(&mut self, by: isize) {
        let from = self.active;
        let to = (from as isize + by).rem_euclid(self.list.len() as isize) as usize;
        if to != from {
            let trail = self.list[from].app.leave_process(from);
            self.show_process(to, trail);
        }
        self.say_shown(None);
    }

    /// Shows process number `to` of the list instead of the one shown so far, from
    /// where `trail` leads back.
    fn show_process(&mut self, to: usize, trail: Trail) {
        let from = std::mem::replace(&mut self.active, to);
        let Ok([old, new]) = self.list.get_disjoint_mut([from, to]) else { return };
        new.app.adopt_look(&old.app);
        new.app.set_trail(trail);
        if self.shared_clock {
            new.app.adopt_playback(&old.app);
        }
    }

    /// Goes back to the process from which a step led to the one shown, if `Esc`
    /// took that back in the session shown.
    fn go_back(&mut self) {
        let from = self.active;
        let Some((step, trail)) = self.list[from].app.back_elsewhere() else { return };
        let Some((at, pid)) = step.process() else { return };
        // Those before it in the list can be gone by now.
        let is_it = |p: &Process| p.app.target.pid == pid;
        let to = Some(at).filter(|&at| self.list.get(at).is_some_and(is_it));
        let Some(to) = to.or_else(|| self.list.iter().position(is_it)) else {
            return self.list[from].app.cannot_go_back_to(pid, trail);
        };
        self.show_process(to, trail);
        let changed = self.shown().return_to(step);
        self.say_shown(changed);
    }

    /// Says which process is shown now, and what `changed` there.
    fn say_shown(&mut self, changed: Option<String>) {
        self.sync_focus();
        let (moment, n) = (self.moment(), self.list.len());
        let app = &mut self.list[self.active].app;
        let t = &app.target;
        let mut text = format!("process {} ({}), {} of {}", t.pid, t.name, self.active + 1, n);
        changed.into_iter().for_each(|changed| text.push_str(&format!(". {changed}")));
        // The moment shown stays, unless the process had not started yet:
        // every process then goes to its start.
        if let (Some(Moment::At(at)), Some(start)) = (moment, app.timeline.start)
            && at < start
        {
            text.push_str(&format!(
                ". It started at +{:.3}s, after the moment shown (+{:.3}s), so memlive now shows all processes at \
                 its start",
                app.timeline.rel(start),
                app.timeline.rel(at)
            ));
            app.follow_moment(Moment::At(start));
        }
        app.set_status(text);
    }

    /// Tells each session's collectors whether it is shown.
    fn sync_focus(&self) {
        for (i, p) in self.list.iter().enumerate() {
            p.app.sync_focus(i == self.active);
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) {
        // Before the tour takes the key, and is out of sight: its hint is on
        // the screen too, as the process bar is.
        let pressed = key.kind != KeyEventKind::Release && self.list[self.active].app.prompt.is_none();
        if pressed && alone(&key) && key.code == KeyCode::Char('S') {
            let cells = self.screen();
            self.list[self.active].app.ask_where_to_save_screen(cells);
            return;
        }
        if pressed && ctrl(&key, 'r') {
            return self.press_again();
        }
        if self.with_tour(|tour, procs| tour.handle_key(procs, key)).is_none() {
            self.press(key);
        }
        self.press_from_help();
    }

    /// Presses the key that Enter in the help asked for, if it is one that no
    /// session knows.
    fn press_from_help(&mut self) {
        let Some(key) = self.shown().take_key() else { return };
        match key.code {
            KeyCode::Char(c @ (NEXT | BACK)) if self.tour.is_none() => {
                self.shown().set_status(format!("{c} works only in the demo. To start it, run `memlive demo`"));
            }
            _ => self.handle_key(key),
        }
    }

    /// A key for the session shown, or one that shows another or answers whether to start
    /// the program again.
    pub(crate) fn press(&mut self, key: KeyEvent) {
        if key.kind != KeyEventKind::Release && self.answer_again(&key) {
            return;
        }
        let app = &self.list[self.active].app;
        let pressed = key.kind != KeyEventKind::Release && app.prompt.is_none();
        if pressed && alone(&key) && key.code == KeyCode::Char('P') {
            if self.list.len() > 1 {
                self.switch(1);
            } else {
                let text = if app.live().children().count() == 0 {
                    "there is only one process. To follow child processes too, start memlive with -f"
                } else {
                    "memlive is not following its child processes. To follow them, start memlive with -f"
                };
                self.list[self.active].app.set_status(text);
            }
            return;
        }
        self.list[self.active].app.handle_key(key);
        self.go_back();
    }

    /// The screen as it is shown now, for a file: without the memory contents
    /// a recording kept.
    fn screen(&mut self) -> Buffer {
        let active = self.active;
        self.list[active].app.leave_out_kept(true);
        let cells = off_screen(self.size, |f| self.draw(f));
        self.list[active].app.leave_out_kept(false);
        cells
    }

    /// The mouse acts on the session shown. A click on the process bar above it
    /// shows another, and one on a key that the tour below it names presses that.
    pub fn handle_mouse(&mut self, ev: MouseEvent) -> bool {
        self.handle_mouse_at(ev, Instant::now())
    }

    /// As [`Processes::handle_mouse`], for what happened at `now`.
    pub fn handle_mouse_at(&mut self, ev: MouseEvent, now: Instant) -> bool {
        let press = ev.kind == MouseEventKind::Down(MouseButton::Left);
        let acts = press || matches!(ev.kind, MouseEventKind::ScrollUp | MouseEventKind::ScrollDown);
        let at = Position { x: ev.column, y: ev.row };
        if acts && self.hint.area.contains(at) {
            // Beside its keys a hint takes no clicks, and the wheel does nothing
            // there. Only a drag that began in the session goes on.
            let Some(name) = self.hint.named_at(at).filter(|_| press) else { return false };
            let again = self.presses.press(ev.column, ev.row, now);
            return self.click_named(&name, again);
        }
        if acts {
            self.shown().release_message();
        }
        let acted = match press && ev.row == 0 && !self.bar.is_empty() {
            true => self.click_bar(ev, now),
            false => self.shown().handle_mouse_at(ev, now),
        };
        self.go_back();
        self.press_from_help();
        if acted {
            self.with_tour(|tour, procs| tour.clicked(procs));
        }
        acted
    }

    /// A press of the left button on `name` in the tour's hint: a key, or a text
    /// to type into the prompt that the key before it opens. Says whether it was
    /// pressed or typed.
    fn click_named(&mut self, name: &str, again: bool) -> bool {
        let keys = presses(name);
        let goes = match &keys[..] {
            // Any other key would be typed.
            [key] if self.shown().prompt.is_some() => key.code == KeyCode::Enter,
            // A double click on the key that goes on is meant for one hint.
            [key] => !again || ![NEXT, BACK].map(KeyCode::Char).contains(&key.code),
            _ => !again && self.shown().prompt.as_ref().is_some_and(Prompt::takes_text),
        };
        if goes {
            keys.into_iter().for_each(|key| self.handle_key(key));
        }
        goes
    }

    /// A press of the left button on the process bar.
    fn click_bar(&mut self, ev: MouseEvent, now: Instant) -> bool {
        // The bar goes with the process shown: a second press of a double click
        // can find another one there.
        let again = self.presses.press(ev.column, ev.row, now);
        let clicked = self.bar.iter().find(|(columns, _)| columns.contains(&ev.column)).map(|&(_, i)| i);
        if again || self.shown().prompt.is_some() {
            return false;
        }
        let Some(i) = clicked.filter(|&i| i != self.active && i < self.list.len()) else { return false };
        self.switch(i as isize - self.active as isize);
        true
    }

    pub fn quit(&self) -> bool {
        self.restarts || self.list.iter().any(|p| p.app.quit)
    }

    /// Draws the session shown, below a line listing the processes when
    /// there are several, and above the tour's hint.
    pub fn draw(&mut self, f: &mut Frame) {
        self.size = (f.area().width, f.area().height);
        let (area, hint) = match &self.tour {
            Some(tour) => tour.draw_below(f, self),
            None => (f.area(), Band::default()),
        };
        self.hint = hint;
        self.bar.clear();
        self.list[self.active].app.offers_again = self.again.is_some() && self.program_ended();
        if self.list.len() < 2 {
            ui::draw_in(f, area, &mut self.list[self.active].app);
        } else {
            let bar = Rect { height: 1, ..area };
            let rest = Rect { y: area.y + 1, height: area.height.saturating_sub(1), ..area };
            let line;
            (line, self.bar) = self.bar_line(area.width as usize);
            f.render_widget(Paragraph::new(line), bar);
            ui::draw_in(f, rest, &mut self.list[self.active].app);
        }
        ui::scrub(f.buffer_mut());
    }

    /// The process bar: each process with its state, the one shown
    /// highlighted. When they do not all fit, those nearest to the one
    /// shown are kept, and the others counted. With it, the columns where a
    /// click shows a process: on its entry, on a count of others the nearest
    /// of them, and on the key that shows the next one, that one.
    fn bar_line(&self, width: usize) -> (Line<'static>, Vec<(Range<u16>, usize)>) {
        let moment = self.moment();
        let entries: Vec<Vec<Span<'static>>> =
            self.list.iter().enumerate().map(|(i, p)| entry(p, i == self.active, moment)).collect();
        let len = |e: &[Span]| e.iter().map(|s| s.width()).sum::<usize>();
        let head = Span::styled(" processes ", dim());
        let tail = Span::styled("  P next", dim());
        let mut room = width.saturating_sub(head.width() + tail.width() + 8);
        // Grow a window around the shown process, alternating sides.
        let (mut lo, mut hi) = (self.active, self.active + 1);
        room = room.saturating_sub(len(&entries[self.active]));
        loop {
            let mut grew = false;
            if hi < entries.len() && len(&entries[hi]) <= room {
                room -= len(&entries[hi]);
                hi += 1;
                grew = true;
            }
            if lo > 0 && len(&entries[lo - 1]) <= room {
                room -= len(&entries[lo - 1]);
                lo -= 1;
                grew = true;
            }
            if !grew {
                break;
            }
        }
        let n = entries.len();
        let before = (lo > 0).then(|| (vec![Span::styled(format!("‹{lo} "), dim())], lo - 1));
        let after = (hi < n).then(|| (vec![Span::styled(format!(" {}›", n - hi), dim())], hi));
        let shown = entries.into_iter().zip(0..).skip(lo).take(hi - lo);
        let parts = before.into_iter().chain(shown).chain(after).chain([(vec![tail], (self.active + 1) % n)]);
        let (mut line, mut places) = (Line::from(head), Vec::new());
        for (spans, shows) in parts {
            let from = line.width() as u16;
            spans.into_iter().for_each(|span| line.push_span(span));
            places.push((from..line.width() as u16, shows));
        }
        (line, places)
    }
}

/// The state a process's entry in the bar shows, as a number, for
/// [`Processes::shown_key`]: its place in [`STATES`], and whether it is the
/// one shown.
fn entry_state(p: &Process, shown: bool, moment: Option<Moment>) -> u8 {
    state(p, moment) as u8 * 2 + u8::from(shown)
}

/// The states of a process in the bar.
const STATES: [(&str, Color); 5] =
    [("○", Color::DarkGray), ("■", Color::Red), ("■", Color::DarkGray), ("●", Color::Green), ("❚❚", Color::Yellow)];

/// A process's state in the bar, as its place in [`STATES`]: not started
/// yet at the moment shown, exited, its stream ended, following the
/// present, or paused.
fn state(p: &Process, moment: Option<Moment>) -> usize {
    let app = &p.app;
    let model = if app.following() { app.live() } else { app.view() };
    let not_yet = matches!(moment, Some(Moment::At(t)) if app.timeline.start.is_some_and(|s| t < s));
    if not_yet {
        0
    } else if model.exited().is_some() {
        1
    } else if p.ended && !app.replay {
        // Nothing more will come (a replay has no stream to end).
        2
    } else {
        match app.mode {
            Mode::Live => 3,
            Mode::Frozen(_) | Mode::History { .. } => 4,
        }
    }
}

/// A process's entry in the bar: its state, pid and name. A session that
/// follows the present says whether the process runs now; one that shows
/// a moment of the past, whether it ran then, or had not started yet
/// (`moment`, when the clock is shared).
fn entry(p: &Process, shown: bool, moment: Option<Moment>) -> Vec<Span<'static>> {
    let app = &p.app;
    let (glyph, color) = STATES[state(p, moment)];
    let t = &app.target;
    // A child has its parent's name until it executes another program.
    let child = if t.parent.is_some() { " (child)" } else { "" };
    let name = ui::clip(&t.name, 20);
    let style =
        if shown { Style::new().fg(Color::White).add_modifier(Modifier::BOLD | Modifier::UNDERLINED) } else { dim() };
    vec![
        Span::raw(" "),
        Span::styled(glyph, Style::new().fg(color)),
        Span::styled(format!(" {} {name}{child} ", t.pid), style),
    ]
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;

    use mlv_core::{Counters, Event, Source};

    use super::*;
    use crate::TargetSummary;
    use crate::bell::{Bell, tests_lock};

    /// Through its relay, a message reaches the interface and rings its
    /// bell, and so does the stream's end, which the session then shows.
    #[test]
    fn a_relayed_stream_rings_the_bell_and_ends() {
        let _lock = tests_lock();
        let bell = Bell::get().unwrap();
        let (quiet, _other) = UnixStream::pair().unwrap();
        let (tx, rx) = std::sync::mpsc::sync_channel(4);
        let mut procs = Processes::new(vec![(App::new(TargetSummary::default()), rx)]);
        procs.relay().unwrap();
        bell.arm();
        let rss = Counters { rss: 1 << 20, ..Default::default() };
        tx.send(Message::Events(vec![Event::new(1, Source::ProcPoll, Body::Counters(Box::new(rss)))])).unwrap();
        let t = Instant::now();
        bell.wait(Some(Duration::from_secs(10)), quiet.as_raw_fd());
        assert!(t.elapsed() < Duration::from_secs(5), "the message did not ring the bell");
        assert!(procs.ingest(Instant::now() + Duration::from_secs(1)), "the message was not passed on");
        assert_eq!(procs.list[0].app.live().counters().rss, 1 << 20);
        bell.arm();
        drop(tx);
        let t = Instant::now();
        bell.wait(Some(Duration::from_secs(10)), quiet.as_raw_fd());
        assert!(t.elapsed() < Duration::from_secs(5), "the stream's end did not ring the bell");
        procs.ingest(Instant::now() + Duration::from_secs(1));
        assert!(procs.list[0].app.stream_ended, "the stream's end was not seen");
    }
}
