//! The streams of child processes followed from their fork.
//!
//! The target's tracer (eBPF as root) and its preload agent's reader watch
//! the target's children along with it, from the moment each is created.
//! When one of them sees a child start, it opens the child's stream here,
//! before it reads the child's first event: a channel that holds the
//! child's events until the interface follows the child. The follower then
//! takes the stream and builds the child's collectors around it: the
//! sequencer, whose reconciler starts from the address space the child
//! inherited, and polling, residency and the rest. The reconciler compares
//! /proc snapshots with what it saw happen, and it must know the inherited
//! mappings to find those that went without a traced call, such as the C
//! library's own munmaps, which the agent does not see. When both the
//! tracer and the agent watch a child (a program launched as root), they
//! share its stream.
//!
//! At most [`MAX_STREAMS`] streams are open at once, from the fork until the
//! child's session stops or the interface declines the child: the interface
//! shows at most that many children next to the target, and a program that
//! forks thousands of times a second would otherwise make memlive open a
//! stream, start a sequencer and copy the parent's model for each child. The
//! others are reported in their parent's events only, as the interface does
//! when it has no room.
//!
//! A child can also have no stream because no reader follows it. The agent is
//! not in a program that is statically linked, say. The poller lists such a
//! child in /proc like any other, and memlive follows it there alone. It cannot
//! tell at once: the poller may list a child before the agent has started in it.
//! So the follower waits a moment for the stream ([`Family::claim`]).
//!
//! What was decided about a child stays: a stream opened after that would have
//! no session to take its events. It would fill up, its reader would wait for
//! room in it for ever, and the program for the reader. The same goes for the
//! children of a child that is not followed. Only its events tell of them, and
//! nobody reads those, so the streams of its children close with its own.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use mlv_core::{Message, Source};
use mlv_proc::exit::start_time;
use mlv_proc::poller::{AgentPresence, PendingCalls};
use mlv_proc::target;

/// Most streams open at once: as many children as the interface shows
/// besides the target.
pub const MAX_STREAMS: usize = mlv_tui::sessions::MAX_PROCESSES - 1;

/// Messages a child's stream holds before its readers wait: more than a
/// pipeline stage, since nothing reads it until the interface has followed
/// the child, a tenth of a second or more after the fork.
const STREAM_DEPTH: usize = 4 * mlv_core::PIPELINE_DEPTH;

/// How long a child may take to be reported by a reader, from when the poller
/// lists it: it starts a program first, and the agent starts in that.
const REPORT_WAIT: Duration = Duration::from_secs(1);

/// How long the readers may take to report a child that has ended: they read
/// what it wrote every few milliseconds.
const LAST_REPORT: Duration = Duration::from_millis(50);

/// Children decided about that are remembered before those that have ended are
/// looked for and forgotten.
const REMEMBERED: usize = 256;

/// How long a child is remembered at least: a reader that is behind may report
/// one after its end.
const REMEMBER_FOR: Duration = Duration::from_secs(10);

/// A child's stream.
struct Stream {
    /// Where the readers send the child's events; the collectors send
    /// into it too.
    tx: SyncSender<Message>,
    /// The child's events, until the child's session takes them.
    events: Option<Receiver<Message>>,
    /// The process that started the child, whose own events tell of it.
    parent: u32,
    /// A fork, whose model starts as its parent's.
    copy: bool,
    /// Who reports the child: eBPF, the agent, or both.
    ebpf: bool,
    agent: bool,
}

/// A child's stream as its collectors take it.
pub struct Feed {
    pub tx: SyncSender<Message>,
    /// The child's events as they arrive, for its sequencer.
    pub events: Receiver<Message>,
    /// The address space the child starts with (see
    /// `Model::address_space`), for its reconciler; set by the follower.
    pub seed: Option<mlv_core::Model>,
    /// The child started as a copy of its parent (a fork).
    pub copy: bool,
    /// eBPF traces the child's address space (and the agent, its heap).
    pub ebpf: bool,
    pub agent: bool,
}

/// What there is to follow a child with.
pub enum Claim {
    /// What its readers see it do, from its fork or the start of its program.
    Stream(Box<Feed>),
    /// No reader follows it: what /proc shows of it.
    Alone,
    /// Nothing: its readers had no room for one more.
    NoRoom,
}

#[derive(Default)]
struct Children {
    streams: HashMap<u32, Stream>,
    /// Those that get no stream any more.
    decided: HashMap<u32, Decision>,
    /// How many are remembered before those that ended are forgotten.
    remembered: usize,
    /// Those that started too late to be followed, as memlive was ending.
    late: HashSet<u32>,
}

/// Why a child gets no stream.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Why {
    NoRoom,
    /// Its session is over, reads /proc alone, or was never to be.
    Decided,
}

struct Decision {
    why: Why,
    /// When the child started, in clock ticks since boot: a later process with
    /// the same pid started later. None if it was gone.
    started: Option<u64>,
    at: Instant,
}

impl Children {
    /// Why `child` gets no stream, if that was decided.
    fn why_not(&mut self, child: u32) -> Option<Why> {
        let decision = self.decided.get(&child)?;
        // One that has ended may still be reported.
        if start_time(child).is_none_or(|now| decision.started == Some(now)) {
            return Some(decision.why);
        }
        self.decided.remove(&child);
        None
    }

    fn decide(&mut self, child: u32, why: Why) {
        self.decided.insert(child, Decision { why, started: start_time(child), at: Instant::now() });
        self.forget_ended(REMEMBER_FOR);
    }

    /// Those that `parent` started and whose streams no session took.
    fn untaken_of(&self, parent: u32) -> Vec<u32> {
        let untaken = self.streams.iter().filter(|(_, s)| s.parent == parent && s.events.is_some());
        untaken.map(|(&child, _)| child).collect()
    }

    /// Forgets those that have ended and were decided about at least `age` ago,
    /// once there are many.
    fn forget_ended(&mut self, age: Duration) {
        if self.decided.len() > self.remembered.max(REMEMBERED) {
            let runs = |child: u32, d: &Decision| d.started.is_some() && d.started == start_time(child);
            self.decided.retain(|&child, d| d.at.elapsed() < age || runs(child, d));
            self.remembered = 2 * self.decided.len();
        }
    }
}

#[derive(Default)]
pub struct Family {
    children: Mutex<Children>,
    /// Told when a stream opens, or is refused.
    news: Condvar,
    /// Set once memlive quits: no new child is followed.
    closed: AtomicBool,
    /// A reader follows children from their fork.
    streaming: AtomicBool,
    /// Set when the eBPF reader that follows them fails: polling then
    /// takes over what it traced in each child it fed.
    ebpf_failed: std::sync::OnceLock<Arc<AtomicBool>>,
    /// See [`Family::pending_calls`].
    pending: std::sync::OnceLock<Arc<dyn PendingCalls>>,
    /// See [`Family::agent`].
    agent: std::sync::OnceLock<Arc<dyn AgentPresence>>,
}

impl Family {
    fn children(&self) -> MutexGuard<'_, Children> {
        self.children.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Opens the stream of `child`, which `parent` started, for a reader of
    /// `source`, or gives the one already open (the other reader opened it).
    /// None without room for it, and for a child that was decided about, or whose
    /// parent was: a reader finds the parent's stream closed only when it next
    /// sends something there.
    pub fn open_for(&self, parent: u32, child: u32, copy: bool, source: Source) -> Option<SyncSender<Message>> {
        let mut children = self.children();
        let closed = self.closed.load(Ordering::Acquire);
        if !children.streams.contains_key(&child) {
            if children.why_not(child).is_some() || children.why_not(parent).is_some() {
                return None;
            }
            if closed {
                children.late.insert(child);
                return None;
            }
            if children.streams.len() >= MAX_STREAMS {
                children.decide(child, Why::NoRoom);
                self.news.notify_all();
                return None;
            }
        }
        if closed {
            return None;
        }
        let s = children.streams.entry(child).or_insert_with(|| {
            let (tx, events) = std::sync::mpsc::sync_channel(STREAM_DEPTH);
            Stream { tx, events: Some(events), parent, copy, ebpf: false, agent: false }
        });
        match source {
            Source::Agent => s.agent = true,
            _ => s.ebpf = true,
        }
        self.news.notify_all();
        Some(s.tx.clone())
    }

    /// Whether `child` has a stream and started as a copy of its parent:
    /// its session then starts from its parent's model at the fork.
    pub fn copies(&self, child: u32) -> bool {
        self.children().streams.get(&child).is_some_and(|s| s.copy)
    }

    /// What there is to follow `child` with, for its collectors. Waits for a
    /// reader to report it, if one follows children: up to [`REPORT_WAIT`], or
    /// until it ends. The family keeps a sender of a stream it gives until
    /// [`Family::close`], for a reader that reports the child later.
    pub fn claim(&self, child: u32) -> Claim {
        let started = Instant::now();
        let mut ended = None;
        let mut children = self.children();
        loop {
            if let Some(s) = children.streams.get_mut(&child)
                && let Some(events) = s.events.take()
            {
                let (copy, ebpf, agent) = (s.copy, s.ebpf, s.agent);
                return Claim::Stream(Box::new(Feed { tx: s.tx.clone(), events, seed: None, copy, ebpf, agent }));
            }
            if children.why_not(child) == Some(Why::NoRoom) {
                return Claim::NoRoom;
            }
            if ended.is_none() && !target::is_alive(child) {
                ended = Some(Instant::now());
            }
            let waits = self.streaming.load(Ordering::Acquire) && !self.closed.load(Ordering::Acquire);
            let over = ended.map_or(started.elapsed() >= REPORT_WAIT, |at| at.elapsed() >= LAST_REPORT);
            if !waits || over {
                children.decide(child, Why::Decided);
                return Claim::Alone;
            }
            let news = self.news.wait_timeout(children, Duration::from_millis(10));
            children = news.unwrap_or_else(PoisonError::into_inner).0;
        }
    }

    /// A reader follows children from their fork.
    pub fn set_streaming(&self) {
        self.streaming.store(true, Ordering::Release);
    }

    /// The eBPF reader that follows children from their fork says it
    /// failed by setting `failed` (see `mlv_trace::Tracer::failed`).
    pub fn set_ebpf_failed(&self, failed: Arc<AtomicBool>) {
        let _ = self.ebpf_failed.set(failed);
    }

    /// The tracer that follows children from their fork tells their calls in
    /// progress too (see `mlv_trace::Tracer::pending_calls`).
    pub fn set_pending_calls(&self, pending: Arc<dyn PendingCalls>) {
        let _ = self.pending.set(pending);
    }

    /// Who tells the calls in progress of children followed from their fork,
    /// if eBPF traces them.
    pub fn pending_calls(&self) -> Option<Arc<dyn PendingCalls>> {
        self.pending.get().cloned()
    }

    /// The agent that follows children from their fork tells where it is.
    pub fn set_agent(&self, agent: Arc<dyn AgentPresence>) {
        let _ = self.agent.set(agent);
    }

    /// Who tells in which programs the agent is, if one follows children.
    pub fn agent(&self) -> Option<Arc<dyn AgentPresence>> {
        self.agent.get().cloned()
    }

    /// Set when the eBPF reader that follows children fails, if one does.
    pub fn ebpf_failed(&self) -> Option<Arc<AtomicBool>> {
        self.ebpf_failed.get().cloned()
    }

    /// Whether a reader follows children from their fork.
    pub fn streaming(&self) -> bool {
        self.streaming.load(Ordering::Acquire)
    }

    /// Whether the interface may follow `child`: not one that the readers had no
    /// room for. A tracer of its own instead would bring back what following
    /// from the fork saves.
    pub fn followable(&self, child: u32) -> bool {
        self.children().why_not(child) != Some(Why::NoRoom)
    }

    /// Forgets `child`'s stream, and opens no other for it. If no session took
    /// it, its events go: the readers find it closed when they next send, and
    /// stop following the child. The streams of its own children go with it
    /// unless a session took them: nobody will hear of those children any more.
    pub fn close(&self, child: u32) {
        let mut children = self.children();
        let mut closing = vec![child];
        while let Some(child) = closing.pop() {
            children.streams.remove(&child);
            children.decide(child, Why::Decided);
            closing.extend(children.untaken_of(child));
        }
    }

    /// The children whose streams no session took yet.
    pub fn untaken(&self) -> Vec<u32> {
        self.children().streams.iter().filter(|(_, s)| s.events.is_some()).map(|(&c, _)| c).collect()
    }

    /// Memlive quits: no new child is followed, and the streams no session
    /// took are closed, so that no reader waits for room in one.
    pub fn close_all(&self) {
        self.closed.store(true, Ordering::Release);
        let mut children = self.children();
        let untaken: Vec<u32> =
            children.streams.extract_if(|_, s| s.events.is_some()).map(|(child, _)| child).collect();
        children.late.extend(untaken);
        self.news.notify_all();
    }

    /// The session of `child` was only just starting when memlive quit.
    pub fn came_late(&self, child: u32) {
        self.children().late.insert(child);
    }

    /// How many children started too late to be followed, as memlive was ending.
    pub fn late(&self) -> usize {
        self.children().late.len()
    }
}

impl mlv_trace::Streams for Family {
    fn open(&self, parent: u32, child: u32, copy: bool, source: Source) -> Option<SyncSender<Message>> {
        self.open_for(parent, child, copy, source)
    }

    fn opened(&self, source: Source) -> Vec<SyncSender<Message>> {
        let reports = |s: &&Stream| if source == Source::Agent { s.agent } else { s.ebpf };
        self.children().streams.values().filter(reports).map(|s| s.tx.clone()).collect()
    }
}

#[cfg(test)]
mod tests {
    use std::process::{Child, Command, Stdio};

    use super::*;

    /// A process that runs until it is dropped.
    struct Running(Child);

    impl Running {
        fn new() -> Running {
            let sleep = Command::new("sleep").arg("1000").stdin(Stdio::null()).spawn();
            Running(sleep.expect("starting sleep"))
        }

        fn pid(&self) -> u32 {
            self.0.id()
        }
    }

    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// The process that started the children here. No process has a pid so large.
    const TARGET: u32 = u32::MAX;

    fn streaming() -> Arc<Family> {
        let family = Arc::new(Family::default());
        family.set_streaming();
        family
    }

    /// The poller can list a child before the agent has started in it: its
    /// stream is waited for.
    #[test]
    fn a_child_reported_late_has_its_stream() {
        let (family, child) = (streaming(), Running::new());
        let (reader, pid) = (family.clone(), child.pid());
        let reports = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            reader.open_for(TARGET, pid, false, Source::Agent).is_some()
        });
        let Claim::Stream(feed) = family.claim(pid) else { panic!("no stream") };
        assert!(feed.agent && !feed.ebpf && !feed.copy);
        assert!(reports.join().unwrap());
    }

    /// A child that no reader reports is followed without one. The agent that
    /// starts in it later gets no stream: nobody would read it, and the agent's
    /// reader would wait for room in it.
    #[test]
    fn a_child_followed_alone_gets_no_stream_later() {
        let (family, child) = (streaming(), Running::new());
        assert!(family.followable(child.pid()));
        assert!(matches!(family.claim(child.pid()), Claim::Alone));
        assert!(family.open_for(TARGET, child.pid(), false, Source::Agent).is_none());
        assert!(family.untaken().is_empty());
        // Nor does one that the interface declined before the agent started,
        // even once it has ended: a reader can be that far behind.
        let mut other = Running::new();
        family.close(other.pid());
        assert!(family.open_for(TARGET, other.pid(), false, Source::Agent).is_none());
        other.0.kill().unwrap();
        other.0.wait().unwrap();
        assert!(family.open_for(TARGET, other.pid(), false, Source::Agent).is_none());
    }

    /// Only a child's events tell of its own children. Once nobody reads those,
    /// no session will take the streams of its children, and none more is opened.
    #[test]
    fn the_children_of_a_child_not_followed_have_no_streams() {
        let family = streaming();
        let [child, second, third, taken, later] = std::array::from_fn(|_| Running::new());
        let open = |parent: u32, c: &Running| family.open_for(parent, c.pid(), true, Source::Agent);
        assert!(open(TARGET, &child).is_some() && open(TARGET, &taken).is_some());
        let stream = open(child.pid(), &second).expect("its parent has a stream");
        assert!(open(second.pid(), &third).is_some());
        let Claim::Stream(feed) = family.claim(taken.pid()) else { panic!("no stream") };
        family.close(child.pid());
        assert!(family.untaken().is_empty());
        // Its reader finds it closed, rather than full for ever.
        assert!(stream.send(Message::Events(Vec::new())).is_err());
        assert!(open(child.pid(), &later).is_none(), "nobody reads its parent's events");
        // A child that is followed has its events, and its children theirs.
        assert!(feed.tx.send(Message::Events(Vec::new())).is_ok());
        assert!(open(taken.pid(), &later).is_some());
    }

    /// Nothing else tells of a child that starts as memlive ends: it has neither a
    /// session nor a recording.
    #[test]
    fn the_children_that_come_too_late_are_counted() {
        let family = streaming();
        let [taken, declined, untaken, starting, later] = std::array::from_fn(|_| Running::new());
        let open = |c: &Running, source| family.open_for(TARGET, c.pid(), true, source).is_some();
        assert!([&taken, &declined, &untaken, &starting].map(|c| open(c, Source::Agent)) == [true; 4]);
        assert!([&taken, &starting].iter().all(|c| matches!(family.claim(c.pid()), Claim::Stream(_))));
        family.close(declined.pid());
        assert_eq!(family.late(), 0);
        family.close_all();
        assert_eq!(family.late(), 1);
        // Another reader reports them again.
        assert!(![&taken, &declined, &untaken].iter().any(|c| open(c, Source::Ebpf)));
        assert_eq!(family.late(), 1);
        family.came_late(starting.pid());
        assert!(!open(&later, Source::Agent));
        assert_eq!(family.late(), 3);
    }

    /// Only a child refused for lack of room is said to be.
    #[test]
    fn a_child_is_refused_only_without_room() {
        let family = streaming();
        let children: Vec<Running> = (0..MAX_STREAMS + 2).map(|_| Running::new()).collect();
        let (within, more) = children.split_at(MAX_STREAMS);
        let open = |c: &Running| family.open_for(TARGET, c.pid(), false, Source::Agent).is_some();
        assert!(within.iter().all(open));
        assert!(!open(&more[0]));
        assert!(!family.followable(more[0].pid()));
        assert!(matches!(family.claim(more[0].pid()), Claim::NoRoom));
        assert!(family.followable(more[1].pid()), "nobody asked for a stream for it");
    }

    /// One that has ended is not waited for as long as one that runs, and a
    /// process that gets its pid is another child.
    #[test]
    fn a_child_that_ended_is_not_waited_for() {
        let family = streaming();
        let mut child = Running::new();
        child.0.kill().unwrap();
        child.0.wait().unwrap();
        let started = Instant::now();
        assert!(matches!(family.claim(child.pid()), Claim::Alone));
        assert!(started.elapsed() < REPORT_WAIT / 2);
        let later = Running::new();
        let earlier = Decision { why: Why::Decided, started: Some(1), at: Instant::now() };
        let mut children = family.children();
        children.decided.insert(later.pid(), earlier);
        assert!(children.why_not(later.pid()).is_none());
    }

    /// What is remembered of children that ended goes in time.
    #[test]
    fn children_that_ended_are_forgotten() {
        let family = streaming();
        let child = Running::new();
        family.close(child.pid());
        // No process has these pids either.
        for gone in 0..10 * REMEMBERED as u32 {
            family.close(TARGET / 2 + gone);
        }
        let mut children = family.children();
        assert_eq!(children.decided.len(), 10 * REMEMBERED + 1, "a reader may still report them");
        children.remembered = 0;
        children.forget_ended(Duration::ZERO);
        assert_eq!(children.decided.len(), 1);
        assert!(children.why_not(child.pid()).is_some(), "it still runs");
    }
}
