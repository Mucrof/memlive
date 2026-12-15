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

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard};

use mlv_core::{Message, Source};
use mlv_proc::poller::PendingCalls;

/// Most streams open at once: as many children as the interface shows
/// besides the target.
pub const MAX_STREAMS: usize = mlv_tui::sessions::MAX_PROCESSES - 1;

/// Messages a child's stream holds before its readers wait: more than a
/// pipeline stage, since nothing reads it until the interface has followed
/// the child, a tenth of a second or more after the fork.
const STREAM_DEPTH: usize = 4 * mlv_core::PIPELINE_DEPTH;

/// A child's stream.
struct Stream {
    /// Where the readers send the child's events; the collectors send
    /// into it too.
    tx: SyncSender<Message>,
    /// The child's events, until the child's session takes them.
    events: Option<Receiver<Message>>,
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

#[derive(Default)]
pub struct Family {
    streams: Mutex<HashMap<u32, Stream>>,
    /// Set once memlive quits: no new child is followed.
    closed: AtomicBool,
    /// A reader follows children from their fork: a child without a
    /// stream is then not followed at all (see [`Family::followable`]).
    streaming: AtomicBool,
    /// Set when the eBPF reader that follows them fails: polling then
    /// takes over what it traced in each child it fed.
    ebpf_failed: std::sync::OnceLock<Arc<AtomicBool>>,
    /// See [`Family::pending_calls`].
    pending: std::sync::OnceLock<Arc<dyn PendingCalls>>,
}

impl Family {
    fn streams(&self) -> MutexGuard<'_, HashMap<u32, Stream>> {
        self.streams.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Opens `child`'s stream for a reader of `source`, or gives the one
    /// already open (the other reader opened it).
    pub fn open_for(&self, child: u32, copy: bool, source: Source) -> Option<SyncSender<Message>> {
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        let mut streams = self.streams();
        if !streams.contains_key(&child) && streams.len() >= MAX_STREAMS {
            return None;
        }
        let s = streams.entry(child).or_insert_with(|| {
            let (tx, events) = std::sync::mpsc::sync_channel(STREAM_DEPTH);
            Stream { tx, events: Some(events), copy, ebpf: false, agent: false }
        });
        match source {
            Source::Agent => s.agent = true,
            _ => s.ebpf = true,
        }
        Some(s.tx.clone())
    }

    /// Whether `child` has a stream and started as a copy of its parent:
    /// its session then starts from its parent's model at the fork.
    pub fn copies(&self, child: u32) -> bool {
        self.streams().get(&child).is_some_and(|s| s.copy)
    }

    /// Takes `child`'s stream for its collectors. The family keeps a sender
    /// until [`Family::close`], for a reader that reports the child later.
    pub fn take(&self, child: u32) -> Option<Feed> {
        let mut streams = self.streams();
        let s = streams.get_mut(&child)?;
        let events = s.events.take()?;
        Some(Feed { tx: s.tx.clone(), events, seed: None, copy: s.copy, ebpf: s.ebpf, agent: s.agent })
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

    /// Set when the eBPF reader that follows children fails, if one does.
    pub fn ebpf_failed(&self) -> Option<Arc<AtomicBool>> {
        self.ebpf_failed.get().cloned()
    }

    /// Whether the interface may follow `child`: while a reader follows
    /// children from their fork, only one with a stream. One without was
    /// refused for lack of room, and starting a tracer of its own instead
    /// would bring back what following from the fork saves.
    pub fn followable(&self, child: u32) -> bool {
        !self.streaming.load(Ordering::Acquire) || self.streams().contains_key(&child)
    }

    /// Forgets `child`'s stream. If no session took it, its events go:
    /// the readers find it closed when they next send, and stop following
    /// the child.
    pub fn close(&self, child: u32) {
        self.streams().remove(&child);
    }

    /// The children whose streams no session took yet.
    pub fn untaken(&self) -> Vec<u32> {
        self.streams().iter().filter(|(_, s)| s.events.is_some()).map(|(&c, _)| c).collect()
    }

    /// Memlive quits: no new child is followed, and the streams no session
    /// took are closed, so that no reader waits for room in one.
    pub fn close_all(&self) {
        self.closed.store(true, Ordering::Release);
        self.streams().retain(|_, s| s.events.is_none());
    }
}

impl mlv_trace::Streams for Family {
    fn open(&self, _parent: u32, child: u32, copy: bool, source: Source) -> Option<SyncSender<Message>> {
        self.open_for(child, copy, source)
    }

    fn opened(&self, source: Source) -> Vec<SyncSender<Message>> {
        let reports = |s: &&Stream| if source == Source::Agent { s.agent } else { s.ebpf };
        self.streams().values().filter(reports).map(|s| s.tx.clone()).collect()
    }
}
