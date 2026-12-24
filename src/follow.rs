//! Following the children a program forks, each in a session of its own.

use std::path::PathBuf;
use std::sync::{Arc, mpsc};

use anyhow::{Result, bail};
use mlv_core::Message;
use mlv_format::Recorder;
use mlv_proc::{ProcessMemory, target};
use mlv_tui::{App, TargetSummary};

use crate::cli::{PollArgs, SessionArgs};
use crate::collectors::{Collectors, summary};
use crate::family::{Claim, Family};
use crate::monotonic_ns;
use crate::record::{Kept, finish_recording, record_path, start_recording};
use crate::rewind::Buffers;

/// Why a child that its parent's tracer or agent reported is not followed.
pub(super) const NO_ROOM: &str = "memlive already follows as many child processes as it can";

/// Whether memlive can follow `child` in /proc alone, or why not.
pub(super) fn may_follow_alone(child: u32) -> Result<()> {
    if !target::is_alive(child) {
        bail!("it ended before memlive could look at it");
    }
    match target::read_maps_text(child) {
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            bail!("it runs with other rights than memlive, so memlive may not look at its memory. Root may")
        }
        _ => Ok(()),
    }
}

/// Starts sessions for the target's child processes when following them
/// (`-f`), and stops them once the interface is done. Each child is collected
/// as `memlive attach` would collect it, with the same options, as soon as it
/// is reported.
pub(super) struct Follower {
    poll: PollArgs,
    /// What each child's session keeps: its recording or rewind buffer.
    session: SessionArgs,
    /// The children are memlive's descendants (those of a launched
    /// program), which it may stop and read without root.
    descendants: bool,
    /// The streams of children followed from their fork.
    family: Arc<Family>,
    /// The rewind buffers of the program and its children.
    buffers: Buffers,
    /// Collectors started in threads of their own come back here.
    started_tx: mpsc::Sender<Started>,
    started_rx: mpsc::Receiver<Started>,
    children: Vec<FollowedChild>,
    /// Children no longer shown, being stopped; each thread returns the
    /// recording it kept.
    finishing: Vec<std::thread::JoinHandle<Option<Kept>>>,
    /// `--log`, which the children's sessions write too.
    log: Option<mlv_tui::messages::MessageLog>,
}

/// A child's collectors, started for the child, with its target summary
/// and, for a child followed from its fork, its parent's model then.
type Started = (u32, Result<(Collectors, TargetSummary, Option<mlv_core::Model>), String>);

struct FollowedChild {
    pid: u32,
    collectors: Option<Collectors>,
    /// Once the child exited: the thread that stops what collected from it
    /// and gives the collectors back. That takes about a second with eBPF,
    /// more with uprobes, which the kernel detaches one after the other.
    releasing: Option<std::thread::JoinHandle<Collectors>>,
    recorder: Option<Recorder>,
    record: Option<(PathBuf, bool)>,
}

impl FollowedChild {
    fn new(pid: u32, collectors: Collectors) -> FollowedChild {
        FollowedChild { pid, collectors: Some(collectors), releasing: None, recorder: None, record: None }
    }

    /// The child exited: stops what collects from it, in a thread of its
    /// own. Its session still shows the recording.
    fn release(&mut self) {
        if let Some(mut c) = self.collectors.take() {
            self.releasing = Some(std::thread::spawn(move || {
                c.release_target();
                c
            }));
        }
    }

    /// Stops the collectors, once the session is gone, and finishes the
    /// recording; returns it if kept.
    fn finish(mut self) -> Option<Kept> {
        let c = self.collectors.take().or_else(|| self.releasing.take().and_then(|t| t.join().ok()));
        if let Some(c) = c {
            c.stop();
        }
        finish_recording(self.recorder, self.record)
    }
}

impl Follower {
    pub(super) fn new(
        poll: &PollArgs,
        session: &SessionArgs,
        descendants: bool,
        buffers: Buffers,
        family: Arc<Family>,
        log: Option<mlv_tui::messages::MessageLog>,
    ) -> Self {
        let (started_tx, started_rx) = mpsc::channel();
        Follower {
            poll: poll.clone(),
            session: session.clone(),
            descendants,
            family,
            buffers,
            started_tx,
            started_rx,
            children: Vec::new(),
            finishing: Vec::new(),
            log,
        }
    }

    /// Gives a child's started collectors an interface and a recording,
    /// both starting from `inherited` for a child followed from its fork.
    fn open(
        &mut self,
        child: u32,
        mut c: Collectors,
        target: TargetSummary,
        inherited: Option<mlv_core::Model>,
    ) -> Result<(App, mpsc::Receiver<Message>)> {
        let collected = c.collected.take().expect("not taken yet");
        let record = record_path(&self.session, child, target.parent);
        let family = self.family.clone();
        let mut app = App::new(target.clone())
            .with_clock(monotonic_ns)
            .with_focus(c.focus.clone())
            .with_fork_snapshots(move |grandchild| family.copies(grandchild));
        // The pid of a child that had ended may name another process by now:
        // its memory and its files are not read.
        if c.traced_only {
            app.traced_only = true;
        } else {
            app = app
                .with_memory(Box::new(ProcessMemory::new(child)))
                .with_contents(c.searcher(child))
                .with_ripples(c.searcher(child))
                .with_symbols(Arc::new(mlv_trace::inspect::ElfSymbols::of_process(child)));
        }
        if let Some(log) = &self.log {
            app = app.with_log(log.clone());
        }
        if !mlv_proc::pagemap::soft_dirty_supported() {
            app = app.without_write_heat();
        }
        if let Some(model) = &inherited {
            app = app.with_model(model.clone());
        }
        let size = self.buffers.next(self.session.rewind_limit);
        let (rx, recorder, limit) =
            match start_recording(&target, record.as_ref(), size, collected, &mut app, c.sender(), inherited) {
                Ok(r) => r,
                Err(e) => {
                    c.stop();
                    return Err(e);
                }
            };
        self.buffers.add(child, limit, recorder.as_ref());
        if let Some(w) = &c.walker {
            app = app.with_heap_walker(w.requester(), true);
        }
        if let Some(k) = &c.capturer {
            app = app.with_capturer(k.requester());
        }
        if let Some(p) = &c.pointers {
            app = app.with_pointer_scanner(p.clone());
        }
        if let Some(board) = c.computer(child) {
            app = app.with_computer(board);
        }
        self.children.push(FollowedChild { recorder, record, ..FollowedChild::new(child, c) });
        Ok((app, rx))
    }

    /// Stops every child's collectors, in parallel, and finishes their
    /// recordings; returns the recordings kept. The family counts the children
    /// whose collectors were still starting: they have no recording.
    pub(super) fn finish(mut self) -> Vec<Kept> {
        // Collectors still starting are stopped as they arrive. Without
        // this end of the channel, the wait ends when the last thread that
        // starts some is gone, also if it panicked without a word.
        drop(self.started_tx);
        for (pid, started) in self.started_rx.iter() {
            self.family.came_late(pid);
            if let Ok((c, _, _)) = started {
                self.children.push(FollowedChild::new(pid, c));
            }
        }
        let stops: Vec<_> = self.children.into_iter().map(|c| std::thread::spawn(move || c.finish())).collect();
        stops.into_iter().chain(self.finishing).filter_map(|t| t.join().ok().flatten()).collect()
    }
}

impl mlv_tui::Follow for Follower {
    fn follow(&mut self, child: u32, parent: u32, name: &str, inherited: Option<mlv_core::Model>) {
        let (tx, poll, descendants) = (self.started_tx.clone(), self.poll.clone(), self.descendants);
        let (family, of) = (self.family.clone(), self.family.clone());
        let name = name.to_string();
        let start = move || {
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
            let info = match target::inspect(child) {
                Ok(info) => info,
                // Gone from /proc: it ended, and its parent reaped it. What
                // was traced of it from its fork is all there is to show.
                Err(_) if feed.is_some() && !target::is_alive(child) => {
                    let feed = feed.take().expect("checked above");
                    let info = target::TargetInfo { pid: child, name, cmdline: String::new(), exe: None };
                    let mut target = summary(&info, false);
                    target.parent = Some(parent);
                    let c = Collectors::traced_only(child, feed, &family, &mut target);
                    return anyhow::Ok((c, target, inherited));
                }
                Err(e) => return Err(e),
            };
            let mut target = summary(&info, false);
            target.parent = Some(parent);
            let c = Collectors::start(child, &poll, &mut target, None, descendants, Some(&family), feed)?;
            anyhow::Ok((c, target, inherited))
        };
        // Whatever happens, one answer comes back for the child (or its
        // thread goes away, see `finish`). Without a session, nobody reads its
        // stream.
        let spawned = std::thread::Builder::new().name("mlv-follow".into()).spawn(move || {
            let started = start();
            if started.is_err() {
                of.close(child);
            }
            let _ = tx.send((child, started.map_err(|e| format!("{e:#}"))));
        });
        if let Err(e) = spawned {
            self.family.close(child);
            let _ = self.started_tx.send((child, Err(format!("cannot start a thread: {e}"))));
        }
    }

    fn started(&mut self) -> Vec<(u32, Result<mlv_tui::sessions::Session, String>)> {
        let mut out = Vec::new();
        while let Ok((child, result)) = self.started_rx.try_recv() {
            let session = result.and_then(|(c, target, inherited)| {
                self.open(child, c, target, inherited).map_err(|e| format!("{e:#}"))
            });
            out.push((child, session));
        }
        out
    }

    fn decline(&mut self, child: u32) {
        self.family.close(child);
    }

    fn followable(&self, child: u32) -> bool {
        self.family.followable(child)
    }

    fn exited(&mut self, child: u32) {
        if let Some(c) = self.children.iter_mut().find(|c| c.pid == child) {
            c.release();
        }
    }

    fn unfollow(&mut self, child: u32) {
        self.buffers.remove(child);
        if let Some(i) = self.children.iter().position(|c| c.pid == child) {
            let c = self.children.remove(i);
            self.finishing.push(std::thread::spawn(move || c.finish()));
        }
    }
}
