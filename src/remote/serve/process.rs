//! A process serve collects from: its stream, which a thread forwards to
//! its viewers, the requests about it, and what is not sent of it after
//! its end.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use anyhow::{Context, Result};
use mlv_core::contents::CaptureRequest;
use mlv_core::focus::Focus;
use mlv_core::leaks::moment::{HeapAsker, HeapAsks};
use mlv_core::leaks::{Judge, KnownHeap};
use mlv_core::memory::MemoryReader;
use mlv_core::pointers::PointerScanner;
use mlv_core::ripples::{LiveBlocks, Progress, RippleReader};
use mlv_core::search::ContentSearcher;
use mlv_core::{Body, Message, Model};
use mlv_format::wire::{self, Reply, Request, ToViewer};
use mlv_proc::search::{ITSELF, ProcessContents};
use mlv_proc::{ProcessMemory, target};
use mlv_tui::TargetSummary;

use crate::collectors::Collectors;
use crate::monotonic_ns;
use crate::remote::lock;
use crate::remote::serve::viewer::{Scan, Viewer};
use crate::remote::serve::{PROGRAM_RUNS, Server};

/// What a process's stream goes through on serve.
#[derive(Default)]
pub(super) struct Stream {
    /// Every event sent so far applied: what a viewer that joins starts
    /// from.
    pub(super) model: Model,
    /// What leak scans ask of the model.
    pub(super) asks: HeapAsks,
    /// The viewers it goes to.
    pub(super) viewers: Vec<Arc<Viewer>>,
    /// The model at the fork of each child collected from its fork, until
    /// a viewer follows the child or declines it.
    pub(super) forks: Vec<(u32, Model)>,
}

/// What the viewers' requests reach: handles on the collectors, which are
/// dropped before the collectors stop (they wait for these channels to
/// close).
pub(super) struct Handles {
    pub(super) focus: Arc<Focus>,
    pub(super) marks: mpsc::SyncSender<Message>,
    pub(super) walker: Option<mpsc::SyncSender<mlv_core::walk::WalkBound>>,
    pub(super) capturer: Option<mpsc::SyncSender<CaptureRequest>>,
    pub(super) pointers: Option<Arc<mlv_proc::pointers::ProcessPointers>>,
}

/// A process serve collects from: the target, or a child it follows.
pub(super) struct Process {
    pub(super) pid: u32,
    /// The process itself, which its pid names only until it has ended and
    /// been reaped (see [`target::Pin`]).
    pub(super) pin: Arc<target::Pin>,
    pub(super) target: TargetSummary,
    pub(super) from_fork: bool,
    pub(super) can: (bool, bool, bool),
    pub(super) memory: ProcessMemory,
    pub(super) handles: Mutex<Option<Handles>>,
    /// The model and the viewers under one lock: a viewer that joins gets
    /// the model, then every event after it and none twice.
    pub(super) stream: Mutex<Stream>,
    pub(super) collectors: Mutex<Option<Collectors>>,
    /// Its stream ended, or it exited: what collects from it was released.
    pub(super) ended: AtomicBool,
    /// It exited: its handles are gone, and requests are answered that the
    /// program has ended.
    pub(super) exited: AtomicBool,
    /// It came to run as another user (see [`target::Pin::changed_owner`]),
    /// and its stream was cut there: nothing more of it is sent.
    pub(super) foreign: AtomicBool,
    /// The copies and marks viewers asked for that have not come back in
    /// the stream yet, the most recent [`ASKED_MAX`].
    pub(super) asked: Mutex<Vec<Asked>>,
    pub(super) forwarder: Mutex<Option<std::thread::JoinHandle<()>>>,
}

/// A copy or a mark a viewer asked for, which comes back in the stream:
/// whom to tell if it does not (see [`Process::unless_ended`]). The
/// interface counts the marks it waits for, and numbers its next one
/// after them: told of another viewer's, it would count one too few.
pub(super) struct Asked {
    what: Asking,
    viewer: std::sync::Weak<Viewer>,
}

pub(super) enum Asking {
    /// A copy, its mark with it.
    Copy(CaptureRequest),
    /// A mark, with the time serve gave it, and its label.
    Mark(u64, Arc<str>),
}

/// The most copies and marks kept waiting for a process (see
/// [`Process::asked`]): a copy waits while it is made, one at a time, and
/// a mark while the collectors catch up.
const ASKED_MAX: usize = 64;

impl Process {
    /// Starts serving `c`'s stream, from `model`. `listed` runs once the
    /// process is in the server's list, before its stream forwards any
    /// event: a viewer that joins there gets every event, none of them
    /// folded into the model it starts from.
    pub(super) fn spawn(
        server: &Arc<Server>,
        mut c: Collectors,
        target: TargetSummary,
        pin: Arc<target::Pin>,
        model: Model,
        from_fork: bool,
        listed: impl FnOnce(),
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
            pin,
            target,
            from_fork,
            can,
            memory: ProcessMemory::new(pid),
            handles: Mutex::new(Some(handles)),
            stream: Mutex::new(Stream { model, ..Stream::default() }),
            collectors: Mutex::new(Some(c)),
            ended: AtomicBool::new(false),
            exited: AtomicBool::new(false),
            foreign: AtomicBool::new(false),
            asked: Mutex::new(Vec::new()),
            forwarder: Mutex::new(None),
        });
        lock(&server.processes).push(p.clone());
        listed();
        let (server_, p_) = (server.clone(), p.clone());
        let forwarder = std::thread::Builder::new()
            .name("mlv-serve-stream".into())
            .spawn(move || forward(&server_, &p_, collected));
        let forwarder = match forwarder {
            Ok(forwarder) => forwarder,
            Err(e) => {
                lock(&server.processes).retain(|q| !Arc::ptr_eq(q, &p));
                return Err(e).context("cannot start the thread that serves a stream");
            }
        };
        *lock(&p.forwarder) = Some(forwarder);
        Ok(p)
    }

    /// Adds `viewer` to the stream: it gets the process's description and
    /// model, then every event from there on.
    pub(super) fn join(&self, viewer: &Arc<Viewer>) {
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

    /// Keeps whom to tell if what `viewer` asked for does not come back.
    fn ask(&self, what: Asking, viewer: &Arc<Viewer>) {
        let mut asked = lock(&self.asked);
        asked.retain(|a| a.viewer.strong_count() > 0);
        if asked.len() >= ASKED_MAX {
            asked.remove(0);
        }
        asked.push(Asked { what, viewer: Arc::downgrade(viewer) });
    }

    /// Who asked for `what`, which came back or will not, kept waiting no
    /// more: `None` if serve does not know (more were asked since), and
    /// `Some(None)` if the viewer that asked went.
    pub(super) fn asker(&self, what: impl Fn(&Asking) -> bool) -> Option<Option<Arc<Viewer>>> {
        let mut asked = lock(&self.asked);
        let at = asked.iter().position(|a| what(&a.what))?;
        Some(asked.remove(at).viewer.upgrade())
    }

    /// The model at `child`'s fork, if one was kept.
    pub(super) fn take_fork(&self, child: u32) -> Option<Model> {
        let mut s = lock(&self.stream);
        let i = s.forks.iter().position(|(c, _)| *c == child)?;
        Some(s.forks.swap_remove(i).1)
    }

    /// Answers a request of a viewer: every request that waits for an answer
    /// gets one, its result or why it was not made. Nothing is asked of a
    /// process that has ended: by its pid, it would be asked of the process
    /// that has the pid next; nor of one that runs as another user now, which
    /// its own user may not read.
    pub(super) fn handle(self: &Arc<Process>, viewer: &Arc<Viewer>, request: Request) {
        let handles = lock(&self.handles);
        let unserved = lost(&self.pin);
        let Some(h) = handles.as_ref().filter(|_| unserved.is_none()) else {
            drop(handles);
            let why = match unserved {
                Some(why) => why,
                None if self.exited.load(Ordering::Relaxed) => ENDED,
                None => "memlive serve no longer collects from this process",
            };
            refuse(viewer, self.pid, request, why);
            return;
        };
        match request {
            Request::Focus { start, end } => h.focus.set(start, end),
            Request::Heat { writes, accesses } => {
                h.focus.set_heat(writes);
                h.focus.set_access_heat(accesses);
            }
            Request::Sharing(on) => h.focus.set_sharing(on),
            // The walk, or why it failed, comes in the stream; one asked for
            // while another waits to start is made by that one. A viewer
            // asks for walks within the budget of W only: the wire has no
            // other kind.
            Request::Walk => {
                let why = match h.walker.as_ref().map(|w| w.try_send(mlv_core::walk::WalkBound::Budget)) {
                    Some(Ok(()) | Err(mpsc::TrySendError::Full(_))) => None,
                    Some(Err(mpsc::TrySendError::Disconnected(_))) => Some("the heap walker has stopped"),
                    None => Some("memlive serve cannot stop this program"),
                };
                if let Some(why) = why {
                    refuse(viewer, self.pid, Request::Walk, why);
                }
            }
            // The mark comes back in the stream, or why it was not set. It
            // is never waited for: the stream may have no room while the
            // collectors catch up, and the interface refuses a mark then
            // too.
            Request::Mark(e) => {
                let why = match mark_from_viewer(e) {
                    Ok(mark) => match h.marks.try_send(Message::Events(vec![mark.clone()])) {
                        Ok(()) => {
                            if let Body::Mark { label } = mark.body {
                                self.ask(Asking::Mark(mark.ts_ns, label), viewer);
                            }
                            None
                        }
                        Err(mpsc::TrySendError::Full(_)) => Some(
                            "memlive serve is still catching up with the program. Set the mark again in a moment"
                                .to_string(),
                        ),
                        Err(mpsc::TrySendError::Disconnected(_)) => Some(
                            "memlive serve gets no more data from this \
                                                                          process"
                                .into(),
                        ),
                    },
                    Err(why) => Some(why),
                };
                if let Some(why) = why {
                    viewer.answer(&ToViewer::Warning {
                        pid: self.pid,
                        text: format!("{}: {why}", mlv_core::MARK_NOT_SET),
                    });
                }
            }
            Request::Capture(req) => {
                // Bounded as a mark is: its label goes into the stream with the
                // copy and its mark, to every viewer and recording. A copy
                // refused is said to the viewer that asked alone, whose
                // interface counts the marks it waits for, and records the
                // warning if it records.
                let kept = mlv_core::contents::NOT_KEPT;
                let refused = match (capture_from_viewer(&req), &h.capturer) {
                    (Err(why), _) => Some(format!("{kept}: {why}")),
                    (Ok(()), Some(k)) => match k.try_send(req.clone()) {
                        Ok(()) => {
                            self.ask(Asking::Copy(req.clone()), viewer);
                            None
                        }
                        Err(_) => {
                            Some(format!("{kept} at {}: memlive serve is still copying the last contents", req.label))
                        }
                    },
                    (Ok(()), None) => Some(format!("{kept} at {}: this collector cannot stop the program", req.label)),
                };
                if let Some(text) = refused {
                    viewer.answer(&ToViewer::Warning { pid: self.pid, text });
                }
            }
            Request::Read { id, addr, len } => {
                let mut buf = vec![0u8; len.min(1 << 20) as usize];
                let read = self.memory.read(addr, &mut buf).map(|n| {
                    buf.truncate(n);
                    buf
                });
                // Read by pid: what was read is this process's only if it
                // had not ended once read, and its user's to read only if
                // it did not run as another user by then.
                let read = match lost(&self.pin) {
                    Some(why) => Err(why.into()),
                    None => read,
                };
                viewer.answer(&ToViewer::Reply { id, reply: Reply::Memory(read) });
            }
            // Scans take a while: in the viewer's scan thread, so that focus
            // and reads go on meanwhile.
            Request::WhoPoints { id, start, end, limit } => {
                let (pin, pointers) = (self.pin.clone(), h.pointers.clone());
                viewer.scan(Scan {
                    make: Box::new(move || {
                        let hits = scanned(&pin, || match &pointers {
                            Some(p) => p.who_points(start, end, limit as usize),
                            None => Err("memlive serve cannot stop this program".into()),
                        });
                        ToViewer::Reply { id, reply: Reply::Pointers(hits) }
                    }),
                    not_made: Box::new(move |why| ToViewer::Reply { id, reply: Reply::Pointers(Err(why.into())) }),
                });
            }
            Request::Reach { id } => {
                let (process, pointers) = (self.clone(), h.pointers.clone());
                viewer.scan(Scan {
                    make: Box::new(move || {
                        let reach = scanned(&process.pin, || match &pointers {
                            Some(p) => {
                                let (heap, asker) = process.heap();
                                p.reachability(&heap, Some(&asker))
                            }
                            None => Err("memlive serve cannot stop this program".into()),
                        });
                        ToViewer::Reply { id, reply: Reply::Reach(reach) }
                    }),
                    not_made: Box::new(move |why| ToViewer::Reply { id, reply: Reply::Reach(Err(why.into())) }),
                });
            }
            // One step of a search, which takes a moment whatever is asked for
            // ([`mlv_core::search::step`] checks it).
            Request::Search { id, what, from, limit } => {
                let (pid, pin, itself) = (self.pid, self.pin.clone(), viewer.peer == Some(self.pid));
                viewer.scan(Scan {
                    make: Box::new(move || {
                        let found = scanned(&pin, || match itself {
                            true => Err(ITSELF.into()),
                            false => ProcessContents::new(pid).look(&what, from, limit as usize),
                        });
                        ToViewer::Reply { id, reply: Reply::Found(found) }
                    }),
                    not_made: Box::new(move |why| ToViewer::Reply { id, reply: Reply::Found(Err(why.into())) }),
                });
            }
            Request::Ripples { id, start, end } => {
                let process = self.clone();
                viewer.scan(Scan {
                    make: Box::new(move || {
                        let found = scanned(&process.pin, || {
                            let (blocks, mapped) = {
                                let s = lock(&process.stream);
                                let mapped = s.model.vma_at(start).map_or(start, |v| v.end);
                                (LiveBlocks::of(s.model.heap(), s.model.last_ts_ns()), mapped)
                            };
                            // Where there is no block, all of the range is read: no
                            // more than is mapped, whatever the viewer asks for.
                            let end = if blocks.any_in(start, end) { end } else { end.min(mapped) };
                            ProcessContents::new(process.pid).ripples(&blocks, start, end, &Progress::default())
                        });
                        ToViewer::Reply { id, reply: Reply::Ripples(found) }
                    }),
                    not_made: Box::new(move |why| ToViewer::Reply { id, reply: Reply::Ripples(Err(why.into())) }),
                });
            }
        }
    }

    /// What is known of its heap by now, and what tells more: how it was at a
    /// moment.
    fn heap(self: &Arc<Process>) -> (KnownHeap, HeapAsker) {
        let s = lock(&self.stream);
        let p = self.clone();
        let asker = s.asks.asker(move || {
            let Stream { model, asks, .. } = &mut *lock(&p.stream);
            asks.settle(model.heap());
        });
        (KnownHeap::of(s.model.heap()), asker)
    }

    /// The process exited: its handles go, which act on it by its pid, a
    /// pid that names another process once this one has been reaped, and
    /// every request from now on is answered that the program has ended.
    pub(super) fn exited(&self) {
        self.exited.store(true, Ordering::Relaxed);
        drop(lock(&self.handles).take());
    }

    /// Takes out of `events` what may be of another process than this one: the
    /// copies of memory and the heap walks made by its pid, if it has ended by
    /// now, since the pid may name the process that got it next; and everything
    /// after its end, in this batch or since an earlier one, which as root eBPF
    /// goes on tracing by the pid. A copy goes with the mark it was asked for,
    /// as when a copy fails. Gives the warnings that say what was not kept, and
    /// that a viewer's mark after the end was not set.
    ///
    /// Of a process that has come to run as another user (see
    /// [`target::Pin::changed_owner`]), which its own user may no longer read,
    /// nothing is sent from the program it executed as that user on, nor, if no
    /// such program is in the batch, from the batch in which the change was
    /// seen on: its copies and walks are taken out as after its end, and the
    /// viewers are told.
    ///
    /// What tracing costs, which the tracer tells every second whether or not
    /// the program still runs, is memlive's own count: it is sent after the
    /// end too, and never counted as taken out.
    ///
    /// What the agent tells is sent wherever it comes: the program wrote it
    /// itself, before its end. Most of it comes before the end, the copy that
    /// the leak scan looks through too, unless the thread that reads it fell
    /// behind the one that notices the end (see [`mlv_core::sequencer`]).
    ///
    /// The names of a stack seen before an end (in `model`, or earlier in
    /// the batch), which the symbolizer gives once it has read the files
    /// mapped, often after the end, are kept: the symbolizer reads by the
    /// pid no more once the program has ended (not so once it runs as
    /// another user). Everything else taken out without a warning of
    /// its own is counted, for [`Unsent`] to say. Dropping the names too
    /// would serve nearly every stack without its names.
    pub(super) fn unless_ended(&self, events: &mut Vec<mlv_core::Event>, model: &Model) -> TakenOut {
        let lost = lost(&self.pin);
        let mut notes = Vec::new();
        // Who asked for each copy and viewer's mark of the batch, which is
        // waited for no more: it came, or will not.
        let askers: Vec<Option<Option<Arc<Viewer>>>> = if lock(&self.asked).is_empty() {
            Vec::new()
        } else {
            events
                .iter()
                .map(|e| match &e.body {
                    Body::Contents(c) => self.asker(
                        |a| matches!(a, Asking::Copy(r) if r.label == c.label && c.start <= r.start && r.end <= c.end),
                    ),
                    Body::Mark { label } if e.src == mlv_core::Source::Launcher => {
                        self.asker(|a| matches!(a, Asking::Mark(ts, l) if *ts == e.ts_ns && l == label))
                    }
                    _ => None,
                })
                .collect()
        };
        // Where what is not sent starts, and why.
        let (end, why_after) = if self.exited.load(Ordering::Relaxed) {
            (0, ENDED)
        } else if self.foreign.load(Ordering::Relaxed) {
            (0, ANOTHER_USER)
        } else if lost == Some(ANOTHER_USER) {
            self.foreign.store(true, Ordering::Relaxed);
            notes.push(format!("memlive serve sends nothing more about this process: {ANOTHER_USER}"));
            (events.iter().position(|e| matches!(e.body, Body::Exec { .. })).unwrap_or(0), ANOTHER_USER)
        } else {
            (events.iter().position(|e| matches!(e.body, Body::Exit(_))).map_or(events.len(), |at| at + 1), ENDED)
        };
        let made = |e: &mlv_core::Event| matches!(e.body, Body::Contents(_) | Body::HeapWalk(_));
        let by_pid = events[..end].iter().any(made) && lost.is_some();
        let why_by_pid = lost.unwrap_or(ENDED);
        let mut out = TakenOut { notes: Vec::new(), answers: Vec::new(), unsent: 0, why: why_after };
        if end == events.len() && !by_pid && notes.is_empty() {
            return out;
        }
        let of_agent = |e: &mlv_core::Event| why_after == ENDED && e.src == mlv_core::Source::Agent;
        let seen: std::collections::HashSet<mlv_core::heap::StackId> = events
            .iter()
            .enumerate()
            .filter_map(|(at, e)| match e.body {
                Body::Stack { id, .. } if at < end || of_agent(e) => Some(id),
                _ => None,
            })
            .collect();
        let named = |id| seen.contains(&id) || model.heap().stack(id).is_some();
        let copies: Vec<(u64, Arc<str>)> = events
            .iter()
            .enumerate()
            .filter_map(|(at, e)| match &e.body {
                Body::Contents(c) if at >= end || by_pid => Some((e.ts_ns, c.label.clone())),
                _ => None,
            })
            .collect();
        // What a viewer asked for is said to it alone, as a refusal is; to
        // none if it went; to every viewer if serve no longer knows who
        // asked.
        let mut answers = Vec::new();
        let mut tell = |at: Option<usize>, text: String| match at.and_then(|at| askers.get(at).cloned()).flatten() {
            Some(Some(viewer)) => answers.push((viewer, text)),
            Some(None) => {}
            None => notes.push(text),
        };
        let mut at = 0;
        events.retain(|e| {
            let after = at >= end;
            at += 1;
            let why = if after { why_after } else { why_by_pid };
            match &e.body {
                Body::Contents(c) if after || by_pid => {
                    tell(Some(at - 1), format!("{} at {}: {why}", mlv_core::contents::NOT_KEPT, c.label));
                    false
                }
                Body::HeapWalk(_) if after || by_pid => {
                    tell(None, format!("memlive could not walk the heap: {why}"));
                    false
                }
                Body::Mark { label } if copies.iter().any(|(ts, l)| *ts == e.ts_ns && l == label) => false,
                // A viewer's, which serve took as the process ended.
                Body::Mark { .. } if after && e.src == mlv_core::Source::Launcher => {
                    tell(Some(at - 1), format!("{}: {why}", mlv_core::MARK_NOT_SET));
                    false
                }
                Body::StackNames { id, .. } if after && why_after == ENDED && named(*id) => true,
                Body::TracerCost { .. } if after => why_after == ENDED,
                _ if after && of_agent(e) => true,
                _ if after => {
                    out.unsent += 1;
                    false
                }
                _ => true,
            }
        });
        out.notes = notes.into_iter().map(|text| ToViewer::Warning { pid: self.pid, text }).collect();
        out.answers = answers.into_iter().map(|(v, text)| (v, ToViewer::Warning { pid: self.pid, text })).collect();
        out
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
    pub(super) fn stop(&self) {
        drop(lock(&self.handles).take());
        if let Some(c) = lock(&self.collectors).take() {
            c.stop();
        }
        if let Some(f) = lock(&self.forwarder).take() {
            let _ = f.join();
        }
    }
}

/// What [`Process::unless_ended`] took out of a batch of events.
pub(super) struct TakenOut {
    /// Warnings for every viewer: that nothing more is served, and what
    /// was asked for and not made, whose asker serve no longer knows.
    pub(super) notes: Vec<ToViewer>,
    /// Warnings for one viewer: what it asked for that was not made.
    pub(super) answers: Vec<(Arc<Viewer>, ToViewer)>,
    /// Events taken out without a warning of their own (see [`Unsent`]).
    pub(super) unsent: u64,
    /// Why they were: the program ended, or runs as another user now.
    pub(super) why: &'static str,
}

/// The events of a process's stream that serve did not send for coming
/// after its end, or after it came to run as another user (see
/// [`Process::unless_ended`]): counted, and said to its viewers, how many
/// in all so far, at most once a second while more come, and once more
/// when the stream ends if some were not said yet. Losses are counted and
/// shown, never hidden.
#[derive(Default)]
pub(super) struct Unsent {
    count: u64,
    said: u64,
    at: Option<std::time::Instant>,
    why: &'static str,
}

impl Unsent {
    /// Counts `n` more, taken out for `why`, and gives what to say, if
    /// anything is to be said now.
    pub(super) fn add(&mut self, n: u64, why: &'static str) -> Option<String> {
        self.count += n;
        if n > 0 {
            self.why = why;
        }
        if self.at.is_some_and(|at| at.elapsed() < Duration::from_secs(1)) {
            return None;
        }
        self.rest()
    }

    /// What is left to say, if anything.
    pub(super) fn rest(&mut self) -> Option<String> {
        if self.count == self.said {
            return None;
        }
        (self.said, self.at) = (self.count, Some(std::time::Instant::now()));
        let (n, s) = (self.count, if self.count == 1 { "" } else { "s" });
        Some(if self.why == ANOTHER_USER {
            format!(
                "memlive serve left out {n} event{s} of this process, because they came after it changed to \
                     another user"
            )
        } else {
            format!(
                "memlive serve left out {n} event{s} that came after the end of this process. They can be from the \
                 program, or from another process that got the same process ID"
            )
        })
    }
}

/// Why a scan of a program that ended fails.
pub(super) const ENDED: &str = "the program has ended";

/// Why nothing of a process that ran as another user is sent any more.
pub(super) const ANOTHER_USER: &str = "the program now runs as another user (for example, because it executed a \
                                       set-user-ID program)";

/// Why nothing more is read of the process `pin` holds, if nothing is: it
/// has ended (gone, or a zombie not reaped yet), and its pid may name
/// another process; or it runs as another user now (see
/// [`target::Pin::changed_owner`]), which its own user may not read, but
/// serve, root maybe, could.
fn lost(pin: &target::Pin) -> Option<&'static str> {
    if pin.ended() {
        Some(ENDED)
    } else if pin.changed_owner() {
        Some(ANOTHER_USER)
    } else {
        None
    }
}

/// The result of `scan` of the process `pin` holds, which is not made once the
/// program has ended (gone, or a zombie not reaped yet), or runs as another
/// user (see [`lost`]). The scan goes by the pid, which names another process
/// once this one has been reaped: its result is this process's only if it had
/// not ended once made, and its user's to see only if the process did not run
/// as another user by then. One that failed as the program ended says so,
/// rather than how stopping a process that is gone failed.
fn scanned<T>(pin: &target::Pin, scan: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    if let Some(why) = lost(pin) {
        return Err(why.into());
    }
    let made = scan();
    match lost(pin) {
        Some(why) => Err(why.into()),
        None => made,
    }
}

/// Answers `request` of `viewer` about `pid` with why it is not made: a
/// reply with the error to a request that waits for one, a warning to one
/// whose answer would come in the stream. Settings of what is shown need
/// none.
pub(super) fn refuse(viewer: &Viewer, pid: u32, request: Request, why: &str) {
    let frame = match request {
        Request::Read { id, .. } => ToViewer::Reply { id, reply: Reply::Memory(Err(why.into())) },
        Request::WhoPoints { id, .. } => ToViewer::Reply { id, reply: Reply::Pointers(Err(why.into())) },
        Request::Reach { id, .. } => ToViewer::Reply { id, reply: Reply::Reach(Err(why.into())) },
        Request::Search { id, .. } => ToViewer::Reply { id, reply: Reply::Found(Err(why.into())) },
        Request::Ripples { id, .. } => ToViewer::Reply { id, reply: Reply::Ripples(Err(why.into())) },
        Request::Mark(_) => ToViewer::Warning { pid, text: format!("{}: {why}", mlv_core::MARK_NOT_SET) },
        // As the walker says when a walk fails.
        Request::Walk => ToViewer::Warning { pid, text: format!("memlive could not walk the heap: {why}") },
        Request::Capture(req) => ToViewer::Warning {
            pid,
            text: format!("{} at {}: {why}", mlv_core::contents::NOT_KEPT, said_back(&req.label)),
        },
        Request::Focus { .. } | Request::Heat { .. } | Request::Sharing(_) => return,
    };
    viewer.answer(&frame);
}

/// The longest label a viewer's mark may have: the interface's are "mark N".
pub(super) const MARK_LABEL_MAX: usize = 256;

/// `label`, of a viewer's copy, as a refusal says it back to the viewer: cut to
/// [`MARK_LABEL_MAX`] bytes, at a character's boundary, with an ellipsis. A
/// copy is refused before its label is looked at, about a process that ended or
/// that serve does not serve, so a label of 64 MiB would otherwise be said back
/// whole.
fn said_back(label: &str) -> std::borrow::Cow<'_, str> {
    if label.len() <= MARK_LABEL_MAX {
        return label.into();
    }
    let end = (0..=MARK_LABEL_MAX).rev().find(|&i| label.is_char_boundary(i)).unwrap_or(0);
    format!("{}…", &label[..end]).into()
}

/// Where the addresses of programs end on any machine Linux runs on (57
/// bits, with five levels of page tables): a range past it holds nothing
/// to copy.
const ADDRESSES_END: u64 = 1 << 57;

/// Why a copy of memory a viewer asked for is refused, if it is. Its label
/// goes into the stream as a mark's does, with the copy, so it is bounded
/// as a mark's is (see [`mark_from_viewer`]); and its range must hold
/// something.
fn capture_from_viewer(req: &CaptureRequest) -> Result<(), String> {
    if req.label.len() > MARK_LABEL_MAX {
        return Err(format!(
            "memlive serve refused a label of {} bytes (the maximum is {MARK_LABEL_MAX})",
            req.label.len()
        ));
    }
    if req.start >= req.end || req.end > ADDRESSES_END {
        return Err(format!("memlive serve refused the range {:#x}-{:#x} at {}", req.start, req.end, req.label));
    }
    Ok(())
}

/// The mark a viewer asked for, as serve puts it into the stream, or why
/// it is refused. Only a mark: any other event would enter the stream, and
/// its recordings, as if collected from the program. Stamped by serve's
/// clock when it arrives, from the interface (`Source::Launcher`), as the
/// interface stamps its marks without serve.
fn mark_from_viewer(e: mlv_core::Event) -> Result<mlv_core::Event, String> {
    match e.body {
        Body::Mark { label } if label.len() <= MARK_LABEL_MAX => {
            Ok(mlv_core::Event::new(monotonic_ns(), mlv_core::Source::Launcher, Body::Mark { label }))
        }
        Body::Mark { label } => Err(format!(
            "memlive serve refused a mark of {} bytes (the maximum is \
                                             {MARK_LABEL_MAX})",
            label.len()
        )),
        _ => Err("memlive serve refused an event that was sent as a mark but is not one".into()),
    }
}

/// Sends a process's stream to its viewers, applying it to its model on
/// the way, until its collectors stop.
fn forward(server: &Arc<Server>, p: &Arc<Process>, collected: mpsc::Receiver<Message>) {
    let copies = |child: u32| server.family.as_ref().is_some_and(|f| f.copies(child));
    let mut unsent = Unsent::default();
    for message in collected {
        // Room with every viewer first, outside the stream lock, which a
        // viewer that joins takes (see `Viewer::wait_for_room`).
        let viewers = lock(&p.stream).viewers.clone();
        viewers.iter().for_each(|v| v.wait_for_room());
        let mut exit = None;
        let (mut notes, mut answers) = (Vec::new(), Vec::new());
        let foreign = p.foreign.load(Ordering::Relaxed);
        let mut s = lock(&p.stream);
        let frame = match message {
            // Only a recorder without a model asks it, which serve has not.
            Message::KeyframeWanted(_) => continue,
            Message::Events(mut events) => {
                let out = p.unless_ended(&mut events, &s.model);
                notes = out.notes;
                answers = out.answers;
                if let Some(text) = unsent.add(out.unsent, out.why) {
                    notes.push(ToViewer::Warning { pid: p.pid, text });
                }
                // What the copy made at the program's exit held: serve's
                // model is the one that knows the blocks, and the copy
                // itself is not sent. Where each goes, after the copy's.
                let mut found = Vec::new();
                let s = &mut *s;
                let asked = s.asks.any();
                for (at, e) in events.iter().enumerate() {
                    // A child collected from its fork starts from its
                    // parent's model then, as the interface copies it
                    // without serve (see `App::with_fork_snapshots`).
                    let fork = match &e.body {
                        Body::Fork { child, .. } if copies(*child) && !s.model.children().lists(*child) => Some(*child),
                        _ => None,
                    };
                    if asked {
                        s.asks.before(e.ts_ns, s.model.heap());
                    }
                    s.model.apply_ref(e);
                    if let Some(judge) = Judge::of(s.model.heap(), e) {
                        let e = judge.run();
                        s.model.apply_ref(&e);
                        found.push((at + 1, e));
                    }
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
                found.into_iter().rev().for_each(|(at, e)| events.insert(at, e));
                Some(ToViewer::Events { pid: p.pid, events })
            }
            // A copy that failed, said to the viewer that asked for it alone,
            // as one refused is.
            Message::Warning(text) => {
                match p.asker(|a| matches!(a, Asking::Copy(r) if text.starts_with(&r.not_kept("")))) {
                    Some(asker) => {
                        answers.extend(asker.map(|v| (v, ToViewer::Warning { pid: p.pid, text })));
                        None
                    }
                    None => Some(ToViewer::Warning { pid: p.pid, text }),
                }
            }
        };
        // Nothing is sent of a batch with nothing left: after the end, even
        // when one came would tell of another process.
        if let Some(frame) = frame.filter(|f| !matches!(f, ToViewer::Events { events, .. } if events.is_empty())) {
            s.viewers.retain(|v| v.send(&frame));
        }
        for note in &notes {
            s.viewers.retain(|v| v.send(note));
        }
        drop(s);
        for (viewer, answer) in &answers {
            viewer.answer(answer);
        }
        if !foreign && p.foreign.load(Ordering::Relaxed) {
            // Run as another user from now on: nothing more is asked of it,
            // and what collects from it can go, in the background. Not
            // for the program serve started, which goes with its poller.
            drop(lock(&p.handles).take());
            if !p.target.launched {
                let p = p.clone();
                std::thread::spawn(move || p.release());
            }
        }
        if let Some(info) = exit {
            p.exited();
            if p.target.parent.is_some() {
                // A child: what collects from it can go, in the background.
                let p = p.clone();
                std::thread::spawn(move || p.release());
            } else if PROGRAM_RUNS.swap(false, Ordering::Relaxed) {
                let how = info.sentence();
                let until = if server.stay {
                    "you press Ctrl-C here"
                } else {
                    "the last viewer quits, or you press \
                                                                               Ctrl-C here"
                };
                say!("{} {how}. memlive serve keeps running until {until}", mlv_core::text::printable(&p.target.name));
            }
        }
    }
    // The stream ended: what was left unsaid, to the viewers still there.
    if let Some(text) = unsent.rest() {
        let frame = ToViewer::Warning { pid: p.pid, text };
        lock(&p.stream).viewers.retain(|v| v.send(&frame));
    }
}
