//! Work done beside the interface, whose results it polls for: copies of
//! memory contents, heap walks, pointer scans and their findings,
//! biographies of address ranges, and the samples of a replayed
//! recording's curves.

use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::mpsc::Receiver;

use mlv_core::contents::{Capture, CaptureRequest, MAX_CAPTURE_BYTES};
use mlv_core::heap::StackId;
use mlv_core::leaks::KnownHeap;
use mlv_core::pages::PAGE_SIZE;
use mlv_core::pointers::{Pointers, Reachability};
use mlv_core::units::{counted, format_size};
use mlv_core::walk::{DOES_NOT_FIT, WalkBound};
use mlv_core::{Body, Event};
use mlv_format::biography::{self, Biography};

use crate::app::keepers::{self, KeptThen};
use crate::app::playback::tell;
use crate::app::{App, HEX_ROW_BYTES, Tab};
use crate::heapview::{sees_calls, untraced_program};
use crate::history::Mode;

/// An address range's biography, being read from the recording or read.
pub struct BiographyView {
    pub start: u64,
    pub end: u64,
    pub state: BiographyState,
    /// The selected event, an index into the biography's events.
    pub selected: usize,
}

pub enum BiographyState {
    /// Read in a thread of its own; the fraction of the recording read.
    Reading {
        progress: f64,
        from: Receiver<BiographyNews>,
    },
    Done(Biography),
    Failed(String),
}

pub enum BiographyNews {
    Progress(f64),
    Done(Result<Biography, String>),
}

/// A pointer scan: who points into a range, or what keeps the program's blocks
/// alive and which of them nothing points at.
pub struct FindingsView {
    pub what: FindingsKind,
    pub state: FindingsState,
    pub selected: usize,
    /// The call stacks that allocated the blocks that leaked, each once.
    pub stacks: BTreeSet<StackId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FindingsKind {
    WhoPoints {
        start: u64,
        end: u64,
    },
    /// A leak scan's two lists: what keeps the memory, and the blocks that leaked.
    Keepers,
    Leaks,
}

pub enum FindingsState {
    Working(Receiver<Result<Found, String>>),
    Done(Found),
    Failed(String),
}

pub enum Found {
    Pointers(Pointers),
    Leaks(Reachability),
}

impl FindingsView {
    /// Number of lines that can be selected.
    pub fn len(&self) -> usize {
        match &self.state {
            FindingsState::Done(Found::Pointers(p)) => p.hits.len(),
            FindingsState::Done(Found::Leaks(r)) if self.what == FindingsKind::Keepers => keepers::rows(&r.keepers),
            FindingsState::Done(Found::Leaks(r)) => r.unreachable.len(),
            _ => 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether it lists blocks with the text in them, which is a part of the program's
    /// memory.
    pub(crate) fn has_texts(&self) -> bool {
        match &self.state {
            FindingsState::Done(Found::Leaks(r)) if self.what == FindingsKind::Leaks => {
                r.texts.iter().any(Option::is_some)
            }
            _ => false,
        }
    }

    /// The address the selected line is about.
    pub fn selected_address(&self) -> Option<u64> {
        match &self.state {
            FindingsState::Done(Found::Pointers(p)) => match p.hits.get(self.selected)?.holder {
                mlv_core::pointers::Holder::Memory(at) => Some(at),
                mlv_core::pointers::Holder::Register { .. } => None,
            },
            _ if self.kept().is_some() => self.kept_row()?.place().map(|(start, _)| start),
            FindingsState::Done(Found::Leaks(r)) => r.unreachable.get(self.selected).map(|b| b.0),
            _ => None,
        }
    }
}

/// Gives each free in a history the size that the program had asked for, as the
/// line of the allocation has it. An event has the size that the allocator made
/// the block, often a few bytes more, which would look like another block.
fn say_sizes_asked_for(events: &mut [(u64, Event)]) {
    let mut live = HashMap::new();
    for (_, e) in events {
        match &mut e.body {
            Body::Alloc { addr, size, .. } | Body::Realloc { old: 0, new: addr, size, .. } => {
                live.insert(*addr, *size);
            }
            // One that failed leaves the block as it was.
            Body::Realloc { new: 0, size: 1.., .. } => {}
            Body::Realloc { old, new, size, .. } => {
                live.remove(old);
                live.insert(*new, *size);
            }
            Body::Free { addr, size, .. } => *size = live.remove(addr).or(*size),
            _ => {}
        }
    }
}

impl App {
    /// Says what a capture of memory contents kept.
    pub(super) fn announce_capture(&mut self, c: &Capture) {
        let ([copied, not_in_ram, swapped, unreadable], unmapped) = c.bytes_by_state();
        let mut text = format!(
            "{}: saved {} from {:#x}-{:#x}; the program was stopped for {:.1} ms",
            c.label,
            format_size(copied),
            c.start,
            c.end,
            c.stopped_ns as f64 / 1e6
        );
        for (bytes, what) in [
            (not_in_ram, "that is not in RAM"),
            (swapped, "that is swapped out"),
            (unreadable, "that is not readable"),
            (unmapped, "that is not mapped"),
        ] {
            if bytes > 0 {
                text.push_str(&format!("; memlive left out {} {what}", format_size(bytes)));
            }
        }
        self.set_status(text);
    }

    /// `X`: keeps the contents of a range in the recording, at a new mark: the
    /// selection, else the lines on screen in the hex view, else the cursor's
    /// cell. The collectors stop the program's threads for the copy and send it
    /// back with the mark.
    pub(super) fn capture_contents(&mut self) {
        if self.replay {
            self.set_status("you can only save the contents of a running program, not of a replay");
            return;
        }
        if self.refused_at_end("memlive can no longer save its memory") {
            return;
        }
        if !self.following() {
            self.set_status("you can only save contents while live. Press $ to go back to live");
            return;
        }
        if self.capturer.is_none() {
            self.set_status(
                "memlive cannot save memory contents in this session. This needs a 64-bit program, and root or \
                 `memlive run`",
            );
            return;
        }
        if self.recording.is_none() {
            self.set_status("memlive saves contents to the recording, but this session has none (--no-dvr)");
            return;
        }
        // In the hex view, all the lines on the screen.
        let lines = self.hex.as_ref().filter(|_| self.tab == Tab::Map);
        let lines = lines.map(|h| (h.top, h.top + h.rows.max(1) * HEX_ROW_BYTES));
        let Some((start, end)) = lines.or_else(|| self.place_for('X')) else { return };
        let (start, end) = (start - start % PAGE_SIZE, end.next_multiple_of(PAGE_SIZE));
        if self.live.overlapping(start, end).next().is_none() {
            self.set_status(format!("nothing is mapped in {start:#x}-{end:#x}, so there is nothing to save"));
            return;
        }
        // Refused before the program is stopped for it, as far as the scans
        // tell; the copy checks again.
        let in_ram = self.live.residency().counts(start, end).present * PAGE_SIZE;
        if in_ram > MAX_CAPTURE_BYTES {
            self.set_status(format!(
                "{} of {start:#x}-{end:#x} is in RAM, but memlive can only save {} at once. Select less memory (v)",
                format_size(in_ram),
                format_size(MAX_CAPTURE_BYTES)
            ));
            return;
        }
        let label: Arc<str> = format!("mark {}", self.timeline.own_marks() + self.marks_pending + 1).into();
        let request = CaptureRequest { start, end, label: label.clone() };
        let sent = self.capturer.as_ref().map(|tx| tx.try_send(request));
        match sent {
            Some(Ok(())) => {
                self.marks_pending += 1;
                self.set_status(format!(
                    "{label}: saving the contents of {start:#x}-{end:#x} (the program is stopped for a moment)…"
                ));
            }
            _ => self.set_status("memlive is still saving the last contents. Try again in a moment"),
        }
    }

    /// Says what the latest heap walk found, once.
    pub(super) fn announce_walk(&mut self) {
        let Some(w) = self.live.heap().last_walk else { return };
        if self.walk_announced == Some(w.ts_ns) {
            return;
        }
        self.walk_announced = Some(w.ts_ns);
        if self.is_of_a_scan(w.ts_ns) {
            return;
        }
        if self.core.is_some() {
            let of = self.live.heap().total();
            let mut text =
                format!("the heap has {} in {}", format_size(of.live_bytes), counted(of.live_count, "block"));
            if w.skipped > 0 {
                text.push_str(&format!(
                    "; memlive could not read {} (see Help)",
                    crate::ui::corefile::parts(w.skipped)
                ));
            }
            return self.set_status(text);
        }
        let blocks = |n: u64| counted(n, "block");
        let mut text = format!(
            "heap walk: {} chunks, {} from before tracing, {} free in thread caches; the program was stopped for \
             {:.1} ms",
            w.chunks,
            blocks(w.found),
            w.tcache_chunks,
            w.stopped_ns as f64 / 1e6
        );
        if w.stale > 0 {
            text.push_str(&format!("; {} already free", blocks(w.stale)));
        }
        if w.unguarded > 0 {
            text.push_str(&format!(
                "; memlive still does not know {}, because the program freed too many blocks during the walk",
                blocks(w.unguarded)
            ));
        }
        // Which part it left out, and why: the first named, and how many more
        // Help's messages list.
        let skipped = self.live.heap().malloc.as_ref().map_or(&[][..], |r| &r.skipped[..]);
        if let Some(first) = skipped.first() {
            text.push_str(&format!("; {first}"));
            if skipped.len() > 1 {
                text.push_str(&format!(" (and {} more parts: see Help)", skipped.len() - 1));
            }
            if self.walk_whole && skipped.iter().any(|s| s.contains(DOES_NOT_FIT)) {
                text.push_str(" · A: walk the whole heap, no matter how long the program is stopped");
            }
        }
        self.set_status(text);
    }

    /// Whether the heap walk made at `ts_ns` is one that a leak scan made for itself.
    /// Nobody asked for that one, and the scan's list says what there is to say.
    fn is_of_a_scan(&self, ts_ns: u64) -> bool {
        match self.findings.as_ref().map(|view| (view.what, &view.state)) {
            Some((FindingsKind::Keepers | FindingsKind::Leaks, FindingsState::Working(_))) => {
                self.core.is_none() && !sees_calls(&self.live)
            }
            Some((_, FindingsState::Done(Found::Leaks(r)))) => r.at_ns == ts_ns,
            _ => false,
        }
    }

    /// Whether the model shown knows any of the program's blocks: from the calls
    /// that made them, or from a walk of the heap.
    pub(crate) fn knows_blocks(&self) -> bool {
        let walk = self.view().heap().last_walk;
        match untraced_program(self.view()) {
            // The calls made the blocks of the program before.
            Some((since, _)) => walk.is_some_and(|walk| walk.ts_ns > *since),
            None => self.view().heap().since_ns.is_some() || walk.is_some(),
        }
    }

    /// Which of the program's blocks the model shown does not know, and why, in
    /// a sentence; `None` where it knows them all.
    pub(super) fn unknown_blocks(&self) -> Option<Cow<'static, str>> {
        let heap = self.view().heap();
        if self.core.is_some() {
            return heap.last_walk.is_none().then_some(
                "memlive does not know any blocks: it is still reading the heap, or could not read it (see Help)"
                    .into(),
            );
        }
        if !self.knows_blocks() {
            return Some(
                "memlive does not know the program's blocks, because it is not tracing its allocations".into(),
            );
        }
        if !heap.traced_from_start() && heap.last_walk.is_none() {
            return Some(
                "memlive does not know the blocks from before tracing started (W: walk the heap to find them)".into(),
            );
        }
        heap.omitted().map(|left_out| format!("memlive does not know every block: {left_out}").into())
    }

    /// Once the program has ended, its pid may name another process, which the
    /// collectors that stop and read the program by its pid would stop and read
    /// in its place: what asks them is refused, saying `why`. True if it was.
    pub(super) fn refused_at_end(&mut self, why: &str) -> bool {
        if self.live.exited().is_none() {
            return false;
        }
        self.set_status(format!("the program has ended, so {why}"));
        true
    }

    /// `W`: walks the heap now, within 1 s; `A`: walks it whole, however long
    /// the program then stands still.
    pub(super) fn request_walk(&mut self, bound: WalkBound) {
        if self.replay {
            self.set_status("memlive can only walk the heap of a running program, not of a replay");
            return;
        }
        if self.refused_at_end("memlive can no longer walk its heap") {
            return;
        }
        if bound == WalkBound::Whole && self.walker.is_some() && !self.walk_whole {
            self.set_status("memlive serve cannot do this: it only walks the heap for 1 second at most (W)");
            return;
        }
        match &self.walker {
            None => self.set_status(
                "memlive cannot walk the heap in this session. This needs a 64-bit program that uses glibc, and root \
                 or `memlive run`",
            ),
            Some(tx) => match tx.try_send(bound) {
                Ok(()) if bound == WalkBound::Whole => {
                    self.set_status("walking the whole heap. The program is stopped until this is done…")
                }
                Ok(()) => self.set_status("walking the heap (the program is stopped for 1 second at most)…"),
                Err(_) => self.set_status("memlive is already walking the heap"),
            },
        }
    }

    /// Takes the samples a replay's sampler sent; true if any.
    pub(super) fn poll_samples(&mut self) -> bool {
        let Some(rx) = &self.samples else { return false };
        let mut any = false;
        loop {
            match rx.try_recv() {
                Ok(sample) => {
                    self.timeline.add(sample);
                    any = true;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.samples = None;
                    break;
                }
            }
        }
        any
    }

    /// Waits for the samples of a replay that are still being read, for what
    /// shows its curves without coming back to them.
    pub(crate) fn finish_samples(&mut self) {
        while let Some(sample) = self.samples.as_ref().and_then(|rx| rx.recv().ok()) {
            self.timeline.add(sample);
        }
        self.samples = None;
    }

    /// Takes the result of a pointer scan, once it is there.
    pub(super) fn poll_findings(&mut self) -> bool {
        let Some(view) = self.findings.as_mut() else { return false };
        let FindingsState::Working(rx) = &view.state else { return false };
        let Ok(result) = rx.try_recv() else { return false };
        if let Ok(Found::Leaks(r)) = &result {
            let heap = self.live.heap();
            let leaked = r.unreachable.iter().filter_map(|&(a, _)| heap.at(a));
            view.stacks = leaked.clone().map(|(_, al)| al.stack).collect();
            self.leaks = Some((self.live.last_ts_ns(), leaked.map(|(at, al)| (at, al.born_ns)).collect()));
            self.kept = Some(KeptThen { at_ns: r.at_ns, keepers: r.keepers.clone() });
        }
        view.state = match result {
            Ok(found) => FindingsState::Done(found),
            Err(e) => FindingsState::Failed(e),
        };
        true
    }

    /// Starts a pointer scan in a thread of its own; the result shows in
    /// the Events tab.
    pub(super) fn scan_pointers(&mut self, what: FindingsKind) {
        if self.replay {
            self.set_status("memlive can only search for pointers in a running program, not in a replay");
            return;
        }
        if self.refused_at_end("memlive can no longer search its memory for pointers") {
            return;
        }
        if !self.following() {
            self.set_status("memlive can only search for pointers while live. Press $ to go back to live");
            return;
        }
        let Some(scanner) = self.pointers.clone() else {
            self.set_status(
                "memlive cannot search for pointers in this session. This needs a 64-bit program, and root or \
                 `memlive run`",
            );
            return;
        };
        let heap = match what {
            FindingsKind::Keepers | FindingsKind::Leaks => KnownHeap::of_model(&self.live),
            FindingsKind::WhoPoints { .. } => KnownHeap::default(),
        };
        // Of a program whose calls of malloc memlive does not see, the scan finds the
        // blocks itself.
        if !matches!(what, FindingsKind::WhoPoints { .. }) && (heap.traced || self.core.is_some()) {
            if heap.blocks.is_empty() && self.core.is_some() {
                self.set_status(
                    "memlive does not know any blocks: it is still reading the heap, or could not read \
                                 it (see Help)",
                );
                return;
            }
            if heap.blocks.is_empty() {
                self.set_status(
                    "memlive has not seen the program allocate any block that it still has. A heap walk (W) finds \
                     those from before tracing started",
                );
                return;
            }
            if !self.live.heap().traced_from_start() && self.live.heap().last_walk.is_none() {
                self.set_status(
                    "memlive does not know the blocks from before tracing started. For a complete scan, \
                                 walk the heap first (W)",
                );
            }
        }
        let asker = self.heap_asks.asker(crate::bell::wake);
        let (tx, rx) = std::sync::mpsc::channel();
        let spawned = std::thread::Builder::new().name("mlv-pointers".into()).spawn(move || {
            let result = match what {
                FindingsKind::WhoPoints { start, end } => scanner.who_points(start, end, 1000).map(Found::Pointers),
                FindingsKind::Keepers | FindingsKind::Leaks => {
                    scanner.reachability(&heap, Some(&asker)).map(Found::Leaks)
                }
            };
            let _ = tx.send(result);
        });
        if let Err(e) = spawned {
            self.set_status(format!("cannot search for pointers: {e}"));
            return;
        }
        let state = FindingsState::Working(rx);
        self.list_in_events(Some(FindingsView { what, state, selected: 0, stacks: BTreeSet::new() }), None);
    }

    /// `p`: who points into the block, the cell or the row that is selected.
    pub(super) fn who_points_here(&mut self) {
        if let Some((start, end)) = self.place_for('p') {
            self.scan_pointers(FindingsKind::WhoPoints { start, end });
        }
    }

    /// Enter on a finding: the map, and the hex view where memory can be
    /// read, at its address.
    pub(super) fn show_finding(&mut self) {
        if self.findings.as_ref().is_some_and(|f| f.kept().is_some()) && self.open_kept() {
            return;
        }
        let Some(addr) = self.findings.as_ref().and_then(|f| f.selected_address()) else { return };
        let variable = self.findings.as_ref().and_then(|f| Some(format!("{} is at ", f.kept_row()?.variable()?)));
        self.jump_to(addr);
        if self.memory.is_some() && self.following() {
            self.open_hex();
            self.hex_jump(addr, false);
        }
        self.say_with_way_back(format!("{}{addr:#x}", variable.unwrap_or_default()), "");
    }

    /// Takes what the thread reading a biography has sent; true if anything.
    pub(super) fn poll_biography(&mut self) -> bool {
        let Some(BiographyView { state: BiographyState::Reading { progress, from }, .. }) = self.biography.as_mut()
        else {
            return false;
        };
        let mut news = false;
        let mut done = None;
        while let Ok(m) = from.try_recv() {
            news = true;
            match m {
                BiographyNews::Progress(p) => *progress = p,
                BiographyNews::Done(r) => done = Some(r),
            }
        }
        if let Some(r) = done
            && let Some(view) = self.biography.as_mut()
        {
            view.state = match r {
                Ok(mut b) => {
                    say_sizes_asked_for(&mut b.events);
                    // The newest event; drawing keeps it within what the
                    // filter shows.
                    view.selected = usize::MAX;
                    BiographyState::Done(b)
                }
                Err(e) => BiographyState::Failed(e),
            };
        }
        news
    }

    /// `B`: reads the biography of the block, the cell or the row that is
    /// selected from the recording.
    pub(super) fn open_biography(&mut self) {
        if let Some((start, end)) = self.place_for('B') {
            self.open_biography_of(start, end);
        }
    }

    /// Reads the biography of `[start, end)` from the recording, in a
    /// thread of its own, into the Events tab.
    pub(super) fn open_biography_of(&mut self, start: u64, end: u64) {
        let Some(player) = &self.player else {
            self.set_status("the history comes from the recording, but this session has none (--no-dvr)");
            return;
        };
        let mut reader = match player.reader().reopen() {
            Ok(r) => r,
            Err(e) => {
                self.set_status(format!("could not read the recording: {e:#}"));
                return;
            }
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let spawned = std::thread::Builder::new().name("mlv-biography".into()).spawn(move || {
            let result = biography::scan(&mut reader, start, end, |p| tx.send(BiographyNews::Progress(p)).is_ok());
            let _ = tx.send(BiographyNews::Done(result.map_err(|e| format!("{e:#}"))));
        });
        if let Err(e) = spawned {
            self.set_status(format!("cannot read the history: {e}"));
            return;
        }
        let state = BiographyState::Reading { progress: 0.0, from: rx };
        self.list_in_events(None, Some(BiographyView { start, end, state, selected: 0 }));
    }

    /// Enter on a biography line: the view moves to just after that event.
    pub(super) fn show_biography_moment(&mut self) {
        let shown = self.biography_shown();
        let Some(BiographyView { state: BiographyState::Done(b), selected, .. }) = &self.biography else { return };
        let Some((index, e)) = shown.get(*selected).and_then(|&i| b.events.get(i)).cloned() else { return };
        if !self.enter_history() {
            return;
        }
        let Some(player) = self.player.as_mut() else { return };
        let what = player.seek_index(index).and_then(|()| tell(player, &self.live, index, &e));
        match what.and_then(|what| player.seek_index(index + 1).map(|()| what)) {
            Ok(what) => {
                self.mode = Mode::History { playing: false, speed: 1.0 };
                self.name_shown();
                self.show_map();
                let t = self.timeline.rel(e.ts_ns);
                self.say_with_way_back(format!("at +{t:.3}s, just after: {what}"), "");
            }
            Err(err) => self.set_status(format!("could not read the recording: {err:#}")),
        }
    }
}
