//! Work done beside the interface, whose results it polls for: copies of
//! memory contents, heap walks, pointer scans and their findings,
//! biographies of address ranges, and the samples of a replayed
//! recording's curves.

use std::sync::Arc;
use std::sync::mpsc::Receiver;

use mlv_core::contents::{Capture, CaptureRequest, MAX_CAPTURE_BYTES};
use mlv_core::pages::PAGE_SIZE;
use mlv_core::pointers::{PointerHit, Reachability};
use mlv_core::units::format_size;
use mlv_core::walk::{DOES_NOT_FIT, WalkBound};
use mlv_format::biography::{self, Biography};

use crate::app::{App, HEX_ROW_BYTES, Tab};
use crate::history::{Mode, describe};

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

/// A pointer scan: who points into a range, or which blocks nothing points at.
pub struct FindingsView {
    pub what: FindingsKind,
    pub state: FindingsState,
    pub selected: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FindingsKind {
    WhoPoints { start: u64, end: u64 },
    Leaks,
}

pub enum FindingsState {
    Working(Receiver<Result<Found, String>>),
    Done(Found),
    Failed(String),
}

pub enum Found {
    Pointers(Vec<PointerHit>),
    Leaks(Reachability),
}

impl FindingsView {
    /// Number of lines that can be selected.
    pub fn len(&self) -> usize {
        match &self.state {
            FindingsState::Done(Found::Pointers(p)) => p.len(),
            FindingsState::Done(Found::Leaks(r)) => r.unreachable.len(),
            _ => 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The address the selected line is about.
    pub fn selected_address(&self) -> Option<u64> {
        match &self.state {
            FindingsState::Done(Found::Pointers(p)) => match p.get(self.selected)?.holder {
                mlv_core::pointers::Holder::Memory(at) => Some(at),
                mlv_core::pointers::Holder::Register { .. } => None,
            },
            FindingsState::Done(Found::Leaks(r)) => r.unreachable.get(self.selected).map(|b| b.0),
            _ => None,
        }
    }
}

impl App {
    /// Says what a capture of memory contents kept.
    pub(super) fn announce_capture(&mut self, c: &Capture) {
        let ([copied, not_in_ram, swapped, unreadable], unmapped) = c.bytes_by_state();
        let mut text = format!(
            "{}: kept {} of the contents of {:#x}-{:#x}; threads stopped {:.1} ms",
            c.label,
            format_size(copied),
            c.start,
            c.end,
            c.stopped_ns as f64 / 1e6
        );
        for (bytes, what) in
            [(not_in_ram, "not in RAM"), (swapped, "swapped out"), (unreadable, "unreadable"), (unmapped, "not mapped")]
        {
            if bytes > 0 {
                text.push_str(&format!("; {} {what}, not read", format_size(bytes)));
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
            self.set_status("contents are kept from a running program: not in a replay");
            return;
        }
        if !self.following() {
            self.set_status("contents are kept from the present only: $ returns to live");
            return;
        }
        if self.refused_at_end("there are no contents to keep any more") {
            return;
        }
        if self.capturer.is_none() {
            self.set_status(
                "this session cannot keep memory contents: it needs root, or a program started with `memlive run`",
            );
            return;
        }
        if self.recording.is_none() {
            self.set_status("nothing records this session (--no-dvr): contents are kept only in a recording");
            return;
        }
        let (start, end) = match (self.selected_range().filter(|_| self.hex.is_none()), &self.hex, self.grid.cursor) {
            (Some(range), _, _) => range,
            (None, Some(h), _) => (h.top, h.top + h.rows.max(1) * HEX_ROW_BYTES),
            (None, None, Some(c)) => (c, c.saturating_add(self.grid.bytes_per_cell)),
            (None, None, None) => return,
        };
        let (start, end) = (start - start % PAGE_SIZE, end.next_multiple_of(PAGE_SIZE));
        if self.live.overlapping(start, end).next().is_none() {
            self.set_status(format!("nothing is mapped in {start:#x}-{end:#x}: no contents to keep"));
            return;
        }
        // Refused before the program is stopped for it, as far as the scans
        // tell; the copy checks again.
        let in_ram = self.live.residency().counts(start, end).present * PAGE_SIZE;
        if in_ram > MAX_CAPTURE_BYTES {
            self.set_status(format!(
                "{} of {start:#x}-{end:#x} is in RAM, more than the {} one capture keeps: select less (v)",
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
                    "{label}: keeping the contents of {start:#x}-{end:#x} (the program's threads stop for a moment)…"
                ));
            }
            _ => self.set_status("still keeping the contents asked for before: X again in a moment"),
        }
    }

    /// Says what the latest heap walk found, once.
    pub(super) fn announce_walk(&mut self) {
        let Some(w) = self.live.heap().last_walk else { return };
        if self.walk_announced == Some(w.ts_ns) {
            return;
        }
        self.walk_announced = Some(w.ts_ns);
        if self.core.is_some() {
            let of = self.live.heap().total();
            let mut text = format!("the heap is walked: {} in {} blocks", format_size(of.live_bytes), of.live_count);
            if w.skipped > 0 {
                text.push_str(&format!("; {} could not be: Help says which", crate::ui::corefile::parts(w.skipped)));
            }
            return self.set_status(text);
        }
        let blocks = |n: u64| if n == 1 { "1 block".to_string() } else { format!("{n} blocks") };
        let mut text = format!(
            "heap walk: {} chunks, {} from before tracing found, {} chunks free in threads' caches; \
             threads stopped {:.1} ms",
            w.chunks,
            blocks(w.found),
            w.tcache_chunks,
            w.stopped_ns as f64 / 1e6
        );
        if w.stale > 0 {
            text.push_str(&format!("; {} that tracing thought live were free", blocks(w.stale)));
        }
        if w.unguarded > 0 {
            text.push_str(&format!(
                "; {} it found left unknown: it came after more frees than are remembered",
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
                text.push_str(" · A walks the whole heap, the program stopped for as long as that takes");
            }
        }
        self.set_status(text);
    }

    /// Once the program has ended, its pid may name another process, which the
    /// collectors that stop and read the program by its pid would stop and read
    /// in its place: what asks them is refused, saying `why`. True if it was.
    pub(super) fn refused_at_end(&mut self, why: &str) -> bool {
        if self.live.exited().is_none() {
            return false;
        }
        self.set_status(format!("the program has ended: {why}"));
        true
    }

    /// `W`: walks the heap now, within 1 s; `A`: walks it whole, however long
    /// the program then stands still.
    pub(super) fn request_walk(&mut self, bound: WalkBound) {
        if self.replay {
            self.set_status("a heap walk reads the running program: not possible in a replay");
            return;
        }
        if self.refused_at_end("there is no heap to walk any more") {
            return;
        }
        if bound == WalkBound::Whole && self.walker.is_some() && !self.walk_whole {
            self.set_status(
                "a walk of the whole heap is not possible through serve, which walks within 1 s for its viewers (W)",
            );
            return;
        }
        match &self.walker {
            None => self.set_status(
                "no heap walker in this session: it needs root, or a program started with `memlive run`, and glibc",
            ),
            Some(tx) => match tx.try_send(bound) {
                Ok(()) if bound == WalkBound::Whole => self.set_status(
                    "walking the whole heap: the program's threads stand still until it is done, however long that \
                     takes…",
                ),
                Ok(()) => self.set_status("walking the heap (the program's threads stop for 1 s at most)…"),
                Err(_) => self.set_status("a heap walk is already under way"),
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
            let blocks =
                r.unreachable.iter().filter_map(|&(a, _)| heap.at(a).map(|(at, al)| (at, al.born_ns))).collect();
            self.leaks = Some((self.live.last_ts_ns(), blocks));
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
        if self.replay || !self.following() {
            self.set_status("pointer scans read the running program: go back to live ($) first");
            return;
        }
        if self.refused_at_end("its memory can no longer be scanned for pointers") {
            return;
        }
        let Some(scanner) = self.pointers.clone() else {
            self.set_status(
                "no pointer scans in this session: they need root, or a program started with `memlive run`",
            );
            return;
        };
        let blocks: Vec<(u64, u64)> = self.live.heap().allocations().map(|(a, al)| (a, a + al.size.max(1))).collect();
        if what == FindingsKind::Leaks {
            if blocks.is_empty() && self.core.is_some() {
                self.set_status("no blocks known: the heap is being walked, or could not be (see Help)");
                return;
            }
            if blocks.is_empty() {
                self.set_status("no live blocks known: a leak scan needs traced allocations or a heap walk (W)");
                return;
            }
            if !self.live.heap().all_known() && self.live.heap().last_walk.is_none() {
                self.set_status("blocks from before tracing are unknown: walk the heap (W) first for a complete scan");
            }
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let spawned = std::thread::Builder::new().name("mlv-pointers".into()).spawn(move || {
            let result = match what {
                FindingsKind::WhoPoints { start, end } => scanner.who_points(start, end, 1000).map(Found::Pointers),
                FindingsKind::Leaks => scanner.reachability(&blocks).map(Found::Leaks),
            };
            let _ = tx.send(result);
        });
        if let Err(e) = spawned {
            self.set_status(format!("cannot scan: {e}"));
            return;
        }
        self.biography = None;
        self.findings = Some(FindingsView { what, state: FindingsState::Working(rx), selected: 0 });
        self.tab = Tab::Events;
    }

    /// `p`: who points at the block under the hex cursor (or its line), or
    /// into the cursor's cell.
    pub(super) fn who_points_here(&mut self) {
        if let Some((start, end)) = self.selected_range().filter(|_| self.hex.is_none()) {
            self.scan_pointers(FindingsKind::WhoPoints { start, end });
            return;
        }
        let (start, end) = match (&self.hex, self.grid.cursor) {
            (Some(hex), _) => match self.view().heap().at(hex.cursor) {
                Some((a, al)) => (a, a + al.size.max(1)),
                None => (hex.cursor & !(HEX_ROW_BYTES - 1), (hex.cursor & !(HEX_ROW_BYTES - 1)) + HEX_ROW_BYTES),
            },
            (None, Some(cell)) => (cell, cell.saturating_add(self.grid.bytes_per_cell)),
            (None, None) => return,
        };
        self.scan_pointers(FindingsKind::WhoPoints { start, end });
    }

    /// Enter on a finding: the map, and the hex view where memory can be
    /// read, at its address.
    pub(super) fn show_finding(&mut self) {
        let Some(addr) = self.findings.as_ref().and_then(|f| f.selected_address()) else { return };
        self.jump_to(addr);
        if self.memory.is_some() && self.following() {
            self.open_hex();
            self.hex_jump(addr, false);
        }
        self.set_status(format!("{addr:#x} (5 returns to the findings)"));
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
                Ok(b) => {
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

    /// `B`: reads the biography of the cursor's cell from the recording; in
    /// the hex view, of the block under the hex cursor, or of its line of 16
    /// bytes if no block is there.
    pub(super) fn open_biography(&mut self) {
        if let Some((start, end)) = self.selected_range().filter(|_| self.hex.is_none()) {
            self.open_biography_of(start, end);
            return;
        }
        let (start, end) = match (&self.hex, self.grid.cursor) {
            (Some(hex), _) => match self.view().heap().at(hex.cursor) {
                Some((a, al)) => (a, a + al.size.max(1)),
                None => (hex.cursor & !(HEX_ROW_BYTES - 1), (hex.cursor & !(HEX_ROW_BYTES - 1)) + HEX_ROW_BYTES),
            },
            (None, Some(cell)) => (cell, cell.saturating_add(self.grid.bytes_per_cell)),
            (None, None) => return,
        };
        self.open_biography_of(start, end);
    }

    /// Reads the biography of `[start, end)` from the recording, in a
    /// thread of its own, into the Events tab.
    pub(super) fn open_biography_of(&mut self, start: u64, end: u64) {
        let Some(player) = &self.player else {
            self.set_status("no recording in this session (--no-dvr): an address's biography is read from it");
            return;
        };
        let mut reader = match player.reader().reopen() {
            Ok(r) => r,
            Err(e) => {
                self.set_status(format!("reading the recording: {e:#}"));
                return;
            }
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let spawned = std::thread::Builder::new().name("mlv-biography".into()).spawn(move || {
            let result = biography::scan(&mut reader, start, end, |p| tx.send(BiographyNews::Progress(p)).is_ok());
            let _ = tx.send(BiographyNews::Done(result.map_err(|e| format!("{e:#}"))));
        });
        if let Err(e) = spawned {
            self.set_status(format!("cannot read the biography: {e}"));
            return;
        }
        self.findings = None;
        self.biography =
            Some(BiographyView { start, end, state: BiographyState::Reading { progress: 0.0, from: rx }, selected: 0 });
        self.tab = Tab::Events;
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
        match player.seek_index(index + 1) {
            Ok(()) => {
                self.mode = Mode::History { playing: false, speed: 1.0 };
                self.show_map();
                let t = self.timeline.rel(e.ts_ns);
                self.set_status(format!("at +{t:.3}s, just after: {} (5 returns to the biography)", describe(&e)));
            }
            Err(err) => self.set_status(format!("reading the recording: {err:#}")),
        }
    }
}
