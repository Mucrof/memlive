//! Copying a range of a live program's memory at a mark, with its threads
//! stopped (see `stop`), so that the copy is one moment of the program rather
//! than one its threads tore while it was read.
//!
//! Only pages in RAM are copied: reading any other page would bring it in
//! (a zero page, the page cache, or a swap-in), changing what is observed.
//! Which pages are in RAM comes from pagemap, read while the threads are
//! stopped, so it is exact for the moment of the copy.

use std::sync::Arc;
use std::sync::mpsc::{SyncSender, sync_channel};
use std::thread::JoinHandle;
use std::time::Duration;

use anyhow::{Result, bail};
pub use mlv_core::contents::CaptureRequest;
use mlv_core::contents::{Capture, MAX_CAPTURE_BYTES, PageCopy};
use mlv_core::memory::MemoryReader;
use mlv_core::pages::{PAGE_SIZE, PageFlags, PageRun};
use mlv_core::units::format_size;
use mlv_core::vma::Vma;
use mlv_core::{Body, Event, Message, Source};

use crate::ProcessMemory;
use crate::pagemap::{PATIENCE_WHILE_STOPPED, PageScanner};
use crate::stop::Stopped;
use crate::target::{MapsRead, Pin, read_maps};

/// Memory is copied in pieces of at most this size.
const PIECE: u64 = 1 << 20;

/// The kernel's own pages, which pagemap does not scan and which hold
/// nothing of the program's.
fn kernels(v: &Vma) -> bool {
    matches!(v.name.as_deref(), Some("[vvar]" | "[vvar_vclock]" | "[vsyscall]"))
}

/// Copies `[start, end)` of process `pid` (widened to whole pages): stops
/// its threads, reads from pagemap which pages of the range are in RAM,
/// copies those, and lets the threads go. Returns the time the threads were
/// stopped at (CLOCK_MONOTONIC) and the capture. Fails if the threads
/// cannot be stopped, or if the range holds more than
/// [`MAX_CAPTURE_BYTES`] in RAM, before anything is copied. With `pin`, a
/// program that has ended is neither stopped nor read: its pid may name
/// another process by then; and what is read by the pid is kept only if the
/// program had not ended when it was read.
pub fn capture(pid: u32, pin: Option<&Pin>, req: &CaptureRequest, clock: fn() -> u64) -> Result<(u64, Capture)> {
    let (start, end) = (req.start - req.start % PAGE_SIZE, req.end.next_multiple_of(PAGE_SIZE));
    if end <= start {
        bail!("the range is empty");
    }
    let ended = || pin.is_some_and(Pin::ended);
    if ended() {
        bail!("the program has ended");
    }
    let mut scanner = PageScanner::open(pid)?;
    let stopped = Stopped::all(pid, Duration::from_secs(2))?;
    let ts = clock();
    let MapsRead::Live(maps) = read_maps(pid)? else { bail!("the process has exited") };
    if ended() {
        bail!("the program ended while memlive was stopping it");
    }
    // First what each page is, then the copy, once it is known to fit.
    let mut parts: Vec<(u64, u64, Option<PageCopy>)> = Vec::new();
    let mut runs: Vec<PageRun> = Vec::new();
    let mut patience = PATIENCE_WHILE_STOPPED;
    for v in maps.iter().filter(|v| v.start < end && v.end > start) {
        let (s, e) = (v.start.max(start), v.end.min(end));
        runs.clear();
        // Without pagemap's word on a page, it is not read.
        if kernels(v) || scanner.scan(s, e, 0, &mut runs).is_err() {
            parts.push((s, e, Some(PageCopy::Unreadable)));
            continue;
        }
        scanner.settle(&mut runs, &mut patience);
        let mut pos = s;
        for r in &runs {
            if r.start > pos {
                parts.push((pos, r.start, Some(PageCopy::NotInRam)));
            }
            let state = if r.flags.has(PageFlags::GUARD) {
                Some(PageCopy::Unreadable)
            } else if r.flags.has(PageFlags::PRESENT) {
                None
            } else if r.flags.has(PageFlags::SWAPPED) {
                Some(PageCopy::Swapped)
            } else {
                Some(PageCopy::NotInRam)
            };
            parts.push((r.start, r.end, state));
            pos = r.end;
        }
        if pos < e {
            parts.push((pos, e, Some(PageCopy::NotInRam)));
        }
    }
    let in_ram: u64 = parts.iter().filter(|p| p.2.is_none()).map(|p| p.1 - p.0).sum();
    if in_ram > MAX_CAPTURE_BYTES {
        bail!(
            "{} of the range is in RAM, but memlive can only save {} at once. Select a smaller range (v)",
            format_size(in_ram),
            format_size(MAX_CAPTURE_BYTES)
        );
    }
    let mem = ProcessMemory::new(pid);
    let mut capture = Capture::new(start, end, req.label.clone());
    let mut buf = Vec::new();
    for (s, e, state) in parts {
        match state {
            Some(state) => capture.push_missing(s, e, state),
            None => copy(&mem, pin, &mut capture, s, e, &mut buf),
        }
    }
    capture.stopped_ns = stopped.elapsed().as_nanos() as u64;
    drop(stopped);
    Ok((ts, capture))
}

/// Copies the pages `[start, end)`, which pagemap found in RAM. A page the
/// kernel will not read (no access) is kept as unreadable, and the copy
/// goes on after it. A piece read once the pinned program had ended may be
/// another process's: it and the rest are kept as unreadable.
fn copy(mem: &dyn MemoryReader, pin: Option<&Pin>, capture: &mut Capture, start: u64, end: u64, buf: &mut Vec<u8>) {
    let mut pos = start;
    while pos < end {
        let len = (end - pos).min(PIECE);
        buf.resize(len as usize, 0);
        let n = mem.read(pos, buf).map_or(0, |n| n as u64 - n as u64 % PAGE_SIZE);
        if pin.is_some_and(Pin::ended) {
            capture.push_missing(pos, end, PageCopy::Unreadable);
            return;
        }
        if n > 0 {
            capture.push_copied(pos, &buf[..n as usize]);
            pos += n;
        }
        if n < len {
            capture.push_missing(pos, pos + PAGE_SIZE, PageCopy::Unreadable);
            pos += PAGE_SIZE;
        }
    }
}

/// Copies ranges of a program's memory in a thread of its own, whenever a
/// request comes through [`Capturer::requester`]. Each copy goes into `out`
/// as the mark it was asked for and a [`Body::Contents`] event, both
/// stamped with the moment the threads were stopped; a failure, with its
/// reason, as a warning.
pub struct Capturer {
    requests: Option<SyncSender<CaptureRequest>>,
    thread: Option<JoinHandle<()>>,
}

impl Capturer {
    /// Copies from process `pid`, pinned by `pin` if it was (see
    /// [`capture`]).
    pub fn spawn(pid: u32, pin: Option<Arc<Pin>>, out: SyncSender<Message>, clock: fn() -> u64) -> Capturer {
        // A few requests may wait: each is a mark the user set.
        let (tx, rx) = sync_channel::<CaptureRequest>(4);
        let thread = std::thread::Builder::new()
            .name("mlv-capture".into())
            .spawn(move || {
                // Its fault stops the copies.
                let stops = mlv_core::Layers::of(&[mlv_core::Layer::Contents]);
                mlv_core::fault::guard_sending(mlv_core::Collector::Capture, stops, clock, &out, || {
                    for req in rx {
                        // Each copy that fails, or that the program's end
                        // cut short, says so as a warning of the session.
                        let message = match capture(pid, pin.as_deref(), &req, clock) {
                            Ok((ts, c)) => {
                                let unreadable = c.bytes_by_state().0[PageCopy::Unreadable as usize];
                                // Its pin first: once the program has
                                // ended, its pid may name another process.
                                let ending = || pin.as_deref().is_some_and(Pin::ended) || crate::target::is_ending(pid);
                                let cut = (unreadable > 0 && ending()).then(|| {
                                    let text = format!(
                                        "{}: the program ended while memlive copied its contents, so {} are missing",
                                        req.label,
                                        format_size(unreadable)
                                    );
                                    Event::warning(ts, mlv_core::Collector::Capture, text)
                                });
                                let mut events = vec![
                                    Event::new(ts, Source::Launcher, Body::Mark { label: req.label.clone() }),
                                    Event::new(ts, Source::Launcher, Body::Contents(Arc::new(c))),
                                ];
                                events.extend(cut);
                                Message::Events(events)
                            }
                            Err(e) => Message::warning(
                                clock(),
                                mlv_core::Collector::Capture,
                                req.not_kept(format_args!("{e:#}")),
                            ),
                        };
                        if out.send(message).is_err() {
                            return;
                        }
                    }
                });
            })
            .expect("spawning the capture thread");
        Capturer { requests: Some(tx), thread: Some(thread) }
    }

    /// Sending on this asks for a copy.
    pub fn requester(&self) -> SyncSender<CaptureRequest> {
        self.requests.clone().expect("present until dropped")
    }
}

impl Drop for Capturer {
    /// Waits for a copy under way; the thread ends once every requester is
    /// gone.
    fn drop(&mut self) {
        self.requests.take();
        if let Some(t) = self.thread.take() {
            mlv_core::fault::join(t);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reader of a fake address space: pages are readable where `ok` says.
    struct Fake {
        ok: Vec<(u64, u64)>,
    }

    impl MemoryReader for Fake {
        fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize, String> {
            let mut n = 0;
            while n < buf.len() {
                let at = addr + n as u64;
                if !self.ok.iter().any(|&(s, e)| (s..e).contains(&at)) {
                    break;
                }
                buf[n] = (at / PAGE_SIZE) as u8;
                n += 1;
            }
            if n == 0 { Err("address not readable".into()) } else { Ok(n) }
        }
    }

    #[test]
    fn a_page_that_cannot_be_read_is_kept_as_such_and_the_copy_goes_on() {
        const P: u64 = PAGE_SIZE;
        let mem = Fake { ok: vec![(0x10 * P, 0x12 * P), (0x13 * P, 0x15 * P)] };
        let mut c = Capture::new(0x10 * P, 0x15 * P, "m".into());
        let mut buf = Vec::new();
        copy(&mem, None, &mut c, 0x10 * P, 0x15 * P, &mut buf);
        let runs: Vec<_> = c.runs.iter().map(|r| (r.start / P, r.end / P, r.state)).collect();
        assert_eq!(
            runs,
            [(0x10, 0x12, PageCopy::Copied), (0x12, 0x13, PageCopy::Unreadable), (0x13, 0x15, PageCopy::Copied)]
        );
        assert_eq!(c.read(0x14 * P + 5, 1), Ok(&[0x14u8][..]));
        assert_eq!(c.read(0x11 * P, 1), Ok(&[0x11u8][..]));
    }

    /// What is read once the pinned program has ended may be another
    /// process's, which its pid may name by then: it is kept as unreadable.
    #[test]
    fn what_is_read_once_the_program_has_ended_is_not_kept() {
        const P: u64 = PAGE_SIZE;
        let mut child = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let pin = Pin::new(child.id()).unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        let mem = Fake { ok: vec![(0x10 * P, 0x15 * P)] };
        let mut c = Capture::new(0x10 * P, 0x15 * P, "m".into());
        let mut buf = Vec::new();
        copy(&mem, Some(&pin), &mut c, 0x10 * P, 0x15 * P, &mut buf);
        let runs: Vec<_> = c.runs.iter().map(|r| (r.start / P, r.end / P, r.state)).collect();
        assert_eq!(runs, [(0x10, 0x15, PageCopy::Unreadable)]);
    }
}
