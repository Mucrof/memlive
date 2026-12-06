//! Function names for captured stacks, resolved in the background.
//!
//! Stacks are interned by the translator; each new one is sent here, and the
//! names come back later as a `StackNames` event. Resolving goes through
//! blazesym, which reads the ELF symbols (and debug information, when
//! present) of each binary, and demangles C++ and Rust names. A frame in a
//! file the target maps is named from that file, opened here as the very
//! file mapped; blazesym's own reading of the process names the others. The
//! names are recorded like any other event, so a recording can be replayed with
//! names on a machine that does not have the binaries.
//!
//! Names come after the stacks, often after the process has ended (a short
//! program's arrive after its end nearly all). Once a pinned process has
//! ended, its pid may name another process: nothing is read by the pid any
//! more, and its stacks are named from the mappings read before the end.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use blazesym::Pid;
use blazesym::symbolize::source::{Elf, Process, Source};
use blazesym::symbolize::{Input, Symbolized, Symbolizer};
use mlv_core::heap::StackId;
use mlv_core::{Body, Collector, Event, Layer, Layers, Message, Source as EventSource};
use mlv_proc::mapped::{self, Mapping};
use mlv_proc::target::Pin;

pub struct Symbols {
    tx: Option<Sender<(StackId, Vec<u64>)>>,
    thread: Option<JoinHandle<()>>,
}

impl Symbols {
    /// Names stacks of `pid`, pinned by `pin` if it was; the names go to
    /// `out` as events from `source`.
    pub fn spawn(
        pid: u32,
        pin: Option<Arc<Pin>>,
        out: SyncSender<Message>,
        clock: fn() -> u64,
        source: EventSource,
    ) -> Symbols {
        let (tx, rx) = mpsc::channel();
        // A process the caller did not pin (a child) is pinned here.
        // Without a pin, the process was gone already: nothing is read by
        // its pid.
        let pin = pin.or_else(|| Pin::new(pid).ok().map(Arc::new));
        let thread = thread::Builder::new()
            .name("mlv-symbols".into())
            .spawn(move || {
                // Its fault stops the names of the code.
                let fault_out = out.clone();
                let stops = Layers::of(&[Layer::Names]);
                mlv_core::fault::guard_sending(Collector::Symbols, stops, clock, &fault_out, || {
                    run(pid, pin.as_deref(), rx, out, clock, source)
                });
            })
            .expect("spawning the symbolizer thread");
        Symbols { tx: Some(tx), thread: Some(thread) }
    }

    pub fn sender(&self) -> Sender<(StackId, Vec<u64>)> {
        self.tx.clone().expect("present until dropped")
    }
}

impl Drop for Symbols {
    fn drop(&mut self) {
        self.tx = None;
        if let Some(t) = self.thread.take() {
            mlv_core::fault::join(t);
        }
    }
}

/// The file mappings of process `pid`, its maps read as bytes (a path
/// need not be UTF-8). A memory file (the agent's library) has no path to
/// open.
fn file_mappings(pid: u32) -> std::io::Result<Vec<Mapping>> {
    Ok(mapped::read(pid)?.into_iter().filter(Mapping::is_file).collect())
}

/// Names for `frames`, which are return addresses: the call instruction is
/// just before each one, so the byte before is what gets looked up (the
/// return address itself can already belong to the next function).
pub fn names(symbolizer: &Symbolizer, src: &Source, frames: &[u64]) -> Vec<Arc<str>> {
    let addrs: Vec<u64> = frames.iter().map(|a| a.saturating_sub(1)).collect();
    match symbolizer.symbolize(src, Input::AbsAddr(&addrs)) {
        Ok(syms) => syms
            .iter()
            .zip(frames)
            .map(|(s, a)| match s {
                Symbolized::Sym(sym) => Arc::from(&*sym.name),
                Symbolized::Unknown(_) => format!("{a:#x}").into(),
            })
            .collect(),
        Err(_) => frames.iter().map(|a| Arc::from(format!("{a:#x}"))).collect(),
    }
}

/// The most files kept open to name frames; past it, all are closed.
const MAX_OPEN_FILES: usize = 256;

/// The files frames are named from, each opened as the very file mapped
/// (`mlv_proc::mapped::open`) and kept, by its identity, while it is mapped:
/// the path of its descriptor stays the same meanwhile, and blazesym,
/// which keeps what it parsed by path and identity, parses it once.
#[derive(Default)]
struct Files(HashMap<((u32, u32), u64), mapped::MappedFile>);

impl Files {
    /// The file mapping `m` of `pid` maps, if it could be confirmed; once
    /// the process has ended (`pid` None), by its path alone.
    fn get(&mut self, pid: Option<u32>, m: &Mapping) -> Option<&mapped::MappedFile> {
        let key = (m.dev, m.inode);
        if !self.0.contains_key(&key) {
            let file = match pid {
                Some(pid) => mapped::open(pid, m, mapped::MAX_FILE_BYTES),
                None => mapped::open_here(m, mapped::MAX_FILE_BYTES),
            }
            .ok()?;
            if self.0.len() >= MAX_OPEN_FILES {
                self.0.clear();
            }
            self.0.insert(key, file);
        }
        self.0.get(&key)
    }

    /// Closes the files no longer in `maps`.
    fn keep(&mut self, maps: &[Mapping]) {
        self.0.retain(|&(dev, inode), _| maps.iter().any(|m| (m.dev, m.inode) == (dev, inode)));
    }
}

/// Names from the ELF files themselves, for the frames in a file of the
/// target's mappings (as last read: a process that has exited keeps them).
/// Each file is opened as the very file mapped: a file replaced since, or
/// another machine's file at the same path, never names a frame, and a
/// link the program put at the path is never followed out of its root; one
/// that is found is read through the descriptor opened, so that an ending
/// process, which loses its mappings before its root (the kernel's
/// `exit_mm` comes before `exit_fs`), cannot take it away in between.
/// `pid` is None once the process has ended: its files are then found by
/// their paths alone.
fn names_from_files(
    symbolizer: &Symbolizer,
    pid: Option<u32>,
    maps: &[Mapping],
    files: &mut Files,
    frames: &[u64],
    names: &mut [Arc<str>],
) {
    for (i, &a) in frames.iter().enumerate() {
        if !names[i].starts_with("0x") {
            continue;
        }
        let addr = a.saturating_sub(1);
        let Some(m) = maps.iter().find(|m| m.contains(addr)) else { continue };
        let Some(file) = files.get(pid, m) else { continue };
        if let Some(name) = name_at(symbolizer, &file.path(), addr - m.start + m.offset) {
            names[i] = name;
        }
    }
}

/// Names through blazesym's own reading of the process (`src`), for the
/// frames still unnamed that lie in no file of `maps`: code made at run
/// time, which a perf map names, and the vDSO. It opens a file it meets
/// only through `/proc/PID/map_files` (root's), never by its path.
fn names_elsewhere(symbolizer: &Symbolizer, src: &Source, maps: &[Mapping], frames: &[u64], names: &mut [Arc<str>]) {
    let rest: Vec<usize> = (0..frames.len())
        .filter(|&i| names[i].starts_with("0x") && !maps.iter().any(|m| m.contains(frames[i].saturating_sub(1))))
        .collect();
    if rest.is_empty() {
        return;
    }
    let picked: Vec<u64> = rest.iter().map(|&i| frames[i]).collect();
    for (i, name) in rest.into_iter().zip(self::names(symbolizer, src, &picked)) {
        names[i] = name;
    }
}

/// The name of the function at `offset` in the file at `path`.
fn name_at(symbolizer: &Symbolizer, path: &Path, offset: u64) -> Option<Arc<str>> {
    match symbolizer.symbolize_single(&Source::Elf(Elf::new(path)), Input::FileOffset(offset)) {
        Ok(Symbolized::Sym(sym)) => Some(Arc::from(&*sym.name)),
        _ => None,
    }
}

fn run(
    pid: u32,
    pin: Option<&Pin>,
    rx: Receiver<(StackId, Vec<u64>)>,
    out: SyncSender<Message>,
    clock: fn() -> u64,
    source: EventSource,
) {
    let symbolizer = Symbolizer::new();
    let mut process = Process::new(Pid::from(pid));
    // Files through /proc/<pid>/map_files only (the default), which needs
    // CAP_SYS_ADMIN: without it, blazesym fails rather than read a path.
    // Root does not read the program's perf map, a file at a path the
    // program controls (its /tmp), which a FIFO or a link to /dev/zero
    // would make it wait on or read without end; under the user's own uid
    // the program could stop memlive anyway.
    // SAFETY: geteuid has no preconditions.
    process.perf_map = unsafe { libc::geteuid() } != 0;
    let src = Source::Process(process);
    // The target's mappings as last seen, refreshed while it runs, and the
    // files opened to name frames in them. What is read by the pid is the
    // pinned process's only if it had not ended when reading was over:
    // until then no other process can have its pid. Once it has (`over`),
    // nothing is read by the pid any more.
    let ended = || pin.is_none_or(Pin::ended);
    let mut over = false;
    let mut maps: Vec<Mapping> = Vec::new();
    let mut files = Files::default();
    loop {
        let first = match rx.recv_timeout(Duration::from_millis(500)) {
            Ok(first) => first,
            Err(RecvTimeoutError::Timeout) => {
                refresh(pid, pin, &mut maps, &mut files, &mut over);
                continue;
            }
            Err(RecvTimeoutError::Disconnected) => return,
        };
        refresh(pid, pin, &mut maps, &mut files, &mut over);
        // Resolve everything that is waiting in one go: from the files the
        // process maps, each opened as the very file mapped, and through
        // blazesym's reading of the process by its pid, while it runs.
        let batch: Vec<_> = std::iter::once(first).chain(rx.try_iter()).collect();
        let now = clock();
        let mut name = |frames: &[u64], by_pid: bool| {
            let mut n: Vec<Arc<str>> = frames.iter().map(|a| Arc::from(format!("{a:#x}"))).collect();
            names_from_files(&symbolizer, by_pid.then_some(pid), &maps, &mut files, frames, &mut n);
            if by_pid {
                names_elsewhere(&symbolizer, &src, &maps, frames, &mut n);
            }
            n
        };
        let by_pid = !over;
        let mut named: Vec<Vec<Arc<str>>> = batch.iter().map(|(_, frames)| name(frames, by_pid)).collect();
        if by_pid && ended() {
            over = true;
            named = batch.iter().map(|(_, frames)| name(frames, false)).collect();
        }
        let events: Vec<Event> = batch
            .into_iter()
            .zip(named)
            .map(|((id, _), names)| Event::new(now, source, Body::StackNames { id, names }))
            .collect();
        if out.send(Message::Events(events)).is_err() {
            return;
        }
    }
}

/// Reads the mappings of `pid` again into `maps`, keeping the files they
/// name, while the pinned process runs: what is read by the pid is its own
/// only if it had not ended once the reading was over, since until then no
/// other process can have its pid. Once it has (`over`), or with no pin
/// (it was gone already), nothing more is read by the pid.
fn refresh(pid: u32, pin: Option<&Pin>, maps: &mut Vec<Mapping>, files: &mut Files, over: &mut bool) {
    let ended = || pin.is_none_or(Pin::ended);
    *over = *over || ended();
    if *over {
        return;
    }
    if let Ok(fresh) = file_mappings(pid)
        && !fresh.is_empty()
    {
        *over = ended();
        if !*over {
            *maps = fresh;
            files.keep(maps);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn functions_of_this_test_binary_are_named_from_its_file() {
        let maps = file_mappings(std::process::id()).unwrap();
        let here = functions_of_this_test_binary_are_named_from_its_file as fn() as usize as u64;
        let symbolizer = Symbolizer::new();
        let mut n: Vec<Arc<str>> = vec![format!("{here:#x}").into()];
        // As a return address: one byte past the start of the function.
        names_from_files(&symbolizer, Some(std::process::id()), &maps, &mut Files::default(), &[here + 1], &mut n);
        assert!(n[0].contains("functions_of_this_test_binary"), "{}", n[0]);
    }

    #[test]
    fn a_process_that_ended_is_named_from_the_paths_of_its_files() {
        // As when an ending process's mappings and root are gone: its files
        // are found by their paths here, if they are still the files mapped.
        let maps = file_mappings(std::process::id()).unwrap();
        let here = a_process_that_ended_is_named_from_the_paths_of_its_files as fn() as usize as u64;
        // No process has this id (it is above the kernel's largest). Once
        // the process has ended, its files are found by their paths alone
        // (no pid), nothing being read by its pid any more.
        let gone = 1 << 23;
        for pid in [Some(gone), None] {
            let mut n: Vec<Arc<str>> = vec![format!("{here:#x}").into()];
            names_from_files(&Symbolizer::new(), pid, &maps, &mut Files::default(), &[here + 1], &mut n);
            assert!(n[0].contains("named_from_the_paths_of_its_files"), "{pid:?}: {}", n[0]);
        }
    }

    /// Once the process has ended, its mappings are not read again by its
    /// pid, which may name another process by then: here the pid is this
    /// test's own, which runs, and the pin is of a process that ended.
    #[test]
    fn the_mappings_of_a_process_that_ended_are_not_read_again() {
        let mut ended = std::process::Command::new("true").spawn().expect("starting true");
        let pin = Pin::new(ended.id()).unwrap();
        ended.wait().unwrap();
        let alive = Pin::new(std::process::id()).unwrap();
        let (mut maps, mut files) = (Vec::new(), Files::default());
        refresh(std::process::id(), Some(&pin), &mut maps, &mut files, &mut false);
        assert!(maps.is_empty(), "read by the pid of a process that ended");
        refresh(std::process::id(), None, &mut maps, &mut files, &mut false);
        assert!(maps.is_empty(), "read by the pid of a process gone at the start");
        refresh(std::process::id(), Some(&alive), &mut maps, &mut files, &mut false);
        assert!(!maps.is_empty(), "the mappings of a process that runs");
    }

    #[test]
    fn a_file_that_is_not_the_mapped_one_names_nothing() {
        // The same path with another inode: the file was replaced, or the
        // path is a container's and names another file here.
        let mut maps = file_mappings(std::process::id()).unwrap();
        for m in &mut maps {
            m.inode += 1;
        }
        let here = a_file_that_is_not_the_mapped_one_names_nothing as fn() as usize as u64;
        for pid in [Some(std::process::id()), None] {
            let mut n: Vec<Arc<str>> = vec![format!("{here:#x}").into()];
            names_from_files(&Symbolizer::new(), pid, &maps, &mut Files::default(), &[here + 1], &mut n);
            assert!(n[0].starts_with("0x"), "{pid:?}: {}", n[0]);
        }
    }
}
