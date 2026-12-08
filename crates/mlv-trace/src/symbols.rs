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
            .map(|(s, &a)| match s {
                Symbolized::Sym(sym) => Arc::from(&*sym.name),
                Symbolized::Unknown(_) => address(a),
            })
            .collect(),
        Err(_) => frames.iter().map(|&a| address(a)).collect(),
    }
}

/// How a frame that nothing names reads: as its return address.
fn address(a: u64) -> Arc<str> {
    format!("{a:#x}").into()
}

/// The most files kept open to name frames; past it, all are closed.
const MAX_OPEN_FILES: usize = 256;

/// The files frames are named from, each opened as the very file mapped
/// (`mlv_proc::mapped::open`) and kept, by its identity, while it is mapped:
/// the path of its descriptor stays the same meanwhile, and blazesym,
/// which keeps what it parsed by path and identity, parses it once.
#[derive(Default)]
struct Files(HashMap<((u32, u32), u64), OpenFile>);

/// A file of [`Files`], and how the frames in it are named so far.
///
/// A program's stacks share most of their return addresses: in a compile
/// of C++, 5.17 million frames have 18 810 addresses between them. Each
/// offset is named once, and every frame there shares the name. Asking
/// blazesym costs about 10 µs a frame. Half of that is the kernel looking
/// up the descriptor's path, which blazesym stats on every call to see
/// whether the file changed. A fifth is demangling the name.
struct OpenFile {
    file: mapped::MappedFile,
    /// How the frames at each offset asked for are named. While the file
    /// is open, no other file can take its identity, so the names hold.
    names: HashMap<u64, Named>,
}

/// How the frames at an offset of a file are named.
enum Named {
    /// By the function the file has there.
    Function(Arc<str>),
    /// By the return address `at`, as the file has no function there: a
    /// stripped binary keeps no names for its local functions. The same
    /// offset mapped at another address stands as that address.
    Address { at: u64, text: Arc<str> },
}

impl Files {
    /// The file mapping `m` of `pid` maps, if it could be confirmed; once
    /// the process has ended (`pid` None), by its path alone.
    fn get(&mut self, pid: Option<u32>, m: &Mapping) -> Option<&mut OpenFile> {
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
            self.0.insert(key, OpenFile { file, names: HashMap::new() });
        }
        self.0.get_mut(&key)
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
/// their paths alone. Each offset of a file is named once (see
/// [`OpenFile`]): as its function, or as the frame's address where the
/// file has none.
fn names_from_files(
    symbolizer: &Symbolizer,
    pid: Option<u32>,
    maps: &[Mapping],
    files: &mut Files,
    frames: &[u64],
    names: &mut [Option<Arc<str>>],
) {
    for (i, &a) in frames.iter().enumerate() {
        if names[i].is_some() {
            continue;
        }
        let addr = a.saturating_sub(1);
        let Some(m) = maps.iter().find(|m| m.contains(addr)) else { continue };
        let Some(OpenFile { file, names: found }) = files.get(pid, m) else { continue };
        let offset = addr - m.start + m.offset;
        let named = found.entry(offset).or_insert_with(|| match name_at(symbolizer, &file.path(), offset) {
            Some(name) => Named::Function(name),
            None => Named::Address { at: a, text: address(a) },
        });
        names[i] = Some(match named {
            Named::Function(name) => name.clone(),
            Named::Address { at, text } if *at == a => text.clone(),
            Named::Address { .. } => address(a),
        });
    }
}

/// Names through blazesym's own reading of the process (`src`), for the
/// frames still unnamed that lie in no file of `maps`: code made at run
/// time, which a perf map names, and the vDSO. It opens a file it meets
/// only through `/proc/PID/map_files` (root's), never by its path. These
/// names are not kept: code made at run time can be replaced by other
/// code at the same address.
fn names_elsewhere(
    symbolizer: &Symbolizer,
    src: &Source,
    maps: &[Mapping],
    frames: &[u64],
    names: &mut [Option<Arc<str>>],
) {
    let rest: Vec<usize> = (0..frames.len())
        .filter(|&i| names[i].is_none() && !maps.iter().any(|m| m.contains(frames[i].saturating_sub(1))))
        .collect();
    if rest.is_empty() {
        return;
    }
    let picked: Vec<u64> = rest.iter().map(|&i| frames[i]).collect();
    for (i, name) in rest.into_iter().zip(self::names(symbolizer, src, &picked)) {
        names[i] = Some(name);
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
            let mut n: Vec<Option<Arc<str>>> = vec![None; frames.len()];
            names_from_files(&symbolizer, by_pid.then_some(pid), &maps, &mut files, frames, &mut n);
            if by_pid {
                names_elsewhere(&symbolizer, &src, &maps, frames, &mut n);
            }
            n.into_iter().zip(frames).map(|(n, &a)| n.unwrap_or_else(|| address(a))).collect::<Vec<_>>()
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
        let mut n = vec![None];
        // As a return address: one byte past the start of the function.
        names_from_files(&symbolizer, Some(std::process::id()), &maps, &mut Files::default(), &[here + 1], &mut n);
        let name = n[0].as_deref().unwrap_or("(none)");
        assert!(name.contains("functions_of_this_test_binary"), "{name}");
    }

    /// A return address that many stacks share is named once: the frames
    /// of the second stack get the very names the first one got, the
    /// function's, and the address's where the file has no function. The
    /// names go when the file is no longer mapped.
    #[test]
    fn an_address_shared_by_stacks_is_named_once() {
        let maps = file_mappings(std::process::id()).unwrap();
        let here = an_address_shared_by_stacks_is_named_once as fn() as usize as u64;
        // No function covers the start of the binary's first mapping, which
        // holds its ELF header.
        let exe = std::env::current_exe().unwrap();
        let header = maps.iter().find(|m| m.path() == exe && m.offset == 0).expect("the binary's header mapped");
        let frames = [here + 1, header.start + 0x11];
        let (symbolizer, mut files) = (Symbolizer::new(), Files::default());
        let (mut first, mut second) = (vec![None; 2], vec![None; 2]);
        names_from_files(&symbolizer, Some(std::process::id()), &maps, &mut files, &frames, &mut first);
        names_from_files(&symbolizer, Some(std::process::id()), &maps, &mut files, &frames, &mut second);
        let first: Vec<Arc<str>> = first.into_iter().map(|n| n.expect("named")).collect();
        assert!(first[0].contains("an_address_shared_by_stacks_is_named_once"), "{}", first[0]);
        assert_eq!(*first[1], format!("{:#x}", frames[1]));
        for (a, b) in first.iter().zip(second) {
            assert!(Arc::ptr_eq(a, &b.expect("named")), "named twice: {a}");
        }
        files.keep(&[]);
        assert!(files.0.is_empty(), "files kept, with their names, after their mappings went");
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
            let mut n = vec![None];
            names_from_files(&Symbolizer::new(), pid, &maps, &mut Files::default(), &[here + 1], &mut n);
            let name = n[0].as_deref().unwrap_or("(none)");
            assert!(name.contains("named_from_the_paths_of_its_files"), "{pid:?}: {name}");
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
            let mut n = vec![None];
            names_from_files(&Symbolizer::new(), pid, &maps, &mut Files::default(), &[here + 1], &mut n);
            assert_eq!(n[0], None, "{pid:?}");
        }
    }
}
