//! Function names for captured stacks, resolved in the background.
//!
//! Stacks are interned by the translator; each new one is sent here, and the
//! names come back later as a `StackNames` event. Resolving goes through
//! blazesym, which reads the target's mappings and the ELF symbols (and
//! debug information, when present) of each binary, and demangles C++ and
//! Rust names. The names are recorded like any other event, so a recording
//! can be replayed with names on a machine that does not have the binaries.

use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use blazesym::Pid;
use blazesym::symbolize::source::{Elf, Process, Source};
use blazesym::symbolize::{Input, Symbolized, Symbolizer};
use mv_core::heap::StackId;
use mv_core::{Body, Event, Message, Source as EventSource};

pub struct Symbols {
    tx: Option<Sender<(StackId, Vec<u64>)>>,
    thread: Option<JoinHandle<()>>,
}

impl Symbols {
    /// Names stacks of `pid`; the names go to `out` as events from `source`.
    pub fn spawn(pid: u32, out: SyncSender<Message>, clock: fn() -> u64, source: EventSource) -> Symbols {
        let (tx, rx) = mpsc::channel();
        let thread = thread::Builder::new()
            .name("mv-symbols".into())
            .spawn(move || run(pid, rx, out, clock, source))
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
            let _ = t.join();
        }
    }
}

/// A file mapping of the target: `[start, end)` holds the file `path`, whose
/// inode is `inode`, from `offset`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct FileMapping {
    start: u64,
    end: u64,
    offset: u64,
    path: String,
    inode: u64,
}

impl FileMapping {
    /// The paths that open the very file mapped: through the process's own
    /// root while it runs (in a container, its paths name other files here,
    /// or none), then the path itself; each only if the file there has the
    /// mapping's inode, so that a file replaced since, or another machine's
    /// file at the same path, never names a frame. Each is checked when the
    /// one before could not be read.
    fn files(&self, pid: u32) -> impl Iterator<Item = PathBuf> + '_ {
        [PathBuf::from(format!("/proc/{pid}/root{}", self.path)), PathBuf::from(&self.path)]
            .into_iter()
            .filter(|p| std::fs::metadata(p).is_ok_and(|md| md.ino() == self.inode))
    }
}

/// The file mappings in a `/proc/<pid>/maps` text.
fn file_mappings(maps: &str) -> Vec<FileMapping> {
    maps.lines()
        .filter_map(|line| {
            let mut f = line.split_whitespace();
            let (range, _perms, offset, _dev, inode) = (f.next()?, f.next()?, f.next()?, f.next()?, f.next()?);
            let path = f.collect::<Vec<_>>().join(" ");
            // A memory file (the agent's library) cannot be opened by path.
            if inode == "0" || !path.starts_with('/') || path.starts_with("/memfd:") {
                return None;
            }
            let (s, e) = range.split_once('-')?;
            Some(FileMapping {
                start: u64::from_str_radix(s, 16).ok()?,
                end: u64::from_str_radix(e, 16).ok()?,
                offset: u64::from_str_radix(offset, 16).ok()?,
                path: path.trim_end_matches(" (deleted)").to_string(),
                inode: inode.parse().ok()?,
            })
        })
        .collect()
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

/// Names from the ELF files themselves, through a copy of the target's
/// mappings: for frames the process could not name, because it has exited,
/// or because blazesym failed on one of its files, which fails the whole
/// call (then only that file's frames stay unnamed).
fn names_from_files(symbolizer: &Symbolizer, pid: u32, maps: &[FileMapping], frames: &[u64], names: &mut [Arc<str>]) {
    for (i, &a) in frames.iter().enumerate() {
        if !names[i].starts_with("0x") {
            continue;
        }
        let addr = a.saturating_sub(1);
        let Some(m) = maps.iter().find(|m| (m.start..m.end).contains(&addr)) else { continue };
        if let Some(name) = name_at(symbolizer, m.files(pid), addr - m.start + m.offset) {
            names[i] = name;
        }
    }
}

/// The name of the function at `offset` in the first of `files` that can be
/// read. A process that is ending loses its mappings before its root (the
/// kernel's `exit_mm` comes before `exit_fs`): a file found through the root
/// while it was there can be gone when it is read, and is then read through
/// the next path.
fn name_at(symbolizer: &Symbolizer, files: impl Iterator<Item = PathBuf>, offset: u64) -> Option<Arc<str>> {
    for path in files {
        match symbolizer.symbolize_single(&Source::Elf(Elf::new(&path)), Input::FileOffset(offset)) {
            Ok(Symbolized::Sym(sym)) => return Some(Arc::from(&*sym.name)),
            // The same file, through another path, has no name there either.
            Ok(Symbolized::Unknown(_)) => return None,
            Err(_) => {}
        }
    }
    None
}

fn run(pid: u32, rx: Receiver<(StackId, Vec<u64>)>, out: SyncSender<Message>, clock: fn() -> u64, source: EventSource) {
    let symbolizer = Symbolizer::new();
    let mut process = Process::new(Pid::from(pid));
    // /proc/<pid>/map_files needs CAP_SYS_ADMIN; without it, the paths in
    // /proc/<pid>/maps work as long as the files have not been replaced.
    // SAFETY: geteuid has no preconditions.
    process.map_files = unsafe { libc::geteuid() } == 0;
    let src = Source::Process(process);
    // The target's mappings as last seen, refreshed while it runs.
    let mut maps: Vec<FileMapping> = Vec::new();
    let refresh = |maps: &mut Vec<FileMapping>| {
        if let Ok(text) = crate::read_text(format!("/proc/{pid}/maps")) {
            let fresh = file_mappings(&text);
            if !fresh.is_empty() {
                *maps = fresh;
            }
        }
    };
    loop {
        let first = match rx.recv_timeout(Duration::from_millis(500)) {
            Ok(first) => first,
            Err(RecvTimeoutError::Timeout) => {
                refresh(&mut maps);
                continue;
            }
            Err(RecvTimeoutError::Disconnected) => return,
        };
        refresh(&mut maps);
        // Resolve everything that is waiting in one go.
        let batch: Vec<_> = std::iter::once(first).chain(rx.try_iter()).collect();
        let now = clock();
        let events: Vec<Event> = batch
            .into_iter()
            .map(|(id, frames)| {
                let mut n = names(&symbolizer, &src, &frames);
                names_from_files(&symbolizer, pid, &maps, &frames, &mut n);
                Event::new(now, source, Body::StackNames { id, names: n })
            })
            .collect();
        if out.send(Message::Events(events)).is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_mappings_are_read_from_maps() {
        let text = "\
55d0c0a00000-55d0c0a02000 r--p 00000000 08:01 1234 /usr/bin/prog
55d0c0a02000-55d0c0a05000 r-xp 00002000 08:01 1234 /usr/bin/prog
7f0000000000-7f0000021000 rw-p 00000000 00:00 0 [heap]
7f1000000000-7f1000001000 r-xp 00001000 00:05 77 /memfd:agent (deleted)
7f2000000000-7f2000001000 r-xp 00000000 08:01 99 /opt/my lib.so
";
        let m = file_mappings(text);
        assert_eq!(m.len(), 3, "{m:?}");
        assert_eq!(
            m[1],
            FileMapping {
                start: 0x55d0c0a02000,
                end: 0x55d0c0a05000,
                offset: 0x2000,
                path: "/usr/bin/prog".into(),
                inode: 1234
            }
        );
        assert_eq!(m[2].path, "/opt/my lib.so");
    }

    #[test]
    fn functions_of_this_test_binary_are_named_from_its_file() {
        let maps = file_mappings(&std::fs::read_to_string("/proc/self/maps").unwrap());
        let here = functions_of_this_test_binary_are_named_from_its_file as fn() as usize as u64;
        let symbolizer = Symbolizer::new();
        let mut n: Vec<Arc<str>> = vec![format!("{here:#x}").into()];
        // As a return address: one byte past the start of the function.
        names_from_files(&symbolizer, std::process::id(), &maps, &[here + 1], &mut n);
        assert!(n[0].contains("functions_of_this_test_binary"), "{}", n[0]);
    }

    #[test]
    fn a_file_that_cannot_be_read_gives_way_to_the_next_path() {
        // As when an ending process's root went away between the check of a
        // path through it and the reading of the file.
        let maps = file_mappings(&std::fs::read_to_string("/proc/self/maps").unwrap());
        let here = a_file_that_cannot_be_read_gives_way_to_the_next_path as fn() as usize as u64;
        let m = maps.iter().find(|m| (m.start..m.end).contains(&here)).expect("this test's own code");
        let paths = [PathBuf::from("/proc/self/root/nonexistent/mviewer-test"), PathBuf::from(&m.path)];
        let name = name_at(&Symbolizer::new(), paths.into_iter(), here - m.start + m.offset);
        assert!(name.as_deref().is_some_and(|n| n.contains("gives_way_to_the_next_path")), "{name:?}");
    }

    #[test]
    fn a_file_that_is_not_the_mapped_one_names_nothing() {
        // The same path with another inode: the file was replaced, or the
        // path is a container's and names another file here.
        let mut maps = file_mappings(&std::fs::read_to_string("/proc/self/maps").unwrap());
        for m in &mut maps {
            m.inode += 1;
        }
        let here = a_file_that_is_not_the_mapped_one_names_nothing as fn() as usize as u64;
        let mut n: Vec<Arc<str>> = vec![format!("{here:#x}").into()];
        names_from_files(&Symbolizer::new(), std::process::id(), &maps, &[here + 1], &mut n);
        assert!(n[0].starts_with("0x"), "{}", n[0]);
    }
}
