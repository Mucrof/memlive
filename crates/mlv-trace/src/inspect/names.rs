//! The names of all functions and variables of a file, for what memlive says of the
//! memory at an address (see [`mlv_core::names`]).
//!
//! # Only the very file
//!
//! A name at a wrong place is worse than none. The file is opened as the one that the
//! program has mapped, which another build in its place is not. Some linkers write a
//! new build of a library into the file of the one before, though programs have that
//! mapped. So nobody may have changed the file since the program mapped it. Of a
//! mapping that is older than the session, memlive does not know when that was, only
//! when the program started. In a recording, the file counts that was there as the
//! recording began.

use std::ops::ControlFlow;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, SystemTime};

use mlv_core::names::{FileNames, Found};
use mlv_core::symbols::{MappedFile, SymbolKind};
use mlv_proc::clock::monotonic_ns;
use mlv_proc::elffile::ElfHeaders;
use mlv_proc::mapped::{self, Version};
use mlv_proc::symtab::Symbol;
use mlv_proc::target::{memory_file, read_status, runs_for};

use super::variables::without_tags;
use super::{ElfSymbols, tables};
use crate::demangle::{demangle, without_version};
use crate::readable::room;

/// Why a file has no names that was changed after the program had mapped it.
const CHANGED: &str = "somebody has changed the file since the program mapped it";

/// Why a library has none that was changed after the program had started, but before
/// memlive came. The program can have mapped it before that, or after.
const NEWER: &str = "the file is newer than the program, so it can be another build";

/// Why the files of a program on another computer have none: this one can have others
/// at the same paths.
const NOT_HERE: &str = "the program does not run on this computer";

/// How many processes in a row, each forked from the next, are looked at at most.
const MOST_FORKS: usize = 64;

/// Names that somebody uses, and the file that they are from. It stays open, to see if
/// somebody writes to it.
struct Used {
    version: Version,
    file: mapped::MappedFile,
    names: Weak<FileNames>,
}

/// All of them. Programs and copies of one library share them.
static USED: Mutex<Vec<Used>> = Mutex::new(Vec::new());

/// When memlive came to know a program, on the wall clock and on the events' clock.
#[derive(Clone, Debug)]
pub(super) struct Begun {
    pub(super) wall: SystemTime,
    pub(super) clock_ns: u64,
    /// What the program was before that, if it ran already.
    pub(super) before: Option<Before>,
}

/// A program that runs as memlive comes to it. Nobody knows when it mapped the files that
/// it has then, only when it started.
#[derive(Clone, Debug)]
pub(super) struct Before {
    started: SystemTime,
    /// The inode of the file that it runs. Nobody can write to that meanwhile.
    runs: u64,
    /// Where it has files mapped, with their inodes.
    maps: Vec<(u64, u64, u64)>,
}

impl Before {
    fn of(pid: u32) -> Option<Before> {
        let (started, runs) = started(pid)?;
        let maps = mapped::read(pid).unwrap_or_default();
        let maps = maps.iter().filter(|m| m.is_file()).map(|m| (m.start, m.end, m.inode)).collect();
        Some(Before { started, runs, maps })
    }

    /// Since when it can have had `file` mapped, if memlive did not see that.
    fn had_since(&self, file: &MappedFile) -> Option<SystemTime> {
        let is_it = |&(start, end, inode): &(u64, u64, u64)| {
            inode == file.inode && (start..end).contains(&file.start) && inode != self.runs
        };
        self.maps.iter().any(is_it).then_some(self.started)
    }
}

impl Begun {
    /// Memlive comes to the program `pid` now.
    pub(super) fn now(pid: u32) -> Begun {
        Begun { wall: SystemTime::now(), clock_ns: monotonic_ns(), before: Before::of(pid) }
    }

    /// What the wall clock showed at `at_ns` on the events' clock, 0 for the start. The
    /// events' clock stands still while the computer sleeps, so this can be too early,
    /// and not too late.
    fn wall_at(&self, at_ns: u64) -> SystemTime {
        let at = match at_ns.checked_sub(self.clock_ns) {
            _ if at_ns == 0 => Some(self.wall),
            Some(after) => self.wall.checked_add(Duration::from_nanos(after)),
            None => self.wall.checked_sub(Duration::from_nanos(self.clock_ns - at_ns)),
        };
        at.unwrap_or(SystemTime::UNIX_EPOCH)
    }
}

impl ElfSymbols {
    /// See [`mlv_core::symbols::SymbolFinder::names`].
    pub(super) fn names_of(&self, wanted: &MappedFile, seen_ns: u64) -> Result<Option<Arc<FileNames>>, String> {
        let now = self.pid.and_then(|pid| mapped::read(pid).ok()).unwrap_or_default();
        let mapping = now.iter().find(|m| m.contains(wanted.start) && m.inode == wanted.inode);
        if self.elsewhere && mapping.is_none() {
            return Err(NOT_HERE.into());
        }
        // The kernel tells the path that the file has now, the model the one it had.
        let renamed = mapping.is_some_and(|m| m.deleted || m.name() != wanted.path);
        let file = match self.open(wanted, &now) {
            Ok(file) => file,
            // The program can map a device too.
            Err(e) if mapped::not_regular(&e) => return Ok(None),
            Err(e) => return Err(e.to_string()),
        };
        // Why it is not known to be as the program mapped it, if it is not.
        let changed = |file: &mapped::MappedFile| {
            // It was compared with the core file as that was opened.
            if self.core.is_some() {
                return file.has_changed().then_some(CHANGED);
            }
            let Some(begun) = &self.begun else { return Some(CHANGED) };
            let is_newer = |than: SystemTime| !file.is_unchanged_since(than, renamed);
            match begun.before.as_ref().and_then(|before| before.had_since(wanted)) {
                _ if is_newer(begun.wall_at(seen_ns)) => Some(CHANGED),
                Some(started) if is_newer(started) => Some(NEWER),
                _ => None,
            }
        };
        let Some(headers) = ElfHeaders::read(&file).filter(|headers| !headers.loads().is_empty()) else {
            return Ok(None);
        };
        let version = file.version().map_err(|e| e.to_string())?;
        if let Some(why) = changed(&file) {
            return Err(why.into());
        }
        if let Some(names) = used(version) {
            return Ok(Some(names));
        }
        let read = file.try_clone().map_err(|e| e.to_string())?;
        let names = Arc::new(self.read_names(read, headers, Path::new(&wanted.path))?);
        // What was read meanwhile can be a part of each.
        if let Some(why) = changed(&file) {
            return Err(why.into());
        }
        // The debug file of a stripped one can come later.
        if !names.stripped {
            in_use().push(Used { version, file, names: Arc::downgrade(&names) });
        }
        Ok(Some(names))
    }

    /// Reads the symbol tables of `file`, which the program has at `path`.
    fn read_names(&self, file: mapped::MappedFile, headers: ElfHeaders, path: &Path) -> Result<FileNames, String> {
        let own = headers.clone();
        let (mut functions, mut variables) = (Found::default(), Found::default());
        let (room, mut stripped) = (room() as usize, true);
        for (i, table) in tables(file, headers, path, &self.places()).into_iter().enumerate() {
            let read = table.and_then(|table| {
                let mut each = |sym: &Symbol<'_>| {
                    let of_kind = match sym.kind {
                        SymbolKind::Function => &mut functions,
                        SymbolKind::Variable => &mut variables,
                        SymbolKind::Other => return ControlFlow::Continue(()),
                    };
                    let end = sym.address.saturating_add(sym.size);
                    if own.is_loaded(sym.address, end) && !is_made_up(&sym.name) {
                        of_kind.add(sym.address, sym.size, without_version(&sym.name));
                    }
                    // They are sorted in as much memory again.
                    match functions.bytes() + variables.bytes() < room / 2 {
                        true => ControlFlow::Continue(()),
                        false => ControlFlow::Break(()),
                    }
                };
                table.for_each_symbol(&mut each)?;
                stripped &= !table.has_symbols();
                Ok(())
            });
            // Without the debug file, there are the names that the file itself has.
            if let (0, Err(why)) = (i, read) {
                return Err(why);
            }
        }
        if functions.bytes() + variables.bytes() >= room / 2 {
            return Err("its names take more memory than memlive can have now".into());
        }
        Ok(FileNames::new(own.loads().to_vec(), functions, variables, |name| without_tags(demangle(name)), stripped))
    }
}

/// When the program `pid` started, and the inode of the file that it runs. A process
/// that was forked has what the one before it had mapped, so of several in a row that
/// run the same file, it is the start of the first.
fn started(pid: u32) -> Option<(SystemTime, u64)> {
    let runs = |pid: u32| std::fs::metadata(memory_file(pid, "exe")).ok().map(|file| (file.dev(), file.ino()));
    let own = runs(pid)?;
    let parent = |&pid: &u32| Some(read_status(pid).ok()?.ppid).filter(|&parent| runs(parent) == Some(own));
    let first = std::iter::successors(Some(pid), parent).take(MOST_FORKS).last()?;
    // The kernel tells it by the hundredth of a second, and the loader comes after it.
    let ago = runs_for(first)?.saturating_sub(Duration::from_millis(10));
    Some((SystemTime::now().checked_sub(ago)?, own.1))
}

/// Whether a compiler made `name` up for a constant that has none in the source, such as
/// a text: `.str.5`, `anon.….7`. Nothing that has one is called like that.
fn is_made_up(name: &str) -> bool {
    name.starts_with('.') || name.starts_with("anon.")
}

/// All names that somebody still uses.
fn in_use() -> MutexGuard<'static, Vec<Used>> {
    let mut used = USED.lock().unwrap_or_else(PoisonError::into_inner);
    used.retain(|used| used.names.strong_count() > 0);
    used
}

/// The names of this version of a file, if somebody uses them.
fn used(version: Version) -> Option<Arc<FileNames>> {
    in_use().iter().find(|used| used.version == version).and_then(|used| used.names.upgrade())
}

/// See [`mlv_core::symbols::SymbolFinder::are_outdated`].
pub(super) fn are_outdated(names: &Arc<FileNames>) -> bool {
    in_use().iter().any(|used| used.names.as_ptr() == Arc::as_ptr(names) && used.file.has_changed())
}

#[cfg(test)]
mod tests;
