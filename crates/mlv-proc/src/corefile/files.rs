//! The files a program had mapped, and whether those on this machine are the
//! same ones.
//!
//! A core file holds little of them: the parts the program changed, and the
//! first page of each program and library. Their code and constants are in the
//! files themselves, if those are still what they were. A path proves nothing:
//! a library may have been upgraded since, or the core file may come from
//! another machine. So a file here is taken for the one the program mapped only
//! if its build ID, which the linker puts into each program and library it
//! makes, is the one in the program's memory, and its program headers are too,
//! which say where each of its parts goes (see [`Identity`]).
//!
//! The file can also be elsewhere: in a directory the user names, or beside the
//! core file, as someone sends both from another machine. It is looked for there
//! by its name, and taken by the same proof ([`Search`]).

use std::ffi::OsStr;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::elf::{Identity, is_debug_information_alone};
use crate::mapped::{self, MappedFile};

/// Files opened at most: each takes one of memlive's descriptors, of which a
/// process has 1024 by default.
const MAX_OPEN: usize = 512;

/// Files looked for at most. Programs of thousands of libraries are rare.
const MAX_WANTED: usize = 1 << 14;

/// Names tried at most for one file in a directory.
const MAX_NAMES: usize = 8;

/// What the kernel puts after the path of a file that was deleted, or
/// replaced, before the core file was written.
const DELETED: &[u8] = b" (deleted)";

/// Whether the file at a mapped file's path here is the one the program had.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OnDisk {
    /// It is: its build ID and program headers are those in the core file.
    Same,
    /// Another file is there now: another build of the program or library.
    Another,
    /// No file is there.
    Gone,
    /// It could not be opened, and why.
    NotRead(String),
    /// A program or library, as far as the core file tells, of which it holds
    /// no build ID to know it by: made without one, or its first page was not
    /// written.
    NoBuildId,
    /// No program or library: a file of data has nothing to know it by.
    Data,
}

impl OnDisk {
    /// Why the file here is not taken for the one the program had; nothing if
    /// it is.
    pub fn why_not(&self) -> Option<String> {
        match self {
            OnDisk::Same => None,
            OnDisk::Another => Some("the file at its path is a different one".into()),
            OnDisk::Gone => Some("there is no file at its path".into()),
            OnDisk::NotRead(why) => Some(format!("memlive could not read the file at its path: {why}")),
            OnDisk::NoBuildId => Some("the core file has no build ID to recognize the file".into()),
            OnDisk::Data => Some("memlive cannot check whether this is the right data file".into()),
        }
    }
}

/// A file the program had mapped.
#[derive(Clone, Debug)]
pub struct FileInfo {
    pub name: Arc<str>,
    /// Whether the very file is here: at its path, or at `elsewhere`.
    pub on_disk: OnDisk,
    /// Where the very file was found, if not at its path; or where one of its
    /// name is that is another, where the very one was not found.
    pub elsewhere: Option<PathBuf>,
}

impl FileInfo {
    /// The path the program had it at.
    pub fn path(&self) -> PathBuf {
        PathBuf::from(OsStr::from_bytes(path_of(self.name.as_bytes()).0))
    }

    /// Why the file is not here; nothing if it is.
    pub fn why_not(&self) -> Option<String> {
        let why = self.on_disk.why_not()?;
        Some(match &self.elsewhere {
            Some(other) => format!("{why}, and {} is a different one", other.display()),
            None => why,
        })
    }
}

/// The path without what the kernel adds for a deleted file, and whether it
/// had added it.
pub(super) fn path_of(name: &[u8]) -> (&[u8], bool) {
    match name.strip_suffix(DELETED) {
        Some(path) => (path, true),
        None => (name, false),
    }
}

/// The file's name, after the last `/`.
pub(super) fn file_name(name: &[u8]) -> &[u8] {
    path_of(name).0.rsplit(|&b| b == b'/').next().unwrap_or_default()
}

/// Whether the name is of shared memory that no file system holds under that
/// path.
pub(super) fn is_shared_memory(name: &[u8]) -> bool {
    name.starts_with(b"/memfd:") || name.starts_with(b"/SYSV") || name == b"/dev/zero (deleted)"
}

/// Looks for the files the program had mapped.
pub(super) struct Search<'a> {
    /// The directories the user named for them, looked through first: what is
    /// there can have the debug information that the installed file has not.
    named: &'a [PathBuf],
    /// The core file's own directory, looked through last.
    beside: &'a Path,
    /// Files open so far, and looked for.
    open: usize,
    wanted: usize,
}

impl Search<'_> {
    /// `core` is the core file's path.
    pub(super) fn new<'a>(named: &'a [PathBuf], core: &'a Path) -> Search<'a> {
        let beside = core.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        Search { named, beside, open: 0, wanted: 0 }
    }

    /// Opens the file the program had at `name`, if one here is the very file:
    /// `identity` is what the core file holds of it. With it comes what is to be
    /// said of it.
    pub(super) fn find(&mut self, name: &[u8], identity: &Identity) -> (Option<MappedFile>, OnDisk, Option<PathBuf>) {
        let not = |why: String| (None, OnDisk::NotRead(why), None);
        let path = Path::new(OsStr::from_bytes(path_of(name).0));
        if !path.is_absolute() || is_shared_memory(name) {
            return not("it had no path that leads to it".into());
        }
        self.wanted += 1;
        if self.open >= MAX_OPEN || self.wanted > MAX_WANTED {
            return not(format!("memlive opens {MAX_OPEN} files at most"));
        }
        // One of the name that is another file.
        let mut other = None;
        let mut found = self.named.iter().find_map(|dir| in_directory(dir, path, identity, &mut other));
        let mut on_disk = OnDisk::Same;
        if found.is_none() {
            match open(mapped::open_in(None, path, 0, mapped::MAX_FILE_BYTES), identity) {
                Ok(file) => return self.opened(file, None),
                Err(why) => on_disk = why,
            }
            found = in_directory(self.beside, path, identity, &mut other);
        }
        match found {
            Some((file, place)) => self.opened(file, Some(place)),
            // The path can lead into one of the directories.
            None => (None, on_disk, other.filter(|other| !are_one_file(other, path))),
        }
    }

    /// The directories looked through besides the paths the files had.
    pub(super) fn directories(&self) -> Vec<PathBuf> {
        self.named.iter().cloned().chain([self.beside.to_path_buf()]).collect()
    }

    fn opened(&mut self, file: MappedFile, place: Option<PathBuf>) -> (Option<MappedFile>, OnDisk, Option<PathBuf>) {
        self.open += 1;
        (Some(file), OnDisk::Same, place)
    }
}

/// `file`, if it is the very file that `identity` is of.
fn open(file: io::Result<MappedFile>, identity: &Identity) -> Result<MappedFile, OnDisk> {
    let file = file.map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => OnDisk::Gone,
        _ => OnDisk::NotRead(e.to_string()),
    })?;
    let read = |at: u64, buf: &mut [u8]| file.read_at(at, buf).is_ok_and(|n| n == buf.len());
    let same = Identity::read(&read).is_some_and(|there| there == *identity) && !is_debug_information_alone(&read);
    if same { Ok(file) } else { Err(OnDisk::Another) }
}

/// The very file that the program had at `path`, if it is in directory `dir`,
/// and where: under that path, as in a copy of the program's file system, or
/// right in the directory. `other` is set to one of its name that is another.
fn in_directory(
    dir: &Path,
    path: &Path,
    identity: &Identity,
    other: &mut Option<PathBuf>,
) -> Option<(MappedFile, PathBuf)> {
    let under = path.strip_prefix("/").ok()?;
    let inside = || mapped::open_in(Some(dir), path, 0, mapped::MAX_FILE_BYTES);
    let right_in = names(path.file_name()?).map(|name| dir.join(name));
    let mut places = std::iter::once((inside(), dir.join(under)))
        .chain(right_in.map(|place| (mapped::open_in(None, &place, 0, mapped::MAX_FILE_BYTES), place)));
    places.find_map(|(file, place)| match open(file, identity) {
        Ok(file) => Some((file, place)),
        Err(OnDisk::Another) => {
            other.get_or_insert(place);
            None
        }
        Err(_) => None,
    })
}

/// Whether both paths lead to the same file.
fn are_one_file(a: &Path, b: &Path) -> bool {
    let file = |path: &Path| path.metadata().ok().map(|m| (m.dev(), m.ino()));
    file(a).is_some_and(|a| file(b) == Some(a))
}

/// The names that a file goes by: its own, and for a library the shorter ones
/// that programs ask for it by (`libz.so.1` for `libz.so.1.3.1`), as it has in
/// a directory it was copied to.
fn names(name: &OsStr) -> impl Iterator<Item = &OsStr> {
    const SO: &[u8] = b".so";
    let whole = name.as_bytes();
    let stem = whole.windows(SO.len()).rposition(|w| w == SO).map_or(usize::MAX, |i| i + SO.len());
    let dots = (stem..whole.len()).rev().filter(move |&i| whole[i] == b'.');
    std::iter::once(whole.len()).chain(dots).take(MAX_NAMES).map(move |end| OsStr::from_bytes(&whole[..end]))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A library is looked for by the names it is linked under too, a program
    /// by its own alone, however many dots that has.
    #[test]
    fn a_library_goes_by_shorter_names() {
        let names = |name: &str| names(OsStr::new(name)).map(|n| n.to_str().unwrap().to_string()).collect::<Vec<_>>();
        assert_eq!(names("libz.so.1.3.1"), ["libz.so.1.3.1", "libz.so.1.3", "libz.so.1", "libz.so"]);
        assert_eq!(names("libz.so"), ["libz.so"]);
        assert_eq!(names("server-1.2.3"), ["server-1.2.3"]);
        assert_eq!(names("."), ["."]);
        assert_eq!(names(&format!("l.so{}", ".1".repeat(1000))).len(), MAX_NAMES);
    }
}
