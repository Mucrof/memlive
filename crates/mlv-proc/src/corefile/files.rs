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
//! which say where each of its parts goes.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Arc;

use super::elf::Identity;
use crate::mapped::{self, MappedFile};

/// Files opened at most: each takes one of memlive's descriptors, of which a
/// process has 1024 by default.
const MAX_OPEN: usize = 512;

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
            OnDisk::Another => Some("another file is at its path now".into()),
            OnDisk::NotRead(why) => Some(format!("the file at its path was not read: {why}")),
            OnDisk::NoBuildId => Some("the core file holds no build ID to know the file by".into()),
            OnDisk::Data => Some("a file of data has nothing to know it by".into()),
        }
    }
}

/// A file the program had mapped.
#[derive(Clone, Debug)]
pub struct FileInfo {
    pub name: Arc<str>,
    pub on_disk: OnDisk,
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

/// Opens the file the program had at `name`, if the one there now is the very
/// file: `identity` is what the core file holds of it. `open` counts those
/// opened.
pub(super) fn open_same(name: &[u8], identity: &Identity, open: &mut usize) -> Result<MappedFile, OnDisk> {
    let (path, _) = path_of(name);
    if !path.starts_with(b"/") || is_shared_memory(name) {
        return Err(OnDisk::NotRead("it had no path that leads to it".into()));
    }
    if *open >= MAX_OPEN {
        return Err(OnDisk::NotRead(format!("{MAX_OPEN} files are open already")));
    }
    let file = mapped::open_in(None, Path::new(OsStr::from_bytes(path)), 0, mapped::MAX_FILE_BYTES)
        .map_err(|e| OnDisk::NotRead(e.to_string()))?;
    let there = Identity::read(&|at, buf| file.read_at(at, buf).is_ok_and(|n| n == buf.len()));
    match there.is_some_and(|there| there == *identity) {
        true => {
            *open += 1;
            Ok(file)
        }
        false => Err(OnDisk::Another),
    }
}
