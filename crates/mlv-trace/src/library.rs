//! The file that programs load the agent's library from.
//!
//! LD_PRELOAD names the library by a path. The dynamic loader opens it in the
//! program that memlive starts, and in every program that this one starts in
//! turn. If there is no such file, the loader says so on the error output of the
//! program. A shell goes on naming the library for as long as it runs, so the
//! file must outlast memlive. Debuggers open it by the same path.
//!
//! So memlive keeps a copy: in the user's cache directory (`~/.cache/memlive`),
//! and in `/run/memlive` for root, whose programs can belong to any user. The
//! name of the file ends with a hash of its contents, so two versions of memlive
//! do not take each other's.
//!
//! There may be no place for such a file: no home directory, or one on a file
//! system that no code can be loaded from. Programs then open the library through
//! a descriptor that they inherit, for as long as they leave it open.

use std::fs::{self, DirBuilder, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use mlv_proc::mapped;

/// The start of the file's name, by which memlive tells the agent's code from the
/// program's own.
const NAME: &str = "libmlv_agent.so";

/// How long a copy that nobody has used is kept: another version's.
const UNUSED: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// The path of a file with `library` that programs can load, written if there is
/// none yet. None without a place for it (see the module's documentation).
pub(crate) fn path(library: &[u8]) -> Option<PathBuf> {
    places().iter().find_map(|dir| kept_in(dir, library).ok())
}

/// The directories where the file can be, the best first.
fn places() -> Vec<PathBuf> {
    if root() {
        return vec!["/run/memlive".into()];
    }
    let directory = |name| std::env::var_os(name).map(PathBuf::from).filter(|p| p.is_absolute());
    let cache = directory("XDG_CACHE_HOME").or_else(|| Some(directory("HOME")?.join(".cache")));
    [cache, directory("XDG_RUNTIME_DIR")].into_iter().flatten().map(|d| d.join("memlive")).collect()
}

fn root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

/// The path of the file in `dir`, with `library` in it.
fn kept_in(dir: &Path, library: &[u8]) -> io::Result<PathBuf> {
    let path = dir.join(format!("{NAME}.{:016x}", hash(library)));
    // The loader takes LD_PRELOAD apart at colons and spaces, and replaces words
    // that start with a dollar sign.
    if path.as_os_str().as_bytes().iter().any(|c| b": $".contains(c)) {
        return Err(io::Error::other("the loader would not understand the path"));
    }
    prepare(dir)?;
    match holds(&path, library) {
        Ok(true) => {}
        _ => write(&path, library)?,
    }
    let _ = forget_unused(dir, &path);
    Ok(path)
}

/// Makes the directory if there is none. It must be the user's own, where nobody
/// else can write: the programs that memlive starts run the code of the file.
fn prepare(dir: &Path) -> io::Result<()> {
    // Root's programs can belong to any user.
    let mode = if root() { 0o755 } else { 0o700 };
    DirBuilder::new().recursive(true).mode(mode).create(dir)?;
    let found = fs::symlink_metadata(dir)?;
    if !found.is_dir() || !ours(&found) {
        return Err(io::Error::other("not a directory of the user's own"));
    }
    if found.mode() & mode != mode {
        fs::set_permissions(dir, Permissions::from_mode(mode))?;
    }
    if noexec(dir)? {
        return Err(io::Error::other("no code can be loaded from there"));
    }
    Ok(())
}

/// Whether the file is the user's own, and nobody else can write to it.
fn ours(found: &fs::Metadata) -> bool {
    // SAFETY: geteuid has no preconditions.
    found.uid() == unsafe { libc::geteuid() } && found.mode() & 0o022 == 0
}

/// Whether the file system of `dir` is mounted so that no code can be loaded
/// from it.
fn noexec(dir: &Path) -> io::Result<bool> {
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes())?;
    // SAFETY: statvfs is plain data, which the call fills.
    let mut system: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: a valid path and out-pointer.
    if unsafe { libc::statvfs(path.as_ptr(), &mut system) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(system.f_flag & libc::ST_NOEXEC != 0)
}

/// Whether the file at `path` is the user's own and holds `library`.
fn holds(path: &Path, library: &[u8]) -> io::Result<bool> {
    // A pipe by that name would hold up the open without O_NONBLOCK.
    let mut file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)?;
    let found = file.metadata()?;
    if !found.is_file() || !ours(&found) || found.mode() & 0o444 != 0o444 || found.len() != library.len() as u64 {
        return Ok(false);
    }
    let mut read = Vec::with_capacity(library.len());
    file.read_to_end(&mut read)?;
    if read != library {
        return Ok(false);
    }
    // Used today, for `forget_unused` of any version.
    if found.modified()?.elapsed().is_ok_and(|age| age > UNUSED / 30) {
        let _ = file.set_modified(SystemTime::now());
    }
    Ok(true)
}

/// Writes the file whole under another name, then gives it its own: a program
/// that starts meanwhile finds all of it, or what was there before.
fn write(path: &Path, library: &[u8]) -> io::Result<()> {
    let new = path.with_file_name(format!(".{NAME}.{}", std::process::id()));
    let _ = fs::remove_file(&new);
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o444).open(&new)?;
    let written = file
        .write_all(library)
        .and_then(|()| file.set_permissions(Permissions::from_mode(0o444)))
        .and_then(|()| fs::rename(&new, path));
    if written.is_err() {
        let _ = fs::remove_file(&new);
    }
    written
}

/// Removes the copies of other versions that nobody has used for a while, and
/// what a memlive left that was killed while it wrote one.
fn forget_unused(dir: &Path, used: &Path) -> io::Result<()> {
    for entry in fs::read_dir(dir)?.flatten() {
        let name = entry.file_name();
        let agent = name.as_bytes().strip_prefix(b".").unwrap_or(name.as_bytes()).starts_with(NAME.as_bytes());
        let old = |m: fs::Metadata| m.modified().is_ok_and(|t| t.elapsed().is_ok_and(|age| age > UNUSED));
        if agent && entry.path() != used && entry.metadata().is_ok_and(old) {
            let _ = fs::remove_file(entry.path());
        }
    }
    Ok(())
}

/// FNV-1a, 64 bits. It only tells versions apart: whether the file is right is
/// decided by its contents.
fn hash(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, &b| (h ^ b as u64).wrapping_mul(0x0100_0000_01b3))
}

/// Whether process `pid` finds the same file at `path` as memlive does: a program in
/// a container has files of its own, and can have put a pipe or a device there.
pub(crate) fn seen_by(pid: u32, path: &Path) -> bool {
    let root = mlv_proc::target::memory_dir(pid).join("root");
    let file = |root| mapped::open_in(root, path, 0, mapped::MAX_FILE_BYTES).map(|f| f.id());
    matches!((file(None), file(Some(&root))), (Ok(a), Ok(b)) if a == b)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A directory of the test's own, removed at its end.
    struct Dir(PathBuf);

    impl Dir {
        fn new(what: &str) -> Dir {
            let dir = std::env::temp_dir().join(format!("memlive-library-{what}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            Dir(dir)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// The file is written once and then found again. One that does not hold the
    /// library, or that others can write to, is replaced.
    #[test]
    fn the_file_always_holds_the_library() {
        let dir = Dir::new("holds");
        let path = kept_in(&dir.0, b"the agent").unwrap();
        assert!(path.file_name().unwrap().to_str().unwrap().starts_with("libmlv_agent.so."));
        assert_eq!(fs::read(&path).unwrap(), b"the agent");
        let inode = || fs::metadata(&path).unwrap().ino();
        let first = inode();
        assert_eq!(kept_in(&dir.0, b"the agent").unwrap(), path);
        assert_eq!(inode(), first, "written again for nothing");

        fs::set_permissions(&path, Permissions::from_mode(0o666)).unwrap();
        fs::write(&path, b"something").unwrap();
        for mode in [0o444, 0o666] {
            fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
            kept_in(&dir.0, b"the agent").unwrap();
            assert_eq!(fs::read(&path).unwrap(), b"the agent");
            assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o444);
        }
        assert_ne!(kept_in(&dir.0, b"another one").unwrap(), path);
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 2, "nothing else is left there");
    }

    /// Copies that nobody has used for a month go, and nothing else does.
    #[test]
    fn copies_of_other_versions_go_in_time() {
        let dir = Dir::new("unused");
        let old = kept_in(&dir.0, b"an old version").unwrap();
        let other = kept_in(&dir.0, b"another version").unwrap();
        let theirs = dir.0.join("notes");
        fs::write(&theirs, b"").unwrap();
        for path in [&old, &theirs] {
            fs::File::open(path).unwrap().set_modified(SystemTime::now() - 2 * UNUSED).unwrap();
        }
        let now = kept_in(&dir.0, b"this version").unwrap();
        assert_eq!([&old, &other, &theirs, &now].map(|p| p.exists()), [false, true, true, true]);
    }

    /// A directory that others can write to is not used, nor a path that the
    /// loader would take apart.
    #[test]
    fn a_place_that_does_not_do() {
        let dir = Dir::new("place");
        assert!(kept_in(&dir.0.join("a b"), b"x").is_err());
        assert!(kept_in(&dir.0.join("a:b"), b"x").is_err());
        let open = dir.0.join("open");
        fs::create_dir_all(&open).unwrap();
        fs::set_permissions(&open, Permissions::from_mode(0o777)).unwrap();
        assert!(kept_in(&open, b"x").is_err());
        assert!(kept_in(Path::new("/proc/memlive"), b"x").is_err());
    }
}
