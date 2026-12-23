//! Opening the files memlive writes: recordings, the flight recorder's
//! saves, exports and the output of a program it starts.
//!
//! Under sudo (or doas, pkexec) memlive runs as root but writes for the
//! user who asked, at paths that user names, in directories that user can
//! change, and so can every program of theirs, the one watched included:
//! any of them can read memlive's command line and put a link at the path
//! before the file is opened. Root following it would truncate a file of
//! the system and hand it to the user. So every file is opened here:
//!
//! - never through a symbolic link (`O_NOFOLLOW`), and created new
//!   (`O_EXCL`) unless the caller allows a file that exists;
//! - with the file-system identity of the user memlive works for, on Linux
//!   (`setfsuid`, `setfsgid` and the user's groups, in the calling thread
//!   only): the kernel then checks every directory of the path as it would
//!   for that user, so a directory replaced by a link to one of root's
//!   leads nowhere, and what is created belongs to the user from the start;
//! - then checked on the open descriptor (`fstat`): a regular file with one
//!   name, and, when it existed already and memlive is root, the user's own.
//!   Only then is it emptied, and handed to the user if it is not theirs.
//!
//! A file is locked (`flock`) before it is emptied, for as long as memlive
//! writes it: two memlives writing one file would leave a mix of both, and
//! each would call it whole. The second is refused.
//!
//! A program's output alone may also go to a character device (a terminal,
//! `/dev/null`) or a named pipe that is there ([`open_program_output`]):
//! opened with the user's identity, it is one they may write themselves,
//! and it holds no bytes to empty and has no owner to change. A block
//! device stays refused, its bytes being a disk's, and so does anything
//! else that is not a regular file.
//!
//! Without root none of this changes what the kernel allows; the checks
//! hold all the same, so that every case behaves alike.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};

/// What to do when something exists at the path already.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Existing {
    /// Refuse it: the file must be new. For names memlive makes up, in
    /// directories others may write (the rewind buffer, the flight
    /// recorder's rolling file).
    Refuse,
    /// Empty it and write it anew, if it passes the checks. For a file the
    /// user named: a recording, an export.
    Replace,
    /// Write after its end, if it passes the checks: the output of a
    /// program memlive starts, which [`open_program_output`] opens.
    Append,
}

/// `path` with the number `n` before its extension, from 2 on: `NAME-2.EXT`.
/// The first is `path` itself.
pub fn numbered(path: &Path, n: u32) -> PathBuf {
    let name = path.file_name().unwrap_or_default();
    if n <= 1 {
        return path.to_path_buf();
    }
    // The one ending of memlive's own that has two parts.
    let bytes = name.as_encoded_bytes();
    let stem = match bytes.strip_suffix(b".pb.gz") {
        Some(stem) if !stem.is_empty() => OsStr::from_bytes(stem),
        _ => path.file_stem().unwrap_or_default(),
    };
    let ending = OsStr::from_bytes(&bytes[stem.len()..]);
    let mut numbered = stem.to_os_string();
    numbered.push(format!("-{n}"));
    numbered.push(ending);
    path.with_file_name(numbered)
}

/// The first of `path` and its numbers from `from` on (see [`numbered`]) at
/// which nothing is, not even a link. For a name that memlive made up, in a
/// place where people keep files of their own.
pub fn free_path(path: &Path, from: u32) -> PathBuf {
    (from.max(1)..).map(|n| numbered(path, n)).find(|p| std::fs::symlink_metadata(p).is_err()).expect("some are free")
}

/// Creates a file at `path`, or, if something is there already, at the
/// first of its numbers from `from` on that is free ([`free_path`]), and
/// says where it is. Of two memlives that do so at once, each gets a file
/// of its own.
pub fn create_free(path: &Path, from: u32, owner: Option<(u32, u32)>) -> Result<(File, PathBuf)> {
    let mut n = from.max(1);
    loop {
        let to = numbered(path, n);
        match open(&to, Existing::Refuse, owner) {
            Err(e) if e.is::<ExistsAlready>() => n += 1,
            opened => return opened.map(|file| (file, to)),
        }
    }
}

/// Why [`open`] refuses with [`Existing::Refuse`]: something is there.
#[derive(Debug)]
struct ExistsAlready(PathBuf);

impl std::fmt::Display for ExistsAlready {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{} exists already", self.0.display())
    }
}

impl std::error::Error for ExistsAlready {}

/// Opens `path` to write a file memlive makes, created with mode 0600 if
/// it is new; for `owner` (user and group IDs) when memlive works for that
/// user as root, who then owns the file (see the module's description).
/// Read and write, except for [`Existing::Append`], which writes only.
pub fn open(path: &Path, existing: Existing, owner: Option<(u32, u32)>) -> Result<File> {
    open_as(path, existing, owner, false)
}

/// Checks that [`open`] can open `path` with [`Existing::Replace`], and
/// leaves things as they are: a file that is there keeps its contents, and one
/// created to find out is removed again. For a command that starts a program
/// first: the program should not run if its recording cannot be written.
pub fn check_writable(path: &Path, owner: Option<(u32, u32)>) -> Result<()> {
    let (_file, created) = open_checked(path, Existing::Replace, owner, false)?;
    if created {
        // Locked until this returns: a memlive that opened it meanwhile sees
        // that it is gone, and opens the path again.
        let _ = as_owner(owner, || std::fs::remove_file(path));
    }
    Ok(())
}

/// Whether a memlive has the file at `path` open to write it (see [`lock`]).
/// Not known, and so false, of one that this user may not read, and where
/// the file system has no locks.
pub fn is_written(path: &Path) -> bool {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NOCTTY | libc::O_NONBLOCK);
    opts.open(path).is_ok_and(|file| lock(&file, libc::LOCK_SH).is_err())
}

/// Opens `path` for the output of a program memlive starts (`run --program-output`,
/// `record --program-output`), to write after its end: a regular file as
/// [`open`] opens one with [`Existing::Append`], or a character device or
/// a named pipe that is there, such as `/dev/null` or a terminal
/// (`/dev/pts/N`, to watch the output from another one). Those are opened
/// with the user's identity too, so only one the user may write is, and
/// are written as they are: never emptied nor handed to the user, and not
/// checked for their names or their owner (root owns `/dev/null`). Opening
/// does not wait for a named pipe's reader: one must be there. A block
/// device is refused.
pub fn open_program_output(path: &Path, owner: Option<(u32, u32)>) -> Result<File> {
    open_as(path, Existing::Append, owner, true)
}

/// [`open`], taking character devices and named pipes too if
/// `program_output`.
fn open_as(path: &Path, existing: Existing, owner: Option<(u32, u32)>, program_output: bool) -> Result<File> {
    let (file, created) = open_checked(path, existing, owner, program_output)?;
    let m = file.metadata().with_context(|| format!("cannot check {}", path.display()))?;
    blocking(&file);
    // Opened with the user's identity, a program's terminal or pipe is one
    // they may write themselves, with no bytes to empty and no owner to
    // change.
    if !m.file_type().is_file() {
        return Ok(file);
    }
    if existing == Existing::Replace && !created {
        file.set_len(0).with_context(|| format!("cannot empty {}", path.display()))?;
    }
    if let Some((uid, gid)) = owner
        && m.uid() != uid
    {
        std::os::unix::fs::fchown(&file, Some(uid), Some(gid))
            .with_context(|| format!("cannot give {} to user {uid}", path.display()))?;
    }
    Ok(file)
}

/// Opens `path` and checks what was opened, without changing it; says
/// whether it is new. A file to write from its start is locked first, so
/// that what is checked is still true while memlive writes it.
fn open_checked(
    path: &Path,
    existing: Existing,
    owner: Option<(u32, u32)>,
    program_output: bool,
) -> Result<(File, bool)> {
    let mut tries = 0;
    loop {
        let (file, created) =
            as_owner(owner, || open_unchecked(path, existing)).map_err(|e| refused(e, path, owner, program_output))?;
        if existing != Existing::Append && lock(&file, libc::LOCK_EX).is_err() {
            bail!(
                "{} is locked, probably because another memlive is still writing to it. Stop that memlive, or give \
                 another file",
                path.display()
            );
        }
        // Removed between its opening and its locking, as by a memlive that
        // had made it to check the path: what is written to it would be lost.
        tries += 1;
        if tries < 16 && file.metadata().is_ok_and(|m| m.nlink() == 0) {
            continue;
        }
        check(&file, path, created, owner, program_output)?;
        return Ok((file, created));
    }
}

/// Why `path` could not be opened, for the user.
fn refused(e: io::Error, path: &Path, owner: Option<(u32, u32)>, program_output: bool) -> anyhow::Error {
    if e.kind() == io::ErrorKind::AlreadyExists {
        return ExistsAlready(path.to_path_buf()).into();
    }
    if is_a_link(&e) {
        return anyhow!(
            "{} is a symbolic link, and memlive does not write through links. Give the file that it points to, or \
             remove the link",
            path.display()
        );
    }
    // Opened without waiting, a named pipe that nothing reads fails, as do a
    // socket and a device without its driver.
    if e.raw_os_error() == Some(libc::ENXIO) {
        let fifo = std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_fifo());
        return match (program_output, fifo) {
            (true, true) => anyhow!(
                "{} is a named pipe, but no program is reading from it yet. Start that program first",
                path.display()
            ),
            (true, false) => anyhow!("{} is a socket or a device that is not there", path.display()),
            (false, _) => anyhow!("{} is a named pipe, a socket or a device, not a regular file", path.display()),
        };
    }
    let who = match owner {
        Some((uid, _)) if is_root() && uid != 0 => format!(" as user {uid}, for whom memlive writes it"),
        _ => String::new(),
    };
    anyhow::Error::new(e).context(format!("cannot open {}{who}", path.display()))
}

/// Locks `file` as `how` says (`LOCK_EX`, `LOCK_SH`), for as long as it is
/// open, without waiting. Fails only if another program holds the lock: on a
/// file system without locks, nothing keeps two memlives apart.
fn lock(file: &File, how: libc::c_int) -> io::Result<()> {
    // SAFETY: flock on our own open descriptor.
    if unsafe { libc::flock(file.as_raw_fd(), how | libc::LOCK_NB) } == 0 {
        return Ok(());
    }
    match io::Error::last_os_error() {
        e if e.kind() == io::ErrorKind::WouldBlock => Err(e),
        _ => Ok(()),
    }
}

/// Checks the file opened at `path`: on the descriptor, so that nothing put
/// at the path meanwhile is touched. For a program's output, a character
/// device or a named pipe is taken as it is.
fn check(file: &File, path: &Path, created: bool, owner: Option<(u32, u32)>, program_output: bool) -> Result<()> {
    let m = file.metadata().with_context(|| format!("cannot check {}", path.display()))?;
    let kind = m.file_type();
    if program_output && (kind.is_char_device() || kind.is_fifo()) {
        return Ok(());
    }
    if program_output && kind.is_block_device() {
        bail!(
            "{} is a block device (a disk). Give a regular file, a terminal or another character device, or a named \
             pipe",
            path.display()
        );
    }
    if !kind.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    if m.nlink() == 0 {
        bail!("{} was removed while memlive opened it", path.display());
    }
    // Another name would be another place the bytes show up: a hard link
    // to a file of the system, made where the user can write.
    if m.nlink() != 1 {
        bail!("{} has {} names (hard links), and memlive only writes to files with one", path.display(), m.nlink());
    }
    // A file that was there already must be the user's: root works for
    // itself when no one else asked.
    let uid = owner.map_or(0, |(uid, _)| uid);
    if !created && is_root() && m.uid() != uid {
        bail!(
            "{} belongs to user {}, but memlive writes it for user {uid}. Remove it, or give another file",
            path.display(),
            m.uid()
        );
    }
    Ok(())
}

/// Makes writes to `file` wait as usual. It was opened without waiting,
/// which a named pipe without a reader would have made it do.
fn blocking(file: &File) {
    // SAFETY: fcntl on our own open descriptor.
    unsafe {
        let flags = libc::fcntl(file.as_raw_fd(), libc::F_GETFL);
        if flags >= 0 {
            libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags & !libc::O_NONBLOCK);
        }
    }
}

/// Opens `path` as [`open`] describes, without the checks; says whether it
/// created the file.
fn open_unchecked(path: &Path, existing: Existing) -> io::Result<(File, bool)> {
    let mut opts = std::fs::OpenOptions::new();
    match existing {
        Existing::Append => opts.append(true),
        Existing::Refuse | Existing::Replace => opts.read(true).write(true),
    };
    // Never through a link; never made the process's terminal; and never
    // waiting for a reader, as a named pipe would.
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NOCTTY | libc::O_NONBLOCK).mode(0o600);
    // A new file first: `O_EXCL` fails on anything at the path, a link
    // (even one to nothing) included.
    match opts.clone().create_new(true).open(path) {
        Ok(file) => return Ok((file, true)),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists && existing != Existing::Refuse => {}
        Err(e) => return Err(e),
    }
    // What is there, as it is: emptied only once checked.
    opts.open(path).map(|file| (file, false))
}

/// Whether opening failed because the path is a symbolic link (FreeBSD
/// says EMLINK).
fn is_a_link(e: &io::Error) -> bool {
    e.raw_os_error() == Some(libc::ELOOP) || e.raw_os_error() == Some(libc::EMLINK)
}

fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

/// The user memlive works for when it runs as root through sudo, doas or
/// pkexec: their user and group IDs, the owner [`open`] takes. The files
/// memlive writes are handed to them, and the rewind buffer is kept in
/// their runtime directory.
pub fn invoking_user() -> Option<(u32, u32)> {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return None;
    }
    let var = |k: &str| std::env::var(k).ok();
    if let (Some(uid), Some(gid)) = (var("SUDO_UID"), var("SUDO_GID")) {
        return Some((uid.parse().ok()?, gid.parse().ok()?));
    }
    if let Some(uid) = var("PKEXEC_UID") {
        return user_ids(User::Id(uid.parse().ok()?));
    }
    user_ids(User::Name(&std::ffi::CString::new(var("DOAS_USER")?).ok()?))
}

enum User<'a> {
    Id(u32),
    Name(&'a std::ffi::CStr),
}

/// A user's user and group IDs, from the user database.
fn user_ids(user: User) -> Option<(u32, u32)> {
    from_entry(user, |pw| (pw.pw_uid, pw.pw_gid))
}

/// The home directory of the user `uid`, from the user database.
pub fn home_of(uid: u32) -> Option<String> {
    account(uid)?.home.into_string().ok()
}

/// What the user database says of a user, besides their IDs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub name: OsString,
    pub home: OsString,
    pub shell: OsString,
}

/// The account of the user `uid`; `None` if the user database has no such user.
pub fn account(uid: u32) -> Option<Account> {
    from_entry(User::Id(uid), |pw| {
        let [name, home, shell] = [pw.pw_name, pw.pw_dir, pw.pw_shell].map(|text| {
            // SAFETY: the strings of an entry that was found end with a zero, and
            // stay while it is read.
            OsStr::from_bytes(unsafe { std::ffi::CStr::from_ptr(text) }.to_bytes()).to_os_string()
        });
        Account { name, home, shell }
    })
}

/// All groups of the user `uid`, whose own group is `gid`, from the user database;
/// `gid` alone if it has no such user.
#[cfg(target_os = "linux")]
pub fn groups_of(uid: u32, gid: u32) -> Vec<u32> {
    identity::user_groups(uid, gid)
}

/// What `read` takes from the entry of `user` in the user database; `None`
/// if it has none.
fn from_entry<T>(user: User, read: impl FnOnce(&libc::passwd) -> T) -> Option<T> {
    // SAFETY: passwd is plain data, which the lookup fills.
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 16 << 10];
    let mut found = std::ptr::null_mut();
    // SAFETY: both lookups write only into the buffers they are given.
    let status = unsafe {
        match user {
            User::Id(uid) => libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr(), buf.len(), &mut found),
            User::Name(name) => libc::getpwnam_r(name.as_ptr(), &mut pw, buf.as_mut_ptr(), buf.len(), &mut found),
        }
    };
    (status == 0 && !found.is_null()).then(|| read(&pw))
}

/// Runs `f` with the file-system identity of `owner` (user, group, and the
/// user's supplementary groups) in the calling thread, when memlive runs
/// as root for another user: what `f` opens, creates or removes, the
/// kernel allows as it would for that user, and what it creates belongs to
/// them. Otherwise, and on systems other than Linux, `f` runs as memlive.
/// The thread's identity is restored before this returns.
pub fn as_owner<T>(owner: Option<(u32, u32)>, f: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    #[cfg(target_os = "linux")]
    if let Some((uid, gid)) = owner
        && uid != 0
        && is_root()
    {
        let _switched = identity::Switched::to(uid, gid)?;
        return f();
    }
    let _ = owner;
    f()
}

/// A thread's file-system identity, switched to a user's and back. Linux
/// keeps the file-system user and group, and the supplementary groups, per
/// thread; glibc's `setgroups` changes every thread of the process, so the
/// system call is made directly.
#[cfg(target_os = "linux")]
mod identity {
    use std::io;
    use std::sync::Mutex;

    /// Restores the identity the thread had when dropped.
    pub struct Switched {
        fsuid: libc::uid_t,
        fsgid: libc::gid_t,
        groups: Vec<libc::gid_t>,
    }

    /// The value no user or group has: given to setfsuid and setfsgid, it
    /// changes nothing and they return the current one.
    const ASK: u32 = u32::MAX;

    impl Switched {
        pub fn to(uid: libc::uid_t, gid: libc::gid_t) -> io::Result<Switched> {
            // Looked up first, as root: the user database may be on the
            // network, or in files only root reads.
            let theirs = user_groups(uid, gid);
            // SAFETY: with ASK they only report the current values.
            let (fsuid, fsgid) = unsafe { (libc::setfsuid(ASK) as libc::uid_t, libc::setfsgid(ASK) as libc::gid_t) };
            let switched = Switched { fsuid, fsgid, groups: groups()? };
            set_groups(&theirs)?;
            // SAFETY: plain system calls on this thread's credentials; the
            // results are checked by asking again.
            unsafe {
                libc::setfsgid(gid);
                libc::setfsuid(uid);
                if libc::setfsgid(ASK) as libc::gid_t != gid || libc::setfsuid(ASK) as libc::uid_t != uid {
                    return Err(io::Error::other(format!("could not take the identity of user {uid}")));
                }
            }
            Ok(switched)
        }
    }

    impl Drop for Switched {
        fn drop(&mut self) {
            // SAFETY: back to the values this thread had; the user first,
            // which gives back the capabilities that act on files.
            unsafe {
                libc::setfsuid(self.fsuid);
                libc::setfsgid(self.fsgid);
            }
            let _ = set_groups(&self.groups);
        }
    }

    /// This thread's supplementary groups.
    fn groups() -> io::Result<Vec<libc::gid_t>> {
        // SAFETY: with a size of 0 it only counts them.
        let n = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut list = vec![0; n as usize];
        // SAFETY: a buffer of the size given.
        let n = unsafe { libc::getgroups(n, list.as_mut_ptr()) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        list.truncate(n as usize);
        Ok(list)
    }

    /// Sets this thread's supplementary groups alone.
    fn set_groups(list: &[libc::gid_t]) -> io::Result<()> {
        // SAFETY: the system call reads `list.len()` group IDs from it.
        let status = unsafe { libc::syscall(libc::SYS_setgroups, list.len(), list.as_ptr()) };
        if status == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
    }

    /// The groups of user `uid`, whose own group is `gid`: from the user
    /// database, looked up once per user; `gid` alone if it has no entry.
    pub(super) fn user_groups(uid: libc::uid_t, gid: libc::gid_t) -> Vec<libc::gid_t> {
        static KNOWN: Mutex<Vec<(libc::uid_t, Vec<libc::gid_t>)>> = Mutex::new(Vec::new());
        let mut known = KNOWN.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, list)) = known.iter().find(|(u, _)| *u == uid) {
            return list.clone();
        }
        let list = lookup_groups(uid, gid).unwrap_or_else(|| vec![gid]);
        known.push((uid, list.clone()));
        list
    }

    fn lookup_groups(uid: libc::uid_t, gid: libc::gid_t) -> Option<Vec<libc::gid_t>> {
        // SAFETY: passwd is plain data, which the lookup fills.
        let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
        let mut buf = vec![0 as libc::c_char; 16 << 10];
        let mut found = std::ptr::null_mut();
        // SAFETY: the lookup writes only into the buffers it is given.
        let status = unsafe { libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr(), buf.len(), &mut found) };
        if status != 0 || found.is_null() {
            return None;
        }
        let mut list: Vec<libc::gid_t> = vec![0; 64];
        for _ in 0..4 {
            let mut n = list.len() as libc::c_int;
            // SAFETY: a name the lookup above filled, and a buffer of `n`
            // groups; on -1, `n` says how many there are.
            let got = unsafe { libc::getgrouplist(pw.pw_name, gid, list.as_mut_ptr(), &mut n) };
            if got >= 0 {
                list.truncate(n as usize);
                return Some(list);
            }
            list.resize(n.max(list.len() as libc::c_int * 2) as usize, 0);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::path::PathBuf;

    #[test]
    fn the_user_database_knows_home_directories() {
        assert!(home_of(0).is_some_and(|home| home.starts_with('/')), "root's");
        assert_eq!(home_of(4_123_456_789), None, "nobody has this ID");
        assert_eq!(account(0).unwrap().name, "root");
    }

    /// A directory of the test's own, removed when dropped.
    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Dir {
            let dir = std::env::temp_dir().join(format!("memlive-output-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir(&dir).unwrap();
            Dir(dir)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const ALL: [Existing; 3] = [Existing::Refuse, Existing::Replace, Existing::Append];

    #[test]
    fn a_new_file_is_private_and_refused_once_it_exists() {
        let dir = Dir::new("new");
        let path = dir.0.join("out");
        let mut f = open(&path, Existing::Refuse, None).unwrap();
        f.write_all(b"first").unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        let e = open(&path, Existing::Refuse, None).unwrap_err();
        assert!(format!("{e:#}").contains("exists already"), "{e:#}");
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
    }

    #[test]
    fn a_file_that_exists_is_replaced_or_appended_to() {
        let dir = Dir::new("existing");
        let path = dir.0.join("out");
        std::fs::write(&path, b"old contents").unwrap();
        open(&path, Existing::Replace, None).unwrap().write_all(b"new").unwrap();
        let mut back = String::new();
        open(&path, Existing::Replace, None).unwrap().read_to_string(&mut back).unwrap();
        assert_eq!(back, "", "emptied when opened again");
        std::fs::write(&path, b"one ").unwrap();
        open(&path, Existing::Append, None).unwrap().write_all(b"two").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"one two");
    }

    #[test]
    fn a_number_goes_before_the_extension() {
        for (path, n, expected) in [
            ("/x/leak.mlvr", 1, "/x/leak.mlvr"),
            ("/x/leak.mlvr", 3, "/x/leak-3.mlvr"),
            ("/x/a.b/c.d.csv", 2, "/x/a.b/c.d-2.csv"),
            ("heap.pb.gz", 2, "heap-2.pb.gz"),
            (".pb.gz", 2, ".pb-2.gz"),
            ("leak", 2, "leak-2"),
            (".leak", 12, ".leak-12"),
        ] {
            assert_eq!(numbered(Path::new(path), n), PathBuf::from(expected), "{path}");
        }
        let odd = Path::new(OsStr::from_bytes(b"/x/\xff.mlvr"));
        assert_eq!(
            numbered(odd, 2).as_os_str().as_bytes(),
            b"/x/\xff-2.mlvr",
            "a name that is no UTF-8 stays as it is"
        );
    }

    /// A file for which memlive made up the name goes beside what is there:
    /// a file, a directory or a link, even one that leads nowhere.
    #[test]
    fn a_file_without_a_name_of_its_own_goes_beside_what_is_there() {
        let dir = Dir::new("free");
        let path = dir.0.join("s.csv");
        let (_, first) = create_free(&path, 1, None).unwrap();
        assert_eq!(first, path);
        std::fs::write(&path, b"precious").unwrap();
        std::fs::create_dir(dir.0.join("s-2.csv")).unwrap();
        std::os::unix::fs::symlink(dir.0.join("nothing"), dir.0.join("s-3.csv")).unwrap();
        assert_eq!(free_path(&path, 1), dir.0.join("s-4.csv"));
        let (mut file, beside) = create_free(&path, 1, None).unwrap();
        assert_eq!(beside, dir.0.join("s-4.csv"));
        file.write_all(b"new").unwrap();
        assert_eq!(create_free(&path, 7, None).unwrap().1, dir.0.join("s-7.csv"), "from the number asked for");
        assert_eq!(
            (std::fs::read(&path).unwrap(), std::fs::read(beside).unwrap()),
            (b"precious".into(), b"new".into())
        );
        assert!(!dir.0.join("nothing").exists());
        assert!(create_free(&dir.0.join("none/s.csv"), 1, None).is_err(), "in no directory");
    }

    /// Two memlives never write one file: while one has it open, the second
    /// is refused, and what the first wrote stays. A program's output is
    /// appended to by as many as like.
    #[test]
    fn a_file_being_written_is_refused_to_another() {
        let dir = Dir::new("locked");
        let path = dir.0.join("out");
        let mut first = open(&path, Existing::Replace, None).unwrap();
        first.write_all(b"the first").unwrap();
        assert!(is_written(&path));
        for second in [open(&path, Existing::Replace, None).map(drop), check_writable(&path, None)] {
            let e = second.expect_err("another writes it");
            assert!(format!("{e:#}").contains("another memlive is still writing to it"), "{e:#}");
        }
        assert_eq!(std::fs::read(&path).unwrap(), b"the first");
        drop(first);
        assert!(!is_written(&path));
        check_writable(&path, None).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"the first", "checking changes nothing");
        open(&path, Existing::Replace, None).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"");
        let output = dir.0.join("output");
        let _first = open(&output, Existing::Append, None).unwrap();
        open(&output, Existing::Append, None).unwrap();
    }

    #[test]
    fn checking_a_path_leaves_nothing_behind() {
        let dir = Dir::new("check");
        let path = dir.0.join("new");
        check_writable(&path, None).unwrap();
        assert!(!path.exists());
        assert!(check_writable(&dir.0.join("none/new"), None).is_err(), "in no directory");
        assert!(check_writable(&dir.0, None).is_err(), "a directory");
    }

    /// A link at the path, to a file or to nothing, is refused whatever is
    /// allowed to exist; what it points to is untouched, or not created.
    #[test]
    fn links_are_never_followed() {
        let dir = Dir::new("links");
        let target = dir.0.join("precious");
        std::fs::write(&target, b"precious").unwrap();
        let missing = dir.0.join("missing");
        for existing in ALL {
            for to in [&target, &missing] {
                let link = dir.0.join("link");
                let _ = std::fs::remove_file(&link);
                std::os::unix::fs::symlink(to, &link).unwrap();
                let e = open(&link, existing, None).expect_err("a link");
                let why = format!("{e:#}");
                assert!(why.contains("symbolic link") || why.contains("exists already"), "{existing:?}: {why}");
            }
        }
        assert_eq!(std::fs::read(&target).unwrap(), b"precious");
        assert!(!missing.exists(), "nothing made where a dangling link pointed");
    }

    #[test]
    fn a_file_with_another_name_is_refused() {
        let dir = Dir::new("hardlink");
        let target = dir.0.join("precious");
        std::fs::write(&target, b"precious").unwrap();
        let other = dir.0.join("other");
        std::fs::hard_link(&target, &other).unwrap();
        for existing in [Existing::Replace, Existing::Append] {
            let e = open(&other, existing, None).expect_err("two names");
            assert!(format!("{e:#}").contains("hard links"), "{e:#}");
        }
        assert_eq!(std::fs::read(&target).unwrap(), b"precious");
    }

    /// A program's output may be a character device or a named pipe with a
    /// reader, taken as it is; a pipe without one is refused at once. The
    /// files memlive writes itself may be neither.
    #[test]
    fn a_programs_output_may_be_a_device_or_a_pipe() {
        let null = Path::new("/dev/null");
        let before = std::fs::metadata(null).unwrap();
        let mut f = open_program_output(null, None).unwrap();
        // SAFETY: fcntl on an open descriptor.
        assert_eq!(unsafe { libc::fcntl(f.as_raw_fd(), libc::F_GETFL) } & libc::O_NONBLOCK, 0, "writes wait");
        f.write_all(b"printed").unwrap();
        let after = std::fs::metadata(null).unwrap();
        assert_eq!((after.uid(), after.gid(), after.mode()), (before.uid(), before.gid(), before.mode()));
        for existing in ALL {
            assert!(open(null, existing, None).is_err(), "{existing:?}: /dev/null for a file memlive writes");
        }
        let dir = Dir::new("streams");
        let fifo = dir.0.join("fifo");
        let c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: a valid path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let started = std::time::Instant::now();
        let e = open_program_output(&fifo, None).expect_err("a pipe nothing reads");
        assert!(format!("{e:#}").contains("no program is reading"), "{e:#}");
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        let mut reader = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(&fifo).unwrap();
        open_program_output(&fifo, None).unwrap().write_all(b"printed").unwrap();
        let mut got = Vec::new();
        reader.read_to_end(&mut got).unwrap();
        assert_eq!(got, b"printed");
        assert!(open_program_output(&dir.0, None).is_err(), "a directory");
    }

    /// A named pipe would make opening wait for a reader: refused at once,
    /// as is a directory.
    #[test]
    fn pipes_and_directories_are_refused_without_waiting() {
        let dir = Dir::new("pipes");
        let fifo = dir.0.join("fifo");
        let c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: a valid path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let started = std::time::Instant::now();
        for existing in [Existing::Replace, Existing::Append] {
            let e = open(&fifo, existing, None).expect_err("a pipe");
            let why = format!("{e:#}");
            assert!(why.contains("not a regular file"), "{existing:?}: {why}");
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        let sub = dir.0.join("sub");
        std::fs::create_dir(&sub).unwrap();
        for existing in ALL {
            assert!(open(&sub, existing, None).is_err(), "{existing:?}: a directory");
        }
    }
}
