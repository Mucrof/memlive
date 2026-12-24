//! The files a process maps, opened as the very files it maps.
//!
//! A mapped file's path, as `/proc/PID/maps` prints it, names what was
//! there when the program mapped it, in the program's mount namespace: the
//! file may have been replaced since (a library upgraded under a running
//! daemon, a program built again while it runs), and the program can put
//! anything at that path, such as a link to `/dev/zero`, to a FIFO, or to a
//! file of memlive's machine outside its container. Every reader of the
//! program's files opens them here:
//!
//! - through `/proc/PID/map_files` when it may (root), which is the mapped
//!   file itself;
//! - otherwise by path inside the program's root, links resolved there too
//!   (`openat2` with `RESOLVE_IN_ROOT`);
//! - for a program in memlive's mount namespace (a chrooted one, whose maps
//!   give paths from memlive's root) or one that has ended, by path in
//!   memlive's own namespace;
//! - and the program's own file by the link to its executable, which leads to
//!   the file that runs, whatever has its path now.
//!
//! Only a regular file of a bounded size whose device and inode are the
//! mapping's is taken, and it is read through the descriptor opened here,
//! never through its path again.
//!
//! The maps are read as bytes: a path need not be UTF-8, and is kept as
//! bytes to open, with a lossy text for names.

use std::borrow::Cow;
use std::ffi::{CString, OsStr};
use std::fs::File;
use std::io::{self, Read, Seek};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// One line of `/proc/PID/maps`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mapping {
    pub start: u64,
    pub end: u64,
    /// Read, write, execute and private (`p`) or shared (`s`), as maps
    /// prints them (`r-xp`).
    pub perms: [u8; 4],
    pub offset: u64,
    /// The file's device as maps prints it: major and minor.
    pub dev: (u32, u32),
    pub inode: u64,
    /// What follows the inode, as bytes: a file's path (without the
    /// kernel's ` (deleted)`, and with its `\012` back to a newline), a
    /// name such as `[heap]`, or nothing for anonymous memory.
    pub path: Vec<u8>,
    /// The kernel said the file was deleted (or replaced) since.
    pub deleted: bool,
}

impl Mapping {
    /// The path, to open.
    pub fn path(&self) -> &Path {
        Path::new(OsStr::from_bytes(&self.path))
    }

    /// The path as text, to show and to compare with names: bytes that are
    /// not UTF-8 become U+FFFD.
    pub fn name(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.path)
    }

    /// The file's name, after the last `/`.
    pub fn file_name(&self) -> &[u8] {
        self.path.rsplit(|&b| b == b'/').next().unwrap_or(&[])
    }

    /// Whether it maps a file with a path: not anonymous memory, not a
    /// name such as `[vdso]`, not a memory file (`/memfd:`).
    pub fn is_file(&self) -> bool {
        self.inode != 0 && self.path.first() == Some(&b'/') && !self.path.starts_with(b"/memfd:")
    }

    pub fn executable(&self) -> bool {
        self.perms[2] == b'x'
    }

    pub fn contains(&self, addr: u64) -> bool {
        (self.start..self.end).contains(&addr)
    }

    /// The same file as `other` maps, by device and inode.
    pub fn same_file(&self, other: &Mapping) -> bool {
        self.inode != 0 && (self.dev, self.inode) == (other.dev, other.inode)
    }
}

/// Splits off the next field, which the kernel pads with spaces.
fn field<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let start = rest.iter().position(|&b| b != b' ')?;
    let len = rest[start..].iter().position(|&b| b == b' ').unwrap_or(rest.len() - start);
    let f = &rest[start..start + len];
    *rest = &rest[start + len..];
    Some(f)
}

fn hex(f: &[u8]) -> Option<u64> {
    u64::from_str_radix(std::str::from_utf8(f).ok()?, 16).ok()
}

/// One line of maps; `None` if it is not one.
fn parse_line(line: &[u8]) -> Option<Mapping> {
    let mut rest = line;
    let (range, perms, offset, dev, inode) =
        (field(&mut rest)?, field(&mut rest)?, field(&mut rest)?, field(&mut rest)?, field(&mut rest)?);
    let dash = range.iter().position(|&b| b == b'-')?;
    let (start, end) = (hex(&range[..dash])?, hex(&range[dash + 1..])?);
    let colon = dev.iter().position(|&b| b == b':')?;
    let dev = (hex(&dev[..colon])? as u32, hex(&dev[colon + 1..])? as u32);
    let inode = std::str::from_utf8(inode).ok()?.parse().ok()?;
    let perms: [u8; 4] = perms.try_into().ok()?;
    // The path is the rest of the line, after the padding: it may hold
    // spaces of its own.
    let at = rest.iter().position(|&b| b != b' ').unwrap_or(rest.len());
    let mut path = &rest[at..];
    let deleted = path.ends_with(b" (deleted)");
    if deleted {
        path = &path[..path.len() - b" (deleted)".len()];
    }
    // The kernel writes a newline in a path as `\012`.
    let path = if path.windows(4).any(|w| w == b"\\012") { unescape(path) } else { path.to_vec() };
    (start < end).then_some(Mapping { start, end, perms, offset: hex(offset)?, dev, inode, path, deleted })
}

fn unescape(path: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(path.len());
    let mut i = 0;
    while i < path.len() {
        if path[i..].starts_with(b"\\012") {
            out.push(b'\n');
            i += 4;
        } else {
            out.push(path[i]);
            i += 1;
        }
    }
    out
}

/// The mappings in the bytes of a `/proc/PID/maps`; lines that are none
/// are left out.
pub fn parse(maps: &[u8]) -> Vec<Mapping> {
    maps.split(|&b| b == b'\n').filter_map(parse_line).collect()
}

/// The mappings of process `pid`, through a thread that shows them (see
/// [`crate::target::memory_thread`]): all of them, or none once the process
/// has exited (see [`crate::target::read_whole`]).
pub fn read(pid: u32) -> io::Result<Vec<Mapping>> {
    Ok(parse(&crate::target::read_whole(crate::target::memory_file(pid, "maps"))?))
}

/// Whether process `pid` runs a 32-bit program, as far as memlive may know.
pub fn runs_32_bits(pid: u32) -> bool {
    open_exe(pid, MAX_FILE_BYTES).is_ok_and(|file| crate::elffile::of_32_bits(&file))
}

/// Whether a file of this name is a C library: glibc's (`libc.so.6`, or
/// `libc-2.31.so` and the like before 2.34) or musl's (see [`is_musl`]).
pub fn is_libc(file_name: &[u8]) -> bool {
    file_name.starts_with(b"libc.so")
        || (file_name.starts_with(b"libc-") && file_name.ends_with(b".so"))
        || is_musl(file_name)
}

/// Whether a file of this name is musl's C library, which is its dynamic loader too:
/// `ld-musl-x86_64.so.1` and `libc.musl-*` names on Alpine, and `libc.so`, as musl itself
/// calls it, on Debian and Ubuntu. glibc's file of that name is a text for the linker, and no
/// program maps it.
pub fn is_musl(file_name: &[u8]) -> bool {
    file_name.starts_with(b"ld-musl-") || file_name.starts_with(b"libc.musl-") || file_name == b"libc.so"
}

/// The largest file opened: larger ones are refused rather than read
/// whole, on a machine with 4 GiB of memory. Libraries and programs stay far
/// below (a browser's, 300 MiB), debugging builds of the largest programs not
/// always.
pub const MAX_FILE_BYTES: u64 = 1 << 30;

/// A file as it was at one time. Another file is not equal to it, nor is the same one
/// after somebody has changed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Version {
    id: (u64, u64),
    size: i64,
    modified: (i64, i64),
    changed: (i64, i64),
}

/// A file a process maps, opened as the very file mapped.
#[derive(Debug)]
pub struct MappedFile {
    file: File,
    size: u64,
    /// When its contents were changed last, in seconds and nanoseconds.
    modified: (i64, i64),
    dev: u64,
    inode: u64,
}

impl MappedFile {
    /// `file`, one that memlive made itself.
    pub fn of(file: File) -> io::Result<MappedFile> {
        let st = fstat(&file)?;
        Ok(MappedFile::with(file, &st))
    }

    fn with(file: File, st: &libc::stat) -> MappedFile {
        let modified = (st.st_mtime, st.st_mtime_nsec);
        MappedFile { file, size: st.st_size as u64, modified, dev: st.st_dev, inode: st.st_ino }
    }

    pub fn file(&self) -> &File {
        &self.file
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    /// Whether somebody wrote to the file since it was opened, or cut it
    /// short: it may be another build by now.
    pub fn has_changed(&self) -> bool {
        fstat(&self.file)
            .is_ok_and(|st| (st.st_size as u64, (st.st_mtime, st.st_mtime_nsec)) != (self.size, self.modified))
    }

    /// The file as it is now.
    pub fn version(&self) -> io::Result<Version> {
        let st = fstat(&self.file)?;
        let (modified, changed) = ((st.st_mtime, st.st_mtime_nsec), (st.st_ctime, st.st_ctime_nsec));
        Ok(Version { id: self.id(), size: st.st_size, modified, changed })
    }

    /// Whether nobody has written to the file since `when`, as far as its file system
    /// tells. It can have been deleted, and `renamed` if the caller knows that.
    pub fn is_unchanged_since(&self, when: SystemTime, renamed: bool) -> bool {
        let Ok(st) = fstat(&self.file) else { return false };
        let is_before = |s: i64, ns: i64| {
            let since_1970 = Duration::new(s.max(0) as u64, ns as u32);
            SystemTime::UNIX_EPOCH.checked_add(since_1970).is_some_and(|t| t <= when)
        };
        // Who writes to a file can set its time back, as `cp -a` does, but not the time
        // of the last change to what the file system knows of it. A new name or the
        // loss of the last one is such a change too.
        let other_change = renamed || st.st_nlink == 0;
        is_before(st.st_mtime, st.st_mtime_nsec) && (other_change || is_before(st.st_ctime, st.st_ctime_nsec))
    }

    /// The file's device and inode, as `fstat` gives them.
    pub fn id(&self) -> (u64, u64) {
        (self.dev, self.inode)
    }

    /// A path that reaches this very file while `self` lives, for readers
    /// that take a path: its descriptor in `/proc/self/fd`.
    pub fn path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.file.as_raw_fd()))
    }

    /// The same open file, with a descriptor of its own.
    pub fn try_clone(&self) -> io::Result<MappedFile> {
        Ok(MappedFile { file: self.file.try_clone()?, ..*self })
    }

    /// Reads into `buf` from `offset` on, and returns how many bytes there
    /// were: fewer than asked at the file's end.
    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        read_at(&self.file, offset, buf)
    }

    /// The whole file, at most its size when it was opened.
    pub fn read(&self) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(self.size as usize);
        let mut f = &self.file;
        f.rewind()?;
        f.take(self.size).read_to_end(&mut out)?;
        Ok(out)
    }
}

/// Reads into `buf` from `offset` of `file` on, and returns how many bytes
/// there were: fewer than asked at the file's end. The descriptor's own
/// position is neither used nor moved.
pub(crate) fn read_at(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        let Some(from) = offset.checked_add(n as u64).filter(|&f| i64::try_from(f).is_ok()) else { break };
        match file.read_at(&mut buf[n..], from) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

/// A file refused, and why; the callers name it.
fn refused(why: impl Into<String>) -> io::Error {
    io::Error::other(why.into())
}

/// Why a device, a FIFO or a directory is refused.
pub const NOT_REGULAR: &str = "not a regular file";

/// Why a file is refused that is not the mapped one: the path names another by now, as
/// after an update or a build, or it is another one here than it is for the program.
pub const ANOTHER_FILE: &str = "the file at this path is not the one that the program mapped";

/// Whether `e` refused a file for not being a regular file: a device or a
/// FIFO, which readers skip without a word.
pub fn not_regular(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::InvalidInput && e.to_string() == NOT_REGULAR
}

/// `open` with `O_PATH`: nothing is opened for reading, which on a FIFO
/// would wait for a writer, and on a device could change it.
fn open_path(at: Option<&OwnedFd>, path: &[u8], resolve: u64) -> io::Result<OwnedFd> {
    let c = CString::new(path).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let flags = (libc::O_PATH | libc::O_CLOEXEC) as u64;
    // SAFETY: valid C string and open_how; the result is checked.
    let fd = unsafe {
        match at {
            Some(dir) => {
                let mut how: libc::open_how = std::mem::zeroed();
                (how.flags, how.resolve) = (flags, resolve);
                libc::syscall(
                    libc::SYS_openat2,
                    dir.as_raw_fd(),
                    c.as_ptr(),
                    &how as *const libc::open_how,
                    size_of::<libc::open_how>(),
                ) as i32
            }
            None => libc::open(c.as_ptr(), flags as i32),
        }
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new descriptor, owned here.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn fstat(fd: &impl AsRawFd) -> io::Result<libc::stat> {
    // SAFETY: a plain call with a valid buffer; the result is checked.
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        if libc::fstat(fd.as_raw_fd(), &mut st) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(st)
    }
}

/// Filesystems whose `stat` can report another device than the one maps
/// prints for the same file (a btrfs subvolume's own; an overlay's, where
/// a kernel shows the layer's file in maps): there the inode alone
/// identifies it.
fn device_differs(fd: &OwnedFd) -> bool {
    const BTRFS_SUPER_MAGIC: i64 = 0x9123_683e;
    const OVERLAYFS_SUPER_MAGIC: i64 = 0x794c_7630;
    // SAFETY: a plain call with a valid buffer.
    let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(fd.as_raw_fd(), &mut fs) } != 0 {
        return false;
    }
    // The field's type differs between targets and C libraries.
    #[allow(clippy::useless_conversion)]
    let kind = i64::from(fs.f_type);
    matches!(kind, BTRFS_SUPER_MAGIC | OVERLAYFS_SUPER_MAGIC)
}

/// The file behind `fd` (opened with `O_PATH`), if it is a regular file of
/// at most `max_bytes`, with inode `inode` and device `dev` (unless
/// `None`), opened for reading through the descriptor itself.
fn take(fd: OwnedFd, dev: Option<(u32, u32)>, inode: Option<u64>, max_bytes: u64) -> io::Result<MappedFile> {
    let st = fstat(&fd)?;
    if st.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, NOT_REGULAR));
    }
    if inode.is_some_and(|i| i != st.st_ino) {
        return Err(refused(ANOTHER_FILE));
    }
    let here = (libc::major(st.st_dev), libc::minor(st.st_dev));
    if dev.is_some_and(|d| d != here) && !device_differs(&fd) {
        return Err(refused(ANOTHER_FILE));
    }
    if st.st_size as u64 > max_bytes {
        return Err(refused(format!("larger than {} MiB", max_bytes >> 20)));
    }
    // Opened for reading through the descriptor: the same file, whatever
    // its path leads to now.
    let file = File::open(format!("/proc/self/fd/{}", fd.as_raw_fd()))?;
    let again = fstat(&file)?;
    if (again.st_dev, again.st_ino) != (st.st_dev, st.st_ino) {
        return Err(refused("changed while it was opened"));
    }
    Ok(MappedFile::with(file, &st))
}

/// Opens the file mapping `m` of process `pid` maps, as the very file
/// mapped, if it is a regular file of at most `max_bytes`: through
/// `/proc/PID/map_files` (root), then by its path inside the program's
/// root, then by its path here, for a program in memlive's mount namespace
/// (a chrooted one, whose maps give paths from memlive's root) or one that
/// has ended, never for one in another mount namespace (see
/// [`shares_mounts`]), and at last as the program's executable; each of the
/// last three only if the file there has the mapping's device and inode. The
/// root, the namespace and the executable are read through a thread that has
/// them (see [`crate::target::memory_thread`]): a main thread that exited
/// while others run on has none of them, and then no `map_files` either,
/// which only the process's directory holds.
pub fn open(pid: u32, m: &Mapping, max_bytes: u64) -> io::Result<MappedFile> {
    if !m.is_file() {
        return Err(refused("not a file"));
    }
    let dir = crate::target::memory_dir(pid);
    // What refused a file found, else why none was found.
    let (mut refusal, mut failure) = (None, None);
    let mut attempt = |fd: io::Result<OwnedFd>, dev, inode| match fd {
        Ok(fd) => match take(fd, dev, inode, max_bytes) {
            Ok(f) => Some(f),
            Err(e) => {
                refusal.get_or_insert(e);
                None
            }
        },
        Err(e) => {
            failure.get_or_insert(e);
            None
        }
    };
    // The mapping's own file (as root): only its type, size and inode are
    // checked, since it is the file mapped, which an overlay can map from
    // its layer, on another device.
    let map_file = format!("/proc/{pid}/map_files/{:x}-{:x}", m.start, m.end);
    if let Some(f) = attempt(open_path(None, map_file.as_bytes(), 0), None, Some(m.inode)) {
        return Ok(f);
    }
    let (dev, inode) = (Some(m.dev), Some(m.inode));
    let root = format!("{}/root", dir.display());
    let found = open_path(None, root.as_bytes(), 0).and_then(|dir| {
        let rel = m.path.strip_prefix(b"/").unwrap_or(&m.path);
        match open_path(Some(&dir), rel, libc::RESOLVE_IN_ROOT | libc::RESOLVE_NO_MAGICLINKS) {
            // Kernels before 5.6: through the root's link, links in the
            // program's tree then resolved here, which the identity check
            // catches.
            Err(e) if e.raw_os_error() == Some(libc::ENOSYS) => {
                open_path(None, &[root.as_bytes(), &m.path].concat(), 0)
            }
            r => r,
        }
    });
    if let Some(f) = attempt(found, dev, inode) {
        return Ok(f);
    }
    // The path here: the kernel writes the paths of a program's maps from
    // the root of the process reading them, so a chrooted program's are
    // from memlive's root; and a program that has ended has no root left
    // to look in.
    if shares_mounts(&dir)
        && let Some(f) = attempt(open_path(None, &m.path, 0), dev, inode)
    {
        return Ok(f);
    }
    // A build puts another file at the path of the program that runs. The link to
    // the executable still leads to the right one. What it says of a mapping of
    // another file is no reason why that file is not opened.
    let own = open_path(None, dir.join("exe").as_os_str().as_bytes(), 0);
    if let Ok(f) = own.and_then(|fd| take(fd, dev, inode, max_bytes)) {
        return Ok(f);
    }
    Err(refusal.or(failure).unwrap_or_else(|| refused("not found")))
}

/// Whether a path in the maps of the process whose directory in /proc is
/// `dir` names a file of memlive's own namespace: its mount namespace is
/// memlive's, or it has ended (a process that has exited has no namespace
/// left, and one reaped no entry in /proc). In another mount namespace, a
/// container's, the path here can name another file than the program's,
/// which on btrfs and overlayfs only the inode would tell apart, as they
/// give a file another device than its mount's. A namespace that cannot be
/// read for another reason is taken for another.
fn shares_mounts(dir: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let ns = |path: &Path| std::fs::metadata(path).map(|m| (m.dev(), m.ino()));
    match (ns(&dir.join("ns/mnt")), ns(Path::new("/proc/self/ns/mnt"))) {
        (Ok(theirs), Ok(ours)) => theirs == ours,
        (Err(e), Ok(_)) => e.kind() == io::ErrorKind::NotFound,
        (_, Err(_)) => false,
    }
}

/// As [`open`], for a process that has ended, whose pid may name another
/// process by now: by the mapping's path here alone, which outside a container
/// is the same file, and only if the file there has the mapping's device and
/// inode. Nothing of `/proc/PID` is read.
pub fn open_here(m: &Mapping, max_bytes: u64) -> io::Result<MappedFile> {
    if !m.is_file() {
        return Err(refused("not a file"));
    }
    take(open_path(None, &m.path, 0)?, Some(m.dev), Some(m.inode), max_bytes)
}

/// Opens the executable of process `pid` (its `/proc/PID/exe`, through a
/// thread that shows its memory: see [`crate::target::memory_thread`]), if
/// it is a regular file of at most `max_bytes`.
pub fn open_exe(pid: u32, max_bytes: u64) -> io::Result<MappedFile> {
    let fd = open_path(None, crate::target::memory_file(pid, "exe").as_os_str().as_bytes(), 0)?;
    take(fd, None, None, max_bytes)
}

/// Opens `path` inside `root` (links resolved there), or here without a
/// root, if it is a regular file of at most `max_bytes` with inode `inode`
/// (unless 0): for readers that know a file by its path and inode only.
pub fn open_in(root: Option<&Path>, path: &Path, inode: u64, max_bytes: u64) -> io::Result<MappedFile> {
    let bytes = path.as_os_str().as_bytes();
    let inode = (inode != 0).then_some(inode);
    let fd = match root {
        Some(root) => {
            let dir = open_path(None, root.as_os_str().as_bytes(), 0)?;
            let rel = bytes.strip_prefix(b"/").unwrap_or(bytes);
            match open_path(Some(&dir), rel, libc::RESOLVE_IN_ROOT | libc::RESOLVE_NO_MAGICLINKS) {
                Err(e) if e.raw_os_error() == Some(libc::ENOSYS) => {
                    let mut p = root.as_os_str().as_bytes().to_vec();
                    p.extend_from_slice(bytes);
                    open_path(None, &p, 0)?
                }
                r => r?,
            }
        }
        None => open_path(None, bytes, 0)?,
    };
    take(fd, None, inode, max_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mlv_testkit::{Need, skip};

    #[test]
    fn maps_are_read_as_bytes() {
        let mut text = b"\
55d0c0a00000-55d0c0a02000 r--p 00000000 08:01 1234                       /usr/bin/prog
7f0000000000-7f0000021000 rw-p 00000000 00:00 0                          [heap]
7f1000000000-7f1000001000 r-xp 00001000 00:05 77                         /memfd:agent (deleted)
7f2000000000-7f2000001000 r-xp 00000000 08:01 99                         /opt/my lib.so
7f3000000000-7f3000001000 r-xp 00000000 08:01 100                        /tmp/a\\012b.so (deleted)
7f5000000000-7f5000001000 rw-p 00000000 00:00 0
"
        .to_vec();
        text.extend_from_slice(b"7f4000000000-7f4000001000 r-xp 00002000 fd:02 101 /tmp/\xff\xfe/lib.so\n");
        let m = parse(&text);
        assert_eq!(m.len(), 7, "{m:?}");
        assert_eq!(m[0].path(), Path::new("/usr/bin/prog"));
        assert_eq!((m[0].dev, m[0].inode, m[0].offset, &m[0].perms), ((8, 1), 1234, 0, b"r--p"));
        assert!(m[0].is_file() && !m[0].executable() && !m[0].deleted);
        assert!(!m[1].is_file() && m[1].path == b"[heap]");
        assert!(!m[2].is_file() && m[2].deleted, "a memory file has no path to open");
        assert_eq!(m[3].path(), Path::new("/opt/my lib.so"));
        assert_eq!((m[4].path.as_slice(), m[4].deleted), (&b"/tmp/a\nb.so"[..], true));
        assert!(m[5].path.is_empty() && !m[5].is_file());
        assert_eq!(m[6].path, b"/tmp/\xff\xfe/lib.so");
        assert_eq!((m[6].dev, m[6].offset, m[6].file_name()), ((0xfd, 2), 0x2000, &b"lib.so"[..]));
        assert_eq!(m[6].name(), "/tmp/\u{fffd}\u{fffd}/lib.so");
    }

    #[test]
    fn c_libraries_are_known_by_name() {
        for name in ["libc.so.6", "libc-2.31.so", "ld-musl-x86_64.so.1", "libc.musl-aarch64.so.1", "libc.so"] {
            assert!(is_libc(name.as_bytes()), "{name}");
        }
        for name in ["libcap.so.2", "libc++.so.1", "libcrypt.so.1", "ld-linux-x86-64.so.2", "libc-client.so.2007"] {
            assert!(!is_libc(name.as_bytes()), "{name}");
        }
        assert!(is_musl(b"ld-musl-x86_64.so.1") && is_musl(b"libc.so") && !is_musl(b"libc.so.6"));
    }

    /// The path here is not taken for a program in another mount namespace,
    /// where it can name another file than the program's: as root, a process in
    /// a namespace of its own, where an empty file system covers a directory of
    /// ours, has a file of that directory refused, though the file here has the
    /// mapping's device and inode, while a process in ours has it opened, and
    /// so does one that has ended. The mapping is one map_files does not list,
    /// so that only the paths open it.
    #[test]
    fn the_path_here_is_not_taken_in_another_mount_namespace() {
        use std::io::{BufRead, BufReader};
        use std::os::unix::fs::MetadataExt;
        use std::process::{Command, Stdio};
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            return skip(Need::Root, "a mount namespace needs root (run the test binary with sudo)");
        }
        let dir = std::env::temp_dir().join(format!("mlv-mapped-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("lib.so");
        std::fs::write(&file, b"not a library").unwrap();
        let st = std::fs::metadata(&file).unwrap();
        let m = Mapping {
            start: 0x1000,
            end: 0x2000,
            perms: *b"r--p",
            offset: 0,
            dev: (libc::major(st.dev()), libc::minor(st.dev())),
            inode: st.ino(),
            path: file.as_os_str().as_bytes().to_vec(),
            deleted: false,
        };
        let mut apart = Command::new("unshare")
            .args(["--mount", "--propagation", "private", "sh", "-c"])
            .arg(format!("mount -t tmpfs none '{}' && echo ready && exec sleep 30", dir.display()))
            .stdout(Stdio::piped())
            .spawn()
            .expect("starting unshare");
        let mut line = String::new();
        BufReader::new(apart.stdout.take().unwrap()).read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "ready");
        let refused = open(apart.id(), &m, 1 << 20).err();
        let mut here = Command::new("sleep").arg("30").spawn().expect("starting sleep");
        let opened = open(here.id(), &m, 1 << 20).map(|f| f.inode);
        let _ = (apart.kill(), here.kill(), apart.wait(), here.wait());
        let ended = open(here.id(), &m, 1 << 20).map(|f| f.inode);
        let _ = (std::fs::remove_file(&file), std::fs::remove_dir(&dir));
        assert!(refused.is_some(), "a file opened by its path here for a program in another mount namespace");
        assert_eq!(opened.ok(), Some(st.ino()), "a program in memlive's mount namespace");
        assert_eq!(ended.ok(), Some(st.ino()), "a program that has ended");
    }

    /// A build puts another file in the place of the program that runs, or only
    /// deletes it. The program's own file is still opened, never the new one, by the
    /// path that /proc gives now and by the one it gave before. A library is not
    /// taken for the program.
    #[test]
    fn a_program_s_own_file_is_opened_after_another_took_its_place() {
        use std::process::{Command, Stdio};
        let dir = std::env::temp_dir().join(format!("mlv-own-file-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (program, new) = (dir.join("program"), dir.join("new"));
        // With `cp`: see `a_program_runs_on_when_its_file_is_replaced_or_moved`.
        let copy = |to: &Path| assert!(Command::new("cp").arg("/bin/sh").arg(to).status().unwrap().success());
        copy(&program);
        let mut child = Command::new(&program).args(["-c", "read line"]).stdin(Stdio::piped()).spawn().unwrap();
        let pid = child.id();
        // Once it reads, it has mapped its C library.
        let mapped = || {
            let maps = read(pid).unwrap();
            let own = maps.iter().find(|m| m.is_file() && m.path() == program).cloned();
            own.zip(maps.into_iter().find(|m| m.is_file() && is_libc(m.file_name())))
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        let (before, libc) = loop {
            match mapped() {
                Some(found) => break found,
                None => assert!(std::time::Instant::now() < deadline, "the program did not start"),
            }
        };
        let opened = |m: &Mapping| open(pid, m, MAX_FILE_BYTES).map(|f| f.id().1).map_err(|e| e.to_string());
        copy(&new);
        std::fs::rename(&new, &program).unwrap();
        let after = mapped().expect("the program runs on").0;
        assert!(after.deleted, "{after:?}");
        assert_eq!([opened(&before), opened(&after)], [Ok(before.inode), Ok(before.inode)], "replaced");
        std::fs::remove_file(&program).unwrap();
        assert_eq!([opened(&before), opened(&after)], [Ok(before.inode), Ok(before.inode)], "deleted");
        assert_eq!(opened(&libc), Ok(libc.inode));
        let other = Mapping { path: program.as_os_str().as_bytes().to_vec(), start: 1 << 40, end: 1 << 41, ..libc };
        let refused = opened(&other).unwrap_err();
        assert!(refused.starts_with("No such file"), "why another file is not opened: {refused}");
        let _ = (child.kill(), child.wait());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// This process's own C library opens as the file it maps; its path
    /// replaced by links (to a device, to another file) does not.
    #[test]
    fn a_mapped_file_opens_as_itself_and_links_do_not() {
        let me = std::process::id();
        let maps = read(me).unwrap();
        let libc = maps.iter().find(|m| is_libc(m.file_name()) && m.is_file()).expect("a C library mapped");
        let f = open(me, libc, MAX_FILE_BYTES).expect("opening the C library");
        assert_eq!(f.id().1, libc.inode);
        let data = f.read().unwrap();
        assert_eq!(&data[..4], b"\x7fELF");
        assert_eq!(std::fs::read(f.path()).unwrap().len(), data.len());
        assert!(open(me, libc, 1024).is_err(), "over the size cap");
        // A mapping whose path now leads elsewhere.
        let dir = std::env::temp_dir().join(format!("mlv-mapped-{me}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for (name, target) in [("zero", "/dev/zero"), ("other", "/proc/self/exe")] {
            let link = dir.join(name);
            std::os::unix::fs::symlink(target, &link).unwrap();
            let fake = Mapping {
                path: link.as_os_str().as_bytes().to_vec(),
                start: 1 << 40,
                end: (1 << 40) + 4096,
                ..libc.clone()
            };
            let t0 = std::time::Instant::now();
            let e = open(me, &fake, MAX_FILE_BYTES).unwrap_err().to_string();
            assert!(t0.elapsed() < std::time::Duration::from_secs(1));
            assert!(e == NOT_REGULAR || e == ANOTHER_FILE, "{name}: {e}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
