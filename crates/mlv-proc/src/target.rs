//! Reading one target process from `/proc`.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use mlv_core::Vma;

use crate::parse::{Status, parse_maps, parse_smaps, parse_status};
use mlv_core::VmaUsage;

/// Static facts about the target, shown in the header and by `doctor`.
#[derive(Clone, Debug)]
pub struct TargetInfo {
    pub pid: u32,
    /// Main thread name from `/proc/<pid>/status`.
    pub name: String,
    /// Full command line, arguments separated by spaces.
    pub cmdline: String,
    /// Path of the executable, if readable (needs ptrace-read access).
    pub exe: Option<PathBuf>,
}

/// Outcome of reading a process's mapping list.
pub enum MapsRead {
    Live(Vec<Vma>),
    /// The process has exited (or is a zombie, whose address space is gone).
    Gone,
}

/// Reads a file of `/proc` as text. The kernel writes paths and thread
/// names in them as the bytes they are, which need not be UTF-8 (a file
/// named in Latin-1, a thread renamed by the program): bytes that are not
/// become U+FFFD, rather than the whole file failing to read.
pub fn read_text(path: impl AsRef<std::path::Path>) -> io::Result<String> {
    fs::read(path).map(into_text)
}

fn into_text(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

/// Reads `path`, the `maps` or `smaps` of a thread, whole or not at all.
///
/// The kernel gives these files out about a page at a time. When the memory
/// they show goes meanwhile, as the process exits or executes another
/// program, they end there, without an error. What was read is then the
/// start of the list, its lowest addresses, and looks like all of it: taken
/// for whole, it says that every mapping after it is gone.
///
/// An open file stays with the memory it was opened on. A read from its
/// start that still gives something, made after the last one, so tells that
/// the memory was there throughout. Where it gives nothing, the file is
/// opened again, twice at most: it shows the program executed since, or is
/// empty once the process has exited.
pub fn read_whole(path: impl AsRef<std::path::Path>) -> io::Result<Vec<u8>> {
    for _ in 0..3 {
        if let Some(list) = rest_if_whole(&fs::File::open(&path)?, Vec::new())? {
            return Ok(list);
        }
    }
    Ok(Vec::new())
}

/// `list`, what was read of `file` so far, with the rest of it; `None` if the
/// memory the file shows went before the last of it was read (see
/// [`read_whole`]).
fn rest_if_whole(mut file: &fs::File, mut list: Vec<u8>) -> io::Result<Option<Vec<u8>>> {
    use std::io::Read;
    use std::os::unix::fs::FileExt;
    file.read_to_end(&mut list)?;
    let whole = list.is_empty() || file.read_at(&mut [0], 0).is_ok_and(|n| n > 0);
    Ok(whole.then_some(list))
}

fn proc_path(pid: u32, file: &str) -> PathBuf {
    PathBuf::from(format!("/proc/{pid}/{file}"))
}

/// The path of `file` of thread `tid` of process `pid` in /proc: the
/// process's own for its main thread, which are that thread's.
pub fn thread_path(pid: u32, tid: u32, file: &str) -> PathBuf {
    if tid == pid { proc_path(pid, file) } else { PathBuf::from(format!("/proc/{pid}/task/{tid}/{file}")) }
}

/// The thread of process `pid` whose files in /proc show the process's
/// memory, and whose id reads it.
///
/// The files of `/proc/<pid>/` are the main thread's, and a thread lets go
/// of the memory early in its exit. A main thread that called
/// `pthread_exit` while others run on has let go of it for good: its
/// `maps` is empty, `smaps_rollup` and `pagemap` fail, `exe` cannot be
/// read, `status` has no memory counters, and `process_vm_readv` by the
/// pid fails. The same files of a thread that runs, in
/// `/proc/<pid>/task/<tid>/`, show the memory every thread shares, and its
/// id reads it.
///
/// So: the main thread (`pid`) until it begins to exit, then the first
/// other thread found that has not. The main thread still if none is
/// found: every thread has begun to exit, and the process is ending.
pub fn memory_thread(pid: u32) -> u32 {
    if !read_text(proc_path(pid, "stat")).is_ok_and(|s| exiting(&s)) {
        return pid;
    }
    other_thread(pid, |s| !exiting(s)).unwrap_or(pid)
}

/// The path of `file`, one of the files of process `pid` in /proc that show
/// its memory, through [`memory_thread`]. A file opened by it stays the
/// process's when that thread exits later, if the kernel ties the open file
/// to the memory, as `pagemap` and `mem`. Others name the thread on every
/// use, as `clear_refs`, which does nothing once the thread has exited.
pub fn memory_file(pid: u32, file: &str) -> PathBuf {
    thread_path(pid, memory_thread(pid), file)
}

/// The directory of process `pid` in /proc whose files show its memory:
/// `/proc/<pid>`, or `/proc/<pid>/task/<tid>` of the thread
/// [`memory_thread`] chooses. For a reader of several of its files, which
/// should all be the same thread's.
pub fn memory_dir(pid: u32) -> PathBuf {
    match memory_thread(pid) {
        tid if tid == pid => PathBuf::from(format!("/proc/{pid}")),
        tid => PathBuf::from(format!("/proc/{pid}/task/{tid}")),
    }
}

/// Reads `file`, one of the files of process `pid` in /proc that show its
/// memory, with `read`: the main thread's first, which costs nothing more
/// while the main thread runs. While what was read does not `show` the
/// memory, the same file of the thread [`memory_thread`] chooses is read.
/// That thread may exit in turn: then another is chosen, twice at most.
/// Returns what was read last.
fn read_memory_file(
    pid: u32,
    file: &str,
    read: impl Fn(PathBuf) -> io::Result<String>,
    shows: impl Fn(&str) -> bool,
) -> io::Result<String> {
    let mut text = read(proc_path(pid, file));
    for _ in 0..3 {
        if text.as_deref().is_ok_and(&shows) {
            break;
        }
        let tid = memory_thread(pid);
        if tid == pid {
            break;
        }
        text = read(thread_path(pid, tid, file));
    }
    text
}

/// The text of `file`, the `maps` or `smaps` of process `pid`, through a
/// thread that shows them (see [`memory_thread`]) and whole (see
/// [`read_whole`]); empty once the process has exited.
fn read_list(pid: u32, file: &str) -> io::Result<String> {
    read_memory_file(pid, file, |path| read_whole(path).map(into_text), |text| !text.trim().is_empty())
}

/// Explains an I/O error from `/proc/<pid>/...` in terms of what the user
/// can do about it.
fn explain(pid: u32, file: &str, err: io::Error) -> anyhow::Error {
    match err.kind() {
        io::ErrorKind::NotFound => anyhow!("there is no process with ID {pid}"),
        io::ErrorKind::PermissionDenied => anyhow!(
            "permission denied for /proc/{pid}/{file}: the process belongs to another user. Run memlive as that \
             user, or with sudo"
        ),
        _ => anyhow!(err).context(format!("cannot read /proc/{pid}/{file}")),
    }
}

pub fn read_status(pid: u32) -> Result<Status> {
    let text = read_text(proc_path(pid, "status")).map_err(|e| explain(pid, "status", e))?;
    Ok(parse_status(&text))
}

/// The status of process `pid` for its memory counters: through the thread
/// [`memory_thread`] chooses once the main thread's status has none (see
/// there). Its name and state are then that thread's.
///
/// An error once no thread's has any. The process is ending then: it lets go of
/// its memory first, and can still be found for a moment. Read as zeros, the
/// counters would tell of a program that uses no memory.
pub fn read_memory_status(pid: u32) -> Result<Status> {
    let counted = |status: &str| status.contains("\nVmRSS:");
    let text = read_memory_file(pid, "status", read_text, counted).map_err(|e| explain(pid, "status", e))?;
    if !counted(&text) {
        bail!("process {pid} is ending and has let go of its memory");
    }
    Ok(parse_status(&text))
}

/// Checks that `pid` exists, is a process (not a thread of another process)
/// with a user address space we may read, and collects its static facts.
/// memlive counts in pages of 4 KiB (`mlv_core::pages::PAGE_SIZE`)
/// throughout; on a kernel with larger pages, as some ARM kernels use (16 or
/// 64 KiB), it does not watch programs. Replaying recordings works anywhere.
pub fn check_page_size() -> Result<()> {
    // SAFETY: sysconf has no preconditions.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if size != mlv_core::pages::PAGE_SIZE as libc::c_long {
        bail!(
            "this kernel uses pages of {} KiB, but memlive only supports pages of 4 KiB, so it cannot watch programs \
             here. You can still replay recordings",
            size / 1024
        );
    }
    Ok(())
}

pub fn inspect(pid: u32) -> Result<TargetInfo> {
    let status = read_status(pid)?;
    if status.tgid != 0 && status.tgid != pid {
        bail!("{pid} is a thread of process {}. Attach to the process instead", status.tgid);
    }
    let maps = read_list(pid, "maps").map_err(|e| explain(pid, "maps", e))?;
    if maps.trim().is_empty() && !matches!(status.state, 'Z' | 'X') {
        bail!("{pid} ({}) is a kernel thread, so it has no memory of its own to show", status.name);
    }
    Ok(TargetInfo { pid, name: status.name, cmdline: read_cmdline(pid), exe: read_exe(pid) })
}

/// The command line of process `pid`, its arguments separated by spaces; empty
/// if there is none to read. The arguments are in the program's memory: they
/// are read through a thread that shows it.
pub fn read_cmdline(pid: u32) -> String {
    let raw = fs::read(memory_file(pid, "cmdline")).unwrap_or_default();
    let arguments = raw.split(|&b| b == 0).filter(|a| !a.is_empty());
    arguments.map(|a| String::from_utf8_lossy(a).into_owned()).collect::<Vec<_>>().join(" ")
}

/// The path of the executable of process `pid`, if its link may be followed (it
/// needs ptrace-read access). The path changes while the program runs: see
/// [`exe_id`].
pub fn read_exe(pid: u32) -> Option<PathBuf> {
    through_exe(pid, |link| fs::read_link(link).ok())
}

/// Which file process `pid` runs, by its device and inode. The path does not
/// tell: the file can be moved, or replaced by the next build, while the program
/// runs on, and the kernel then gives another path or adds ` (deleted)` to it.
/// The link itself still leads to the file that runs.
pub fn exe_id(pid: u32) -> Option<FileId> {
    through_exe(pid, |link| {
        let link = CString::new(link.as_os_str().as_bytes()).ok()?;
        // What the kernel already knows of the file is enough. Without the flag, a
        // network file system could ask its server, and wait for one that is gone.
        let flags = libc::AT_STATX_DONT_SYNC;
        // SAFETY: a C string and a buffer that both live through the call. The
        // buffer is plain numbers, for which zeros are valid.
        let (st, failed) = unsafe {
            let mut st: libc::statx = std::mem::zeroed();
            let failed = libc::statx(libc::AT_FDCWD, link.as_ptr(), flags, libc::STATX_INO, &mut st);
            (st, failed)
        };
        (failed == 0).then_some(FileId { dev: (st.stx_dev_major, st.stx_dev_minor), inode: st.stx_ino })
    })
}

/// A file, as the kernel tells files apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileId {
    dev: (u32, u32),
    inode: u64,
}

/// What `read` makes of the link to the executable of process `pid`: through the
/// main thread, else through the thread [`memory_thread`] chooses.
fn through_exe<T>(pid: u32, read: impl Fn(&Path) -> Option<T>) -> Option<T> {
    read(&proc_path(pid, "exe")).or_else(|| {
        let tid = memory_thread(pid);
        (tid != pid).then(|| read(&thread_path(pid, tid, "exe"))).flatten()
    })
}

/// The text of process `pid`'s `maps`: every mapping, or nothing once the
/// process has exited (see [`read_list`]).
pub fn read_maps_text(pid: u32) -> io::Result<String> {
    read_list(pid, "maps")
}

/// The mappings of process `pid`, through a thread that shows them (see
/// [`memory_thread`]).
pub fn read_maps(pid: u32) -> Result<MapsRead> {
    match read_maps_text(pid) {
        Ok(text) if text.trim().is_empty() => Ok(MapsRead::Gone),
        Ok(text) => parse_maps(&text).map(MapsRead::Live),
        Err(e) if matches!(e.raw_os_error(), Some(libc::ESRCH) | Some(libc::ENOENT)) => Ok(MapsRead::Gone),
        Err(e) => Err(explain(pid, "maps", e)),
    }
}

/// What each mapping of process `pid` uses, through a thread that shows
/// it (see [`memory_thread`]); nothing once the process has exited.
pub fn read_smaps(pid: u32) -> Result<Vec<VmaUsage>> {
    let text = read_list(pid, "smaps").map_err(|e| explain(pid, "smaps", e))?;
    Ok(parse_smaps(&text))
}

/// The ids of process `pid`'s threads, from `/proc/<pid>/task`, in no
/// particular order.
pub fn read_thread_ids(pid: u32) -> Result<Vec<u32>> {
    let dir = fs::read_dir(proc_path(pid, "task")).map_err(|e| explain(pid, "task", e))?;
    Ok(dir.flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect())
}

/// Reads a small file of `/proc` into `buf`, as much of it as fits, and
/// returns how many bytes that was: one open, reads until the end, one close.
/// Unlike `fs::read`, it does not ask for the file's size, which `/proc`
/// files do not tell (they say 0), nor allocate.
fn read_small(path: impl AsRef<Path>, buf: &mut [u8]) -> io::Result<usize> {
    use std::io::Read;
    let mut file = fs::File::open(path)?;
    let mut n = 0;
    while n < buf.len() {
        match file.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

/// The name of thread `tid` of process `pid` (`/proc/<pid>/task/<tid>/comm`),
/// or `None` if the thread has gone. The kernel writes the bytes the program
/// named it with, which need not be UTF-8: those that are not become U+FFFD.
pub fn read_thread_name(pid: u32, tid: u32) -> Option<Arc<str>> {
    // A name is at most 15 bytes, and a newline.
    let mut buf = [0u8; 64];
    let n = read_small(format!("/proc/{pid}/task/{tid}/comm"), &mut buf).ok()?;
    Some(Arc::from(String::from_utf8_lossy(&buf[..n]).trim_end()))
}

/// Thread ids and names from `/proc/<pid>/task/*/comm`. Threads that exit
/// while we are listing are skipped silently.
pub fn read_threads(pid: u32) -> Result<BTreeMap<u32, Arc<str>>> {
    let ids = read_thread_ids(pid)?;
    Ok(ids.into_iter().filter_map(|tid| Some((tid, read_thread_name(pid, tid)?))).collect())
}

/// The child processes listed under thread `tid` of process `pid`, in
/// `/proc/<pid>/task/<tid>/children`: those it created that are still there
/// (zombies included), and those of its threads that exited before them,
/// which the kernel lists under another thread of the process. None if the
/// thread has gone.
pub fn read_thread_children(pid: u32, tid: u32) -> Option<Vec<u32>> {
    let path = format!("/proc/{pid}/task/{tid}/children");
    // Most threads have no children: then a single read finds the end.
    let mut buf = [0u8; 4096];
    let n = read_small(&path, &mut buf).ok()?;
    if n < buf.len() {
        return Some(parse_pids(&buf[..n]));
    }
    // More children than the buffer holds.
    let text = fs::read(&path).ok()?;
    Some(parse_pids(&text))
}

/// Whether this kernel lists the child processes of threads (see
/// [`read_thread_children`]).
pub fn lists_children() -> bool {
    std::path::Path::new("/proc/thread-self/children").exists()
}

fn parse_pids(text: &[u8]) -> Vec<u32> {
    text.split(|b| b.is_ascii_whitespace()).filter_map(|w| std::str::from_utf8(w).ok()?.parse().ok()).collect()
}

/// The name of process `pid` (`/proc/<pid>/comm`), empty if it has gone.
pub fn read_name(pid: u32) -> Arc<str> {
    let mut buf = [0u8; 64];
    let n = read_small(format!("/proc/{pid}/comm"), &mut buf).unwrap_or(0);
    Arc::from(String::from_utf8_lossy(&buf[..n]).trim_end())
}

/// What the kernel told a program at its start, in the auxiliary vector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AtStart {
    /// Where it put the vdso, also when the program moved that since. `None` if there is
    /// none, or if the vector cannot be read.
    pub vdso: Option<u64>,
    /// Nothing yet: the kernel is still loading the program, and the process has only
    /// some of the program's mappings.
    pub loading: bool,
}

/// What the kernel told the program that process `pid` runs (`/proc/<pid>/auxv`).
pub fn at_start(pid: u32) -> AtStart {
    let mut buf = [0u8; 1024];
    let mut read = |path: PathBuf| read_small(path, &mut buf).unwrap_or(0);
    let mut len = read(proc_path(pid, "auxv"));
    // The file of a main thread that has ended is empty.
    if len == 0 {
        let tid = memory_thread(pid);
        if tid != pid {
            len = read(thread_path(pid, tid, "auxv"));
        }
    }
    AtStart::by(&buf[..len])
}

impl AtStart {
    /// By the auxiliary vector `auxv`: pairs of a kind and a value, of 64 bits each, or
    /// of 32 in a 32-bit program. There is only the empty pair that ends it until the
    /// program is loaded.
    fn by(auxv: &[u8]) -> AtStart {
        let of_64 = auxv.as_chunks::<16>().0.iter().map(|pair| {
            let (kind, value) = pair.split_at(8);
            (u64::from_ne_bytes(kind.try_into().unwrap()), u64::from_ne_bytes(value.try_into().unwrap()))
        });
        let of_32 = auxv.as_chunks::<8>().0.iter().map(|pair| {
            let (kind, value) = pair.split_at(4);
            let word = |bytes: &[u8]| u64::from(u32::from_ne_bytes(bytes.try_into().unwrap()));
            (word(kind), word(value))
        });
        let vdso = of_64.chain(of_32).find(|&(kind, at)| kind == libc::AT_SYSINFO_EHDR && at != 0);
        AtStart { vdso: vdso.map(|(_, at)| at), loading: !auxv.is_empty() && auxv.iter().all(|&byte| byte == 0) }
    }
}

/// The child processes of `pid` that are still there (zombies included),
/// with their names, from the lists of all `threads` (see
/// [`read_thread_children`]).
pub fn read_children(pid: u32, threads: impl IntoIterator<Item = u32>) -> Vec<(u32, Arc<str>)> {
    let mut children: Vec<u32> =
        threads.into_iter().filter_map(|tid| read_thread_children(pid, tid)).flatten().collect();
    children.sort_unstable();
    children.dedup();
    children.into_iter().map(|c| (c, read_name(c))).collect()
}

/// Whether memlive runs in another PID namespace than the machine's first one, as in a
/// container and in WSL 2. It then sees only the processes there, under other numbers
/// than the kernel's.
pub fn in_a_container() -> bool {
    use std::os::unix::fs::MetadataExt;
    /// The inode that the kernel gives the first PID namespace.
    const FIRST: u64 = 0xEFFF_FFFC;
    fs::metadata("/proc/self/ns/pid").is_ok_and(|namespace| namespace.ino() != FIRST)
}

/// The processor time process `pid` has used, all its threads together,
/// those that have exited included, in nanoseconds; `None` if it has gone.
/// The kernel counts it to the nanosecond as each thread runs, so that it
/// moves whenever any thread has run at all: unlike the 10 ms ticks of
/// `/proc/<pid>/stat`. Any process may read it (`clock_getcpuclockid`).
pub fn cpu_time(pid: u32) -> Option<u64> {
    let mut clock: libc::clockid_t = 0;
    // SAFETY: writes the id of the process's clock to `clock`.
    if unsafe { libc::clock_getcpuclockid(pid as libc::pid_t, &mut clock) } != 0 {
        return None;
    }
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: writes the clock's time to `ts`.
    if unsafe { libc::clock_gettime(clock, &mut ts) } != 0 {
        return None;
    }
    Some(ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64)
}

/// Whether the process still exists as something other than a zombie. A
/// main thread that called `pthread_exit` is a zombie while the others run
/// on: another thread's state is read then.
pub fn is_alive(pid: u32) -> bool {
    let dead = |state| matches!(state, 'Z' | 'X');
    match read_status(pid) {
        Ok(st) if dead(st.state) => other_thread(pid, |stat| !thread_state(stat).is_some_and(dead)).is_some(),
        Ok(_) => true,
        Err(_) => false,
    }
}

/// The first thread found of process `pid`, other than its main one, with
/// a `stat` file in /proc whose text `is` holds for.
fn other_thread(pid: u32, is: impl Fn(&str) -> bool) -> Option<u32> {
    let threads = fs::read_dir(proc_path(pid, "task")).ok()?;
    let main = pid.to_string();
    threads
        .flatten()
        .filter(|t| t.file_name().to_str() != Some(main.as_str()))
        .find(|t| read_text(t.path().join("stat")).is_ok_and(|s| is(&s)))
        .and_then(|t| t.file_name().to_str()?.parse().ok())
}

/// The state a thread's `stat` file in /proc gives: the letter after its
/// name.
fn thread_state(stat: &str) -> Option<char> {
    stat.rsplit_once(')')?.1.trim_start().chars().next()
}

/// A process held by more than its pid. Once a process has ended and its
/// parent has reaped it, the kernel gives its pid to the next process that
/// starts, and whatever goes by the pid (reading memory, stopping threads,
/// reading /proc) reaches that one instead. A pin names the process it was
/// made for alone, and says whether that one has ended: whatever was done
/// by the pid was done to the pinned process if, once it was done, the pin
/// says the process has not ended, or has not been reaped (a process keeps
/// its pid until then).
///
/// The pin is a pidfd, a descriptor that names the process (Linux 5.3 and
/// later). On an older kernel it is the time the process started, which a
/// later process with the same pid differs in (by at least the 10 ms the
/// kernel counts it in: far less than the pids of a machine take to come
/// round).
///
/// It also keeps who owned the process's files in /proc when it was made
/// (see [`owner`]), which says whether the process has come to run as
/// another user since: one that executed a set-user-ID program, say, which
/// its own user may no longer read.
pub struct Pin {
    pid: u32,
    by: Held,
    owner: Option<u32>,
    /// The owner was seen to change: it stays changed.
    changed: std::sync::atomic::AtomicBool,
}

enum Held {
    Descriptor(std::os::fd::OwnedFd),
    /// When the process started, in clock ticks since boot.
    Start(u64),
}

impl Pin {
    /// Pins process `pid`: fails with `ESRCH` if there is none, and for a
    /// thread that does not lead its process with `EINVAL`, or with
    /// `ENOENT` on recent kernels (7.0 does).
    pub fn new(pid: u32) -> io::Result<Pin> {
        use std::os::fd::FromRawFd;
        // SAFETY: a plain system call; the descriptor it returns is owned
        // below.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::c_long, 0 as libc::c_long) };
        if fd >= 0 {
            // SAFETY: a descriptor just opened, which nothing else owns.
            let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as i32) };
            return Ok(Pin::by(pid, Held::Descriptor(fd)));
        }
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::ENOSYS) {
            return Err(e);
        }
        match started(pid) {
            Some((start, _)) => Ok(Pin::by(pid, Held::Start(start))),
            None => Err(io::Error::from_raw_os_error(libc::ESRCH)),
        }
    }

    /// Pins a program that memlive started and holds, and that runs as user `uid`
    /// once it executes. Until then its files in /proc say root: it has changed its
    /// user, and nobody else may read it.
    pub fn held(pid: u32, uid: u32) -> io::Result<Pin> {
        let mut pin = Pin::new(pid)?;
        pin.owner = Some(uid);
        Ok(pin)
    }

    /// A pin of `pid` by `by`, with the owner of its files in /proc now:
    /// the pinned process's if the pin still holds once it is read, which
    /// whoever made the pin asks before trusting anything read by the pid.
    fn by(pid: u32, by: Held) -> Pin {
        Pin { pid, by, owner: owner(pid), changed: std::sync::atomic::AtomicBool::new(false) }
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Who owned the process's files in /proc when it was pinned (see
    /// [`owner`]), or owns them once it runs (see [`Pin::held`]); `None` if they
    /// could not be read.
    pub fn owner(&self) -> Option<u32> {
        self.owner
    }

    /// Whether the process, which has not ended, is now another user's
    /// than when it was pinned: its files in /proc have another owner (see
    /// [`owner`]), executing a set-user-ID program, say, or making itself
    /// undumpable. Once seen, it stays so, also if the owner changes back. Not to
    /// be asked while the process is held.
    /// A process that has ended has not changed its owner: it has ended.
    /// Nor has one whose every thread has begun to exit, before its pidfd
    /// tells the end: its files went to root with its memory.
    pub fn changed_owner(&self) -> bool {
        use std::sync::atomic::Ordering::Relaxed;
        if self.changed.load(Relaxed) {
            return true;
        }
        // Read first, then asked whether it ended: the owner read is the
        // pinned process's if it had not ended by then.
        match owner_or_ending(self.pid) {
            Ok(now) if now != self.owner && !self.ended() => {}
            _ => return false,
        }
        self.changed.store(true, Relaxed);
        true
    }

    /// Whether the process has ended: it exited, whether its parent has
    /// reaped it yet or not. When the kernel does not answer, it is taken
    /// to have ended, so that nothing is done by a pid that may name
    /// another process.
    pub fn ended(&self) -> bool {
        use std::os::fd::AsRawFd;
        match &self.by {
            Held::Descriptor(fd) => {
                // A pidfd is readable once its process has ended.
                let mut p = libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
                loop {
                    // SAFETY: one pollfd, and no waiting.
                    match unsafe { libc::poll(&mut p, 1, 0) } {
                        0 => return false,
                        n if n > 0 => return true,
                        _ if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted => continue,
                        _ => return true,
                    }
                }
            }
            Held::Start(start) => !matches!(started(self.pid), Some((s, true)) if s == *start),
        }
    }

    /// Whether the pid still names this process: it has not been reaped
    /// yet, if it has ended (a zombie keeps its pid until its parent reaps
    /// it).
    pub fn holds(&self) -> bool {
        match &self.by {
            // Signal 0 sends nothing: the kernel only looks the process up,
            // and fails with ESRCH once it is gone. EPERM: it is there, and
            // this process may not signal it.
            Held::Descriptor(_) => self.signal(0).map_or_else(|e| e.raw_os_error() == Some(libc::EPERM), |()| true),
            Held::Start(start) => matches!(started(self.pid), Some((s, _)) if s == *start),
        }
    }

    /// Sends the process the signal `sig`, which no other process gets: by
    /// the pidfd, or on a kernel without them by the pid, unless the process
    /// has ended.
    pub fn signal(&self, sig: i32) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        let sent = match &self.by {
            // SAFETY: a plain system call, with no signal information.
            Held::Descriptor(fd) => unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    fd.as_raw_fd() as libc::c_long,
                    sig as libc::c_long,
                    std::ptr::null::<libc::siginfo_t>(),
                    0 as libc::c_long,
                )
            },
            Held::Start(_) if self.ended() => return Err(io::Error::from_raw_os_error(libc::ESRCH)),
            // SAFETY: a plain system call.
            Held::Start(_) => unsafe { libc::kill(self.pid as libc::pid_t, sig) as libc::c_long },
        };
        if sent == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
    }
}

/// Who owns the files of process `pid` in /proc: the user it runs as (its
/// effective user) while that user may read its memory, and root once it
/// may not, as after it executed a set-user-ID program or made itself
/// undumpable. The kernel lets a process of another user than root read
/// or trace only those of the same user it may read. Not its directory,
/// which is its effective user's whatever it may read (`task_dump_owner`
/// in the kernel's fs/proc/base.c): a file in it, `stat`.
///
/// The kernel gives root the files of a thread that has released its
/// memory too, whatever it ran as, and a thread releases it early in its
/// exit: a main thread that called `pthread_exit` while others run on, or
/// every thread of a process before its pidfd tells the end. The owner is
/// then read through a thread that has not begun to exit. `None` if no
/// thread's file could be read, or if every thread has begun to exit.
pub fn owner(pid: u32) -> Option<u32> {
    owner_or_ending(pid).unwrap_or(None)
}

/// As [`owner`], and also of a process that is ending, or that has ended and was not
/// reaped yet: the user it runs or ran as (its effective user), who owns its directory.
/// It has no memory left that anyone may or may not read.
pub fn owner_to_the_end(pid: u32) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    owner_or_ending(pid).unwrap_or_else(|Ending| fs::metadata(proc_path(pid, "")).ok().map(|m| m.uid()))
}

/// Every thread of the process read had begun to exit: it is ending.
struct Ending;

/// [`owner`]'s reading, which tells a process whose threads have all
/// begun to exit (`Err`) from one whose files could not be read
/// (`Ok(None)`). The main thread's file first, which is all there is to
/// read unless it is exiting.
fn owner_or_ending(pid: u32) -> Result<Option<u32>, Ending> {
    match thread_owner(&proc_path(pid, "stat")) {
        ThreadOwner::Is(uid) => return Ok(Some(uid)),
        ThreadOwner::Unknown => return Ok(None),
        ThreadOwner::Exiting => {}
    }
    let main = pid.to_string();
    let threads = fs::read_dir(proc_path(pid, "task")).map_err(|_| Ending)?;
    for thread in threads.flatten().filter(|t| t.file_name().to_str() != Some(main.as_str())) {
        if let ThreadOwner::Is(uid) = thread_owner(&thread.path().join("stat")) {
            return Ok(Some(uid));
        }
    }
    Err(Ending)
}

/// Who owns a thread's files in /proc, as [`thread_owner`] reads them.
enum ThreadOwner {
    Is(u32),
    /// Root's, of a thread that has begun to exit, whose memory is gone or
    /// going: root's whatever it ran as.
    Exiting,
    /// Its file could not be read.
    Unknown,
}

/// Who owns `stat`, a thread's file in /proc. Only root's may be so for
/// an exit alone; then the thread's flags are read, after the owner: a
/// thread begins to exit (`PF_EXITING`) before it releases its memory, so
/// that one whose file went to root with its memory is seen exiting.
fn thread_owner(stat: &Path) -> ThreadOwner {
    use std::os::unix::fs::MetadataExt;
    match fs::metadata(stat).map(|m| m.uid()) {
        Ok(0) => match fs::read_to_string(stat) {
            Ok(text) if exiting(&text) => ThreadOwner::Exiting,
            Ok(_) => ThreadOwner::Is(0),
            Err(_) => ThreadOwner::Unknown,
        },
        Ok(uid) => ThreadOwner::Is(uid),
        Err(_) => ThreadOwner::Unknown,
    }
}

/// Whether the thread whose `stat` file in /proc reads `stat` has begun
/// to exit.
fn exiting(stat: &str) -> bool {
    const PF_EXITING: u64 = 0x4;
    flags_of(stat).is_some_and(|flags| flags & PF_EXITING != 0)
}

/// The kernel's flags of the thread whose `stat` file in /proc reads `stat`: the
/// field after the terminal's foreground process group.
fn flags_of(stat: &str) -> Option<u64> {
    stat.rsplit_once(')')?.1.split_whitespace().nth(6)?.parse().ok()
}

/// The pins that guard their pid (see [`Pin::guard`]).
static GUARDS: std::sync::Mutex<Vec<std::sync::Weak<Pin>>> = std::sync::Mutex::new(Vec::new());

impl Pin {
    /// From now on, and while this pin lives, memlive stops no thread by
    /// the pin's pid once the pinned process has ended: the stop of every
    /// thread for a heap walk, a pointer scan or a copy of memory, and the
    /// injection's stop of one, ask [`unstoppable`] right before they
    /// attach, and again once they hold the threads, which they let go at
    /// once if the process ended in between. Until it has ended, no other
    /// process can have its pid; and while a thread of it is held, the
    /// kernel cannot release it, so that what is then done by the pid is
    /// done to it. Without the guard, serve, which may run as root, could
    /// stop a process that had been given the pid of one that ended, and
    /// load the agent into it.
    pub fn guard(self: &Arc<Pin>) {
        let mut guards = GUARDS.lock().unwrap_or_else(|e| e.into_inner());
        guards.retain(|g| g.strong_count() > 0);
        guards.push(Arc::downgrade(self));
    }
}

/// Why the threads of process `pid` must not be stopped, if they must not:
/// a pin guards the pid (see [`Pin::guard`]), and the process it pins has
/// ended.
pub fn unstoppable(pid: u32) -> Option<String> {
    let guards = GUARDS.lock().unwrap_or_else(|e| e.into_inner());
    guards
        .iter()
        .filter_map(std::sync::Weak::upgrade)
        .any(|p| p.pid == pid && p.ended())
        .then(|| format!("process {pid} has ended, and another process may have its ID now"))
}

/// When process `pid` started, in clock ticks since boot (field 22 of its
/// stat file), and whether it still runs (it is neither a zombie nor dead).
fn started(pid: u32) -> Option<(u64, bool)> {
    start_of(&read_text(proc_path(pid, "stat")).ok()?)
}

/// How long ago process `pid` started, to the 10 ms in which the kernel counts
/// it. The time in which the computer slept counts too.
pub fn runs_for(pid: u32) -> Option<Duration> {
    let (start, _) = started(pid)?;
    // SAFETY: sysconf has no preconditions, and `now` is a valid, writable timespec.
    let (per_second, now) = unsafe {
        let mut now = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut now);
        (libc::sysconf(libc::_SC_CLK_TCK), now)
    };
    let per_second = u64::try_from(per_second).ok().filter(|&n| n > 0)?;
    let start = Duration::from_millis(start.checked_mul(1000)? / per_second);
    Some(Duration::new(now.tv_sec as u64, now.tv_nsec as u32).saturating_sub(start))
}

/// Whether `pid` runs in the kernel, with no program and no memory of its own.
pub fn is_kernel_thread(pid: u32) -> bool {
    const PF_KTHREAD: u64 = 0x0020_0000;
    read_text(proc_path(pid, "stat")).is_ok_and(|stat| flags_of(&stat).is_some_and(|flags| flags & PF_KTHREAD != 0))
}

/// Whether thread `tid` of process `pid` has begun to exit, or has exited:
/// once it has begun, it may have let go of the process's memory (see
/// [`memory_thread`]).
pub fn thread_exiting(pid: u32, tid: u32) -> bool {
    read_text(thread_path(pid, tid, "stat")).ok().is_none_or(|s| exiting(&s))
}

/// Whether process `pid` has memory to look at. It has none once every thread
/// of it has begun to exit.
pub fn has_memory(pid: u32) -> bool {
    !thread_exiting(pid, memory_thread(pid))
}

/// When thread `tid` of process `pid` started, in clock ticks since boot,
/// if it has not exited. A thread's id names it while it runs, and may name
/// another process once it has exited: if the thread has the same start
/// time after a call made by its id as before, the call reached it.
pub fn thread_started(pid: u32, tid: u32) -> Option<u64> {
    start_of(&read_text(thread_path(pid, tid, "stat")).ok()?).and_then(|(start, runs)| runs.then_some(start))
}

/// The start time (field 22) of the `stat` file of a process or thread in
/// /proc, and whether it still runs (it is neither a zombie nor dead).
fn start_of(stat: &str) -> Option<(u64, bool)> {
    // The fields after the name, which is in parentheses and may hold
    // spaces: the state is field 3.
    let f: Vec<&str> = stat.rsplit_once(')')?.1.split_whitespace().collect();
    Some((f.get(22 - 3)?.parse().ok()?, !matches!(*f.first()?, "Z" | "X")))
}

impl Pin {
    /// Waits up to `timeout` for the process to end, and says whether it
    /// has: the kernel makes a pidfd readable then. A pin by start time
    /// looks every 10 ms.
    pub fn wait(&self, timeout: Duration) -> bool {
        use std::os::fd::AsRawFd;
        match &self.by {
            Held::Descriptor(fd) => {
                let mut p = libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
                let ms = timeout.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32;
                // SAFETY: one pollfd, which outlives the call.
                unsafe { libc::poll(&mut p, 1, ms) > 0 }
            }
            Held::Start(_) => {
                let until = std::time::Instant::now() + timeout;
                loop {
                    if self.ended() {
                        return true;
                    }
                    let left = until.saturating_duration_since(std::time::Instant::now());
                    if left.is_zero() {
                        return false;
                    }
                    std::thread::sleep(left.min(Duration::from_millis(10)));
                }
            }
        }
    }

    /// The pidfd, which becomes readable when the process ends, to wait on
    /// with other descriptors; `None` for a pin by start time (a kernel
    /// before 5.3).
    pub fn fd(&self) -> Option<std::os::fd::BorrowedFd<'_>> {
        use std::os::fd::AsFd;
        match &self.by {
            Held::Descriptor(fd) => Some(fd.as_fd()),
            Held::Start(_) => None,
        }
    }
}

impl std::fmt::Debug for Pin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let by = match &self.by {
            Held::Descriptor(_) => "pidfd",
            Held::Start(_) => "start time",
        };
        f.debug_struct("Pin").field("pid", &self.pid).field("by", &by).field("owner", &self.owner).finish()
    }
}

/// Whether process `pid` has ended or is ending: gone, a zombie, killed
/// (SIGKILL pending), or with the exit of every thread begun. A program
/// killed while memlive had its threads stopped is still tearing its memory
/// down for a while after they resume, and reads of its memory fail
/// meanwhile, which says nothing of the memory.
pub fn is_ending(pid: u32) -> bool {
    let killed = |status: &str| {
        status
            .lines()
            .filter_map(|l| l.strip_prefix("SigPnd:").or_else(|| l.strip_prefix("ShdPnd:")))
            .any(|m| u64::from_str_radix(m.trim(), 16).is_ok_and(|m| m & (1 << (libc::SIGKILL - 1)) != 0))
    };
    !is_alive(pid) || read_text(format!("/proc/{pid}/status")).is_ok_and(|s| killed(&s)) || every_thread_exiting(pid)
}

/// Whether every thread of process `pid` has begun to exit. A main thread
/// that called `pthread_exit` has begun for good while the others run on:
/// their own files are read then.
fn every_thread_exiting(pid: u32) -> bool {
    read_text(proc_path(pid, "stat")).is_ok_and(|s| exiting(&s)) && other_thread(pid, |s| !exiting(s)).is_none()
}

/// Reads the first byte of the first readable mapping with
/// `process_vm_readv`, to find out whether memory contents are accessible.
/// That needs ptrace *attach* access, which Yama `ptrace_scope=1` grants only
/// for descendants (or root), unlike the maps and pagemap files. By the id
/// of a thread that holds the memory (see [`memory_thread`]); only whether
/// the read works is kept, not the byte.
pub fn can_read_memory(pid: u32) -> Result<()> {
    let MapsRead::Live(vmas) = read_maps(pid)? else { bail!("process is gone") };
    let vma = vmas
        .iter()
        .find(|v| v.perms.read && v.name.as_deref() != Some("[vvar]") && v.name.as_deref() != Some("[vsyscall]"))
        .context("no readable mapping")?;
    let mut byte = [0u8; 1];
    let local = libc::iovec { iov_base: byte.as_mut_ptr().cast(), iov_len: 1 };
    let remote = libc::iovec { iov_base: vma.start as *mut libc::c_void, iov_len: 1 };
    let tid = memory_thread(pid);
    // SAFETY: both iovecs describe valid memory of length 1; the remote one
    // is only interpreted by the kernel in the target's address space.
    let n = unsafe { libc::process_vm_readv(tid as libc::pid_t, &local, 1, &remote, 1, 0) };
    crate::rest::touched();
    if n == 1 { Ok(()) } else { Err(io::Error::last_os_error().into()) }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// `leader-exits`, or another program a test starts, killed and reaped
    /// however the test ends: the first's other thread rests for ever.
    pub(crate) struct LeaderExits(pub(crate) std::process::Child);

    impl Drop for LeaderExits {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    impl LeaderExits {
        /// Started, once it is ready; `None` where it was not built.
        pub(crate) fn start() -> Option<LeaderExits> {
            use std::io::BufRead;
            let program = mlv_testkit::programs::leader_exits()?;
            let mut child = LeaderExits(
                std::process::Command::new(program)
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::piped())
                    .spawn()
                    .expect("starting leader-exits"),
            );
            let mut line = String::new();
            std::io::BufReader::new(child.0.stdout.take().unwrap()).read_line(&mut line).unwrap();
            assert_eq!(line, "ready\n");
            Some(child)
        }

        /// Ends its main thread, and waits until that thread is a zombie,
        /// the process running on.
        pub(crate) fn end_main_thread(&mut self) {
            use std::io::Write;
            let pid = self.0.id();
            self.0.stdin.take().unwrap().write_all(b"end\n").unwrap();
            let zombie = || read_text(proc_path(pid, "stat")).is_ok_and(|s| s.contains(") Z "));
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while !zombie() {
                assert!(std::time::Instant::now() < deadline, "the main thread did not end");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    /// The words of a 32-bit program are shorter, and its kinds the same.
    #[test]
    fn the_kernel_tells_a_program_where_the_vdso_is() {
        let long = |words: &[u64]| AtStart::by(&words.iter().flat_map(|w| w.to_ne_bytes()).collect::<Vec<u8>>());
        let short = |words: &[u32]| AtStart::by(&words.iter().flat_map(|w| w.to_ne_bytes()).collect::<Vec<u8>>());
        let loaded = |vdso| AtStart { vdso, loading: false };
        assert_eq!(long(&[33, 0x7ffc_1234_5000, 16, 5, 0, 0]), loaded(Some(0x7ffc_1234_5000)));
        assert_eq!(short(&[32, 0xf7f0_0550, 33, 0xf7f0_0000, 0, 0]), loaded(Some(0xf7f0_0000)));
        assert_eq!((long(&[16, 33, 0, 0]), long(&[])), (loaded(None), loaded(None)));
        assert_eq!(long(&[0, 0]), AtStart { vdso: None, loading: true });
        let pid = std::process::id();
        let Ok(MapsRead::Live(vmas)) = read_maps(pid) else { panic!("this program has mappings") };
        let vdso = vmas.iter().find(|v| v.name.as_deref() == Some("[vdso]")).map(|v| v.start);
        assert_eq!(at_start(pid), loaded(vdso));
    }

    /// A list of mappings is read whole or not at all. The kernel ends it
    /// early, without an error, when the program exits while it is read, or
    /// executes another one, whose own list is read then.
    #[test]
    fn a_list_of_mappings_cut_short_is_not_taken_for_whole() {
        use std::io::{Read, Write};
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        let wait = |what: &str, done: &dyn Fn() -> bool| {
            while !done() {
                assert!(std::time::Instant::now() < deadline, "{what}");
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        for (line, then) in [("", "runs on"), ("exit\n", "exits"), ("exec sleep 1000\n", "executes another")] {
            for file in ["maps", "smaps"] {
                let mut command = std::process::Command::new("sh");
                command.args(["-c", "read line; eval \"$line\"; read line"]).stdin(std::process::Stdio::piped());
                let mut child = LeaderExits(command.spawn().expect("starting sh"));
                let pid = child.0.id();
                let state = |c: &str| read_text(proc_path(pid, "stat")).is_ok_and(|s| s.contains(&format!(") {c} ")));
                wait("sh waits for its line", &|| {
                    state("S") && std::env::current_exe().is_ok_and(|test| read_exe(pid).is_some_and(|exe| exe != test))
                });
                let sh = read_exe(pid);
                let all = read_text(proc_path(pid, file)).unwrap();
                // The start of the list, then the rest once the program did
                // what the line says.
                let list = fs::File::open(proc_path(pid, file)).unwrap();
                let mut start = vec![0; 100];
                (&list).read_exact(&mut start).unwrap();
                child.0.stdin.as_mut().unwrap().write_all(line.as_bytes()).unwrap();
                match then {
                    "exits" => wait("sh exits", &|| state("Z")),
                    "executes another" => wait("sh executes sleep", &|| state("S") && read_exe(pid) != sh),
                    _ => {}
                }
                // smaps also says how much memory each mapping takes, and that depends on
                // the other processes that map the file: only the mappings are compared.
                let mappings = |list: &str| -> Vec<String> {
                    let starts = |line: &&str| line.split(' ').next().is_some_and(|word| word.contains('-'));
                    list.lines().filter(starts).map(str::to_string).collect()
                };
                let all = mappings(&all);
                let read = rest_if_whole(&list, start).unwrap().map(into_text);
                let expected = (then == "runs on").then(|| all.clone());
                assert_eq!(read.map(|list| mappings(&list)), expected, "{file} of a program that {then}");
                // Read from here on: what the process maps now.
                let now = read_list(pid, file).unwrap();
                match then {
                    "runs on" => assert_eq!(mappings(&now), all),
                    "exits" => assert_eq!(now, ""),
                    _ => assert!(mappings(&now) != all && now.contains("[stack]"), "{now}"),
                }
            }
        }
    }

    /// A process whose main thread ended while another runs on has the main
    /// thread's files in /proc given to root, its memory being gone,
    /// whatever the process runs as. Its owner is read through the other
    /// thread, and it has not come to run as another user.
    #[test]
    fn a_main_thread_that_ended_leaves_the_owner_as_it_was() {
        use std::os::unix::fs::MetadataExt;
        let Some(mut child) = LeaderExits::start() else { return };
        let pid = child.0.id();
        // SAFETY: geteuid has no preconditions.
        let me = unsafe { libc::geteuid() };
        let pin = Pin::new(pid).expect("pinning leader-exits");
        assert_eq!(pin.owner(), Some(me));
        child.end_main_thread();
        assert_eq!(fs::metadata(proc_path(pid, "stat")).unwrap().uid(), 0, "the main thread's files are root's");
        assert_eq!((owner(pid), pin.changed_owner(), pin.ended()), (Some(me), false, false));
    }

    /// A process whose main thread ended while another runs on is alive and
    /// not ending, though that thread is a zombie whose flags say it has
    /// begun to exit; once killed, it is ending.
    #[test]
    fn a_main_thread_that_ended_leaves_the_process_running() {
        let Some(mut child) = LeaderExits::start() else { return };
        let pid = child.0.id();
        child.end_main_thread();
        assert!(read_text(proc_path(pid, "stat")).is_ok_and(|s| exiting(&s)), "the main thread has begun to exit");
        assert!(is_alive(pid) && !is_ending(pid), "the process runs on");
        child.0.kill().unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !is_ending(pid) {
            assert!(std::time::Instant::now() < deadline, "the killed process is not ending");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// A process whose main thread ended while another runs on is read
    /// through the other thread, whose files in /proc show the memory that
    /// the main thread's no longer do: its mappings, what they use, its
    /// memory counters, its executable and arguments, its page map, and
    /// the memory itself, by that thread's id.
    #[test]
    fn a_main_thread_that_ended_leaves_the_memory_readable_through_another() {
        use mlv_core::memory::MemoryReader;
        let Some(mut child) = LeaderExits::start() else { return };
        let pid = child.0.id();
        child.end_main_thread();
        assert_eq!(read_text(proc_path(pid, "maps")).unwrap(), "", "the main thread's maps are empty");
        assert_eq!(read_status(pid).unwrap().counters.rss, 0, "the main thread's status has no counters");
        let tid = memory_thread(pid);
        assert_ne!(tid, pid, "another thread shows the memory");
        assert_eq!(memory_file(pid, "maps"), PathBuf::from(format!("/proc/{pid}/task/{tid}/maps")));
        let MapsRead::Live(maps) = read_maps(pid).unwrap() else { panic!("no mappings read") };
        assert!(!read_smaps(pid).unwrap().is_empty(), "no usage read");
        assert!(read_memory_status(pid).unwrap().counters.rss > 0, "no counters read");
        let exe = read_exe(pid).expect("the executable");
        assert!(inspect(pid).unwrap().cmdline.ends_with("leader-exits"), "the arguments");
        // The executable's first mapping starts with its ELF header.
        let first = maps.iter().find(|v| v.offset == 0 && v.name.as_deref() == exe.to_str()).expect("a header");
        let mut magic = [0u8; 4];
        assert_eq!(crate::ProcessMemory::new(pid).read(first.start, &mut magic), Ok(4));
        assert_eq!(&magic, b"\x7fELF");
        let stack = maps.iter().find(|v| v.name.as_deref() == Some("[stack]")).expect("a stack");
        let mut runs = Vec::new();
        crate::pagemap::PageScanner::open(pid).unwrap().scan(stack.start, stack.end, 0, &mut runs).unwrap();
        let present = |r: &&mlv_core::pages::PageRun| r.flags.has(mlv_core::pages::PageFlags::PRESENT);
        assert!(runs.iter().any(|r| present(&r)), "the stack has pages in RAM: {runs:?}");
    }

    /// A process lets go of its memory as it ends, a moment before anything says
    /// that it has: its status then has no counters. Read as zeros, they would be
    /// the last that is known of its memory.
    #[test]
    fn a_process_that_ended_has_no_memory_counters() {
        let mut child = std::process::Command::new("true").spawn().expect("starting true");
        let pid = child.id();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while read_status(pid).expect("its status").state != 'Z' {
            assert!(std::time::Instant::now() < deadline, "it did not end");
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(read_status(pid).unwrap().counters.rss, 0);
        assert!(read_memory_status(pid).is_err(), "counters of memory that is gone");
        child.wait().unwrap();
    }

    /// A pin says when its process ends and when its pid is free again,
    /// by its pidfd and by the start time an older kernel leaves it.
    #[test]
    fn a_pin_says_when_its_process_ended_and_left_its_pid() {
        let mut child = std::process::Command::new("sleep").arg("1000").spawn().expect("starting sleep");
        let pid = child.id();
        let pin = Pin::new(pid).expect("pinning sleep");
        assert!(matches!(pin.by, Held::Descriptor(_)), "this kernel has pidfds");
        let (start, running) = started(pid).expect("the start time of sleep");
        assert!(running);
        let by_start = Pin::by(pid, Held::Start(start));
        for p in [&pin, &by_start] {
            assert_eq!((p.pid(), p.ended(), p.holds()), (pid, false, true));
        }
        // Killed, and not reaped yet: ended, and its pid still its own.
        child.kill().unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !pin.ended() {
            assert!(std::time::Instant::now() < deadline, "the pin did not see sleep end");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        for p in [&pin, &by_start] {
            assert_eq!((p.ended(), p.holds()), (true, true));
        }
        // Reaped: the pid names no process of its own any more.
        child.wait().unwrap();
        for p in [&pin, &by_start] {
            assert_eq!((p.ended(), p.holds()), (true, false));
        }
        // A later process with that pid is not the one pinned: one that
        // started three of the start time's ticks (10 ms each) after sleep.
        // Not this test's own process, which may have started in the tick
        // sleep did.
        std::thread::sleep(std::time::Duration::from_millis(30));
        let mut next = std::process::Command::new("sleep").arg("1000").spawn().expect("starting sleep");
        let later = Pin::by(next.id(), Held::Start(start));
        let seen = (later.ended(), later.holds());
        next.kill().unwrap();
        next.wait().unwrap();
        assert_eq!(seen, (true, false));
        // No such process; a thread that does not lead its process.
        assert_eq!(Pin::new(u32::MAX >> 1).err().and_then(|e| e.raw_os_error()), Some(libc::ESRCH));
        let (tid_tx, tid_rx) = std::sync::mpsc::channel();
        let (done, wait) = std::sync::mpsc::channel::<()>();
        let thread = std::thread::spawn(move || {
            // SAFETY: gettid has no preconditions.
            tid_tx.send(unsafe { libc::gettid() } as u32).unwrap();
            let _ = wait.recv();
        });
        let tid = tid_rx.recv().unwrap();
        let refused = Pin::new(tid).err().and_then(|e| e.raw_os_error());
        assert!(matches!(refused, Some(libc::EINVAL | libc::ENOENT)), "{refused:?}");
        drop(done);
        thread.join().unwrap();
    }

    #[test]
    fn children_are_found_under_the_thread_that_started_them() {
        let mut child = std::process::Command::new("sleep").arg("10").spawn().expect("starting sleep");
        let me = std::process::id();
        // This test runs in a thread of its own, which is the child's parent.
        let threads = read_threads(me).expect("reading our threads");
        let found = read_children(me, threads.keys().copied());
        let _ = child.kill();
        let _ = child.wait();
        assert!(found.iter().any(|(pid, name)| *pid == child.id() && &**name == "sleep"), "{found:?}");
    }
}
