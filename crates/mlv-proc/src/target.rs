//! Reading one target process from `/proc`.

use std::collections::BTreeMap;
use std::fs;
use std::io;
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
    let bytes = fs::read(path)?;
    Ok(String::from_utf8(bytes).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
}

fn proc_path(pid: u32, file: &str) -> PathBuf {
    PathBuf::from(format!("/proc/{pid}/{file}"))
}

/// Explains an I/O error from `/proc/<pid>/...` in terms of what the user
/// can do about it.
fn explain(pid: u32, file: &str, err: io::Error) -> anyhow::Error {
    match err.kind() {
        io::ErrorKind::NotFound => anyhow!("no process with pid {pid}"),
        io::ErrorKind::PermissionDenied => anyhow!(
            "permission denied reading /proc/{pid}/{file}: the process belongs to another user \
             (run memlive as that user, or with sudo)"
        ),
        _ => anyhow!(err).context(format!("reading /proc/{pid}/{file}")),
    }
}

pub fn read_status(pid: u32) -> Result<Status> {
    let text = read_text(proc_path(pid, "status")).map_err(|e| explain(pid, "status", e))?;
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
            "this kernel uses pages of {} KiB, and memlive counts in pages of 4 KiB: it cannot watch programs here \
             (replaying recordings works)",
            size / 1024
        );
    }
    Ok(())
}

pub fn inspect(pid: u32) -> Result<TargetInfo> {
    let status = read_status(pid)?;
    if status.tgid != 0 && status.tgid != pid {
        bail!("{pid} is a thread of process {}; attach to the process instead", status.tgid);
    }
    let maps = read_text(proc_path(pid, "maps")).map_err(|e| explain(pid, "maps", e))?;
    if maps.trim().is_empty() && !matches!(status.state, 'Z' | 'X') {
        bail!("{pid} ({}) is a kernel thread and has no user address space", status.name);
    }
    let cmdline = fs::read(proc_path(pid, "cmdline"))
        .map(|raw| {
            raw.split(|&b| b == 0)
                .filter(|a| !a.is_empty())
                .map(|a| String::from_utf8_lossy(a).into_owned())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default();
    let exe = fs::read_link(proc_path(pid, "exe")).ok();
    Ok(TargetInfo { pid, name: status.name, cmdline, exe })
}

pub fn read_maps(pid: u32) -> Result<MapsRead> {
    match read_text(proc_path(pid, "maps")) {
        Ok(text) if text.trim().is_empty() => Ok(MapsRead::Gone),
        Ok(text) => parse_maps(&text).map(MapsRead::Live),
        Err(e) if matches!(e.raw_os_error(), Some(libc::ESRCH) | Some(libc::ENOENT)) => Ok(MapsRead::Gone),
        Err(e) => Err(explain(pid, "maps", e)),
    }
}

pub fn read_smaps(pid: u32) -> Result<Vec<VmaUsage>> {
    let text = read_text(proc_path(pid, "smaps")).map_err(|e| explain(pid, "smaps", e))?;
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
fn read_small(path: &str, buf: &mut [u8]) -> io::Result<usize> {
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
    let n = read_small(&format!("/proc/{pid}/task/{tid}/comm"), &mut buf).ok()?;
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

fn parse_pids(text: &[u8]) -> Vec<u32> {
    text.split(|b| b.is_ascii_whitespace()).filter_map(|w| std::str::from_utf8(w).ok()?.parse().ok()).collect()
}

/// The name of process `pid` (`/proc/<pid>/comm`), empty if it has gone.
pub fn read_name(pid: u32) -> Arc<str> {
    let mut buf = [0u8; 64];
    let n = read_small(&format!("/proc/{pid}/comm"), &mut buf).unwrap_or(0);
    Arc::from(String::from_utf8_lossy(&buf[..n]).trim_end())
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
        Ok(st) if dead(st.state) => another_thread(pid, |stat| !thread_state(stat).is_some_and(dead)),
        Ok(_) => true,
        Err(_) => false,
    }
}

/// Whether a thread of process `pid` other than its main one has a `stat`
/// file in /proc whose text `is` holds for.
fn another_thread(pid: u32, is: impl Fn(&str) -> bool) -> bool {
    let Ok(threads) = fs::read_dir(proc_path(pid, "task")) else { return false };
    let main = pid.to_string();
    threads
        .flatten()
        .filter(|t| t.file_name().to_str() != Some(main.as_str()))
        .any(|t| read_text(t.path().join("stat")).is_ok_and(|s| is(&s)))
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
    /// [`owner`]); `None` if they could not be read.
    pub fn owner(&self) -> Option<u32> {
        self.owner
    }

    /// Whether the process, which has not ended, is now another user's
    /// than when it was pinned: its files in /proc have another owner (see
    /// [`owner`]), executing a set-user-ID program, say, or making itself
    /// undumpable. Once seen, it stays so, also if the owner changes back.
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
        use std::os::fd::AsRawFd;
        match &self.by {
            Held::Descriptor(fd) => {
                // Signal 0 sends nothing: the kernel only looks the process
                // up, and fails with ESRCH once it is gone.
                // SAFETY: a plain system call, with no signal information.
                let sent = unsafe {
                    libc::syscall(
                        libc::SYS_pidfd_send_signal,
                        fd.as_raw_fd() as libc::c_long,
                        0 as libc::c_long,
                        std::ptr::null::<libc::siginfo_t>(),
                        0 as libc::c_long,
                    )
                };
                // EPERM: it is there, and this process may not signal it.
                sent == 0 || io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
            }
            Held::Start(start) => matches!(started(self.pid), Some((s, _)) if s == *start),
        }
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
/// to exit: `PF_EXITING` in its flags, the field after the terminal's
/// foreground process group.
fn exiting(stat: &str) -> bool {
    const PF_EXITING: u64 = 0x4;
    stat.rsplit_once(')')
        .and_then(|(_, rest)| rest.split_whitespace().nth(6)?.parse::<u64>().ok())
        .is_some_and(|flags| flags & PF_EXITING != 0)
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
        .then(|| format!("process {pid} has ended, and its pid may name another process"))
}

/// When process `pid` started, in clock ticks since boot (field 22 of its
/// stat file), and whether it still runs (it is neither a zombie nor dead).
fn started(pid: u32) -> Option<(u64, bool)> {
    let stat = read_text(proc_path(pid, "stat")).ok()?;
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
    read_text(proc_path(pid, "stat")).is_ok_and(|s| exiting(&s)) && !another_thread(pid, |s| !exiting(s))
}

/// Reads the first byte of the first readable mapping with
/// `process_vm_readv`, to find out whether memory contents are accessible.
/// That needs ptrace *attach* access, which Yama `ptrace_scope=1` grants only
/// for descendants (or root), unlike the maps and pagemap files.
pub fn can_read_memory(pid: u32) -> Result<()> {
    let MapsRead::Live(vmas) = read_maps(pid)? else { bail!("process is gone") };
    let vma = vmas
        .iter()
        .find(|v| v.perms.read && v.name.as_deref() != Some("[vvar]") && v.name.as_deref() != Some("[vsyscall]"))
        .context("no readable mapping")?;
    let mut byte = [0u8; 1];
    let local = libc::iovec { iov_base: byte.as_mut_ptr().cast(), iov_len: 1 };
    let remote = libc::iovec { iov_base: vma.start as *mut libc::c_void, iov_len: 1 };
    // SAFETY: both iovecs describe valid memory of length 1; the remote one
    // is only interpreted by the kernel in the target's address space.
    let n = unsafe { libc::process_vm_readv(pid as libc::pid_t, &local, 1, &remote, 1, 0) };
    crate::rest::touched();
    if n == 1 { Ok(()) } else { Err(io::Error::last_os_error().into()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `leader-exits`, killed and reaped however the test ends: its other
    /// thread rests for ever.
    struct LeaderExits(std::process::Child);

    impl Drop for LeaderExits {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    impl LeaderExits {
        /// Started, once it is ready; `None` where it was not built.
        fn start() -> Option<LeaderExits> {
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
        fn end_main_thread(&mut self) {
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
