//! Reading one target process from `/proc`.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use mv_core::Vma;

use crate::parse::{Status, parse_maps, parse_smaps, parse_status};
use mv_core::VmaUsage;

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
             (run mviewer as that user, or with sudo)"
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
/// mviewer counts in pages of 4 KiB (`mv_core::pages::PAGE_SIZE`)
/// throughout; on a kernel with larger pages, as some ARM kernels use (16 or
/// 64 KiB), it does not watch programs. Replaying recordings works anywhere.
pub fn check_page_size() -> Result<()> {
    // SAFETY: sysconf has no preconditions.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if size != mv_core::pages::PAGE_SIZE as libc::c_long {
        bail!(
            "this kernel uses pages of {} KiB, and mviewer counts in pages of 4 KiB: it cannot watch programs here \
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

/// Thread ids and names from `/proc/<pid>/task/*/comm`. Threads that exit
/// while we are listing are skipped silently.
pub fn read_threads(pid: u32) -> Result<BTreeMap<u32, Arc<str>>> {
    let dir = fs::read_dir(proc_path(pid, "task")).map_err(|e| explain(pid, "task", e))?;
    let mut threads = BTreeMap::new();
    for entry in dir.flatten() {
        let Some(tid) = entry.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
        if let Ok(comm) = read_text(entry.path().join("comm")) {
            threads.insert(tid, Arc::from(comm.trim_end()));
        }
    }
    Ok(threads)
}

/// Most threads whose children one call of [`read_children`] reads.
pub const MAX_CHILD_LISTS: usize = 512;

/// The child processes of `pid` that are still there (zombies included),
/// with their names. The kernel lists a child under the thread that
/// created it, in `/proc/<pid>/task/<tid>/children`, so the lists of all
/// `threads` are read: a few microseconds each, and at most
/// [`MAX_CHILD_LISTS`] of them, the main thread's first. A child whose
/// creating thread exited is listed under another thread of the process.
pub fn read_children(pid: u32, threads: impl IntoIterator<Item = u32>) -> Vec<(u32, Arc<str>)> {
    let mut tids: Vec<u32> = threads.into_iter().filter(|&t| t != pid).take(MAX_CHILD_LISTS - 1).collect();
    tids.insert(0, pid);
    let mut children: Vec<u32> = Vec::new();
    for tid in tids {
        let Ok(text) = read_text(format!("/proc/{pid}/task/{tid}/children")) else { continue };
        children.extend(text.split_ascii_whitespace().filter_map(|s| s.parse::<u32>().ok()));
    }
    children.sort_unstable();
    children.dedup();
    children
        .into_iter()
        .map(|c| {
            let comm = read_text(proc_path(c, "comm")).unwrap_or_default();
            (c, Arc::from(comm.trim_end()))
        })
        .collect()
}

/// Whether the process still exists as something other than a zombie.
pub fn is_alive(pid: u32) -> bool {
    match read_status(pid) {
        Ok(st) => !matches!(st.state, 'Z' | 'X'),
        Err(_) => false,
    }
}

/// A process held by a pidfd (Linux 5.3 on): a file descriptor that names
/// the process itself, not its pid. Once the process has ended and its
/// parent has reaped it, another process may get the pid, and reading
/// `/proc/PID` then reads that one; the pidfd still names the process that
/// ended, and says it has. Its descriptor can be waited on with others
/// (`poll`): it becomes readable when the process ends.
#[derive(Debug)]
pub struct Pin(OwnedFd);

impl Pin {
    /// Pins the process that has `pid` now.
    pub fn new(pid: u32) -> io::Result<Pin> {
        // SAFETY: pidfd_open takes a pid and flags, and returns a new
        // descriptor or -1.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::c_long, 0 as libc::c_long) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a descriptor just opened, which nothing else owns.
        Ok(Pin(unsafe { OwnedFd::from_raw_fd(fd as i32) }))
    }

    /// Whether the process has ended: every thread of it has exited. Until
    /// then no other process can have its pid, so that what was read of
    /// `/proc/PID` before this says false was the pinned process's.
    pub fn ended(&self) -> bool {
        self.wait(Duration::ZERO)
    }

    /// Waits up to `timeout` for the process to end, and says whether it
    /// has: the kernel makes the pidfd readable then.
    pub fn wait(&self, timeout: Duration) -> bool {
        let mut fd = libc::pollfd { fd: self.0.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        let ms = timeout.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32;
        // SAFETY: one pollfd, which outlives the call.
        unsafe { libc::poll(&mut fd, 1, ms) > 0 && fd.revents & libc::POLLIN != 0 }
    }
}

impl AsFd for Pin {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

/// Whether process `pid` has ended or is ending: gone, a zombie, killed
/// (SIGKILL pending), or with its exit begun. A program killed while mviewer
/// had its threads stopped is still tearing its memory down for a while after
/// they resume, and reads of its memory fail meanwhile, which says nothing of
/// the memory.
pub fn is_ending(pid: u32) -> bool {
    const PF_EXITING: u64 = 0x4;
    let killed = |status: &str| {
        status
            .lines()
            .filter_map(|l| l.strip_prefix("SigPnd:").or_else(|| l.strip_prefix("ShdPnd:")))
            .any(|m| u64::from_str_radix(m.trim(), 16).is_ok_and(|m| m & (1 << (libc::SIGKILL - 1)) != 0))
    };
    let exiting = |stat: &str| {
        stat.rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().nth(6)?.parse::<u64>().ok())
            .is_some_and(|flags| flags & PF_EXITING != 0)
    };
    !is_alive(pid)
        || read_text(format!("/proc/{pid}/status")).is_ok_and(|s| killed(&s))
        || read_text(format!("/proc/{pid}/stat")).is_ok_and(|s| exiting(&s))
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
    if n == 1 { Ok(()) } else { Err(io::Error::last_os_error().into()) }
}

#[cfg(test)]
mod tests {
    use super::*;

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
