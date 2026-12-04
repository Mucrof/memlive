//! How the target ended.
//!
//! Only a parent learns from `wait` how its child ended, and mviewer is the
//! parent of a program only when it launched it. Of a process it attached
//! to, it reads the status where the kernel lets others read it:
//!
//! - while the process is a zombie (ended, and its parent has not reaped it
//!   yet), in the last field of `/proc/PID/stat` (Linux 3.5 on), which a
//!   parent that reaps at once leaves no time to read;
//! - once its parent has reaped it, through a pidfd (a file descriptor that
//!   names the process) opened while it ran: from Linux 6.15 on, the kernel
//!   keeps the status for whoever holds one, and gives it with the
//!   `PIDFD_GET_INFO` ioctl and `PIDFD_INFO_EXIT` (the ioctl came in 6.13,
//!   without it);
//! - as root, from eBPF (mv-trace): the status each of its threads ends
//!   with, the last one's being the process's (the `sched_process_exit`
//!   tracepoint says which thread is the last from Linux 6.16 on), and
//!   whether the out-of-memory killer chose it, which no status tells apart
//!   from `kill -9`.
//!
//! The pidfd also says when the process has ended, by becoming readable, so
//! that the poller learns it at once, and it cannot name another process
//! that took the same pid since.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use mv_core::ExitInfo;

/// How long the poller waits for eBPF's word on the target's last thread
/// once the process has ended: the tracer reads its records every 10 ms,
/// later when it has a backlog.
const TRACED_WAIT: Duration = Duration::from_secs(2);

/// Without the tracepoint's word on which thread is the last (before Linux
/// 6.16), how long the poller lets the tracer read what the threads sent.
const TRACED_GRACE: Duration = Duration::from_millis(150);

/// How long the poller waits for the parent of an ended process to reap
/// it, when its status is not readable while it is a zombie.
const REAP_WAIT: Duration = Duration::from_secs(1);

/// What eBPF told of the target's end.
#[derive(Clone, Copy, Debug, Default)]
struct Notes {
    /// eBPF reports how the target's threads end: `Some(true)` when the
    /// tracepoint says which is the last.
    traced: Option<bool>,
    /// The status the latest of its threads to end exited with.
    status: Option<i32>,
    /// That thread was the process's last, so `status` is the process's.
    last: bool,
    /// The out-of-memory killer chose it.
    oom: bool,
}

/// How a process ends, watched from when mviewer started collecting from
/// it: shared by the poller, which reads it once the process has ended,
/// and the tracer, which fills in what eBPF says.
#[derive(Debug)]
pub struct ExitWatch {
    pid: u32,
    /// The process's pidfd, for one mviewer did not launch, or why there
    /// is none.
    pidfd: Result<OwnedFd, String>,
    notes: Mutex<Notes>,
}

impl ExitWatch {
    /// For a process mviewer attached to: opens its pidfd now, while it
    /// runs, so that the kernel keeps its status for mviewer.
    pub fn attached(pid: u32) -> ExitWatch {
        ExitWatch { pid, pidfd: pidfd_open(pid), notes: Mutex::default() }
    }

    /// For a program mviewer launched, whose status `wait` gives: only what
    /// eBPF adds to it.
    pub fn launched(pid: u32) -> ExitWatch {
        ExitWatch { pid, pidfd: Err("mviewer started it".into()), notes: Mutex::default() }
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    fn notes(&self) -> Notes {
        *self.notes.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn update(&self, f: impl FnOnce(&mut Notes)) {
        f(&mut self.notes.lock().unwrap_or_else(|e| e.into_inner()));
    }

    /// eBPF reports how the target's threads end; `knows_last`: it also
    /// says which thread is the last.
    pub fn set_traced(&self, knows_last: bool) {
        self.update(|n| n.traced = Some(knows_last));
    }

    /// A thread of the target ended with `status` (as `wait` reports it);
    /// `last`: it was the process's last.
    pub fn note_status(&self, status: i32, last: bool) {
        self.update(|n| {
            n.status = Some(status);
            n.last |= last;
        });
    }

    /// The out-of-memory killer chose the target.
    pub fn note_oom(&self) {
        self.update(|n| n.oom = true);
    }

    /// The status eBPF saw the process's last thread end with, once it
    /// has.
    pub fn traced_status(&self) -> Option<i32> {
        let n = self.notes();
        n.status.filter(|_| n.last)
    }

    /// Whether the process has ended, when its pidfd can say it.
    pub fn ended(&self) -> Option<bool> {
        let fd = self.pidfd.as_ref().ok()?;
        Some(poll_in(fd, 0))
    }

    /// Waits up to `timeout` for the process to end, and says whether it
    /// did; without a pidfd, sleeps `timeout` and says no.
    pub fn wait(&self, timeout: Duration) -> bool {
        match &self.pidfd {
            Ok(fd) => poll_in(fd, timeout.as_millis().min(i32::MAX as u128) as i32),
            Err(_) => {
                std::thread::sleep(timeout);
                false
            }
        }
    }

    /// How the process ended, once it has. `waited` is the status `wait`
    /// gave for a launched program. Without it, the status comes from eBPF
    /// when it said which thread was the last, else from the kernel (the
    /// zombie's, or the pidfd's once reaped), else from the thread eBPF saw
    /// end last. When the status cannot be known, says why.
    pub fn info(&self, waited: Option<i32>) -> (ExitInfo, Option<String>) {
        let notes = self.traced_notes();
        let (status, why) = match (waited, notes) {
            (Some(s), _) => (Some(s), None),
            (None, Notes { status: Some(s), last: true, .. }) => (Some(s), None),
            (None, _) => match self.kernel_status() {
                Ok(s) => (Some(s), None),
                Err(_) if notes.status.is_some() => (notes.status, None),
                Err(why) => (None, Some(why)),
            },
        };
        let mut info = status.map(ExitInfo::from_wait_status).unwrap_or_default();
        info.oom_killed = notes.oom;
        (info, why)
    }

    /// What eBPF said, once it has read the records of the target's last
    /// thread (the out-of-memory killer's comes before them), or once it
    /// had the time to.
    fn traced_notes(&self) -> Notes {
        let start = Instant::now();
        loop {
            let n = self.notes();
            let waited = start.elapsed();
            let done = match n.traced {
                None => true,
                Some(true) => n.last || waited >= TRACED_WAIT,
                Some(false) => waited >= TRACED_GRACE,
            };
            if done {
                return n;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// The status as the kernel keeps it for others: the zombie's, or,
    /// once its parent reaped it, the pidfd's. Waits up to [`REAP_WAIT`]
    /// for the reaping. Says why it is unknown otherwise.
    fn kernel_status(&self) -> Result<i32, String> {
        let deadline = Instant::now() + REAP_WAIT;
        loop {
            if let Some(status) = zombie_status(self.pid) {
                return Ok(status);
            }
            let fd = self.pidfd.as_ref().map_err(|why| format!("no pidfd could name it ({why})"))?;
            match pidfd_exit_status(fd) {
                Ok(Some(status)) => return Ok(status),
                // Not reaped yet.
                Ok(None) => {}
                Err(e) => {
                    return Err(format!(
                        "its parent reaped it before mviewer could read its status, and this kernel keeps it for \
                         no one else ({}; Linux 6.15 keeps it for whoever holds a pidfd of it)",
                        explain(&e)
                    ));
                }
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "its parent had not reaped it after {} s, and its status could not be read meanwhile",
                    REAP_WAIT.as_secs()
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// `pidfd_open(pid, 0)`: a descriptor that names the process for as long
/// as it is open.
fn pidfd_open(pid: u32) -> Result<OwnedFd, String> {
    // SAFETY: a system call with integer arguments.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    if fd < 0 {
        return Err(explain(&io::Error::last_os_error()));
    }
    // SAFETY: the kernel just made the descriptor, and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

/// Whether `fd` is readable within `timeout_ms`: a pidfd is once its
/// process has ended (all its threads), and stays so.
fn poll_in(fd: &OwnedFd, timeout_ms: i32) -> bool {
    let mut p = libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    // SAFETY: one valid pollfd.
    let n = unsafe { libc::poll(&mut p, 1, timeout_ms) };
    n > 0 && p.revents & (libc::POLLIN | libc::POLLHUP) != 0
}

fn explain(e: &io::Error) -> String {
    match e.raw_os_error() {
        Some(libc::ENOSYS) => "the kernel has no pidfd (Linux 5.3 brought them)".into(),
        Some(libc::ENOTTY) => "the kernel has no PIDFD_GET_INFO".into(),
        Some(libc::ESRCH) => "no process has that pid any more".into(),
        _ => e.to_string(),
    }
}

/// `struct pidfd_info` as Linux 6.13 published it (`PIDFD_INFO_SIZE_VER0`),
/// whose last field became the exit status in 6.15: later fields are left
/// out, which the kernel allows.
#[repr(C)]
#[derive(Default)]
struct PidfdInfo {
    mask: u64,
    cgroupid: u64,
    ids: [u32; 11],
    exit_code: i32,
}

const PIDFD_INFO_EXIT: u64 = 1 << 3;

/// `_IOWR(0xFF, 11, struct pidfd_info)`, with the size of the struct given.
const PIDFD_GET_INFO: u64 = (3 << 30) | ((std::mem::size_of::<PidfdInfo>() as u64) << 16) | (0xFF << 8) | 11;

const _: () = assert!(std::mem::size_of::<PidfdInfo>() == 64);

/// The status the kernel kept for the process `fd` names, once its parent
/// reaped it; `None` before. An error where the kernel keeps none.
fn pidfd_exit_status(fd: &OwnedFd) -> io::Result<Option<i32>> {
    let mut info = PidfdInfo { mask: PIDFD_INFO_EXIT, ..PidfdInfo::default() };
    // SAFETY: the ioctl writes at most the 64 bytes its number gives, into
    // a struct of that size.
    let r = unsafe { libc::ioctl(fd.as_raw_fd(), PIDFD_GET_INFO as _, &mut info as *mut PidfdInfo) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((info.mask & PIDFD_INFO_EXIT != 0).then_some(info.exit_code))
}

/// The status of `pid` while it is a zombie: `/proc/PID/stat`'s last field
/// (the 52nd), the leader thread's status, which is the process's.
fn zombie_status(pid: u32) -> Option<i32> {
    let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
    zombie_status_in(&String::from_utf8_lossy(&stat))
}

/// [`zombie_status`] from the text of a stat file.
fn zombie_status_in(stat: &str) -> Option<i32> {
    // The name, second, is in parentheses and may hold anything: the
    // fields that follow start after the last ')'.
    let fields: Vec<&str> = stat.rsplit_once(')')?.1.split_whitespace().collect();
    if fields.first() != Some(&"Z") {
        return None;
    }
    fields.get(52 - 3)?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A zombie's stat file, as Linux 7.0 writes it: its status in the
    /// last field; a running process's says nothing.
    #[test]
    fn a_zombie_s_status_is_its_stat_file_s_last_field() {
        // Fields 5 to 51, then the status, 52nd and last.
        let tail = format!("{} 139", ["0"; 47].join(" "));
        let zombie = format!("4242 (a (b) c) Z 1 {tail}");
        assert_eq!(zombie_status_in(&zombie), Some(139));
        assert_eq!(ExitInfo::from_wait_status(139).signal, Some(11));
        assert_eq!(zombie_status_in(&format!("4242 (sleep) S 1 {tail}")), None);
        assert_eq!(zombie_status_in("4242 (old) Z 1 0 0"), None, "a kernel before 3.5 writes no status");
    }

    /// A process of the test's own that a shell starts and reaps: its
    /// pidfd says when it ends, and its status is read while it is a
    /// zombie or, once reaped, through the pidfd where the kernel keeps it.
    #[test]
    fn the_status_of_a_process_another_reaps_is_read() {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};
        // The shell reaps its child when `wait` returns, at once.
        let mut sh = Command::new("sh")
            .args(["-c", "sleep 30 & echo $!; wait $!; exec sleep 30"])
            .stdout(Stdio::piped())
            .spawn()
            .expect("starting sh");
        let mut line = String::new();
        BufReader::new(sh.stdout.take().unwrap()).read_line(&mut line).unwrap();
        let pid: u32 = line.trim().parse().unwrap();
        let watch = ExitWatch::attached(pid);
        assert_eq!(watch.ended(), Some(false));
        assert!(!watch.wait(Duration::from_millis(50)));
        // SIGTERM, which dumps no core: a crash report of `sleep` is none
        // of the test's business. SAFETY: a signal to its own grandchild.
        unsafe { libc::kill(pid as i32, libc::SIGTERM) };
        assert!(watch.wait(Duration::from_secs(10)), "the pidfd says the process ended");
        let (info, why) = watch.info(None);
        let _ = sh.kill();
        let _ = sh.wait();
        match &why {
            // Before Linux 6.15 the status is kept for the parent alone,
            // and this shell reaps at once.
            Some(why) => eprintln!("status unknown: {why}"),
            None => assert_eq!(info.signal, Some(libc::SIGTERM), "{info:?}"),
        }
        let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
        let version: Vec<u32> = release.split(['.', '-']).take(2).filter_map(|v| v.parse().ok()).collect();
        if version >= vec![6, 15] {
            assert_eq!(info.signal, Some(libc::SIGTERM), "Linux {release} keeps the status: {info:?} {why:?}");
        }
    }
}
