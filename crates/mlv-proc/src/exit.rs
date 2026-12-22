//! How the target ended.
//!
//! Only a parent learns from `wait` how its child ended, and memlive is the
//! parent of a program only when it launched it. Of a process it attached
//! to, it reads the status where the kernel lets others read it:
//!
//! - while the process is a zombie (ended, and its parent has not reaped it
//!   yet), in the last field of `/proc/PID/stat` (Linux 3.5 on), which a
//!   parent that reaps at once leaves no time to read, and which the kernel
//!   shows only to a reader that may trace the process (see
//!   `zombie_status_in`);
//! - once its parent has reaped it, through a pidfd (a file descriptor that
//!   names the process) opened while it ran: from Linux 6.15 on, the kernel
//!   keeps the status for whoever holds one, and gives it with the
//!   `PIDFD_GET_INFO` ioctl and `PIDFD_INFO_EXIT` (the ioctl came in 6.13,
//!   without it);
//! - as root, from eBPF (mlv-trace): the status each of its threads ends
//!   with, the last one's being the process's (the `sched_process_exit`
//!   tracepoint says which thread is the last from Linux 6.16 on), and
//!   whether the out-of-memory killer chose it, which no status tells apart
//!   from `kill -9`.
//!
//! That pidfd is the program's pin ([`Pin`]), made as collection starts,
//! which also tells the poller when the process has ended, and cannot name
//! another process that took the same pid since. A zombie's stat file,
//! read by pid, is taken for the process's only if the zombie started when
//! it did.
//!
//! A program memlive launched is its child, whose status `wait` gives,
//! unless another reaps it: the kernel reaps the children of a process that
//! ignores SIGCHLD as they end, those of a memlive started so among them.
//! Its status then comes through its pin, as an attached program's does.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mlv_core::ExitInfo;

use crate::target::Pin;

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

/// How long the poller waits for the out-of-memory killer's mark once eBPF
/// has said that the process ended by SIGKILL: the killer marks its victim
/// right after sending the signal, so that a victim whose threads all
/// ended in between has its mark come after them, a few of the tracer's
/// reads (every 10 ms) later.
const MARK_WAIT: Duration = Duration::from_millis(50);

/// Why `wait` gave memlive no status for a program it launched.
const REAPED: &str = "something else took its exit status before memlive could read it (the kernel does this if the \
                      parent ignores SIGCHLD)";

/// Why a zombie's status was not read when the kernel hid it.
const HIDDEN: &str = "the kernel did not show its exit status to memlive, because memlive may not trace this process \
                      (it belongs to another user, or it ran a set-user-ID or set-group-ID program, changed its IDs \
                      or made itself undumpable). Root can see it";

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
    /// eBPF reports the out-of-memory killer's marks.
    marks: bool,
    /// The out-of-memory killer chose it.
    oom: bool,
}

/// How a process ends, watched from when memlive started collecting from
/// it: shared by the poller, which reads it once the process has ended,
/// and the tracer, which fills in what eBPF says.
#[derive(Debug)]
pub struct ExitWatch {
    pid: u32,
    /// When the process started (field 22 of its stat file, in clock ticks
    /// since boot), read once it was pinned: a zombie at its pid is it only
    /// if it started then. None for a program memlive launched, whose
    /// status `wait` gives, or when it could not be read.
    start: Option<u64>,
    /// The process's pin, made while it ran, or why there is none.
    pin: Result<Arc<Pin>, String>,
    /// memlive launched the process: `wait` gives its status, unless
    /// another reaped it.
    launched: bool,
    notes: Mutex<Notes>,
}

impl ExitWatch {
    /// For a process memlive attached to, pinned while it ran: the pin's
    /// pidfd has the kernel keep its status for memlive once its parent
    /// reaps it (Linux 6.15 on).
    pub fn attached(pin: Arc<Pin>) -> ExitWatch {
        let pid = pin.pid();
        // Read by pid: the pin still holding once it is read says that the
        // pid named the pinned process then.
        let start = start_time(pid).filter(|_| pin.holds());
        ExitWatch { pid, start, pin: Ok(pin), launched: false, notes: Mutex::default() }
    }

    /// For a process memlive attached to but could not pin (`why`): its
    /// status comes from eBPF alone.
    pub fn unpinned(pid: u32, why: &io::Error) -> ExitWatch {
        ExitWatch { pid, start: None, pin: Err(explain(why)), launched: false, notes: Mutex::default() }
    }

    /// For a program memlive launched, whose status `wait` gives: only what
    /// eBPF adds to it. Should another reap it, `wait` gives none: `pin`,
    /// made while it ran, then has the kernel keep it for memlive (Linux
    /// 6.15 on), as for a process memlive attached to.
    pub fn launched(pid: u32, pin: Option<Arc<Pin>>) -> ExitWatch {
        let pin = pin.ok_or_else(|| "memlive could not keep track of it".to_string());
        ExitWatch { pid, start: None, pin, launched: true, notes: Mutex::default() }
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

    /// eBPF reports the out-of-memory killer's marks.
    pub fn set_marks(&self) {
        self.update(|n| n.marks = true);
    }

    /// The out-of-memory killer marked the target as its victim (see
    /// [`ExitWatch::info`] for what that tells).
    pub fn note_oom(&self) {
        self.update(|n| n.oom = true);
    }

    /// The status eBPF saw the process's last thread end with, once it
    /// has.
    pub fn traced_status(&self) -> Option<i32> {
        let n = self.notes();
        n.status.filter(|_| n.last)
    }

    /// How the process ended, once it has. `waited` is the status `wait`
    /// gave for a launched program. Without it, the status comes from eBPF
    /// when it said which thread was the last, else from the kernel (the
    /// zombie's, or the pidfd's once reaped), else from the thread eBPF saw
    /// end last. When the status cannot be known, says why. An end by
    /// SIGKILL, or an unknown one, is the out-of-memory killer's if it
    /// marked the process as its victim.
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
        // The killer marks the process it kills after sending it SIGKILL,
        // and also, sending nothing, one it finds ending already (an exit
        // or a fatal signal under way): an end by any other signal, or by
        // an exit, is not its. Another's `kill -9` that was under way when
        // it marked the process still reads as its.
        info.oom_killed = notes.oom && (info.signal == Some(libc::SIGKILL) || !info.known());
        (info, why)
    }

    /// What eBPF said, once it has read the records of the target's last
    /// thread, or once it had the time to; and after an end by SIGKILL,
    /// once the out-of-memory killer's mark has come, or [`MARK_WAIT`] has
    /// passed: the killer's mark comes before the records of its victim's
    /// end as a rule, but after them when the victim's threads all ended
    /// between its signal and its mark.
    fn traced_notes(&self) -> Notes {
        let start = Instant::now();
        // When eBPF had said what it would of the end.
        let mut told_at = None;
        loop {
            let n = self.notes();
            let waited = start.elapsed();
            let done = match n.traced {
                None => true,
                Some(true) => n.last || waited >= TRACED_WAIT,
                Some(false) => waited >= TRACED_GRACE,
            };
            if done {
                let told = *told_at.get_or_insert(waited);
                let killed = n.status.is_some_and(|s| s & 0x7f == libc::SIGKILL);
                if !(n.marks && killed && !n.oom) || waited >= told + MARK_WAIT {
                    return n;
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// The status as the kernel keeps it for others: the zombie's, or,
    /// once its parent reaped it, the pidfd's, which is waited for too when
    /// the kernel hides the zombie's from memlive. Waits up to
    /// [`REAP_WAIT`] for the reaping. Says why it is unknown otherwise.
    fn kernel_status(&self) -> Result<i32, String> {
        let deadline = Instant::now() + REAP_WAIT;
        let mut hidden = false;
        loop {
            let zombie = match self.start {
                Some(start) => zombie_status(self.pid, start),
                // Nothing would tell the process's zombie from another's.
                None => Zombie::None,
            };
            match zombie {
                Zombie::Status(status) => return Ok(status),
                // Its parent may reap it soon, and the pidfd then tell.
                Zombie::Hidden => hidden = true,
                // Reaped: the pidfd tells, where the kernel keeps it.
                Zombie::None | Zombie::Another => {}
            }
            // A status the kernel hid comes first in why it is unknown, and
            // that memlive did not reap a program it launched.
            let why = |rest: String| match (hidden, self.launched) {
                (true, _) => format!("{HIDDEN}; {rest}"),
                (false, true) => format!("{REAPED}, and {rest}"),
                (false, false) => rest,
            };
            let pin = self.pin.as_ref().map_err(|e| why(format!("memlive could not open a pidfd for it ({e})")))?;
            let fd = pin.fd().ok_or_else(|| {
                why(format!(
                    "memlive could not open a pidfd for it ({})",
                    explain(&io::Error::from_raw_os_error(libc::ENOSYS))
                ))
            })?;
            match pidfd_exit_status(fd) {
                Ok(Some(status)) => return Ok(status),
                // Not reaped yet.
                Ok(None) => {}
                Err(e) => {
                    let keeps =
                        format!("this kernel does not keep it for others ({}; Linux 6.15 and later do)", explain(&e));
                    // The kernel hid it: the parent need not have reaped the
                    // process yet.
                    return Err(if hidden {
                        format!("{HIDDEN}, and {keeps}")
                    } else if self.launched {
                        why(keeps)
                    } else {
                        format!("its parent took the exit status before memlive could read it, and {keeps}")
                    });
                }
            }
            if Instant::now() >= deadline {
                return Err(why(if self.launched {
                    // Reaped, and still no status.
                    "this kernel did not keep it for others (Linux 6.15 and later do)".into()
                } else {
                    format!(
                        "its parent had not taken the exit status after {} s, and memlive could not read it either",
                        REAP_WAIT.as_secs()
                    )
                }));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

fn explain(e: &io::Error) -> String {
    match e.raw_os_error() {
        Some(libc::ENOSYS) => "this kernel has no pidfds (they need Linux 5.3 or later)".into(),
        Some(libc::ENOTTY) => "the kernel has no PIDFD_GET_INFO".into(),
        Some(libc::ESRCH) => "there is no process with this ID any more".into(),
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
fn pidfd_exit_status(fd: BorrowedFd<'_>) -> io::Result<Option<i32>> {
    let mut info = PidfdInfo { mask: PIDFD_INFO_EXIT, ..PidfdInfo::default() };
    // SAFETY: the ioctl writes at most the 64 bytes its number gives, into
    // a struct of that size.
    let r = unsafe { libc::ioctl(fd.as_raw_fd(), PIDFD_GET_INFO as _, &mut info as *mut PidfdInfo) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((info.mask & PIDFD_INFO_EXIT != 0).then_some(info.exit_code))
}

/// What a zombie's stat file tells of its status.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Zombie {
    /// Nothing: the process is no zombie (it runs, or its parent has reaped
    /// it), or the kernel writes no status (before Linux 3.5).
    None,
    /// Its status, as `wait` reports it.
    Status(i32),
    /// Hidden from memlive: the kernel wrote 0 in its place.
    Hidden,
    /// Another process's: one that took the pid once the process's parent
    /// had reaped it.
    Another,
}

/// The status of `pid` while it is a zombie, if it started at `start`:
/// `/proc/PID/stat`'s last field (the 52nd), the leader thread's status,
/// which is the process's.
fn zombie_status(pid: u32, start: u64) -> Zombie {
    let Ok(stat) = std::fs::read(format!("/proc/{pid}/stat")) else { return Zombie::None };
    zombie_status_in(&String::from_utf8_lossy(&stat), start, || may_trace(pid))
}

/// When process `pid` started: field 22 of its stat file, in clock ticks
/// since boot.
pub fn start_time(pid: u32) -> Option<u64> {
    let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
    stat_fields(&String::from_utf8_lossy(&stat))?.get(22 - 3)?.parse().ok()
}

/// Whether process `pid` had child processes whose end it waited for, its own
/// status not collected yet: the kernel adds their page faults to fields 11
/// and 13 of its stat file, and no process runs without one.
pub(crate) fn waited_for_children(pid: u32) -> bool {
    let Ok(stat) = std::fs::read(format!("/proc/{pid}/stat")) else { return false };
    let stat = String::from_utf8_lossy(&stat);
    let faults = |n: usize| stat_fields(&stat).and_then(|f| f.get(n - 3)?.parse::<u64>().ok()).unwrap_or(0);
    faults(11) + faults(13) > 0
}

/// The fields of a stat file from the third on: the name, second, is in
/// parentheses and may hold anything, so they start after the last ')'.
fn stat_fields(stat: &str) -> Option<Vec<&str>> {
    Some(stat.rsplit_once(')')?.1.split_whitespace().collect())
}

/// [`zombie_status`] from the text of a stat file. The kernel writes the
/// status only for a reader that may trace the process (`ptrace_may_access`
/// in read mode), and 0 in its place for any other: one without
/// CAP_SYS_PTRACE (root's) whose user and group ids are not all the
/// process's, or that reads a process that ran a set-user-ID or
/// set-group-ID program, changed its ids or made itself undumpable (as
/// ssh-agent does). A 0 is a status only where the kernel says that this
/// reader may trace the process: by a 1 in field 35 (`wchan`), which it
/// writes for a zombie and that reader only (as Linux 5.16 and later do),
/// else as `may_trace` asks it (None: the zombie is gone). A zombie that
/// did not start at `start` (field 22) is another process's.
fn zombie_status_in(stat: &str, start: u64, may_trace: impl FnOnce() -> Option<bool>) -> Zombie {
    let Some(fields) = stat_fields(stat) else { return Zombie::None };
    // Field `n` of the file, counted from 1.
    let field = |n: usize| fields.get(n - 3).copied();
    if field(3) != Some("Z") {
        return Zombie::None;
    }
    // In clock ticks (10 ms), far less than the kernel takes to hand out
    // every other pid before one comes round again.
    if field(22).and_then(|s| s.parse().ok()) != Some(start) {
        return Zombie::Another;
    }
    match field(52).and_then(|s| s.parse().ok()) {
        None => Zombie::None,
        Some(0) if field(35) != Some("1") => match may_trace() {
            Some(true) => Zombie::Status(0),
            Some(false) => Zombie::Hidden,
            None => Zombie::None,
        },
        Some(status) => Zombie::Status(status),
    }
}

/// Whether the kernel lets this process trace process `pid` in read mode,
/// as it must to show it a zombie's status: it names the pid namespace of
/// `/proc/PID/ns/pid` (Linux 3.8 on) to such a reader only, after the same
/// check, for a zombie too. None when the process is gone.
fn may_trace(pid: u32) -> Option<bool> {
    match std::fs::read_link(format!("/proc/{pid}/ns/pid")) {
        Ok(_) => Some(true),
        Err(e) if matches!(e.raw_os_error(), Some(libc::EACCES | libc::EPERM)) => Some(false),
        Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A zombie's stat file, as Linux 7.0 writes it: its status in the
    /// last field; a running process's says nothing. To a reader that may
    /// not trace the process, the kernel writes 0 for the status and for
    /// field 35 (`wchan`): a 0 is a status only with a 1 there, or where the
    /// kernel says otherwise that the reader may trace the process. A
    /// zombie that started at another time (field 22) is another process's.
    #[test]
    fn a_zombie_s_status_is_its_stat_file_s_last_field() {
        // Fields 3 (the state) to 52 (the status, last), all 0 but four:
        // the process started at 777.
        let stat = |state: &'static str, wchan: &'static str, status: &'static str| {
            let mut fields = ["0"; 50];
            (fields[3 - 3], fields[22 - 3], fields[35 - 3], fields[52 - 3]) = (state, "777", wchan, status);
            format!("4242 (a (b) c) {}", fields.join(" "))
        };
        // What the kernel says otherwise: the reader may not trace it.
        let read = |stat: &str| zombie_status_in(stat, 777, || Some(false));
        assert_eq!(read(&stat("Z", "1", "139")), Zombie::Status(139));
        assert_eq!(ExitInfo::from_wait_status(139).signal, Some(11));
        assert_eq!(read(&stat("S", "1", "139")), Zombie::None);
        // A kernel before 3.5 wrote 44 fields, the status not among them.
        let mut old = ["0"; 42];
        (old[3 - 3], old[22 - 3]) = ("Z", "777");
        assert_eq!(read(&format!("4242 (old) {}", old.join(" "))), Zombie::None, "a kernel before 3.5");
        assert_eq!(read(&stat("Z", "0", "0")), Zombie::Hidden);
        assert_eq!(read(&stat("Z", "1", "0")), Zombie::Status(0));
        assert_eq!(read(&stat("Z", "0", "768")), Zombie::Status(768), "never hidden as itself");
        assert_eq!(
            zombie_status_in(&stat("Z", "0", "0"), 777, || Some(true)),
            Zombie::Status(0),
            "a kernel before 5.16"
        );
        assert_eq!(zombie_status_in(&stat("Z", "0", "0"), 777, || None), Zombie::None, "reaped meanwhile");
        assert_eq!(zombie_status_in(&stat("Z", "1", "139"), 778, || Some(true)), Zombie::Another, "started later");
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
        let pin = Arc::new(Pin::new(pid).expect("pinning sleep"));
        let watch = ExitWatch::attached(pin.clone());
        assert!(!pin.ended());
        assert!(!pin.wait(Duration::from_millis(50)));
        // SIGTERM, which dumps no core: a crash report of `sleep` is none
        // of the test's business. SAFETY: a signal to its own grandchild.
        unsafe { libc::kill(pid as i32, libc::SIGTERM) };
        assert!(pin.wait(Duration::from_secs(10)), "the pidfd says the process ended");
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

    /// Whether this kernel keeps a reaped process's status for the holders
    /// of a pidfd of it (Linux 6.15 on).
    fn kernel_keeps_status() -> bool {
        let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
        let version: Vec<u32> = release.split(['.', '-']).take(2).filter_map(|v| v.parse().ok()).collect();
        version >= vec![6, 15]
    }

    /// The kernel hides a zombie's status from a reader that may not trace
    /// the process, and writes 0 in its place: here a child of the test's
    /// that made itself undumpable, as ssh-agent does, and ends with code 3,
    /// reaped 300 ms later. Its end is never taken for code 0: its status
    /// comes through the pidfd once it is reaped, or it is unknown, and why
    /// is said.
    #[test]
    fn a_status_the_kernel_hides_is_not_taken_for_code_0() {
        // SAFETY: the child makes system calls only, as a child of a process
        // of several threads may, and never returns.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork: {}", io::Error::last_os_error());
        if pid == 0 {
            unsafe {
                libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
                libc::_exit(3);
            }
        }
        let pin = Arc::new(Pin::new(pid as u32).expect("pinning the child"));
        let watch = ExitWatch::attached(pin.clone());
        assert!(pin.wait(Duration::from_secs(10)), "the pidfd says the process ended");
        let reaper = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            let mut status = 0;
            // SAFETY: waits for the test's own child.
            unsafe { libc::waitpid(pid, &mut status, 0) };
            status
        });
        let (info, why) = watch.info(None);
        assert_eq!(reaper.join().unwrap(), 3 << 8, "the child's status, as its parent has it");
        assert_ne!(info.code, Some(0), "a status the kernel hid, taken for code 0: {why:?}");
        if kernel_keeps_status() {
            assert_eq!(info.code, Some(3), "{info:?} {why:?}");
        } else {
            assert!(info.code == Some(3) || why.is_some(), "{info:?} {why:?}");
        }
    }

    /// The state of process `pid`, as the third field of its stat file
    /// gives it ('Z' for a zombie).
    fn state(pid: u32) -> Option<char> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        stat.rsplit_once(')')?.1.trim_start().chars().next()
    }

    /// Once the process watched has been reaped, a zombie at its pid is
    /// another process's, one that took the pid since. Only root chooses a
    /// pid, so a zombie of the test's own, at a pid of its own, stands for
    /// it here: its status, code 42, is never taken for the watched one's.
    #[test]
    fn a_zombie_that_took_the_pid_is_not_taken_for_the_process() {
        use std::process::Command;
        let mut watched = Command::new("sleep").arg("30").spawn().expect("starting sleep");
        let mut watch = ExitWatch::attached(Arc::new(Pin::new(watched.id()).expect("pinning sleep")));
        // SAFETY: a signal to the test's own child.
        unsafe { libc::kill(watched.id() as i32, libc::SIGTERM) };
        watched.wait().unwrap();
        // Start times count in clock ticks of 10 ms: the other process
        // starts in a later one, as one that took the pid would.
        std::thread::sleep(Duration::from_millis(50));
        let mut other = Command::new("sh").args(["-c", "exit 42"]).spawn().expect("starting sh");
        let deadline = Instant::now() + Duration::from_secs(10);
        while state(other.id()) != Some('Z') {
            assert!(Instant::now() < deadline, "sh did not end");
            std::thread::sleep(Duration::from_millis(5));
        }
        watch.pid = other.id();
        let (info, why) = watch.info(None);
        other.wait().unwrap();
        assert_ne!(info.code, Some(42), "another process's status, taken for the watched one's: {why:?}");
        if kernel_keeps_status() {
            assert_eq!(info.signal, Some(libc::SIGTERM), "{info:?} {why:?}");
        }
    }

    /// A victim whose threads all ended between the killer's SIGKILL and
    /// its mark has the mark come after eBPF's word on its last thread: the
    /// end waits a moment for it, and only after an end by SIGKILL.
    #[test]
    fn a_mark_that_comes_after_the_end_by_sigkill_is_waited_for() {
        let watch = Arc::new(ExitWatch::launched(4242, None));
        watch.set_traced(true);
        watch.set_marks();
        watch.note_status(libc::SIGKILL, true);
        let late = watch.clone();
        let marker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            late.note_oom();
        });
        assert!(watch.info(None).0.oom_killed, "the mark that came 20 ms after the end");
        marker.join().unwrap();
        // An exit does not wait for a mark: none would count.
        let exited = ExitWatch::launched(4242, None);
        exited.set_traced(true);
        exited.set_marks();
        exited.note_status(3 << 8, true);
        let start = Instant::now();
        assert_eq!(exited.info(None).0.code, Some(3));
        assert!(start.elapsed() < MARK_WAIT, "{:?}", start.elapsed());
        // Nor a kill without eBPF's marks.
        let unmarked = ExitWatch::launched(4242, None);
        unmarked.set_traced(true);
        unmarked.note_status(libc::SIGKILL, true);
        let start = Instant::now();
        assert!(!unmarked.info(None).0.oom_killed);
        assert!(start.elapsed() < MARK_WAIT, "{:?}", start.elapsed());
    }

    /// The kernel also marks as the out-of-memory killer's victim a process
    /// that is ending already (a group exit or a fatal signal under way),
    /// which it then does not kill: only an end by SIGKILL is the killer's.
    #[test]
    fn only_an_end_by_sigkill_is_the_out_of_memory_killer_s() {
        let watch = ExitWatch::launched(4242, None);
        watch.note_oom();
        let said = |status| watch.info(Some(status)).0.describe();
        assert_eq!(said(libc::SIGKILL), "killed by the out-of-memory killer (SIGKILL)");
        assert_eq!(said(libc::SIGTERM), "killed by SIGTERM (15)");
        assert_eq!(said(3 << 8), "exited with code 3");
    }
}
