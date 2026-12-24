//! The time that is left of a wait that a stop ended.
//!
//! The kernel goes on with some waits after a stop, for the time that is left
//! (see [`crate::inject`]). It ends others with EINTR, such as `epoll_wait`, and
//! memlive has it make them again (see [`crate::interrupted`]). The kernel has
//! forgotten by then when the wait began, and gives the call all of its time once
//! more. A server that waits 60 s for its next timer would find that timer late by
//! up to 60 s. So memlive gives the call the time that is left.
//!
//! # When the wait began
//!
//! memlive looks at the threads just before it stops them. A thread that waits
//! last ran when it went to sleep, and the kernel tells when that was
//! (`se.exec_start` in `/proc/<pid>/task/<tid>/sched`). It is the time of a clock
//! that each processor has of its own: some kernels leave out the time that the
//! processor spent on interrupts. A thread of memlive's runs on that processor for a
//! moment, and compares the clock with its own.
//!
//! The thread can wake between the look and the stop, and begin another wait. The
//! kernel counts how often a thread went to sleep (`nr_voluntary_switches`). The
//! stop itself adds one. If there are more, or if the call has other arguments than
//! before, the wait has only just begun, and it gets all of its time.
//!
//! One case is not told apart: the stop finds the thread in the next wait, with the
//! same arguments, before it sleeps there. It takes a stop within the few
//! microseconds between two waits. The second wait then ends too early, by as long as
//! the first one had lasted.
//!
//! # Where the time goes
//!
//! Into the call's argument. Of `epoll_wait` that is a register. Other calls have
//! a pointer to a time in the program's memory, which stays as it is: the
//! register is pointed at a time that memlive writes below the thread's stack,
//! where the kernel puts a signal's frame. The kernel reads it as the call begins.
//!
//! The register keeps the new value after the call. A function of the C library
//! doesn't use it any more by then, nor does its caller, since any function may
//! change these registers. Of a call made in other code that isn't known. There
//! the wait starts again with all of its time, and so it does where the kernel
//! does not tell when a thread last ran.

use std::collections::HashMap;
use std::mem::offset_of;
use std::os::unix::thread::JoinHandleExt;
use std::sync::mpsc::{RecvTimeoutError, sync_channel};
use std::time::{Duration, Instant};

use libc::user_regs_struct as Regs;

use crate::mapped::{self, Mapping};

/// How long the look at a program's threads may take. The waits of those that it
/// didn't get to start again with all of their time.
const LOOK: Duration = Duration::from_millis(50);

/// Where a call has its limit, a time counted from the call's start: the index of
/// the argument.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Limit {
    /// Milliseconds.
    Millis(usize),
    /// A pointer to a `timespec`.
    Time(usize),
}

impl Limit {
    /// The limit of system call `nr`, one of those that are made again.
    fn of(nr: i64) -> Option<Limit> {
        match nr {
            libc::SYS_epoll_wait | libc::SYS_epoll_pwait => Some(Limit::Millis(3)),
            libc::SYS_epoll_pwait2 | libc::SYS_semtimedop => Some(Limit::Time(3)),
            libc::SYS_rt_sigtimedwait => Some(Limit::Time(2)),
            _ => None,
        }
    }

    /// Whether a call with these arguments waits with a limit at all.
    fn set(self, arguments: &[u64; 6]) -> bool {
        match self {
            Limit::Millis(at) => arguments[at] as i32 > 0,
            Limit::Time(at) => arguments[at] != 0,
        }
    }
}

/// A call's arguments, in the registers of a thread.
fn arguments(r: &Regs) -> [u64; 6] {
    [r.rdi, r.rsi, r.rdx, r.r10, r.r8, r.r9]
}

/// Sets argument `at` of the call that thread `tid`, stopped under the caller's
/// ptrace, is about to make again.
fn set_argument(tid: u32, at: usize, value: u64) {
    let register = [
        offset_of!(Regs, rdi),
        offset_of!(Regs, rsi),
        offset_of!(Regs, rdx),
        offset_of!(Regs, r10),
        offset_of!(Regs, r8),
        offset_of!(Regs, r9),
    ][at];
    let register = offset_of!(libc::user, regs) + register;
    // SAFETY: the thread is stopped under our ptrace; the request sets one of
    // its registers.
    unsafe { libc::ptrace(libc::PTRACE_POKEUSER, tid as libc::pid_t, register, value) };
}

/// The waits with a limit that a program's threads are in.
#[derive(Default)]
pub(crate) struct Waits {
    of: HashMap<u32, Wait>,
    /// The program's mappings, if any of its threads is in such a wait.
    maps: Vec<Mapping>,
}

struct Wait {
    /// The number and the arguments of its call.
    call: (i64, [u64; 6]),
    /// When it began, by memlive's clock.
    began_ns: u64,
    /// How often the thread had gone to sleep then, this time included.
    sleeps: u64,
}

impl Waits {
    /// The waits of threads `tids` of process `pid`. To be called just before
    /// they are stopped.
    pub(crate) fn of(pid: u32, tids: &[u32]) -> Waits {
        let until = Instant::now() + LOOK;
        let (mut waits, mut clocks) = (Waits::default(), Clocks { ahead: HashMap::new(), until });
        for &tid in tids {
            if Instant::now() > until {
                break;
            }
            // The number, six arguments, the stack pointer and the instruction
            // pointer; one word for a thread that runs.
            let Some((nr, arguments, ip)) = read(pid, tid, "syscall").and_then(|text| call(&text)) else { continue };
            if !Limit::of(nr).is_some_and(|limit| limit.set(&arguments)) {
                continue;
            }
            if waits.maps.is_empty() {
                waits.maps = mapped::read(pid).unwrap_or_default();
            }
            let in_the_c_library = |m: &Mapping| m.contains(ip) && m.executable() && mapped::is_libc(m.file_name());
            if !waits.maps.iter().any(in_the_c_library) {
                continue;
            }
            if let Some((began_ns, sleeps)) = asleep(pid, tid, &mut clocks) {
                waits.of.insert(tid, Wait { call: (nr, arguments), began_ns, sleeps });
            }
        }
        waits
    }

    /// The end of the wait that thread `tid` of process `pid` was in when it
    /// stopped, if the kernel makes the call again and the wait is the one that was
    /// looked at. The thread is stopped under the caller's ptrace, and the call has
    /// the result that makes it again (see [`crate::interrupted`]).
    pub(crate) fn end(&self, pid: u32, tid: u32) -> Option<End> {
        let wait = self.of.get(&tid)?;
        // SAFETY: plain data, filled by the request below.
        let mut r: Regs = unsafe { std::mem::zeroed() };
        // SAFETY: the thread is stopped under our ptrace; a valid out-parameter.
        if unsafe { libc::ptrace(libc::PTRACE_GETREGS, tid as libc::pid_t, 0, &mut r as *mut Regs) } != 0 {
            return None;
        }
        let (nr, arguments) = (r.orig_rax as i64, arguments(&r));
        let limit = Limit::of(nr).filter(|limit| limit.set(&arguments))?;
        let is_made_again = r.rax as i64 == -crate::interrupted::ERESTARTNOHAND;
        if !is_made_again || (nr, arguments) != wait.call || last_sleep(pid, tid)?.1 != wait.sleeps + 1 {
            return None;
        }
        let time = match limit {
            Limit::Millis(at) => Duration::from_millis(arguments[at] as u32 as u64),
            Limit::Time(at) => {
                let mut time = [0u8; 16];
                let memory = crate::ProcessMemory::new(tid);
                let n = mlv_core::memory::MemoryReader::read(&memory, arguments[at], &mut time).ok()?;
                let [seconds, ns] = [0, 8].map(|i| i64::from_ne_bytes(time[i..i + 8].try_into().unwrap()));
                if n != 16 || seconds < 0 || !(0..1_000_000_000).contains(&ns) {
                    return None;
                }
                Duration::new(seconds as u64, ns as u32)
            }
        };
        // Below the 128 bytes that a function may use there, in the same stack.
        let place = r.rsp.checked_sub(128 + 16)? & !15;
        if matches!(limit, Limit::Time(_)) && !self.maps.iter().any(|m| m.contains(place) && m.contains(r.rsp)) {
            return None;
        }
        let time = u64::try_from(time.as_nanos()).unwrap_or(u64::MAX);
        Some(End { limit, ns: wait.began_ns.saturating_add(time), place })
    }
}

/// When a wait ends that is made again.
#[derive(Clone, Copy, Debug)]
pub(crate) struct End {
    limit: Limit,
    /// By memlive's clock.
    ns: u64,
    /// Where a time can be written for the call to read.
    place: u64,
}

impl End {
    /// Gives the call the time that is left now. Thread `tid` is stopped under
    /// the caller's ptrace, and about to go on.
    pub(crate) fn give(&self, tid: u32) {
        let left = self.ns.saturating_sub(crate::clock::monotonic_ns());
        match self.limit {
            // Not less than what is left: the wait would end too early.
            Limit::Millis(at) => set_argument(tid, at, left.div_ceil(1_000_000).min(i32::MAX as u64)),
            Limit::Time(at) => {
                let time = [left / 1_000_000_000, left % 1_000_000_000];
                let local = libc::iovec { iov_base: time.as_ptr() as *mut libc::c_void, iov_len: 16 };
                let remote = libc::iovec { iov_base: self.place as *mut libc::c_void, iov_len: 16 };
                // SAFETY: writes 16 bytes into the other process, where no
                // function of its thread has anything.
                let n = unsafe { libc::process_vm_writev(tid as libc::pid_t, &local, 1, &remote, 1, 0) };
                crate::rest::touched();
                if n == 16 {
                    set_argument(tid, at, self.place);
                }
            }
        }
    }
}

/// When thread `tid` of process `pid` went to sleep, by memlive's clock, and how often
/// it has.
fn asleep(pid: u32, tid: u32, clocks: &mut Clocks) -> Option<(u64, u64)> {
    // The kernel writes the time and the count one after the other, and the thread can
    // wake in between. Where two looks have the same count, the time in the second
    // belongs to it.
    let ((_, before), (slept, sleeps)) = (last_sleep(pid, tid)?, last_sleep(pid, tid)?);
    let stat = read(pid, tid, "stat")?;
    // The processor, the 39th field; the third follows the name.
    let cpu = stat.rsplit_once(") ")?.1.split_whitespace().nth(36)?.parse().ok()?;
    let slept_ns = slept.checked_add_signed(clocks.ahead(cpu)?)?;
    (before == sleeps).then_some((slept_ns, sleeps))
}

/// How far memlive's clock is ahead of each processor's own, as far as that is known.
struct Clocks {
    ahead: HashMap<usize, Option<i64>>,
    /// How long it may take to find out.
    until: Instant,
}

impl Clocks {
    fn ahead(&mut self, cpu: usize) -> Option<i64> {
        *self.ahead.entry(cpu).or_insert_with(|| ahead_of(cpu, self.until))
    }
}

/// How far memlive's clock is ahead of that of processor `cpu`, if that is known at
/// `until`. A thread of its own finds out there. Where a real-time task runs, it can
/// have to wait for a long time: it is then moved to other processors, and ends.
fn ahead_of(cpu: usize, until: Instant) -> Option<i64> {
    let size = size_of::<libc::cpu_set_t>();
    // SAFETY: a set of processors is plain data.
    let (mut all, mut one): (libc::cpu_set_t, libc::cpu_set_t) = unsafe { std::mem::zeroed() };
    // SAFETY: a valid pointer.
    if cpu >= libc::CPU_SETSIZE as usize || unsafe { libc::sched_getaffinity(0, size, &mut all) } != 0 {
        return None;
    }
    // SAFETY: the processor's number is in the set's range.
    unsafe { libc::CPU_SET(cpu, &mut one) };
    let (sent, found) = sync_channel(1);
    let there = move || {
        // SAFETY: the calls change this thread alone, and get valid pointers.
        unsafe {
            if libc::sched_setaffinity(0, size, &one) != 0 {
                return;
            }
            // Asked for the time that a thread has run, the kernel brings the time up
            // to date when it last ran.
            let mut time = std::mem::zeroed();
            libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut time);
        }
        let own = std::fs::read_to_string("/proc/thread-self/sched").ok();
        let now = crate::clock::monotonic_ns();
        let _ = sent.send(own.and_then(|own| Some(now as i64 - parse_sched(&own)?.0 as i64)));
    };
    let thread = std::thread::Builder::new().name("mlv-clock".into()).spawn(there).ok()?;
    match found.recv_timeout(until.saturating_duration_since(Instant::now())) {
        Ok(ahead) => ahead,
        Err(RecvTimeoutError::Disconnected) => None,
        Err(RecvTimeoutError::Timeout) => {
            // SAFETY: the thread's handle is still held here; a valid pointer.
            unsafe {
                libc::CPU_CLR(cpu, &mut all);
                libc::pthread_setaffinity_np(thread.as_pthread_t(), size, &all);
            }
            None
        }
    }
}

fn read(pid: u32, tid: u32, file: &str) -> Option<String> {
    std::fs::read_to_string(format!("/proc/{pid}/task/{tid}/{file}")).ok()
}

/// When a thread last went to sleep, in ns by its processor's clock, and how
/// often it has.
fn last_sleep(pid: u32, tid: u32) -> Option<(u64, u64)> {
    parse_sched(&read(pid, tid, "sched")?)
}

fn parse_sched(text: &str) -> Option<(u64, u64)> {
    let field = |name: &str| {
        let (_, value) = text.lines().find(|l| l.split([' ', ':']).next() == Some(name))?.split_once(':')?;
        Some(value.trim())
    };
    // Milliseconds, with six decimals.
    let (ms, ns) = field("se.exec_start")?.split_once('.')?;
    let ran =
        ms.parse::<u64>().ok()?.checked_mul(1_000_000)?.checked_add(ns.parse().ok().filter(|_| ns.len() == 6)?)?;
    Some((ran, field("nr_voluntary_switches")?.parse().ok()?))
}

/// The system call that a thread waits in, from `/proc/<pid>/task/<tid>/syscall`:
/// its number, its arguments, and the address after its instruction.
fn call(text: &str) -> Option<(i64, [u64; 6], u64)> {
    let mut words = text.split_whitespace();
    let nr = words.next()?.parse().ok()?;
    let mut numbers = [0u64; 8];
    for number in &mut numbers {
        *number = u64::from_str_radix(words.next()?.strip_prefix("0x")?, 16).ok()?;
    }
    Some((nr, numbers[..6].try_into().unwrap(), numbers[7]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sleeping_threads_files_are_read_as_the_kernel_writes_them() {
        let sched = "sleep (947077, #threads: 1)\n-------------------\n\
                     se.exec_start                                :      29249185.416558\n\
                     se.vruntime                                  :       1274390.841380\n\
                     nr_switches                                  :                    2\n\
                     nr_voluntary_switches                        :                    1\n\
                     nr_involuntary_switches                      :                    1\n";
        assert_eq!(parse_sched(sched), Some((29_249_185_416_558, 1)));
        assert_eq!(parse_sched("sleep (947077, #threads: 1)\n"), None);
        let wait = "232 0x3 0x7ffc1000 0x1 0x1f40 0x0 0x0 0x7ffc0f00 0x7f0000001234\n";
        assert_eq!(call(wait), Some((232, [3, 0x7ffc_1000, 1, 8000, 0, 0], 0x7f00_0000_1234)));
        assert_eq!(call("running\n"), None);
        // Not in a call: the stack pointer and the instruction pointer alone.
        assert_eq!(call("-1 0x7ffc0f00 0x7f0000001234\n"), None);
    }

    /// A child of the test, killed when dropped.
    struct Child(libc::pid_t);

    impl Child {
        /// Its exit status, or none while it runs, or if a signal ended it.
        fn ended(&self) -> Option<i32> {
            let mut status = 0;
            // SAFETY: waits for a child of the test's own.
            let ended = unsafe { libc::waitpid(self.0, &mut status, libc::WNOHANG) } == self.0;
            (ended && libc::WIFEXITED(status)).then(|| libc::WEXITSTATUS(status))
        }
    }

    impl Drop for Child {
        fn drop(&mut self) {
            // SAFETY: a signal to a child of the test's own, which it then waits for.
            unsafe {
                libc::kill(self.0, libc::SIGKILL);
                libc::waitpid(self.0, std::ptr::null_mut(), 0);
            }
        }
    }

    /// Waits that the kernel ends at a stop last as long as without memlive, through
    /// two stops. Each child of the test waits in one way, and tells by its exit
    /// status how the wait ended. One that starts again with all of its time ends
    /// too late.
    #[test]
    fn a_wait_that_is_made_again_gets_the_time_that_is_left() {
        const TIME: Duration = Duration::from_millis(1500);
        const LATE: Duration = Duration::from_millis(350);
        let limit = libc::timespec { tv_sec: 1, tv_nsec: 500_000_000 };
        let over = |errno: i32| std::io::Error::last_os_error().raw_os_error() == Some(errno);
        let epoll = |wait: &dyn Fn(i32, *mut libc::epoll_event) -> i64| {
            let mut event = libc::epoll_event { events: 0, u64: 0 };
            // SAFETY: a new descriptor, closed as the child ends.
            wait(unsafe { libc::epoll_create1(0) }, &mut event) == 0
        };
        // Each of them only makes system calls.
        let ways: [(&str, &dyn Fn() -> bool); 4] = [
            ("epoll_wait", &|| {
                // SAFETY: room for one event.
                epoll(&|fd, event| unsafe { libc::epoll_wait(fd, event, 1, TIME.as_millis() as i32) } as i64)
            }),
            ("epoll_pwait2", &|| {
                // SAFETY: room for one event, a valid limit and no signal mask.
                epoll(&|fd, event| unsafe { libc::syscall(libc::SYS_epoll_pwait2, fd, event, 1, &limit, 0, 0) })
            }),
            ("sigtimedwait", &|| {
                // SAFETY: a set of signals is plain data; valid pointers or none.
                unsafe {
                    let mut set: libc::sigset_t = std::mem::zeroed();
                    libc::sigaddset(&mut set, libc::SIGUSR2);
                    libc::sigtimedwait(&set, std::ptr::null_mut(), &limit) == -1 && over(libc::EAGAIN)
                }
            }),
            ("semtimedop", &|| {
                let mut down = libc::sembuf { sem_num: 0, sem_op: -1, sem_flg: 0 };
                // SAFETY: a semaphore of the child's own, which it removes, and valid
                // pointers.
                unsafe {
                    let semaphore = libc::semget(libc::IPC_PRIVATE, 1, 0o600);
                    let timed_out = libc::syscall(libc::SYS_semtimedop, semaphore, &mut down, 1, &limit) == -1
                        && over(libc::EAGAIN);
                    libc::semctl(semaphore, 0, libc::IPC_RMID);
                    timed_out
                }
            }),
        ];
        let children = ways.map(|(name, wait)| {
            // SAFETY: the child makes system calls alone, then ends.
            let child = unsafe { libc::fork() };
            if child == 0 {
                let from = Instant::now();
                let over = wait();
                let took = from.elapsed();
                let status = match () {
                    () if !over => 1,
                    () if took < TIME => 2,
                    () if took > TIME + LATE => 3,
                    () => 0,
                };
                // SAFETY: ends the child at once, without the exit functions of the
                // test.
                unsafe { libc::_exit(status) };
            }
            assert!(child > 0, "fork failed: {}", std::io::Error::last_os_error());
            (name, Child(child))
        });
        let started = Instant::now();
        for at_ms in [400, 900] {
            std::thread::sleep(Duration::from_millis(at_ms).saturating_sub(started.elapsed()));
            for (name, child) in &children {
                let stopped = crate::stop::Stopped::all(child.0 as u32, Duration::from_secs(1));
                let _stopped = stopped.unwrap_or_else(|e| panic!("{name}: {e:#}"));
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        for (name, child) in &children {
            let status = loop {
                if let Some(status) = child.ended() {
                    break status;
                }
                assert!(started.elapsed() < Duration::from_secs(20), "{name} does not end");
                std::thread::sleep(Duration::from_millis(5));
            };
            let how = ["", "it ended with an error", "it ended early", "it ended late"];
            assert_eq!(status, 0, "{name}: {}", how.get(status as usize).unwrap_or(&"the child died"));
        }
    }

    /// The thread can be in another wait at the stop than at the look before it. The
    /// arguments of the call tell.
    #[test]
    fn a_wait_with_other_arguments_has_only_just_begun() {
        // SAFETY: the child makes system calls alone, until the test ends it.
        let child = unsafe { libc::fork() };
        if child == 0 {
            let mut event = libc::epoll_event { events: 0, u64: 0 };
            // SAFETY: a new descriptor, and room for one event.
            unsafe {
                let fd = libc::epoll_create1(0);
                loop {
                    libc::epoll_wait(fd, &mut event, 1, 60_000);
                }
            }
        }
        assert!(child > 0, "fork failed: {}", std::io::Error::last_os_error());
        let (child, pid) = (Child(child), child as u32);
        let from = Instant::now();
        let mut looked = loop {
            let waits = Waits::of(pid, &[pid]);
            if waits.of.contains_key(&pid) {
                break waits;
            }
            assert!(from.elapsed() < Duration::from_secs(20), "the child does not wait");
            std::thread::sleep(Duration::from_millis(5));
        };
        // SAFETY: stops a child of the test's own, and reads its registers.
        let mut regs = unsafe {
            assert_eq!(libc::ptrace(libc::PTRACE_SEIZE, child.0, 0, 0), 0);
            assert_eq!(libc::ptrace(libc::PTRACE_INTERRUPT, child.0, 0, 0), 0);
            assert_eq!(libc::waitpid(child.0, std::ptr::null_mut(), libc::__WALL), child.0);
            let mut regs: Regs = std::mem::zeroed();
            assert_eq!(libc::ptrace(libc::PTRACE_GETREGS, child.0, 0, &mut regs as *mut Regs), 0);
            regs
        };
        crate::interrupted::make_again(pid, &mut regs);
        assert!(looked.end(pid, pid).is_some(), "the same wait");
        looked.of.get_mut(&pid).unwrap().call.1[3] = 5_000;
        assert!(looked.end(pid, pid).is_none(), "it had another limit at the look");
    }

    #[test]
    fn a_wait_without_a_limit_has_no_end() {
        let of = |nr, at: usize, value: u64| {
            let mut arguments = [0; 6];
            arguments[at] = value;
            Limit::of(nr).is_some_and(|limit| limit.set(&arguments))
        };
        assert!(of(libc::SYS_epoll_wait, 3, 60_000));
        assert!(!of(libc::SYS_epoll_wait, 3, u32::MAX as u64), "-1 waits for ever");
        assert!(of(libc::SYS_rt_sigtimedwait, 2, 0x7ffc_1000));
        assert!(!of(libc::SYS_rt_sigtimedwait, 2, 0), "sigwaitinfo has no limit");
        assert!(!of(libc::SYS_read, 3, 1));
    }
}
