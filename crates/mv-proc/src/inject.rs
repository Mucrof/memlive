//! Calls made by a thread of a running program, for loading the preload
//! agent into it, on x86-64 and aarch64.
//!
//! One thread is stopped with ptrace (`PTRACE_SEIZE`, then
//! `PTRACE_INTERRUPT`); the others go on, so that locks they hold are
//! released as they run. Its registers are saved, then set for a call of a
//! function whose return address is a parking trampoline (pushed on
//! x86-64, in the link register x30 on aarch64): a page mviewer has the
//! program map and writes a small stub into, which saves the call's result
//! and then blocks the thread for ever in a `ppoll` of no descriptors (no
//! processor spent). When the function returns, the thread runs into the
//! stub; mviewer sees it there, reads the result from the stub's slot, and
//! puts the thread's own registers back. A thread stopped inside a system
//! call has, on x86-64, `orig_rax` set to -1 for the call, so that the
//! kernel restarts nothing in it; on aarch64 the kernel has already rewound
//! it to the system call's instruction, with its first argument back in x0,
//! before the stop. With its own registers back, its system call restarts
//! as it would have.
//!
//! The trampoline is why an injection leaves the program alive even if
//! mviewer dies while a thread's registers are hijacked: the thread, resumed by
//! the kernel when its tracer is gone, runs into the stub (or stays in it) and
//! blocks for ever, rather than fault at address 0 and take the SIGSEGV's
//! default action, death. Signals are blocked on the thread for the whole
//! hijack, every catchable one but those a fault raises (which the kernel would
//! unblock itself, resetting the program's handler), so no handler runs on its
//! borrowed registers; the bootstrap `mmap` of the page returns to libc's
//! `pause` (the one call whose result is read from the maps, not a register),
//! so even it survives a death.
//!
//! The thread must be at a safe point. `dlopen` allocates and takes the
//! dynamic loader's lock: a thread stopped inside malloc, or holding that
//! lock, would wait for itself for ever. [`Thread::at_safe_point`] takes
//! only a thread blocked in a system call that waits ([`WAITS`]: reads,
//! polls, sleeps, lock waits), which malloc's internal functions make only
//! to wait for an arena's lock, in a function given to avoid; and it walks
//! the thread's stack frame by frame, as the call frame information of the
//! code says ([`FrameRule`], which the caller reads from the program's
//! files), up to the outermost frame, refusing a thread with a return
//! address into code it is given to avoid, or into a signal handler's
//! return (past which the code the handler interrupted lies), or whose
//! stack it cannot walk to its end. Its stack must also have
//! [`STACK_ROOM`] free below the stack pointer, for the loader's own
//! frames.
//!
//! A call that does not return within ten seconds is not given up: its
//! frames may hold a lock (the loader's, an arena's) that every other
//! thread would then wait for, for ever. The thread is let go inside the
//! call, its signals still blocked, and parks in the stub when the call
//! returns; mviewer says the program may be wedged. A call that faults
//! cannot go on: the thread gets its own registers back, and mviewer says
//! the same.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};

use crate::stop::wait_lock;

/// An argument of a remote call: a number, or bytes copied below the
/// thread's stack, whose address is passed.
pub enum Arg<'a> {
    Int(u64),
    Bytes(&'a [u8]),
}

/// The parking trampoline (see the module documentation): a page in the
/// program, mapped and written while the first call is made, that every
/// injected call returns into.
#[derive(Clone, Copy)]
struct Park {
    /// The page, readable, writable and executable.
    page: u64,
    /// Its length (one page).
    len: u64,
    /// Where the stub saves a call's result; read after the call parks.
    slot: u64,
    /// The stub's blocking loop, past the instruction that saves the
    /// result: a program counter in `loop_start..code_end` is in the loop,
    /// so the call has returned and the slot already holds the result (a
    /// counter still at the save instruction does not, so it is not
    /// counted as parked).
    loop_start: u64,
    code_end: u64,
    /// libc's `pause`, the return address of the bootstrap `mmap` and of
    /// the `munmap` that takes the page away at the end.
    pause: u64,
    /// libc's `munmap`, to take the page away on a clean detach.
    munmap: u64,
}

/// How the function at an address keeps its frame, as its call frame
/// information (`.eh_frame`) says: what [`Thread::at_safe_point`] walks a
/// stack by. The canonical frame address is the stack pointer before the
/// call into the function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameRule {
    /// No frame pointer: the canonical frame address is the stack pointer
    /// plus `cfa`; the return address is at the canonical frame address
    /// plus `ra`, and the caller's frame pointer, if the function saved
    /// it, at the canonical frame address plus `fp`.
    Frameless { cfa: i64, ra: i64, fp: Option<i64> },
    /// As `Frameless`, the return address still in the link register
    /// (aarch64).
    LinkRegister { cfa: i64, fp: Option<i64> },
    /// The function keeps a frame pointer, which points at the frame record
    /// it saved (its caller's frame pointer, then its return address); the
    /// canonical frame address is the frame pointer plus `cfa`.
    Framed { cfa: i64 },
    /// The outermost frame: a program's start, or a thread's.
    Outermost,
    /// No call frame information for the address.
    Unknown,
}

/// The most frames [`Thread::at_safe_point`] walks.
const MAX_FRAMES: usize = 512;

/// A thread of another process, stopped under ptrace for calls.
pub struct Thread {
    pid: u32,
    tid: u32,
    saved: regs::Regs,
    /// A signal that came for the thread while it was stopped or calling,
    /// delivered when it is let go.
    signal: i32,
    /// The thread's blocked-signal mask before [`Thread::prepare`] blocked
    /// signals ([`BLOCKED`]) for the hijack, put back when it is let go;
    /// `masked` says whether it was changed.
    mask: u64,
    masked: bool,
    /// The trampoline, once [`Thread::prepare`] has made it.
    park: Option<Park>,
    /// False once a call did not return as expected (a fault, or a
    /// timeout): the page is then left in place rather than unmapped
    /// through a thread whose state is in doubt.
    healthy: bool,
    /// Set once a call has not returned in time: the thread is left inside
    /// it, not given its own registers back (see the module documentation).
    stranded: bool,
    /// Test-only (set by the `MV_INJECT_PAUSE` environment variable): the
    /// first call, once it has parked, hangs with the thread's registers
    /// still hijacked, so that a test can kill mviewer at that moment.
    pause_test: bool,
    /// Calls that have parked so far.
    parked: u32,
    /// Whether the thread is running (let go with `PTRACE_CONT`) rather
    /// than stopped: its registers may be set only while it is stopped, so
    /// a method that lets it run stops it again before it returns, and
    /// `Drop` stops it if one did not.
    running: bool,
    /// Holds `stop::WAIT_LOCK` while the thread is stopped: the poller must
    /// not wait meanwhile (see `stop`).
    _lock: std::sync::MutexGuard<'static, ()>,
}

/// Bytes of the thread's stack left alone below its stack pointer: the red
/// zone (128 bytes) and room to spare.
const BELOW_STACK: u64 = 4096;

/// Stack that must be mapped below the stack pointer of the thread chosen
/// for calls: `dlopen` and the agent's entry point run on it, and `dlopen`
/// alone can use tens of kilobytes.
pub const STACK_ROOM: u64 = 64 * 1024;

impl Thread {
    /// Stops thread `tid` of process `pid` (root, or mviewer its ancestor).
    pub fn stop(pid: u32, tid: u32) -> Result<Thread> {
        let lock = wait_lock();
        let t = tid as libc::pid_t;
        // SAFETY: plain ptrace requests on a thread id; results checked.
        unsafe {
            if libc::ptrace(libc::PTRACE_SEIZE, t, 0, 0) != 0 {
                bail!("cannot trace thread {tid}: {}", std::io::Error::last_os_error());
            }
            if libc::ptrace(libc::PTRACE_INTERRUPT, t, 0, 0) != 0 {
                let e = std::io::Error::last_os_error();
                libc::ptrace(libc::PTRACE_DETACH, t, 0, 0);
                bail!("cannot stop thread {tid}: {e}");
            }
        }
        let mut thread = Thread {
            pid,
            tid,
            saved: regs::zero(),
            signal: 0,
            mask: 0,
            masked: false,
            park: None,
            healthy: true,
            stranded: false,
            pause_test: std::env::var_os("MV_INJECT_PAUSE").is_some(),
            parked: 0,
            running: false,
            _lock: lock,
        };
        thread.wait_stop(Duration::from_secs(2))?;
        thread.saved = regs::get(tid).with_context(|| format!("reading the registers of thread {tid}"))?;
        Ok(thread)
    }

    /// Whether the thread's stack has [`STACK_ROOM`] mapped below its stack
    /// pointer, so the injected calls have room to run. A thread without it is
    /// passed over for another.
    pub fn has_stack_room(&self) -> bool {
        let sp = regs::sp(&self.saved);
        self.stack().is_some_and(|(lo, _)| sp - lo >= STACK_ROOM)
    }

    /// The mapping that holds the thread's stack pointer: (start, end).
    fn stack(&self) -> Option<(u64, u64)> {
        let sp = regs::sp(&self.saved);
        let maps = std::fs::read_to_string(format!("/proc/{}/task/{}/maps", self.pid, self.tid)).ok()?;
        maps.lines().find_map(|line| {
            let (lo, hi) = line.split_once(' ')?.0.split_once('-')?;
            let (lo, hi) = (u64::from_str_radix(lo, 16).ok()?, u64::from_str_radix(hi, 16).ok()?);
            (lo..hi).contains(&sp).then_some((lo, hi))
        })
    }

    /// Makes the parking trampoline (see the module documentation), ready
    /// for [`Thread::call`], and blocks signals ([`BLOCKED`]) on the thread
    /// for the whole hijack. `mmap`, `pause` and `munmap` are the program's
    /// libc functions. Called once, after the thread is stopped.
    pub fn prepare(&mut self, mmap: u64, pause: u64, munmap: u64) -> Result<()> {
        if !self.has_stack_room() {
            bail!("the thread's stack has less than {STACK_ROOM} bytes free");
        }
        // One readable, writable and executable page, its return the libc
        // `pause` so the bootstrap too survives mviewer's death; its
        // address is read from the maps, not a register (`pause` would
        // clobber it).
        let len = 4096u64;
        let prot = (libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC) as u64;
        let flags = (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u64;
        let before = self.rwx_pages();
        // No signal handler runs on the borrowed registers. Blocked just
        // before they are borrowed: mviewer dying in between would leave
        // the thread running its own code with its signals blocked.
        let mask = get_sigmask(self.tid).context("reading the thread's signal mask")?;
        if !set_sigmask(self.tid, mask | BLOCKED) {
            bail!("cannot block the thread's signals: {}", std::io::Error::last_os_error());
        }
        (self.mask, self.masked) = (mask, true);
        self.launch(
            mmap,
            &[Arg::Int(0), Arg::Int(len), Arg::Int(prot), Arg::Int(flags), Arg::Int(u64::MAX), Arg::Int(0)],
            pause,
        )?;
        let page = self.await_new_page(&before, Duration::from_secs(2))?;
        self.interrupt()?;
        let (bytes, slot_off, loop_start, code_len) = regs::trampoline();
        self.write_code(page, &bytes).context("writing the parking trampoline")?;
        self.park = Some(Park {
            page,
            len,
            slot: page + slot_off as u64,
            loop_start: page + loop_start as u64,
            code_end: page + code_len as u64,
            pause,
            munmap,
        });
        Ok(())
    }

    /// The start addresses of the program's readable, writable and
    /// executable anonymous mappings: the parking page is one, told from
    /// those there before it by the difference.
    fn rwx_pages(&self) -> BTreeSet<u64> {
        let mut set = BTreeSet::new();
        let Ok(maps) = std::fs::read_to_string(format!("/proc/{}/maps", self.pid)) else {
            return set;
        };
        for line in maps.lines() {
            let mut f = line.split_whitespace();
            let (Some(range), Some(perms)) = (f.next(), f.next()) else { continue };
            // Anonymous: no pathname in the sixth field.
            if perms == "rwxp"
                && f.nth(3).is_none()
                && let Some(lo) = range.split('-').next()
                && let Ok(lo) = u64::from_str_radix(lo, 16)
            {
                set.insert(lo);
            }
        }
        set
    }

    /// Waits for one new readable, writable and executable page to appear
    /// since `before` (the bootstrap `mmap` returning), at most `limit`;
    /// the single new page, or an error if none or several appear.
    fn await_new_page(&self, before: &BTreeSet<u64>, limit: Duration) -> Result<u64> {
        let start = Instant::now();
        loop {
            let now: Vec<u64> = self.rwx_pages().difference(before).copied().collect();
            match now.as_slice() {
                [page] => return Ok(*page),
                [] if start.elapsed() < limit => std::thread::sleep(Duration::from_millis(1)),
                [] => bail!("the program's mapping of the parking page did not appear"),
                _ => bail!("several new executable mappings appeared; cannot tell the parking page"),
            }
        }
    }

    pub fn tid(&self) -> u32 {
        self.tid
    }

    /// Waits until the thread is in the stop `PTRACE_INTERRUPT` asked for,
    /// keeping a signal that comes meanwhile for later.
    fn wait_stop(&mut self, limit: Duration) -> Result<()> {
        let start = std::time::Instant::now();
        loop {
            let (signal, interrupt) = self.wait(limit.saturating_sub(start.elapsed()))?;
            if interrupt {
                return Ok(());
            }
            // A signal on its way to the thread: kept, the thread goes on
            // to the stop.
            if signal != 0 {
                self.signal = signal;
            }
            // SAFETY: the thread is in a ptrace stop.
            unsafe { libc::ptrace(libc::PTRACE_CONT, self.tid as libc::pid_t, 0, 0) };
        }
    }

    /// The next stop of the thread, within `limit`: its signal, and whether
    /// it is the stop `PTRACE_INTERRUPT` asked for. Only stops are collected
    /// (`waitid` with `WSTOPPED`): an exit status, which belongs to whoever
    /// started the program, never is, as in `stop`.
    fn wait(&self, limit: Duration) -> Result<(i32, bool)> {
        let start = std::time::Instant::now();
        let tid = self.tid;
        loop {
            // SAFETY: plain data, filled by waitid.
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            // SAFETY: a valid out-parameter; stopped threads only.
            let r = unsafe {
                libc::waitid(libc::P_PID, tid as libc::id_t, &mut info, libc::WSTOPPED | libc::WNOHANG | libc::__WALL)
            };
            // SAFETY: si_pid is valid for the CLD_* codes waitid reports.
            if r == 0 && unsafe { info.si_pid() } != 0 {
                // SAFETY: plain data, filled by the request below.
                let mut si: libc::siginfo_t = unsafe { std::mem::zeroed() };
                // A group stop has no signal information: neither a signal
                // nor the interrupt.
                // SAFETY: the thread is in a ptrace stop; a valid out-parameter.
                unsafe {
                    libc::ptrace(libc::PTRACE_GETSIGINFO, tid as libc::pid_t, 0, &mut si as *mut libc::siginfo_t)
                };
                let interrupt = si.si_signo == libc::SIGTRAP && (si.si_code >> 8) == libc::PTRACE_EVENT_STOP;
                return Ok((if interrupt { 0 } else { si.si_signo }, interrupt));
            }
            if r != 0 {
                bail!("waiting for thread {tid}: {}", std::io::Error::last_os_error());
            }
            if !std::path::Path::new(&format!("/proc/{}/task/{tid}", self.pid)).exists() {
                bail!("thread {tid} ended");
            }
            if start.elapsed() >= limit {
                bail!("thread {tid} did not stop");
            }
            std::thread::sleep(Duration::from_micros(100));
        }
    }

    /// Whether the thread is blocked in a system call of [`WAITS`], and none of
    /// its frames is in the code ranges `avoid` (start, end) nor returns into a
    /// signal handler's return (`rt_sigreturn`). A thread in malloc's internal
    /// functions, which malloc and free reach by a jump that leaves no return
    /// address into them, holds an arena's lock that `dlopen` would wait for;
    /// they make no system call of [`WAITS`] but the wait for such a lock,
    /// inside `__lll_lock_wait_private`, which the caller avoids. A signal
    /// handler's frame hides the code it interrupted, malloc's included.
    ///
    /// The frames are walked by the call frame information that `rule`
    /// gives for each address (the instruction pointer's, then the call
    /// before each return address), so code built without frame pointers
    /// is walked as well, up to the outermost frame; a thread whose stack
    /// cannot be walked there (code without call frame information, a frame
    /// outside the stack) is refused, which costs a thread, never a hang.
    pub fn at_safe_point(&self, avoid: &[(u64, u64)], mut rule: impl FnMut(u64) -> FrameRule) -> bool {
        if !self.syscall().is_some_and(|nr| WAITS.contains(&nr)) {
            return false;
        }
        let inside = |a: u64| avoid.iter().any(|&(s, e)| (s..e).contains(&a));
        let r = &self.saved;
        let Some((_, end)) = self.stack() else { return false };
        let (mut sp, mut fp) = (regs::sp(r), regs::fp(r));
        // The address a frame is at: the instruction pointer for the first,
        // then the call before each return address.
        let mut at = regs::pc(r);
        for depth in 0..MAX_FRAMES {
            if inside(at) {
                return false;
            }
            let read = |a: Option<u64>| a.and_then(|a| self.read_words(a)).map(|[w, _]| w);
            let (ret, cfa) = match rule(at) {
                FrameRule::Outermost => return true,
                FrameRule::Unknown => return false,
                FrameRule::Frameless { cfa, ra, fp: saved } => {
                    let Some(cfa) = sp.checked_add_signed(cfa) else { return false };
                    if let Some(o) = saved {
                        let Some(v) = read(cfa.checked_add_signed(o)) else { return false };
                        fp = v;
                    }
                    let Some(ret) = read(cfa.checked_add_signed(ra)) else { return false };
                    (ret, cfa)
                }
                // Only the first frame's link register is known.
                FrameRule::LinkRegister { cfa, fp: saved } => {
                    let (Some(lr), Some(cfa), 0) = (regs::lr(r), sp.checked_add_signed(cfa), depth) else {
                        return false;
                    };
                    if let Some(o) = saved {
                        let Some(v) = read(cfa.checked_add_signed(o)) else { return false };
                        fp = v;
                    }
                    (lr, cfa)
                }
                FrameRule::Framed { cfa } => {
                    if fp < sp || fp & 7 != 0 {
                        return false;
                    }
                    let (Some([next, ret]), Some(cfa)) = (self.read_words(fp), fp.checked_add_signed(cfa)) else {
                        return false;
                    };
                    fp = next;
                    (ret, cfa)
                }
            };
            // Each frame lies above the one it called, within the stack.
            if cfa <= sp || cfa > end {
                return false;
            }
            let ret = regs::strip(ret);
            // A zero return address ends the stack, as a thread's start
            // leaves it.
            if ret == 0 {
                return true;
            }
            if self.is_signal_return(ret) {
                return false;
            }
            (sp, at) = (cfa, ret - 1);
        }
        false
    }

    /// Whether the code at `ret` is a signal handler's return: the
    /// `rt_sigreturn` trampoline the handler was called to return into, the
    /// C library's on x86-64 (`__restore_rt`), the vDSO's on aarch64.
    fn is_signal_return(&self, ret: u64) -> bool {
        // mov rax, 15; syscall
        #[cfg(target_arch = "x86_64")]
        const CODE: &[u8] = &[0x48, 0xc7, 0xc0, 0x0f, 0x00, 0x00, 0x00, 0x0f, 0x05];
        // mov x8, #139; svc #0
        #[cfg(target_arch = "aarch64")]
        const CODE: &[u8] = &[0x68, 0x11, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4];
        self.read_words(ret).is_some_and(|w| {
            let bytes: Vec<u8> = w.iter().flat_map(|x| x.to_ne_bytes()).collect();
            bytes.starts_with(CODE)
        })
    }

    /// The system call the thread was stopped in or had just made, if any.
    /// On x86-64 `orig_rax`, which the kernel keeps from a system call's
    /// entry to its return and sets to -1 for a stop from user code. On
    /// aarch64 the number is in x8, the instruction at the program counter
    /// the `svc` (rewound to it to restart the call) or the one before it.
    fn syscall(&self) -> Option<i64> {
        #[cfg(target_arch = "x86_64")]
        {
            let nr = self.saved.orig_rax as i64;
            (nr >= 0).then_some(nr)
        }
        #[cfg(target_arch = "aarch64")]
        {
            const SVC: u32 = 0xd400_0001;
            let pc = regs::pc(&self.saved);
            let [word, _] = self.read_words(pc.checked_sub(4)?)?;
            let (before, at) = (word as u32, (word >> 32) as u32);
            (before == SVC || at == SVC).then_some(self.saved.x[8] as i64)
        }
    }

    fn read_words(&self, at: u64) -> Option<[u64; 2]> {
        let mut out = [0u64; 2];
        let local = libc::iovec { iov_base: out.as_mut_ptr().cast(), iov_len: 16 };
        let remote = libc::iovec { iov_base: at as *mut libc::c_void, iov_len: 16 };
        // SAFETY: reads 16 bytes of the other process into `out`.
        let n = unsafe { libc::process_vm_readv(self.pid as libc::pid_t, &local, 1, &remote, 1, 0) };
        (n == 16).then_some(out)
    }

    /// Reads a string of at most `max` bytes at `at` in the process.
    pub fn read_string(&self, at: u64, max: usize) -> String {
        let mut out = vec![0u8; max];
        let local = libc::iovec { iov_base: out.as_mut_ptr().cast(), iov_len: max };
        let remote = libc::iovec { iov_base: at as *mut libc::c_void, iov_len: max };
        // SAFETY: reads up to `max` bytes of the other process into `out`.
        let n = unsafe { libc::process_vm_readv(self.pid as libc::pid_t, &local, 1, &remote, 1, 0) };
        out.truncate(n.max(0) as usize);
        let end = out.iter().position(|&b| b == 0).unwrap_or(out.len());
        String::from_utf8_lossy(&out[..end]).into_owned()
    }

    fn write(&self, at: u64, data: &[u8]) -> Result<()> {
        let local = libc::iovec { iov_base: data.as_ptr() as *mut libc::c_void, iov_len: data.len() };
        let remote = libc::iovec { iov_base: at as *mut libc::c_void, iov_len: data.len() };
        // SAFETY: writes `data` into the other process, below its stack.
        let n = unsafe { libc::process_vm_writev(self.pid as libc::pid_t, &local, 1, &remote, 1, 0) };
        if n != data.len() as isize {
            bail!("cannot write into process {}: {}", self.pid, std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// Writes code into the process a word at a time through
    /// `PTRACE_POKEDATA`, not `process_vm_writev`: the kernel's ptrace
    /// write brings the processor's instruction cache in step with the
    /// code written into an executable page (`copy_to_user_page`, which a
    /// 64-bit ARM processor needs), and `process_vm_writev` does not.
    /// `code` is a whole number of words.
    fn write_code(&self, at: u64, code: &[u8]) -> Result<()> {
        for (i, chunk) in code.chunks(8).enumerate() {
            let mut word = [0u8; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            let (addr, word) = (at + 8 * i as u64, u64::from_ne_bytes(word));
            // SAFETY: the thread is in a ptrace stop; writes one word of
            // the parking page.
            let r = unsafe {
                libc::ptrace(
                    libc::PTRACE_POKEDATA,
                    self.tid as libc::pid_t,
                    addr as *mut libc::c_void,
                    word as *mut libc::c_void,
                )
            };
            if r != 0 {
                bail!("cannot write into process {}: {}", self.pid, std::io::Error::last_os_error());
            }
        }
        Ok(())
    }

    /// Calls the function at `func` with up to six arguments in the
    /// thread, and returns what it returned. The call returns into the
    /// parking trampoline (see the module documentation), where mviewer
    /// reads the result; the thread's own registers are put back after.
    /// [`Thread::prepare`] must have run.
    pub fn call(&mut self, func: u64, args: &[Arg]) -> Result<u64> {
        let park = self.park.ok_or_else(|| anyhow!("the thread was not prepared for calls"))?;
        self.launch(func, args, park.page)?;
        let result = match self.run_until_parked(&park) {
            Ok(result) => result,
            Err(e) => {
                // The thread is left stopped but hijacked, and the page in
                // place (its state is in doubt). After a fault `Drop` gives
                // it its own registers back; after a timeout it lets it go
                // inside the call (see the module documentation).
                self.healthy = false;
                return Err(e);
            }
        };
        // Test-only: hang with the thread still parked in the stub and its
        // registers still hijacked (not yet restored), so that a test can
        // kill mviewer at the one moment an injected call is in flight and
        // see that the program lives on.
        if self.pause_test && self.parked == 1 {
            eprintln!("mv-inject: a call is parked");
            loop {
                std::thread::sleep(Duration::from_secs(1));
            }
        }
        self.restore();
        Ok(result)
    }

    /// Sets the thread's registers for a call of `func` with `args` and the
    /// return address `ret`, and lets it run. Does not wait.
    fn launch(&mut self, func: u64, args: &[Arg], ret: u64) -> Result<()> {
        if args.len() > 6 {
            bail!("at most six arguments");
        }
        let mut r = self.saved;
        // Bytes go below the red zone, the call's stack below them, aligned
        // to 16 bytes at the call, with `ret` as the return address.
        let mut sp = (regs::sp(&self.saved) - BELOW_STACK) & !15;
        let mut values = [0u64; 6];
        for (v, a) in values.iter_mut().zip(args) {
            *v = match a {
                Arg::Int(n) => *n,
                Arg::Bytes(b) => {
                    sp = (sp - b.len() as u64) & !15;
                    self.write(sp, b)?;
                    sp
                }
            };
        }
        if regs::PUSHES_RETURN {
            sp -= 8;
            self.write(sp, &ret.to_ne_bytes())?;
        }
        regs::set_call(&mut r, func, values, sp, ret);
        if !regs::set(self.tid, &r) {
            bail!("cannot set the registers of thread {}", self.tid);
        }
        // SAFETY: the thread is stopped under our ptrace.
        unsafe { libc::ptrace(libc::PTRACE_CONT, self.tid as libc::pid_t, 0, 0) };
        self.running = true;
        Ok(())
    }

    /// Runs the thread until it returns into the parking stub (a program
    /// counter in its loop, `loop_start..code_end`), reading the result from
    /// `slot`; or at most ten seconds. On a timeout the thread is left
    /// stopped, its registers hijacked, for the caller to restore.
    fn run_until_parked(&mut self, park: &Park) -> Result<u64> {
        let tid = self.tid as libc::pid_t;
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            // A little time to make progress, then a look.
            std::thread::sleep(Duration::from_micros(200));
            self.interrupt()?;
            let now = regs::get(self.tid).context("reading the registers during the call")?;
            let pc = regs::pc(&now);
            if (park.loop_start..park.code_end).contains(&pc) {
                self.parked += 1;
                let [result, _] =
                    self.read_words(park.slot).ok_or_else(|| anyhow!("could not read the call's result"))?;
                return Ok(result);
            }
            if Instant::now() >= deadline {
                self.stranded = true;
                bail!(
                    "the call into the program did not return in 10 s; thread {} is left to finish it and park, and \
                     the program may be wedged meanwhile",
                    self.tid
                );
            }
            // SAFETY: the thread is stopped under our ptrace.
            unsafe { libc::ptrace(libc::PTRACE_CONT, tid, 0, 0) };
            self.running = true;
        }
    }

    /// Stops the running thread (`PTRACE_INTERRUPT`) and waits for the
    /// group-stop it asks for, keeping any signal sent to it meanwhile for
    /// when it is let go. A fault in the hijacked thread, never expected,
    /// ends it with an error, its signal dropped: it is the call's, not the
    /// program's.
    fn interrupt(&mut self) -> Result<()> {
        // SAFETY: the thread is under our ptrace.
        unsafe { libc::ptrace(libc::PTRACE_INTERRUPT, self.tid as libc::pid_t, 0, 0) };
        loop {
            let (sig, interrupt) = self.wait(Duration::from_secs(10))?;
            if interrupt {
                self.running = false;
                return Ok(());
            }
            if sig != 0 && is_fault(self.tid, sig) {
                self.running = false;
                let pc = regs::get(self.tid).map(|r| regs::pc(&r)).unwrap_or(0);
                bail!(
                    "the call into the program faulted (signal {sig}) at {pc:#x}; the program may be wedged if it \
                     held a lock there"
                );
            }
            if sig != 0 {
                self.signal = sig;
            }
            // SAFETY: the thread is in a ptrace stop.
            unsafe { libc::ptrace(libc::PTRACE_CONT, self.tid as libc::pid_t, 0, 0) };
        }
    }

    /// Puts the thread's own registers back.
    fn restore(&self) {
        regs::set(self.tid, &self.saved);
    }

    /// Takes the parking page away on a clean detach, so no executable page
    /// is left in the program: the thread's own registers go back first (it
    /// is no longer in the page), then a `munmap` call returning to libc's
    /// `pause` (not the stub, which the page holds) frees it.
    fn unmap_parking(&mut self, park: &Park) {
        self.restore();
        if self.launch(park.munmap, &[Arg::Int(park.page), Arg::Int(park.len)], park.pause).is_err() {
            return;
        }
        // The page gone from the maps means munmap returned.
        let start = Instant::now();
        while self.rwx_pages().contains(&park.page) && start.elapsed() < Duration::from_secs(1) {
            std::thread::sleep(Duration::from_millis(1));
        }
        let _ = self.interrupt();
    }
}

/// The registers, as each machine has them.
#[cfg(target_arch = "x86_64")]
mod regs {
    pub type Regs = libc::user_regs_struct;

    /// Whether a call's return address goes on the stack.
    pub const PUSHES_RETURN: bool = true;

    pub fn zero() -> Regs {
        // SAFETY: plain integers, for which zero is valid.
        unsafe { std::mem::zeroed() }
    }

    pub fn get(tid: u32) -> Option<Regs> {
        // SAFETY: plain data, filled by the request below.
        let mut r: Regs = unsafe { std::mem::zeroed() };
        // SAFETY: the thread is stopped under our ptrace; a valid out-parameter.
        let ok = unsafe { libc::ptrace(libc::PTRACE_GETREGS, tid as libc::pid_t, 0, &mut r as *mut Regs) } == 0;
        ok.then_some(r)
    }

    pub fn set(tid: u32, r: &Regs) -> bool {
        // SAFETY: the thread is stopped under our ptrace; a full set of
        // registers.
        unsafe { libc::ptrace(libc::PTRACE_SETREGS, tid as libc::pid_t, 0, r as *const Regs) == 0 }
    }

    pub fn pc(r: &Regs) -> u64 {
        r.rip
    }

    pub fn sp(r: &Regs) -> u64 {
        r.rsp
    }

    pub fn fp(r: &Regs) -> u64 {
        r.rbp
    }

    pub fn lr(_: &Regs) -> Option<u64> {
        None
    }

    pub fn strip(a: u64) -> u64 {
        a
    }

    /// `r` set for a call of `func` with `args`, the stack at `sp`, which
    /// holds the return address (`_ret`, pushed by the caller); not in a
    /// system call any more.
    pub fn set_call(r: &mut Regs, func: u64, args: [u64; 6], sp: u64, _ret: u64) {
        (r.rdi, r.rsi, r.rdx, r.rcx, r.r8, r.r9) = (args[0], args[1], args[2], args[3], args[4], args[5]);
        (r.rsp, r.rip, r.rax, r.orig_rax) = (sp, func, 0, u64::MAX);
    }

    /// The parking stub (see the module documentation): it saves the call's
    /// result (in `rax`) to a slot, then blocks for ever in a `ppoll` of no
    /// descriptors. Returns the page's bytes (code then an eight-byte slot),
    /// the slot's offset, the offset of the blocking loop (past the result
    /// save), and the length of the code. Position-independent.
    pub fn trampoline() -> (Vec<u8>, usize, usize, usize) {
        let mut c: Vec<u8> = Vec::new();
        // mov [rip + disp32], rax  (disp filled once the slot's place is known)
        c.extend_from_slice(&[0x48, 0x89, 0x05, 0, 0, 0, 0]);
        let after_mov = c.len();
        let loop_start = c.len();
        c.extend_from_slice(&[0x48, 0x31, 0xff]); // xor rdi, rdi   (fds = NULL)
        c.extend_from_slice(&[0x48, 0x31, 0xf6]); // xor rsi, rsi   (nfds = 0)
        c.extend_from_slice(&[0x48, 0x31, 0xd2]); // xor rdx, rdx   (timeout = NULL)
        c.extend_from_slice(&[0x4d, 0x31, 0xd2]); // xor r10, r10   (sigmask = NULL)
        c.extend_from_slice(&[0xb8, 0x0f, 0x01, 0x00, 0x00]); // mov eax, 271 (SYS_ppoll)
        c.extend_from_slice(&[0x0f, 0x05]); // syscall
        let jmp_at = c.len();
        let rel = loop_start as i64 - (jmp_at as i64 + 2);
        c.push(0xeb);
        c.push(rel as i8 as u8); // jmp loop_start
        let code_len = c.len();
        let slot_off = code_len.next_multiple_of(8);
        c.resize(slot_off, 0x90); // pad with nop to the slot
        let disp = slot_off as i64 - after_mov as i64;
        c[3..7].copy_from_slice(&(disp as i32).to_le_bytes());
        c.extend_from_slice(&0u64.to_ne_bytes()); // the slot
        (c, slot_off, loop_start, code_len)
    }
}

/// The registers, as each machine has them: on aarch64 the kernel's
/// `user_pt_regs` (x0 to x30, sp, pc, pstate) through `PTRACE_GETREGSET`.
#[cfg(target_arch = "aarch64")]
mod regs {
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct Regs {
        pub x: [u64; 31],
        pub sp: u64,
        pub pc: u64,
        pub pstate: u64,
    }

    /// Whether a call's return address goes on the stack: in x30 here.
    pub const PUSHES_RETURN: bool = false;

    pub fn zero() -> Regs {
        Regs::default()
    }

    pub fn get(tid: u32) -> Option<Regs> {
        let mut r = Regs::default();
        let mut iov = libc::iovec { iov_base: (&mut r as *mut Regs).cast(), iov_len: size_of::<Regs>() };
        // SAFETY: the thread is stopped under our ptrace; the vector names
        // a buffer of its length.
        let ok = unsafe {
            libc::ptrace(libc::PTRACE_GETREGSET, tid as libc::pid_t, libc::NT_PRSTATUS, &mut iov as *mut libc::iovec)
        } == 0;
        ok.then_some(r)
    }

    pub fn set(tid: u32, r: &Regs) -> bool {
        let mut iov = libc::iovec { iov_base: (r as *const Regs).cast_mut().cast(), iov_len: size_of::<Regs>() };
        // SAFETY: as above.
        unsafe {
            libc::ptrace(libc::PTRACE_SETREGSET, tid as libc::pid_t, libc::NT_PRSTATUS, &mut iov as *mut libc::iovec)
                == 0
        }
    }

    pub fn pc(r: &Regs) -> u64 {
        r.pc
    }

    pub fn sp(r: &Regs) -> u64 {
        r.sp
    }

    pub fn fp(r: &Regs) -> u64 {
        r.x[29]
    }

    pub fn lr(r: &Regs) -> Option<u64> {
        Some(r.x[30])
    }

    /// A return address without the signature pointer authentication puts
    /// in its top bits (as `mv_trace::cfi::strip_signature`).
    pub fn strip(a: u64) -> u64 {
        let stripped: u64;
        // SAFETY: moves a value through x30, which is declared clobbered.
        unsafe {
            core::arch::asm!("mov x30, {r}", "xpaclri", "mov {s}, x30", r = in(reg) a, s = out(reg) stripped,
                out("x30") _, options(nomem, nostack, preserves_flags))
        };
        stripped
    }

    /// `r` set for a call of `func` with `args`, the stack at `sp`, and the
    /// return address `ret` in the link register.
    pub fn set_call(r: &mut Regs, func: u64, args: [u64; 6], sp: u64, ret: u64) {
        r.x[..6].copy_from_slice(&args);
        (r.x[30], r.sp, r.pc) = (ret, sp, func);
    }

    /// The parking stub (see the module documentation): it saves the call's
    /// result (in `x0`) to a slot, then blocks for ever in a `ppoll` of no
    /// descriptors. Returns the page's bytes (code then an eight-byte slot),
    /// the slot's offset, and the length of the code (a program counter
    /// below it is in the loop). Position-independent.
    pub fn trampoline() -> (Vec<u8>, usize, usize, usize) {
        // adr x16, slot; str x0,[x16]; loop: movz x0..x3,#0; movz x8,#73;
        // svc #0; b loop. Nine instructions, then the slot; the loop (past
        // the two that save the result) starts at the third.
        let loop_start: usize = 2 * 4;
        let code_len: usize = 9 * 4;
        let slot_off = code_len.next_multiple_of(8);
        let off = slot_off as u32; // slot's offset from the `adr` (at offset 0)
        let (immlo, immhi) = (off & 3, (off >> 2) & 0x7ffff);
        let words: [u32; 9] = [
            0x1000_0000 | (immlo << 29) | (immhi << 5) | 16,   // adr x16, slot
            0xf900_0000 | (16 << 5),                           // str x0, [x16]
            0xd280_0000,                                       // movz x0, #0
            0xd280_0001,                                       // movz x1, #0
            0xd280_0002,                                       // movz x2, #0
            0xd280_0003,                                       // movz x3, #0
            0xd280_0000 | (73 << 5) | 8,                       // movz x8, #73 (SYS_ppoll)
            0xd400_0001,                                       // svc #0
            0x1400_0000 | (((2i64 - 8) as u32) & 0x03ff_ffff), // b loop
        ];
        let mut c: Vec<u8> = Vec::new();
        for w in words {
            c.extend_from_slice(&w.to_le_bytes());
        }
        c.resize(slot_off, 0);
        c.extend_from_slice(&0u64.to_ne_bytes()); // the slot
        (c, slot_off, loop_start, code_len)
    }
}

impl Drop for Thread {
    /// Lets the thread go on, with its own registers and signal mask back,
    /// and a signal that came meanwhile. The parking page is taken away
    /// first, unless a call left the thread's state in doubt.
    fn drop(&mut self) {
        // A call that did not return in time: let go inside it, as it is.
        if self.stranded {
            // SAFETY: detaching a thread stopped under our ptrace.
            unsafe { libc::ptrace(libc::PTRACE_DETACH, self.tid as libc::pid_t, 0, self.signal as libc::c_long) };
            return;
        }
        // Its registers may be set only while it is stopped.
        if self.running {
            let _ = self.interrupt();
        }
        if self.healthy
            && let Some(park) = self.park
        {
            self.unmap_parking(&park);
        }
        // The mask right after the registers, for the same reason.
        self.restore();
        if self.masked {
            set_sigmask(self.tid, self.mask);
        }
        // SAFETY: detaching a thread stopped under our ptrace.
        unsafe { libc::ptrace(libc::PTRACE_DETACH, self.tid as libc::pid_t, 0, self.signal as libc::c_long) };
    }
}

/// The signals a fault raises: SIGILL, SIGTRAP, SIGBUS, SIGFPE, SIGSEGV
/// and SIGSYS.
const FAULTS: u64 = sig_bit(libc::SIGILL)
    | sig_bit(libc::SIGTRAP)
    | sig_bit(libc::SIGBUS)
    | sig_bit(libc::SIGFPE)
    | sig_bit(libc::SIGSEGV)
    | sig_bit(libc::SIGSYS);

/// The signals blocked on the thread while its registers are hijacked: every
/// catchable one but those of [`FAULTS`]. Blocking those would not hold them
/// back, since the kernel unblocks a fault's signal to deliver it, but in doing
/// so it resets the program's handler for it to the default; left unblocked, a
/// fault in a call stops the thread for mviewer, the program's handler
/// untouched.
const BLOCKED: u64 = !FAULTS;

/// The system calls a thread may be blocked in to be chosen for the calls
/// (see [`Thread::at_safe_point`]): those that wait, for input, for time,
/// for a child or for a lock of the program's (`futex`).
#[cfg(target_arch = "x86_64")]
pub const WAITS: [i64; 28] = [
    libc::SYS_read,
    libc::SYS_readv,
    libc::SYS_pread64,
    libc::SYS_preadv,
    libc::SYS_recvfrom,
    libc::SYS_recvmsg,
    libc::SYS_recvmmsg,
    libc::SYS_poll,
    libc::SYS_ppoll,
    libc::SYS_select,
    libc::SYS_pselect6,
    libc::SYS_epoll_wait,
    libc::SYS_epoll_pwait,
    libc::SYS_nanosleep,
    libc::SYS_clock_nanosleep,
    libc::SYS_restart_syscall,
    libc::SYS_pause,
    libc::SYS_rt_sigsuspend,
    libc::SYS_rt_sigtimedwait,
    libc::SYS_wait4,
    libc::SYS_waitid,
    libc::SYS_accept,
    libc::SYS_accept4,
    libc::SYS_futex,
    libc::SYS_msgrcv,
    libc::SYS_semtimedop,
    libc::SYS_mq_timedreceive,
    libc::SYS_io_getevents,
];
#[cfg(target_arch = "aarch64")]
pub const WAITS: [i64; 24] = [
    libc::SYS_read,
    libc::SYS_readv,
    libc::SYS_pread64,
    libc::SYS_preadv,
    libc::SYS_recvfrom,
    libc::SYS_recvmsg,
    libc::SYS_recvmmsg,
    libc::SYS_ppoll,
    libc::SYS_pselect6,
    libc::SYS_epoll_pwait,
    libc::SYS_nanosleep,
    libc::SYS_clock_nanosleep,
    libc::SYS_restart_syscall,
    libc::SYS_rt_sigsuspend,
    libc::SYS_rt_sigtimedwait,
    libc::SYS_wait4,
    libc::SYS_waitid,
    libc::SYS_accept,
    libc::SYS_accept4,
    libc::SYS_futex,
    libc::SYS_msgrcv,
    libc::SYS_semtimedop,
    libc::SYS_mq_timedreceive,
    libc::SYS_io_getevents,
];

/// Signal `sig`'s bit in the kernel's set (`sig` from 1 to 64).
const fn sig_bit(sig: i32) -> u64 {
    1 << (sig - 1)
}

/// Whether signal `sig`, for which thread `tid` stopped, is a fault: one of
/// [`FAULTS`] raised by the kernel (a positive `si_code`), not sent by a
/// process. One whose origin cannot be read counts as a fault.
fn is_fault(tid: u32, sig: i32) -> bool {
    if !(1..=64).contains(&sig) || FAULTS & sig_bit(sig) == 0 {
        return false;
    }
    // SAFETY: plain data, filled by the request below.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // SAFETY: the thread is in a signal-delivery stop under our ptrace; a
    // valid out-parameter.
    let r = unsafe { libc::ptrace(libc::PTRACE_GETSIGINFO, tid as libc::pid_t, 0, &mut info as *mut libc::siginfo_t) };
    r != 0 || info.si_code > 0
}

/// The thread's blocked-signal mask (`PTRACE_GETSIGMASK`): the kernel's
/// 64-bit set.
fn get_sigmask(tid: u32) -> Result<u64> {
    let mut mask = 0u64;
    // SAFETY: a stopped thread under our ptrace; `addr` is the set's size
    // and `data` a buffer of it.
    let r = unsafe { libc::ptrace(libc::PTRACE_GETSIGMASK, tid as libc::pid_t, 8usize, &mut mask as *mut u64) };
    if r != 0 {
        bail!("{}", std::io::Error::last_os_error());
    }
    Ok(mask)
}

/// Sets the thread's blocked-signal mask (`PTRACE_SETSIGMASK`); the kernel
/// keeps SIGKILL and SIGSTOP deliverable whatever the mask says. Whether it
/// was set.
fn set_sigmask(tid: u32, mask: u64) -> bool {
    // SAFETY: as in `get_sigmask`.
    unsafe { libc::ptrace(libc::PTRACE_SETSIGMASK, tid as libc::pid_t, 8usize, &mask as *const u64) == 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A child of the test, which may be traced: it sleeps until dropped.
    struct Sleeper(std::process::Child);

    impl Drop for Sleeper {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// `getpid` called in another process returns that process's id, and
    /// the process goes on afterwards; its stack, inside the C library's
    /// sleep, is not at a safe point when that code is to be avoided.
    #[test]
    fn a_call_in_another_process_returns_its_result() {
        // A child can be traced by its parent where ptrace_scope is 1.
        let mut child = Sleeper(std::process::Command::new("sleep").arg("30").spawn().expect("starting sleep"));
        let pid = child.0.id();
        // Until it sleeps ("S" in its stat): an emulated processor can still
        // be loading its libraries after 50 ms, outside the C library.
        let asleep = || {
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
            stat.rsplit_once(") ").is_some_and(|(_, rest)| rest.starts_with('S'))
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !asleep() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let getpid = libc::getpid as unsafe extern "C" fn() -> libc::pid_t as usize as u64;
        // The child's C library is this process's, at another address.
        let (Some(ours), Some(theirs)) = (base_of(std::process::id(), "libc.so"), base_of(pid, "libc.so")) else {
            eprintln!("skipped: no C library found in the maps");
            return;
        };
        let mut t = match Thread::stop(pid, pid) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("skipped: {e:#}");
                return;
            }
        };
        // The parking trampoline needs the program's mmap, pause and munmap
        // (its libc is this process's, at another address).
        let remote = |f: u64| f - ours + theirs;
        let mmap = remote(libc::mmap as unsafe extern "C" fn(_, _, _, _, _, _) -> _ as usize as u64);
        let pause = remote(libc::pause as unsafe extern "C" fn() -> _ as usize as u64);
        let munmap = remote(libc::munmap as unsafe extern "C" fn(_, _) -> _ as usize as u64);
        t.prepare(mmap, pause, munmap).expect("preparing the thread for calls");
        let got = t.call(getpid - ours + theirs, &[]).expect("calling getpid");
        assert_eq!(got, pid as u64);
        let libc_text = text_of(pid, "libc.so").expect("the C library's code");
        assert!(!t.at_safe_point(&[libc_text], |_| FrameRule::Outermost), "sleeping inside the C library, yet safe");
        drop(t);
        std::thread::sleep(Duration::from_millis(50));
        assert!(child.0.try_wait().unwrap().is_none(), "the child did not go on");
    }

    /// The parking stub, run in this process: entered as a call returning
    /// into it enters it, the result in the register calls return it in,
    /// it keeps the result in its slot and then blocks, spending no
    /// processor time. It runs this machine's own bytes and traces
    /// nothing, so the 64-bit ARM stub is checked too under a user-mode
    /// emulator (`qemu-aarch64`), which cannot trace.
    #[test]
    fn the_parking_stub_keeps_the_result_and_blocks() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicI32, Ordering};
        let (code, slot_off, loop_start, code_len) = regs::trampoline();
        assert!(loop_start < code_len && code_len <= slot_off && slot_off % 8 == 0);
        assert_eq!(code.len(), slot_off + 8);
        let prot = libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC;
        // SAFETY: a new private mapping of our own.
        let page =
            unsafe { libc::mmap(std::ptr::null_mut(), 4096, prot, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0) };
        assert_ne!(page, libc::MAP_FAILED);
        let page = page as usize;
        // SAFETY: the page is ours and longer than the code.
        unsafe { std::ptr::copy_nonoverlapping(code.as_ptr(), page as *mut u8, code.len()) };
        #[cfg(target_arch = "aarch64")]
        {
            unsafe extern "C" {
                fn __clear_cache(start: *mut libc::c_char, end: *mut libc::c_char);
            }
            // SAFETY: the instruction cache brought in step with the code
            // just written (libgcc's).
            unsafe { __clear_cache(page as *mut libc::c_char, (page + code.len()) as *mut libc::c_char) };
        }
        let tid = Arc::new(AtomicI32::new(0));
        let shared = tid.clone();
        // Never returns: the thread stays parked until the tests end.
        std::thread::spawn(move || {
            // SAFETY: plain system call.
            shared.store(unsafe { libc::gettid() }, Ordering::Release);
            // SAFETY: the stub only writes its slot, then blocks.
            unsafe { enter(page as u64, 42) }
        });
        let slot = (page + slot_off) as *const u64;
        let deadline = Instant::now() + Duration::from_secs(10);
        // SAFETY: the slot is in our page; the stub writes it once.
        while unsafe { std::ptr::read_volatile(slot) } != 42 {
            assert!(Instant::now() < deadline, "the stub did not keep the result");
            std::thread::sleep(Duration::from_millis(1));
        }
        // Blocked, not spinning: its user and system time in clock ticks.
        let tid = tid.load(Ordering::Acquire);
        let ticks = || -> u64 {
            let stat = std::fs::read_to_string(format!("/proc/self/task/{tid}/stat")).expect("the thread's stat");
            let fields: Vec<&str> = stat.rsplit_once(") ").expect("stat").1.split_whitespace().collect();
            fields[11].parse::<u64>().unwrap() + fields[12].parse::<u64>().unwrap()
        };
        let before = ticks();
        std::thread::sleep(Duration::from_millis(300));
        let spent = ticks() - before;
        assert!(spent <= 5, "the parked thread spent {spent} clock ticks in 300 ms");
    }

    /// Jumps to `stub` with `result` in the register calls return their
    /// result in, as a call of the program that returns into it does.
    unsafe fn enter(stub: u64, result: u64) -> ! {
        // SAFETY: as the caller.
        #[cfg(target_arch = "x86_64")]
        unsafe {
            core::arch::asm!("jmp {s}", s = in(reg) stub, in("rax") result, options(noreturn))
        }
        // SAFETY: as the caller.
        #[cfg(target_arch = "aarch64")]
        unsafe {
            core::arch::asm!("br {s}", s = in(reg) stub, in("x0") result, options(noreturn))
        }
    }

    /// Where the first mapping of a file whose name starts with `name` starts.
    fn base_of(pid: u32, name: &str) -> Option<u64> {
        let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).ok()?;
        maps.lines().find_map(|l| {
            let file = l.split_whitespace().nth(5)?;
            file.rsplit('/').next()?.starts_with(name).then(|| u64::from_str_radix(l.split('-').next()?, 16).ok())?
        })
    }

    /// The executable mapping of a file whose name starts with `name`.
    fn text_of(pid: u32, name: &str) -> Option<(u64, u64)> {
        let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).ok()?;
        maps.lines().find_map(|l| {
            let mut f = l.split_whitespace();
            let (range, perms) = (f.next()?, f.next()?);
            let file = f.nth(3)?;
            if !perms.contains('x') || !file.rsplit('/').next()?.starts_with(name) {
                return None;
            }
            let (s, e) = range.split_once('-')?;
            Some((u64::from_str_radix(s, 16).ok()?, u64::from_str_radix(e, 16).ok()?))
        })
    }
}
