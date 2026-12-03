//! Calls made by a thread of a running program, for loading the preload
//! agent into it, on x86-64 and aarch64.
//!
//! One thread is stopped with ptrace (`PTRACE_SEIZE`, then
//! `PTRACE_INTERRUPT`); the others go on, so that locks they hold are
//! released as they run. Its registers are saved, then set for a call of a
//! function whose return address is 0 (pushed on x86-64, in the link
//! register x30 on aarch64): when the function returns, the thread faults
//! there, the SIGSEGV stops it, and the result is read from its registers.
//! The saved registers are put back when it is let go. A thread stopped
//! inside a system call has, on x86-64, `orig_rax` set to -1 for the call,
//! so that the kernel restarts nothing in it; on aarch64 the kernel has
//! already rewound it to the system call's instruction, with its first
//! argument back in x0, before the stop. With its own registers back, its
//! system call restarts as it would have.
//!
//! The thread must be at a safe point. `dlopen` allocates and takes the
//! dynamic loader's lock: a thread stopped inside malloc, or holding that
//! lock, would wait for itself for ever. [`Thread::at_safe_point`] walks the
//! thread's stack by frame pointers from its registers and refuses one with
//! a return address in code it is given to avoid, or whose chain it cannot
//! follow.

use std::time::Duration;

use anyhow::{Context, Result, bail};

use crate::stop::wait_lock;

/// An argument of a remote call: a number, or bytes copied below the
/// thread's stack, whose address is passed.
pub enum Arg<'a> {
    Int(u64),
    Bytes(&'a [u8]),
}

/// A thread of another process, stopped under ptrace for calls.
pub struct Thread {
    pid: u32,
    tid: u32,
    saved: regs::Regs,
    /// A signal that came for the thread while it was stopped or calling,
    /// delivered when it is let go.
    signal: i32,
    /// Holds `stop::WAIT_LOCK` while the thread is stopped: the poller must
    /// not wait meanwhile (see `stop`).
    _lock: std::sync::MutexGuard<'static, ()>,
}

/// Bytes of the thread's stack left alone below its stack pointer: the red
/// zone (128 bytes) and room to spare.
const BELOW_STACK: u64 = 4096;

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
        let mut thread = Thread { pid, tid, saved: regs::zero(), signal: 0, _lock: lock };
        thread.wait_stop(Duration::from_secs(2))?;
        thread.saved = regs::get(tid).with_context(|| format!("reading the registers of thread {tid}"))?;
        Ok(thread)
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

    /// Whether the thread's stack holds no return address, nor its
    /// instruction pointer an address, in any of the code ranges `avoid`
    /// (start, end), its frame-pointer chain followed to its end within the
    /// stack. False when the chain cannot be followed.
    pub fn at_safe_point(&self, avoid: &[(u64, u64)]) -> bool {
        let inside = |a: u64| avoid.iter().any(|&(s, e)| (s..e).contains(&a));
        let r = &self.saved;
        // On aarch64 a function that has not saved its link register yet
        // returns to the address it holds.
        if inside(regs::pc(r)) || regs::lr(r).is_some_and(|a| inside(regs::strip(a))) {
            return false;
        }
        let sp = regs::sp(r);
        let mut fp = regs::fp(r);
        for _ in 0..256 {
            // The chain ends at a zero frame pointer (the program's start,
            // or a thread's), as the C library sets it up.
            if fp == 0 {
                return true;
            }
            // Frames lie above the stack pointer, each above the one it
            // calls, within the 8 MiB a stack normally has at most.
            if fp < sp || fp & 7 != 0 || fp - sp > 64 << 20 {
                return false;
            }
            let Some([next, ret]) = self.read_words(fp) else { return false };
            let ret = regs::strip(ret);
            if ret != 0 && inside(ret) {
                return false;
            }
            if next != 0 && next <= fp {
                return false;
            }
            fp = next;
        }
        false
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

    /// Calls the function at `func` with up to six arguments in the
    /// thread, and returns what it returned. The thread's own registers are
    /// put back after.
    pub fn call(&mut self, func: u64, args: &[Arg]) -> Result<u64> {
        if args.len() > 6 {
            bail!("at most six arguments");
        }
        let tid = self.tid as libc::pid_t;
        let mut r = self.saved;
        // Bytes go below the red zone, the call's stack below them, aligned
        // to 16 bytes at the call, with 0 as the return address.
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
            self.write(sp, &0u64.to_ne_bytes())?;
        }
        regs::set_call(&mut r, func, values, sp);
        if !regs::set(self.tid, &r) {
            bail!("cannot set the registers of thread {}", self.tid);
        }
        // SAFETY: as above.
        unsafe { libc::ptrace(libc::PTRACE_CONT, tid, 0, 0) };
        let result = loop {
            let (sig, interrupt) = match self.wait(Duration::from_secs(10)) {
                Ok(stop) => stop,
                Err(e) => return Err(e).context("the call into the program did not return"),
            };
            let now = regs::get(self.tid).context("reading the registers after the call")?;
            if sig == libc::SIGSEGV && regs::pc(&now) == 0 {
                break regs::result(&now);
            }
            if sig == libc::SIGSEGV {
                self.restore();
                bail!("the call into the program faulted at {:#x}", regs::pc(&now));
            }
            // Another signal: kept for later, the call goes on.
            if !interrupt && sig != 0 {
                self.signal = sig;
            }
            // SAFETY: as above.
            unsafe { libc::ptrace(libc::PTRACE_CONT, tid, 0, 0) };
        };
        self.restore();
        Ok(result)
    }

    fn restore(&self) {
        regs::set(self.tid, &self.saved);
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

    pub fn result(r: &Regs) -> u64 {
        r.rax
    }

    /// `r` set for a call of `func` with `args`, the stack at `sp`, which
    /// holds the return address; not in a system call any more.
    pub fn set_call(r: &mut Regs, func: u64, args: [u64; 6], sp: u64) {
        (r.rdi, r.rsi, r.rdx, r.rcx, r.r8, r.r9) = (args[0], args[1], args[2], args[3], args[4], args[5]);
        (r.rsp, r.rip, r.rax, r.orig_rax) = (sp, func, 0, u64::MAX);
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

    pub fn result(r: &Regs) -> u64 {
        r.x[0]
    }

    /// `r` set for a call of `func` with `args`, the stack at `sp`, and 0 in
    /// the link register as its return address.
    pub fn set_call(r: &mut Regs, func: u64, args: [u64; 6], sp: u64) {
        r.x[..6].copy_from_slice(&args);
        (r.x[30], r.sp, r.pc) = (0, sp, func);
    }
}

impl Drop for Thread {
    /// Lets the thread go on, with a signal that came meanwhile.
    fn drop(&mut self) {
        self.restore();
        // SAFETY: detaching a thread stopped under our ptrace.
        unsafe { libc::ptrace(libc::PTRACE_DETACH, self.tid as libc::pid_t, 0, self.signal as libc::c_long) };
    }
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
        let got = t.call(getpid - ours + theirs, &[]).expect("calling getpid");
        assert_eq!(got, pid as u64);
        let libc_text = text_of(pid, "libc.so").expect("the C library's code");
        assert!(!t.at_safe_point(&[libc_text]), "sleeping inside the C library, yet safe");
        drop(t);
        std::thread::sleep(Duration::from_millis(50));
        assert!(child.0.try_wait().unwrap().is_none(), "the child did not go on");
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
