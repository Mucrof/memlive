//! Return probes in a program with a seccomp filter, which some kernels end.
//!
//! On x86-64, since Linux 6.11, a function with a return probe returns through a
//! system call that the kernel has the program make, `uretprobe`. Until Linux
//! 6.12.14, 6.13.3 and 6.14, the program's own seccomp filter is asked about
//! that call as about any other. The filters of containers and of services do
//! not know it and refuse it, and the program ends with SIGSEGV. These are the
//! very programs that memlive traces with uprobes, since its agent never goes
//! into one with a filter.
//!
//! A distribution may have brought the correction into its own kernel of one of
//! these versions. So memlive tries it there, once, on a process of its own.

use std::hint::black_box;
use std::num::NonZeroU32;
use std::sync::OnceLock;

use aya::Ebpf;
use aya::programs::UProbe;
use aya::programs::uprobe::{UProbeLinkId, UProbeScope};

use crate::calibrate::memlive_uprobe_calibration_call;

/// Where the correction is, for the user.
const FIXED: &str = "Linux 6.12.14, 6.13.3 and 6.14 have this fixed";

/// Why no return probe goes on the functions of `pid`, if the kernel would end
/// the program for it.
pub(crate) fn return_probes_blocker(pid: u32) -> Option<String> {
    (crate::agent::seccomp_blocker(pid).is_some() && kernel_ends_them()).then(|| {
        format!(
            "the program runs under a seccomp filter, as containers and services do, and this kernel would end it if \
             memlive put uprobes on its functions. {FIXED}"
        )
    })
}

/// What to tell of a program that uprobes trace and that has no filter yet, if
/// the kernel ends it once it has one. Only root can try that.
pub fn warning() -> Option<String> {
    kernel_ends_them().then(|| {
        format!(
            "if the program puts itself under a seccomp filter (a sandbox) while memlive traces its allocations with \
             uprobes, this kernel ends it. {FIXED}"
        )
    })
}

/// Whether this kernel ends a program with a seccomp filter at the return of a
/// function with a probe. Where that could not be tried, it is taken to.
fn kernel_ends_them() -> bool {
    static ENDS: OnceLock<bool> = OnceLock::new();
    *ENDS.get_or_init(|| {
        let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
        concerned(&release)
            && !crate::load(&crate::TraceConfig::default()).is_ok_and(|mut e| survives(&mut e) == Ok(true))
    })
}

/// Whether a kernel of version `release` may ask a program's filter about its
/// own call. Later kernels do not, and earlier ones make none.
fn concerned(release: &str) -> bool {
    cfg!(target_arch = "x86_64")
        && mlv_proc::doctor::kernel_version(release).is_none_or(|version| ((6, 11)..(6, 14)).contains(&version))
}

/// The return probe that memlive puts on allocation functions.
const PROGRAM: &str = "alloc_return";

/// Whether a child of memlive's lives on after it returned from a function with
/// a return probe, under a filter that refuses `uretprobe`.
fn survives(ebpf: &mut Ebpf) -> Result<bool, String> {
    let error = |what: &str| format!("{what}: {}", std::io::Error::last_os_error());
    let mut go = [0 as libc::c_int; 2];
    // SAFETY: an array of two descriptors to fill.
    if unsafe { libc::pipe2(go.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(error("cannot make a pipe"));
    }
    // SAFETY: the child has a copy of this thread and of no other. One of the
    // others may have held a lock, so the child only makes system calls.
    let child = unsafe { libc::fork() };
    if child == 0 {
        // SAFETY: as it asks, in a child of its own with both ends of the pipe.
        unsafe { return_under_a_filter(go) }
    }
    let close = |fd: libc::c_int| {
        // SAFETY: an end of the pipe, which nothing else has, closed once.
        unsafe { libc::close(fd) };
    };
    close(go[0]);
    if child < 0 {
        close(go[1]);
        return Err(error("cannot start a process"));
    }
    let probe = attach(ebpf, child as u32);
    // The child goes on at the end of the pipe, also without a probe.
    close(go[1]);
    let mut status = 0;
    let ended = loop {
        // SAFETY: the child made above, which nothing else waits for.
        match unsafe { libc::waitpid(child, &mut status, 0) } {
            -1 if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted => {}
            ended => break ended,
        }
    };
    let _ = program(ebpf)?.detach(probe?);
    match (ended == child, libc::WIFEXITED(status), libc::WEXITSTATUS(status)) {
        (false, ..) => Err("cannot tell how the process ended".into()),
        (_, true, UNFILTERED) => Err("cannot put a process under a filter".into()),
        (_, exited, status) => Ok(exited && status == 0),
    }
}

fn program(ebpf: &mut Ebpf) -> Result<&mut UProbe, String> {
    let program = ebpf.program_mut(PROGRAM).ok_or_else(|| format!("{PROGRAM} missing from the object"))?;
    program.try_into().map_err(|e| format!("{e}"))
}

/// Puts the return probe on the function that process `child` calls.
fn attach(ebpf: &mut Ebpf, child: u32) -> Result<UProbeLinkId, String> {
    let p = program(ebpf)?;
    if p.fd().is_err() {
        p.load().map_err(|e| format!("the kernel rejected {PROGRAM}: {e}"))?;
    }
    let scope = UProbeScope::OneProcess(NonZeroU32::new(child).ok_or("pid 0")?);
    p.attach(["memlive_uprobe_calibration_call"], "/proc/self/exe", scope).map_err(|e| format!("{e}"))
}

/// The exit status of a child that has no filter.
const UNFILTERED: libc::c_int = 2;

/// The number of `uretprobe` on x86-64, the only architecture that has it.
const URETPROBE: u32 = 335;

/// What the child does: it puts itself under the filter, waits until the pipe
/// `go` is closed, calls the function with the probe, and exits with 0.
///
/// # Safety
///
/// Only for a process that `fork` just made, with both ends of the pipe. It
/// makes system calls and nothing else.
unsafe fn return_under_a_filter(go: [libc::c_int; 2]) -> ! {
    let step = |code: u32, k: u32, jt, jf| libc::sock_filter { code: code as u16, jt, jf, k };
    // The program of the filter: the call's number, and what to say to it.
    let mut filter = [
        step(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, std::mem::offset_of!(libc::seccomp_data, nr) as u32, 0, 0),
        step(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, URETPROBE, 0, 1),
        step(libc::BPF_RET | libc::BPF_K, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32, 0, 0),
        step(libc::BPF_RET | libc::BPF_K, libc::SECCOMP_RET_ALLOW, 0, 0),
    ];
    let filter = libc::sock_fprog { len: filter.len() as u16, filter: filter.as_mut_ptr() };
    // SAFETY: system calls alone, on descriptors and memory of this process.
    unsafe {
        // Should it end with SIGSEGV, that is an answer, not a crash to report. Even
        // with a limit of 0 on core files, the kernel would hand it to a program
        // that collects crashes, such as systemd-coredump.
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        libc::signal(libc::SIGSEGV, libc::SIG_DFL);
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            || libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &filter) != 0
        {
            libc::_exit(UNFILTERED);
        }
        libc::close(go[1]);
        let mut byte = 0u8;
        while libc::read(go[0], (&mut byte as *mut u8).cast(), 1) < 0 && *libc::__errno_location() == libc::EINTR {}
        black_box(memlive_uprobe_calibration_call(black_box(1)));
        libc::_exit(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only the kernels that may have the error are tried: a process more, and
    /// a probe on it, at each start of memlive would be for nothing elsewhere.
    #[test]
    #[cfg(target_arch = "x86_64")]
    fn the_kernels_that_may_end_a_program() {
        for release in ["6.11.0-9-generic", "6.12.0", "6.13.2-arch1", "unreadable"] {
            assert!(concerned(release), "{release}");
        }
        for release in ["6.6.87", "6.10.14", "6.14.0-15-generic", "7.0.0-48-generic"] {
            assert!(!concerned(release), "{release}");
        }
    }

    /// The trial must not call a good kernel bad: memlive would trace no
    /// allocations of a program with a filter, and say that the kernel is why.
    #[test]
    fn a_child_under_a_filter_returns_from_a_probed_function() {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 || !crate::built_in() {
            return mlv_testkit::skip(mlv_testkit::Need::Root, "eBPF needs root (run the test binary with sudo)");
        }
        let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
        if concerned(&release) {
            return println!("Linux {release} may have the error");
        }
        let mut ebpf = crate::load(&crate::TraceConfig::default()).unwrap();
        for _ in 0..2 {
            assert_eq!(survives(&mut ebpf), Ok(true));
        }
    }
}
