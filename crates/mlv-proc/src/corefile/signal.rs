//! What ended the program, or stopped it for its core file: the signal, and
//! what the kernel said of it.
//!
//! A signal comes with a structure (`siginfo_t`) whose fields overlap: where
//! a bad access left its address, a signal sent by `kill` has the sender's
//! process id. Which it is depends on the signal's code, so an address is
//! taken for one only where the code says so.

use mlv_core::event::signal_name;

use super::elf::{i32_at, u32_at, u64_at};

/// The signal a thread got.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signal {
    pub number: i32,
    pub cause: Cause,
}

/// Why a signal came.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cause {
    /// The processor refused the thread something at `addr`: an access there,
    /// or, for an instruction it cannot run, the instruction at that address.
    /// `why` says what, `code` is the kernel's name for it.
    At { addr: u64, why: &'static str, code: &'static str },
    /// The kernel raised it, and says no more than `why`, above all no
    /// address.
    Kernel { why: &'static str },
    /// A process sent it, `how`.
    Sent { pid: u32, uid: u32, how: &'static str },
    /// A system call, by its number, that a seccomp filter of the program
    /// refused.
    Seccomp { call: i32 },
    /// The core file does not say.
    NotSaid,
}

const SIGILL: i32 = 4;
const SIGTRAP: i32 = 5;
const SIGABRT: i32 = 6;
const SIGBUS: i32 = 7;
const SIGFPE: i32 = 8;
const SIGSEGV: i32 = 11;
const SIGSYS: i32 = 31;

/// The code of a signal the kernel raised without saying more.
const SI_KERNEL: i32 = 0x80;
const SI_USER: i32 = 0;
const SI_QUEUE: i32 = -1;
const SI_TIMER: i32 = -2;
const SI_TKILL: i32 = -6;

impl Signal {
    /// Signal `number` of which nothing more is known.
    pub(super) fn bare(number: i32) -> Signal {
        Signal { number, cause: Cause::NotSaid }
    }

    /// From a `siginfo_t`, of which at least its first 32 bytes are needed.
    pub(super) fn from_siginfo(info: &[u8]) -> Option<Signal> {
        if info.len() < 32 {
            return None;
        }
        let (number, code) = (i32_at(info, 0), i32_at(info, 8));
        if !(1..=64).contains(&number) {
            return None;
        }
        let cause = match code {
            SI_USER | SI_QUEUE | SI_TKILL => Cause::Sent {
                pid: u32_at(info, 16),
                uid: u32_at(info, 20),
                how: match code {
                    SI_TKILL => "to one of its threads",
                    SI_QUEUE => "with sigqueue",
                    _ => "with kill",
                },
            },
            SI_TIMER => Cause::Kernel { why: "a timer of the program ran out" },
            _ if code == SI_KERNEL => Cause::Kernel {
                why: match number {
                    // A page fault gives an address, a general protection
                    // fault none: the kernel leaves 0 there.
                    SIGSEGV => "the processor gave no address, which usually means a damaged pointer",
                    SIGTRAP => "a breakpoint instruction",
                    _ => "raised by the kernel",
                },
            },
            _ if code > 0 => match fault(number, code) {
                Some((why, code)) => Cause::At { addr: u64_at(info, 16), why, code },
                None if number == SIGSYS && code == 1 => Cause::Seccomp { call: i32_at(info, 24) },
                None => Cause::NotSaid,
            },
            _ => Cause::NotSaid,
        };
        Some(Signal { number, cause })
    }

    /// The signal's name with its number: "SIGSEGV (11)".
    pub fn name(&self) -> String {
        format!("{} ({})", self.short_name(), self.number)
    }

    /// The signal's name: "SIGSEGV".
    pub fn short_name(&self) -> &'static str {
        signal_name(self.number)
    }

    /// The address it names, where it names one.
    pub fn address(&self) -> Option<u64> {
        match self.cause {
            Cause::At { addr, .. } => Some(addr),
            _ => None,
        }
    }

    /// Whether the address it names is that of the instruction that failed,
    /// not of memory that instruction used.
    pub fn at_instruction(&self) -> bool {
        matches!(self.number, SIGILL | SIGFPE | SIGTRAP)
    }

    /// Whether the program sent it to itself, as `abort` does: after a failed
    /// assertion, an uncaught C++ exception or damage glibc found in its
    /// heap.
    pub fn from_itself(&self, pid: u32) -> bool {
        matches!(self.cause, Cause::Sent { pid: from, .. } if from == pid)
    }

    /// Whether it is `abort`'s signal.
    pub fn is_abort(&self) -> bool {
        self.number == SIGABRT
    }
}

/// What code `code` of a signal the processor caused means, and the kernel's
/// name for it (`include/uapi/asm-generic/siginfo.h`).
fn fault(number: i32, code: i32) -> Option<(&'static str, &'static str)> {
    Some(match (number, code) {
        (SIGSEGV, 1) => ("no memory is mapped there", "SEGV_MAPERR"),
        (SIGSEGV, 2) => ("the mapping does not allow this access", "SEGV_ACCERR"),
        (SIGSEGV, 3) => ("a bounds check failed", "SEGV_BNDERR"),
        (SIGSEGV, 4) => ("a protection key forbids it", "SEGV_PKUERR"),
        (SIGSEGV, 8) => ("a memory tag does not match, noticed later", "SEGV_MTEAERR"),
        (SIGSEGV, 9) => ("a memory tag does not match", "SEGV_MTESERR"),
        (SIGSEGV, 10) => ("a return address was changed (shadow stack)", "SEGV_CPERR"),
        (SIGBUS, 1) => ("the address is not aligned", "BUS_ADRALN"),
        (SIGBUS, 2) => {
            ("there was no memory for it, usually because it is past the end of a mapped file", "BUS_ADRERR")
        }
        (SIGBUS, 3) => ("the hardware failed", "BUS_OBJERR"),
        (SIGBUS, 4) => ("the memory there is defective", "BUS_MCEERR_AR"),
        (SIGBUS, 5) => ("the memory there is defective (found while it was not in use)", "BUS_MCEERR_AO"),
        (SIGFPE, 1) => ("an integer was divided by zero", "FPE_INTDIV"),
        (SIGFPE, 2) => ("an integer overflowed", "FPE_INTOVF"),
        (SIGFPE, 3) => ("a floating-point number was divided by zero", "FPE_FLTDIV"),
        (SIGFPE, 4) => ("a floating-point number overflowed", "FPE_FLTOVF"),
        (SIGFPE, 5) => ("a floating-point number underflowed", "FPE_FLTUND"),
        (SIGFPE, 6) => ("a floating-point result was not exact", "FPE_FLTRES"),
        (SIGFPE, 7) => ("a floating-point operation was not valid", "FPE_FLTINV"),
        (SIGILL, 1) => ("this is not a valid instruction", "ILL_ILLOPC"),
        (SIGILL, 2) => ("an instruction with an invalid operand", "ILL_ILLOPN"),
        (SIGILL, 5) => ("an instruction that only the kernel may run", "ILL_PRVOPC"),
        (SIGILL, 6) => ("a register that only the kernel may use", "ILL_PRVREG"),
        (SIGILL, _) => ("an instruction that the processor refused", "SIGILL"),
        (SIGTRAP, 1) => ("a breakpoint", "TRAP_BRKPT"),
        (SIGTRAP, 2) => ("a single step", "TRAP_TRACE"),
        (SIGTRAP, 4) => ("a watched address", "TRAP_HWBKPT"),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(number: i32, code: i32, union: [u8; 16]) -> Vec<u8> {
        let mut b = vec![0u8; 128];
        b[0..4].copy_from_slice(&number.to_le_bytes());
        b[8..12].copy_from_slice(&code.to_le_bytes());
        b[16..32].copy_from_slice(&union);
        b
    }

    fn address(a: u64) -> [u8; 16] {
        let mut u = [0u8; 16];
        u[..8].copy_from_slice(&a.to_le_bytes());
        u
    }

    /// An address is one only where the signal's code says so: the same
    /// bytes are the sender's process id in a signal sent with `kill`, and
    /// zeros for a fault whose address the processor did not give, neither
    /// of which may read as an address.
    #[test]
    fn only_a_fault_has_an_address() {
        let null = Signal::from_siginfo(&info(11, 1, address(0x10))).unwrap();
        assert_eq!(null.address(), Some(0x10));
        assert_eq!(null.name(), "SIGSEGV (11)");
        let mut sender = [0u8; 16];
        sender[..4].copy_from_slice(&236u32.to_le_bytes());
        sender[4..8].copy_from_slice(&1000u32.to_le_bytes());
        let killed = Signal::from_siginfo(&info(11, 0, sender)).unwrap();
        assert_eq!(killed.address(), None);
        assert_eq!(killed.cause, Cause::Sent { pid: 236, uid: 1000, how: "with kill" });
        assert!(killed.from_itself(236) && !killed.from_itself(237));
        let wild = Signal::from_siginfo(&info(11, 0x80, address(0))).unwrap();
        assert_eq!(wild.address(), None);
        assert!(matches!(wild.cause, Cause::Kernel { .. }), "{wild:?}");
        let divided = Signal::from_siginfo(&info(8, 1, address(0x401234))).unwrap();
        assert!(divided.at_instruction() && divided.address() == Some(0x401234));
        let mut call = [0u8; 16];
        call[8..12].copy_from_slice(&59i32.to_le_bytes());
        assert_eq!(Signal::from_siginfo(&info(31, 1, call)).unwrap().cause, Cause::Seccomp { call: 59 });
    }

    /// What a damaged file holds in place of one is no signal.
    #[test]
    fn what_is_no_signal_is_none() {
        assert_eq!(Signal::from_siginfo(&[0; 128]), None);
        assert_eq!(Signal::from_siginfo(&info(1000, 1, address(1))), None);
        assert_eq!(Signal::from_siginfo(&info(11, 1, address(1))[..20]), None);
        // A code no kernel gives for the signal: the signal alone is known.
        assert_eq!(Signal::from_siginfo(&info(2, 77, address(1))).unwrap().cause, Cause::NotSaid);
    }
}
