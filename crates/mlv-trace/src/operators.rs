//! When C++'s operators new of malloc libraries get no probes.
//!
//! jemalloc, tcmalloc and mimalloc define these operators, which call the
//! allocator directly, not malloc, so memlive probes them too. The kernel probes
//! a return with an address of its own in place of the return address, and C++'s
//! unwinder cannot step through that: as an exception is thrown,
//! `exception_raised` puts the program's address back. Under kernel lockdown, the
//! kernel refuses this eBPF program, because it writes the memory of a process.
//! And where the processor signs return addresses, the address that is put back
//! lacks its signature. An operator new that throws would end the program there,
//! so memlive leaves the operators alone and says so, unless uprobes were asked
//! for by name.

use mlv_core::ledger::WITHOUT_NEW;

/// Begins the warning where operators new are probed that can end the program.
pub const WOULD_END: &str = "an exception from `new` would end the program";

/// Whether C++'s operators new of malloc libraries are probed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProbeNew {
    /// Where the program outlives an exception from one.
    #[default]
    IfHarmless,
    /// Always, with a warning where it does not: uprobes were asked for by name.
    Always,
    /// Never, as where the kernel refuses `exception_raised`: only to test that.
    Never,
}

/// Why an exception from a probed operator new would end the program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Harm {
    /// The kernel refuses `exception_raised` under lockdown.
    Lockdown,
    /// It refuses it for another reason, such as missing rights.
    Refused,
    SignedAddresses,
}

impl Harm {
    /// Why the operators new are left alone, if they are. `signs` says whether the
    /// processor signs return addresses. `refused` has the kernel load
    /// `exception_raised`, and is only asked where that decides.
    pub(crate) fn of(probe: ProbeNew, signs: bool, refused: impl FnOnce() -> Option<Harm>) -> Option<Harm> {
        match probe {
            ProbeNew::Always => None,
            ProbeNew::Never => Some(Harm::Refused),
            ProbeNew::IfHarmless if signs => Some(Harm::SignedAddresses),
            ProbeNew::IfHarmless => refused(),
        }
    }

    /// Why the kernel refused `exception_raised`.
    pub(crate) fn of_a_refusal() -> Harm {
        if is_locked_down() { Harm::Lockdown } else { Harm::Refused }
    }

    /// What the person is told where the operators are left alone.
    pub(crate) fn left_alone(self) -> String {
        let why = self.why();
        format!(
            "{WITHOUT_NEW}. If it did, an exception from `new` would end the program, because {why}. --alloc-via \
             uprobes traces this memory all the same"
        )
    }

    /// What the person is told where they are probed all the same.
    pub(crate) fn probed(self) -> String {
        let why = self.why();
        format!(
            "{WOULD_END}, because {why}. Without --alloc-via uprobes, memlive does not trace `new`, and the program \
             goes on"
        )
    }

    fn why(self) -> &'static str {
        match self {
            Harm::Lockdown => "kernel lockdown is on",
            Harm::Refused => "the kernel refuses the eBPF program that would prevent it",
            Harm::SignedAddresses => "this processor signs return addresses",
        }
    }
}

/// Whether kernel lockdown is on.
pub fn is_locked_down() -> bool {
    lockdown().is_some_and(|level| level != "none")
}

/// The level of kernel lockdown: `none`, `integrity` or `confidentiality`. `None` if
/// the kernel does not say it.
pub fn lockdown() -> Option<String> {
    chosen(&std::fs::read_to_string("/sys/kernel/security/lockdown").ok()?).map(String::from)
}

/// The level that is on, of the kernel's list, such as "none [integrity] confidentiality".
fn chosen(levels: &str) -> Option<&str> {
    levels.split_whitespace().find_map(|level| level.strip_prefix('[')?.strip_suffix(']'))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The kernel is only asked where that decides: it writes a line to its log for each
    /// program that can write a process's memory.
    #[test]
    fn operators_are_left_alone_where_an_exception_would_end_the_program() {
        let of = |probe, signs, refused: Option<Harm>| Harm::of(probe, signs, || refused);
        let unasked = |probe, signs| Harm::of(probe, signs, || panic!("the kernel was asked"));
        assert_eq!(of(ProbeNew::IfHarmless, false, None), None);
        assert_eq!(of(ProbeNew::IfHarmless, false, Some(Harm::Lockdown)), Some(Harm::Lockdown));
        assert_eq!(unasked(ProbeNew::IfHarmless, true), Some(Harm::SignedAddresses));
        assert_eq!((unasked(ProbeNew::Always, false), unasked(ProbeNew::Always, true)), (None, None));
        assert_eq!(unasked(ProbeNew::Never, false), Some(Harm::Refused));
        for (text, start) in [(Harm::Lockdown.left_alone(), WITHOUT_NEW), (Harm::Lockdown.probed(), WOULD_END)] {
            assert!(text.starts_with(start) && text.contains("lockdown") && text.contains("--alloc-via uprobes"));
        }
    }

    #[test]
    fn the_level_of_lockdown_is_the_one_in_brackets() {
        assert_eq!(chosen("none [integrity] confidentiality\n"), Some("integrity"));
        assert_eq!(chosen("[none] integrity confidentiality\n"), Some("none"));
        assert_eq!(chosen(""), None);
    }
}
