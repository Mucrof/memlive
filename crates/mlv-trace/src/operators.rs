//! When C++'s operators new of malloc libraries get no probes.
//!
//! jemalloc, tcmalloc and mimalloc define these operators, which call the
//! allocator directly, not malloc, so memlive probes them too. The kernel probes
//! a return with an address of its own in place of the return address, and C++'s
//! unwinder cannot step through that: as an exception is thrown,
//! `exception_raised` puts the program's address back. That does not work
//! everywhere (see [`Harm`]). An operator new that throws would end the program
//! there, so memlive leaves the operators alone and says so, unless uprobes were
//! asked for by name.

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
    /// Under lockdown, the kernel refuses `exception_raised`, because it writes the
    /// memory of a process.
    Lockdown,
    /// It refuses it for another reason, such as missing rights.
    Refused,
    /// The return address that is put back lacks its signature.
    SignedAddresses,
    /// The kernel keeps the return addresses, but does not say where (BTF).
    Undescribed,
    /// Nothing says where the program throws its exceptions (see
    /// [`Throws::Unnamed`](crate::unwinders::Throws)).
    Unnamed,
}

impl Harm {
    /// Why an exception from an operator new would end the program wherever they are
    /// probed, if it would. `signs` says whether the processor signs return addresses,
    /// `described` whether the kernel says where it keeps them. `refused` has it load
    /// `exception_raised`, and is only asked where that decides.
    pub(crate) fn of(signs: bool, described: bool, refused: impl FnOnce() -> bool) -> Option<Harm> {
        if signs {
            Some(Harm::SignedAddresses)
        } else if !described {
            Some(Harm::Undescribed)
        } else if !refused() {
            None
        } else if is_locked_down() {
            Some(Harm::Lockdown)
        } else {
            Some(Harm::Refused)
        }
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
            Harm::Undescribed => "this kernel does not describe its data (BTF), which memlive needs to prevent it",
            Harm::Unnamed => "memlive does not find the function that throws the program's exceptions",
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

/// The level that is on, of the kernel's list, such as `none [integrity] confidentiality`.
fn chosen(levels: &str) -> Option<&str> {
    levels.split_whitespace().find_map(|level| level.strip_prefix('[')?.strip_suffix(']'))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The kernel is only asked where that decides: it writes a line to its log for each
    /// program that can write a process's memory.
    #[test]
    fn an_exception_ends_the_program_where_its_return_address_cannot_be_put_back() {
        let unasked = |signs, described| Harm::of(signs, described, || panic!("the kernel was asked"));
        assert_eq!(Harm::of(false, true, || false), None);
        assert!(matches!(Harm::of(false, true, || true), Some(Harm::Lockdown | Harm::Refused)));
        assert_eq!(unasked(true, true), Some(Harm::SignedAddresses));
        assert_eq!(unasked(false, false), Some(Harm::Undescribed));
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
