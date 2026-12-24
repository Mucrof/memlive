//! What memlive's tests share: a test that cannot run on this machine says
//! so, by name and with what it lacks, and fails instead when the run
//! expects what it lacks.
//!
//! # Why
//!
//! libtest has no result for a test that did not run. A test that returns
//! early reports `ok`, and what it printed stays hidden: libtest keeps what
//! the print macros write and shows it only for a test that failed. Without
//! this crate, a run without root, gcc or the eBPF programs looks as green
//! as a complete one.
//!
//! # Where a skip is written
//!
//! [`skip`] and [`skip_part`] write one line,
//! `skipped BINARY::TEST [NEED]: WHY` (`skipped BINARY::TEST, in part
//! [NEED]: WHY` for a part), past libtest's capture:
//!
//! - appended to the file that `MLV_TEST_SKIPS` names, an absolute path,
//!   when it is set. The scripts that run the tests list these lines at the
//!   end, by need.
//! - else straight to standard error. libtest captures only the print
//!   macros, so the line shows in a plain `cargo test`.
//!
//! TEST is the name of the calling thread: libtest runs each test on a
//! thread named after it, also with `--test-threads=1`. Call these
//! functions on the test's own thread. BINARY is the test binary's name
//! without the hash cargo adds.
//!
//! # Programs a build script made
//!
//! A test of a program that a build script compiles takes its path through
//! [`built!`] (or [`built_part!`], for one program among several). When the
//! program could not be built, the build script says what it lacked, and
//! the test skips for that need. A test is never compiled out: one behind a
//! `cfg` would vanish from the results, not even reported `ok`.
//!
//! mlv-proc's and mlv-trace's tests take theirs from [`programs`] instead,
//! which this crate's build script compiles in the same way: a build script
//! of those crates runs in every build of memlive, which links them, whereas
//! this crate, only ever a dev-dependency, is built only with tests.
//!
//! # Core files
//!
//! [`corefile`] makes core files as the kernel and gdb write them, for the
//! tests that read some, cut them short or damage them.
//!
//! # The person who ran sudo
//!
//! [`person`] knows them, and runs programs as them, for the tests that run as root
//! through sudo.
//!
//! # Terminals
//!
//! [`terminal`] runs a program in a terminal of its own, for the tests of what
//! memlive's interface shows and does with keys.
//!
//! # Forms
//!
//! [`form`] reads the form in which serde decodes a type, for the tests that
//! hold what recordings store to what they stored.
//!
//! # Expected needs
//!
//! `MLV_TEST_EXPECT` lists the needs the run expects to have, by
//! [`Need::name`] and separated by commas, or `all`. A test that would skip
//! for one of them panics instead, so a machine that has everything cannot
//! pass with tests left out. `all` leaves out the needs no machine provides
//! by installing something ([`Need::is_given`]): how the run was started
//! ([`Need::Root`], [`Need::User`], [`Need::Sudo`]) and what the platform is
//! ([`Need::Platform`]). sudo drops the caller's environment, so a script
//! gives both variables on sudo's command line
//! (`sudo MLV_TEST_EXPECT=all BINARY`).

use std::fmt::Display;
use std::io::Write;

pub mod corefile;
pub mod elf;
pub mod form;
pub mod person;
pub mod terminal;

/// What a test needs that a machine, or the way a run was started, may
/// lack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Need {
    /// Running as root: eBPF, ptrace of a process that is not a child,
    /// idle page tracking, mounts, capabilities, chosen pids.
    Root,
    /// Running as a user other than root, to see what memlive does
    /// without root.
    User,
    /// Running as root through sudo, which names the user who ran it, for
    /// a test that runs memlive as that user too.
    Sudo,
    /// sudo without a password, for the user who runs the tests.
    PasswordlessSudo,
    /// gcc, which builds the test programs written in C.
    Gcc,
    /// g++, which builds the test programs written in C++.
    Gxx,
    /// Python 3.
    Python3,
    /// glibc's static library, for a static test program.
    StaticLibc,
    /// jemalloc's development files.
    Jemalloc,
    /// mimalloc's development files.
    Mimalloc,
    /// tcmalloc's static library (gperftools).
    Tcmalloc,
    /// The Rust test programs whose allocator is an allocator crate's,
    /// which the first build fetches from crates.io.
    RustAllocators,
    /// memlive built with its eBPF programs (a nightly toolchain and
    /// bpf-linker).
    Ebpf,
    /// memlive built with its preload agent.
    Agent,
    /// Tracing one's own child with ptrace, which Yama's scope 3 and some
    /// containers forbid.
    Ptrace,
    /// gdb, which writes core files of running programs (`gcore`).
    Gdb,
    /// OpenSSH's client and server, to watch a program through them.
    Ssh,
    /// A feature of the running kernel.
    Kernel,
    /// Go's pprof tool (`go tool pprof`, in the golang-go package), which
    /// reads memlive's pprof exports.
    Pprof,
    /// curl, with which memlive fetches debug files.
    Curl,
    /// bash with the package bash-completion, zsh and fish, where the Tab key completes
    /// memlive's commands.
    Shells,
    /// What the platform is: the processor's architecture and features, and
    /// how the system's libraries were built (Ubuntu's mimalloc is built as
    /// C, so its operator new aborts where C++'s throws; a C library may
    /// keep its conversions in itself, not in modules).
    Platform,
    /// Anything else of the system: its devices, its other processes.
    System,
}

impl Need {
    /// Every need, in the order the scripts list them.
    pub const ALL: [Need; 23] = [
        Need::Root,
        Need::User,
        Need::Sudo,
        Need::PasswordlessSudo,
        Need::Gcc,
        Need::Gxx,
        Need::Python3,
        Need::StaticLibc,
        Need::Jemalloc,
        Need::Mimalloc,
        Need::Tcmalloc,
        Need::RustAllocators,
        Need::Ebpf,
        Need::Agent,
        Need::Ptrace,
        Need::Gdb,
        Need::Ssh,
        Need::Kernel,
        Need::Pprof,
        Need::Curl,
        Need::Shells,
        Need::Platform,
        Need::System,
    ];

    /// The need's name in skip lines and in `MLV_TEST_EXPECT`.
    pub fn name(self) -> &'static str {
        match self {
            Need::Root => "root",
            Need::User => "user",
            Need::Sudo => "sudo",
            Need::PasswordlessSudo => "passwordless-sudo",
            Need::Gcc => "gcc",
            Need::Gxx => "g++",
            Need::Python3 => "python3",
            Need::StaticLibc => "static-libc",
            Need::Jemalloc => "jemalloc",
            Need::Mimalloc => "mimalloc",
            Need::Tcmalloc => "tcmalloc",
            Need::RustAllocators => "rust-allocators",
            Need::Ebpf => "ebpf",
            Need::Agent => "agent",
            Need::Ptrace => "ptrace",
            Need::Gdb => "gdb",
            Need::Ssh => "ssh",
            Need::Kernel => "kernel",
            Need::Pprof => "pprof",
            Need::Curl => "curl",
            Need::Shells => "shells",
            Need::Platform => "platform",
            Need::System => "system",
        }
    }

    /// The need named `name`.
    pub fn by_name(name: &str) -> Option<Need> {
        Need::ALL.into_iter().find(|n| n.name() == name)
    }

    /// Whether no machine provides the need by installing something: it is
    /// how the run was started, or what the platform is. `all` does not
    /// expect it.
    pub fn is_given(self) -> bool {
        matches!(self, Need::Root | Need::User | Need::Sudo | Need::Platform)
    }
}

/// Whether the tests run as root.
pub fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

/// Says that the calling test does not run here, for want of `need`, and
/// why; the test then returns, and libtest reports it `ok`. Panics instead
/// when the run expects `need` (`MLV_TEST_EXPECT`), which fails the test.
pub fn skip(need: Need, why: impl Display) {
    record(false, need, &why.to_string());
}

/// Says that the calling test leaves out a part of what it checks, for
/// want of `need`, and why; the test goes on with the rest. Panics instead
/// when the run expects `need`.
pub fn skip_part(need: Need, why: impl Display) {
    record(true, need, &why.to_string());
}

/// The path of a program a build script compiled, by the variables it set:
/// `VAR` names the program, and `VAR_UNBUILT`, when the program could not be
/// built, says what it lacked as `NEED: WHY`. Evaluates to `None` once the
/// calling test is skipped for that need.
#[macro_export]
macro_rules! built {
    ($var:literal) => {
        $crate::built_from(false, option_env!($var), option_env!(concat!($var, "_UNBUILT")), $var)
    };
}

/// [`built!`] for a program that is one part of what the test checks, as
/// one allocator among several: `None` once that part is skipped
/// ([`skip_part`]), and the test goes on with the rest.
#[macro_export]
macro_rules! built_part {
    ($var:literal) => {
        $crate::built_from(true, option_env!($var), option_env!(concat!($var, "_UNBUILT")), $var)
    };
}

/// [`built!`]'s and [`built_part!`]'s work, given what `option_env!` found.
#[doc(hidden)]
pub fn built_from(part: bool, path: Option<&'static str>, unbuilt: Option<&str>, var: &str) -> Option<&'static str> {
    if path.is_some() {
        return path;
    }
    let Some((need, why)) = unbuilt.and_then(|u| u.split_once(": ")) else {
        panic!("the build script set neither {var} nor {var}_UNBUILT");
    };
    let need = Need::by_name(need).unwrap_or_else(|| panic!("{var}_UNBUILT names no need: {need:?}"));
    record(part, need, why);
    None
}

/// The programs this crate's build script compiles from its `programs`
/// directory. Each function gives the program's path, or `None` once the
/// calling test is skipped for what the build lacked, as [`built!`] does.
pub mod programs {
    /// `at_rest.c`: a program at rest, which reads a page of its memory as
    /// it is told, for the tests of residency's rounds in mlv-proc.
    pub fn at_rest() -> Option<&'static str> {
        crate::built!("MLV_AT_REST")
    }

    /// `maps_a_file.c`: a program that maps a file and forks as it is told,
    /// for the tests of the usage mlv-proc's poller reads.
    pub fn maps_a_file() -> Option<&'static str> {
        crate::built!("MLV_MAPS_A_FILE")
    }

    /// `leader_exits.c`: a program whose main thread ends as it is told,
    /// while another runs on, for the tests of who owns a process's files
    /// in /proc in mlv-proc.
    pub fn leader_exits() -> Option<&'static str> {
        crate::built!("MLV_LEADER_EXITS")
    }

    /// `maps_anew.c`: a program that maps memory again, or gives its pages
    /// back, and has them all again at once, for memlive's tests of the
    /// pages a recording knows.
    pub fn maps_anew() -> Option<&'static str> {
        crate::built!("MLV_MAPS_ANEW")
    }

    /// `grows.c`: a program that always allocates and leaks nothing, for the
    /// tests of memlive's leak scan.
    pub fn grows() -> Option<&'static str> {
        crate::built!("MLV_GROWS")
    }

    /// `keeps.c`: a program that says what keeps each of its blocks alive, for
    /// the tests of what the leak scan finds, in mlv-testbed and of memlive.
    pub fn keeps() -> Option<&'static str> {
        crate::built!("MLV_KEEPS")
    }

    /// The same program without symbols.
    pub fn keeps_stripped() -> Option<&'static str> {
        crate::built!("MLV_KEEPS_STRIPPED")
    }

    /// `variables.c`: a program that says where its variables and functions are, and
    /// the library that it loads twice, for the tests of what memlive calls them.
    pub fn variables() -> Option<(&'static str, &'static str)> {
        Some((crate::built!("MLV_VARIABLES")?, crate::built!("MLV_VARIABLES_LIBRARY")?))
    }

    /// `variables.cpp`: the same in C++, with templates and static members.
    pub fn variables_cpp() -> Option<&'static str> {
        crate::built!("MLV_VARIABLES_CPP")
    }

    /// `rebuilds.c`: a program that takes its data apart and builds more of it when
    /// it is told to, for the tests of what the leak scan finds where nobody sees
    /// its calls of malloc.
    pub fn rebuilds() -> Option<&'static str> {
        crate::built!("MLV_REBUILDS")
    }

    /// The same program linked statically, whose calls of malloc memlive cannot see.
    pub fn rebuilds_static() -> Option<&'static str> {
        crate::built!("MLV_REBUILDS_STATIC")
    }

    /// `loses.c`: a program that loses a few blocks, most of them with text, for the
    /// tests of what memlive shows of a lost block.
    pub fn loses() -> Option<&'static str> {
        crate::built!("MLV_LOSES")
    }

    /// `changes_heap.c`: a program with one thread that is in the middle of malloc most
    /// of the time, for the tests of a heap walk that stops it there, in mlv-testbed.
    pub fn changes_heap() -> Option<&'static str> {
        crate::built!("MLV_CHANGES_HEAP")
    }

    /// The same program linked statically, with malloc in its own file.
    pub fn changes_heap_static() -> Option<&'static str> {
        crate::built!("MLV_CHANGES_HEAP_STATIC")
    }

    /// `structures.c`: a program that keeps two lists and a tree, and says how
    /// many blocks each has, for the tests of what a block leads to.
    pub fn structures() -> Option<&'static str> {
        crate::built!("MLV_STRUCTURES")
    }

    /// `allocates.c`: a program that allocates and frees blocks nearly all the
    /// time, and says how many it had.
    pub fn allocates() -> Option<&'static str> {
        crate::built!("MLV_ALLOCATES")
    }

    /// `held_calls.c`: a program whose system calls stay in progress until
    /// it is told to let them return, for the tests of tracing them in
    /// mlv-testbed.
    pub fn held_calls() -> Option<&'static str> {
        crate::built!("MLV_HELD_CALLS")
    }

    /// `removed_code.c`: a program with debug information whose linker
    /// removed a function of 64 KiB, for the tests of the names mlv-trace
    /// gives the frames of a stack.
    pub fn removed_code() -> Option<&'static str> {
        crate::built!("MLV_REMOVED_CODE")
    }

    /// `split_code.c`: a program with debug information whose function
    /// `split_work` lies in two ranges of code, its rarely run part moved
    /// away, for the same tests.
    pub fn split_code() -> Option<&'static str> {
        crate::built!("MLV_SPLIT_CODE")
    }

    /// The same program stripped, with a link to the file beside it that has
    /// its symbols and debug information.
    pub fn split_code_stripped() -> Option<&'static str> {
        crate::built!("MLV_SPLIT_CODE_STRIPPED")
    }

    /// `two_names.c`: such a program whose function in two ranges has two names,
    /// `own_name` and `public_name`.
    pub fn two_names() -> Option<&'static str> {
        crate::built!("MLV_TWO_NAMES")
    }

    /// `scopes.cpp`: C++ functions that no other file can call, whose debug
    /// information has only the last part of their names.
    pub fn scopes() -> Option<&'static str> {
        crate::built!("MLV_SCOPES")
    }

    /// The same program with most of its debug information in a file beside it,
    /// which it has the path of.
    pub fn scopes_split() -> Option<&'static str> {
        crate::built!("MLV_SCOPES_SPLIT")
    }

    /// And that in version 4 of DWARF, where this was an extension of GCC's.
    pub fn scopes_split_4() -> Option<&'static str> {
        crate::built!("MLV_SCOPES_SPLIT_4")
    }

    /// `shared_names.S`: a program whose debug information leaves the names of
    /// its functions to the file beside it, `shared_part.S`.
    pub fn shared_names() -> Option<&'static str> {
        crate::built!("MLV_SHARED_PART")?;
        crate::built!("MLV_SHARED_NAMES")
    }
}

/// Writes the skip's line, or panics when the run expects `need`.
fn record(part: bool, need: Need, why: &str) {
    let line = line(&binary(), std::thread::current().name().unwrap_or("?"), part, need, why);
    let list = std::env::var("MLV_TEST_EXPECT").unwrap_or_default();
    if expects(&list, need) {
        panic!("{}; this run expects {} (MLV_TEST_EXPECT), so the test fails instead", line.trim_end(), need.name());
    }
    if let Some(path) = std::env::var_os("MLV_TEST_SKIPS") {
        // One write of the whole line: with O_APPEND, the kernel puts it at
        // the file's end in one piece, even while other tests and binaries
        // append theirs.
        let written = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .and_then(|mut f| f.write_all(line.as_bytes()));
        if written.is_ok() {
            return;
        }
    }
    let _ = std::io::stderr().write_all(line.as_bytes());
}

/// A skip's line, ending in a newline, the reason on one line.
fn line(binary: &str, test: &str, part: bool, need: Need, why: &str) -> String {
    let part = if part { ", in part" } else { "" };
    format!("skipped {binary}::{test}{part} [{}]: {}\n", need.name(), why.replace('\n', " "))
}

/// Whether `list`, the value of `MLV_TEST_EXPECT`, names `need`, or is
/// `all` and `need` is not given ([`Need::is_given`]). Panics on a name that
/// is no need, which would otherwise expect nothing without a word.
fn expects(list: &str, need: Need) -> bool {
    let mut named = false;
    for name in list.split(',').map(str::trim).filter(|n| !n.is_empty()) {
        if name == "all" {
            named |= !need.is_given();
            continue;
        }
        let Some(n) = Need::by_name(name) else {
            let all: Vec<_> = Need::ALL.iter().map(|n| n.name()).collect();
            panic!("MLV_TEST_EXPECT names {name:?}, which is no need; the needs are all, {}", all.join(", "));
        };
        named |= n == need;
    }
    named
}

/// The test binary's name, without the `-` and the 16 hexadecimal digits
/// cargo adds.
fn binary() -> String {
    let exe = std::env::current_exe().ok();
    let name = exe.as_ref().and_then(|p| p.file_name()).map(|n| n.to_string_lossy().into_owned());
    let name = name.unwrap_or_else(|| "?".into());
    match name.rsplit_once('-') {
        Some((stem, hash)) if hash.len() == 16 && hash.bytes().all(|b| b.is_ascii_hexdigit()) => stem.to_owned(),
        _ => name,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_need_is_found_by_its_name() {
        for need in Need::ALL {
            assert_eq!(Need::by_name(need.name()), Some(need));
        }
        assert_eq!(Need::by_name("nothing"), None);
    }

    #[test]
    fn a_program_that_was_built_is_its_path() {
        assert_eq!(built_from(false, Some("/bin/true"), None, "MLV_X"), Some("/bin/true"));
    }

    #[test]
    #[should_panic(expected = "neither MLV_X nor MLV_X_UNBUILT")]
    fn a_program_the_build_script_said_nothing_of_is_a_failure() {
        built_from(false, None, None, "MLV_X");
    }

    #[test]
    fn a_skip_is_one_line_that_names_its_test_and_need() {
        assert_eq!(
            line("heap", "live_heap", false, Need::Root, "eBPF needs root\n(run it with sudo)"),
            "skipped heap::live_heap [root]: eBPF needs root (run it with sudo)\n"
        );
        assert_eq!(
            line("allocators", "x", true, Need::Jemalloc, "y"),
            "skipped allocators::x, in part [jemalloc]: y\n"
        );
    }

    #[test]
    fn all_expects_what_a_machine_can_have_but_not_what_is_given() {
        assert!(expects("all", Need::Gcc) && expects("all", Need::Kernel) && expects("all", Need::System));
        assert!(!expects("all", Need::Root) && !expects("all", Need::User) && !expects("all", Need::Sudo));
        assert!(!expects("all", Need::Platform));
        assert!(expects("all,root", Need::Root));
        assert!(expects(" gcc , g++", Need::Gxx) && !expects("gcc,g++", Need::Python3));
        assert!(!expects("", Need::Gcc));
    }

    #[test]
    #[should_panic(expected = "names \"gc\", which is no need")]
    fn an_expected_need_misspelt_is_a_failure() {
        expects("gc", Need::Gcc);
    }

    #[test]
    fn the_binary_is_named_without_cargos_hash() {
        assert_eq!(binary(), "mlv_testkit");
    }
}
