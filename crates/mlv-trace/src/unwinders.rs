//! Where the exceptions of a process are raised and caught: the functions whose
//! probes let an exception pass a probed operator new (see [`crate::operators`]).
//!
//! Most programs have these functions in libraries. Others have them linked into
//! their own file, where only the full symbol table names them. Without it, nothing
//! tells where they are, and an exception from an operator new would go unnoticed.
//!
//! A process forked inside an operator new, by a new handler for example, has the
//! kernel's trampoline on its stack too. So the probe on what raises an exception goes
//! to every process that the program creates.

use std::ops::ControlFlow;
use std::path::Path;

use mlv_core::symbols::SymbolKind;
use mlv_proc::elffile::ElfHeaders;
use mlv_proc::mapped::{self, MappedFile};
use mlv_proc::symtab;

/// Every exception starts to unwind in one of the first three: one that is thrown, one
/// that is thrown again, and the one that ends a thread early. The last is the first call
/// of every C++ catch. Each with its eBPF program, and whether that is for the return.
pub(crate) const PROBES: [(&str, &str, bool); 5] = [
    (RAISE, RAISED, false),
    ("_Unwind_Resume_or_Rethrow", RAISED, false),
    ("_Unwind_ForcedUnwind", RAISED, false),
    ("__cxa_begin_catch", "exception_caught", false),
    ("__cxa_begin_catch", "exception_left", true),
];

const RAISE: &str = "_Unwind_RaiseException";

/// The eBPF program that lets an exception pass the calls in progress.
pub(crate) const RAISED: &str = "exception_raised";

/// Whether probes that run the eBPF program `name` let an exception pass others, and so are
/// taken off after them. An event has the program's name in front.
pub(crate) fn go_last(name: &str) -> bool {
    PROBES.iter().any(|(_, program, _)| name.starts_with(program))
}

/// What an operator new calls when it finds no memory, in the first file that has it:
/// this decides which file's functions raise the exception.
const THROW: [&str; 3] = ["__cxa_throw", "_ZSt17__throw_bad_allocv", "_ZSt15get_new_handlerv"];

/// How the code of a file throws exceptions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Throws {
    /// Not at all: it is written in C, for example. An exception can still pass it.
    Nothing,
    /// With functions that its symbols name.
    Itself,
    /// With those of a library that it needs.
    WithLibrary,
    /// With functions of its own that nothing names.
    Unnamed,
}

/// Where the functions of [`PROBES`] are in a file, as file offsets.
type Places = [Option<u64>; PROBES.len()];

/// How the code of the file at `path` throws exceptions, and where it has the functions
/// for that. Code that throws, or that an exception runs through, refers to the function
/// that handles it there, from the table of its exceptions. If the file does not want
/// that function from a library, it has its own, and all the others with it.
pub(crate) fn of(path: &str) -> (Throws, Places) {
    let mut places = Places::default();
    let Some((file, headers)) = open(path) else { return (Throws::Unnamed, places) };
    let _ = symtab::for_each(&file, &headers, &mut |symbol| {
        for ((name, ..), at) in PROBES.iter().zip(&mut places) {
            if *name == symbol.name && symbol.kind == SymbolKind::Function {
                *at = at.or_else(|| headers.offset_of(symbol.address));
            }
        }
        if places.contains(&None) { ControlFlow::Continue(()) } else { ControlFlow::Break(()) }
    });
    let wanted = [RAISE, "_Unwind_Resume", "__cxa_throw", "__gxx_personality_v0"];
    let throws = if places[0].is_some() {
        Throws::Itself
    } else if symtab::wants_one_of(&file, &headers, &wanted) {
        Throws::WithLibrary
    } else if headers.section(".gcc_except_table").is_some() {
        Throws::Unnamed
    } else {
        Throws::Nothing
    };
    (throws, places)
}

/// Whether other files can throw or catch exceptions with functions of the file at `path`.
pub(crate) fn serves_others(path: &str) -> bool {
    let names: Vec<&str> = PROBES.iter().map(|(symbol, ..)| *symbol).chain(THROW).collect();
    open(path).is_some_and(|(file, headers)| symtab::gives_one_of(&file, &headers, &names))
}

/// Whether the file at `path` raises exceptions for others.
pub(crate) fn raises(path: &str) -> bool {
    open(path).is_some_and(|(file, headers)| symtab::gives_one_of(&file, &headers, &[RAISE]))
}

pub(crate) fn open(path: &str) -> Option<(MappedFile, ElfHeaders)> {
    let file = mapped::open_in(None, Path::new(path), 0, mapped::MAX_FILE_BYTES).ok()?;
    let headers = ElfHeaders::read(&file)?;
    Some((file, headers))
}

#[cfg(test)]
mod tests {
    use mlv_testkit::programs;

    use super::*;

    /// This test is a Rust program: a panic unwinds it with the functions of a library.
    #[test]
    fn the_file_that_raises_exceptions_is_found() {
        let files = crate::code_files(std::process::id());
        let raising: Vec<&String> = files.iter().filter(|file| raises(file)).collect();
        let [library] = raising[..] else { panic!("{raising:?} of {files:?}") };
        assert!(serves_others(library) && !serves_others("/proc/self/exe"));
        let (throws, places) = of(library);
        // The one of catches is the C++ library's.
        assert_eq!((throws, places.map(|at| at.is_some())), (Throws::Itself, [true, true, true, false, false]));
        assert_eq!(of("/proc/self/exe"), (Throws::WithLibrary, Places::default()));
        if let Some(in_c) = programs::split_code() {
            assert_eq!(of(in_c), (Throws::Nothing, Places::default()));
        }
    }
}
