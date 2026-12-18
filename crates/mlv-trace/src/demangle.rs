//! C++ and Rust names made readable, as `c++filt` writes them.
//!
//! [`demangle`] reads C++'s names with `cpp_demangle`, as blazesym does, whose
//! own demangling memlive leaves off. Three things in the answers are mended
//! here:
//!
//! - It reads what is no mangled name too, as a type: a C function `f` is a
//!   `float` to it, and `i` an `int`. Only names that begin as C++'s do are
//!   given to it.
//! - It gives up on a whole name when it cannot read one part of it. The
//!   conditions GCC writes into signatures are such parts: those of
//!   `std::make_shared`, `std::swap` and `std::__relocate_a_1` hold
//!   `std::enable_if<!std::is_array<T>::value, T>` or the like. The name then
//!   stays mangled, and a function of the standard library whose name does
//!   not start with `std::` is taken for the program's own: every block that
//!   `std::make_shared` made would be its, not its caller's. A function's name
//!   comes before its signature, and is read without it ([`name_alone`]).
//! - It writes an empty parameter pack as nothing between its commas
//!   (`std::make_unique<Node, >`), which [`without_empty_packs`] closes up.

use std::borrow::Cow;

use cpp_demangle::{BorrowedSymbol, DemangleOptions, Symbol};

/// A raw symbol name demangled: Rust's (without the hash), then C++'s. A
/// name that is neither comes back as it is.
pub fn demangle(raw: &str) -> String {
    if let Ok(d) = rustc_demangle::try_demangle(raw) {
        return format!("{d:#}");
    }
    let whole = if is_cpp(raw) { Symbol::new(raw).ok().and_then(|s| s.demangle().ok()) } else { None };
    readable(whole.as_deref().unwrap_or(raw)).into_owned()
}

/// `name`, a function's as `cpp_demangle` gives it: demangled, or mangled still
/// where that failed. See the module's documentation.
fn readable(name: &str) -> Cow<'_, str> {
    if is_cpp(name)
        && let Some(alone) = name_alone(name)
    {
        return Cow::Owned(without_empty_packs(&alone).into_owned());
    }
    without_empty_packs(name)
}

/// Whether `name` is a mangled C++ name.
fn is_cpp(name: &str) -> bool {
    name.starts_with("_Z")
}

/// The name `raw` mangles, with its template arguments but without its
/// return type and parameters, which `raw` gives after it. The name is read
/// whole or not at all: no part of it is ever left out.
fn name_alone(raw: &str) -> Option<String> {
    let (symbol, _signature) = BorrowedSymbol::with_tail(raw.as_bytes()).ok()?;
    symbol.demangle_with_options(&DemangleOptions::new().no_params().no_return_type()).ok()
}

/// `name` without the commas `cpp_demangle` leaves around a parameter pack
/// that holds nothing: `std::make_unique<Node, >` is `std::make_unique<Node>`.
fn without_empty_packs(name: &str) -> Cow<'_, str> {
    let mut name = Cow::Borrowed(name);
    for (left, closed) in [(", , ", ", "), ("<, ", "<"), (", >", ">")] {
        while name.contains(left) {
            name = Cow::Owned(name.replace(left, closed));
        }
    }
    name
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What GCC 15 names a few functions of the standard library, and what
    /// `c++filt` makes of each up to its parameters.
    const UNREADABLE: [(&str, &str); 3] = [
        (
            "_ZSt11make_sharedI4NodeJEESt10shared_ptrINSt9enable_ifIXntsrSt8is_arrayIT_E5valueES4_E4typeEEDpOT0_",
            "std::make_shared<Node>",
        ),
        (
            "_ZSt4swapINSt6thread2idEENSt9enable_ifIXsrSt6__and_IJSt6__not_ISt15__is_tuple_likeIT_EESt21is_move_constructibleIS6_ESt18is_move_assignableIS6_EEE5valueEvE4typeERS6_SG_",
            "std::swap<std::thread::id>",
        ),
        (
            "_ZSt14__relocate_a_1IllENSt9enable_ifIXsrSt24__is_bitwise_relocatableIT_vE5valueEPS2_E4typeES4_S4_S4_RSaIT0_E",
            "std::__relocate_a_1<long, long>",
        ),
    ];

    #[test]
    fn names_are_demangled() {
        assert_eq!(demangle("_Z9make_nodei"), "make_node(int)");
        assert_eq!(demangle("_ZN5Cache4growEv"), "Cache::grow()");
        assert_eq!(demangle("malloc"), "malloc");
        assert_eq!(demangle("_ZN4core3fmt5write17h0123456789abcdefE"), "core::fmt::write");
    }

    #[test]
    fn a_name_whose_signature_cannot_be_read_is_read_without_it() {
        for (raw, name) in UNREADABLE {
            assert!(Symbol::new(raw).is_err(), "cpp_demangle reads {raw} now: this name tests nothing");
            assert_eq!(demangle(raw), name);
        }
    }

    #[test]
    fn what_is_no_cpp_name_stays_as_it_is() {
        // The last four are types where they stand in a mangled name.
        let names = ["_Z", "_Zebra", "_ZN4Node", "_start", "main.cold", "0x7f12deadbeef", "", "f", "i", "Pc", "St"];
        for name in names {
            assert_eq!(demangle(name), name);
        }
        // As the debug information has some names.
        assert_eq!(demangle("Cache::grow() const"), "Cache::grow() const");
    }

    #[test]
    fn an_empty_parameter_pack_leaves_no_comma() {
        let cases = [
            ("std::make_unique<Node, >", "std::make_unique<Node>"),
            ("f<, int>", "f<int>"),
            ("f<A, , B>", "f<A, B>"),
            ("f<A, , , B, >", "f<A, B>"),
            // With no space, as c++filt writes it.
            ("g<h<A, >, >", "g<h<A>>"),
            ("f<>", "f<>"),
            ("Foo::operator,<int>", "Foo::operator,<int>"),
        ];
        for (name, closed) in cases {
            assert_eq!(without_empty_packs(name), closed);
        }
    }
}
