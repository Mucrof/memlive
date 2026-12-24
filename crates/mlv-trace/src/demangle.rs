//! C++ and Rust names made readable, as `c++filt` writes them.
//!
//! [`demangle`] reads C++'s names with `cpp_demangle`, as blazesym does, whose
//! own demangling memlive leaves off. Four things in the answers are mended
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
//! - It writes the table of a class's virtual functions as `{vtable(Shape)}`,
//!   and all others as `vtable for Shape`.

use std::borrow::Cow;

use cpp_demangle::{BorrowedSymbol, DemangleOptions, Symbol};

/// A raw symbol name demangled: Rust's (without the hash), then C++'s. A
/// name that is neither comes back as it is.
pub fn demangle(raw: &str) -> String {
    if let Ok(d) = rustc_demangle::try_demangle(raw) {
        return format!("{d:#}");
    }
    let whole = if is_cpp(raw) { Symbol::new(raw).ok().and_then(|s| s.demangle().ok()) } else { None };
    let name = readable(whole.as_deref().unwrap_or(raw));
    for (theirs, usual) in [("{vtable(", "vtable for "), ("{vtt(", "VTT for ")] {
        if let Some(class) = name.strip_prefix(theirs).and_then(|rest| rest.strip_suffix(")}")) {
            return format!("{usual}{class}");
        }
    }
    name.into_owned()
}

/// What compilers add to the name of a function that stays the same: for the
/// rarely run part of it, which they move to a place of its own (GCC's
/// `work.cold`, LLVM's `work.cold.1`), and to tell a file's own function from
/// others of its name as they optimize the whole program (`work.lto_priv.0`).
pub(crate) const SAME: &[&str] = &[".cold", ".lto_priv"];

/// The same, and what GCC adds for a copy of a function that it made for some of
/// its callers: `work.constprop.0`, `work.isra.0.cold`.
pub(crate) const COPIED: &[&str] = &[".cold", ".lto_priv", ".constprop", ".isra", ".part"];

/// The name `raw` of an ELF file's symbol without its version. Linkers write the
/// version behind the name in the full symbol table of a library that has
/// versions: `fclose@@GLIBC_2.2.5`. The table of what it exports keeps them apart.
pub(crate) fn without_version(raw: &str) -> &str {
    raw.split_once('@').map(|(name, _)| name).filter(|name| !name.is_empty()).unwrap_or(raw)
}

/// A symbol's name `raw` without the `added` endings and their numbers.
pub(crate) fn without<'a>(raw: &'a str, added: &[&str]) -> &'a str {
    let mut name = raw;
    loop {
        let numbered = name.trim_end_matches(|c: char| c.is_ascii_digit()).strip_suffix('.');
        let ending = numbered.unwrap_or(name);
        match added.iter().find_map(|a| ending.strip_suffix(a)).filter(|rest| !rest.is_empty()) {
            Some(rest) => name = rest,
            None => return name,
        }
    }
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
    fn a_version_is_no_part_of_a_name() {
        for (raw, name) in [
            ("fclose@@GLIBC_2.2.5", "fclose"),
            ("memcpy@GLIBC_2.2.5", "memcpy"),
            ("_ZNSt6thread6detachEv@@GLIBCXX_3.4.11", "_ZNSt6thread6detachEv"),
            ("malloc", "malloc"),
            ("@odd", "@odd"),
        ] {
            assert_eq!(without_version(raw), name);
        }
    }

    #[test]
    fn parts_and_copies_have_the_name_of_their_function() {
        for name in ["_Z4workl", "_Z4workl.cold", "_Z4workl.cold.2", "_Z4workl.lto_priv.0.cold"] {
            assert_eq!(demangle(without(name, SAME)), "work(long)");
        }
        for name in ["work", "work.constprop.0", "work.isra.0.cold", "work.part.0.constprop.12"] {
            assert_eq!(without(name, COPIED), "work");
        }
        assert_eq!(without("work.constprop.0.cold", SAME), "work.constprop.0");
        // A name of its own: a Rust function's, a variable of a function's, and
        // what is nothing but an ending.
        for name in
            ["_ZN3std2rt10lang_start28_$u7b$$u7b$closure$u7d$$u7d$E", "kept.5", "work2", ".cold", "work.coldest"]
        {
            assert_eq!(without(name, COPIED), name);
        }
    }

    #[test]
    fn names_are_demangled() {
        assert_eq!(demangle("_Z9make_nodei"), "make_node(int)");
        assert_eq!(demangle("_ZN5Cache4growEv"), "Cache::grow()");
        assert_eq!(demangle("_ZTVN4shop5ShapeE"), "vtable for shop::Shape");
        assert_eq!(demangle("_ZTT5Shape"), "VTT for Shape");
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
