//! Which frame of a call stack is an allocation's site: the first function
//! that is the program's own.
//!
//! A library allocates for the code that called it: `std::string`'s
//! constructor, `strdup` and Rust's `Vec::push` are the means, and their
//! caller is the interesting place. So the functions of the C library, of
//! C++'s and of Rust's are no sites, nor are those that allocate for their
//! caller whoever wrote them, such as `operator new`. A program that allocates
//! through a wrapper of its own (`xmalloc`, `g_malloc`, `PyMem_Malloc`) adds the
//! wrapper's prefix with `--site-skip`: its blocks are then told apart by the
//! wrapper's callers, rather than all shown as the wrapper's.
//!
//! # Whose a function is
//!
//! A function's name tells it, or its file where the name does not
//! ([`SiteRule::skips_line`]):
//!
//! - C++'s names begin with a namespace, and Rust's with a crate: `std::` or
//!   `hashbrown::` is a library's.
//! - The implementation of a trait in Rust names the trait and the type
//!   ([`of_implementation`]). Whoever has the trait may have written it, or
//!   whoever has the type.
//! - C's names have no namespace. Those of the C library's functions that
//!   allocate are listed ([`C_LIBRARY`]), and names that begin with two
//!   underscores are kept for it.
//! - A function in a library's own file is the library's, whatever its name.
//!   The symbolizer gives every function there a path in that file:
//!   `libc.so.6/string/strdup.c`, or the library's own path where no debug
//!   information names the source. Most of a library's internal functions have
//!   no name at all without it.
//! - The functions of memlive's preload agent are no part of what the program
//!   does, and a stack is told without them (see
//!   [`crate::stacks::StackRef::lines`]). Every thread that the agent sees begin
//!   runs its start routine through one.
//!
//! In a stack without a function of the program, such as one of the C++
//! library's as the program starts, the names alone tell.
//!
//! # The process's rule
//!
//! A model holds the rule it tells sites by
//! ([`crate::Model::set_site_rule`]), but does not store it. A keyframe
//! holds the sites its writer's rule chose, and a model read from one
//! chooses them again by the process's rule ([`SiteRule::default`]), which
//! a new model starts with too. memlive sets that rule from the command
//! line before it makes a model ([`SiteRule::set_for_process`]). So a live
//! session, its rewind buffer, a replay and a viewer of `serve` each tell
//! sites by the rule they were given, whatever rule the recording or the
//! collector had.
//!
//! # Sites by line
//!
//! A site is a function, chosen among the functions inlined at a frame's
//! address too (see [`crate::stacks::FrameName`]). A thread can tell sites
//! apart by their line as well ([`SiteRule::split_by_line`]): the
//! interface's, with `L` in the Sites tab. The choice of a stack's site
//! stays the same; only what tells two sites apart changes. The switch is
//! the thread's, not a model's:
//!
//! - the interface's thread reads by it every model it makes later, from a
//!   keyframe after a seek too;
//! - the recorder's thread, which samples each site's bytes over time, keeps
//!   telling sites apart by function, so the samples of one session agree;
//! - tests that run beside one another do not see each other's.

use std::cell::Cell;
use std::sync::{Arc, LazyLock, OnceLock};

use crate::heap::is_system_library;
use crate::python;
use crate::stacks::SourceRef;
use crate::symbols::{Parts, after_bracket, find_outside, parts};
use crate::vma::file_path;

/// Whether `file`, the source file of a function, is one of a library whose
/// functions are no sites:
///
/// - GCC's and LLVM's C++ headers (`/usr/include/c++/15/bits/shared_ptr.h`,
///   `…/include/c++/v1/…`), and the functions to inline in the C library's
///   (`/usr/include/x86_64-linux-gnu/bits/stdio2.h`);
/// - Rust's library, as its debug information names its files
///   (`/rustc/<commit>/library/alloc/src/raw_vec.rs`), or where a toolchain
///   (`…/lib/rustlib/src/rust/library/…`) or a distribution
///   (`/usr/src/rustc-1.93.0/library/…`) installs its sources, and `hashbrown`
///   in any version;
/// - what lies in a library's own file (see [`is_in_library`]).
pub fn is_library_source(file: &str) -> bool {
    let c_header = |(_, file): (&str, &str)| file.split('/').take(2).any(|dir| dir == "bits");
    let of_rustc = |(before, _): (&str, &str)| {
        let version =
            |dir: &str| dir.strip_prefix("rustc-").is_some_and(|v| v.starts_with(|c: char| c.is_ascii_digit()));
        before.split('/').any(|dir| dir == "rustc" || version(dir))
    };
    file.contains("/include/c++/")
        || file.split_once("/usr/include/").is_some_and(c_header)
        || file.contains("/lib/rustlib/src/rust/library/")
        || file.split_once("/library/").is_some_and(of_rustc)
        || file.split('/').any(|dir| is_version_of(dir, "hashbrown"))
        || is_in_library(file)
}

/// The crates of others that Rust's library is built from.
const RUST_DEPENDENCIES: [&str; 8] =
    ["addr2line", "adler2", "gimli", "hashbrown", "memchr", "miniz_oxide", "object", "rustc-demangle"];

/// Whether the directory `dir` holds a version of the crate `name`, as
/// `hashbrown-0.17.1` does.
fn is_version_of(dir: &str, name: &str) -> bool {
    let version = dir.strip_prefix(name).and_then(|rest| rest.strip_prefix('-'));
    version.is_some_and(|v| v.starts_with(|c: char| c.is_ascii_digit()))
}

/// Whether `file`, a source file, is one of a library's own code, which nothing
/// inlines into a program: a path in the library's file
/// (`libc.so.6/string/strdup.c`), that file itself, or one of the crates built
/// into Rust's library. Those are under `/rust/deps/` or, in newer versions,
/// `/cargo/registry/<hash>/`, where a program built with cargo's `trim-paths`
/// has all of its crates.
fn is_in_library(file: &str) -> bool {
    let built_in = |rest: &str| {
        let dir = rest.split('/').nth(1).unwrap_or_default();
        RUST_DEPENDENCIES.iter().any(|name| is_version_of(dir, name))
    };
    file.starts_with("/rust/deps/")
        || file.strip_prefix("/cargo/registry/").is_some_and(built_in)
        || file.split('/').any(|part| part.contains(".so") && is_library_file(part))
}

/// Whether `file`, a source file, is a path in the file of a shared library, or that
/// file itself. The symbolizer gives such a path to the functions of the libraries above,
/// and in a Python program to those of every library that was installed
/// ([`python::is_installed`]).
fn is_in_shared_object(file: &str) -> bool {
    file.split('/').any(|part| part.contains(".so"))
}

/// Whether `file`, the source file of a function or a file that a program maps,
/// is memlive's preload agent. Loaded into a running program, that is a file in
/// memory: `/memfd:libmlv_agent.so`.
pub fn is_in_agent(file: &str) -> bool {
    file.split(['/', ':']).any(|part| part.starts_with("libmlv_agent"))
}

/// Whether the file at `path` is a library whose functions are no sites: the C
/// library, the dynamic loader or memlive's agent (see [`is_system_library`]),
/// C++'s library or Rust's.
pub fn is_library_file(path: &str) -> bool {
    let path = file_path(path);
    let file = path.rsplit('/').next().unwrap_or(path);
    is_system_library(path)
        || ["libstdc++.so", "libc++.so", "libc++abi.so", "libgcc_s"].iter().any(|p| file.starts_with(p))
        || file.starts_with("libstd-") && file.ends_with(".so")
}

/// What a rule says of a function in a call stack (see [`SiteRule::fit`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fit {
    /// The program's own: the innermost of these is the stack's site.
    Program,
    /// A library's, which its name alone does not tell: the innermost of these
    /// is the site of a stack without a function of the program.
    Unnamed,
    /// A library's by its name, or one that a prefix of the rule takes.
    Library,
    /// A function of a library that a Python program has loaded and that is no part of
    /// it, or code that only its address is known of. It is the program's own unless a
    /// function of Python called it.
    Installed,
    /// A function of Python: the program's own, or a library's.
    Python { library: bool },
    /// One of memlive's agent, which is no function of the stack for the user.
    Agent,
}

/// The site of a stack whose functions, innermost first and without the agent's,
/// have these `fits`: its place among them. Where every one is a library's by its
/// name, it is the outermost. `None` without functions.
///
/// In a stack with functions of Python it is the innermost of those if none is the
/// program's own.
pub(crate) fn site_among(fits: impl Iterator<Item = Fit> + Clone) -> Option<usize> {
    let of_python = fits.clone().any(|fit| matches!(fit, Fit::Python { .. }));
    let (mut unnamed, mut last) = (None, None);
    for (i, fit) in fits.enumerate() {
        match fit {
            Fit::Program | Fit::Python { library: false } => return Some(i),
            Fit::Installed if !of_python => return Some(i),
            Fit::Python { library: true } => unnamed = unnamed.or(Some(i)),
            Fit::Unnamed if !of_python => unnamed = unnamed.or(Some(i)),
            _ => {}
        }
        last = Some(i);
    }
    unnamed.or(last)
}

/// Whose code a function is, as far as its name tells.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Whose {
    /// A library's, or one that allocates for its caller whoever wrote it.
    Library,
    Program,
    /// The function's file tells, where it is known. Where it is not, the
    /// function counts as a library's if `library`: that is likelier.
    Either {
        library: bool,
    },
}

/// The namespaces of C++'s library.
const CXX_LIBRARY: [&str; 3] = ["std", "__gnu_cxx", "__cxxabiv1"];

/// The crates of Rust's library, `hashbrown` with them, which its hash maps are
/// made of. The compiler puts the functions that lead to the global allocator in
/// `__rustc`.
const RUST_LIBRARY: [&str; 5] = ["alloc", "core", "std", "hashbrown", "__rustc"];

/// The C functions that give their caller a block, whoever wrote them, by their
/// plain names (see [`plain_c_name`]), sorted: C's own, and those that lead to
/// Rust's global allocator.
const ALLOCATING: [&str; 23] = [
    "aligned_alloc",
    "asprintf",
    "calloc",
    "malloc",
    "memalign",
    "posix_memalign",
    "pvalloc",
    "rdl_alloc",
    "rdl_alloc_zeroed",
    "rdl_realloc",
    "realloc",
    "reallocarray",
    "rg_alloc",
    "rg_alloc_zeroed",
    "rg_realloc",
    "rust_alloc",
    "rust_alloc_zeroed",
    "rust_realloc",
    "strdup",
    "strndup",
    "valloc",
    "vasprintf",
    "wcsdup",
];

/// Other functions of the C library that allocate, by their plain names, sorted.
/// A program that has the C library linked in has no file of it to tell them by.
#[rustfmt::skip]
const C_LIBRARY: [&str; 87] = [
    "backtrace_symbols", "canonicalize_file_name", "dlmopen", "dlopen", "duplocale", "fdopen", "fdopendir", "fgetc",
    "fgets", "fgetwc", "fgetws", "fmemopen", "fopen", "fopencookie", "fprintf", "fputc", "fputs", "fputwc", "fputws",
    "fread", "freopen", "fscanf", "fseek", "fts_open", "ftw", "fwprintf", "fwrite", "get_current_dir_name",
    "getaddrinfo", "getc", "getchar", "getcwd", "getdelim", "getgrgid", "getgrnam", "getgrouplist", "gethostbyaddr",
    "gethostbyname", "getline", "getpwnam", "getpwuid", "getservbyname", "glob", "hcreate", "iconv_open", "localtime",
    "localtime_r", "mktime", "newlocale", "nftw", "open_memstream", "open_wmemstream", "opendir", "perror", "popen",
    "printf", "pthread_create", "pthread_setspecific", "putc", "putchar", "putenv", "puts", "qsort", "qsort_r",
    "re_compile_internal", "re_search_internal", "realpath", "regcomp", "regexec", "scandir", "scanf", "sem_open",
    "setenv", "setlocale", "strftime", "syslog", "tempnam", "tmpfile", "tsearch", "tzset", "ungetc", "vfprintf",
    "vprintf", "vsyslog", "wordexp", "wprintf", "wscanf",
];

/// A C function's name without what the C library adds to the names of its own:
/// `strdup` for `__GI___strdup`, `fopen` for `_IO_new_fopen64`, `asprintf` for
/// `___asprintf_chk`; and without what GCC adds for a copy (`.constprop.0`) and
/// the linker for a version (`@@GLIBC_2.2.5`). `ld --wrap` calls a program's own
/// `malloc` `__wrap_malloc`.
fn plain_c_name(name: &str) -> &str {
    let name = name.split(['.', '@']).next().unwrap_or(name);
    let mut plain = name.trim_start_matches('_');
    if plain.len() < name.len() {
        for added in ["GI_", "IO_", "new_", "libc_", "wrap_"] {
            plain = plain.strip_prefix(added).unwrap_or(plain).trim_start_matches('_');
        }
    }
    let plain = plain.strip_suffix("_chk").unwrap_or(plain);
    plain.strip_suffix("64").unwrap_or(plain)
}

/// Whose the C function `name` is, or one that has no more than a name in the
/// debug information, which names some inlined functions of C++ without their
/// namespace (`__invoke_impl`): their file then tells.
fn of_c(name: &str, inlined: bool) -> Whose {
    let plain = plain_c_name(name);
    let kept_for_libraries = ["__", "_IO_", "_dl_", "_nl_"].iter().any(|p| name.starts_with(p));
    if ALLOCATING.binary_search(&plain).is_ok() {
        Whose::Library
    } else if kept_for_libraries || C_LIBRARY.binary_search(&plain).is_ok() {
        Whose::Either { library: true }
    } else if inlined {
        Whose::Either { library: false }
    } else {
        Whose::Program
    }
}

/// Whether the type or trait `of` of a Rust name is of Rust's library: one of
/// its crates has it, or none, as `u8`, `[T]` and `(A, B)`. A reference is of the
/// crate that has what it refers to, and so is a box of any type that has a trait
/// (`Box<dyn Shape>`): where a crate may implement a trait for its own type, it
/// may for these.
fn is_of_rust_library(mut of: &str) -> bool {
    while let Some(rest) = ["&", "mut ", "dyn ", "alloc::boxed::Box<dyn "].iter().find_map(|p| of.strip_prefix(p)) {
        of = rest;
    }
    let is_name = |s: &str| s.chars().all(|c| c.is_alphanumeric() || c == '_');
    of.split_once("::").filter(|(name, _)| is_name(name)).is_none_or(|(name, _)| RUST_LIBRARY.contains(&name))
}

/// Whether Rust's library has the function `method` of its trait `of` for a type
/// of the program: it implements some traits for every type that has another
/// one, such as `ToString`, and gives most functions of others, such as
/// `Iterator`, with the trait.
fn comes_with_trait(of: &str, method: &str) -> bool {
    // Its name alone: `ConvertVec` of `<[_]>::to_vec_in::ConvertVec`.
    let path = &of[if of.starts_with('<') { after_bracket(of, 0) } else { 0 }..];
    let path = path.split('<').next().unwrap_or(path);
    match path.rsplit("::").next().unwrap_or(path) {
        "ToString" | "ToOwned" | "Into" | "TryInto" | "ConvertVec" => true,
        "Iterator" => !["next", "size_hint"].contains(&method),
        "Read" => method != "read",
        "Write" => !["write", "write_str", "flush"].contains(&method),
        // The library's own means: `SpecFromElem` is behind `vec![node; 4]`.
        name => name.starts_with("Spec"),
    }
}

/// Whose the function `name` of Rust is, which begins with a type in angle
/// brackets: `<Type>::method` or `<Type as Trait>::method`.
///
/// The crate of the type or the trait wrote it. If that is one of the library's
/// both times, the program may have written it still, with a type of its own in
/// the trait's place for one (`<Vec<u8> as From<app::Id>>::from`). An allocator
/// allocates for its caller whoever wrote it.
fn of_implementation(name: &str) -> Whose {
    let end = after_bracket(name, 0);
    let of = name.get(1..end - 1).unwrap_or_default();
    let method = name[end..].trim_start_matches("::").split("::").next().unwrap_or_default();
    let Some(at) = find_outside(of, " as ") else {
        return if is_of_rust_library(of) { Whose::Library } else { Whose::Program };
    };
    let (of, implemented) = (&of[..at], &of[at + " as ".len()..]);
    if !is_of_rust_library(implemented) {
        Whose::Program
    } else if implemented.ends_with("::GlobalAlloc") || implemented.ends_with("::Allocator") {
        Whose::Library
    } else {
        Whose::Either { library: is_of_rust_library(of) || comes_with_trait(implemented, method) }
    }
}

/// Whose the function named `f` is, by its name.
fn whose(f: &Parts<'_>, inlined: bool) -> Whose {
    let name = f.name;
    if name.starts_with('<') {
        return of_implementation(name);
    }
    // The place of a function without a name, `libfoo.so+0x1234`, is no name.
    if name.contains("+0x") {
        return Whose::Program;
    }
    let first = name.split([':', '<', '(', '{', '[', ' ']).next().unwrap_or_default();
    let rest = &name[first.len()..];
    // A C++ program can have a namespace `alloc` or `core` of its own.
    let library = CXX_LIBRARY.contains(&first) || !f.parameters && RUST_LIBRARY.contains(&first);
    if rest.starts_with("::") && library || name.starts_with("operator new") || name.starts_with("operator delete") {
        return Whose::Library;
    }
    let arguments = if rest.starts_with('<') { after_bracket(rest, 0) } else { 0 };
    let is_whole = f.parameters || first.is_empty() || rest[arguments..].starts_with("::");
    if !is_whole {
        of_c(first, inlined)
    } else if first.starts_with("__") {
        // Kept for libraries in C++ too, which programs use all the same.
        Whose::Either { library: false }
    } else {
        Whose::Program
    }
}

/// Which functions of a call stack are no sites: those of libraries, and those
/// whose qualified names start with a prefix the rule adds. A prefix is compared
/// with the name from where its qualified name starts, so `Arena::` takes
/// `Node* Arena::make<Node>()`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiteRule {
    /// The prefixes added, in the order given.
    added: Arc<[Arc<str>]>,
}

/// The rule of this process, once set.
static PROCESS: OnceLock<SiteRule> = OnceLock::new();

/// The rule without prefixes: the process's until one is set.
static BUILTIN: LazyLock<SiteRule> = LazyLock::new(SiteRule::builtin);

thread_local! {
    /// Whether this thread tells sites apart by line (see
    /// [`SiteRule::split_by_line`]).
    static BY_LINE: Cell<bool> = const { Cell::new(false) };
}

impl SiteRule {
    /// The rule that adds no prefixes.
    pub fn builtin() -> SiteRule {
        SiteRule { added: Arc::new([]) }
    }

    /// The rule that adds `prefixes`. Blank ones are left out: they would take
    /// every frame.
    pub fn skipping<S: AsRef<str>>(prefixes: impl IntoIterator<Item = S>) -> SiteRule {
        let added = prefixes.into_iter().map(|p| p.as_ref().trim().to_owned()).filter(|p| !p.is_empty());
        SiteRule { added: added.map(Arc::from).collect() }
    }

    /// Makes `rule` the one every model of this process starts with (see
    /// [`SiteRule::default`]), before the first is made. A rule set already
    /// stays, and `rule` comes back.
    pub fn set_for_process(rule: SiteRule) -> Result<(), SiteRule> {
        PROCESS.set(rule)
    }

    /// The process's rule (see [`SiteRule::default`]), borrowed.
    pub fn of_process() -> &'static SiteRule {
        PROCESS.get().unwrap_or(&BUILTIN)
    }

    /// Tells sites apart by their line too, on this thread, or by their
    /// function alone, the default (see the module's documentation).
    pub fn split_by_line(on: bool) {
        BY_LINE.with(|b| b.set(on));
    }

    /// Whether this thread tells sites apart by their line too.
    pub fn by_line() -> bool {
        BY_LINE.with(Cell::get)
    }

    /// The prefixes added.
    pub fn added(&self) -> &[Arc<str>] {
        &self.added
    }

    /// Whether the function named `name` is no site, as far as its name alone
    /// tells.
    pub fn skips(&self, name: &str) -> bool {
        let name = parts(name);
        self.adds(&name) || matches!(whose(&name, false), Whose::Library | Whose::Either { library: true })
    }

    /// Whether a function of a frame's source is no site, by its name and its
    /// file (see the module's documentation).
    pub fn skips_line(&self, l: &SourceRef<'_>) -> bool {
        !matches!(self.fit(l), Fit::Program | Fit::Installed)
    }

    /// What the rule says of a function of a frame's source.
    pub(crate) fn fit(&self, l: &SourceRef<'_>) -> Fit {
        let (name, file) = (parts(l.function), l.file.map(|f| &**f));
        if file.is_some_and(is_in_agent) {
            return Fit::Agent;
        }
        if self.adds(&name) {
            return Fit::Library;
        }
        let (by_name, library) = match whose(&name, l.inlined) {
            Whose::Library => (true, true),
            Whose::Program => (false, file.is_some_and(is_in_library)),
            Whose::Either { library } => (library, file.map_or(library, is_library_source)),
        };
        match (library, by_name) {
            (false, _) if file.map_or(l.function.starts_with("0x"), is_in_shared_object) => Fit::Installed,
            (false, _) => Fit::Program,
            (true, false) => Fit::Unnamed,
            (true, true) => Fit::Library,
        }
    }

    /// What the rule says of a function of Python (see [`crate::python`]).
    pub(crate) fn fit_python(&self, l: &SourceRef<'_>) -> Fit {
        let added = self.added.iter().any(|p| l.function.starts_with(&**p));
        Fit::Python { library: added || l.file.is_some_and(|file| python::is_library(l.function, file)) }
    }

    /// Whether the name `f` starts with a prefix the rule adds.
    fn adds(&self, f: &Parts<'_>) -> bool {
        let name = f.from_name.strip_prefix('<').unwrap_or(f.from_name);
        self.added.iter().any(|p| name.starts_with(&**p))
    }

    /// The site among `names`, the functions of a stack innermost first,
    /// told by their names alone: the place of the first not skipped (see
    /// [`SiteRule::skips`]), or of the outermost when every one is; `None`
    /// without names.
    pub fn site_frame<S: AsRef<str>>(&self, names: impl IntoIterator<Item = S>) -> Option<usize> {
        let fit = |name: S| if self.skips(name.as_ref()) { Fit::Library } else { Fit::Program };
        site_among(names.into_iter().map(fit).collect::<Vec<_>>().into_iter())
    }
}

impl Default for SiteRule {
    /// The process's rule: the one given to [`SiteRule::set_for_process`],
    /// or the one without prefixes.
    fn default() -> SiteRule {
        SiteRule::of_process().clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(names: &[&str]) -> Vec<Arc<str>> {
        names.iter().map(|&n| n.into()).collect()
    }

    /// What the rule without prefixes says of the function `name`, inlined or
    /// not, whose source file is `file`.
    fn fit(name: &str, file: Option<&str>, inlined: bool) -> Fit {
        let (function, file) = (Arc::from(name), file.map(Arc::from));
        SiteRule::builtin().fit(&SourceRef { frame: 0, function: &function, file: file.as_ref(), line: 7, inlined })
    }

    #[test]
    fn the_site_is_the_first_frame_outside_the_allocator() {
        let rule = SiteRule::builtin();
        let stack = names(&["operator new(unsigned long)", "Cache::grow()", "main"]);
        assert_eq!(rule.site_frame(&stack), Some(1));
        // The standard library allocates for its caller, whatever its
        // function templates return; Rust's alloc crate too.
        let stack = names(&["void std::vector<int>::_M_realloc_append<int>(int&&)", "fill(int)"]);
        assert_eq!(rule.site_frame(&stack), Some(1));
        let stack = names(&["<alloc::vec::Vec<u8> as core::clone::Clone>::clone", "app::load"]);
        assert_eq!(rule.site_frame(&stack), Some(1));
        // A function returning a standard type is the program's own.
        assert_eq!(rule.site_frame(names(&["malloc", "std::vector<int> make<int>(int)"])), Some(1));
        // Every frame skipped: the outermost; no names: no site.
        assert_eq!(rule.site_frame(names(&["malloc", "operator new(unsigned long)"])), Some(1));
        assert_eq!(rule.site_frame(names(&[])), None);
    }

    /// Names alone tell the functions of the libraries that allocate, as in a
    /// program that has the C library linked in, or one without debug
    /// information.
    #[test]
    fn library_functions_are_told_by_their_names() {
        for name in [
            // C, under the names that glibc's files give them.
            "malloc",
            "__GI___strdup",
            "strndup",
            "___asprintf_chk",
            "__vasprintf_internal",
            "__getdelim",
            "wcsdup",
            "realpath",
            "_IO_new_fopen",
            "fopen64",
            "__pthread_create_2_1",
            "__GI__dl_allocate_tls",
            "regcomp.constprop.0",
            "__cxa_allocate_exception",
            // C++.
            "operator new[](unsigned long)",
            "std::__cxx11::basic_string<char> std::operator+<char>(char const*, std::__cxx11::basic_string<char> const&)",
            "std::ostream& std::operator<< <std::char_traits<char> >(std::ostream&, char const*)",
            "main()::Local* std::__do_uninit_copy<main()::Local const*>(main()::Local const*, main()::Local*)",
            "std::make_shared<Node>",
            // Rust.
            "core::ptr::drop_glue::<alloc::vec::Vec<app::Node>>",
            "hashbrown::raw::RawTable<T,A>::reserve_rehash",
            "<hashbrown::raw::RawTable<(u64, app::Node)>>::reserve_rehash::<app::hash::{closure#0}>",
            "__rustc::__rdl_alloc",
            "__rust_realloc",
            "<[&str]>::join::<&str>",
            "<*mut [alloc::vec::Vec<u8>]>::drop_in_place",
            "<alloc::vec::Vec<app::Node> as core::clone::Clone>::clone",
            "<T as alloc::vec::spec_from_elem::SpecFromElem>::from_elem",
            // Rust's library implements these for every type.
            "<app::Node as <[_]>::to_vec_in::ConvertVec>::to_vec::<alloc::alloc::Global>",
            "<app::Node as alloc::vec::spec_from_elem::SpecFromElem>::from_elem::<alloc::alloc::Global>",
            "<app::Id as alloc::string::ToString>::to_string",
            "<app::Words as core::iter::traits::iterator::Iterator>::collect::<alloc::vec::Vec<app::Word>>",
            // An allocator of the program's own.
            "<app::Counting as core::alloc::global::GlobalAlloc>::alloc",
        ] {
            assert_eq!(fit(name, None, false), Fit::Library, "{name}");
        }
    }

    /// The program's own functions are sites, whatever they are like: a name
    /// that begins as an allocator's, a namespace named as one of Rust's crates,
    /// an implementation of a library's trait.
    #[test]
    fn a_programs_own_functions_are_sites() {
        for name in [
            "malloc_buffer",
            "reallocate_table",
            "strdup_lower",
            "xmalloc",
            "alloc::fill_table(int)",
            "core::Engine::start()",
            "stdx::fill_table(int)",
            "Pool::operator new(unsigned long)",
            "Arena<int>::allocate(unsigned long)",
            "make_node<std::vector<int> >",
            "void (*handler<int>(int))()",
            "main::{lambda()#1}::operator()() const",
            "app::load",
            "<app::Cache>::grow",
            "<app::Node as core::clone::Clone>::clone",
            "<app::Words as core::iter::traits::iterator::Iterator>::next",
            "<&app::Big as core::ops::arith::Add>::add",
            "<alloc::boxed::Box<dyn app::Shape> as core::clone::Clone>::clone",
            "<alloc::vec::Vec<u8> as app::Grow>::grow",
        ] {
            assert_eq!(fit(name, None, false), Fit::Program, "{name}");
        }
        // Code that only its address is known of is one too, unless Python called it.
        let unnamed = fit("0x7c4bc4ca43c7", None, false);
        assert_eq!(site_among([Fit::Library, unnamed, Fit::Program].into_iter()), Some(1));
        assert_eq!(site_among([Fit::Library, unnamed, Fit::Python { library: false }].into_iter()), Some(2));
    }

    /// The file tells of a function whose name leaves it open, and of every one
    /// in a library's own file. A line in a header does not make a function the
    /// library's: the debug information gives such lines to the program's own
    /// functions too, for code inlined there.
    #[test]
    fn the_file_tells_what_a_name_does_not() {
        const RUST: &str = "/rustc/0123456789abcdef/library/core/src/iter/traits/iterator.rs";
        for (name, file, expected) in [
            // An implementation for the library's type, by either.
            (
                "<hashbrown::map::HashMap<u64, app::Id> as core::iter::traits::collect::Extend<(u64, app::Id)>>::extend",
                "/cargo/registry/25cdd57fae9f0462/hashbrown-0.17.1/src/map.rs",
                Fit::Library,
            ),
            ("<alloc::vec::Vec<u8> as core::convert::From<app::Id>>::from", "src/id.rs", Fit::Program),
            ("<alloc::vec::Vec<u8> as core::convert::From<app::Id>>::from", RUST, Fit::Library),
            // A function that comes with the trait, unless the program has its own.
            ("<app::Words as core::iter::traits::iterator::Iterator>::fold::<u64>", RUST, Fit::Library),
            ("<app::Words as core::iter::traits::iterator::Iterator>::fold::<u64>", "src/words.rs", Fit::Program),
            // A name of the C library's that the program has too.
            ("getline", "src/input.c", Fit::Program),
            ("__alloc_node", "src/tree.c", Fit::Program),
            ("getline", "/usr/lib/x86_64-linux-gnu/libc.so.6", Fit::Library),
            // Functions in a library's file, by any name.
            ("parse_expression", "libc.so.6/posix/regcomp.c", Fit::Unnamed),
            ("0x7c4bc4ca43c7", "/usr/lib/x86_64-linux-gnu/libc.so.6", Fit::Unnamed),
            ("libc.so.6+0x9cf2", "/usr/lib/x86_64-linux-gnu/libc.so.6", Fit::Unnamed),
            ("0x7c4bc4ca43c7", "libmlv_agent.so", Fit::Agent),
            ("pthread_create", "/home/someone/.cache/memlive/libmlv_agent.so.0123456789abcdef", Fit::Agent),
            ("mlv_agent::started", "/memfd:libmlv_agent.so (deleted)", Fit::Agent),
            ("(anonymous namespace)::pool::pool()", "/usr/lib/x86_64-linux-gnu/libstdc++.so.6.0.34", Fit::Unnamed),
            ("uses_make_shared()", "/usr/include/c++/15/bits/basic_string.h", Fit::Program),
            // One of the C++ library's outside of its namespaces.
            ("__throw_it<int>(int)", "/usr/include/c++/15/bits/throw.h", Fit::Unnamed),
            ("__throw_it<int>(int)", "src/throw.cc", Fit::Program),
        ] {
            assert_eq!(fit(name, Some(file), false), expected, "{name} in {file}");
        }
        // The place of a function without a name, in a file of the program's.
        assert_eq!(fit("getline.bin+0x1234", None, false), Fit::Program);
    }

    #[test]
    fn the_files_of_libraries_are_told_from_a_programs() {
        for file in [
            "/usr/include/c++/15/bits/shared_ptr.h",
            "/usr/lib/llvm-20/bin/../include/c++/v1/string",
            "/usr/include/x86_64-linux-gnu/bits/stdio2.h",
            "/rustc/0123456789abcdef/library/alloc/src/raw_vec/mod.rs",
            "/home/someone/.rustup/toolchains/stable/lib/rustlib/src/rust/library/alloc/src/vec/mod.rs",
            "/usr/src/rustc-1.93.0/library/alloc/src/vec/mod.rs",
            "/rust/deps/hashbrown-0.17.1/src/raw/mod.rs",
            "/cargo/registry/25cdd57fae9f0462/gimli-0.34.0/src/read/abbrev.rs",
            "/home/someone/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hashbrown-0.15.2/src/map.rs",
            "/usr/lib/x86_64-linux-gnu/libc-2.31.so",
            "/lib64/ld-linux-x86-64.so.2",
            "/usr/lib/libstd-0123456789abcdef.so",
            "/usr/lib/libstd-0123456789abcdef.so (deleted)",
            "libstdc++.so.6/usr/include/c++/15/bits/basic_string.h",
        ] {
            assert!(is_library_source(file), "{file}");
        }
        for file in [
            "/home/someone/src/node.h",
            "/home/someone/library/src/lib.rs",
            "/home/someone/rustc-demangle/library/lib.rs",
            "/home/someone/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/gimli-0.34.0/src/lib.rs",
            "/cargo/registry/25cdd57fae9f0462/object-pool-0.6.0/src/lib.rs",
            "/usr/include/boost/container/vector.hpp",
            "/usr/lib/x86_64-linux-gnu/libcurl.so.4.8.0",
            "src/libc.c",
            "libcache/table.c",
        ] {
            assert!(!is_library_source(file), "{file}");
        }
    }

    /// An inlined function of the C++ or Rust standard library is part of
    /// allocating by its file, whatever its name says; the program's own
    /// inlined helper is not, nor the library's function that is not
    /// inlined, which its name tells.
    #[test]
    fn inlined_library_code_is_told_by_its_file() {
        let shared = Some("/usr/include/c++/15/bits/shared_ptr.h");
        let unqualified = "__invoke_impl<void, main()::<lambda()> >";
        assert_eq!(fit(unqualified, shared, true), Fit::Library);
        assert_eq!(fit("_M_invoke", shared, true), Fit::Unnamed);
        assert_eq!(
            fit("grow_one", Some("/rustc/0123456789abcdef/library/alloc/src/raw_vec/mod.rs"), true),
            Fit::Unnamed
        );
        assert_eq!(fit("make_node", Some("/home/someone/src/node.h"), true), Fit::Program);
        assert_eq!(fit("make_node", shared, false), Fit::Program, "not inlined: its name alone");
    }

    /// In a stack that has no function of the program, the names alone tell:
    /// the C++ library's own blocks, made as the program starts.
    #[test]
    fn a_stack_of_library_functions_has_the_site_its_names_tell() {
        const LIBRARY: Option<&str> = Some("/usr/lib/x86_64-linux-gnu/libstdc++.so.6.0.34");
        const LOADER: Option<&str> = Some("ld-linux-x86-64.so.2/elf/dl-init.c");
        let of = |names: &[(&str, Option<&str>)]| site_among(names.iter().map(|&(name, file)| fit(name, file, false)));
        let start = [("operator new(unsigned long)", LIBRARY), ("0x7c4bc4ca43c7", LIBRARY), ("call_init", LOADER)];
        assert_eq!(of(&start), Some(1));
        assert_eq!(of(&[("strdup", LIBRARY), ("__GI__dl_init", LOADER)]), Some(1), "the outermost");
        let called = [("strdup", LIBRARY), ("0x7c4bc4ca43c7", LIBRARY), ("load", None), ("main", None)];
        assert_eq!(of(&called), Some(2));
    }

    #[test]
    fn prefixes_added_skip_a_programs_own_wrappers() {
        let stack = names(&["xmalloc", "parse_config(char const*)", "main"]);
        assert_eq!(SiteRule::builtin().site_frame(&stack), Some(0));
        let rule = SiteRule::skipping(["xmalloc"]);
        assert_eq!(rule.site_frame(&stack), Some(1));
        // A prefix takes every name it begins, a template's after its
        // return type too.
        let rule = SiteRule::skipping(["g_malloc", "Arena::"]);
        assert!(rule.skips("g_malloc0") && rule.skips("g_malloc_n"));
        assert!(rule.skips("Node* Arena::create<Node, int>(int&&)"));
        assert!(!rule.skips("make_arena()"));
        // Blank prefixes would take every frame: they are left out.
        let rule = SiteRule::skipping(["", "  ", " xmalloc "]);
        assert_eq!(rule.added(), &[Arc::<str>::from("xmalloc")]);
        assert!(!rule.skips("main"));
    }
}
