//! Which frame of a call stack is an allocation's site: the first that is
//! not part of allocating.
//!
//! Frames are told apart by the names of their functions. The built-in
//! list ([`ALLOCATOR_FRAMES`]) holds the allocators' own functions. A
//! program that allocates through a wrapper of its own (`xmalloc`,
//! `g_malloc`, `PyMem_Malloc`) adds the wrapper's prefix with
//! `--site-skip`: its blocks are then told apart by the wrapper's callers,
//! rather than all shown as the wrapper's.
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

use crate::stacks::SourceRef;
use crate::symbols::qualified_name;

/// Whether `file`, a source file the debug information names, holds the C++
/// or Rust standard library's code: GCC's and LLVM's C++ headers
/// (`/usr/include/c++/15/bits/shared_ptr.h`, `…/include/c++/v1/…`), and
/// Rust's library, as its debug information names its files
/// (`/rustc/<commit>/library/alloc/src/raw_vec.rs`).
pub fn is_library_source(file: &str) -> bool {
    file.contains("/include/c++/") || (file.starts_with("/rustc/") && file.contains("/library/"))
}

/// Functions that are part of allocating, not reasons for it: the site of
/// an allocation is the first frame whose qualified name (see
/// [`qualified_name`]) does not start with one of these. The C++ standard
/// library is skipped as a whole: `std::vector::reserve` or
/// `std::string`'s constructor allocate on behalf of the code that called
/// them, which is the interesting place. So is Rust's `alloc` crate, its
/// trait implementations (`<alloc::vec::Vec<T> as Clone>::clone`)
/// included.
pub const ALLOCATOR_FRAMES: &[&str] = &[
    "malloc",
    "calloc",
    "realloc",
    "__libc_",
    "operator new",
    "operator delete",
    "std::",
    "__gnu_cxx::",
    "__rust_alloc",
    "__rdl_alloc",
    "__rust_realloc",
    "alloc::",
    "strdup",
    "__strdup",
];

/// Which frames of a call stack are part of allocating: those whose
/// qualified names start with a prefix of [`ALLOCATOR_FRAMES`] or with one
/// the rule adds. A prefix is compared with the name from where its
/// qualified name starts, so `Arena::` takes `Node* Arena::make<Node>()`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiteRule {
    /// The prefixes added to the built-in ones, in the order given.
    added: Arc<[Arc<str>]>,
}

/// The rule of this process, once set.
static PROCESS: OnceLock<SiteRule> = OnceLock::new();

/// The built-in prefixes alone: the process's rule until one is set.
static BUILTIN: LazyLock<SiteRule> = LazyLock::new(SiteRule::builtin);

thread_local! {
    /// Whether this thread tells sites apart by line (see
    /// [`SiteRule::split_by_line`]).
    static BY_LINE: Cell<bool> = const { Cell::new(false) };
}

impl SiteRule {
    /// The built-in prefixes alone.
    pub fn builtin() -> SiteRule {
        SiteRule { added: Arc::new([]) }
    }

    /// The built-in prefixes and `prefixes`. Blank ones are left out: they
    /// would take every frame.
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

    /// The prefixes added to the built-in ones.
    pub fn added(&self) -> &[Arc<str>] {
        &self.added
    }

    /// Whether a frame in the function named `name` is part of allocating.
    pub fn skips(&self, name: &str) -> bool {
        let name = qualified_name(name);
        ALLOCATOR_FRAMES.iter().any(|p| name.starts_with(p)) || self.added.iter().any(|p| name.starts_with(&**p))
    }

    /// Whether a function of a frame's source is part of allocating (see
    /// [`crate::stacks::FrameName`]): by its name (see [`SiteRule::skips`]),
    /// or, inlined, by its file, where the C++ or Rust standard library's
    /// code lies (see [`is_library_source`]). The debug information names
    /// an inlined function as it can: unqualified for some of the library's
    /// function templates (`__invoke_impl`), or still mangled where the
    /// demangler fails (`std::make_shared`'s `_ZSt11make_sharedI4NodeJE…`).
    /// Its file then tells what its name does not.
    pub fn skips_line(&self, l: &SourceRef<'_>) -> bool {
        self.skips(l.function) || (l.inlined && l.file.is_some_and(|f| is_library_source(f)))
    }

    /// The site among `lines`, the functions of a stack innermost first:
    /// the place of the first not skipped (see [`SiteRule::skips_line`]), or
    /// of the outermost when every one is; `None` without lines.
    pub fn site_line<'a>(&self, lines: impl IntoIterator<Item = SourceRef<'a>>) -> Option<usize> {
        let mut last = None;
        for (i, l) in lines.into_iter().enumerate() {
            if !self.skips_line(&l) {
                return Some(i);
            }
            last = Some(i);
        }
        last
    }

    /// The site among `names`, the functions of a stack innermost first,
    /// told by their names alone (see [`SiteRule::site_line`]): the place
    /// of the first not skipped, or of the outermost when every one is;
    /// `None` without names.
    pub fn site_frame<S: AsRef<str>>(&self, names: impl IntoIterator<Item = S>) -> Option<usize> {
        let mut last = None;
        for (i, name) in names.into_iter().enumerate() {
            if !self.skips(name.as_ref()) {
                return Some(i);
            }
            last = Some(i);
        }
        last
    }
}

impl Default for SiteRule {
    /// The process's rule: the one given to [`SiteRule::set_for_process`],
    /// or the built-in prefixes alone.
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

    /// An inlined function of the C++ or Rust standard library is part of
    /// allocating by its file, whatever its name says; the program's own
    /// inlined helper is not, nor the library's function that is not
    /// inlined, which its name tells.
    #[test]
    fn inlined_library_code_is_told_by_its_file() {
        let rule = SiteRule::builtin();
        let line = |function: &'static Arc<str>, file: &'static Arc<str>, inlined| SourceRef {
            frame: 0,
            function,
            file: Some(file),
            line: 7,
            inlined,
        };
        let leak = |s: &str| -> &'static Arc<str> { Box::leak(Box::new(Arc::from(s))) };
        let shared = leak("/usr/include/c++/15/bits/shared_ptr.h");
        let mangled =
            leak("_ZSt11make_sharedI4NodeJEESt10shared_ptrINSt9enable_ifIXntsrSt8is_arrayIT_E5valueES4_E4typeEEDpOT0_");
        let raw_vec = leak("/rustc/0123456789abcdef/library/alloc/src/raw_vec/mod.rs");
        let own = leak("/home/someone/src/node.h");
        assert!(rule.skips_line(&line(mangled, shared, true)));
        assert!(rule.skips_line(&line(leak("grow_one"), raw_vec, true)));
        assert!(!rule.skips_line(&line(leak("make_node"), own, true)));
        assert!(!rule.skips_line(&line(mangled, shared, false)), "not inlined: its name alone");
        let lines = [line(mangled, shared, true), line(leak("make_node"), own, true), line(leak("build"), own, false)];
        assert_eq!(rule.site_line(lines), Some(1));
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
