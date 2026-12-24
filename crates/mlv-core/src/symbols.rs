//! Functions and variables by name: `g` takes the name of a symbol as well as
//! an address or a mapping's name. The names are in the symbol tables of the
//! ELF files the program maps, which `mlv-trace` reads with blazesym; the
//! interface asks through [`SymbolFinder`]. A leak scan asks the other way
//! round, for the variables that addresses lie in ([`VariableFinder`]).

use std::sync::Arc;

use crate::names::FileNames;
use crate::vma::Vma;

/// A file the program maps: `[start, end)` holds `path` from `offset`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MappedFile {
    pub path: String,
    pub start: u64,
    pub end: u64,
    pub offset: u64,
    /// The file's inode when it was mapped, to tell whether the file at
    /// `path` is still the one mapped.
    pub inode: u64,
}

impl MappedFile {
    /// The file that `vma` maps, if it can have a path: a memory file (the preload
    /// agent's library) has none to open.
    pub fn of(vma: &Vma) -> Option<MappedFile> {
        let path = vma.name.as_deref().filter(|n| n.starts_with('/') && !n.starts_with("/memfd:"))?;
        let path = path.trim_end_matches(" (deleted)").to_string();
        let Vma { start, end, offset, inode, .. } = *vma;
        vma.is_file_backed().then_some(MappedFile { path, start, end, offset, inode })
    }
}

/// What a symbol names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolKind {
    Function,
    Variable,
    /// Neither, as far as the file says: a label the linker or assembly
    /// code set, such as `__bss_start`.
    Other,
}

impl SymbolKind {
    pub fn word(self) -> &'static str {
        match self {
            SymbolKind::Function => "function",
            SymbolKind::Variable => "variable",
            SymbolKind::Other => "symbol",
        }
    }
}

/// A function or variable, where the program has it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoundSymbol {
    /// Demangled, with its parameters for a function.
    pub name: String,
    pub addr: u64,
    pub size: u64,
    pub kind: SymbolKind,
    /// The file it was found in.
    pub path: String,
}

/// What a search by name found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SymbolSearch {
    /// The symbols named exactly so (or whose qualified name ends with it,
    /// `grow` for `Cache::grow`), or failing any, those whose names contain it.
    /// The best comes first (see [`SymbolFinder::find`]).
    pub found: Vec<FoundSymbol>,
    /// Whether `found` holds the symbols named exactly so.
    pub exact: bool,
    /// More matched than `found` holds.
    pub more: usize,
    /// Files not searched, with why: unreadable, or no longer the file
    /// the program mapped (rebuilt since, for example), whose symbols
    /// would be at the wrong addresses.
    pub skipped: Vec<(String, String)>,
}

/// Finds functions and variables by name in the files a program maps.
pub trait SymbolFinder: Send + Sync {
    /// The matches in `files`, the best first: those in the program's own file,
    /// then those in the libraries, in the order of `files`. Of one file, the name
    /// with the least around `name` comes first, then the lowest address.
    /// memlive's agent comes after every other file. Nobody looks for its
    /// functions, but some have names that a program's functions have too.
    fn find(&self, name: &str, files: &[MappedFile]) -> SymbolSearch;

    /// The names of all functions and variables in `file`, which the program has mapped,
    /// for what memlive says of the memory at an address. A name at a wrong place is
    /// worse than none: they come only from the very file, if nobody has changed it
    /// since the program mapped it. `seen_ns` is when memlive saw the program do that, or
    /// found the file mapped, on the events' clock (0 if that is not known). None for a
    /// file that is no program or library. The error says why memlive cannot tell.
    fn names(&self, _file: &MappedFile, _seen_ns: u64) -> Result<Option<Arc<FileNames>>, String> {
        Ok(None)
    }

    /// Whether somebody has written to the file of `names` since they were read: they are
    /// those of another build then.
    fn are_outdated(&self, _names: &Arc<FileNames>) -> bool {
        false
    }
}

/// A variable, where the program has it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Variable {
    /// Demangled.
    pub name: Arc<str>,
    pub start: u64,
    pub end: u64,
    /// The file it is in.
    pub path: Arc<str>,
}

/// What is known by name in the data of a program and its libraries.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DataNames {
    /// In any order. One can lie in another, and can have several names.
    pub variables: Vec<Variable>,
    /// Which file the data at `[start, end)` belongs to, by its path. Variables
    /// that start as zeros are in memory of no file: that counts here as well.
    pub files: Vec<(u64, u64, Arc<str>)>,
}

/// Names the variables that addresses lie in.
pub trait VariableFinder: Send + Sync {
    /// The variables that the addresses `at`, in address order, lie in, and where
    /// the program has the data of the files that hold them.
    fn variables(&self, at: &[u64], files: &[MappedFile]) -> DataNames;
}

/// A short form of a C++ or Rust function name for tables: no parameter
/// list, nor what follows it (`const`, `[clone .cold]`). The list is the
/// parentheses that close the name, not the first ones: a name holds others
/// before it, in its template arguments (`_State_impl<…{lambda()#1}…>::_M_run()`)
/// and in an operator's own name (`operator()`), which stay.
///
/// Of a site in Python, its function and file without the file's directory (see
/// [`crate::python`]).
pub fn short_name(name: &str) -> &str {
    if let Some(site) = crate::python::without_directory(name) {
        return site;
    }
    let mut s = name.trim_end();
    loop {
        let before = s.len();
        // GCC's suffix for a copy of a function it changed (`.cold`,
        // `.constprop.0`, `.isra.0`), then a trailing qualifier.
        if let Some(i) = s.rfind(" [clone ").filter(|_| s.ends_with(']')) {
            s = &s[..i];
        }
        for q in [" const", " volatile", " &&", " &", " noexcept"] {
            s = s.strip_suffix(q).unwrap_or(s);
        }
        if s.len() == before {
            break;
        }
    }
    let Some(body) = s.strip_suffix(')') else { return s };
    let mut depth = 1;
    for (i, c) in body.char_indices().rev() {
        match c {
            ')' => depth += 1,
            '(' => {
                depth -= 1;
                if depth == 0 {
                    let head = &body[..i];
                    // `operator()` is a name, not a call.
                    let operator = head
                        .strip_suffix("operator")
                        .is_some_and(|before| !before.ends_with(|c: char| c.is_alphanumeric() || c == '_'));
                    return if head.is_empty() || operator { s } else { head };
                }
            }
            _ => {}
        }
    }
    s
}

/// The name of a demangled function or variable without its parameters,
/// return type and template arguments: `Cache::grow` for `Cache::grow()`,
/// `std::vector::push_back` for `std::vector<int>::push_back(int const&)`.
pub fn bare_name(demangled: &str) -> String {
    let mut s = demangled.trim();
    // A trailing qualifier, then the parameter list.
    for q in [" const", " volatile", " &&", " &"] {
        s = s.strip_suffix(q).unwrap_or(s);
    }
    if s.ends_with(')') {
        let mut depth = 0i32;
        for (i, c) in s.char_indices().rev() {
            match c {
                ')' => depth += 1,
                '(' => {
                    depth -= 1;
                    if depth == 0 {
                        // `operator()` is a name, not a call.
                        if !s[..i].ends_with("operator") {
                            s = &s[..i];
                        }
                        break;
                    }
                }
                _ => {}
            }
        }
    }
    // Template arguments, and a return type before the name (a space
    // outside brackets), but not the spaces and angles of an operator's
    // name (`operator new`, `operator<<`), nor the spaces of a lambda's
    // (`{lambda at main.cpp:12}`).
    let mut out = String::new();
    let (mut angle, mut paren) = (0i32, 0i32);
    for c in s.chars() {
        let operator = ["operator", "operator<", "operator>", "operator-"].iter().any(|o| out.ends_with(o));
        match c {
            '<' | '>' if operator && angle == 0 => out.push(c),
            '<' => angle += 1,
            '>' => angle -= 1,
            _ if angle > 0 => {}
            '(' | ')' | '{' | '}' => {
                paren += if "({".contains(c) { 1 } else { -1 };
                out.push(c);
            }
            ' ' if paren == 0 && out.ends_with("operator") => out.push(c),
            ' ' if paren == 0 => out.clear(),
            _ => out.push(c),
        }
    }
    out
}

/// What the name of a demangled function is made of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Parts<'a> {
    /// The name from where its qualified name starts, whole to its end.
    pub from_name: &'a str,
    /// The qualified name alone: `std::operator+<char>`.
    pub name: &'a str,
    /// A parameter list follows it, as every C++ function's name has it that
    /// was demangled whole. Rust's and C's have none.
    pub parameters: bool,
}

/// The parts of `demangled` (see [`qualified_name`]).
pub(crate) fn parts(demangled: &str) -> Parts<'_> {
    let (mut start, mut at) = (0, 0);
    while let Some(c) = demangled[at..].chars().next() {
        if let Some(end) = after_operator(demangled, at) {
            at = end;
            continue;
        }
        match c {
            '<' | '{' | '[' => at = after_bracket(demangled, at),
            // The parameter list, or the place of what the function defines:
            // `main()::Node`, `(anonymous namespace)::grow`. A type written as
            // `decltype (a+b)` has parentheses too, and a function that returns
            // a pointer to another begins in one: `void (*handler<int>(int))()`.
            '(' => {
                let end = after_bracket(demangled, at);
                if demangled[at..].starts_with("(*") && start == at {
                    (start, at) = (at + 2, at + 2);
                } else if demangled[end..].starts_with("::") || demangled[..at].trim_end().ends_with("decltype") {
                    at = end;
                } else {
                    return Parts { from_name: &demangled[start..], name: &demangled[start..at], parameters: true };
                }
            }
            ' ' => {
                at += 1;
                start = at;
            }
            _ => at += c.len_utf8(),
        }
    }
    Parts { from_name: &demangled[start..], name: &demangled[start..], parameters: false }
}

/// Where the bracket that opens at `at` in `text` closes: right after it, or at
/// the end of a text that does not close it. A `>` closes the innermost bracket
/// only if that is a `<`: others compare (`(N)>(3)`) or point (`fn() -> u8`).
pub(crate) fn after_bracket(text: &str, at: usize) -> usize {
    let mut open = Vec::new();
    let mut before = ' ';
    for (i, c) in text[at..].char_indices() {
        match c {
            '<' | '(' | '{' | '[' => open.push(c),
            '>' if before != '-' && open.last() == Some(&'<') => {
                open.pop();
            }
            ')' | '}' | ']' => {
                let opens = |&o: &char| matches!((o, c), ('(', ')') | ('{', '}') | ('[', ']'));
                if let Some(i) = open.iter().rposition(opens) {
                    open.truncate(i);
                }
            }
            _ => {}
        }
        if open.is_empty() {
            return at + i + c.len_utf8();
        }
        before = c;
    }
    text.len()
}

/// Where `what` is first in `text` outside all brackets.
pub(crate) fn find_outside(text: &str, what: &str) -> Option<usize> {
    let mut at = 0;
    while let Some(c) = text[at..].chars().next() {
        if text[at..].starts_with(what) {
            return Some(at);
        }
        at = if "<({[".contains(c) { after_bracket(text, at) } else { at + c.len_utf8() };
    }
    None
}

/// The symbols of C++'s operators, those that begin with another after it.
const OPERATORS: [&str; 40] = [
    "()", "[]", "->*", "->", "<=>", "<<=", ">>=", "<<", ">>", "<=", ">=", "==", "!=", "&&", "||", "++", "--", "+=",
    "-=", "*=", "/=", "%=", "^=", "&=", "|=", "+", "-", "*", "/", "%", "^", "&", "|", "~", "!", "=", "<", ">", ",",
    "\"\"",
];

/// Where the name of the operator that starts at `at` in `demangled` ends, if
/// one does: `operator new[]`, `operator<<`, `operator unsigned long`. Its
/// spaces and angles neither end a return type nor open template arguments.
fn after_operator(demangled: &str, at: usize) -> Option<usize> {
    let is_of_word = |c: char| c.is_alphanumeric() || c == '_' || c == '$';
    let rest = demangled[at..].strip_prefix("operator")?;
    if demangled[..at].ends_with(is_of_word) || rest.starts_with(is_of_word) {
        return None;
    }
    let end = |rest: &str| demangled.len() - rest.len();
    if let Some(rest) = OPERATORS.iter().find_map(|o| rest.strip_prefix(o)) {
        // A space keeps template arguments, or a literal's suffix, from the symbol.
        let after = rest.strip_prefix(' ').filter(|r| r.starts_with(|c: char| c == '<' || is_of_word(c)));
        return Some(end(after.unwrap_or(rest)));
    }
    let word = rest.strip_prefix(' ')?;
    for name in ["new", "delete", "co_await"] {
        if let Some(rest) = word.strip_prefix(name).filter(|r| !r.starts_with(is_of_word)) {
            return Some(end(rest.strip_prefix("[]").unwrap_or(rest)));
        }
    }
    // A conversion, to the type that comes before its empty parameters.
    Some(word.find("()").map_or(demangled.len(), |i| end(word) + i))
}

/// A demangled function's name from where its qualified name starts. A
/// function template's name begins with its return type, which is left
/// out: `void std::vector<int>::_M_realloc_append<int>(int&&)` starts at
/// `std::vector`. So is the `<` that opens the name of a Rust method:
/// `<alloc::vec::Vec<u8> as Clone>::clone` starts at `alloc::vec`. Other names
/// come back whole.
pub fn qualified_name(demangled: &str) -> &str {
    let name = parts(demangled).from_name;
    name.strip_prefix('<').unwrap_or(name)
}

/// Whether `demangled` is named `name` exactly: its bare name is `name`,
/// or ends with `::name`.
pub fn named(demangled: &str, name: &str) -> bool {
    let bare = bare_name(demangled);
    let name = name.trim();
    bare == name || bare.strip_suffix(name).is_some_and(|rest| rest.ends_with("::"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_names_lose_the_parameters_that_close_them() {
        let cases = [
            ("make_node(int)", "make_node"),
            ("malloc", "malloc"),
            ("Cache::grow() const", "Cache::grow"),
            ("make_string[abi:cxx11](unsigned long)", "make_string[abi:cxx11]"),
            ("make_vector(unsigned long) [clone .cold]", "make_vector"),
            ("operator new(unsigned long)", "operator new"),
            ("operator()", "operator()"),
            ("main::{lambda()#1}::operator()() const", "main::{lambda()#1}::operator()"),
            ("my_operator()", "my_operator"),
            ("__invoke_impl<void, main()::<lambda()> >", "__invoke_impl<void, main()::<lambda()> >"),
            (
                "std::thread::_State_impl<std::thread::_Invoker<std::tuple<main::{lambda()#1}> > >::_M_run()",
                "std::thread::_State_impl<std::thread::_Invoker<std::tuple<main::{lambda()#1}> > >::_M_run",
            ),
            ("(anonymous namespace)::grow(void (*)(int))", "(anonymous namespace)::grow"),
            ("(anonymous namespace)::pool", "(anonymous namespace)::pool"),
            ("(unbalanced", "(unbalanced"),
            ("unbalanced)", "unbalanced)"),
        ];
        for (name, short) in cases {
            assert_eq!(short_name(name), short, "{name}");
        }
    }

    #[test]
    fn names_lose_their_parameters_templates_and_return_types() {
        assert_eq!(bare_name("make_node(int)"), "make_node");
        assert_eq!(bare_name("Cache::grow() const"), "Cache::grow");
        assert_eq!(
            bare_name("std::vector<int, std::allocator<int> >::push_back(int const&)"),
            "std::vector::push_back"
        );
        assert_eq!(bare_name("void consume<Block>(Block&&)"), "consume");
        assert_eq!(bare_name("(anonymous namespace)::helper(char*)"), "(anonymous namespace)::helper");
        assert_eq!(bare_name("main_arena"), "main_arena");
        assert_eq!(bare_name("operator new(unsigned long)"), "operator new");
        assert_eq!(bare_name("operator<<(std::ostream&, int)"), "operator<<");
        assert_eq!(bare_name("Matrix::operator->() const"), "Matrix::operator->");
        let lambda = "app::work::{lambda at main.cpp:12}::operator()";
        assert_eq!(bare_name(lambda), lambda);
        assert_eq!(bare_name("main::{lambda(int)#1}::operator()(int) const"), "main::{lambda(int)#1}::operator()");
    }

    #[test]
    fn a_qualified_name_starts_after_a_return_type_or_an_opening_angle() {
        let cases = [
            ("void std::vector<int>::_M_realloc_append<int>(int&&)", "std::vector<int>::_M_realloc_append<int>(int&&)"),
            ("Node* Arena::create<Node, int>(int&&)", "Arena::create<Node, int>(int&&)"),
            ("unsigned long count<int>(int const*)", "count<int>(int const*)"),
            // A return type of the standard library is not the function's.
            ("std::vector<int, std::allocator<int> > make<int>(int)", "make<int>(int)"),
            ("<alloc::vec::Vec<u8> as core::clone::Clone>::clone", "alloc::vec::Vec<u8> as core::clone::Clone>::clone"),
            ("<alloc::raw_vec::RawVec<u8>>::grow_one", "alloc::raw_vec::RawVec<u8>>::grow_one"),
            ("void (anonymous namespace)::make<int>(int)", "(anonymous namespace)::make<int>(int)"),
            ("std::ostream& operator<< <char>(std::ostream&, char)", "operator<< <char>(std::ostream&, char)"),
        ];
        for (name, qualified) in cases {
            assert_eq!(qualified_name(name), qualified, "{name}");
        }
        // Names without a return type come back whole.
        for name in [
            "xmalloc",
            "Cache::grow() const",
            "operator new(unsigned long)",
            "operator delete[](void*, unsigned long)",
            "Matrix::operator->() const",
            "Foo::operator bool() const",
            "(anonymous namespace)::helper(char*)",
            "main::{lambda(int)#1}::operator()(int) const",
            "app::work::{lambda at main.cpp:12}::operator()",
            "std::vector<int, std::allocator<int> >::push_back(int const&)",
            "0x7f12deadbeef",
        ] {
            assert_eq!(qualified_name(name), name);
        }
    }

    /// Where a name ends and its parameters begin, whatever brackets, spaces and
    /// operators are in it. Names of the odder kinds that compilers and
    /// demanglers write.
    #[test]
    fn a_name_is_told_from_its_return_type_and_parameters() {
        for (name, qualified) in [
            ("std::ostream& std::operator<< <char>(std::ostream&, char)", "std::operator<< <char>"),
            ("Matrix::operator()(int, int) const", "Matrix::operator()"),
            ("operator new[](unsigned long, std::align_val_t)", "operator new[]"),
            ("Foo::operator unsigned long() const", "Foo::operator unsigned long"),
            ("std::literals::operator\"\" s(char const*, unsigned long)", "std::literals::operator\"\" s"),
            ("std::function<void ()>::operator()() const", "std::function<void ()>::operator()"),
            (
                "work()::{lambda()#1}& std::__get<0ul, work()::{lambda()#1}>(int)",
                "std::__get<0ul, work()::{lambda()#1}>",
            ),
            ("main()::Local* std::copy<main()::Local const*>(int)", "std::copy<main()::Local const*>"),
            ("(anonymous namespace)::pool::allocate(unsigned long)", "(anonymous namespace)::pool::allocate"),
            ("decltype ((declval<int>)()) add<int>(int, int)", "add<int>"),
            ("make<((N)>(3))>(int)", "make<((N)>(3))>"),
            ("void (*handler<int>(int))(char)", "handler<int>"),
            ("größe::naïve(int)", "größe::naïve"),
        ] {
            let Parts { name: of, parameters, .. } = parts(name);
            assert_eq!((of, parameters), (qualified, true), "{name}");
        }
        for name in [
            "malloc",
            "operator new",
            "std::make_shared<Node>",
            "<app::Node as core::ops::function::FnOnce<fn(u8) -> u64>>::call_once",
            "main()::Node",
            // Not whole, as a name made by hand can be.
            "make<int",
            "operator<",
        ] {
            assert_eq!(parts(name), Parts { from_name: name, name, parameters: false });
        }
    }

    #[test]
    fn a_name_matches_itself_or_the_end_of_a_qualified_name() {
        assert!(named("Cache::grow()", "Cache::grow"));
        assert!(named("Cache::grow()", "grow"));
        assert!(!named("Cache::regrow()", "grow"), "a whole component, not part of one");
        assert!(named("make_node(int)", "make_node"));
        assert!(!named("make_node_list(int)", "make_node"));
    }
}
