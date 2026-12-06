//! Functions and variables by name: `g` takes the name of a symbol as well as
//! an address or a mapping's name. The names are in the symbol tables of the
//! ELF files the program maps, which `mlv-trace` reads with blazesym; the
//! interface asks through [`SymbolFinder`].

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
    /// In address order: the symbols named exactly so (or whose qualified
    /// name ends with it, `grow` for `Cache::grow`), or failing any, those
    /// whose names contain it.
    pub found: Vec<FoundSymbol>,
    /// Whether `found` holds exact matches.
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
    fn find(&self, name: &str, files: &[MappedFile]) -> SymbolSearch;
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
                        s = &s[..i];
                        break;
                    }
                }
                _ => {}
            }
        }
    }
    // Template arguments, and a return type before the name (a space
    // outside brackets), but not the spaces and angles of an operator's
    // name (`operator new`, `operator<<`).
    let mut out = String::new();
    let (mut angle, mut paren) = (0i32, 0i32);
    for c in s.chars() {
        let operator = ["operator", "operator<", "operator>", "operator-"].iter().any(|o| out.ends_with(o));
        match c {
            '<' | '>' if operator && angle == 0 => out.push(c),
            '<' => angle += 1,
            '>' => angle -= 1,
            _ if angle > 0 => {}
            '(' | ')' => {
                paren += if c == '(' { 1 } else { -1 };
                out.push(c);
            }
            ' ' if paren == 0 && out.ends_with("operator") => out.push(c),
            ' ' if paren == 0 => out.clear(),
            _ => out.push(c),
        }
    }
    out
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
