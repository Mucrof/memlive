//! Names of functions and files in fewer columns than they take.
//!
//! What a name begins with is what it belongs to: the namespaces and the class
//! of a C++ function, the directories of a file. The names on one screen share
//! much of it, and it takes the most columns. So that goes first
//! ("…BufferPool::Allocate"), and the end of the name only where the rest is
//! still too long. An ellipsis stands for each part that is left out.

use std::collections::HashMap;

use mlv_core::python::{function_of, without_directory};
use mlv_core::symbols::short_name;

use crate::ui::clip;

/// `name`, a function's, a file's or any other text, in `width` columns.
pub(crate) fn short(name: &str, width: usize) -> String {
    if name.chars().count() <= width {
        return name.to_string();
    }
    let (starts, end) = if name.starts_with('/') { files(name) } else { functions(name) };
    // The parameters are cut before anything of the name goes, and that takes
    // an ellipsis, as leaving out the start does.
    let cut = usize::from(end < name.len());
    let fits = |&start: &usize| usize::from(start > 0) + name[start..end].chars().count() + cut <= width;
    match starts.iter().copied().find(fits).or(starts.last().copied()) {
        None | Some(0) => clip(name, width),
        Some(start) => clip(&format!("…{}", &name[start..]), width),
    }
}

/// Where a file's `name` can begin, and where it ends: at its first directory,
/// at the next, and so on to the file alone, and that without the slash.
fn files(name: &str) -> (Vec<usize>, usize) {
    // One that ends with a slash has no more there.
    let slashes = name.match_indices('/').map(|(at, _)| at).filter(|&at| at + 1 < name.len());
    let mut starts: Vec<usize> = slashes.collect();
    starts.extend(starts.last().filter(|at| **at > 0).map(|at| at + 1));
    (starts, name.len())
}

/// Where a function's `name` can begin, and where its parameters do: at its
/// first namespace, at the next, and so on to the function alone. The `::` in
/// template arguments and in parameters are no such places, nor is the one that
/// Rust has before a function's type arguments (`drop_in_place::<Row>`). A function
/// of Python has its file in place of parameters.
fn functions(name: &str) -> (Vec<usize>, usize) {
    if let Some(function) = function_of(name) {
        let parts = function.match_indices('.').map(|(at, _)| at + 1);
        return (std::iter::once(0).chain(parts).collect(), function.len());
    }
    let end = short_name(name).len();
    let (mut starts, mut depth) = (vec![0], 0usize);
    let mut before = ' ';
    for (at, c) in name[..end].char_indices() {
        match c {
            // `operator<`, `operator->`, `operator()` and what follows them.
            _ if depth == 0 && name[..at].ends_with("operator") && !c.is_alphanumeric() => break,
            // A call path begins with the nearest caller, which must stay.
            '←' => return (vec![0], end),
            '<' | '(' | '[' | '{' => depth += 1,
            // The arrow of a function's type.
            '>' if before == '-' => {}
            '>' | ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ':' if before == ':' && depth == 0 && !name[at + 1..].starts_with('<') => starts.push(at + 1),
            _ => {}
        }
        before = c;
    }
    starts.retain(|&start| start < end);
    (starts, end)
}

/// Each of `names` in the columns that it has, as [`short`] has it, but so that
/// no two look the same that are not: those stand from where they differ on.
pub(crate) fn apart(names: &[(&str, usize)]) -> Vec<String> {
    let mut shown: Vec<String> = names.iter().map(|&(name, width)| short(name, width)).collect();
    let mut alike: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, text) in shown.iter().enumerate().filter(|&(i, text)| *text != names[i].0) {
        alike.entry(text).or_default().push(i);
    }
    let mut told: Vec<(usize, String)> = Vec::new();
    for mut group in alike.into_values().filter(|group| group.len() > 1) {
        // The name that shares the longest start with another comes before or
        // after it in their order.
        group.sort_by_key(|&i| names[i].0);
        for (at, &i) in group.iter().enumerate() {
            let (name, width) = names[i];
            let beside = [at.checked_sub(1), Some(at + 1)].into_iter().flatten().filter_map(|at| group.get(at));
            let others = beside.map(|&other| names[other].0).filter(|other| *other != name);
            if let Some(same) = others.map(|other| shared(name, other)).max() {
                told.push((i, from_difference(name, same, width)));
            }
        }
    }
    for (i, text) in told {
        shown[i] = text;
    }
    shown
}

/// How a table of the sites `names` shows each of them: one of Python without the
/// directory of its file, unless another site would look the same then.
pub(crate) fn of_sites<'a>(names: impl Iterator<Item = &'a str>) -> impl Fn(&'a str) -> &'a str {
    let mut alike: HashMap<&str, usize> = HashMap::new();
    for name in names.filter_map(without_directory) {
        *alike.entry(name).or_default() += 1;
    }
    move |name| without_directory(name).filter(|short| alike.get(short) == Some(&1)).unwrap_or(name)
}

/// How many characters `a` and `b` have in common at their start.
fn shared(a: &str, b: &str) -> usize {
    a.chars().zip(b.chars()).take_while(|(a, b)| a == b).count()
}

/// `name` in `width` columns, from the word on that holds its character `at`,
/// or from further left if there is room.
fn from_difference(name: &str, at: usize, width: usize) -> String {
    let chars: Vec<char> = name.chars().collect();
    let room = width.saturating_sub(1);
    let word = chars[..at].iter().rev().take_while(|c| c.is_alphanumeric() || **c == '_').count();
    let start = (at - word.min(room / 2)).min(chars.len().saturating_sub(room));
    let left_out = if start > 0 { "…" } else { "" };
    clip(&format!("{left_out}{}", chars[start..].iter().collect::<String>()), width)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_site_of_python_has_its_directory_only_where_two_look_the_same() {
        let sites = [
            "Cart.total models.py (/srv/shop/cart)",
            "get models.py (/srv/shop/cart)",
            "get models.py (/srv/shop/users)",
            "main <string>",
            "make_node(int)",
        ];
        let shown = of_sites(sites.into_iter());
        let shown: Vec<&str> = sites.into_iter().map(shown).collect();
        assert_eq!(shown, ["Cart.total models.py", sites[1], sites[2], "main <string>", "make_node(int)"]);
    }

    #[test]
    fn a_function_loses_its_namespaces_first() {
        let name = "acme::storage::BufferPool::AllocateBuffer(unsigned long)";
        assert_eq!(short(name, 56), name);
        assert_eq!(short(name, 55), "acme::storage::BufferPool::AllocateBuffer(unsigned lon…");
        assert_eq!(short(name, 42), "acme::storage::BufferPool::AllocateBuffer…");
        assert_eq!(short(name, 41), "…storage::BufferPool::AllocateBuffer(uns…");
        assert_eq!(short(name, 27), "…AllocateBuffer(unsigned l…");
        assert_eq!(short(name, 16), "…AllocateBuffer…");
        assert_eq!(short(name, 10), "…Allocate…");
        assert_eq!(short("xmalloc (inlined) util.c:12", 20), "xmalloc (inlined) u…");
        assert_eq!(short("a::Pool::grow pool.cc:57", 20), "…grow pool.cc:57");
        assert_eq!(short("main", 0), "…");
    }

    #[test]
    fn a_function_of_python_loses_its_file_first() {
        let name = "BufferPool.allocate.<locals>.retry buffers.py:12";
        assert_eq!(short(name, 48), name);
        assert_eq!(short(name, 42), "BufferPool.allocate.<locals>.retry buffer…");
        assert_eq!(short(name, 35), "BufferPool.allocate.<locals>.retry…");
        assert_eq!(short(name, 34), "…allocate.<locals>.retry buffers.…");
        assert_eq!(short(name, 12), "…retry buff…");
        assert_eq!(short(name, 5), "…ret…");
        assert_eq!(short("note crawler.py", 12), "note crawle…");
    }

    /// The `::` inside of brackets belong to what is between them.
    #[test]
    fn a_function_is_not_cut_inside_its_arguments() {
        let vector = "std::vector<acme::Row, std::allocator<acme::Row> >::push_back(acme::Row const&)";
        assert_eq!(short(vector, 30), "…push_back(acme::Row const&)");
        assert_eq!(short("(anonymous namespace)::load()", 20), "…load()");
        assert_eq!(short("acme::Row::operator()(int) const", 21), "…Row::operator()(int…");
        assert_eq!(short("acme::deep::operator<< <std::x>(int)", 26), "…operator<< <std::x>(int)");
        assert_eq!(short("<alloc::vec::Vec<T> as core::iter::Extend<T>>::extend", 20), "…extend");
        assert_eq!(short("core::ptr::drop_in_place::<alloc::string::String>", 24), "…drop_in_place::<alloc:…");
        assert_eq!(
            short("<fn(a::B) -> c::D as core::ops::FnOnce<X>>::call_once::{{closure}}", 26),
            "…call_once::{{closure}}"
        );
    }

    #[test]
    fn a_file_keeps_its_name() {
        let path = "/usr/lib/x86_64-linux-gnu/libstdc++.so.6.0.33";
        assert_eq!(short(path, 45), path);
        assert_eq!(short(path, 44), "…/lib/x86_64-linux-gnu/libstdc++.so.6.0.33");
        assert_eq!(short(path, 41), "…/x86_64-linux-gnu/libstdc++.so.6.0.33");
        assert_eq!(short(path, 21), "…/libstdc++.so.6.0.33");
        assert_eq!(short(path, 20), "…libstdc++.so.6.0.33");
        assert_eq!(short(path, 12), "…libstdc++.…");
        assert_eq!(short("/a-file-of-many-letters", 12), "/a-file-of-…");
        assert_eq!(short("[anon: a long name of a mapping]", 12), "[anon: a lo…");
    }

    #[test]
    fn two_names_that_differ_look_different() {
        let all = |names: &[&str], width: usize| apart(&names.iter().map(|&n| (n, width)).collect::<Vec<_>>());
        let (int, long) =
            ("std::__new_allocator<int>::allocate(unsigned long)", "std::__new_allocator<long>::allocate(int)");
        assert_eq!(all(&[int, "main"], 12), ["…allocate(u…", "main"]);
        assert_eq!(all(&[int, long], 10), ["…int>::al…", "…long>::a…"]);
        // At the line, with as much before it as there is room for.
        let (a, b) = ("a_function_of_many_letters file.c:12", "a_function_of_many_letters file.c:19");
        assert_eq!(all(&[a, b], 12), ["…s file.c:12", "…s file.c:19"]);
        // One is the start of the other.
        assert_eq!(
            all(&["a_function_of_many_letters", "a_function_of_many_letters2"], 12).concat().matches('2').count(),
            1
        );
        // The same name twice is the same, and so is a third that differs elsewhere.
        assert_eq!(all(&[int, int], 12), ["…allocate(u…"; 2]);
        let three = all(&[a, b, "a_function_of_many_letters main.c:12"], 12);
        assert_eq!(three.iter().collect::<std::collections::HashSet<_>>().len(), 3, "{three:?}");
    }
}
