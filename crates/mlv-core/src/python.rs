//! The functions of Python programs in call stacks.
//!
//! The interpreter allocates for the functions of the program, and its own C
//! functions say nothing of them. So memlive's agent puts the functions of Python
//! into the stack in their place. A word that is no address stands for each frame of
//! one ([`is_frame`]), and its source has the function, the file and the line.
//!
//! What the interpreter allocates while no function of Python runs is one site, whichever
//! of its C functions asked for it: [`ITSELF_NAME`]. The agent puts a word of its own first
//! in such a stack ([`ITSELF`]), before the C functions.
//!
//! # Whose a function is
//!
//! Its file tells ([`is_library`]). Python's own modules, and packages that were
//! installed, are libraries: their caller is the interesting place.
//!
//! # A site
//!
//! Many functions of Python have the same name (`__init__`, `main`, `run`, and the
//! code of each module is called `<module>`), and many files do too. So a site is a
//! function of a file. It reads `fetch crawler.py`, and the directory of the file
//! follows, `fetch crawler.py (/srv/app)`, which tells it from the `fetch` of another
//! `crawler.py`. The interface leaves the directory out ([`without_directory`]),
//! unless two sites then read the same.

pub use mlv_ebpf_common::python::{ITSELF, is_frame};

/// How the interpreter reads as a site.
pub const ITSELF_NAME: &str = "Python itself";

/// Among what a session says of its data ([`crate::Body::Collection`]): Python asks malloc
/// for every object. Without it, the objects of up to 512 bytes are missing, which Python
/// keeps in memory that it manages itself.
pub const ALL_OBJECTS: &str = "all Python objects";

/// Whether the function `function` of the file `file` is a library's:
///
/// - The interpreter has some of its modules in itself: `<frozen importlib._bootstrap>`.
/// - Python's library is in `lib/python3.14`, or in `python314.zip`.
/// - `site-packages` and, on Debian, `dist-packages` have what was installed.
/// - The library makes functions of its own from text (`<string>`): those of a
///   dataclass, and the one that makes a named tuple. So does `attrs`.
pub fn is_library(function: &str, file: &str) -> bool {
    if file == "<string>" {
        return function == "<lambda>" || function.starts_with("__create_fn__.<locals>.");
    }
    let of_library = |dir: &str, next: Option<&&str>| match dir {
        "site-packages" | "dist-packages" => true,
        "lib" | "lib64" => next.is_some_and(|next| is_versioned(next, "")),
        dir => is_versioned(dir, ".zip"),
    };
    let parts: Vec<&str> = file.split('/').collect();
    ["<frozen ", "<attrs generated "].iter().any(|made| file.starts_with(made))
        || (0..parts.len().saturating_sub(1)).any(|i| of_library(parts[i], parts.get(i + 1)))
}

/// Whether `dir` is `python` with a version, and then `end`: `python3.14`,
/// `python3.14t`, `python314.zip`.
fn is_versioned(dir: &str, end: &str) -> bool {
    let version = dir.strip_prefix("python").and_then(|rest| rest.strip_suffix(end));
    version.is_some_and(|v| v.starts_with('3') && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '.'))
}

/// Whether the file at `path` is an interpreter that runs threads at the same time: the
/// program `python3.14t`, or the library `libpython3.14t.so.1.0`. It manages the memory of
/// all its objects itself, also of the large ones, and does not start with an environment
/// that says otherwise.
pub fn is_free_threaded(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    let version = name.strip_prefix("lib").unwrap_or(name).strip_prefix("python3.");
    version.is_some_and(|v| v.trim_start_matches(|c: char| c.is_ascii_digit()).starts_with('t'))
}

/// Whether the file at `path`, which a Python program maps, was installed with a
/// library, as `/usr/lib/x86_64-linux-gnu/libsqlite3.so.0` and Python's own extension
/// modules were. An extension module of the program lies with the program's files.
pub fn is_installed(path: &str) -> bool {
    let parts = path.split('/').rev().skip(1);
    parts.into_iter().any(|dir| matches!(dir, "lib" | "lib64" | "site-packages" | "dist-packages"))
}

/// The function `function` of `file` as a site, at `line` if that is not 0 (see the
/// module's documentation).
pub(crate) fn site(function: &str, file: Option<&str>, line: u32) -> String {
    let Some(file) = file else { return function.to_string() };
    let name = file_name(file);
    let line = if line > 0 { format!(":{line}") } else { String::new() };
    let from_here = if file.starts_with('/') { "" } else { "./" };
    match file[..file.len() - name.len()].trim_end_matches('/') {
        "" => format!("{function} {name}{line}"),
        directory => format!("{function} {name}{line} ({from_here}{directory})"),
    }
}

/// The site `name` without the directory of its file, if it is one of Python with a
/// directory.
pub fn without_directory(name: &str) -> Option<&str> {
    let text = name.strip_suffix(')')?;
    text.rfind(" (/").max(text.rfind(" (./")).map(|at| &name[..at])
}

/// The function in the site `name`, if it is one of Python with its file.
pub fn function_of(name: &str) -> Option<&str> {
    let (function, file) = without_directory(name).unwrap_or(name).split_once(' ')?;
    let file = file.trim_end_matches(|c: char| c.is_ascii_digit()).trim_end_matches(':');
    let is_made = file.starts_with('<') && file.find('>') == Some(file.len() - 1);
    (is_made || file.ends_with(".py") && !file.contains('←')).then_some(function)
}

/// The name of the source file at `path`: the last part of the path. Every package of
/// Python has an `__init__.py`, so the directory comes before that: `json/__init__.py`.
pub fn file_name(path: &str) -> &str {
    let after = |at: Option<usize>| at.map_or(0, |i| i + 1);
    let last = after(path.rfind('/'));
    match &path[last..] {
        "__init__.py" | "__main__.py" if last > 1 => &path[after(path[..last - 1].rfind('/'))..],
        name => name,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_library_is_told_by_its_files() {
        let library = [
            ("JSONDecoder.decode", "/usr/lib/python3.14/json/decoder.py"),
            ("Thread.run", "/usr/local/lib/python3.13t/threading.py"),
            ("loads", "/opt/python/lib64/python3.15/json/__init__.py"),
            ("loads", "/opt/app/python314.zip/json/__init__.py"),
            ("get", "/home/ada/shop/.venv/lib/python3.14/site-packages/requests/api.py"),
            ("cached_property.__get__", "/usr/lib/python3/dist-packages/yaml/loader.py"),
            ("_find_and_load", "<frozen importlib._bootstrap>"),
            ("__create_fn__.<locals>.__init__", "<string>"),
            ("<lambda>", "<string>"),
            ("Point.__init__", "<attrs generated init shapes.Point>"),
        ];
        for (function, file) in library {
            assert!(is_library(function, file), "{function} {file}");
        }
        let program = [
            ("fetch", "/srv/shop/crawler.py"),
            ("<module>", "/srv/shop/crawler.py"),
            ("<lambda>", "/srv/shop/crawler.py"),
            ("fetch", "crawler.py"),
            // From `python3 -c`, a prompt and a notebook.
            ("fetch", "<string>"),
            ("<module>", "<stdin>"),
            ("<module>", "/tmp/ipykernel_4711/123.py"),
            // Directories of programs that look a little like the library's.
            ("load", "/srv/lib/shop/load.py"),
            ("load", "/srv/python3.14/load.py"),
            ("load", "/srv/shop/lib/python/load.py"),
            ("load", "/srv/shop/site-packages.py"),
        ];
        for (function, file) in program {
            assert!(!is_library(function, file), "{function} {file}");
        }
    }

    #[test]
    fn an_extension_module_of_the_program_lies_with_its_files() {
        for path in [
            "/usr/lib/x86_64-linux-gnu/libsqlite3.so.0.8.6",
            "/usr/lib/python3.14/lib-dynload/_json.cpython-314-x86_64-linux-gnu.so",
            "/srv/shop/.venv/lib/python3.14/site-packages/numpy/_core/_simd.so",
            "/usr/local/lib64/libz.so.1",
        ] {
            assert!(is_installed(path), "{path}");
        }
        for path in ["/srv/shop/_fast.cpython-314-x86_64-linux-gnu.so", "/srv/shop/lib.so", "/usr/bin/gdb"] {
            assert!(!is_installed(path), "{path}");
        }
    }

    #[test]
    fn a_free_threaded_interpreter_is_told_by_its_name() {
        for path in ["/usr/bin/python3.14t", "/opt/lib/libpython3.13t.so.1.0", "python3.15td"] {
            assert!(is_free_threaded(path), "{path}");
        }
        for path in ["/usr/bin/python3.14", "/usr/lib/libpython3.14.so.1.0", "/usr/bin/python3", "/srv/python3.14t/run"]
        {
            assert!(!is_free_threaded(path), "{path}");
        }
    }

    #[test]
    fn a_site_has_its_file_and_its_directory_can_go() {
        let text = |function: &str, file: &str, line| site(function, Some(file), line);
        assert_eq!(text("Row.__init__", "/srv/app/rows.py", 0), "Row.__init__ rows.py (/srv/app)");
        assert_eq!(text("load", "/srv/app/rows.py", 12), "load rows.py:12 (/srv/app)");
        assert_eq!(
            text("loads", "/usr/lib/python3.14/json/__init__.py", 0),
            "loads json/__init__.py (/usr/lib/python3.14)"
        );
        assert_eq!(text("main", "/main.py", 0), "main main.py");
        assert_eq!(text("<module>", "<string>", 1), "<module> <string>:1");
        assert_eq!(text("run", "tools/run.py", 0), "run run.py (./tools)");
        assert_eq!(site("run", None, 7), "run");
        assert_eq!(without_directory("load rows.py:12 (/srv/app (old))"), Some("load rows.py:12"));
        assert_eq!(without_directory("run run.py (./tools)"), Some("run run.py"));
        for whole in ["main main.py", "Node* Arena::make<Node>(int)", "operator/(Money, int)", "malloc"] {
            assert_eq!(without_directory(whole), None);
        }
        for of_python in
            ["Row.save my rows.py", "Row.save rows.py:12 (/srv/app)", "Row.save <string>", "Row.save <frozen os>:3"]
        {
            assert_eq!(function_of(of_python), Some("Row.save"));
        }
        for other in
            ["grow pool.cc:57", "malloc", "f(int, <lambda>)", "load <string> ← <module>", "load a.py ← main a.py"]
        {
            assert_eq!(function_of(other), None, "{other}");
        }
    }
}
