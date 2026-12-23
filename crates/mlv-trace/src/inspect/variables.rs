//! The way back from what `g` does: from addresses in a program's data to the
//! variables they lie in, for what keeps its memory alive.
//!
//! Only a symbol table says which variable lies where. A stripped file has none
//! but that of the symbols it exports, which leaves most of its data without a
//! name: then the file is told, and nothing guessed. The same goes for a file that
//! is not the one mapped any more, and for one that cannot be read.

use std::collections::BTreeMap;
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::Arc;

use blazesym::SymType;
use blazesym::inspect::{Inspector, SymInfo};
use mlv_core::symbols::{DataNames, MappedFile, Variable, VariableFinder};
use mlv_proc::elffile::ElfHeaders;
use mlv_proc::mapped;

use super::{ElfSymbols, tables};
use crate::corestack::places_of_core;
use crate::demangle::{demangle, without_version};
use crate::symbols::places;

/// A mapping of a file: where it starts and ends, and at which offset of the file.
type Part = (u64, u64, u64);

impl VariableFinder for ElfSymbols {
    /// Reads the symbol tables of the files alone that have one of the addresses in
    /// their data.
    fn variables(&self, at: &[u64], files: &[MappedFile]) -> DataNames {
        let mut names = DataNames::default();
        let asked_about = |start: u64, end: u64| at.get(at.partition_point(|&a| a < start)).is_some_and(|&a| a < end);
        let mut by_file: BTreeMap<(&str, u64), Vec<&MappedFile>> = BTreeMap::new();
        for f in files {
            by_file.entry((&f.path, f.inode)).or_default().push(f);
        }
        let inspector = Inspector::new();
        let now = self.pid.and_then(|pid| mapped::read(pid).ok()).unwrap_or_default();
        let debug_files = match &self.core {
            Some(core) => places_of_core(core),
            None => places(self.pid),
        };
        for ((path, _), maps) in by_file {
            let Ok(file) = self.open(maps[0], &now) else { continue };
            // Of a file that is not ELF, the program has no variables.
            let Some(headers) = ElfHeaders::read(&file) else { continue };
            let parts: Vec<Part> = maps.iter().map(|f| (f.start, f.end, f.offset)).collect();
            let mut loaded = headers.loaded(&parts);
            loaded.retain(|l| l.data.iter().any(|&(start, end)| asked_about(start, end)));
            if loaded.is_empty() {
                continue;
            }
            let path: Arc<str> = path.into();
            let data = loaded.iter().flat_map(|l| &l.data);
            names.files.extend(data.map(|&(start, end)| (start, end, path.clone())));
            let mut each = |sym: &SymInfo<'_>| {
                let size = sym.size.unwrap_or(0) as u64;
                for l in loaded.iter().filter(|_| sym.sym_type == SymType::Variable && size > 0) {
                    let start = l.bias.wrapping_add(sym.addr);
                    let end = start.saturating_add(size);
                    // What a damaged table says can be anywhere, and of any size.
                    let is_data = l.data.iter().any(|d| d.0 <= start && end <= d.1);
                    if is_data && asked_about(start, end) {
                        let name = without_tags(demangle(without_version(&sym.name))).into();
                        names.variables.push(Variable { name, start, end, path: path.clone() });
                    }
                }
                ControlFlow::Continue(())
            };
            for table in tables(file, headers, Path::new(&*path), &debug_files).into_iter().flatten() {
                // What it had told by the time it failed is as good as the rest.
                let _ = table.for_each_symbol(&inspector, &mut each);
            }
        }
        names
    }
}

/// `name` without the tags that no source has: the compiler tells with them what
/// uses the new form of C++ strings, as in `sessions[abi:cxx11]`.
fn without_tags(mut name: String) -> String {
    while let Some(at) = name.find("[abi:")
        && let Some(end) = name[at..].find(']')
    {
        name.replace_range(at..=at + end, "");
    }
    name
}

#[cfg(test)]
mod tests {
    use mlv_proc::target::{MapsRead, read_maps};

    use super::*;

    #[unsafe(no_mangle)]
    pub static mut MLV_VARIABLES_DATA: [u64; 4] = [1, 2, 3, 4];

    #[unsafe(no_mangle)]
    pub static mut MLV_VARIABLES_ZEROS: [u64; 64] = [0; 64];

    mod shop {
        pub static mut SESSIONS: [u64; 2] = [0; 2];
    }

    /// The files that the test program has mapped.
    fn own_files() -> Vec<MappedFile> {
        let MapsRead::Live(maps) = read_maps(std::process::id()).unwrap() else { panic!("the test runs") };
        maps.iter().filter_map(MappedFile::of).collect()
    }

    /// The names that `names` has for `at`, each with where the variable lies.
    fn at(names: &DataNames, at: u64) -> Vec<(&str, u64, u64)> {
        let there = names.variables.iter().filter(|v| (v.start..v.end).contains(&at));
        let mut there: Vec<_> = there.map(|v| (&*v.name, v.start, v.end)).collect();
        there.sort_unstable();
        there.dedup();
        there
    }

    /// An address in a variable is named after it, whichever part of it that is, a
    /// Rust one by its path; one past its end is not. The memory that starts as
    /// zeros counts as data of the file, the stack does not.
    #[test]
    fn an_address_has_the_name_of_the_variable_it_lies_in() {
        let data = &raw mut MLV_VARIABLES_DATA as u64;
        let zeros = &raw mut MLV_VARIABLES_ZEROS as u64;
        let sessions = &raw mut shop::SESSIONS as u64;
        // SAFETY: nothing else uses these, which keeps them in the program.
        [data, zeros, sessions]
            .iter()
            .for_each(|&at| unsafe { std::hint::black_box(at as *mut u64).write_volatile(1) });
        let on_the_stack = 0u64;
        let on_the_stack = &raw const on_the_stack as u64;
        let mut asked = [data, data + 24, data + 32, zeros + 504, zeros + 512, sessions + 8, on_the_stack];
        asked.sort_unstable();
        let names = ElfSymbols::new(None).variables(&asked, &own_files());
        for (first, last) in [(data, data + 24), (zeros, zeros + 504)] {
            let name = if first == data { "MLV_VARIABLES_DATA" } else { "MLV_VARIABLES_ZEROS" };
            assert_eq!(at(&names, last), [(name, first, last + 8)]);
            assert!(at(&names, last + 8).iter().all(|v| v.0 != name));
        }
        let [(name, start, _)] = at(&names, sessions + 8)[..] else { panic!("{names:?}") };
        assert!(name.ends_with("inspect::variables::tests::shop::SESSIONS") && start == sessions, "{name}");
        let of_a_file = |at| names.files.iter().find(|f| (f.0..f.1).contains(&at)).map(|f| f.2.to_string());
        let own = std::env::current_exe().unwrap().to_str().unwrap().to_string();
        assert_eq!([data, zeros, on_the_stack].map(of_a_file), [Some(own.clone()), Some(own), None]);
    }

    #[test]
    fn a_name_has_no_tags_of_the_compiler() {
        let cases = [
            ("sessions[abi:cxx11]", "sessions"),
            ("shop::names[abi:cxx11][abi:v2]::cache", "shop::names::cache"),
            ("table[3]", "table[3]"),
            ("odd[abi:", "odd[abi:"),
        ];
        for (name, bare) in cases {
            assert_eq!(without_tags(name.to_string()), bare);
        }
    }

    /// Another file at the same path names nothing.
    #[test]
    fn a_file_replaced_since_names_nothing() {
        let mut files = own_files();
        files.iter_mut().for_each(|f| f.inode += 1);
        let names = ElfSymbols::new(None).variables(&[&raw mut MLV_VARIABLES_DATA as u64], &files);
        assert_eq!(names, DataNames::default());
    }
}
