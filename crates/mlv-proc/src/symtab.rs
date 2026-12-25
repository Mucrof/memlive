//! The symbols of an ELF file: where its functions and variables are, by name.
//!
//! memlive reads the tables itself where it wants all of them. blazesym, which
//! answers questions about single symbols, sorts them first, and one that it cannot
//! place costs it all others: Rust's compiler has such a library.

use std::borrow::Cow;
use std::ffi::CStr;
use std::io::{self, BufReader, Read};
use std::ops::ControlFlow;

use mlv_core::symbols::SymbolKind;

use crate::corefile::elf::{u16_at, u32_at, u64_at};
use crate::elffile::{Contents, ElfHeaders};
use crate::mapped::MappedFile;

/// The bytes of a symbol in a table.
const ENTRY: usize = 24;

/// The `st_shndx` of a symbol that the file wants from another.
const UNDEFINED: u16 = 0;

const STT_NOTYPE: u8 = 0;
const STT_OBJECT: u8 = 1;
const STT_FUNC: u8 = 2;
const STT_GNU_IFUNC: u8 = 10;

/// How a symbol is bound that only its own part of the program knows.
const STB_LOCAL: u8 = 0;

/// A symbol that a file defines.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Symbol<'a> {
    /// As the file has it: mangled, and some with their version.
    pub name: Cow<'a, str>,
    pub kind: SymbolKind,
    /// As the file counts addresses.
    pub address: u64,
    /// 0 if the file does not say it.
    pub size: u64,
    /// Whether other parts of the program than its own can use it by its name.
    pub global: bool,
}

/// Gives `each` the symbols of `file` with these `headers`: first those of the full
/// table, which stripping removes, then those of what the file exports, which can be
/// the same. Without the files and sections that have symbols too, and without the
/// variables that each thread has for itself: they have no address.
pub fn for_each(
    file: &MappedFile,
    headers: &ElfHeaders,
    each: &mut dyn FnMut(&Symbol<'_>) -> ControlFlow<()>,
) -> io::Result<()> {
    for (table, names) in [(".symtab", ".strtab"), (".dynsym", ".dynstr")] {
        let done = entries(file, headers, (table, names), |entry, text| match symbol(entry, text) {
            Some(symbol) => each(&symbol),
            None => ControlFlow::Continue(()),
        });
        if done?.is_break() {
            break;
        }
    }
    Ok(())
}

/// Whether `file` with these `headers` wants a symbol with one of these `names` from
/// another file.
pub fn wants_one_of(file: &MappedFile, headers: &ElfHeaders, names: &[&str]) -> bool {
    exchanges(file, headers, names, true)
}

/// Whether `file` with these `headers` has a symbol with one of these `names` for other
/// files to use.
pub fn gives_one_of(file: &MappedFile, headers: &ElfHeaders, names: &[&str]) -> bool {
    exchanges(file, headers, names, false)
}

fn exchanges(file: &MappedFile, headers: &ElfHeaders, names: &[&str], wanted: bool) -> bool {
    let done = entries(file, headers, (".dynsym", ".dynstr"), |entry, text| {
        let found =
            (u16_at(entry, 6) == UNDEFINED) == wanted && name(entry, text).is_some_and(|n| names.contains(&&*n));
        if found { ControlFlow::Break(()) } else { ControlFlow::Continue(()) }
    });
    done.is_ok_and(|done| done.is_break())
}

/// Gives `each` the entries of a table of symbols, named by its section and that of
/// its names, each with the text of the names, until it breaks off.
fn entries(
    file: &MappedFile,
    headers: &ElfHeaders,
    (table, names): (&str, &str),
    mut each: impl FnMut(&[u8; ENTRY], &[u8]) -> ControlFlow<()>,
) -> io::Result<ControlFlow<()>> {
    let (Some(table), Some(names)) = (headers.section(table), headers.section(names)) else {
        return Ok(ControlFlow::Continue(()));
    };
    let mut text = Vec::new();
    text.try_reserve_exact(names.size as usize)?;
    Contents::of(names, file).read_to_end(&mut text)?;
    let mut entries = BufReader::with_capacity(ENTRY << 10, Contents::of(table, file));
    for _ in 0..table.size / ENTRY as u64 {
        let mut entry = [0; ENTRY];
        entries.read_exact(&mut entry)?;
        if each(&entry, &text).is_break() {
            return Ok(ControlFlow::Break(()));
        }
    }
    Ok(ControlFlow::Continue(()))
}

/// The symbol of an `entry` of a table with its names in `text`, unless it is of
/// another kind, or its name is not there.
fn symbol<'a>(entry: &[u8; ENTRY], text: &'a [u8]) -> Option<Symbol<'a>> {
    let kind = match entry[4] & 0xf {
        STT_FUNC | STT_GNU_IFUNC => SymbolKind::Function,
        STT_OBJECT => SymbolKind::Variable,
        STT_NOTYPE => SymbolKind::Other,
        _ => return None,
    };
    if u16_at(entry, 6) == UNDEFINED {
        return None;
    }
    Some(Symbol {
        name: name(entry, text)?,
        kind,
        address: u64_at(entry, 8),
        size: u64_at(entry, 16),
        global: entry[4] >> 4 != STB_LOCAL,
    })
}

/// The name of an `entry` in `text`, if it is there.
fn name<'a>(entry: &[u8; ENTRY], text: &'a [u8]) -> Option<Cow<'a, str>> {
    Some(CStr::from_bytes_until_nul(text.get(u32_at(entry, 0) as usize..)?).ok()?.to_string_lossy())
}

#[cfg(test)]
mod tests {
    use mlv_testkit::elf::{section, with_sections};
    use mlv_testkit::programs;

    use super::*;
    use crate::elffile::tests::file_of;

    fn symbols(contents: &[u8]) -> Vec<Symbol<'static>> {
        let file = file_of(contents);
        let mut all = Vec::new();
        let headers = ElfHeaders::read(&file).unwrap();
        let mut each = |symbol: &Symbol<'_>| {
            all.push(Symbol { name: symbol.name.clone().into_owned().into(), ..*symbol });
            ControlFlow::Continue(())
        };
        for_each(&file, &headers, &mut each).unwrap();
        all
    }

    /// With all its symbols, a file also names the functions that only it knows. It has
    /// no code of those that it calls in others.
    #[test]
    fn functions_are_named() {
        let (Some(whole), Some(stripped)) = (programs::split_code(), programs::split_code_stripped()) else { return };
        let functions = |path: &str| {
            let mut all = symbols(&std::fs::read(path).unwrap());
            all.retain(|s| s.kind == SymbolKind::Function);
            all
        };
        let all = functions(whole);
        let named = |name: &str| all.iter().find(|s| s.name == name).unwrap_or_else(|| panic!("{name} in {all:?}"));
        assert_eq!(["main", "split_work", "split_work.cold"].map(|name| named(name).global), [true, true, false]);
        let (work, cold) = (named("split_work"), named("split_work.cold"));
        assert!(!(work.address..work.address + work.size).contains(&cold.address));
        assert!(!all.iter().any(|s| s.name.starts_with("fprintf")), "{all:?}");
        assert!(!functions(stripped).iter().any(|s| s.name == "main"));
        for path in [whole, stripped] {
            let file = file_of(&std::fs::read(path).unwrap());
            let wants = |name| wants_one_of(&file, &ElfHeaders::read(&file).unwrap(), &["nothing", name]);
            assert_eq!([wants("__libc_start_main"), wants("main")], [true, false], "{path}");
        }
    }

    /// Whatever a tool left behind in the table, all other symbols are there.
    #[test]
    fn an_odd_symbol_costs_no_other() {
        let Some(program) = programs::split_code() else { return };
        let program = std::fs::read(program).unwrap();
        let all = symbols(&program);
        let main = all.iter().find(|s| s.name == "main").unwrap();
        assert!(main.kind == SymbolKind::Function && main.size > 0 && main.address > 0, "{main:?}");
        assert!(all.iter().any(|s| s.name == "_edata" && s.kind == SymbolKind::Other), "{all:?}");

        // One in a section that the file does not have, and one whose name is not there.
        let entry = |name: u32, section: u16| {
            let mut entry = [0; ENTRY];
            entry[..4].copy_from_slice(&name.to_le_bytes());
            entry[4] = STT_OBJECT;
            entry[6..8].copy_from_slice(&section.to_le_bytes());
            entry[16] = 147;
            entry
        };
        let table = section(&program, ".symtab");
        let table = [&entry(1, 0xfe00), &entry(u32::MAX, 1), table].concat();
        let odd = symbols(&with_sections(&program, &[(".symtab", Some((0, &table)))]));
        assert_eq!((odd[0].address, odd[0].size), (0, 147));
        assert_eq!(odd[1..], all);
    }
}
