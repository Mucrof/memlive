//! The file that a build makes starts on systems that are older than the one that built
//! it: on all with glibc 2.34 (from 2021) or later. One call of a function that is newer,
//! or that got a new version since, as `hypot` in glibc 2.35, and the dynamic loader of an
//! older system refuses the whole file. Such a call looks like any other in the code, so
//! this reads from the file what it needs.
#![cfg(target_env = "gnu")]

use object::Endianness;
use object::elf::{DT_NEEDED, FileHeader64, SHT_DYNSYM};
use object::read::elf::{Dyn, FileHeader, Sym};

/// The version of glibc that memlive promises to start with, 2.34.
const OLDEST: u32 = 34;

/// The libraries of glibc and of the compiler, which every system has whose C library
/// is glibc.
const EVERYWHERE: [&str; 8] = [
    "libc.so.6",
    "libm.so.6",
    "libgcc_s.so.1",
    "ld-linux-x86-64.so.2",
    "ld-linux-aarch64.so.1",
    // Since glibc 2.34 parts of the first. A build on an older system names them.
    "libpthread.so.0",
    "libdl.so.2",
    "librt.so.1",
];

/// What the program takes from other libraries: each function with the version that it
/// needs, `hypot@GLIBC_2.35`, and the names of the libraries.
fn needed() -> (Vec<String>, Vec<String>) {
    let file = std::fs::read(env!("CARGO_BIN_EXE_memlive")).unwrap();
    let data = &*file;
    let header = FileHeader64::<Endianness>::parse(data).unwrap();
    let endian = header.endian().unwrap();
    let sections = header.sections(endian, data).unwrap();
    let symbols = sections.symbols(endian, data, SHT_DYNSYM).unwrap();
    let versions = sections.versions(endian, data).unwrap().expect("a program that uses glibc names its versions");
    let text = |name: &[u8]| String::from_utf8_lossy(name).into_owned();

    let mut functions = Vec::new();
    for (index, symbol) in symbols.enumerate().filter(|(_, symbol)| symbol.is_undefined(endian)) {
        if let Some(version) = versions.version(versions.version_index(endian, index).index()).unwrap() {
            functions.push(format!("{}@{}", text(symbols.symbol_name(endian, symbol).unwrap()), text(version.name())));
        }
    }
    let (entries, strings) = sections.dynamic(endian, data).unwrap().expect("a program with libraries");
    let strings = sections.strings(endian, data, strings).unwrap();
    let libraries = entries.iter().filter(|entry| entry.d_tag(endian) == DT_NEEDED);
    let libraries = libraries.map(|entry| text(entry.string(endian, strings).unwrap())).collect();
    (functions, libraries)
}

#[test]
fn the_program_starts_on_older_systems() {
    let (functions, libraries) = needed();
    assert!(functions.iter().any(|f| f.starts_with("mmap@")), "the functions were not read: {functions:?}");
    let version = |f: &str| f.split_once("@GLIBC_2.").and_then(|(_, v)| v.split('.').next()?.parse::<u32>().ok());
    let newer: Vec<&String> = functions.iter().filter(|f| version(f).is_some_and(|v| v > OLDEST)).collect();
    assert!(
        newer.is_empty(),
        "memlive would not start with glibc 2.{OLDEST}, because it uses {newer:?}. Do without these functions, or \
         with what build.rs does for some of the standard library"
    );
    let others: Vec<&String> = libraries.iter().filter(|l| !EVERYWHERE.contains(&l.as_str())).collect();
    assert!(others.is_empty(), "memlive would not start on a system without {others:?}");
}
