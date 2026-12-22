//! A program's or library's file, and what names its code.
//!
//! The names, files and lines are the file's own, or, where it is stripped,
//! those of its debug file (see [`mlv_proc::debugfile`]). What neither says, the
//! file's table of the functions it exports may.
//!
//! The debug information gives a function no start, and blazesym then says 0,
//! in two cases:
//!
//! - the linker removed it: GNU ld and LLD write 0 for the address of code
//!   they discard. Its range then covers the start of the file, where the
//!   ELF header lies, and in a small program the first functions too, such
//!   as `_start`, which has no debug information of its own;
//! - its code lies in two ranges, as GCC moves a function's rarely run part
//!   to a section of its own at `-O2` (`main.cold`).
//!
//! A symbol table names only code that the file holds, and tells them apart.
//! Where it names the same function (see [`same_function`]) or a copy of it, the
//! debug information's answer stands, with its files, lines and inlined
//! functions, under the table's name for the function, which can be the fuller.
//! It stands too where the table has the function under several names, and gave
//! another: glibc's `fclose` is `_IO_new_fclose` as well.
//! Elsewhere the table's name is taken, or none. The table asked is that of the
//! debug file where one was found: the stripped file's own lacks every function
//! that is not exported.

use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use blazesym::inspect::Inspector;
use blazesym::symbolize::Symbolizer;
use mlv_core::FrameName;
use mlv_core::symbols::bare_name;
use mlv_proc::debugfile::Places;
use mlv_proc::elffile::ElfHeaders;
use mlv_proc::mapped::{self, MappedFile, Mapping};

use crate::readable::{Answer, Plain, Readable};
use crate::split::Split;
use crate::symbols::places;

/// A file, open, with what names its code.
pub(crate) struct CodeFile {
    /// While it is open, no other file can take its identity.
    file: Rc<MappedFile>,
    /// Where the program has it.
    path: PathBuf,
    /// Where its debug file was looked for.
    places: Places,
    headers: ElfHeaders,
    /// What to ask for names: the file itself if it has debug information; else
    /// its debug file, if there is one, then the file's own tables. Only the
    /// first can have debug information.
    sources: Vec<Readable>,
    /// Finds a function in them by its name.
    inspector: Inspector,
    origin: Origin,
    /// It was said that one of them is not read any more.
    told_gone: bool,
    /// It was said that a part of the debug information is not here.
    told_part: bool,
}

/// Where the names of a file's code come from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Origin {
    /// The debug file, where the names are not the file's own.
    pub debug_file: Option<PathBuf>,
    /// Files, lines and inlined functions are known.
    pub lines: bool,
    /// All functions have names, not only those the file exports.
    pub functions: bool,
    /// The build ID of a file that would name more, and is not here: the
    /// debug file's, or that of the file it shares parts with.
    pub missing: Option<Vec<u8>>,
    /// What is wrong with a debug file that is here.
    pub trouble: Option<String>,
}

impl CodeFile {
    /// `file`, which the program has at `path`, with the debug file that
    /// `places` have of it.
    pub(crate) fn open(file: MappedFile, path: &Path, places: &Places) -> CodeFile {
        CodeFile::new(Rc::new(file), path, places)
    }

    /// The same file, with the debug file that has come since.
    pub(crate) fn again(&self) -> CodeFile {
        CodeFile::new(self.file.clone(), &self.path, &self.places)
    }

    fn new(file: Rc<MappedFile>, path: &Path, places: &Places) -> CodeFile {
        let headers = ElfHeaders::read(&file).unwrap_or_default();
        let mut code = CodeFile {
            file: file.clone(),
            path: path.to_path_buf(),
            places: places.clone(),
            headers: headers.clone(),
            sources: Vec::new(),
            inspector: Inspector::new(),
            origin: Origin::default(),
            told_gone: false,
            told_part: false,
        };
        if headers.has_debug_information() {
            code.take(&file, &headers, path, places);
            code.tell_missing_part();
            return code;
        }
        let looked = places.debug_file(&file, &headers, path);
        if let Some(found) = looked.found {
            code.origin.debug_file = Some(found.place.clone());
            code.take(&Rc::new(found.file), &found.headers, &found.place, places);
            code.tell_missing_part();
        } else {
            // One that was not stripped is nobody's package, but built here.
            code.origin.missing = headers.build_id().filter(|_| !headers.has_symbols()).map(<[u8]>::to_vec);
            code.origin.trouble = looked
                .refused
                .map(|(place, why)| format!("{} is not the debug file of {}: {why}", place.display(), path.display()));
        }
        code.tables(&file, &headers);
        code
    }

    /// Takes the names of `file`, found at `place`.
    fn take(&mut self, file: &Rc<MappedFile>, headers: &ElfHeaders, place: &Path, places: &Places) {
        let shared = match places.shared(file, headers) {
            Ok(shared) => shared,
            Err((build_id, why)) => {
                self.origin.missing = Some(build_id);
                self.origin.trouble = Some(format!("{} does not have all names: {why}", place.display()));
                None
            }
        };
        let shared = shared.and_then(|s| match Plain::of(&Rc::new(s.file), &s.headers, None) {
            Ok(file) => Some(file),
            Err(e) => {
                self.origin.trouble = Some(format!("memlive does not use {}: {e}", s.place.display()));
                None
            }
        });
        match Readable::new(file, headers, shared, Split::new(places, &self.path, place)) {
            Ok(readable) => {
                self.origin.lines = headers.has_debug_information();
                self.origin.functions |= headers.has_symbols() || self.origin.lines;
                self.sources.push(readable);
            }
            Err(why) => {
                self.origin.trouble =
                    Some(format!("memlive does not use the debug information in {}: {why}", place.display()));
                self.tables(file, headers);
            }
        }
    }

    /// Says once that the debug information has a part in a file that is not
    /// here, unless there is something else to say first.
    fn tell_missing_part(&mut self) {
        if self.told_part || self.origin.trouble.is_some() {
            return;
        }
        if let Some(part) = self.sources.first().and_then(Readable::missing_part) {
            self.told_part = true;
            self.origin.trouble = Some(format!(
                "{} has its debug information in separate .dwo files, and memlive did not find {}. So stacks do not show \
                 which functions were inlined there",
                self.path.display(),
                part.display()
            ));
        }
    }

    /// Takes the names of the symbol tables of `file` alone.
    fn tables(&mut self, file: &Rc<MappedFile>, headers: &ElfHeaders) {
        match Readable::tables_of(file, headers) {
            Ok(readable) => {
                self.origin.functions |= headers.has_symbols() || headers.has_small_table();
                self.sources.push(readable);
            }
            Err(e) => {
                self.origin.trouble.get_or_insert_with(|| format!("memlive does not use a symbol table: {e}"));
            }
        }
    }

    /// The address of the byte at `offset` in the file, as the file counts
    /// addresses.
    pub(crate) fn address(&self, offset: u64) -> Option<u64> {
        self.headers.address_of(offset)
    }

    /// The source at `offset` in the file; nothing where no function is known.
    pub(crate) fn name(&mut self, symbolizer: &Symbolizer, offset: u64) -> Option<FrameName> {
        let name = self.find(symbolizer, offset);
        if !self.told_gone
            && let Some(at) = self.sources.iter().position(Readable::is_gone)
        {
            self.told_gone = true;
            // The debug file, where there is one, is the first of two.
            let place = self.origin.debug_file.as_ref().filter(|_| at == 0).unwrap_or(&self.path).display();
            self.origin.trouble =
                Some(format!("{place} changed while memlive was using it, so memlive reads no more names from it"));
        }
        self.tell_missing_part();
        name
    }

    fn find(&mut self, symbolizer: &Symbolizer, offset: u64) -> Option<FrameName> {
        let address = self.headers.address_of(offset)?;
        let by_debug = match self.sources.first()?.debug(address) {
            Ok(answer) => answer,
            Err(why) => {
                self.origin.lines = false;
                let place = self.origin.debug_file.as_ref().unwrap_or(&self.path);
                let place = place.display();
                self.origin.trouble = Some(format!("the debug information in {place} is damaged: {why}"));
                None
            }
        };
        let complete = |a: &Answer| a.start != 0 && !a.function().is_empty();
        if by_debug.as_ref().is_some_and(complete) {
            return by_debug?.name();
        }
        let table = |source: &Readable| source.table(symbolizer, address).filter(|a| a.start != 0);
        match (by_debug, self.sources.iter().find_map(table)) {
            (Some(debug), Some(table))
                if debug.function().is_empty() || same_function(debug.function(), &table.original) =>
            {
                // The same name as where the function is inlined, if the debug
                // information has the whole of it.
                if debug.whole { debug.name() } else { debug.called(&table.original).name() }
            }
            (Some(debug), Some(table)) if !debug.sized && self.has(&debug.raw, table.start) => debug.name(),
            (_, Some(table)) => table.name(),
            // No table that would name it if it were there: a function without a
            // size has its code in two ranges, one that was removed has one.
            (Some(debug), None) if !debug.sized && !self.has_whole_table() => debug.name(),
            _ => None,
        }
    }

    /// Whether the tables have a function called `name` at `start`.
    fn has(&self, name: &str, start: u64) -> bool {
        self.sources.iter().any(|source| source.has(&self.inspector, name, start))
    }

    fn has_whole_table(&self) -> bool {
        self.sources.iter().any(Readable::has_symbols)
    }

    /// The build ID of a file that would name more, and is not here.
    pub(crate) fn missing(&self) -> Option<&[u8]> {
        self.origin.missing.as_deref()
    }

    /// The file's name, for people.
    pub(crate) fn name_of_file(&self) -> String {
        self.path.file_name().unwrap_or(self.path.as_os_str()).to_string_lossy().into_owned()
    }

    /// What was wrong with a debug file, told once.
    pub(crate) fn trouble(&mut self) -> Option<String> {
        self.origin.trouble.take()
    }
}

/// Where the names of the code come from in each file that process `pid` maps
/// code of, in the order of their paths; or why a file could not be read.
pub fn origins(pid: u32) -> io::Result<Vec<(PathBuf, Result<Origin, String>)>> {
    let places = places(Some(pid));
    let mut maps = mapped::read(pid)?;
    maps.retain(|m| m.is_file() && m.perms[2] == b'x');
    maps.sort_by(|a, b| (&a.path, a.dev, a.inode).cmp(&(&b.path, b.dev, b.inode)));
    maps.dedup_by_key(|m| (m.dev, m.inode));
    let origin = |m: &Mapping| {
        let file = mapped::open(pid, m, mapped::MAX_FILE_BYTES).map_err(|e| format!("{e:#}"))?;
        Ok(CodeFile::open(file, m.path(), &places).origin)
    };
    Ok(maps.iter().map(|m| (m.path().to_path_buf(), origin(m))).collect())
}

/// Whether `debug`, the name the debug information gives a function, and
/// `table`, the symbol table's, name the same function: alike, or alike
/// without parameters and template arguments, or the table's then ends with
/// the other's, as for a member function the debug information names
/// alone (`_M_run` for `std::thread::_State_impl<…>::_M_run()`). A lambda is
/// told by its place in the one and by its number in the other, which are not
/// compared.
fn same_function(debug: &str, table: &str) -> bool {
    let bare = |name: &str| {
        let name = bare_name(name);
        let mut parts = name.split("{lambda");
        let first = parts.next().unwrap_or_default().to_string();
        parts.fold(first, |out, part| out + "{lambda" + part.split_once('}').map_or(part, |(_, rest)| rest))
    };
    let (debug, table) = (bare(debug), bare(table));
    table == debug || table.strip_suffix(&debug).is_some_and(|scope| scope.ends_with("::"))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;
    use std::ops::Range;
    use std::os::unix::fs::FileExt;

    use flate2::Compression;
    use gimli::DebugInfoOffset;
    use mlv_testkit::elf::{COMPRESSED, compressed, section, with_sections};
    use mlv_testkit::programs;
    use object::{Object, ObjectSection, ObjectSymbol};
    use proptest::prelude::*;

    use super::*;
    use crate::dwarf::Information;
    use crate::split::Stub;
    use crate::symbols::symbolizer;

    /// A directory for the files of one test, which goes with it.
    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Dir {
            let dir = std::env::temp_dir().join(format!("mlv-codefile-{name}-{}", std::process::id()));
            fs::create_dir_all(&dir).unwrap();
            Dir(dir)
        }

        fn write(&self, file: &str, contents: &[u8]) -> PathBuf {
            let path = self.0.join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, contents).unwrap();
            path
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// The program of `split_code.c` whole, and stripped, with its debug file.
    struct Split {
        whole: PathBuf,
        stripped: Vec<u8>,
        debug: Vec<u8>,
    }

    impl Split {
        fn get() -> Option<Split> {
            let (whole, stripped) = (programs::split_code()?, programs::split_code_stripped()?);
            let read = |path: &str| fs::read(path).unwrap();
            Some(Split { whole: whole.into(), stripped: read(stripped), debug: read(&format!("{stripped}.debug")) })
        }

        /// The offsets of its code.
        fn code(&self) -> Range<u64> {
            let (start, size) = section_range(&fs::read(&self.whole).unwrap(), ".text");
            start..start + size
        }

        /// The debug file with the sections of debug information changed by
        /// `change`, which gives their names, flags and contents.
        fn debug_with(&self, change: impl Fn(&str, &[u8]) -> (String, u64, Vec<u8>)) -> Vec<u8> {
            let names = [".debug_info", ".debug_abbrev", ".debug_line", ".debug_str"];
            names.iter().fold(self.debug.clone(), |file, name| {
                let (new, flags, contents) = change(name, section(&file, name));
                let gone = (*name != new).then_some((*name, None));
                let changes: Vec<_> = gone.into_iter().chain([(&*new, Some((flags, &contents[..])))]).collect();
                with_sections(&file, &changes)
            })
        }
    }

    fn open(path: &Path, places: &Places) -> CodeFile {
        CodeFile::open(MappedFile::of(fs::File::open(path).unwrap()).unwrap(), path, places)
    }

    fn names(file: &mut CodeFile, code: Range<u64>) -> Vec<Option<FrameName>> {
        let symbolizer = symbolizer();
        code.map(|at| file.name(&symbolizer, at)).collect()
    }

    /// The functions alone.
    fn functions(names: &[Option<FrameName>]) -> Vec<Option<String>> {
        names.iter().map(|n| n.as_ref().map(|n| n.function().to_string())).collect()
    }

    /// Where the section `name` is in the ELF file `data`, and its size.
    fn section_range(data: &[u8], name: &str) -> (u64, u64) {
        let file = object::File::parse(data).unwrap();
        file.section_by_name(name).expect("a section").file_range().unwrap()
    }

    /// Where the function `name` of the program at `path` starts in its file.
    fn offset_of(path: &Path, name: &str) -> u64 {
        let data = fs::read(path).unwrap();
        let file = object::File::parse(&*data).unwrap();
        let function = file.symbols().find(|s| s.name() == Ok(name)).unwrap_or_else(|| panic!("no {name}"));
        crate::frameless::file_offset(&file, function.address()).expect("loaded")
    }

    fn zlib(contents: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        std::io::Read::read_to_end(&mut flate2::read::ZlibEncoder::new(contents, Compression::default()), &mut out)
            .unwrap();
        out
    }

    /// Wherever the debug file is, and however it is compressed, each address of
    /// a stripped program has the functions, files and lines it had before.
    #[test]
    fn a_stripped_program_has_the_names_it_had_before() {
        let Some(split) = Split::get() else { return };
        let before = names(&mut open(&split.whole, &Places::default()), split.code());
        assert!(before.iter().flatten().any(|n| n.lines().last().is_some_and(|l| l.line > 0)), "lines before");
        let id = ElfHeaders::read(&MappedFile::of(fs::File::open(&split.whole).unwrap()).unwrap()).unwrap();
        let id: String = id.build_id().expect("a build ID").iter().map(|b| format!("{b:02x}")).collect();
        let by_id = format!("symbols/.build-id/{}/{}.debug", &id[..2], &id[2..]);
        let linked = "split-code-stripped.debug";
        let old = |contents: &[u8]| [b"ZLIB", &(contents.len() as u64).to_be_bytes()[..], &zlib(contents)].concat();
        let packed = |name: &str, kind, contents: &[u8], stream: &[u8]| {
            (name.to_string(), COMPRESSED, compressed(kind, contents, stream))
        };
        let cases = [
            ("beside it", linked.to_string(), split.debug.clone()),
            ("in .debug", format!(".debug/{linked}"), split.debug.clone()),
            ("by its build ID", by_id, split.debug.clone()),
            ("zlib", linked.into(), split.debug_with(|name, c| packed(name, 1, c, &zlib(c)))),
            ("zstd", linked.into(), split.debug_with(|name, c| packed(name, 2, c, &zstd::encode_all(c, 0).unwrap()))),
            ("zlib, the old way", linked.into(), split.debug_with(|name, c| (name.replace(".d", ".zd"), 0, old(c)))),
        ];
        for (case, place, debug) in cases {
            let dir = Dir::new("places");
            let program = dir.write("program", &split.stripped);
            let at = dir.write(&place, &debug);
            let mut file = open(&program, &Places { named: vec![dir.0.join("symbols")], ..Places::default() });
            assert_eq!(file.origin.debug_file, Some(at), "{case}");
            assert_eq!(file.trouble(), None, "{case}");
            assert_eq!(names(&mut file, split.code()), before, "{case}");
        }
    }

    /// The small symbol table in a stripped file names its functions.
    #[test]
    fn a_small_symbol_table_names_functions() {
        let Some(split) = Split::get() else { return };
        let before = names(&mut open(&split.whole, &Places::default()), split.code());
        let mut small = Vec::new();
        let whole = fs::read(&split.whole).unwrap();
        std::io::Read::read_to_end(&mut xz2::read::XzEncoder::new(&whole[..], 6), &mut small).unwrap();
        let dir = Dir::new("small");
        let program = with_sections(&split.stripped, &[(".gnu_debugdata", Some((0, &small)))]);
        let mut file = open(&dir.write("program", &program), &Places::default());
        assert_eq!(functions(&names(&mut file, split.code())), functions(&before));
    }

    /// A debug file that somebody cuts short or writes over while memlive has it
    /// open names nothing from then on: what it holds now is not what was checked.
    /// It is told once.
    #[test]
    fn a_debug_file_that_changes_is_not_read_any_more() {
        let Some(split) = Split::get() else { return };
        let work = offset_of(&split.whole, "split_work");
        type Change = fn(&fs::File, u64) -> io::Result<()>;
        let changes: [(&str, Change); 3] = [
            ("cut to nothing", |file, _| file.set_len(0)),
            ("cut in half", |file, size| file.set_len(size / 2)),
            ("written over", |file, _| file.write_all_at(&[0; 4096], 0)),
        ];
        for (case, change) in changes {
            let dir = Dir::new("changes");
            let program = dir.write("program", &split.stripped);
            let debug = dir.write("split-code-stripped.debug", &split.debug);
            let mut file = open(&program, &Places::default());
            assert!(file.name(&symbolizer(), work).is_some_and(|n| &**n.function() == "split_work"), "{case}");
            assert_eq!(file.trouble(), None, "{case}");
            change(&fs::File::options().write(true).open(&debug).unwrap(), split.debug.len() as u64).unwrap();
            assert_eq!(file.name(&symbolizer(), work + 1), None, "{case}");
            let told = file.trouble().expect("told");
            assert!(told.contains(debug.to_str().unwrap()) && told.contains("changed"), "{case}: {told}");
            assert_eq!(file.name(&symbolizer(), work + 2), None, "{case}");
            assert_eq!(file.trouble(), None, "{case}: told once");
        }
    }

    /// Cut short at any moment, while it is opened and while names are read of
    /// it, a program's file or its debug file never ends memlive.
    #[test]
    fn a_file_cut_short_at_any_moment_ends_nothing() {
        let Some(split) = Split::get() else { return };
        let (start, work) = (split.code().start, offset_of(&split.whole, "split_work"));
        let whole = fs::read(&split.whole).unwrap();
        for round in 0..200u64 {
            let dir = Dir::new("any-moment");
            let debug = round % 2 == 0;
            let program = dir.write("program", if debug { &split.stripped } else { &whole });
            let cut = if debug { dir.write("split-code-stripped.debug", &split.debug) } else { program.clone() };
            let cutter = std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_micros(round * 5));
                fs::File::options().write(true).open(cut).unwrap().set_len(round % 3 * 4096).unwrap();
            });
            if let Ok(opened) = fs::File::open(&program).and_then(MappedFile::of) {
                let mut file = CodeFile::open(opened, &program, &Places::default());
                names(&mut file, start..work);
            }
            cutter.join().unwrap();
        }
    }

    /// A debug file of another build, whose names would be wrong, is left alone,
    /// and what is wrong with it told.
    #[test]
    fn a_debug_file_of_another_build_names_nothing() {
        let Some(split) = Split::get() else { return };
        let mut note = section(&split.debug, ".note.gnu.build-id").to_vec();
        *note.last_mut().unwrap() ^= 1;
        let dir = Dir::new("another");
        let program = dir.write("program", &split.stripped);
        let other = with_sections(&split.debug, &[(".note.gnu.build-id", Some((2, &note)))]);
        let at = dir.write("split-code-stripped.debug", &other);
        let mut file = open(&program, &Places::default());
        let trouble = file.trouble().expect("told");
        assert!(trouble.contains(at.to_str().unwrap()) && trouble.contains("another build"), "{trouble}");
        assert_eq!(file.name(&symbolizer(), offset_of(&split.whole, "split_work")), None);
        assert!(file.origin.missing.is_some(), "the build ID of the one that is missing");
    }

    /// Debug information that cannot be read costs the files and lines, not the
    /// functions, which the symbol table beside it names: a stream that ends
    /// early, one that claims to hold more than there is memory, and one
    /// compressed in an unknown way.
    #[test]
    fn functions_keep_their_names_where_debug_information_is_damaged() {
        let Some(split) = Split::get() else { return };
        let before = names(&mut open(&split.whole, &Places::default()), split.code());
        let cut = |contents: &[u8]| {
            let stream = zstd::encode_all(contents, 0).unwrap();
            compressed(2, contents, &stream[..stream.len() / 2])
        };
        let vast = |contents: &[u8]| {
            let mut out = compressed(1, contents, b"not zlib");
            out[8..16].copy_from_slice(&(1u64 << 62).to_le_bytes());
            out
        };
        let unknown = |contents: &[u8]| compressed(77, contents, contents);
        let damaged = |change: &dyn Fn(&[u8]) -> Vec<u8>| split.debug_with(|n, c| (n.into(), COMPRESSED, change(c)));
        for (case, debug) in [("cut", damaged(&cut)), ("vast", damaged(&vast)), ("unknown", damaged(&unknown))] {
            let dir = Dir::new("damaged");
            let program = dir.write("program", &split.stripped);
            dir.write("split-code-stripped.debug", &debug);
            let mut file = open(&program, &Places::default());
            assert!(file.trouble().is_some_and(|t| t.contains("split-code-stripped.debug")), "{case}");
            let after = names(&mut file, split.code());
            assert_eq!(functions(&after), functions(&before), "{case}");
            assert!(after.iter().flatten().all(|n| n.lines().iter().all(|l| l.file.is_none())), "{case}");
        }
    }

    /// Debug information can be made to nest without end, where a function
    /// inlined in another is one more call of the code that reads it. It is left
    /// alone, rather than memlive ending as its stack is full.
    #[test]
    fn debug_information_nested_without_end_is_left_alone() {
        let Some(split) = Split::get() else { return };
        let work = {
            let data = fs::read(&split.whole).unwrap();
            let file = object::File::parse(&*data).unwrap();
            file.symbols().find(|s| s.name() == Ok("split_work")).unwrap().address()
        };
        // A unit with the line table there is, a function in it, and inlined
        // ones without any attributes.
        let abbreviations = [
            &[1, 0x11, 1, 0x11, 0x01, 0x12, 0x07, 0x10, 0x17, 0, 0][..],
            &[2, 0x2e, 1, 0x11, 0x01, 0x12, 0x07, 0x03, 0x08, 0, 0],
            &[3, 0x1d, 1, 0, 0, 0],
        ]
        .concat();
        let place = [&work.to_le_bytes()[..], &64u64.to_le_bytes()].concat();
        let nested = [3; 1 << 20];
        let entries = [&[4, 0, 0, 0, 0, 0, 8, 1][..], &place, &[0; 4], &[2], &place, b"work\0", &nested].concat();
        let information = [&(entries.len() as u32).to_le_bytes()[..], &entries].concat();
        let debug = split.debug_with(|name, contents| {
            let contents = match name {
                ".debug_info" => &information,
                ".debug_abbrev" => &abbreviations,
                _ => contents,
            };
            (name.into(), 0, contents.to_vec())
        });
        let dir = Dir::new("nested");
        let program = dir.write("program", &split.stripped);
        dir.write("split-code-stripped.debug", &debug);
        let mut file = open(&program, &Places::default());
        assert!(file.trouble().is_some_and(|t| t.contains("nest deeper")));
        let name = file.name(&symbolizer(), offset_of(&split.whole, "split_work") + 4);
        assert_eq!(name.map(|n| n.function().to_string()), Some("split_work".into()));
    }

    /// Names that the debug information leaves to another file are read there:
    /// the function's, and that of the one inlined in it.
    #[test]
    fn names_shared_with_other_debug_files_are_found() {
        let Some(path) = programs::shared_names() else { return };
        let path = Path::new(path);
        let mut file = open(path, &Places::default());
        assert_eq!(file.trouble(), None);
        let mut at = |offset: u64| -> Vec<(String, u32)> {
            let name = file.name(&symbolizer(), offset_of(path, "_start") + offset).expect("named");
            name.lines().iter().map(|l| (l.function.to_string(), l.line)).collect()
        };
        assert_eq!(at(0), [("_start".into(), 0)]);
        assert_eq!(at(8), [("shared_work".into(), 10)]);
        assert_eq!(at(16), [("shared_step".into(), 20), ("shared_work".into(), 11)]);
        assert_eq!(at(24), [("shared_work".into(), 12)]);
        // Without that file, as a debuginfod server may have it.
        let dir = Dir::new("shared");
        let mut alone = open(&dir.write("shared-names", &fs::read(path).unwrap()), &Places::default());
        assert!(alone.trouble().is_some_and(|t| t.contains("shared-part")));
        assert_eq!(alone.origin.missing.as_deref(), Some(&[0x11; 20][..]));
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(48))]

        /// Whatever a debug file holds, naming comes back, without a panic.
        #[test]
        fn a_damaged_debug_file_ends_nothing(
            damage in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..24),
            part in 0..5usize,
        ) {
            let Some(split) = Split::get() else { return Ok(()) };
            let part = [".debug_info", ".debug_abbrev", ".debug_line", ".symtab", ".strtab"][part];
            let mut contents = section(&split.debug, part).to_vec();
            for (at, byte) in damage {
                let at = at.index(contents.len());
                contents[at] = byte;
            }
            let dir = Dir::new(&format!("random{part}"));
            let program = dir.write("program", &split.stripped);
            let changed = with_sections(&split.debug, &[(part, Some((0, &contents)))]);
            dir.write("split-code-stripped.debug", &changed);
            names(&mut open(&program, &Places::default()), split.code().start..split.code().end);
        }
    }

    /// A function the linker removed, whose debug information says it
    /// starts at address 0, names no frame: an address in the ELF header
    /// has no name, and one in `_start`, which that function's range covers
    /// too, is named `_start`. `_start` is the outermost frame of every
    /// stack of a program's first thread.
    #[test]
    fn a_function_the_linker_removed_names_no_frame() {
        let Some(path) = programs::removed_code() else { return };
        let path = Path::new(path);
        let mut file = open(path, &Places::default());
        let start = offset_of(path, "_start") + 4;
        // What the debug information alone says of both.
        for offset in [0x10, start] {
            let address = file.headers.address_of(offset).unwrap();
            let said = file.sources[0].debug(address).unwrap().expect("a function");
            assert_eq!((said.start, said.function()), (0, "never_called"), "at {offset:#x}");
        }
        assert_eq!(file.name(&symbolizer(), 0x10), None);
        assert_eq!(file.name(&symbolizer(), start).as_ref().map(|n| &**n.function()), Some("_start"));
    }

    /// A function whose rarely run part the compiler moved away lies in two
    /// ranges of code, and blazesym says it starts at address 0, as it says
    /// of a function the linker removed. Its frames keep their file and
    /// line: the symbol table names the same function there, or, where there is
    /// none, the missing size says that it was not removed.
    #[test]
    fn a_function_in_two_ranges_keeps_its_lines() {
        let Some(split) = Split::get() else { return };
        // GCC can give the first instruction of the part moved away the line of the
        // function before it, as it does for aarch64.
        let (work, cold) = (offset_of(&split.whole, "split_work"), offset_of(&split.whole, "split_work.cold") + 16);
        let mut file = open(&split.whole, &Places::default());
        let address = file.headers.address_of(work + 4).unwrap();
        let said = file.sources[0].debug(address).unwrap().map(|a| (a.start, a.sized));
        assert_eq!(said, Some((0, false)), "blazesym gives a function in two ranges neither start nor size");
        let dir = Dir::new("ranges");
        let bare = with_sections(&fs::read(&split.whole).unwrap(), &[(".symtab", None)]);
        let mut bare = open(&dir.write("program", &bare), &Places::default());
        for (case, file) in [("with a table", &mut file), ("without", &mut bare)] {
            for offset in [work + 4, cold] {
                let named = file.name(&symbolizer(), offset).expect("named");
                let own = named.lines().last().unwrap();
                assert_eq!(&*own.function, "split_work", "{case}");
                assert!(own.file.as_deref().is_some_and(|f| f.ends_with("split_code.c")) && own.line > 0, "{named:?}");
            }
        }
    }

    /// A symbol table gives any name of a function that has several, and the
    /// debug information another. The function keeps its lines, and has one name
    /// in both of its parts; also where the debug information is compressed, which
    /// is read from a copy.
    #[test]
    fn a_function_with_two_names_keeps_its_lines() {
        let Some(path) = programs::two_names() else { return };
        let path = Path::new(path);
        let whole = fs::read(path).unwrap();
        let information = section(&whole, ".debug_info");
        let packed = compressed(1, information, &zlib(information));
        let packed = with_sections(&whole, &[(".debug_info", Some((COMPRESSED, &packed)))]);
        let dir = Dir::new("two");
        for (case, file) in [("as built", path), ("compressed", &dir.write("program", &packed))] {
            let mut file = open(file, &Places::default());
            let address = file.headers.address_of(offset_of(path, "own_name") + 4).unwrap();
            let table = file.sources[0].table(&symbolizer(), address).unwrap();
            assert_eq!(table.original, "public_name", "{case}: the table's name was to be the other");
            for part in ["own_name", "own_name.cold"] {
                let named = file.name(&symbolizer(), offset_of(path, part) + 4).expect("named");
                let own = named.lines().last().unwrap();
                assert_eq!((&*own.function, own.line > 0), ("own_name", true), "{case}: {part}");
            }
        }
    }

    /// C++ functions that no other file can call have their whole names, each
    /// lambda another, also where they are inlined: without what they belong to,
    /// every lambda of a program would be one `operator()`.
    #[test]
    fn functions_of_one_file_are_named_with_what_they_belong_to() {
        /// The lines of `scopes.cpp` that have them.
        const LAMBDAS: [u32; 2] = [55, 56];
        let Some(path) = programs::scopes() else { return };
        let path = Path::new(path);
        let data = fs::read(path).unwrap();
        let (start, size) = section_range(&data, ".text");
        let named = names(&mut open(path, &Places::default()), start..start + size);
        let inner: BTreeSet<&str> = named.iter().flatten().map(|n| &*n.lines()[0].function).collect();
        let [first, second] =
            LAMBDAS.map(|line| format!("app::Shop::open(int)::{{lambda at scopes.cpp:{line}}}::operator()"));
        let whole = [
            "app::(anonymous namespace)::Pool::get",
            "app::(anonymous namespace)::hidden",
            "app::Shop::open(int)",
            &first,
            &second,
            "app::apart",
            "app::inlined",
            "lib::Box<app::(anonymous namespace)::Item>::make",
            "main",
            "take",
        ];
        let missing: Vec<&str> = whole.into_iter().filter(|name| !inner.contains(name)).collect();
        assert!(missing.is_empty(), "missing {missing:?} among {inner:#?}");
        let parts = ["get", "hidden", "operator()", "apart", "inlined", "make"];
        assert!(!parts.iter().any(|part| inner.contains(part)), "{inner:#?}");
        // Each in the function that it is inlined in.
        for name in [&*first, "app::inlined"] {
            let at = named.iter().flatten().find(|n| *n.lines()[0].function == *name).unwrap();
            assert_eq!(&*at.lines()[1].function, "app::Shop::open(int)", "{at:?}");
        }
    }

    /// `part`, a `.dwo` file, as `dwp` makes one of all those of a program: with
    /// a table of where the sections of each unit are, here of one, `id`.
    fn package(part: &[u8], version: u16, id: u64) -> Vec<u8> {
        let sections: &[(u32, &str)] = match version {
            4 => &[(1, "info"), (3, "abbrev"), (4, "line"), (6, "str_offsets")],
            _ => &[(1, "info"), (3, "abbrev"), (4, "line"), (6, "str_offsets"), (8, "rnglists")],
        };
        let version = if version == 4 { 2 } else { 5 };
        // Of the two places for a unit, the last bit of its number says which.
        let (mut ids, mut rows) = ([0u64; 2], [0u32; 2]);
        (ids[id as usize % 2], rows[id as usize % 2]) = (id, 1);
        let numbers = sections.iter().map(|s| s.0);
        let sizes = sections.iter().map(|s| section(part, &format!(".debug_{}.dwo", s.1)).len() as u32);
        let mut table: Vec<u8> = [version, sections.len() as u32, 1, 2].iter().flat_map(|n| n.to_le_bytes()).collect();
        table.extend(ids.iter().flat_map(|n| n.to_le_bytes()));
        let offsets = sections.iter().map(|_| 0);
        table.extend(rows.into_iter().chain(numbers).chain(offsets).chain(sizes).flat_map(u32::to_le_bytes));
        with_sections(part, &[(".debug_cu_index", Some((0, &table)))])
    }

    /// A program whose compiler left the debug information beside the object
    /// file has the names, files and lines of one that has all of it, in both
    /// versions of the format: wherever the file is, compressed or not, and also
    /// where `dwp` made a package of it.
    #[test]
    fn debug_information_left_beside_the_object_files_is_read() {
        let Some(whole) = programs::scopes() else { return };
        let (start, size) = section_range(&fs::read(whole).unwrap(), ".text");
        let named = |path: &Path, places: &Places| {
            let mut file = open(path, places);
            let trouble = file.trouble();
            (names(&mut file, start..start + size), trouble)
        };
        let expected = (named(Path::new(whole), &Places::default()).0, None);
        let inlined = |names: &[Option<FrameName>]| names.iter().flatten().any(|n| n.lines().len() > 1);
        assert!(inlined(&expected.0));
        for (version, path) in [(5, programs::scopes_split()), (4, programs::scopes_split_4())] {
            let Some(path) = path.map(Path::new) else { return };
            assert_eq!(named(path, &Places::default()), expected, "version {version}, where it was written");

            // The same program, its file somewhere else.
            let information = Information::of(&MappedFile::of(fs::File::open(path).unwrap()).unwrap()).unwrap();
            let stub = Stub::of(&information.dwarf(), DebugInfoOffset(0)).expect("a stub");
            let part = fs::read(&stub.file).unwrap();
            let program = fs::read(path).unwrap();
            let mut text = section(&program, ".debug_str").to_vec();
            let end = text.windows(5).position(|w| w == b".dwo\0").expect("its path");
            text[end + 3] = b'x';
            let program = with_sections(&program, &[(".debug_str", Some((0, &text)))]);
            let part_name = stub.file.with_extension("dwx");
            let part_name = part_name.file_name().unwrap().to_str().unwrap();
            let mut other = part.clone();
            for at in (0..part.len() - 7).filter(|&at| part[at..at + 8] == stub.id.0.to_le_bytes()) {
                other[at] ^= 1;
            }
            let contents = section(&part, ".debug_info.dwo");
            let packed = compressed(1, contents, &zlib(contents));
            let packed = with_sections(&part, &[(".debug_info.dwo", Some((COMPRESSED, &packed)))]);
            let cases = [
                ("nowhere", "parts/another-name", &part, false),
                ("of another build", part_name, &other, false),
                ("in a directory named", part_name, &part, true),
                ("compressed", part_name, &packed, true),
                ("a package", "program.dwp", &package(&part, version, stub.id.0), true),
                ("a package of another build", "program.dwp", &package(&other, version, stub.id.0 ^ 1), false),
            ];
            for (case, name, contents, is_read) in cases {
                let dir = Dir::new("split");
                let at = dir.write("program", &program);
                dir.write(name, contents);
                let places = Places { named: vec![dir.0.clone()], ..Places::default() };
                let (names, trouble) = named(&at, &places);
                if is_read {
                    assert_eq!((names, trouble), expected, "version {version}, {case}");
                    continue;
                }
                // The lines are known, and the functions that have code.
                assert!(!inlined(&names), "version {version}, {case}");
                assert!(names.iter().flatten().any(|n| n.lines()[0].line > 0), "version {version}, {case}");
                let trouble = trouble.expect("told");
                assert!(trouble.contains("separate .dwo files") && trouble.contains(part_name), "{trouble}");
            }
        }
    }

    /// A C function has its own name, also one that stands for a type in C++'s
    /// mangled names, where `f` is `float`.
    #[test]
    fn a_c_function_is_not_taken_for_a_type() {
        let Some(path) = programs::split_code() else { return };
        let path = Path::new(path);
        let name = open(path, &Places::default()).name(&symbolizer(), offset_of(path, "f"));
        assert_eq!(&**name.expect("named").function(), "f");
    }

    #[test]
    fn functions_are_the_same_by_their_names_however_qualified() {
        assert!(same_function("make_vector(unsigned long)", "make_vector(unsigned long)"));
        let member = "std::thread::_State_impl<std::thread::_Invoker<std::tuple<main::{lambda()#1}> > >::_M_run()";
        assert!(same_function("_M_run", member));
        let lambda = "app::work()::{lambda(int)#1}::operator()(int) const";
        assert!(same_function("app::work()::{lambda at main.cpp:12}::operator()", lambda));
        assert!(!same_function("app::rest()::{lambda at main.cpp:12}::operator()", lambda));
        assert!(!same_function("never_called", "_start") && !same_function("run", member));
    }
}
