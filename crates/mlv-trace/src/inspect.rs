//! Functions and variables by name, for `g`: the symbol tables of the ELF files
//! a program maps and of their debug files, the names demangled, and each address
//! moved to where the program loaded its file.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::ops::ControlFlow;
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use mlv_core::names::FileNames;
use mlv_core::site::is_in_agent;
use mlv_core::symbols::{FoundSymbol, MappedFile, SymbolFinder, SymbolSearch, bare_name, named};
use mlv_proc::corefile::{CoreFile, OnDisk};
use mlv_proc::debugfile::Places;
use mlv_proc::elffile::ElfHeaders;
use mlv_proc::mapped;
use mlv_proc::symtab::Symbol;

use self::names::Begun;
use crate::corestack::places_of_core;
use crate::demangle::{demangle, without_version};
use crate::readable::Readable;
use crate::symbols::places;

mod names;
mod variables;

/// At most this many matches are kept.
const MAX_FOUND: usize = 200;

/// The mappings of each of `files` with its path, in the order in which the files
/// first stand there.
fn by_file(files: &[MappedFile]) -> Vec<(&str, Vec<&MappedFile>)> {
    let mut by_file: Vec<(&str, Vec<&MappedFile>)> = Vec::new();
    let mut places: HashMap<&str, usize> = HashMap::new();
    for f in files {
        let place = *places.entry(&f.path).or_insert(by_file.len());
        if place == by_file.len() {
            by_file.push((&f.path, Vec::new()));
        }
        by_file[place].1.push(f);
    }
    by_file
}

/// Finds symbols in the files a program maps. Each search reads the files again.
pub struct ElfSymbols {
    /// The live program whose view of the file system (its root in /proc)
    /// the files are opened in; a replay reads the files by their paths.
    pid: Option<u32>,
    /// The core file whose program's files are searched: those found to be the
    /// very ones.
    core: Option<Arc<CoreFile>>,
    /// Since when memlive knows what the program has mapped, if that is known.
    begun: Option<Begun>,
    /// The program can be on another computer.
    elsewhere: bool,
}

impl ElfSymbols {
    pub fn new(pid: Option<u32>) -> ElfSymbols {
        ElfSymbols { pid, core: None, begun: pid.map(Begun::now), elsewhere: false }
    }

    /// For the program of a core file.
    pub fn of_core(core: Arc<CoreFile>) -> ElfSymbols {
        ElfSymbols { core: Some(core), ..ElfSymbols::new(None) }
    }

    /// For the live program `pid`, whose files may be in another mount
    /// namespace (a container).
    pub fn of_process(pid: u32) -> ElfSymbols {
        ElfSymbols::new(Some(pid))
    }

    /// For the program `pid` of a `memlive serve`, which can run on another computer.
    pub fn of_served(pid: u32) -> ElfSymbols {
        ElfSymbols { elsewhere: true, ..ElfSymbols::new(Some(pid)) }
    }

    /// For the program of a recording that was begun `unix_ms` milliseconds after 1970,
    /// when the events' clock showed `clock_ns`.
    pub fn of_recording(unix_ms: u64, clock_ns: u64) -> ElfSymbols {
        let wall = SystemTime::UNIX_EPOCH.checked_add(Duration::from_millis(unix_ms));
        ElfSymbols { begun: wall.map(|wall| Begun { wall, clock_ns, before: None }), ..ElfSymbols::new(None) }
    }

    /// Where the debug files of the program can be.
    fn places(&self) -> Places {
        match &self.core {
            Some(core) => places_of_core(core),
            None => places(self.pid),
        }
    }

    /// The file of `wanted`, a mapping, as the very file mapped. The live program's
    /// mappings `now` tell where it is: its path can have changed since memlive read
    /// `wanted`. Without them, as in a replay, it is the file at the path of `wanted`,
    /// if that has the same inode (unless 0): inside the program's root (links
    /// resolved there too) while it runs, else here. The root is read through a
    /// thread that has not exited (see `mlv_proc::target::memory_thread`): a main
    /// thread that exited while others run on has none.
    fn open(&self, wanted: &MappedFile, now: &[mapped::Mapping]) -> std::io::Result<mapped::MappedFile> {
        use mapped::MAX_FILE_BYTES;
        if let Some(core) = &self.core {
            return core.file(wanted.inode);
        }
        let mapping = now.iter().find(|m| m.contains(wanted.start) && m.inode == wanted.inode);
        if let Some((pid, mapping)) = self.pid.zip(mapping) {
            return mapped::open(pid, mapping, MAX_FILE_BYTES);
        }
        let root = self.pid.map(|pid| mlv_proc::target::memory_file(pid, "root")).filter(|r| r.exists());
        mapped::open_in(root.as_deref(), Path::new(&wanted.path), wanted.inode, MAX_FILE_BYTES)
    }
}

impl SymbolFinder for ElfSymbols {
    fn find(&self, name: &str, files: &[MappedFile]) -> SymbolSearch {
        let name = name.trim();
        let mut search = SymbolSearch::default();
        // The last part of the name is in the raw name of every symbol
        // that can match, mangled or not: only those are demangled.
        let bare = bare_name(name);
        let key = bare.rsplit("::").next().unwrap_or(&bare).to_string();
        if key.is_empty() {
            return search;
        }
        // Each match with the place of its file.
        let (mut exact, mut partial) = (Vec::new(), Vec::new());
        let now = self.pid.and_then(|pid| mapped::read(pid).ok()).unwrap_or_default();
        let debug_files = self.places();
        for (place, (path, maps)) in by_file(files).into_iter().enumerate() {
            // A core file tells which files are data, with nothing to search.
            let info = self.core.as_ref().and_then(|core| core.file_info(maps[0].inode));
            if info.is_some_and(|f| f.on_disk == OnDisk::Data) {
                continue;
            }
            let opened = match self.open(maps[0], &now) {
                Ok(f) => f,
                // Devices and other special files the program maps are not
                // opened: reading one can block or change it.
                Err(e) if mlv_proc::mapped::not_regular(&e) => continue,
                Err(e) => {
                    search.skipped.push((path.to_string(), e.to_string()));
                    continue;
                }
            };
            let file = opened.path();
            // Files that are not ELF (data the program maps) have no load
            // segment: nothing to search.
            let Some(bias) = load_bias(&file, &maps) else { continue };
            let headers = ElfHeaders::read(&opened).unwrap_or_default();
            // The program's own file comes first wherever the libraries are mapped,
            // and memlive's agent last.
            let place = (is_in_agent(path), !headers.is_program(), place);
            let mut each = |sym: &Symbol<'_>| {
                if sym.address == 0 || !sym.name.contains(key.as_str()) {
                    return ControlFlow::Continue(());
                }
                let demangled = demangle(without_version(&sym.name));
                let found = FoundSymbol {
                    name: demangled,
                    addr: bias.wrapping_add(sym.address),
                    size: sym.size,
                    kind: sym.kind,
                    path: path.to_string(),
                };
                if named(&found.name, name) {
                    exact.push((place, found));
                } else if found.name.contains(name) {
                    partial.push((place, found));
                }
                ControlFlow::Continue(())
            };
            for table in tables(opened, headers, Path::new(path), &debug_files) {
                let result = table.and_then(|t| t.for_each_symbol(&mut each));
                if let Err(why) = result {
                    search.skipped.push((path.to_string(), why));
                }
            }
        }
        // What only the agent has by this name comes after what the program has by
        // a name that contains it.
        let of_program = |found: &[(_, FoundSymbol)]| found.iter().any(|(_, f)| !is_in_agent(&f.path));
        search.exact = of_program(&exact) || !exact.is_empty() && !of_program(&partial);
        let mut found = exact;
        if !search.exact {
            found.append(&mut partial);
        }
        found.sort_by_cached_key(|(place, f)| (*place, bare_name(&f.name).len(), f.addr, f.name.clone()));
        search.found = found.into_iter().map(|(_, f)| f).collect();
        // A symbol can be in both the full and the dynamic symbol table.
        search.found.dedup_by(|a, b| a.addr == b.addr && a.name == b.name);
        search.more = search.found.len().saturating_sub(MAX_FOUND);
        search.found.truncate(MAX_FOUND);
        search
    }

    fn names(&self, file: &MappedFile, seen_ns: u64) -> Result<Option<Arc<FileNames>>, String> {
        self.names_of(file, seen_ns)
    }

    fn are_outdated(&self, names: &Arc<FileNames>) -> bool {
        names::are_outdated(names)
    }
}

/// The symbol tables of `file` with these `headers`, which the program has at
/// `path`: its own, and where that does not name all it has, its debug file's.
fn tables(
    file: mapped::MappedFile,
    headers: ElfHeaders,
    path: &Path,
    debug_files: &Places,
) -> Vec<Result<Readable, String>> {
    let file = Rc::new(file);
    let readable = |file: &Rc<_>, headers| Readable::tables_of(file, headers).map_err(|e| e.to_string());
    let mut tables = vec![readable(&file, &headers)];
    if !headers.has_symbols()
        && let Some(found) = debug_files.debug_file(&file, &headers, path).found
    {
        tables.push(readable(&Rc::new(found.file), &found.headers));
    }
    tables
}

/// What to add to an address of `file` to find it in the program: where
/// the program mapped the file's first loaded segment, less where the file
/// says that segment goes. Reads the ELF header and the program headers
/// (64-bit, little-endian: x86-64).
fn load_bias(file: &Path, maps: &[&MappedFile]) -> Option<u64> {
    let mut f = File::open(file).ok()?;
    let mut h = [0u8; 64];
    f.read_exact(&mut h).ok()?;
    if &h[..4] != b"\x7fELF" || h[4] != 2 || h[5] != 1 {
        return None;
    }
    let u16_at = |b: &[u8], at: usize| u16::from_le_bytes([b[at], b[at + 1]]) as usize;
    let u64_at = |b: &[u8], at: usize| u64::from_le_bytes(b[at..at + 8].try_into().expect("8 bytes"));
    let (phoff, size, count) = (u64_at(&h, 32), u16_at(&h, 54), u16_at(&h, 56));
    if size < 56 || count == 0 || count > 4096 {
        return None;
    }
    let mut ph = vec![0u8; size * count];
    f.seek(SeekFrom::Start(phoff)).ok()?;
    f.read_exact(&mut ph).ok()?;
    const PT_LOAD: u32 = 1;
    // The loaded segment with the lowest address: (offset, address).
    let (offset, vaddr) = ph
        .chunks_exact(size)
        .filter(|p| u32::from_le_bytes([p[0], p[1], p[2], p[3]]) == PT_LOAD)
        .map(|p| (u64_at(p, 8), u64_at(p, 16)))
        .min_by_key(|&(_, vaddr)| vaddr)?;
    let page = offset & !0xfff;
    let map = maps.iter().find(|m| m.offset == page)?;
    // The mapping starts at the page holding the segment's first byte.
    Some(map.start.wrapping_sub(vaddr - (offset - page)))
}

#[cfg(test)]
mod tests {
    use mlv_core::symbols::SymbolKind;
    use mlv_testkit::elf::with_sections;
    use mlv_testkit::programs;
    use object::{Object, ObjectSymbol};

    use super::*;

    #[unsafe(no_mangle)]
    #[inline(never)]
    pub extern "C" fn mlv_inspect_test_function(x: u64) -> u64 {
        x.wrapping_mul(3)
    }

    #[unsafe(no_mangle)]
    pub static MLV_INSPECT_TEST_DATA: [u64; 4] = [1, 2, 3, 4];

    #[unsafe(no_mangle)]
    pub static mut MLV_INSPECT_TEST_BSS: [u64; 64] = [0; 64];

    /// Its name contains that of a function of the program that
    /// `programs::split_code` builds.
    #[unsafe(no_mangle)]
    pub extern "C" fn mlv_inspect_test_split_work(x: u64) -> u64 {
        x + 1
    }

    /// The test program's own file mappings, as /proc says.
    fn own_files() -> Vec<MappedFile> {
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        maps.lines()
            .filter_map(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                let path = f.get(5)?;
                if !path.starts_with('/') {
                    return None;
                }
                let (s, e) = f[0].split_once('-')?;
                Some(MappedFile {
                    path: path.to_string(),
                    start: u64::from_str_radix(s, 16).ok()?,
                    end: u64::from_str_radix(e, 16).ok()?,
                    offset: u64::from_str_radix(f[2], 16).ok()?,
                    inode: f[4].parse().ok()?,
                })
            })
            .collect()
    }

    /// A mapping as the interface asks about it.
    fn file_of(m: &mapped::Mapping) -> MappedFile {
        MappedFile { path: m.name().into_owned(), start: m.start, end: m.end, offset: m.offset, inode: m.inode }
    }

    #[test]
    fn functions_and_variables_are_found_where_the_program_has_them() {
        let finder = ElfSymbols::new(None);
        let files = own_files();
        let f = finder.find("mlv_inspect_test_function", &files);
        assert!(f.exact, "{f:?}");
        assert_eq!(f.found.len(), 1, "{f:?}");
        assert_eq!(f.found[0].addr, mlv_inspect_test_function as *const () as u64);
        assert_eq!(f.found[0].kind, SymbolKind::Function);
        assert_eq!(mlv_inspect_test_function(2), 6);
        let data = finder.find("MLV_INSPECT_TEST_DATA", &files);
        assert_eq!(data.found[0].addr, &raw const MLV_INSPECT_TEST_DATA as u64);
        assert_eq!((data.found[0].kind, data.found[0].size), (SymbolKind::Variable, 32));
        // In .bss, which the file holds no bytes of.
        let bss = finder.find("MLV_INSPECT_TEST_BSS", &files);
        assert_eq!(bss.found[0].addr, &raw const MLV_INSPECT_TEST_BSS as u64);
        // A Rust function by its path, demangled.
        let rust = finder.find("demangle::demangle", &files);
        assert!(rust.exact, "{rust:?}");
        assert_eq!(rust.found[0].addr, demangle as *const () as u64);
        // Part of a name finds what contains it, when nothing is named so.
        let part = finder.find("inspect_test_func", &files);
        assert!(!part.exact);
        assert_eq!(part.found.len(), 1);
    }

    /// The functions of a stripped program are found in its debug file, and in the
    /// small symbol table that a distribution may leave it.
    #[test]
    fn functions_of_a_stripped_program_are_found() {
        let (Some(whole), Some(stripped)) = (programs::split_code(), programs::split_code_stripped()) else { return };
        let data = std::fs::read(whole).unwrap();
        let work = object::File::parse(&*data).unwrap().symbol_by_name("split_work").unwrap().address();
        let dir = std::env::temp_dir().join(format!("mlv-inspect-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // Without the link, which leads to the debug file beside the other.
        let bare = with_sections(&std::fs::read(stripped).unwrap(), &[(".gnu_debuglink", None)]);
        let mut table = Vec::new();
        std::io::Read::read_to_end(&mut xz2::read::XzEncoder::new(&data[..], 6), &mut table).unwrap();
        let small = with_sections(&bare, &[(".gnu_debugdata", Some((0, &table)))]);
        let write = |name: &str, contents: &[u8]| {
            let path = dir.join(name);
            std::fs::write(&path, contents).unwrap();
            path
        };
        // A program that has the first pages of the file mapped at `start`.
        let start = 0x5500_0000_0000;
        let find = |path: &Path| {
            let inode = std::os::unix::fs::MetadataExt::ino(&path.metadata().unwrap());
            let path = path.to_str().unwrap().to_string();
            ElfSymbols::new(None)
                .find("split_work", &[MappedFile { path, start, end: start + 0x1000, offset: 0, inode }])
        };
        for path in [Path::new(stripped), &write("small", &small)] {
            let there = find(path);
            let addresses: Vec<u64> = there.found.iter().map(|f| f.addr).collect();
            assert_eq!((addresses, there.exact), (vec![start + work], true), "{}: {there:?}", path.display());
        }
        assert!(find(&write("bare", &bare)).found.is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The functions of a program are found while it runs, though a build has put
    /// another file in its place, or somebody moved its file. The path that memlive
    /// knows is the one from before.
    #[test]
    fn a_program_that_runs_is_searched_wherever_its_file_is() {
        use std::process::{Command, Stdio};
        let Some(built) = programs::leader_exits() else { return };
        let dir = std::env::temp_dir().join(format!("mlv-inspect-own-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let program = dir.join("program");
        // A process of its own copies it: the file would stay open for writing in
        // what other tests start meanwhile, and could not be executed until then.
        let copy = |from: &str| assert!(Command::new("cp").arg(from).arg(&program).status().unwrap().success());
        copy(built);
        let mut child = Command::new(&program).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        let mut line = String::new();
        std::io::BufRead::read_line(&mut std::io::BufReader::new(child.stdout.as_mut().unwrap()), &mut line).unwrap();
        let maps = mapped::read(child.id()).unwrap();
        let own = |m: &&mapped::Mapping| m.is_file() && m.path() == program;
        let files: Vec<MappedFile> = maps.iter().filter(own).map(file_of).collect();
        let finder = ElfSymbols::of_process(child.id());
        let main = || finder.find("main", &files).found.iter().map(|f| f.addr).collect::<Vec<u64>>();
        let before = main();
        assert_eq!(before.len(), 1);
        std::fs::rename(&program, dir.join("old")).unwrap();
        let moved = main();
        copy("/bin/sh");
        let replaced = main();
        std::fs::remove_file(dir.join("old")).unwrap();
        let deleted = main();
        let _ = (child.kill(), child.wait());
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!([moved, replaced, deleted], [before.clone(), before.clone(), before]);
    }

    /// The first match is what `g` goes to: one of the program's own file before
    /// those of the libraries, which are mapped below it when the stack has no
    /// limit. memlive's agent is mapped among them, and has functions of names as
    /// common as `visit`.
    #[test]
    fn the_best_match_comes_first() {
        let Some(built) = programs::split_code() else { return };
        let data = std::fs::read(built).unwrap();
        let work = object::File::parse(&*data).unwrap().symbol_by_name("split_work").unwrap().address();
        let dir = std::env::temp_dir().join(format!("mlv-inspect-best-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // The same file as a library: with the type of one, and without the flag
        // that marks a program in its dynamic section (`DT_FLAGS_1`).
        let mut as_library = data.clone();
        as_library[16] = 3;
        for at in (0..data.len() - 16).step_by(8) {
            if data[at..at + 8] == 0x6fff_fffb_u64.to_le_bytes() {
                as_library[at + 8..at + 16].fill(0);
            }
        }
        let mapped = |name: &str, start: u64| {
            let path = dir.join(name);
            std::fs::write(&path, if name == "b" { &data } else { &as_library }).unwrap();
            let inode = std::os::unix::fs::MetadataExt::ino(&path.metadata().unwrap());
            MappedFile { path: path.to_str().unwrap().to_string(), start, end: start + 0x1000, offset: 0, inode }
        };
        let (agent, below, program, above) = (0x1000_0000, 0x2000_0000_0000, 0x5500_0000_0000, 0x7f00_0000_0000);
        let mut files = vec![
            mapped("libmlv_agent.so.1", agent),
            mapped("c.so", below),
            mapped("b", program),
            mapped("a.so", above),
        ];
        let finder = ElfSymbols::new(None);
        let find = |files: &[MappedFile]| {
            let found = finder.find("split_work", files);
            (found.found.iter().map(|f| f.addr).collect::<Vec<u64>>(), found.exact)
        };
        let everywhere = find(&files);
        files.truncate(1);
        let in_agent_alone = find(&files);
        // The program has a longer name with this one in it. The files that other
        // tests map meanwhile can have this very name.
        let these_tests = std::env::current_exe().unwrap();
        files.extend(own_files().into_iter().filter(|f| Path::new(&f.path) == these_tests));
        let (part_of_a_name, exact) = find(&files);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(everywhere, (vec![program + work, below + work, above + work, agent + work], true));
        assert_eq!(in_agent_alone, (vec![agent + work], true));
        let longer = mlv_inspect_test_split_work as *const () as u64;
        assert_eq!(mlv_inspect_test_split_work(1), 2);
        // The agent's file has a part of this function under a longer name too.
        assert!(!exact && part_of_a_name.starts_with(&[longer, agent + work]), "{part_of_a_name:x?}");
        // Of one file, the shortest name is the closest: these tests have many.
        let names = finder.find("inspect::tests", &own_files()).found;
        let lengths: Vec<usize> = names.iter().map(|f| bare_name(&f.name).len()).collect();
        assert!(lengths.len() > 2 && lengths.is_sorted(), "{names:?}");
    }

    #[test]
    fn a_file_rebuilt_since_it_was_mapped_is_not_searched() {
        let mut files = own_files();
        files.iter_mut().for_each(|f| f.inode += 1);
        let f = ElfSymbols::new(None).find("mlv_inspect_test_function", &files);
        assert!(f.found.is_empty());
        assert!(f.skipped.iter().any(|(_, why)| why == mapped::ANOTHER_FILE), "{f:?}");
    }
}
