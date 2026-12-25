//! What the headers of a program's or library's file say: its sections, its
//! build ID, and at which addresses its parts are loaded.
//!
//! They are read a piece at a time from a file that may be damaged, or made to
//! mislead. Every offset and count is held to what the file can have, and a
//! section that reaches past the file's end is taken to have no contents.

use std::io::{self, Read};

use mlv_core::names::Load;
use mlv_core::pages::PAGE_SIZE;

use crate::corefile::elf::{build_id_in, program_headers, u16_at, u32_at, u64_at};
use crate::mapped::MappedFile;

/// The sizes of a section's header and of a segment's.
const SECTION_HEADER: usize = 64;
const SEGMENT_HEADER: usize = 56;

/// The names of the sections, read at most: a program's take a few hundred
/// bytes.
const MAX_NAMES: u64 = 4 << 20;

/// What is read of a dynamic section at most: it takes a few hundred bytes.
const MAX_DYNAMIC: u64 = 64 << 10;

/// The type of a program built for a fixed address.
const ET_EXEC: u16 = 2;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_NOTE: u32 = 4;
/// An entry of the dynamic section, and the flag in it that a program has which
/// can be loaded at any address.
const DT_FLAGS_1: u64 = 0x6fff_fffb;
const DF_1_PIE: u64 = 0x800_0000;
const PF_W: u32 = 2;
const SHT_NOTE: u32 = 7;
const SHT_NOBITS: u32 = 8;

/// The flag of a section that is loaded into memory, and of one that each thread has
/// for itself.
const SHF_ALLOC: u64 = 2;
const SHF_TLS: u64 = 0x400;

/// The flag of a section whose contents are compressed.
const SHF_COMPRESSED: u64 = 0x800;

/// A section of an ELF file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Section {
    pub name: String,
    /// Its `sh_type`.
    pub kind: u32,
    pub offset: u64,
    /// The bytes it has in the file: none where the file only says where it
    /// goes, as a file of debug information does of the program's code.
    pub size: u64,
    /// Its contents are compressed, behind a header that says how.
    pub compressed: bool,
    /// Where it is loaded, `[start, end)` as the file counts addresses, if it is.
    pub loaded: Option<(u64, u64)>,
}

/// Where a program has the data of a file that it has loaded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Loaded {
    /// What to add to an address in the file to find it in the program.
    pub bias: u64,
    /// The memory that holds the file's data, and what starts as zeros: whole
    /// pages, `[start, end)`.
    pub data: Vec<(u64, u64)>,
}

/// Whether `file` is a program or a library of 32 bits.
pub fn of_32_bits(file: &MappedFile) -> bool {
    let mut head = [0; 5];
    file.read_at(0, &mut head).is_ok_and(|n| n == head.len()) && head == *b"\x7fELF\x01"
}

/// The headers of a 64-bit, little-endian ELF file.
#[derive(Clone, Debug, Default)]
pub struct ElfHeaders {
    /// The file's first 64 bytes.
    header: Vec<u8>,
    sections: Vec<Section>,
    loads: Vec<Load>,
    build_id: Option<Vec<u8>>,
    program: bool,
}

impl ElfHeaders {
    /// Reads them; `None` for a file of another kind.
    pub fn read(file: &MappedFile) -> Option<ElfHeaders> {
        let read = |at: u64, buf: &mut [u8]| file.read_at(at, buf).is_ok_and(|n| n == buf.len());
        let mut header = vec![0; 64];
        if !read(0, &mut header) || &header[..4] != b"\x7fELF" || header[4] != 2 || header[5] != 1 {
            return None;
        }
        let sections = sections(&read, &header, file.size()).unwrap_or_default();
        let segments = program_headers(&read).unwrap_or_default();
        let segments = segments.as_chunks::<SEGMENT_HEADER>().0;
        let of_kind = |kind| segments.iter().filter(move |p| u32_at(*p, 0) == kind);
        let loads = of_kind(PT_LOAD).map(|p| Load {
            offset: u64_at(p, 8),
            size: u64_at(p, 32),
            address: u64_at(p, 16),
            memory: u64_at(p, 40),
            write: u32_at(p, 4) & PF_W != 0,
        });
        // A file of debug information keeps the note as a section, whatever its
        // program headers say.
        let build_id = (sections.iter().filter(|s| s.kind == SHT_NOTE))
            .find_map(|s| build_id_in(&read, s.offset, s.size, 4))
            .or_else(|| of_kind(PT_NOTE).find_map(|p| build_id_in(&read, u64_at(p, 8), u64_at(p, 32), u64_at(p, 48))));
        let has_program_flag = |p: &[u8; SEGMENT_HEADER]| {
            let mut entries = vec![0; u64_at(p, 32).min(MAX_DYNAMIC) as usize];
            read(u64_at(p, 8), &mut entries)
                && (entries.as_chunks::<16>().0.iter())
                    .any(|e| u64_at(e, 0) == DT_FLAGS_1 && u64_at(e, 8) & DF_1_PIE != 0)
        };
        let program = u16_at(&header, 16) == ET_EXEC || of_kind(PT_DYNAMIC).any(has_program_flag);
        Some(ElfHeaders { loads: loads.collect(), build_id, program, sections, header })
    }

    /// Whether the file is a program and not a library. A program that can be
    /// loaded at any address has the type of a library, and libc can be started
    /// like a program, so neither the type nor the loader it names tells.
    pub fn is_program(&self) -> bool {
        self.program
    }

    /// The file's first 64 bytes, its header.
    pub fn header(&self) -> &[u8] {
        &self.header
    }

    pub fn build_id(&self) -> Option<&[u8]> {
        self.build_id.as_deref()
    }

    pub fn sections(&self) -> &[Section] {
        &self.sections
    }

    /// The parts of the file that are loaded into memory.
    pub fn loads(&self) -> &[Load] {
        &self.loads
    }

    /// Whether one of the sections that are loaded has all of `[start, end)`. The
    /// others count addresses from 0, as libc's warnings for the linker do, and
    /// what is there in the program is something else.
    pub fn is_loaded(&self, start: u64, end: u64) -> bool {
        self.sections.iter().filter_map(|s| s.loaded).any(|(from, to)| from <= start && end <= to)
    }

    /// The section named `name`, if it has contents in the file.
    pub fn section(&self, name: &str) -> Option<&Section> {
        self.sections.iter().find(|s| s.name == name && s.size > 0)
    }

    /// Whether the file has debug information.
    pub fn has_debug_information(&self) -> bool {
        self.section(".debug_info").or_else(|| self.section(".zdebug_info")).is_some()
    }

    /// Whether the file has the symbol table that names every function, which
    /// stripping removes.
    pub fn has_symbols(&self) -> bool {
        self.section(".symtab").is_some()
    }

    /// The small symbol table that Fedora and its kin leave in stripped files: an
    /// ELF file of its own, compressed whole. Nothing for a file that has the
    /// full one.
    pub fn small_table(&self) -> Option<&Section> {
        self.section(".gnu_debugdata").filter(|_| !self.has_symbols())
    }

    pub fn has_small_table(&self) -> bool {
        self.small_table().is_some()
    }

    /// The address at which the byte at `offset` of the file is loaded, as the
    /// file counts addresses.
    pub fn address_of(&self, offset: u64) -> Option<u64> {
        let load = self.loads.iter().find(|l| offset.checked_sub(l.offset).is_some_and(|at| at < l.size))?;
        load.address.checked_add(offset - load.offset)
    }

    /// The offset in the file of the byte that is loaded at `address`, as the file counts
    /// addresses.
    pub fn offset_of(&self, address: u64) -> Option<u64> {
        let load = self.loads.iter().find(|l| address.checked_sub(l.address).is_some_and(|at| at < l.size))?;
        load.offset.checked_add(address - load.address)
    }

    /// Where the program has the file's data, for each time that it has loaded the
    /// file. `maps` are its mappings of the file: where each starts and ends, and
    /// at which offset of the file. A place counts only if all of the data is
    /// mapped as the file says.
    pub fn loaded(&self, maps: &[(u64, u64, u64)]) -> Vec<Loaded> {
        let page = |at: u64| at & !(PAGE_SIZE - 1);
        let Some(first) = self.loads.iter().min_by_key(|l| l.address) else { return Vec::new() };
        let data: Vec<&Load> = self.loads.iter().filter(|l| l.write && l.memory > 0).collect();
        let at = |bias: u64| {
            let is_mapped = |l: &&Load| {
                let start = bias.wrapping_add(page(l.address));
                let there = |&(from, to, offset): &(u64, u64, u64)| {
                    (from..to).contains(&start) && offset.checked_add(start - from) == Some(page(l.offset))
                };
                l.size == 0 || maps.iter().any(there)
            };
            let range = |l: &&Load| {
                let start = bias.wrapping_add(page(l.address));
                let end = bias.checked_add(l.address)?.checked_add(l.memory)?.checked_next_multiple_of(PAGE_SIZE)?;
                (start < end).then_some((start, end))
            };
            data.iter().all(is_mapped).then_some(())?;
            Some(Loaded { bias, data: data.iter().map(range).collect::<Option<_>>()? })
        };
        let starts = maps.iter().filter(|m| m.2 == page(first.offset));
        starts.filter_map(|m| at(m.0.wrapping_sub(page(first.address)))).collect()
    }
}

/// The sections of a file of `len` bytes, read through `read`.
fn sections(read: &dyn Fn(u64, &mut [u8]) -> bool, header: &[u8], len: u64) -> Option<Vec<Section>> {
    let (table, size) = (u64_at(header, 40), u16_at(header, 58) as usize);
    let (count, names) = (u16_at(header, 60) as usize, u16_at(header, 62) as usize);
    if size != SECTION_HEADER || table == 0 || names >= count {
        return None;
    }
    let mut headers = vec![0; count * SECTION_HEADER];
    if !read(table, &mut headers) {
        return None;
    }
    let headers = headers.as_chunks::<SECTION_HEADER>().0;
    let extent = |h: &[u8; SECTION_HEADER]| {
        let (offset, size) = (u64_at(h, 24), u64_at(h, 32));
        let inside = offset.checked_add(size).is_some_and(|end| end <= len);
        (offset, if inside && u32_at(h, 4) != SHT_NOBITS { size } else { 0 })
    };
    let (at, size) = extent(&headers[names]);
    let mut text = vec![0; size.min(MAX_NAMES) as usize];
    if !read(at, &mut text) {
        return None;
    }
    let name = |at: usize| {
        let rest = text.get(at..).unwrap_or_default();
        let end = rest.iter().position(|&b| b == 0).unwrap_or(0);
        String::from_utf8_lossy(&rest[..end]).into_owned()
    };
    let section = |h: &[u8; SECTION_HEADER]| {
        let (kind, flags) = (u32_at(h, 4), u64_at(h, 8));
        let (offset, size) = extent(h);
        // The zeros of the threads' own variables are at addresses of what follows.
        let is_loaded = flags & SHF_ALLOC != 0 && !(flags & SHF_TLS != 0 && kind == SHT_NOBITS);
        let loaded = u64_at(h, 16).checked_add(u64_at(h, 32)).filter(|_| is_loaded).map(|end| (u64_at(h, 16), end));
        let compressed = flags & SHF_COMPRESSED != 0;
        Section { name: name(u32_at(h, 0) as usize), kind, offset, size, compressed, loaded }
    };
    Some(headers.iter().map(section).collect())
}

/// The contents of a section, read from the file as they are asked for.
pub struct Contents<'a> {
    file: &'a MappedFile,
    at: u64,
    left: u64,
}

impl<'a> Contents<'a> {
    pub fn of(section: &Section, file: &'a MappedFile) -> Contents<'a> {
        Contents { file, at: section.offset, left: section.size }
    }
}

impl Read for Contents<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let want = usize::try_from(self.left).unwrap_or(usize::MAX).min(buf.len());
        let n = self.file.read_at(self.at, &mut buf[..want])?;
        (self.at, self.left) = (self.at + n as u64, self.left - n as u64);
        Ok(n)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::fs::File;
    use std::io::Write;

    use mlv_testkit::programs;
    use proptest::prelude::*;

    use super::*;

    /// A file with these `contents`.
    pub(crate) fn file_of(contents: &[u8]) -> MappedFile {
        // SAFETY: a valid name; the descriptor is checked by what follows.
        let fd = unsafe { libc::memfd_create(c"mlv-elffile".as_ptr(), libc::MFD_CLOEXEC) };
        // SAFETY: the descriptor is new, and owned by nobody else.
        let mut file: File = unsafe { std::os::fd::FromRawFd::from_raw_fd(fd) };
        file.write_all(contents).unwrap();
        MappedFile::of(file).unwrap()
    }

    fn headers_of(contents: &[u8]) -> Option<ElfHeaders> {
        ElfHeaders::read(&file_of(contents))
    }

    /// Stripping takes the symbol table and the debug information out of a
    /// program, and leaves its build ID, which its debug file has too.
    #[test]
    fn headers_tell_a_stripped_program_from_its_debug_file() {
        let (Some(whole), Some(stripped)) = (programs::split_code(), programs::split_code_stripped()) else { return };
        let read = |path: &str| headers_of(&std::fs::read(path).unwrap()).expect("an ELF file");
        let (whole, stripped, debug) = (read(whole), read(stripped), read(&format!("{stripped}.debug")));
        assert_eq!([&whole, &stripped, &debug].map(|h| h.has_symbols()), [true, false, true]);
        assert_eq!([&whole, &stripped, &debug].map(|h| h.has_debug_information()), [true, false, true]);
        assert!(whole.build_id().is_some_and(|id| id.len() >= 16));
        assert_eq!((stripped.build_id(), debug.build_id()), (whole.build_id(), whole.build_id()));
        // The debug file says where the code goes, and has none of it.
        assert!(stripped.section(".text").is_some() && debug.section(".text").is_none());
        let text = stripped.section(".text").unwrap().offset;
        assert!(stripped.address_of(text).is_some_and(|a| Some(a) == whole.address_of(text)));
        assert_eq!(stripped.address_of(u64::MAX), None);
        assert_eq!(whole.address_of(text).and_then(|address| whole.offset_of(address)), Some(text));
        assert_eq!(whole.offset_of(u64::MAX), None);
        // It has the code's addresses too. What says who compiled the code has none.
        let code = whole.section(".text").unwrap().loaded.unwrap();
        assert_eq!(debug.sections().iter().find(|s| s.name == ".text").unwrap().loaded, Some(code));
        assert!([&whole, &stripped, &debug].iter().all(|h| h.is_loaded(code.0, code.1)));
        assert!(!whole.is_loaded(code.0, code.1 + 1) && !whole.is_loaded(0, 16));
        assert_eq!(whole.section(".comment").unwrap().loaded, None);
        assert!(headers_of(b"#!/bin/sh\nexit 0\n").is_none());
    }

    #[test]
    fn a_program_is_told_from_a_library() {
        let Some(path) = programs::split_code() else { return };
        let mut contents = std::fs::read(path).unwrap();
        let is_program = |contents: &[u8]| headers_of(contents).expect("an ELF file").is_program();
        assert!(is_program(&contents));
        // The type of a library, and without the flag.
        contents[16] = 3;
        let entry = DT_FLAGS_1.to_le_bytes();
        for at in (0..contents.len() - 16).step_by(8) {
            if contents[at..at + 8] == entry {
                contents[at + 8..at + 16].fill(0);
            }
        }
        assert!(!is_program(&contents));
        contents[16] = ET_EXEC as u8;
        assert!(is_program(&contents), "built for a fixed address");
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        let libc = maps.lines().filter_map(|l| l.split_whitespace().nth(5)).find(|path| path.contains("/libc.so"));
        if let Some(libc) = libc {
            assert!(!is_program(&std::fs::read(libc).unwrap()), "libc, which names a loader too");
        }
    }

    /// A program can have loaded a file twice, and each time the data is found by
    /// where all of it lies. In a small file, the data starts in the page that the
    /// code does, so that two mappings begin at the same offset: the second of them
    /// is no other copy.
    #[test]
    fn data_is_found_wherever_the_file_is_loaded() {
        let load = |offset, size, address, memory, write| Load { offset, size, address, memory, write };
        let loads = vec![load(0, 0xa00, 0x40_0000, 0xa00, false), load(0xe10, 0x1f0, 0x40_1e10, 0x1300, true)];
        let headers = ElfHeaders { loads, ..ElfHeaders::default() };
        let maps = |by: u64| [(by + 0x40_0000, by + 0x40_1000, 0), (by + 0x40_1000, by + 0x40_2000, 0)];
        let there = |bias: u64| Loaded { bias, data: vec![(bias + 0x40_1000, bias + 0x40_4000)] };
        assert_eq!(headers.loaded(&maps(0)), [there(0)]);
        let (twice, far) = ([maps(0), maps(0x7f00_0000_0000)].concat(), 0x7f00_0000_0000);
        assert_eq!(headers.loaded(&twice), [there(0), there(far)]);
        // Not without its data, nor where another part of the file is mapped there.
        assert_eq!(headers.loaded(&maps(0)[..1]), []);
        assert_eq!(headers.loaded(&[maps(0)[0], (0x40_1000, 0x40_2000, 0x1000)]), []);
        // What reaches past the last address is no data.
        let loads = vec![load(0, 0x10, 0, u64::MAX, true)];
        assert_eq!(ElfHeaders { loads, ..ElfHeaders::default() }.loaded(&[(0x1000, 0x2000, 0)]), []);
    }

    proptest! {
        /// However the headers are damaged, no section reaches past the end.
        #[test]
        fn damaged_headers_give_no_section_outside_the_file(
            damage in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..40),
        ) {
            let Some(path) = programs::split_code_stripped() else { return Ok(()) };
            let mut contents = std::fs::read(path).unwrap();
            let len = contents.len();
            // The ELF header and the program headers, and the table of the sections, which comes last.
            let table = u64_at(&contents, 40) as usize;
            let places: Vec<usize> = (4..64 + 56 * 13).chain(table..len).collect();
            for (at, byte) in damage {
                contents[places[at.index(places.len())]] = byte;
            }
            let Some(headers) = headers_of(&contents) else { return Ok(()) };
            for s in headers.sections() {
                prop_assert!(s.size == 0 || s.offset.checked_add(s.size).is_some_and(|end| end <= len as u64), "{s:?}");
            }
        }
    }
}
