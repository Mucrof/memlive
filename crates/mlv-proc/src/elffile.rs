//! What the headers of a program's or library's file say: its sections, its
//! build ID, and at which addresses its parts are loaded.
//!
//! They are read a piece at a time from a file that may be damaged, or made to
//! mislead. Every offset and count is held to what the file can have, and a
//! section that reaches past the file's end is taken to have no contents.

use std::io::{self, Read};

use crate::corefile::elf::{build_id_in, program_headers, u16_at, u32_at, u64_at};
use crate::mapped::MappedFile;

/// The sizes of a section's header and of a segment's.
const SECTION_HEADER: usize = 64;
const SEGMENT_HEADER: usize = 56;

/// The names of the sections, read at most: a program's take a few hundred
/// bytes.
const MAX_NAMES: u64 = 4 << 20;

const PT_LOAD: u32 = 1;
const PT_NOTE: u32 = 4;
const SHT_NOTE: u32 = 7;
const SHT_NOBITS: u32 = 8;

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
}

/// A part of the file that is loaded into memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Load {
    offset: u64,
    size: u64,
    address: u64,
}

/// The headers of a 64-bit, little-endian ELF file.
#[derive(Clone, Debug, Default)]
pub struct ElfHeaders {
    /// The file's first 64 bytes.
    header: Vec<u8>,
    sections: Vec<Section>,
    loads: Vec<Load>,
    build_id: Option<Vec<u8>>,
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
        let loads =
            of_kind(PT_LOAD).map(|p| Load { offset: u64_at(p, 8), size: u64_at(p, 32), address: u64_at(p, 16) });
        // A file of debug information keeps the note as a section, whatever its
        // program headers say.
        let build_id = (sections.iter().filter(|s| s.kind == SHT_NOTE))
            .find_map(|s| build_id_in(&read, s.offset, s.size, 4))
            .or_else(|| of_kind(PT_NOTE).find_map(|p| build_id_in(&read, u64_at(p, 8), u64_at(p, 32), u64_at(p, 48))));
        Some(ElfHeaders { loads: loads.collect(), build_id, sections, header })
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
        let (offset, size) = extent(h);
        let compressed = u64_at(h, 8) & SHF_COMPRESSED != 0;
        Section { name: name(u32_at(h, 0) as usize), kind: u32_at(h, 4), offset, size, compressed }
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
mod tests {
    use std::fs::File;
    use std::io::Write;

    use mlv_testkit::programs;
    use proptest::prelude::*;

    use super::*;

    fn headers_of(contents: &[u8]) -> Option<ElfHeaders> {
        // SAFETY: a valid name; the descriptor is checked by what follows.
        let fd = unsafe { libc::memfd_create(c"mlv-elffile".as_ptr(), libc::MFD_CLOEXEC) };
        // SAFETY: the descriptor is new, and owned by nobody else.
        let mut file: File = unsafe { std::os::fd::FromRawFd::from_raw_fd(fd) };
        file.write_all(contents).unwrap();
        ElfHeaders::read(&MappedFile::of(file).unwrap())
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
        assert!(headers_of(b"#!/bin/sh\nexit 0\n").is_none());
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
