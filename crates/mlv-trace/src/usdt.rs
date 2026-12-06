//! USDT probes (statically defined tracing points, in SystemTap's format):
//! finding them in a program's files, so that uprobes can be put on them.
//!
//! A probe is a `nop` instruction in the code, and a note in the
//! `.note.stapsdt` section of the file that says where it is: its address,
//! the provider and probe names, and where its arguments are (for example
//! `8@%rdi`). `include/memlive.h` puts such probes into a program for each
//! annotation, so that memlive sees them when it attaches, where the preload
//! agent is not there to receive the calls.
//!
//! Only 64-bit little-endian ELF files are read, which is what x86-64 and
//! aarch64 Linux use.

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::path::Path;

/// One probe of a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probe {
    pub provider: String,
    pub name: String,
    /// Where its arguments are, as the note says (`8@%rdi 8@%rsi`).
    pub args: String,
    /// The probe's offset in the file, where a uprobe goes.
    pub offset: u64,
}

const NT_STAPSDT: u32 = 3;
const PT_LOAD: u32 = 1;

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().expect("2 bytes"))
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("4 bytes"))
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("8 bytes"))
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_string())
}

fn read(file: &File, offset: u64, len: u64) -> io::Result<Vec<u8>> {
    // Section tables and note sections are small; refuse what is not, and
    // what the headers place past the end of the file: the lengths are the
    // file's to give, and nothing is allocated for them that the file does
    // not hold.
    if len > 64 << 20 {
        return Err(invalid("a section larger than 64 MiB"));
    }
    let size = file.metadata()?.len();
    if offset.checked_add(len).is_none_or(|end| end > size) {
        return Err(invalid("a section past the end of the file"));
    }
    let mut buf = vec![0u8; len as usize];
    file.read_exact_at(&mut buf, offset)?;
    Ok(buf)
}

/// The USDT probes of the ELF file at `path` (none if it has no probe
/// notes, or is not a 64-bit little-endian ELF file).
pub fn probes(path: &Path) -> io::Result<Vec<Probe>> {
    let file = File::open(path)?;
    let h = read(&file, 0, 64)?;
    if &h[0..4] != b"\x7fELF" || h[4] != 2 || h[5] != 1 {
        return Ok(Vec::new());
    }
    let (phoff, shoff) = (u64_at(&h, 0x20), u64_at(&h, 0x28));
    let (phentsize, phnum) = (u16_at(&h, 0x36) as u64, u16_at(&h, 0x38) as u64);
    let (shentsize, shnum, shstrndx) = (u16_at(&h, 0x3a) as u64, u16_at(&h, 0x3c) as u64, u16_at(&h, 0x3e) as u64);
    if shentsize < 64 || phentsize < 56 || shstrndx >= shnum {
        return Ok(Vec::new());
    }
    let sections = read(&file, shoff, shentsize * shnum)?;
    let section = |i: u64| &sections[(i * shentsize) as usize..((i + 1) * shentsize) as usize];
    let strtab = section(shstrndx);
    let names = read(&file, u64_at(strtab, 24), u64_at(strtab, 32))?;
    let name_of = |s: &[u8]| -> &[u8] {
        let at = u32_at(s, 0) as usize;
        let rest = names.get(at..).unwrap_or(&[]);
        &rest[..rest.iter().position(|&c| c == 0).unwrap_or(rest.len())]
    };
    let find = |want: &[u8]| (0..shnum).map(section).find(|s| name_of(s) == want);
    let Some(notes) = find(b".note.stapsdt") else { return Ok(Vec::new()) };
    // Where the probes' base section ended up, against where the notes
    // think it is (they differ only in prelinked files).
    let base_addr = find(b".stapsdt.base").map(|s| u64_at(s, 16));
    let segments = read(&file, phoff, phentsize * phnum)?;
    let loads: Vec<(u64, u64, u64)> = (0..phnum)
        .map(|i| &segments[(i * phentsize) as usize..])
        .filter(|p| u32_at(p, 0) == PT_LOAD)
        .map(|p| (u64_at(p, 16), u64_at(p, 32), u64_at(p, 8))) // (vaddr, filesz, offset)
        .collect();
    let data = read(&file, u64_at(notes, 24), u64_at(notes, 32))?;
    let mut out = Vec::new();
    let mut at = 0usize;
    while at + 12 <= data.len() {
        let (namesz, descsz, kind) =
            (u32_at(&data, at) as usize, u32_at(&data, at + 4) as usize, u32_at(&data, at + 8));
        let name_at = at + 12;
        let desc_at = name_at + namesz.next_multiple_of(4);
        let next = desc_at + descsz.next_multiple_of(4);
        if next > data.len() {
            break;
        }
        if kind == NT_STAPSDT && &data[name_at..name_at + namesz] == b"stapsdt\0" && descsz >= 24 {
            let desc = &data[desc_at..desc_at + descsz];
            let mut pc = u64_at(desc, 0);
            let base = u64_at(desc, 8);
            if let Some(actual) = base_addr
                && base != 0
            {
                pc = pc.wrapping_add(actual).wrapping_sub(base);
            }
            let mut strings = desc[24..].split(|&c| c == 0).map(|s| String::from_utf8_lossy(s).into_owned());
            let (provider, name, args) = (
                strings.next().unwrap_or_default(),
                strings.next().unwrap_or_default(),
                strings.next().unwrap_or_default(),
            );
            if let Some(&(vaddr, _, offset)) = loads.iter().find(|&&(v, size, _)| pc >= v && pc - v < size)
                && let Some(offset) = (pc - vaddr).checked_add(offset)
            {
                out.push(Probe { provider, name, args, offset });
            }
        }
        at = next;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_without_probes_have_none() {
        assert_eq!(probes(&std::env::current_exe().unwrap()).unwrap(), Vec::new());
    }
}
