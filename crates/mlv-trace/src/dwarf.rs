//! What memlive reads of debug information itself, beside blazesym: names that a
//! debug file leaves to another, and whether blazesym can read it at all.
//!
//! dwz moves what the debug files of a package have in common into one more
//! file. Of a function inlined in several of its programs, the description is
//! there, with the name, and each program's debug file has references to it.
//! blazesym reads that file's strings and follows no such reference: it says
//! where a call was inlined, and gives an empty name. The names are found here,
//! by reading the description of the code at the address once more.

use std::cell::OnceCell;
use std::convert::Infallible;
use std::ops::Range;

use gimli::{AttributeValue, DebugInfoOffset, LittleEndian, SectionId};
use memmap2::Mmap;
use mlv_core::SourceLine;
use mlv_core::fault::contained;
use mlv_proc::elffile::ElfHeaders;
use mlv_proc::mapped::MappedFile;

use crate::demangle::demangle;

type Slice<'a> = gimli::EndianSlice<'a, LittleEndian>;
type Dwarf<'a> = gimli::Dwarf<Slice<'a>>;
type Unit<'a> = gimli::Unit<Slice<'a>>;
type Entry<'a> = gimli::DebuggingInformationEntry<Slice<'a>>;

/// References followed from one description to the next at most: a program's
/// take one or two, and a damaged file's could lead back to where they began.
const MAX_REFERENCES: u32 = 16;

/// Entries within one another at most. A program's functions, blocks and inlined
/// functions nest a few dozen deep.
const MAX_DEPTH: isize = 500;

/// The debug information of a file, nothing of it compressed.
pub(crate) struct Information {
    map: Mmap,
    headers: ElfHeaders,
}

impl Information {
    pub(crate) fn of(file: &MappedFile) -> Option<Information> {
        let headers = ElfHeaders::read(file)?;
        // SAFETY: the mapping is read-only and lives as long as what is read
        // through it. Who may write the file can change it meanwhile: what is
        // read is checked as it is read, and nothing relies on reading the same
        // twice.
        let map = unsafe { Mmap::map(file.file()) }.ok()?;
        Some(Information { map, headers })
    }

    fn section(&self, id: SectionId) -> Slice<'_> {
        let section = self.headers.section(id.name()).filter(|s| !s.compressed);
        let bytes = section.and_then(|s| self.map.get(s.offset as usize..(s.offset + s.size) as usize));
        Slice::new(bytes.unwrap_or_default(), LittleEndian)
    }

    fn dwarf(&self) -> Dwarf<'_> {
        let Ok(dwarf) = gimli::Dwarf::load(|id| Ok::<_, Infallible>(self.section(id)));
        dwarf
    }

    /// Whether its entries nest deeper than a program's do. blazesym calls itself
    /// for each function inlined in another: a file made for it would use up the
    /// thread's stack, which ends memlive.
    pub(crate) fn nests_too_deep(&self) -> bool {
        let dwarf = self.dwarf();
        let mut headers = dwarf.units();
        while let Ok(Some(header)) = headers.next() {
            let Ok(abbreviations) = dwarf.abbreviations(&header) else { continue };
            let Ok(mut entries) = header.entries_raw(&abbreviations, None) else { continue };
            while !entries.is_empty() {
                if entries.next_depth() > MAX_DEPTH {
                    return true;
                }
                match entries.read_abbreviation() {
                    Ok(Some(entry)) if entries.skip_attributes(entry.attributes()).is_err() => break,
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        }
        false
    }
}

/// The names of a debug file that are in the file it shares parts with.
pub(crate) struct SharedNames {
    own: Information,
    shared: Information,
    /// The addresses of the code of each unit of the debug file.
    units: OnceCell<Vec<(Range<u64>, DebugInfoOffset)>>,
}

impl SharedNames {
    pub(crate) fn new(own: Information, shared: &MappedFile) -> Option<SharedNames> {
        Some(SharedNames { own, shared: Information::of(shared)?, units: OnceCell::new() })
    }

    /// Gives names to those of `lines` that have none: the functions inlined at
    /// `address`, innermost first, then the function there.
    pub(crate) fn fill(&self, address: u64, lines: &mut [SourceLine]) {
        let Ok(Some(names)) = contained(|| self.names_at(address)) else { return };
        if names.len() != lines.len() {
            return;
        }
        for (line, name) in lines.iter_mut().rev().zip(names) {
            if line.function.is_empty()
                && let Some(name) = name
            {
                line.function = demangle(&name).into();
            }
        }
    }

    /// The name of the function at `address`, and of those inlined there,
    /// outermost first.
    fn names_at(&self, address: u64) -> Option<Vec<Option<String>>> {
        let Ok(shared) = gimli::Dwarf::load(|id| Ok::<_, Infallible>(self.shared.section(id)));
        let mut dwarf = self.own.dwarf();
        dwarf.set_sup(shared);
        let units = self.units.get_or_init(|| units(&dwarf));
        let there = units.iter().filter(|(code, _)| code.contains(&address));
        there.filter_map(|&(_, at)| names_in(&dwarf, at, address).ok().flatten()).next()
    }
}

/// The units of `dwarf` that have code, by its addresses.
fn units(dwarf: &Dwarf) -> Vec<(Range<u64>, DebugInfoOffset)> {
    let mut out = Vec::new();
    let mut headers = dwarf.units();
    while let Ok(Some(header)) = headers.next() {
        let Some(at) = header.debug_info_offset() else { continue };
        let Ok(unit) = dwarf.unit(header) else { continue };
        let Ok(mut ranges) = dwarf.unit_ranges(&unit) else { continue };
        while let Ok(Some(range)) = ranges.next() {
            out.push((range.begin..range.end, at));
        }
    }
    out
}

/// What [`SharedNames::names_at`] gives, if the unit at `at` has the function.
fn names_in<'a>(dwarf: &Dwarf<'a>, at: DebugInfoOffset, address: u64) -> gimli::Result<Option<Vec<Option<String>>>> {
    let unit = dwarf.unit(dwarf.unit_header(at)?)?;
    let holds = |entry: &Entry<'a>| -> gimli::Result<bool> {
        let mut ranges = dwarf.die_ranges(&unit, entry)?;
        while let Some(range) = ranges.next()? {
            if (range.begin..range.end).contains(&address) {
                return Ok(true);
            }
        }
        Ok(false)
    };
    // The function at the address, and how deep it is among the entries.
    let mut function = None;
    let mut names = Vec::new();
    let mut entries = unit.entries();
    while let Some(entry) = entries.next_dfs()? {
        if function.is_some_and(|depth| entry.depth() <= depth) {
            break;
        }
        match entry.tag() {
            // One function can be within another.
            gimli::DW_TAG_subprogram if holds(entry)? => {
                function = Some(entry.depth());
                names = vec![name(dwarf, &unit, entry, MAX_REFERENCES)];
            }
            gimli::DW_TAG_inlined_subroutine if function.is_some() && holds(entry)? => {
                names.push(name(dwarf, &unit, entry, MAX_REFERENCES));
            }
            _ => {}
        }
    }
    Ok(function.map(|_| names))
}

/// The name of what `entry` describes, its linkage name where it has one, from
/// the description it refers to where it has none itself.
fn name(dwarf: &Dwarf, unit: &Unit, entry: &Entry, left: u32) -> Option<String> {
    let own = [gimli::DW_AT_linkage_name, gimli::DW_AT_MIPS_linkage_name, gimli::DW_AT_name];
    let own = own.into_iter().find_map(|at| dwarf.attr_string(unit, entry.attr_value(at)?).ok());
    if let Some(own) = own {
        return Some(own.to_string_lossy().into_owned());
    }
    let next = [gimli::DW_AT_abstract_origin, gimli::DW_AT_specification];
    let (next, left) = (next.into_iter().find_map(|at| entry.attr_value(at))?, left.checked_sub(1)?);
    let elsewhere = |dwarf: &Dwarf, at: DebugInfoOffset| {
        let mut headers = dwarf.units();
        while let Ok(Some(header)) = headers.next() {
            if let Some(within) = at.to_unit_offset(&header) {
                let unit = dwarf.unit(header).ok()?;
                return name(dwarf, &unit, &unit.entry(within).ok()?, left);
            }
        }
        None
    };
    match next {
        AttributeValue::UnitRef(at) => name(dwarf, unit, &unit.entry(at).ok()?, left),
        AttributeValue::DebugInfoRef(at) => elsewhere(dwarf, at),
        AttributeValue::DebugInfoRefSup(at) => elsewhere(dwarf.sup()?, at),
        _ => None,
    }
}
