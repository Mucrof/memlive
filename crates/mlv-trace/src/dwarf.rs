//! What memlive reads of debug information itself, beside blazesym: the names
//! that blazesym does not give whole, and whether it can read a file at all.
//!
//! Two kinds of names are completed here ([`Names::complete`]), by reading the
//! description of the code at an address once more:
//!
//! - **Names in another file.** dwz moves what the debug files of a package have
//!   in common into one more file. Of a function inlined in several of its
//!   programs, the description is there, with the name, and each program's debug
//!   file has references to it. blazesym reads that file's strings and follows no
//!   such reference: it says where a call was inlined, and gives an empty name.
//! - **Names without what they belong to.** GCC writes no linkage name for a C++
//!   function that no other file can call: a static one, one in an unnamed
//!   namespace, a lambda, or a template made for one of their types. blazesym
//!   then has only the function's own name, `helper` or `operator()`, the same
//!   for every lambda of the program. The entries around the function's say the
//!   rest: `app::helper`, `app::work()::{lambda at main.cpp:12}::operator()`.

use std::cell::{OnceCell, RefCell};
use std::collections::HashMap;
use std::convert::Infallible;
use std::ops::Range;
use std::rc::Rc;

use gimli::{AttributeValue, DebugInfoOffset, LittleEndian, SectionId, UnitOffset};
use memmap2::Mmap;
use mlv_core::SourceLine;
use mlv_proc::elffile::ElfHeaders;
use mlv_proc::mapped::MappedFile;

use crate::demangle::{SAME, demangle, without};

type Slice<'a> = gimli::EndianSlice<'a, LittleEndian>;
type Dwarf<'a> = gimli::Dwarf<Slice<'a>>;
type Unit<'a> = gimli::Unit<Slice<'a>>;
type Entry<'a> = gimli::DebuggingInformationEntry<Slice<'a>>;

/// Steps from one entry to another that a name may take at most: to the entry
/// that has it, and to each one around that. A program's take a dozen, and a
/// damaged file's could lead back to where they began.
const MOST_STEPS: u32 = 64;

/// Bytes a completed name may have. Templates of templates make names of
/// thousands; one longer is left as blazesym gave it.
const LONGEST: usize = 16 << 10;

/// Entries of functions, classes and namespaces remembered at most, of all units
/// together: about 12 bytes each.
const MOST_REMEMBERED: usize = 4 << 20;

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

/// Which file an entry is in: the debug file, or the one it shares parts with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum In {
    Own,
    Shared,
}

/// An entry: the file, the unit, and where in the unit.
#[derive(Clone, Copy, Debug)]
struct Place {
    file: In,
    unit: DebugInfoOffset,
    entry: UnitOffset,
}

/// A namespace, class or function, around which others can be.
struct Scope {
    entry: UnitOffset,
    /// Which of the unit's scopes it is in, if any.
    within: Option<u32>,
    kind: Kind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Namespace,
    Class,
    /// The unnamed class of a lambda, told by its `operator()`.
    Lambda,
    Function,
}

/// The functions of a unit, and what they are in.
#[derive(Default)]
struct Scopes {
    /// In the order of their entries.
    all: Vec<Scope>,
    /// The code of the functions, by its addresses.
    code: Vec<(Range<u64>, UnitOffset)>,
}

impl Scopes {
    fn of(dwarf: &Dwarf, unit: &Unit) -> gimli::Result<Scopes> {
        let mut scopes = Scopes::default();
        // The scopes around the entry, each with its depth.
        let mut around: Vec<(isize, u32)> = Vec::new();
        let mut entries = unit.entries();
        while let Some(entry) = entries.next_dfs()? {
            while around.last().is_some_and(|&(depth, _)| depth >= entry.depth()) {
                around.pop();
            }
            let within = around.last().map(|&(_, scope)| scope);
            let kind = match entry.tag() {
                gimli::DW_TAG_namespace => Kind::Namespace,
                gimli::DW_TAG_class_type | gimli::DW_TAG_structure_type | gimli::DW_TAG_union_type => Kind::Class,
                gimli::DW_TAG_subprogram => Kind::Function,
                _ => continue,
            };
            if kind == Kind::Function {
                let mut ranges = dwarf.die_ranges(unit, entry)?;
                while let Some(range) = ranges.next()? {
                    scopes.code.push((range.begin..range.end, entry.offset()));
                }
                if let Some(class) = within.map(|i| &mut scopes.all[i as usize])
                    && class.kind == Kind::Class
                    && own_name(dwarf, unit, entry).as_deref() == Some("operator()")
                    && is_lambdas(dwarf, unit, class.entry)
                {
                    class.kind = Kind::Lambda;
                }
            }
            around.push((entry.depth(), scopes.all.len() as u32));
            scopes.all.push(Scope { entry: entry.offset(), within, kind });
        }
        Ok(scopes)
    }

    fn index(&self, entry: UnitOffset) -> Option<u32> {
        self.all.binary_search_by_key(&entry, |s| s.entry).ok().map(|i| i as u32)
    }
}

/// Whether the class at `entry`, which has an `operator()`, is a lambda's: it
/// has no name, or, as older versions of GCC write it, one like `<lambda(int)>`.
fn is_lambdas(dwarf: &Dwarf, unit: &Unit, entry: UnitOffset) -> bool {
    let Ok(class) = unit.entry(entry) else { return false };
    own_name(dwarf, unit, &class).is_none_or(|name| name.starts_with("<lambda"))
}

/// The name that `entry` has itself, which leaves out what it belongs to.
fn own_name(dwarf: &Dwarf, unit: &Unit, entry: &Entry) -> Option<String> {
    text(dwarf, unit, entry, &[gimli::DW_AT_name])
}

/// The name of the whole, as the linker has it, where the compiler wrote it.
fn linkage_name(dwarf: &Dwarf, unit: &Unit, entry: &Entry) -> Option<String> {
    text(dwarf, unit, entry, &[gimli::DW_AT_linkage_name, gimli::DW_AT_MIPS_linkage_name])
}

fn text(dwarf: &Dwarf, unit: &Unit, entry: &Entry, attributes: &[gimli::DwAt]) -> Option<String> {
    let found = attributes.iter().find_map(|&at| dwarf.attr_string(unit, entry.attr_value(at)?).ok());
    found.map(|s| s.to_string_lossy().into_owned())
}

/// A function's name.
struct Name {
    /// The same as blazesym gives it, or would: with no more than its entry has.
    given: String,
    /// The whole of it, where it is more than that.
    whole: Option<String>,
}

/// The names of a debug file's functions that blazesym does not give whole.
pub(crate) struct Names {
    own: Information,
    /// The file it shares parts with.
    shared: Option<Information>,
    /// The addresses of the code of each unit of the debug file.
    units: OnceCell<Vec<(Range<u64>, DebugInfoOffset)>>,
    /// Where the units of each file begin.
    starts: [OnceCell<Vec<DebugInfoOffset>>; 2],
    /// The scopes of the units asked for so far.
    scopes: RefCell<HashMap<(In, DebugInfoOffset), Rc<Scopes>>>,
}

impl Names {
    /// The names of the debug file `own`, which shares parts with `shared`.
    pub(crate) fn new(own: Information, shared: Option<&MappedFile>) -> Names {
        Names {
            own,
            shared: shared.and_then(Information::of),
            units: OnceCell::new(),
            starts: Default::default(),
            scopes: RefCell::default(),
        }
    }

    /// Gives whole names to those of `lines` that have none, or only a part of
    /// it: the functions inlined at `address`, innermost first, then the function
    /// there. True if any was completed. `lines` stay as they are unless they are
    /// the functions that the debug information has there.
    pub(crate) fn complete(&self, address: u64, lines: &mut [SourceLine]) -> bool {
        let files = Files::of(self);
        let given = |name: &Name| demangle(without(&name.given, SAME));
        let fits = |names: &Vec<Name>| {
            let pairs = || names.iter().zip(lines.iter().rev());
            names.len() == lines.len() && pairs().all(|(n, l)| l.function.is_empty() || *l.function == *given(n))
        };
        let Some(names) = files.functions_at(address).into_iter().find(fits) else { return false };
        let mut any = false;
        for (line, name) in lines.iter_mut().rev().zip(&names) {
            match &name.whole {
                Some(whole) => line.function = whole.as_str().into(),
                None if line.function.is_empty() => line.function = given(name).into(),
                None => continue,
            }
            any = true;
        }
        any
    }
}

/// Both files of a [`Names`], while they are read.
struct Files<'a> {
    names: &'a Names,
    own: Dwarf<'a>,
    shared: Option<Dwarf<'a>>,
}

impl<'a> Files<'a> {
    fn of(names: &'a Names) -> Files<'a> {
        let shared = names.shared.as_ref().map(Information::dwarf);
        let mut own = names.own.dwarf();
        if let Some(shared) = names.shared.as_ref().map(Information::dwarf) {
            own.set_sup(shared);
        }
        Files { names, own, shared }
    }

    fn dwarf(&self, file: In) -> Option<&Dwarf<'a>> {
        match file {
            In::Own => Some(&self.own),
            In::Shared => self.shared.as_ref(),
        }
    }

    fn unit(&self, file: In, at: DebugInfoOffset) -> Option<(&Dwarf<'a>, Unit<'a>)> {
        let dwarf = self.dwarf(file)?;
        Some((dwarf, dwarf.unit(dwarf.unit_header(at).ok()?).ok()?))
    }

    fn scopes(&self, file: In, at: DebugInfoOffset) -> Option<Rc<Scopes>> {
        if let Some(known) = self.names.scopes.borrow().get(&(file, at)) {
            return Some(known.clone());
        }
        let (dwarf, unit) = self.unit(file, at)?;
        let scopes = Rc::new(Scopes::of(dwarf, &unit).ok()?);
        let mut all = self.names.scopes.borrow_mut();
        if all.values().map(|s| s.all.len()).sum::<usize>() > MOST_REMEMBERED {
            all.clear();
        }
        all.insert((file, at), scopes.clone());
        Some(scopes)
    }

    /// The names of each function that has code at `address`, and of those
    /// inlined there, outermost first. The linker can give several functions
    /// with the same code one place.
    fn functions_at(&self, address: u64) -> Vec<Vec<Name>> {
        let units = self.names.units.get_or_init(|| units(&self.own));
        let mut found = Vec::new();
        for &(_, unit) in units.iter().filter(|(code, _)| code.contains(&address)) {
            let Some(scopes) = self.scopes(In::Own, unit) else { continue };
            for (_, entry) in scopes.code.iter().filter(|(code, _)| code.contains(&address)) {
                found.extend(self.names_in(Place { file: In::Own, unit, entry: *entry }, address));
            }
        }
        found
    }

    /// The names of the function at `place`, and of those inlined in it at
    /// `address`.
    fn names_in(&self, place: Place, address: u64) -> Option<Vec<Name>> {
        let (dwarf, unit) = self.unit(place.file, place.unit)?;
        let mut names = vec![self.name(place)?];
        let mut entries = unit.entries_at_offset(place.entry).ok()?;
        let top = entries.next_dfs().ok()??.depth();
        while let Some(entry) = entries.next_dfs().ok()? {
            if entry.depth() <= top {
                break;
            }
            if entry.tag() != gimli::DW_TAG_inlined_subroutine {
                continue;
            }
            let mut ranges = dwarf.die_ranges(&unit, entry).ok()?;
            while let Some(range) = ranges.next().ok()? {
                if (range.begin..range.end).contains(&address) {
                    names.push(self.name(Place { entry: entry.offset(), ..place })?);
                    break;
                }
            }
        }
        Some(names)
    }

    /// The name of what is described at `place`.
    fn name(&self, place: Place) -> Option<Name> {
        let (mut place, mut steps, mut given) = (place, MOST_STEPS, None);
        loop {
            let (dwarf, unit) = self.unit(place.file, place.unit)?;
            let entry = unit.entry(place.entry).ok()?;
            if let Some(linkage) = linkage_name(dwarf, &unit, &entry) {
                return Some(Name { given: linkage, whole: None });
            }
            given = given.or_else(|| own_name(dwarf, &unit, &entry));
            match self.described_at(place, &entry) {
                Some(next) => place = next,
                None => break,
            }
            steps = steps.checked_sub(1)?;
        }
        let mut whole = String::new();
        let whole = self.write_whole(place, &mut steps, &mut whole).map(|()| whole);
        Some(Name { whole: whole.filter(|w| Some(w) != given.as_ref()), given: given? })
    }

    /// Where the entry is that `entry`, at `place`, leaves its description to.
    fn described_at(&self, place: Place, entry: &Entry) -> Option<Place> {
        let links = [gimli::DW_AT_abstract_origin, gimli::DW_AT_specification];
        match links.into_iter().find_map(|at| entry.attr_value(at))? {
            AttributeValue::UnitRef(entry) => Some(Place { entry, ..place }),
            AttributeValue::DebugInfoRef(at) => self.place_of(place.file, at),
            AttributeValue::DebugInfoRefSup(at) => self.place_of(In::Shared, at),
            _ => None,
        }
    }

    fn place_of(&self, file: In, at: DebugInfoOffset) -> Option<Place> {
        let dwarf = self.dwarf(file)?;
        let starts = self.names.starts[file as usize].get_or_init(|| {
            let mut headers = dwarf.units();
            std::iter::from_fn(|| headers.next().ok().flatten()).filter_map(|h| h.debug_info_offset()).collect()
        });
        let unit = *starts[..starts.partition_point(|start| *start <= at)].last()?;
        Some(Place { file, unit, entry: at.to_unit_offset(&dwarf.unit_header(unit).ok()?)? })
    }

    /// Adds the whole name of the function, class or namespace at `place` to
    /// `out`, after those of what it is in.
    fn write_whole(&self, place: Place, steps: &mut u32, out: &mut String) -> Option<()> {
        *steps = steps.checked_sub(1)?;
        let (dwarf, unit) = self.unit(place.file, place.unit)?;
        let entry = unit.entry(place.entry).ok()?;
        if let Some(linkage) = linkage_name(dwarf, &unit, &entry) {
            out.push_str(&demangle(without(&linkage, SAME)));
            return (out.len() <= LONGEST).then_some(());
        }
        if let Some(next) = self.described_at(place, &entry) {
            return self.write_whole(next, steps, out);
        }
        let scopes = self.scopes(place.file, place.unit)?;
        let scope = &scopes.all[scopes.index(place.entry)? as usize];
        if let Some(within) = scope.within {
            self.write_whole(Place { entry: scopes.all[within as usize].entry, ..place }, steps, out)?;
            out.push_str("::");
        }
        match (own_name(dwarf, &unit, &entry), scope.kind) {
            (_, Kind::Lambda) => {
                out.push_str("{lambda");
                if let Some((file, line)) = declared_at(dwarf, &unit, &entry) {
                    out.push_str(&format!(" at {file}:{line}"));
                }
                out.push('}');
            }
            (Some(name), _) => out.push_str(&name),
            (None, Kind::Namespace) => out.push_str("(anonymous namespace)"),
            (None, Kind::Class) => out.push_str("(anonymous class)"),
            (None, Kind::Function) => return None,
        }
        (out.len() <= LONGEST).then_some(())
    }
}

/// The name of the file, without its directories, and the line at which the
/// source has what `entry` describes.
fn declared_at(dwarf: &Dwarf, unit: &Unit, entry: &Entry) -> Option<(String, u64)> {
    let AttributeValue::FileIndex(file) = entry.attr_value(gimli::DW_AT_decl_file)? else { return None };
    let line = entry.attr_value(gimli::DW_AT_decl_line)?.udata_value()?;
    let file = unit.line_program.as_ref()?.header().file(file)?.path_name();
    let path = dwarf.attr_string(unit, file).ok()?.to_string_lossy().into_owned();
    Some((path.rsplit('/').next()?.to_string(), line))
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
