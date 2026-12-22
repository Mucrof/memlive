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
//!
//! For code whose debug information is not in the program ([`crate::split`]),
//! the functions are found here too, with the lines they are called at
//! ([`Names::of_split`]).

use std::cell::{OnceCell, RefCell};
use std::collections::HashMap;
use std::convert::Infallible;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use gimli::{AttributeValue, DebugInfoOffset, DwoId, LittleEndian, SectionId, UnitOffset};
use memmap2::Mmap;
use mlv_core::SourceLine;
use mlv_proc::elffile::ElfHeaders;
use mlv_proc::mapped::MappedFile;

use crate::demangle::{SAME, demangle, without};
use crate::split::{Part, Split, Stub};

type Slice<'a> = gimli::EndianSlice<'a, LittleEndian>;
pub(crate) type Dwarf<'a> = gimli::Dwarf<Slice<'a>>;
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

/// What a look through all entries of a file says.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Look {
    /// They nest deeper than a program's do. blazesym calls itself for each
    /// function inlined in another: a file made for it would use up the thread's
    /// stack, which ends memlive.
    pub too_deep: bool,
    /// Some are stubs of what is in another file.
    pub split: bool,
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

    fn section(&self, name: &str) -> Slice<'_> {
        let section = self.headers.section(name).filter(|s| !s.compressed);
        let bytes = section.and_then(|s| self.map.get(s.offset as usize..(s.offset + s.size) as usize));
        Slice::new(bytes.unwrap_or_default(), LittleEndian)
    }

    pub(crate) fn dwarf(&self) -> Dwarf<'_> {
        let Ok(dwarf) = gimli::Dwarf::load(|id| Ok::<_, Infallible>(self.section(id.name())));
        dwarf
    }

    /// The unit with the number `id`, if the file is a `.dwo` or a `.dwp` that
    /// has it: what reads it, and where it is. `program` has its stub.
    pub(crate) fn part<'a>(&'a self, id: DwoId, program: &Dwarf<'a>) -> Option<(Dwarf<'a>, DebugInfoOffset)> {
        let load = |id: SectionId| {
            let section = id.dwo_name().map_or(Slice::new(&[], LittleEndian), |name| self.section(name));
            Ok::<_, gimli::Error>(section)
        };
        let dwarf = if self.headers.section(".debug_cu_index").is_some() {
            gimli::DwarfPackage::load(load, Slice::new(&[], LittleEndian)).ok()?.find_cu(id, program).ok()??
        } else {
            let mut dwarf = gimli::Dwarf::load(load).ok()?;
            dwarf.make_dwo(program);
            dwarf
        };
        let mut headers = dwarf.units();
        while let Some(header) = headers.next().ok()? {
            let at = header.debug_info_offset();
            if dwarf.unit(header).is_ok_and(|unit| unit.dwo_id == Some(id)) {
                return Some((dwarf, at?));
            }
        }
        None
    }

    /// Looks through all entries.
    pub(crate) fn look(&self) -> Look {
        let mut look = Look::default();
        let dwarf = self.dwarf();
        let mut headers = dwarf.units();
        while let Ok(Some(header)) = headers.next() {
            let Ok(abbreviations) = dwarf.abbreviations(&header) else { continue };
            let Ok(mut entries) = header.entries_raw(&abbreviations, None) else { continue };
            while !entries.is_empty() {
                let depth = entries.next_depth();
                if depth > MAX_DEPTH {
                    return Look { too_deep: true, ..look };
                }
                match entries.read_abbreviation() {
                    Ok(Some(entry)) => {
                        // The unit's own entry says that the rest is elsewhere.
                        if depth == 0 {
                            let names = [gimli::DW_AT_dwo_name, gimli::DW_AT_GNU_dwo_name];
                            look.split |= entry.attributes().iter().any(|a| names.contains(&a.name()));
                        }
                        if entries.skip_attributes(entry.attributes()).is_err() {
                            break;
                        }
                    }
                    Ok(None) => {}
                    Err(_) => break,
                }
            }
        }
        look
    }
}

/// Which file an entry is in: the debug file, the one it shares parts with, or
/// the one that has the unit of which the debug file has a stub.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum In {
    Own,
    Shared,
    Split,
}

/// An entry: the file, the unit, or its stub, and where in the unit.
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

impl Name {
    /// As blazesym's name is shown.
    fn shown(&self) -> String {
        demangle(without(&self.given, SAME))
    }
}

/// A function at an address.
struct At {
    name: Name,
    /// For one inlined there: the file and the line of its call. Looked for only
    /// where blazesym does not have them.
    called: Option<(String, u64)>,
}

/// The names of a debug file's functions that blazesym does not give whole.
pub(crate) struct Names {
    own: Information,
    /// The file it shares parts with.
    shared: Option<Information>,
    /// The files that have what it has stubs of.
    split: Option<Split>,
    /// The addresses of the code of each unit of the debug file.
    units: OnceCell<Vec<(Range<u64>, DebugInfoOffset)>>,
    /// Where the units of each file begin.
    starts: [OnceCell<Vec<DebugInfoOffset>>; 2],
    /// The scopes of the units asked for so far.
    scopes: RefCell<HashMap<(In, DebugInfoOffset), Rc<Scopes>>>,
}

impl Names {
    /// The names of the debug file `own`, which shares parts with `shared`, and
    /// has stubs of what is in the files of `split`.
    pub(crate) fn new(own: Information, shared: Option<&MappedFile>, split: Option<Split>) -> Names {
        Names {
            own,
            shared: shared.and_then(Information::of),
            split,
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
        let files = Files::of(self, &[]);
        let fits = |functions: &Vec<At>| {
            let pairs = || functions.iter().zip(lines.iter().rev());
            functions.len() == lines.len()
                && pairs().all(|(f, l)| l.function.is_empty() || *l.function == *f.name.shown())
        };
        let Some(functions) = files.functions_at(address).into_iter().find(fits) else { return false };
        let mut any = false;
        for (line, At { name, .. }) in lines.iter_mut().rev().zip(&functions) {
            match &name.whole {
                Some(whole) => line.function = whole.as_str().into(),
                None if line.function.is_empty() => line.function = name.shown().into(),
                None => continue,
            }
            any = true;
        }
        any
    }

    /// Whether the debug file has stubs of what is in other files.
    pub(crate) fn has_stubs(&self) -> bool {
        self.split.is_some()
    }

    /// The functions at `address`, innermost first, where the debug file has a
    /// stub of what describes them. `there` is what blazesym says of the address,
    /// of which the file and the line are right.
    pub(crate) fn of_split(&self, address: u64, there: &SourceLine) -> Option<Vec<SourceLine>> {
        let split = self.split.as_ref()?;
        let own = self.own.dwarf();
        let units = self.units.get_or_init(|| units(&own)).iter().filter(|(code, _)| code.contains(&address));
        let stubs = units.filter_map(|&(_, unit)| Stub::of(&own, unit));
        let parts: Vec<(Stub, Rc<Part>)> = stubs.filter_map(|s| split.part(&s, &own).map(|part| (s, part))).collect();
        if parts.is_empty() {
            return None;
        }
        let functions = Files::of(self, &parts).functions_at(address).into_iter().next()?;
        // Each is at the call of the one inlined in it, the innermost at the
        // address itself.
        let mut place = (there.file.clone(), there.line);
        let line = |At { name, called }: At| {
            let called = called.map_or((None, 0), |(file, line)| (Some(file.into()), line as u32));
            let (file, line) = std::mem::replace(&mut place, called);
            let function = name.whole.as_deref().map_or_else(|| name.shown().into(), Into::into);
            SourceLine { function, file, line }
        };
        Some(functions.into_iter().rev().map(line).collect())
    }

    /// Looks for the file of one stub, the first, if there are any. If that is
    /// not here, the others are hardly.
    pub(crate) fn look_for_a_part(&self) {
        let Some(split) = &self.split else { return };
        let own = self.own.dwarf();
        let mut units = self.units.get_or_init(|| units(&own)).iter();
        if let Some(first) = units.find_map(|&(_, unit)| Stub::of(&own, unit)) {
            split.part(&first, &own);
        }
    }

    /// The first file with a part of the debug information that was looked for
    /// and is not here.
    pub(crate) fn missing_part(&self) -> Option<&Path> {
        self.split.as_ref()?.missing()
    }
}

/// The files of a [`Names`], while they are read.
struct Files<'a> {
    names: &'a Names,
    own: Dwarf<'a>,
    shared: Option<Dwarf<'a>>,
    /// Units of which the debug file has stubs: the place of the stub, what
    /// reads the unit, and where it is in its own file.
    split: Vec<(DebugInfoOffset, Dwarf<'a>, DebugInfoOffset)>,
}

impl<'a> Files<'a> {
    fn of(names: &'a Names, parts: &'a [(Stub, Rc<Part>)]) -> Files<'a> {
        let shared = names.shared.as_ref().map(Information::dwarf);
        let mut own = names.own.dwarf();
        if let Some(shared) = names.shared.as_ref().map(Information::dwarf) {
            own.set_sup(shared);
        }
        let of_stub = |(stub, part): &'a (Stub, Rc<Part>)| {
            let (dwarf, unit) = part.information.part(stub.id, &own)?;
            Some((stub.unit, dwarf, unit))
        };
        let split = parts.iter().filter_map(of_stub).collect();
        Files { names, own, shared, split }
    }

    /// What reads `file`, one that has more than a unit.
    fn dwarf(&self, file: In) -> Option<&Dwarf<'a>> {
        match file {
            In::Own => Some(&self.own),
            In::Shared => self.shared.as_ref(),
            In::Split => None,
        }
    }

    fn unit(&self, file: In, at: DebugInfoOffset) -> Option<(&Dwarf<'a>, Unit<'a>)> {
        let unit = |dwarf: &Dwarf<'a>, at| dwarf.unit(dwarf.unit_header(at).ok()?).ok();
        if file == In::Split {
            let (_, dwarf, there) = self.split.iter().find(|(stub, ..)| *stub == at)?;
            let mut whole = unit(dwarf, *there)?;
            whole.copy_relocated_attributes(&unit(&self.own, at)?);
            return Some((dwarf, whole));
        }
        let dwarf = self.dwarf(file)?;
        Some((dwarf, unit(dwarf, at)?))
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

    /// Each function that has code at `address`, and those inlined there,
    /// outermost first. The linker can give several functions with the same code
    /// one place.
    fn functions_at(&self, address: u64) -> Vec<Vec<At>> {
        let units = self.names.units.get_or_init(|| units(&self.own));
        let mut found = Vec::new();
        for &(_, unit) in units.iter().filter(|(code, _)| code.contains(&address)) {
            let is_stub = self.split.iter().any(|(stub, ..)| *stub == unit);
            let file = if is_stub { In::Split } else { In::Own };
            let Some(scopes) = self.scopes(file, unit) else { continue };
            for (_, entry) in scopes.code.iter().filter(|(code, _)| code.contains(&address)) {
                found.extend(self.functions_in(Place { file, unit, entry: *entry }, address));
            }
        }
        found
    }

    /// The function at `place`, and those inlined in it at `address`.
    fn functions_in(&self, place: Place, address: u64) -> Option<Vec<At>> {
        let (dwarf, unit) = self.unit(place.file, place.unit)?;
        let mut functions = vec![At { name: self.name(place)?, called: None }];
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
                    let name = self.name(Place { entry: entry.offset(), ..place })?;
                    let call = || self.source(place, entry, [gimli::DW_AT_call_file, gimli::DW_AT_call_line]);
                    let called = if place.file == In::Split { call() } else { None };
                    functions.push(At { name, called });
                    break;
                }
            }
        }
        Some(functions)
    }

    /// The file and the line that two attributes of `entry`, in the unit of
    /// `place`, name.
    fn source(&self, place: Place, entry: &Entry, [file, line]: [gimli::DwAt; 2]) -> Option<(String, u64)> {
        let AttributeValue::FileIndex(file) = entry.attr_value(file)? else { return None };
        let line = entry.attr_value(line)?.udata_value()?;
        // The table of the files is in the program with the lines.
        let has_lines = if place.file == In::Split { In::Own } else { place.file };
        let (dwarf, unit) = self.unit(has_lines, place.unit)?;
        let header = unit.line_program.as_ref()?.header();
        let file = header.file(file)?;
        let text = |value| Some(dwarf.attr_string(&unit, value).ok()?.to_string_lossy().into_owned());
        let mut path = PathBuf::from(unit.comp_dir.map(|d| d.to_string_lossy().into_owned()).unwrap_or_default());
        // The first directory is the one the compiler ran in.
        if file.directory_index() != 0 {
            path.push(text(file.directory(header)?)?);
        }
        path.push(text(file.path_name())?);
        Some((path.to_string_lossy().into_owned(), line))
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
                let declared = [gimli::DW_AT_decl_file, gimli::DW_AT_decl_line];
                if let Some((file, line)) = self.source(place, &entry, declared) {
                    out.push_str(&format!(" at {}:{line}", file.rsplit('/').next().unwrap_or_default()));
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
