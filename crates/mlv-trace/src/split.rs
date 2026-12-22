//! Debug information that is in files of its own, beside the object files.
//!
//! With `-gsplit-dwarf` a compiler writes most of the debug information of
//! `main.c` into `main.dwo`, which spares the linker copying it. In the program
//! is a stub of it: the addresses of the code, its lines, the name of the other
//! file, and a number that both have. What the functions are called, and which of
//! them are inlined where, is in the `.dwo` file alone. `dwp` puts the files of
//! a program into one, `prog.dwp`, beside it.
//!
//! blazesym finds the lines by the stub, and names each address by the symbol
//! table. So a function that is inlined there goes missing, and its line is said
//! to be in the function around it. [`crate::dwarf`] reads the rest from the
//! files found here.
//!
//! The name of a file comes from the program, which nobody vouches for. Only a
//! regular file is opened, and one is read only if it has the stub's number.

use std::cell::{OnceCell, RefCell};
use std::collections::HashMap;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use gimli::{DebugInfoOffset, DwoId};
use mlv_proc::debugfile::Places;
use mlv_proc::elffile::ElfHeaders;
use mlv_proc::mapped::MappedFile;

use crate::dwarf::{Dwarf, Information};
use crate::readable::Plain;

/// `.dwo` files open at once at most: each takes a descriptor.
const MOST_OPEN: usize = 64;

/// What a program has of a unit whose debug information is in another file.
pub(crate) struct Stub {
    /// Where the stub is.
    pub unit: DebugInfoOffset,
    /// The number that the other file has too.
    pub id: DwoId,
    /// The other file, as the compiler wrote it.
    pub file: PathBuf,
}

impl Stub {
    /// That of the unit at `unit`, if it is one.
    pub(crate) fn of(dwarf: &Dwarf, unit: DebugInfoOffset) -> Option<Stub> {
        let stub = dwarf.unit(dwarf.unit_header(unit).ok()?).ok()?;
        let id = stub.dwo_id?;
        let name = dwarf.attr_string(&stub, stub.dwo_name().ok()??).ok()?;
        let path = |bytes: &[u8]| PathBuf::from(OsStr::from_bytes(bytes));
        let directory = stub.comp_dir.map(|d| path(d.slice())).unwrap_or_default();
        Some(Stub { unit, id, file: directory.join(path(name.slice())) })
    }
}

/// A `.dwo` file, or a `.dwp` with those of a whole program.
pub(crate) struct Part {
    file: Plain,
    pub information: Information,
}

impl Part {
    fn of((file, headers): (MappedFile, ElfHeaders)) -> Option<Rc<Part>> {
        let file = Plain::of_split(&Rc::new(file), &headers).ok()?;
        let information = Information::of(file.file())?;
        Some(Rc::new(Part { file, information }))
    }

    /// Whether it is still what it was, and has the rest of `stub`, which is in
    /// `program`.
    fn has(&self, stub: &Stub, program: &Dwarf) -> bool {
        !self.file.file().has_changed() && self.information.part(stub.id, program).is_some()
    }
}

/// Finds the files of a program's stubs, and keeps some of them open.
pub(crate) struct Split {
    places: Places,
    /// The file that has the stubs.
    program: PathBuf,
    /// Those that `dwp` made of this program, or of another build of it.
    packages: OnceCell<Vec<Rc<Part>>>,
    /// Where they would be.
    package_paths: Vec<PathBuf>,
    /// By the place of the stub; nothing for one whose file is not here.
    parts: RefCell<HashMap<DebugInfoOffset, Option<Rc<Part>>>>,
    /// The first file that is not here.
    missing: OnceCell<PathBuf>,
}

impl Split {
    /// For the stubs in the file at `program`, or in its debug file at `place`.
    pub(crate) fn new(places: &Places, program: &Path, place: &Path) -> Split {
        let package = |path: &Path| {
            let mut name = path.as_os_str().to_owned();
            name.push(".dwp");
            PathBuf::from(name)
        };
        let mut package_paths = vec![package(program), package(place)];
        package_paths.dedup();
        Split {
            places: places.clone(),
            program: place.to_path_buf(),
            packages: OnceCell::new(),
            package_paths,
            parts: RefCell::default(),
            missing: OnceCell::new(),
        }
    }

    /// The file with the rest of `stub`, which is in `program`.
    pub(crate) fn part(&self, stub: &Stub, program: &Dwarf) -> Option<Rc<Part>> {
        if let Some(known) = self.parts.borrow().get(&stub.unit)
            && known.as_ref().is_none_or(|part| !part.file.file().has_changed())
        {
            return known.clone();
        }
        let part = self.find(stub, program);
        if part.is_none() {
            let _ = self.missing.set(stub.file.clone());
        }
        let mut parts = self.parts.borrow_mut();
        if parts.len() >= MOST_OPEN {
            parts.clear();
        }
        parts.insert(stub.unit, part.clone());
        part
    }

    fn find(&self, stub: &Stub, program: &Dwarf) -> Option<Rc<Part>> {
        let open = || self.package_paths.iter().flat_map(|path| self.places.at(path)).filter_map(Part::of).collect();
        if let Some(package) = self.packages.get_or_init(open).iter().find(|package| package.has(stub, program)) {
            return Some(package.clone());
        }
        // A path that does not start at the root counts from where the program
        // was made, which is not known: it is taken to be where the program is.
        let path = self.program.parent()?.join(&stub.file);
        self.places.at(&path).filter_map(Part::of).find(|part| part.has(stub, program))
    }

    /// The first file that was looked for and is not here.
    pub(crate) fn missing(&self) -> Option<&Path> {
        self.missing.get().map(PathBuf::as_path)
    }
}
