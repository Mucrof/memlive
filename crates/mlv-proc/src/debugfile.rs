//! Separate debug files: where the symbol table and the debug information of a
//! stripped program or library are.
//!
//! What distributions install is stripped: the names of its functions, except
//! those it exports, and the lines of their source are in a debug file, which
//! comes in a package of its own (`bash-dbgsym`). Who strips a program of
//! their own keeps one too. Two things in the stripped file lead to it:
//!
//! - its build ID, which the linker gives each file it makes, and which the
//!   debug file has as well: a directory of debug files, `/usr/lib/debug`, has
//!   it at `.build-id/ab/cdef….debug`;
//! - a link (`.gnu_debuglink`): the name of the debug file and its CRC-32. The
//!   file is beside the stripped one, in `.debug` there, or under the stripped
//!   file's own path in the directory of debug files.
//!
//! A file of that name can be another build's, whose names would be wrong. One
//! is taken only if its build ID is that of the file it is for, or, for a file
//! that has none, if its CRC-32 is the link's.
//!
//! A debug file can be cut in two: dwz moves what several of them share into
//! one more file, which each names in `.gnu_debugaltlink`, with its build ID.
//!
//! Debug information can also have been left beside the object files that a
//! program was linked from, in files whose paths the program has. Whether one is
//! the right one is for who reads it to say ([`Places::at`]).

use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use crate::elffile::{Contents, ElfHeaders};
use crate::mapped::{self, MappedFile};

/// Where the debug files of a system's packages are.
const DIRECTORY: &str = "/usr/lib/debug";

/// The contents of a section that leads to another file, read at most.
const MAX_LINK: u64 = 8 << 10;

/// Where to look for debug files.
#[derive(Clone, Debug, Default)]
pub struct Places {
    /// Directories the user named, looked through first.
    pub named: Vec<PathBuf>,
    /// The root of the program's file system, where it is not memlive's: a
    /// container's has debug files of its own.
    pub root: Option<PathBuf>,
    /// Where debuginfod's clients keep what they have fetched.
    pub fetched: Option<PathBuf>,
}

/// A debug file that was found, and is of the file it was looked for.
#[derive(Debug)]
pub struct DebugFile {
    pub file: MappedFile,
    pub headers: ElfHeaders,
    /// Where it is.
    pub place: PathBuf,
}

/// What came of looking for a debug file.
#[derive(Debug, Default)]
pub struct Lookup {
    pub found: Option<DebugFile>,
    /// Where none was found: a file that was in one of the places and is not
    /// of the file it was looked for, and why.
    pub refused: Option<(PathBuf, &'static str)>,
}

/// A place to look at: a path, in the root it counts from.
struct Place<'a> {
    root: Option<&'a Path>,
    path: PathBuf,
    /// Another file there is told of: the place is that of this debug file
    /// alone.
    its_own: bool,
}

impl<'a> Place<'a> {
    fn new(root: Option<&'a Path>, path: PathBuf) -> Place<'a> {
        Place { root, path, its_own: true }
    }
}

/// How a debug file is known to be the one looked for.
struct Wanted<'a> {
    build_id: Option<&'a [u8]>,
    crc: Option<u32>,
    /// The file it is for, which can be at one of the places itself.
    not: (u64, u64),
}

impl Places {
    /// Looks for the debug file of `file`, whose headers are `headers`, which
    /// the program has at `path`.
    pub fn debug_file(&self, file: &MappedFile, headers: &ElfHeaders, path: &Path) -> Lookup {
        let link = link(file, headers);
        let wanted = Wanted { build_id: headers.build_id(), crc: link.as_ref().map(|l| l.1), not: file.id() };
        let by_id = headers.build_id().into_iter().flat_map(|id| self.of_build_id(id));
        let by_name = self.of_name(path, link.as_ref().map(|l| l.0.as_os_str()));
        first(by_id.chain(by_name), &wanted)
    }

    /// Looks for the file that `file`, a debug file, shares parts with; nothing
    /// if it has all of its own. The error is the build ID of the one that is
    /// missing, and what there is to say of it.
    pub fn shared(&self, file: &MappedFile, headers: &ElfHeaders) -> Result<Option<DebugFile>, (Vec<u8>, String)> {
        let Some((path, build_id)) = shared_link(file, headers) else { return Ok(None) };
        let wanted = Wanted { build_id: Some(&build_id), crc: None, not: file.id() };
        // A path that does not start at the root starts where the debug file
        // itself is, links followed.
        let here = std::fs::read_link(file.path());
        let whole = here.ok().and_then(|p| Some(p.parent()?.join(&path))).unwrap_or_else(|| path.clone());
        let looked = first(self.of_build_id(&build_id).into_iter().chain(self.of_path(&whole)), &wanted);
        let why = match looked.refused {
            Some((place, why)) => format!("{}: {why}", place.display()),
            None => format!("{} is not on this machine", path.display()),
        };
        looked.found.map(Some).ok_or((build_id, why))
    }

    /// The files that can be the one at `path`, each with its headers: in the
    /// directories the user named, by its name alone or under its whole path, in
    /// the program's file system, and here.
    pub fn at<'a>(&'a self, path: &'a Path) -> impl Iterator<Item = (MappedFile, ElfHeaders)> + 'a {
        let open = |place: Place| {
            let file = mapped::open_in(place.root, &place.path, 0, mapped::MAX_FILE_BYTES).ok()?;
            let headers = ElfHeaders::read(&file)?;
            Some((file, headers))
        };
        self.of_path(path).filter_map(open)
    }

    fn of_path<'a>(&'a self, path: &'a Path) -> impl Iterator<Item = Place<'a>> {
        let flat = self.named.iter().filter_map(move |d| Some(Place::new(None, d.join(path.file_name()?))));
        let roots = self.named.iter().map(|d| Some(&**d)).chain([self.root.as_deref(), None]);
        flat.chain(roots.map(move |root| Place::new(root, path.to_path_buf())))
    }

    /// Where the debug file of build ID `id` can be.
    fn of_build_id(&self, id: &[u8]) -> Vec<Place<'_>> {
        // Shorter ones identify nothing.
        if id.len() < 8 {
            return Vec::new();
        }
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let under = format!(".build-id/{}/{}.debug", hex(&id[..1]), hex(&id[1..]));
        let installed = Path::new(DIRECTORY).join(&under);
        let mut places = Vec::new();
        for dir in &self.named {
            places.push(Place::new(None, dir.join(&under)));
            places.push(Place::new(Some(dir), installed.clone()));
        }
        places.extend(self.root.as_deref().map(|root| Place::new(Some(root), installed.clone())));
        places.push(Place::new(None, installed));
        places.extend(self.fetched.iter().map(|d| Place::new(None, d.join(hex(id)).join("debuginfo"))));
        places
    }

    /// Where the debug file of the file at `path` can be by its name: the one
    /// that `link` gives it, and in the directories the user named also its
    /// own, with `.debug` behind it or without.
    fn of_name(&self, path: &Path, link: Option<&OsStr>) -> Vec<Place<'_>> {
        let (Some(dir), Some(own)) = (path.parent(), path.file_name()) else { return Vec::new() };
        let mut places = Vec::new();
        let names = link.into_iter().map(OsStr::to_owned).chain([with_debug(own), own.to_owned()]);
        for (named, name) in self.named.iter().flat_map(|d| names.clone().map(move |n| (d, n))) {
            // The stripped file, of any build, can be there under its name.
            let its_own = name != own;
            let flat = [named.join(&name), named.join(".debug").join(&name)].map(|path| (None, path));
            let under = beside(dir, &name).into_iter().map(|path| (Some(&**named), path));
            places.extend(flat.into_iter().chain(under).map(|(root, path)| Place { root, path, its_own }));
        }
        let Some(link) = link else { return places };
        for root in self.root.iter().map(|r| Some(&**r)).chain([None]) {
            places.extend(beside(dir, link).into_iter().map(|path| Place::new(root, path)));
        }
        places
    }
}

/// `name` with `.debug` behind it.
fn with_debug(name: &OsStr) -> OsString {
    let mut name = name.to_owned();
    name.push(".debug");
    name
}

/// Where the debug file called `name` of a file in directory `dir` can be:
/// beside it, in `.debug` there, or in the directory of debug files, under the
/// path of `dir`, which packages older than the move of `/lib` into `/usr/lib`
/// give without `/usr`.
fn beside(dir: &Path, name: &OsStr) -> Vec<PathBuf> {
    let installed = |dir: &Path| Path::new(DIRECTORY).join(dir.strip_prefix("/").unwrap_or(dir)).join(name);
    let mut places = vec![dir.join(name), dir.join(".debug").join(name), installed(dir)];
    places.extend(dir.strip_prefix("/usr").ok().map(installed));
    places
}

/// The first of `places` that has the file wanted.
fn first<'a>(places: impl IntoIterator<Item = Place<'a>>, wanted: &Wanted) -> Lookup {
    let mut refused = None;
    for place in places {
        let Ok(file) = mapped::open_in(place.root, &place.path, 0, mapped::MAX_FILE_BYTES) else { continue };
        // debuginfod's clients note with an empty file that no server has one.
        if file.id() == wanted.not || file.size() == 0 {
            continue;
        }
        match check(&file, wanted) {
            Ok(Some(headers)) => {
                let found = Some(DebugFile { file, headers, place: place.path });
                return Lookup { found, refused: None };
            }
            Ok(None) => {}
            Err(why) if place.its_own => drop(refused.get_or_insert((place.path, why))),
            Err(_) => {}
        }
    }
    Lookup { found: None, refused }
}

/// The headers of `file` if it is the one wanted, or why it is not; nothing for
/// one that is of the right build and names nothing, such as another copy of
/// the stripped file.
fn check(file: &MappedFile, wanted: &Wanted) -> Result<Option<ElfHeaders>, &'static str> {
    let headers = ElfHeaders::read(file).ok_or("it is not an ELF file")?;
    match (wanted.build_id, headers.build_id(), wanted.crc) {
        (Some(id), Some(there), _) if id == there => {}
        (Some(_), Some(_), _) => return Err("it is from another build: its build ID is different"),
        (Some(_), None, _) => return Err("it has no build ID to check"),
        (None, _, Some(crc)) if crc32(file) == Some(crc) => {}
        (None, _, Some(_)) => return Err("it is not the file that the link points to: its CRC-32 is different"),
        (None, _, None) => return Err("the file that it would belong to has no build ID to check"),
    }
    Ok((headers.has_symbols() || headers.has_debug_information()).then_some(headers))
}

/// The CRC-32 of the whole file, as a link gives it.
fn crc32(file: &MappedFile) -> Option<u32> {
    let mut hasher = crc32fast::Hasher::new();
    let (mut at, mut buf) = (0, vec![0; 64 << 10]);
    loop {
        match file.read_at(at, &mut buf).ok()? {
            0 => return Some(hasher.finalize()),
            n => hasher.update(&buf[..n]),
        }
        at += buf.len() as u64;
    }
}

/// The contents of the section called `name`, a short one.
fn short_section(file: &MappedFile, headers: &ElfHeaders, name: &str) -> Option<Vec<u8>> {
    let section = headers.section(name).filter(|s| s.size <= MAX_LINK && !s.compressed)?;
    let mut out = Vec::new();
    Contents::of(section, file).read_to_end(&mut out).ok()?;
    Some(out)
}

/// The link to the debug file: its name, and the CRC-32 of its contents. A name
/// that is a path is none: the file would be wherever the program says.
fn link(file: &MappedFile, headers: &ElfHeaders) -> Option<(OsString, u32)> {
    let text = short_section(file, headers, ".gnu_debuglink")?;
    let end = text.iter().position(|&b| b == 0)?;
    let crc = text.get((end + 1).next_multiple_of(4)..)?.first_chunk()?;
    let name = OsString::from_vec(text[..end].to_vec());
    let plain = Path::new(&name).file_name() == Some(&name);
    plain.then(|| (name, u32::from_le_bytes(*crc)))
}

/// The file that a debug file shares parts with: its path, and its build ID.
fn shared_link(file: &MappedFile, headers: &ElfHeaders) -> Option<(PathBuf, Vec<u8>)> {
    let text = short_section(file, headers, ".gnu_debugaltlink")?;
    let end = text.iter().position(|&b| b == 0).filter(|&end| end > 0)?;
    Some((PathBuf::from(OsStr::from_bytes(&text[..end])), text[end + 1..].to_vec()))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::ffi::OsStrExt;

    use mlv_testkit::elf::{section, with_sections};
    use mlv_testkit::programs;

    use super::*;

    /// A directory for the files of one test, which goes with it.
    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Dir {
            let dir = std::env::temp_dir().join(format!("mlv-debugfile-{name}-{}", std::process::id()));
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

    /// A stripped program, and its debug file.
    fn stripped() -> Option<(Vec<u8>, Vec<u8>)> {
        let path = programs::split_code_stripped()?;
        Some((fs::read(path).unwrap(), fs::read(format!("{path}.debug")).unwrap()))
    }

    const LINKED: &str = "split-code-stripped.debug";

    /// What is found for the file at `path`.
    fn look(path: &Path, places: &Places) -> Lookup {
        let file = MappedFile::of(fs::File::open(path).unwrap()).unwrap();
        let headers = ElfHeaders::read(&file).unwrap();
        places.debug_file(&file, &headers, path)
    }

    fn hex_id(file: &[u8]) -> String {
        section(file, ".note.gnu.build-id")[16..].iter().map(|b| format!("{b:02x}")).collect()
    }

    /// A debug file is found in each of the places that tools put them in, in
    /// the directories the user names, in a container's file system, and among
    /// those debuginfod's clients fetched; not the stripped file itself, nor the
    /// empty file those leave where no server has one.
    #[test]
    fn debug_files_are_found_where_tools_put_them() {
        let Some((program, debug)) = stripped() else { return };
        let id = hex_id(&program);
        let by_id = format!(".build-id/{}/{}.debug", &id[..2], &id[2..]);
        // Where the program is, for itself.
        let had = "/opt/app/program";
        let is_found_at = |case: &str, places: &dyn Fn(PathBuf) -> Places| {
            let dir = Dir::new("places");
            let file = MappedFile::of(fs::File::open(dir.write("program", &program)).unwrap()).unwrap();
            let headers = ElfHeaders::read(&file).unwrap();
            let places = places(dir.0.clone());
            assert!(places.debug_file(&file, &headers, Path::new(had)).found.is_none(), "{case}: before");
            dir.write(case, &debug);
            let found = places.debug_file(&file, &headers, Path::new(had)).found;
            found.is_some_and(|f| f.headers.has_debug_information())
        };
        let under_a_root = [
            format!("opt/app/{LINKED}"),
            format!("opt/app/.debug/{LINKED}"),
            format!("usr/lib/debug/opt/app/{LINKED}"),
            format!("usr/lib/debug/{by_id}"),
        ];
        for case in &under_a_root {
            assert!(is_found_at(case, &|root| Places { root: Some(root), ..Places::default() }), "{case}");
        }
        let named = [LINKED, &format!(".debug/{LINKED}"), &by_id, "program.debug", "opt/app/program.debug"];
        for case in named.into_iter().chain(under_a_root.iter().map(|case| &**case)) {
            assert!(is_found_at(case, &|dir| Places { named: vec![dir], ..Places::default() }), "{case}");
        }
        let dir = Dir::new("fetched");
        let path = dir.write("program", &program);
        let places = Places { fetched: Some(dir.0.join("cache")), ..Places::default() };
        dir.write(&format!("cache/{id}/debuginfo"), b"");
        let looked = look(&path, &places);
        assert!(looked.found.is_none() && looked.refused.is_none(), "{looked:?}");
        dir.write(&format!("cache/{id}/debuginfo"), &debug);
        assert!(look(&path, &places).found.is_some());
    }

    /// One of another build is refused, and the next place looked at; without a
    /// build ID, the checksum in the link tells.
    #[test]
    fn a_debug_file_is_taken_for_its_own_file_only() {
        let Some((program, debug)) = stripped() else { return };
        let dir = Dir::new("own");
        let path = dir.write("program", &program);
        let mut note = section(&debug, ".note.gnu.build-id").to_vec();
        note[16] ^= 1;
        let other = with_sections(&debug, &[(".note.gnu.build-id", Some((2, &note)))]);
        let wrong = dir.write(LINKED, &other);
        let (place, why) = look(&path, &Places::default()).refused.expect("refused");
        assert_eq!((&place, why.contains("another build")), (&wrong, true), "{why}");
        dir.write(&format!(".debug/{LINKED}"), &debug);
        let looked = look(&path, &Places::default());
        assert!(looked.found.is_some() && looked.refused.is_none(), "{looked:?}");

        let dir = Dir::new("no-id");
        let note = section(&program, ".note.gnu.build-id");
        let at = note.as_ptr() as usize - program.as_ptr() as usize;
        let mut no_id = program.clone();
        no_id[at..at + note.len()].fill(0);
        let path = dir.write("program", &no_id);
        dir.write(LINKED, &debug);
        assert!(look(&path, &Places::default()).found.is_some());
        dir.write(LINKED, &other);
        let (_, why) = look(&path, &Places::default()).refused.expect("refused");
        assert!(why.contains("CRC-32"), "{why}");
    }

    /// A link leads to a file of its name beside the program, nowhere else, and
    /// to no FIFO, which would be waited on for ever.
    #[test]
    fn a_link_leads_nowhere_else() {
        let Some((program, debug)) = stripped() else { return };
        let dir = Dir::new("link");
        let elsewhere = dir.write("elsewhere/file.debug", &debug);
        let mut link = elsewhere.as_os_str().as_bytes().to_vec();
        link.resize((link.len() + 1).next_multiple_of(4), 0);
        link.extend(crc32fast::hash(&debug).to_le_bytes());
        let path = dir.write("program", &with_sections(&program, &[(".gnu_debuglink", Some((0, &link)))]));
        assert!(look(&path, &Places::default()).found.is_none());
        let path = dir.write("with-fifo", &program);
        let fifo = std::ffi::CString::new(dir.0.join(LINKED).as_os_str().as_bytes()).unwrap();
        // SAFETY: a valid path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(look(&path, &Places::default()).found.is_none());
    }

    /// What dwz moved out of a debug file is found by its path, which counts from
    /// the debug file, and in the directories named; only the very file is taken.
    #[test]
    fn the_file_of_shared_parts_is_found_by_its_build_id() {
        let Some(path) = programs::shared_names() else { return };
        let path = Path::new(path);
        let open = |path: &Path| {
            let file = MappedFile::of(fs::File::open(path).unwrap()).unwrap();
            (ElfHeaders::read(&file).unwrap(), file)
        };
        let (headers, file) = open(path);
        let shared = Places::default().shared(&file, &headers).unwrap().expect("shared parts");
        assert_eq!(shared.headers.build_id(), Some(&[0x11; 20][..]));
        let dir = Dir::new("shared");
        let part = fs::read(path.with_file_name("shared-part")).unwrap();
        let (headers, file) = open(&dir.write("shared-names", &fs::read(path).unwrap()));
        let (id, why) = Places::default().shared(&file, &headers).unwrap_err();
        assert_eq!((&id[..], why.contains("is not on this machine")), (&[0x11; 20][..], true), "{why}");
        dir.write("there/shared-part", &part);
        let named = Places { named: vec![dir.0.join("there")], ..Places::default() };
        assert!(named.shared(&file, &headers).unwrap().is_some());
        let mut note = section(&part, ".note.gnu.build-id").to_vec();
        note[16] ^= 1;
        dir.write("shared-part", &with_sections(&part, &[(".note.gnu.build-id", Some((2, &note)))]));
        let (_, why) = Places::default().shared(&file, &headers).unwrap_err();
        assert!(why.contains("another build"), "{why}");
        // A file that has all of its own asks for none.
        let Some(whole) = programs::split_code() else { return };
        let (headers, file) = open(Path::new(whole));
        assert!(Places::default().shared(&file, &headers).unwrap().is_none());
    }
}
