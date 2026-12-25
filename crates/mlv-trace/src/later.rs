//! Stacks to be named again, once a debug file that is on its way has come.
//!
//! Nothing waits for a file that is fetched (see [`crate::fetch`]). A stack
//! gets the names that are there, and those of the file when it comes: until
//! then it is held here, with where its code lay as it was named. The program may
//! map other files at the same addresses meanwhile, or be another program.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;

use mlv_core::FrameName;
use mlv_core::heap::StackId;
use mlv_proc::mapped::Mapping;

use crate::codefile::CodeFile;
use crate::fetch::{DebugFiles, Fetch, Outcome};
use crate::symbols::FileId;

/// A file of the program, mapped at `[start, end)` from `offset` on.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Part {
    start: u64,
    end: u64,
    offset: u64,
    file: FileId,
}

/// The files of a program, by address.
#[derive(Debug, Default, PartialEq, Eq)]
struct Layout(Vec<Part>);

impl Layout {
    fn of(maps: &[Mapping]) -> Layout {
        let part = |m: &Mapping| Part { start: m.start, end: m.end, offset: m.offset, file: (m.dev, m.inode) };
        Layout(maps.iter().filter(|m| m.is_file()).map(part).collect())
    }

    /// The file that the code before the return address `a` is in, and where.
    fn at(&self, a: u64) -> Option<(FileId, u64)> {
        let addr = a.saturating_sub(1);
        let part = self.0.get(self.0.partition_point(|p| p.end <= addr)).filter(|p| p.start <= addr)?;
        Some((part.file, addr - part.start + part.offset))
    }
}

/// A stack that is to be named again.
#[derive(Clone)]
pub(crate) struct HeldStack {
    pub id: StackId,
    frames: Box<[u64]>,
    layout: Rc<Layout>,
    /// The names of the frames that are in no file, in their order.
    elsewhere: Box<[FrameName]>,
}

/// Where a frame's name comes from.
pub(crate) enum At {
    File(FileId, u64),
    /// It is in no file, and keeps its name.
    Named(FrameName),
}

impl HeldStack {
    /// Its return addresses, and where each one's name comes from.
    pub(crate) fn frames(&self) -> impl Iterator<Item = (u64, At)> + '_ {
        let mut elsewhere = self.elsewhere.iter();
        self.frames.iter().map(move |&a| match self.layout.at(a) {
            Some((file, offset)) => (a, At::File(file, offset)),
            None => (a, At::Named(elsewhere.next().expect("one for each frame in no file").clone())),
        })
    }

    fn goes_through(&self, is_one: impl Fn(&FileId) -> bool) -> bool {
        self.frames.iter().any(|&a| self.layout.at(a).is_some_and(|(file, _)| is_one(&file)))
    }
}

/// The debug files that are on their way, and the stacks that wait for them.
pub(crate) struct Later {
    fetch: Option<&'static dyn Fetch>,
    /// The files they are for: the build ID asked for, and the file's name.
    waiting: HashMap<FileId, (Vec<u8>, String)>,
    stacks: Vec<HeldStack>,
    /// Where the files were mapped for the stack held last.
    layout: Rc<Layout>,
    /// The files whose debug files did not come, by the reason, until it is told.
    lacking: BTreeMap<String, Vec<String>>,
}

impl Default for Later {
    fn default() -> Later {
        Later {
            fetch: DebugFiles::of_process().fetch,
            waiting: HashMap::new(),
            stacks: Vec::new(),
            layout: Rc::default(),
            lacking: BTreeMap::new(),
        }
    }
}

impl Later {
    /// Nothing is on its way.
    pub(crate) fn is_over(&self) -> bool {
        self.waiting.is_empty()
    }

    /// Whether the debug file of the file `id` is on its way.
    pub(crate) fn awaits(&self, id: &FileId) -> bool {
        self.waiting.contains_key(id)
    }

    /// Whether something is on its way that is waited for still, now that there is
    /// nothing more to name.
    pub(crate) fn goes_on(&self) -> bool {
        !self.is_over() && self.fetch.is_some_and(|fetch| fetch.goes_on())
    }

    /// Asks for the debug file that `code`, the file `id`, lacks, if it lacks one.
    pub(crate) fn ask(&mut self, id: FileId, code: &CodeFile) {
        let (Some(fetch), Some(build_id)) = (self.fetch, code.missing()) else { return };
        // One that is here already is not what was missing after all.
        if fetch.outcome(build_id) != Some(Outcome::Here) {
            fetch.ask(build_id);
            self.waiting.insert(id, (build_id.to_vec(), code.name_of_file()));
        }
    }

    /// Holds those of `stacks`, which got `names` in a program of the mappings
    /// `maps`, that go through a file whose debug file is on its way. Returns which.
    pub(crate) fn hold(
        &mut self,
        stacks: &[(StackId, Vec<u64>)],
        names: &[Vec<FrameName>],
        maps: &[Mapping],
    ) -> HashSet<StackId> {
        let mut held = HashSet::new();
        if self.is_over() {
            return held;
        }
        let layout = Layout::of(maps);
        if *self.layout != layout {
            self.layout = Rc::new(layout);
        }
        for ((id, frames), names) in stacks.iter().zip(names) {
            let in_no_file = frames.iter().zip(names).filter(|(a, _)| self.layout.at(**a).is_none());
            let elsewhere = in_no_file.map(|(_, name)| name.clone()).collect();
            let (id, frames, layout) = (*id, frames[..].into(), self.layout.clone());
            let stack = HeldStack { id, frames, layout, elsewhere };
            if stack.goes_through(|file| self.awaits(file)) {
                held.insert(stack.id);
                self.stacks.push(stack);
            }
        }
        held
    }

    /// The files whose debug files have come since this was last asked.
    pub(crate) fn arrived(&mut self) -> Vec<FileId> {
        let Some(fetch) = self.fetch else { return Vec::new() };
        let mut arrived = Vec::new();
        let lacking = &mut self.lacking;
        self.waiting.retain(|id, (build_id, name)| {
            let why = match fetch.outcome(build_id) {
                None => return true,
                Some(Outcome::Here) => {
                    arrived.push(*id);
                    return false;
                }
                Some(Outcome::None) => "debuginfod has none".into(),
                Some(Outcome::Failed(why)) => why,
            };
            lacking.entry(why).or_default().push(std::mem::take(name));
            false
        });
        arrived
    }

    /// Waits no longer: what has not come is lacking.
    pub(crate) fn give_up(&mut self) {
        let names = self.waiting.drain().map(|(_, (_, name))| name);
        self.lacking.entry("not downloaded in time".into()).or_default().extend(names);
    }

    /// The stacks held that go through one of `files`, and those that wait for no file any
    /// more. The others are held on.
    pub(crate) fn stacks_through(&mut self, files: &[FileId]) -> (Vec<HeldStack>, Vec<StackId>) {
        let through = self.stacks.iter().filter(|s| s.goes_through(|file| files.contains(file))).cloned().collect();
        let waits = |s: &HeldStack| s.goes_through(|file| self.waiting.contains_key(file));
        let (held, settled): (Vec<HeldStack>, Vec<HeldStack>) =
            std::mem::take(&mut self.stacks).into_iter().partition(waits);
        self.stacks = held;
        (through, settled.iter().map(|s| s.id).collect())
    }

    /// Which debug files did not come, and why, once nothing is on its way any
    /// more.
    pub(crate) fn report(&mut self) -> Vec<String> {
        if !self.is_over() {
            return Vec::new();
        }
        let lacking = std::mem::take(&mut self.lacking).into_iter().filter(|(_, names)| !names.is_empty());
        let line = |(why, mut names): (String, Vec<String>)| {
            names.sort();
            names.dedup();
            let files = if names.len() == 1 { "no debug file" } else { "no debug files" };
            format!("{files} of {}: {why}", names.join(", "))
        };
        lacking.map(line).collect()
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    use mlv_proc::debugfile::Places;
    use mlv_proc::mapped::MappedFile;
    use mlv_testkit::programs;

    use super::*;
    use crate::symbols::symbolizer;

    /// Gives what it is told to, and notes what it is asked for.
    #[derive(Default)]
    struct Server {
        asked: Mutex<Vec<Vec<u8>>>,
        outcome: Mutex<Option<Outcome>>,
    }

    impl Fetch for Server {
        fn ask(&'static self, id: &[u8]) {
            self.asked.lock().unwrap().push(id.to_vec());
        }

        fn outcome(&self, _: &[u8]) -> Option<Outcome> {
            self.outcome.lock().unwrap().clone()
        }

        fn goes_on(&self) -> bool {
            true
        }
    }

    const FILE: FileId = ((8, 1), 77);

    /// A stripped program whose debug file is to come to the directory given.
    fn stripped(fetched: &Path) -> Option<CodeFile> {
        let file = MappedFile::of(std::fs::File::open(programs::split_code_stripped()?).unwrap()).unwrap();
        let places = Places { fetched: Some(fetched.to_path_buf()), ..Places::default() };
        Some(CodeFile::open(file, Path::new("/opt/elsewhere/prog"), &places))
    }

    fn mapping(start: u64, inode: u64) -> Mapping {
        Mapping {
            start,
            end: start + 0x10000,
            perms: *b"r-xp",
            offset: 0,
            dev: (8, 1),
            inode,
            path: if inode == 0 { Vec::new() } else { b"/opt/elsewhere/prog".to_vec() },
            deleted: false,
        }
    }

    fn name(text: &str) -> FrameName {
        FrameName::from(text)
    }

    /// Stacks through a file whose debug file is on its way are held with where
    /// their code lay, and given back once it has come: those alone, and
    /// the names of frames in no file as they were.
    #[test]
    fn stacks_are_held_until_a_debug_file_has_come() {
        let dir = std::env::temp_dir().join(format!("mlv-later-{}", std::process::id()));
        let Some(mut code) = stripped(&dir) else { return };
        let offset = {
            use object::{Object, ObjectSymbol};
            let whole = std::fs::read(programs::split_code().unwrap()).unwrap();
            let file = object::File::parse(&*whole).unwrap();
            file.symbols().find(|s| s.name() == Ok("split_work")).unwrap().address()
        };
        let server: &'static Server = Box::leak(Box::default());
        let mut later = Later { fetch: Some(server), ..Later::default() };
        assert!(later.is_over() && !later.goes_on());
        later.ask(FILE, &code);
        assert!(!later.is_over() && later.goes_on());
        let id = code.missing().expect("stripped").to_vec();
        assert_eq!(*server.asked.lock().unwrap(), [&id[..]]);

        let maps = [mapping(0x10000, 77), mapping(0x40000, 78), mapping(0x70000, 0)];
        let stacks = [(1, vec![0x10000 + offset + 5, 0x70010]), (2, vec![0x40010])];
        let names = [vec![name("0x1"), name("made at run time")], vec![name("other")]];
        assert_eq!(later.hold(&stacks, &names, &maps), HashSet::from([1]));
        assert!(later.arrived().is_empty());
        let (through, settled) = later.stacks_through(&[]);
        assert!(through.is_empty() && settled.is_empty() && later.report().is_empty());

        let debug = format!("{}.debug", programs::split_code_stripped().unwrap());
        let place: PathBuf = dir.join(id.iter().map(|b| format!("{b:02x}")).collect::<String>());
        std::fs::create_dir_all(&place).unwrap();
        std::fs::copy(debug, place.join("debuginfo")).unwrap();
        *server.outcome.lock().unwrap() = Some(Outcome::Here);
        let arrived = later.arrived();
        assert_eq!((&arrived[..], later.is_over()), (&[FILE][..], true));
        code = code.again();
        later.ask(FILE, &code);
        assert!(later.is_over(), "nothing is missing any more");
        let (stacks, settled) = later.stacks_through(&arrived);
        assert_eq!((stacks.iter().map(|s| s.id).collect(), settled), (vec![1], vec![1]));
        let names = stacks[0].frames().map(|(_, at)| match at {
            At::File(FILE, offset) => code.name(&symbolizer(), offset).expect("named").function().to_string(),
            At::File(..) => panic!("another file"),
            At::Named(name) => name.function().to_string(),
        });
        assert_eq!(names.collect::<Vec<_>>(), ["split_work", "made at run time"]);
        let (through, settled) = later.stacks_through(&arrived);
        assert!(through.is_empty() && settled.is_empty(), "given back once");
        assert!(later.report().is_empty(), "nothing is lacking");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// What does not come is told once, when nothing is on its way any more, the
    /// files together that lack theirs for one reason.
    #[test]
    fn debug_files_that_do_not_come_are_told() {
        let Some(code) = stripped(Path::new("/nowhere")) else { return };
        let server: &'static Server = Box::leak(Box::default());
        let mut later = Later { fetch: Some(server), ..Later::default() };
        for inode in [1, 2] {
            later.ask(((8, 1), inode), &code);
        }
        *server.outcome.lock().unwrap() = Some(Outcome::None);
        assert!(later.arrived().is_empty());
        assert_eq!(later.report(), ["no debug file of prog: debuginfod has none"]);
        assert!(later.report().is_empty(), "told once");
        *server.outcome.lock().unwrap() = None;
        later.ask(FILE, &code);
        assert!(later.arrived().is_empty() && later.report().is_empty());
        later.give_up();
        assert_eq!(later.report(), ["no debug file of prog: not downloaded in time"]);
    }
}
