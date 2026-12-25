//! Function names for captured stacks, resolved in the background.
//!
//! Stacks are interned by the translator; each new one is sent here, and the
//! names come back later as a `StackNames` event. Resolving goes through
//! blazesym, which reads the ELF symbols (and debug information, when
//! present) of each binary, and demangles C++ and Rust names. Where the
//! debug information says, a frame is named by its source: the functions
//! the compiler inlined at its address, then its own, each at its file and
//! line ([`FrameName`]). A frame in a
//! file the target maps is named from that file, opened here as the very
//! file mapped, or from its debug file (see [`crate::codefile`]);
//! blazesym's own reading of the process names the others. A frame in a
//! library whose functions are no allocation sites says so by its functions'
//! files ([`Library`]). The
//! names are recorded like any other event, so a recording can be replayed with
//! names on a machine that does not have the binaries.
//!
//! Names come after the stacks, often after the process has ended (a short
//! program's arrive after its end nearly all). Once a pinned process has
//! ended, its pid may name another process: nothing is read by the pid any
//! more, and its stacks are named from the mappings read before the end.
//!
//! # Programs
//!
//! A process that executes a program keeps its pid, and its addresses then
//! hold other code. A stack is named from the mappings of the program that
//! used it, never from another's:
//!
//! - The translator tells the symbolizer of each program the process starts
//!   ([`Ask::Program`]) in order with the stacks: a program's stacks come
//!   after its start and before the next program's.
//! - The mappings are read at once when a program starts, unless the start
//!   of a later program has come too: the process runs that one by then. A
//!   reading is kept only if it shows the program last started: its
//!   [`Identity`] (the vDSO's address and the executable) as its start
//!   said it, or else as the program's first reading showed it.
//! - The collector's reader reads them too, as it takes the record of the
//!   program's start, and that [`Reading`] comes with the start: a program
//!   that is gone by the time the symbolizer looks, which can be busy with the
//!   names of the one before, is named from it. The agent holds a program at
//!   its exit until its reader has taken that record.
//! - A forked child runs its parent's program, with the same mappings, and can
//!   have ended before anything is read of it. So it starts with the mappings
//!   last read of its parent ([`LastRead`]), until its own are read.
//! - A reading that shows another program means that the process has
//!   executed one, whose start the translator has not passed on yet. The
//!   stacks of the program before are still to come: they are named from its
//!   own mappings, read while it ran; their frames that lie outside them
//!   stand as addresses.
//!
//! A program that executes another before its mappings could be read, just
//! after its start, keeps its stacks unnamed. Both collectors say who a
//! program is at its start: the preload agent in its start record, the eBPF
//! programs in their exec record, read from the kernel's own record of the
//! new address space. On a kernel that does not describe its types (BTF),
//! eBPF's record cannot say it, and the program's first reading is taken
//! for it. A program that executes another after its start was passed on,
//! and before that reading, can then have its stacks named from the next
//! program's mappings: its frames lie outside them while addresses are
//! randomized, and can fall in the next program's code where they are not.

use std::collections::{HashMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use blazesym::Pid;
use blazesym::symbolize::cache::{self, Cache};
use blazesym::symbolize::source::{Process, Source};
use blazesym::symbolize::{Input, Symbolized, Symbolizer};
use mlv_core::heap::StackId;
use mlv_core::site::is_library_file;
use mlv_core::{Body, Collector, Event, FrameName, Layer, Layers, Message, Source as EventSource, SourceLine};
use mlv_ebpf_common::python;
use mlv_proc::debugfile::Places;
use mlv_proc::mapped::{self, Mapping};
use mlv_proc::target::Pin;

use crate::codefile::CodeFile;
use crate::cut_short::reading;
use crate::demangle::demangle;
use crate::fetch::DebugFiles;
use crate::later::{At, HeldStack, Later};
use crate::python::{Codes, Patience};

/// What the symbolizer is told, in the order the process did it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ask {
    /// Name this stack, used by the program started last.
    Stack(StackId, Vec<u64>),
    /// The process started a program: the first one traced, or one it
    /// executed. Its identity, when its start said it, and its mappings, when
    /// they were read as memlive took its start.
    Program(Option<Identity>, Option<Box<Reading>>),
}

/// The mappings of a process, read by its pid while it ran, and who they
/// show the program is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reading {
    pub(crate) maps: Arc<Vec<Mapping>>,
    pub(crate) id: Identity,
}

impl Reading {
    /// Reads the mappings of process `pid`, pinned by `pin`: none once it
    /// has ended, or without a pin, since its pid may then name another
    /// process.
    pub fn take(pid: u32, pin: Option<&Pin>) -> Option<Reading> {
        refresh(pid, pin, &mut false)
    }
}

/// The last reading of the program that a process runs, whoever made it: the
/// collector's reader as it took the program's start, or the symbolizer since.
#[derive(Clone, Debug, Default)]
struct LastRead(Arc<Mutex<Last>>);

#[derive(Debug, Default)]
struct Last {
    /// How many programs the process was seen to start. The symbolizer can still be
    /// busy with an earlier one, whose readings are not kept then.
    programs: u64,
    reading: Option<Reading>,
}

impl LastRead {
    fn lock(&self) -> MutexGuard<'_, Last> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The process started another program, read already as `reading` or not yet.
    fn started(&self, reading: Option<Reading>) {
        let mut last = self.lock();
        *last = Last { programs: last.programs + 1, reading };
    }

    /// `reading` shows the program that was the process's `number`th to start: 0 is
    /// the one it ran before.
    fn read(&self, number: u64, reading: Reading) {
        let mut last = self.lock();
        if last.programs == number {
            last.reading = Some(reading);
        }
    }

    fn get(&self) -> Option<Reading> {
        self.lock().reading.clone()
    }
}

/// The stacks of a process that have their names, each with the time of the event that
/// brought them. A stack that waits for a debug file is not among them: better names are to
/// come.
#[derive(Clone, Debug, Default)]
pub(crate) struct Named(Arc<Mutex<HashMap<StackId, u64>>>);

impl Named {
    fn lock(&self) -> MutexGuard<'_, HashMap<StackId, u64>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The names of `stacks` were sent, in events of the times given with them.
    pub(crate) fn sent(&self, stacks: impl IntoIterator<Item = (StackId, u64)>) {
        self.lock().extend(stacks);
    }
}

/// How a process's translator asks its symbolizer for names, and what the two share.
#[derive(Clone, Debug)]
pub struct Asker {
    tx: Sender<Ask>,
    last: LastRead,
    pub(crate) named: Named,
}

impl From<Sender<Ask>> for Asker {
    fn from(tx: Sender<Ask>) -> Asker {
        Asker { tx, last: LastRead::default(), named: Named::default() }
    }
}

impl Asker {
    pub(crate) fn ask(&self, ask: Ask) {
        let _ = self.tx.send(ask);
    }

    /// What to ask when the process starts the program `id`, read already as
    /// `reading`, each if known.
    pub(crate) fn program(&self, id: Option<Identity>, reading: Option<Reading>) -> Ask {
        self.last.started(reading.clone());
        Ask::Program(id, reading.map(Box::new))
    }

    /// The last reading of the program the process runs, which a child that it forks
    /// starts as a copy of. None if nothing was read yet.
    pub(crate) fn last_read(&self) -> Option<Reading> {
        self.last.get()
    }

    /// The stacks that a child which the process of `parent` forked starts with, and that
    /// had their names sent before `ns`. The copy of the parent's model has these names too:
    /// neither the child nor its own children ask for them again.
    pub(crate) fn named_before(&self, parent: Option<&Asker>, ns: u64) -> MutexGuard<'_, HashMap<StackId, u64>> {
        let mut named = self.named.lock();
        if let Some(parent) = parent {
            named.clone_from(&parent.named.lock());
        }
        named.retain(|_, sent| *sent < ns);
        named
    }
}

/// What tells one program a process runs from the next one it executes:
/// the address of its vDSO, which the kernel places anew at each exec while
/// it randomizes addresses, and the inode of its executable, which tells
/// two programs apart where it does not. 0 is a part not known.
///
/// When addresses are not randomized, two runs of the same executable look
/// the same. They map the same files at the same addresses, except for
/// libraries loaded later, so taking one for the other gives the same
/// names.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Identity {
    pub vdso: u64,
    pub exe_inode: u64,
}

impl Identity {
    /// Whether `other` is surely another program: a part known in both
    /// differs. A part either does not know tells nothing.
    pub(crate) fn differs(&self, other: &Identity) -> bool {
        let apart = |a: u64, b: u64| a != 0 && b != 0 && a != b;
        apart(self.vdso, other.vdso) || apart(self.exe_inode, other.exe_inode)
    }

    /// This identity, with the parts it does not know taken from `other`.
    pub(crate) fn or(self, other: Identity) -> Identity {
        let pick = |a: u64, b: u64| if a != 0 { a } else { b };
        Identity { vdso: pick(self.vdso, other.vdso), exe_inode: pick(self.exe_inode, other.exe_inode) }
    }
}

pub struct Symbols {
    asker: Option<Asker>,
    /// Closes once every stack asked for has names, though better ones may
    /// still come.
    named: Receiver<()>,
    thread: Option<JoinHandle<()>>,
}

impl Symbols {
    /// Names stacks of `pid`, pinned by `pin` if it was; the names go to
    /// `out` as events from `source`. `codes` says what the Python functions in
    /// them are.
    pub fn spawn(
        pid: u32,
        pin: Option<Arc<Pin>>,
        out: SyncSender<Message>,
        clock: fn() -> u64,
        source: EventSource,
        codes: Arc<Codes>,
    ) -> Symbols {
        let (tx, rx) = mpsc::channel();
        let asker = Asker::from(tx);
        let (last, told) = (asker.last.clone(), asker.named.clone());
        let (busy, named) = mpsc::channel();
        // A process the caller did not pin (a child) is pinned here.
        // Without a pin, the process was gone already: nothing is read by
        // its pid.
        let pin = pin.or_else(|| Pin::new(pid).ok().map(Arc::new));
        let thread = thread::Builder::new()
            .name("mlv-symbols".into())
            .spawn(move || {
                // Its fault stops the names of the code.
                let fault_out = out.clone();
                let stops = Layers::of(&[Layer::Names]);
                mlv_core::fault::guard_sending(Collector::Symbols, stops, clock, &fault_out, || {
                    run(pid, pin.as_deref(), rx, last, told, out, clock, source, Functions::of(codes), busy)
                });
            })
            .expect("spawning the symbolizer thread");
        Symbols { asker: Some(asker), named, thread: Some(thread) }
    }

    pub fn asker(&self) -> Asker {
        self.asker.clone().expect("present until dropped")
    }
}

impl Drop for Symbols {
    fn drop(&mut self) {
        self.asker = None;
        // Nothing is sent: it closes. The thread may go on for names that come
        // later. It keeps the session's events from ending, and nothing else
        // waits for it, least of all the program.
        let _ = self.named.recv();
        if let Some(t) = self.thread.take().filter(|_| DebugFiles::of_process().fetch.is_none()) {
            mlv_core::fault::join(t);
        }
    }
}

/// The mapping of `maps` that holds `addr`. The kernel lists a process's
/// mappings by address, so the lookup is a binary search: a program can
/// have tens of thousands.
fn mapping_at(maps: &[Mapping], addr: u64) -> Option<&Mapping> {
    maps.get(maps.partition_point(|m| m.end <= addr)).filter(|m| m.contains(addr))
}

/// The shortest time between two readings of the mappings while nothing
/// asks for one sooner.
const READ_EVERY: Duration = Duration::from_millis(500);

/// Stacks named again in one message at most.
const NAMED_AT_ONCE: usize = 1024;

/// How often to look whether a debug file that is fetched has come.
const LOOK_EVERY: Duration = Duration::from_millis(200);

/// Whether to read the mappings again, read `since` ago in `took`, or never
/// (`since` None). Reading them, here and by blazesym, costs about 2.5 µs a
/// mapping on the development machine: 50 ms for a program with 20 000.
/// They are read again
/// - at once when a frame lies in none of them (`unknown`): it is in memory
///   mapped since, such as a library loaded;
/// - otherwise every [`READ_EVERY`], or 1000 times what a reading takes
///   when that is longer, which keeps the readings to 0.1% of a core: as
///   root, the agent's stacks and eBPF's are named by a thread each. They
///   keep the names of what is mapped when the process ends, which its
///   stacks named after the end are named from, and close the files
///   unmapped.
fn read_again(since: Option<Duration>, took: Duration, unknown: bool) -> bool {
    unknown || since.is_none_or(|since| since >= READ_EVERY.max(took * 1000))
}

/// Whether the program may have mapped or unmapped files since the last
/// reading of its mappings, its processor time `now` and `then` (as that
/// reading began; see `mlv_proc::target::cpu_time`): only its own calls do
/// that, and it did not run while its time stood still. A file renamed
/// meanwhile names the same frames: files are opened as the very file mapped.
fn ran_since(now: Option<u64>, then: Option<u64>) -> bool {
    now.is_none() || now != then
}

/// The most addresses kept as lying in no mapping; past it, all are
/// forgotten.
const MAX_OUTSIDE: usize = 4096;

/// The program the process runs, as the symbolizer was last told, and what
/// was read of it.
#[derive(Default)]
struct Program {
    /// How many programs the process was seen to start, up to this one.
    number: u64,
    /// Who it is: as its start said it, with the parts the start did not
    /// know taken from the first reading of the program.
    id: Identity,
    /// Its mappings, as last read while it ran, or as its parent's were last read
    /// before it was forked; none before.
    maps: Arc<Vec<Mapping>>,
    /// A reading showed another program: the process has executed one
    /// since. Nothing more is read for this one.
    replaced: bool,
    /// Frames that lay in no mapping just after a reading of it: return
    /// addresses a walk of the stack took from something else than a frame.
    /// They ask for no reading again: one per stack would cost what reading
    /// every batch did.
    outside: HashSet<u64>,
}

impl Program {
    /// The one that the process started after this one, of identity `id` when known.
    fn next(&self, id: Option<Identity>) -> Program {
        Program { number: self.number + 1, id: id.unwrap_or_default(), ..Program::default() }
    }

    /// Keeps what was read, if it is of this program; false if it is of another,
    /// which replaced this one.
    fn take(&mut self, Reading { maps, id }: Reading) -> bool {
        if self.id.differs(&id) {
            self.replaced = true;
            return false;
        }
        self.id = self.id.or(id);
        self.maps = maps;
        true
    }

    fn reading(&self) -> Reading {
        Reading { maps: self.maps.clone(), id: self.id }
    }
}

/// The mappings of process `pid`, and the identity of the program they
/// belong to: the address of its vDSO, and its executable's inode if the
/// mappings hold that file. The executable is looked up apart from the
/// mappings, so an exec in between gives a file the mappings do not hold,
/// whose inode is then left out.
fn read_identified(pid: u32) -> Option<Reading> {
    let maps = mapped::read(pid).ok().filter(|m| !m.is_empty())?;
    let vdso = maps.iter().find(|m| m.path == b"[vdso]").map_or(0, |m| m.start);
    let exe = std::fs::metadata(mlv_proc::target::memory_file(pid, "exe")).map_or(0, |m| m.ino());
    let exe_inode = if exe != 0 && maps.iter().any(|m| m.inode == exe) { exe } else { 0 };
    Some(Reading { maps: Arc::new(maps), id: Identity { vdso, exe_inode } })
}

/// Names for `frames`, which are return addresses: the call instruction is
/// just before each one, so the byte before is what gets looked up (the
/// return address itself can already belong to the next function).
pub fn names(symbolizer: &Symbolizer, src: &Source, frames: &[u64]) -> Vec<FrameName> {
    let addrs: Vec<u64> = frames.iter().map(|a| a.saturating_sub(1)).collect();
    match symbolizer.symbolize(src, Input::AbsAddr(&addrs)) {
        Ok(syms) => syms
            .iter()
            .zip(frames)
            .map(|(s, &a)| match s {
                Symbolized::Sym(sym) => demangle(&sym.name).into(),
                Symbolized::Unknown(_) => address(a),
            })
            .collect(),
        Err(_) => frames.iter().map(|&a| address(a)).collect(),
    }
}

/// How a frame reads that nothing names and that lies in no file: as its return
/// address.
pub(crate) fn address(a: u64) -> FrameName {
    format!("{a:#x}").into()
}

/// A library whose functions are no allocation sites, such as the C library
/// (see `mlv_core::site`). Its functions are told by the file they are in: many
/// have no name, and the name of others says nothing of whose they are.
///
/// In a Python program these are all libraries that were installed, Python's own
/// extension modules too: the function of Python that called them is the site.
struct Library {
    path: Arc<str>,
}

impl Library {
    /// The library that `m` maps, if it maps one.
    fn at(m: &Mapping) -> Option<Library> {
        Library::named(&m.name(), false)
    }

    /// The library that the file at `path` is, if it is one, in a program that is one of
    /// Python or not.
    fn named(path: &str, of_python: bool) -> Option<Library> {
        let path = path.strip_prefix("/memfd:").unwrap_or(path);
        let is_library = is_library_file(path) || of_python && mlv_core::python::is_installed(path);
        is_library.then(|| Library { path: path.into() })
    }

    /// `name`, of a frame in the library, with the library in the file of each
    /// function: as the place of the source file that the debug information
    /// names (`libc.so.6/string/strdup.c`), or alone where it names none.
    fn of(&self, name: &FrameName) -> FrameName {
        let library = self.path.rsplit('/').next().unwrap_or(&self.path);
        let in_library = |l: &SourceLine| {
            let file = l.file.as_ref().map(|file| Arc::from(format!("{library}/{}", downwards(file))));
            SourceLine { function: l.function.clone(), file: file.or(Some(self.path.clone())), line: l.line }
        };
        FrameName::new(name.lines().iter().map(in_library).collect()).unwrap_or_else(|| name.clone())
    }
}

/// The path `file` without what leads up in it before its first name: glibc's
/// debug information names `./string/strdup.c`.
fn downwards(mut file: &str) -> &str {
    while let Some(rest) = ["/", "./", "../"].iter().find_map(|up| file.strip_prefix(up)) {
        file = rest;
    }
    file
}

/// `name`, of a frame of return address `a`, with the library it lies in, if
/// `maps` have one there.
fn in_library(maps: &[Mapping], a: u64, name: FrameName) -> FrameName {
    let library = mapping_at(maps, a.saturating_sub(1)).and_then(Library::at);
    library.map_or(name.clone(), |library| library.of(&name))
}

/// How a frame in a file reads that has no function there: as the place its
/// call returns to, `libfoo.so+0x1234`. Unlike its address in the program, that
/// says whose code it is, and is the same in every run.
///
/// `call` is the address of the call as the file counts addresses, which is what
/// `addr2line`, `objdump` and gdb ask for. Of a file that could not be opened,
/// only the offset of the call is known, which is given instead. The two differ
/// in what LLD links.
fn place(path: &Path, call: u64) -> FrameName {
    let file = path.file_name().unwrap_or(path.as_os_str());
    format!("{}+{:#x}", file.to_string_lossy(), call.saturating_add(1)).into()
}

/// blazesym as memlive asks it: for names as the files have them, which
/// [`demangle`] then makes readable, and from no file but the one it is given.
pub(crate) fn symbolizer() -> Symbolizer {
    Symbolizer::builder().enable_demangling(false).set_debug_dirs(Some([] as [&Path; 0])).build()
}

/// The most files kept open to name frames; past it, all are closed.
const MAX_OPEN_FILES: usize = 256;

/// The files frames are named from, each opened as the very file mapped
/// (`mlv_proc::mapped::open`) and kept, by its identity, while it is mapped:
/// what names its code is parsed once.
#[derive(Default)]
struct Files {
    open: HashMap<FileId, OpenFile>,
    /// The program is one of Python (see [`Library`]).
    of_python: bool,
    /// Those whose debug files are on their way.
    later: Later,
}

/// A mapped file's device and inode.
pub(crate) type FileId = ((u32, u32), u64);

/// A file of [`Files`], and how the frames in it are named so far.
///
/// A program's stacks share most of their return addresses: in a compile
/// of C++, 5.17 million frames have 18 810 addresses between them. Each
/// offset is named once, and every frame there shares the name.
struct OpenFile {
    code: CodeFile,
    /// The path it is mapped by.
    path: PathBuf,
    /// The library that the file is, if it is one of [`Library`].
    library: Option<Library>,
    /// How the frames at each offset asked for are named: by the source the
    /// file has there, the functions at the offset, with their files and lines
    /// where its debug information says, or by the place itself ([`place`])
    /// where the file has no function: a stripped binary keeps no names for
    /// its local functions. While the file is open, no other file can take
    /// its identity, so the names hold.
    names: HashMap<u64, FrameName>,
}

impl OpenFile {
    /// How the frame at `offset` in the file is named.
    fn name(&mut self, symbolizer: &Symbolizer, offset: u64) -> FrameName {
        let OpenFile { code, path, library, names } = self;
        names
            .entry(offset)
            .or_insert_with(|| {
                let function = code.name(symbolizer, offset);
                let name = function.unwrap_or_else(|| place(path, code.address(offset).unwrap_or(offset)));
                library.as_ref().map_or(name.clone(), |library| library.of(&name))
            })
            .clone()
    }
}

impl Files {
    /// The file mapping `m` of `pid` maps, if it could be confirmed; once
    /// the process has ended (`pid` None), by its path alone.
    fn get(&mut self, pid: Option<u32>, m: &Mapping) -> Option<&mut OpenFile> {
        let key = (m.dev, m.inode);
        if !self.open.contains_key(&key) {
            let file = match pid {
                Some(pid) => mapped::open(pid, m, mapped::MAX_FILE_BYTES),
                None => mapped::open_here(m, mapped::MAX_FILE_BYTES),
            }
            .ok()?;
            // Those that stacks are to be named from again stay.
            if self.open.len() >= MAX_OPEN_FILES && self.later.is_over() {
                self.open.clear();
            }
            let code = CodeFile::open(file, m.path(), &places(pid));
            self.later.ask(key, &code);
            let (path, library) = (m.path().to_path_buf(), Library::named(&m.name(), self.of_python));
            self.open.insert(key, OpenFile { code, path, library, names: HashMap::new() });
        }
        self.open.get_mut(&key)
    }

    /// Learns whether the program is one of Python. What was named before in a file that
    /// is a library only in one of the two is named again.
    fn are_of_python(&mut self, of_python: bool) {
        if std::mem::replace(&mut self.of_python, of_python) == of_python {
            return;
        }
        for file in self.open.values_mut() {
            let library = Library::named(&file.path.to_string_lossy(), of_python);
            if library.is_some() != file.library.is_some() {
                (file.library, file.names) = (library, HashMap::new());
            }
        }
    }

    /// Closes the files no longer in `maps`, unless stacks are to be named from
    /// them again.
    fn keep(&mut self, maps: &[Mapping]) {
        if self.later.is_over() {
            self.open.retain(|&(dev, inode), _| maps.iter().any(|m| (m.dev, m.inode) == (dev, inode)));
        }
    }

    /// Takes the debug files that have come since. Gives the stacks that are to be named
    /// again with them, and those that wait for no debug file any more.
    fn take_arrived(&mut self) -> (Vec<HeldStack>, Vec<StackId>) {
        let arrived = self.later.arrived();
        for &id in &arrived {
            let Some(file) = self.open.get_mut(&id) else { continue };
            (file.code, file.names) = (file.code.again(), HashMap::new());
            self.later.ask(id, &file.code);
        }
        self.later.stacks_through(&arrived)
    }

    fn names_of(&mut self, symbolizer: &Symbolizer, stack: &HeldStack) -> Vec<FrameName> {
        let name = |(a, at): (u64, At)| match at {
            At::File(id, offset) => self.open.get_mut(&id).map_or_else(|| address(a), |f| f.name(symbolizer, offset)),
            At::Named(name) => name,
        };
        stack.frames().map(name).collect()
    }

    /// What there is to say of debug files, each thing once: what is wrong with
    /// one, unless a better one is on its way, and which did not come.
    fn said(&mut self) -> Vec<String> {
        let settled = self.open.iter_mut().filter(|(id, _)| !self.later.awaits(id));
        let trouble: Vec<String> = settled.filter_map(|(_, file)| file.code.trouble()).collect();
        trouble.into_iter().chain(self.later.report()).collect()
    }
}

/// Where the debug files of the program of process `pid` can be, or of one that
/// has ended (None): in its own file system, which a container has, here, and
/// among those fetched.
pub(crate) fn places(pid: Option<u32>) -> Places {
    let root = pid.map(|pid| mlv_proc::target::memory_file(pid, "root"));
    Places { root, fetched: DebugFiles::of_process().fetched.clone(), named: Vec::new() }
}

/// Names from the ELF files themselves, for the frames in a file of the
/// target's mappings (as last read: a process that has exited keeps them).
/// Each file is opened as the very file mapped: a file replaced since, or
/// another machine's file at the same path, never names a frame, and a
/// link the program put at the path is never followed out of its root; one
/// that is found is read through the descriptor opened, so that an ending
/// process, which loses its mappings before its root (the kernel's
/// `exit_mm` comes before `exit_fs`), cannot take it away in between.
/// `pid` is None once the process has ended: its files are then found by
/// their paths alone. Each offset of a file is named once (see
/// [`OpenFile`]): as its function, or as the place it is where the file has
/// none.
fn names_from_files(
    symbolizer: &Symbolizer,
    pid: Option<u32>,
    maps: &[Mapping],
    files: &mut Files,
    frames: &[u64],
    names: &mut [Option<FrameName>],
) {
    for (i, &a) in frames.iter().enumerate() {
        if names[i].is_some() {
            continue;
        }
        let addr = a.saturating_sub(1);
        let Some(m) = mapping_at(maps, addr).filter(|m| m.is_file()) else { continue };
        let Some(file) = files.get(pid, m) else { continue };
        names[i] = Some(file.name(symbolizer, addr - m.start + m.offset));
    }
}

/// Names through blazesym's own reading of the process (`src`), for the
/// frames still unnamed that lie in no file of `maps`: code made at run
/// time, which a perf map names, and the vDSO. It opens a file it meets
/// only through `/proc/PID/map_files` (root's), never by its path. These
/// names are not kept: code made at run time can be replaced by other
/// code at the same address. A perf map that the program cuts short meanwhile
/// names none of them.
fn names_elsewhere(
    symbolizer: &Symbolizer,
    src: &Source,
    maps: &[Mapping],
    frames: &[u64],
    names: &mut [Option<FrameName>],
) {
    let rest: Vec<usize> = (0..frames.len())
        .filter(|&i| names[i].is_none() && !mapping_at(maps, frames[i].saturating_sub(1)).is_some_and(Mapping::is_file))
        .collect();
    if rest.is_empty() {
        return;
    }
    let picked: Vec<u64> = rest.iter().map(|&i| frames[i]).collect();
    let Ok(found) = reading(|| self::names(symbolizer, src, &picked)) else { return };
    for (i, name) in rest.into_iter().zip(found) {
        names[i] = Some(in_library(maps, frames[i], name));
    }
}

/// How the Python functions in stacks are named. Unlike an address, the word that
/// stands for one means the same in every program of the process.
struct Functions {
    codes: Arc<Codes>,
    patience: Patience,
    names: HashMap<u64, FrameName>,
}

impl Functions {
    fn of(codes: Arc<Codes>) -> Functions {
        Functions { codes, patience: Patience::default(), names: HashMap::new() }
    }

    /// Names the Python functions among `frames`, and says whether there are any.
    fn name(&mut self, frames: &[u64], names: &mut [Option<FrameName>]) -> bool {
        let mut any = false;
        for (&word, name) in frames.iter().zip(names) {
            let Some(frame) = python::Frame::of(word) else { continue };
            let Functions { codes, patience, names } = self;
            *name = Some(names.entry(word).or_insert_with(|| codes.name(frame, patience)).clone());
            any = true;
        }
        any
    }
}

#[allow(clippy::too_many_arguments, reason = "what the thread is given as it starts")]
fn run(
    pid: u32,
    pin: Option<&Pin>,
    rx: Receiver<Ask>,
    last: LastRead,
    told: Named,
    out: SyncSender<Message>,
    clock: fn() -> u64,
    source: EventSource,
    mut functions: Functions,
    busy: Sender<()>,
) {
    let symbolizer = symbolizer();
    let mut process = Process::new(Pid::from(pid));
    // Files through /proc/<pid>/map_files only (the default), which needs
    // CAP_SYS_ADMIN: without it, blazesym fails rather than read a path.
    // Root does not read the program's perf map, a file at a path the
    // program controls (its /tmp), which a FIFO or a link to /dev/zero
    // would make it wait on or read without end; under the user's own uid
    // the program could stop memlive anyway.
    // SAFETY: geteuid has no preconditions.
    process.perf_map = unsafe { libc::geteuid() } != 0;
    // What it meets in a file after all, a file's tables name: its debug
    // information could lead to others.
    process.debug_syms = false;
    let src = Source::Process(process);
    // The program the process runs, its mappings as last seen, read again
    // while it runs (see `read_again`), and the files opened to name frames
    // in them. What is read by the pid is the pinned process's only if it
    // had not ended when reading was over: until then no other process can
    // have its pid. Once it has (`over`), nothing is read by the pid any
    // more.
    let ended = || pin.is_none_or(Pin::ended);
    let mut over = false;
    let mut program = Program::default();
    let mut files = Files::default();
    // When they were read last, and what that took; and the process's
    // processor time as that reading began (see `mlv_proc::target::cpu_time`).
    let (mut read_at, mut took): (Option<Instant>, Duration) = (None, Duration::ZERO);
    let read_cpu = std::cell::Cell::new(None);
    // Reads the mappings again when due, or at once (`now`), and keeps them
    // if they are the program's: true if they were read and are.
    let mut read = |program: &mut Program, files: &mut Files, over: &mut bool, now: bool| {
        if program.replaced || !read_again(read_at.map(|t| t.elapsed()), took, now) {
            return false;
        }
        let start = Instant::now();
        read_cpu.set(mlv_proc::target::cpu_time(pid));
        let fresh = refresh(pid, pin, over).is_some_and(|reading| program.take(reading));
        if fresh {
            last.read(program.number, program.reading());
            files.keep(&program.maps);
            // blazesym's own reading of the process, for the frames in no
            // file, keeps them too, instead of reading them for each stack.
            let mut vmas = cache::Process::new(Pid::from(pid));
            vmas.cache_perf_map = false;
            let _ = symbolizer.cache(&Cache::Process(vmas));
        }
        (read_at, took) = (Some(start), start.elapsed());
        fresh
    };
    // Sends what came since it was last sent: names from debug files that
    // were fetched, and what there is to say of debug files.
    let come = |files: &mut Files| {
        let (again, settled) = files.take_arrived();
        for stacks in again.chunks(NAMED_AT_ONCE) {
            let now = clock();
            let name = |stack: &HeldStack| Body::StackNames { id: stack.id, names: files.names_of(&symbolizer, stack) };
            let names = stacks.iter().map(name).map(|body| Event::new(now, source, body)).collect();
            if out.send(Message::Events(names)).is_err() {
                return false;
            }
        }
        if !settled.is_empty() {
            let now = clock();
            told.sent(settled.into_iter().map(|id| (id, now)));
        }
        let said = files.said().into_iter().map(|text| Event::warning(clock(), Collector::Symbols, text));
        let said: Vec<Event> = said.collect();
        said.is_empty() || out.send(Message::Events(said)).is_ok()
    };
    loop {
        if !come(&mut files) {
            return;
        }
        let wait = if files.later.is_over() { READ_EVERY } else { LOOK_EVERY };
        let first = match rx.recv_timeout(wait) {
            Ok(first) => first,
            Err(RecvTimeoutError::Timeout) => {
                if ran_since(mlv_proc::target::cpu_time(pid), read_cpu.get()) {
                    read(&mut program, &mut files, &mut over, false);
                }
                continue;
            }
            Err(RecvTimeoutError::Disconnected) => {
                drop(busy);
                while files.later.goes_on() {
                    thread::sleep(LOOK_EVERY);
                    if !come(&mut files) {
                        return;
                    }
                }
                files.later.give_up();
                come(&mut files);
                return;
            }
        };
        // Everything waiting, in one go: the stacks of each program from the
        // files that program maps, each opened as the very file mapped, and
        // through blazesym's reading of the process by its pid while it runs
        // that program.
        let asks: Vec<Ask> = std::iter::once(first).chain(rx.try_iter()).collect();
        let mut later = asks.iter().filter(|a| matches!(a, Ask::Program(..))).count();
        let mut asks = asks.into_iter().peekable();
        // The names, and the stacks that wait for no better ones.
        let (mut events, mut settled) = (Vec::new(), Vec::new());
        loop {
            let stacks: Vec<(StackId, Vec<u64>)> =
                std::iter::from_fn(|| match asks.next_if(|a| matches!(a, Ask::Stack(..)))? {
                    Ask::Stack(id, frames) => Some((id, frames)),
                    Ask::Program(..) => None,
                })
                .collect();
            if !stacks.is_empty() {
                let addresses = stacks.iter().flat_map(|(_, frames)| frames).filter(|&&a| !python::is_frame(a));
                let addrs = || addresses.clone().map(|a| a.saturating_sub(1));
                let unknown = addrs().any(|a| !program.outside.contains(&a) && mapping_at(&program.maps, a).is_none());
                if read(&mut program, &mut files, &mut over, unknown) && unknown {
                    for a in addrs().filter(|&a| mapping_at(&program.maps, a).is_none()) {
                        if program.outside.len() >= MAX_OUTSIDE {
                            program.outside.clear();
                        }
                        program.outside.insert(a);
                    }
                }
                let now = clock();
                let mut name = |frames: &[u64], by_pid: bool| {
                    let mut n: Vec<Option<FrameName>> = vec![None; frames.len()];
                    if functions.name(frames, &mut n) {
                        files.are_of_python(true);
                    }
                    names_from_files(&symbolizer, by_pid.then_some(pid), &program.maps, &mut files, frames, &mut n);
                    // blazesym reads the process as it is now, which is this
                    // program's no longer once it has been replaced.
                    if by_pid && !program.replaced {
                        names_elsewhere(&symbolizer, &src, &program.maps, frames, &mut n);
                    }
                    // In no file, or in one that could not be opened, whose own
                    // addresses are not known: its offset has to do.
                    let unnamed = |a: u64| {
                        let call = a.saturating_sub(1);
                        let mapped = mapping_at(&program.maps, call).filter(|m| m.is_file());
                        let name = mapped.map_or_else(|| address(a), |m| place(m.path(), call - m.start + m.offset));
                        in_library(&program.maps, a, name)
                    };
                    n.into_iter().zip(frames).map(|(n, &a)| n.unwrap_or_else(|| unnamed(a))).collect::<Vec<_>>()
                };
                let by_pid = !over;
                let mut named: Vec<Vec<FrameName>> = stacks.iter().map(|(_, frames)| name(frames, by_pid)).collect();
                if by_pid && ended() {
                    over = true;
                    named = stacks.iter().map(|(_, frames)| name(frames, false)).collect();
                }
                let held = files.later.hold(&stacks, &named, &program.maps);
                settled.extend(stacks.iter().filter(|(id, _)| !held.contains(id)).map(|&(id, _)| (id, now)));
                let names = stacks.into_iter().zip(named);
                events.extend(names.map(|((id, _), names)| Event::new(now, source, Body::StackNames { id, names })));
            }
            // The next program, whose mappings are read at once: its
            // stacks may reach the symbolizer only after it has executed
            // another program in turn. Unless a program it started is known
            // already: the process runs that one, or a later one, by now.
            // The mappings read as its start was taken, or last read of its
            // parent, if they show it, stand until a reading of its own: the
            // process may have ended since.
            match asks.next() {
                Some(Ask::Program(id, reading)) => {
                    later -= 1;
                    files.are_of_python(false);
                    program = program.next(id);
                    program.replaced = later > 0;
                    if reading.is_some_and(|reading| program.take(*reading)) {
                        files.keep(&program.maps);
                    }
                    read(&mut program, &mut files, &mut over, true);
                }
                Some(Ask::Stack(..)) => unreachable!("stacks are taken above"),
                None => break,
            }
        }
        if !events.is_empty() {
            if out.send(Message::Events(events)).is_err() {
                return;
            }
            told.sent(settled);
        }
    }
}

/// Reads the mappings of `pid` again, with the identity of the program they
/// belong to, while the pinned process runs: what is read by the pid is its
/// own only if it had not ended once the reading was over, since until then
/// no other process can have its pid. Once it has (`over`), or with no pin
/// (it was gone already), nothing more is read by the pid.
fn refresh(pid: u32, pin: Option<&Pin>, over: &mut bool) -> Option<Reading> {
    let ended = || pin.is_none_or(Pin::ended);
    *over = *over || ended();
    if *over {
        return None;
    }
    let fresh = read_identified(pid)?;
    *over = ended();
    (!*over).then_some(fresh)
}

#[cfg(test)]
mod tests {
    use mlv_testkit::programs;
    use object::{Object, ObjectSegment};

    use super::*;
    use crate::translate::Translator;

    #[test]
    fn functions_of_this_test_binary_are_named_from_its_file() {
        let maps = mapped::read(std::process::id()).unwrap();
        let here = functions_of_this_test_binary_are_named_from_its_file as fn() as usize as u64;
        let symbolizer = symbolizer();
        let mut n = vec![None];
        // As a return address: one byte past the start of the function.
        names_from_files(&symbolizer, Some(std::process::id()), &maps, &mut Files::default(), &[here + 1], &mut n);
        let name = n[0].as_ref().map_or("(none)", |n| &**n.function());
        assert!(name.contains("functions_of_this_test_binary"), "{name}");
    }

    /// A return address that many stacks share is named once: the frames
    /// of the second stack get the very names the first one got, the
    /// function's, and the place's where the file has no function. The names
    /// go when the file is no longer mapped.
    #[test]
    fn an_address_shared_by_stacks_is_named_once() {
        let maps = mapped::read(std::process::id()).unwrap();
        let here = an_address_shared_by_stacks_is_named_once as fn() as usize as u64;
        // No function covers the start of the binary's first mapping, which
        // holds its ELF header.
        let exe = std::env::current_exe().unwrap();
        let header = maps.iter().find(|m| m.path() == exe && m.offset == 0).expect("the binary's header mapped");
        let frames = [here + 1, header.start + 0x11];
        let (symbolizer, mut files) = (symbolizer(), Files::default());
        let (mut first, mut second) = (vec![None; 2], vec![None; 2]);
        names_from_files(&symbolizer, Some(std::process::id()), &maps, &mut files, &frames, &mut first);
        names_from_files(&symbolizer, Some(std::process::id()), &maps, &mut files, &frames, &mut second);
        let first: Vec<FrameName> = first.into_iter().map(|n| n.expect("named")).collect();
        let function = first[0].function();
        assert!(function.contains("an_address_shared_by_stacks_is_named_once"), "{function}");
        let file = exe.file_name().unwrap().to_str().unwrap();
        assert_eq!(**first[1].function(), format!("{file}+0x11"), "where the call returns to");
        for (a, b) in first.iter().zip(second) {
            assert!(Arc::ptr_eq(a.function(), b.expect("named").function()), "named twice: {a:?}");
        }
        files.keep(&[]);
        assert!(files.open.is_empty(), "files kept, with their names, after their mappings went");
    }

    /// A function in the C library has a file in the library's own, whether or not
    /// the debug information names its source, and also where nothing names it;
    /// one of the program's own has none but its source.
    #[test]
    fn functions_in_the_c_library_are_told_by_their_files() {
        let maps = mapped::read(std::process::id()).unwrap();
        let named = |a: u64| {
            let mut n = vec![None];
            names_from_files(&symbolizer(), Some(std::process::id()), &maps, &mut Files::default(), &[a], &mut n);
            n.remove(0).expect("named")
        };
        let file = |name: &FrameName| name.lines().last().and_then(|l| l.file.clone()).unwrap_or_default();
        // As return addresses: one byte past the start of the function.
        let strdup = named(libc::strdup as *const () as usize as u64 + 1);
        assert!(strdup.function().contains("strdup"), "{strdup:?}");
        let libc = maps.iter().find(|m| m.file_name().starts_with(b"libc.so")).expect("the C library is mapped");
        let library = String::from_utf8_lossy(libc.file_name()).into_owned();
        assert!(file(&strdup).split('/').any(|part| part == library), "{strdup:?}");
        // No function covers the library's ELF header.
        let header = maps.iter().find(|m| m.path == libc.path && m.offset == 0).expect("the library's header mapped");
        assert_eq!(*file(&named(header.start + 0x11)), *libc.name());
        let here = named(functions_in_the_c_library_are_told_by_their_files as fn() as usize as u64 + 1);
        assert!(!file(&here).contains(&library), "{here:?}");
    }

    #[test]
    fn a_library_is_in_the_paths_of_its_functions_files() {
        let mut m = mapped::read(std::process::id()).unwrap().remove(0);
        let at = |path: &str| {
            m.path = path.as_bytes().to_vec();
            Library::at(&m)
        };
        let [libc, agent, other] = ["/usr/lib/libc.so.6", "/memfd:libmlv_agent.so", "/usr/lib/libcurl.so.4"].map(at);
        let line = |file: Option<&str>| SourceLine { function: "f".into(), file: file.map(Arc::from), line: 7 };
        let name = FrameName::new(vec![line(Some("./string/strdup.c")), line(Some("../../src/x.c")), line(None)]);
        let file = |l: &SourceLine| l.file.as_deref().map(str::to_string);
        let files: Vec<_> = libc.unwrap().of(&name.unwrap()).lines().iter().map(file).collect();
        let expected = ["libc.so.6/string/strdup.c", "libc.so.6/src/x.c", "/usr/lib/libc.so.6"];
        assert_eq!(files, expected.map(|f| Some(f.to_string())));
        assert_eq!(agent.unwrap().of(&address(0x10)).lines()[0].file.as_deref(), Some("libmlv_agent.so"));
        assert!(other.is_none());
    }

    /// The place of a frame without a function is an address of its file, not
    /// an offset in it. In this one the two are far apart.
    #[test]
    fn a_place_is_an_address_as_its_file_counts() {
        let Some(path) = programs::shared_names().map(Path::new) else { return };
        let contents = std::fs::read(path).unwrap();
        let elf = object::File::parse(&*contents).unwrap();
        let header = elf.segments().find(|s| s.file_range().0 == 0).expect("the ELF header is loaded").address();
        assert_ne!(header, 0, "the addresses of this file are its offsets");
        let file = mapped::MappedFile::of(std::fs::File::open(path).unwrap()).unwrap();
        let code = CodeFile::open(file, path, &Places::default());
        let mut file = OpenFile { code, path: path.to_path_buf(), library: None, names: HashMap::new() };
        // The ELF header is no function.
        let name = file.name(&symbolizer(), 0x10);
        assert_eq!(**name.function(), format!("shared-names+{:#x}", header + 0x11));
    }

    #[test]
    fn a_process_that_ended_is_named_from_the_paths_of_its_files() {
        // As when an ending process's mappings and root are gone: its files
        // are found by their paths here, if they are still the files mapped.
        let maps = mapped::read(std::process::id()).unwrap();
        let here = a_process_that_ended_is_named_from_the_paths_of_its_files as fn() as usize as u64;
        // No process has this id (it is above the kernel's largest). Once
        // the process has ended, its files are found by their paths alone
        // (no pid), nothing being read by its pid any more.
        let gone = 1 << 23;
        for pid in [Some(gone), None] {
            let mut n = vec![None];
            names_from_files(&symbolizer(), pid, &maps, &mut Files::default(), &[here + 1], &mut n);
            let name = n[0].as_ref().map_or("(none)", |n| &**n.function());
            assert!(name.contains("named_from_the_paths_of_its_files"), "{pid:?}: {name}");
        }
    }

    /// Once the process has ended, its mappings are not read again by its
    /// pid, which may name another process by then: here the pid is this
    /// test's own, which runs, and the pin is of a process that ended.
    #[test]
    fn the_mappings_of_a_process_that_ended_are_not_read_again() {
        let mut ended = std::process::Command::new("true").spawn().expect("starting true");
        let pin = Pin::new(ended.id()).unwrap();
        ended.wait().unwrap();
        let alive = Pin::new(std::process::id()).unwrap();
        assert!(
            refresh(std::process::id(), Some(&pin), &mut false).is_none(),
            "read by the pid of a process that ended"
        );
        assert!(
            refresh(std::process::id(), None, &mut false).is_none(),
            "read by the pid of a process gone at the start"
        );
        assert!(refresh(std::process::id(), Some(&alive), &mut false).is_some(), "the mappings of a process that runs");
    }

    /// A reading of this process names the program it runs as the kernel
    /// told it at its start: the vDSO the auxiliary vector gives, and the
    /// executable.
    #[test]
    fn a_reading_names_the_program_it_shows() {
        let Reading { maps, id } = read_identified(std::process::id()).expect("reading this process");
        // SAFETY: getauxval has no preconditions.
        let vdso = unsafe { libc::getauxval(libc::AT_SYSINFO_EHDR) };
        let exe = std::fs::metadata("/proc/self/exe").unwrap().ino();
        assert_eq!(id, Identity { vdso, exe_inode: exe });
        assert!(maps.iter().any(|m| m.inode == exe));
    }

    /// Readings of the program last started are kept; one of another
    /// program, which the process executed since, is not, and nothing more
    /// is read for the first one. A program the agent did not name takes
    /// the identity of its first reading, and the parts it did not know.
    #[test]
    fn a_program_keeps_only_readings_of_itself() {
        let one = Arc::new(mapped::read(std::process::id()).unwrap());
        let id = |vdso, exe_inode| Identity { vdso, exe_inode };
        let one_of = |id| Reading { maps: one.clone(), id };
        let none_of = |id| Reading { maps: Arc::default(), id };
        let start = |id| Program::default().next(id);
        let mut p = start(Some(id(0x7000, 42)));
        assert!(p.take(one_of(id(0x7000, 42))));
        assert_eq!(p.maps, one);
        // Not the executable known, or no executable in the mappings read:
        // the vDSO's address tells.
        assert!(p.take(one_of(id(0x7000, 0))));
        assert!(!p.replaced);
        // Another vDSO: another program, whose mappings are not kept.
        assert!(!p.take(none_of(id(0x9000, 42))));
        assert!(p.replaced);
        assert_eq!(p.maps, one, "the program's own mappings are kept");
        // Without randomized addresses, the same vDSO: the executable tells.
        let mut p = start(Some(id(0x7000, 42)));
        assert!(!p.take(none_of(id(0x7000, 43))));
        // A program the agent did not name: its first reading names it.
        let mut p = start(None);
        assert!(p.take(one_of(id(0x7000, 42))));
        assert!(!p.take(none_of(id(0x9000, 42))));
        // What the agent did not know is learnt.
        let mut p = start(Some(id(0x7000, 0)));
        assert!(p.take(one_of(id(0x7000, 42))));
        assert_eq!(p.id, id(0x7000, 42));
        assert!(!p.take(none_of(id(0x7000, 43))));
    }

    /// What was last read of the program that runs is kept, and nothing of the one
    /// that it replaced, whose readings can still come.
    #[test]
    fn the_last_reading_is_of_the_program_that_runs() {
        let of = |vdso| Reading { maps: Arc::default(), id: Identity { vdso, exe_inode: 42 } };
        let last = LastRead::default();
        assert_eq!(last.get(), None);
        last.read(0, of(1));
        assert_eq!(last.get(), Some(of(1)), "the program that ran before memlive followed the process");
        last.started(None);
        last.read(0, of(1));
        assert_eq!(last.get(), None, "of the program that was replaced");
        last.read(1, of(2));
        assert_eq!(last.get(), Some(of(2)));
        last.started(Some(of(3)));
        last.read(1, of(2));
        assert_eq!(last.get(), Some(of(3)));
    }

    /// A forked child that ended before anything was read of it has its parent's
    /// mappings, and so has a child of that child: the functions in their stacks get
    /// their names.
    #[test]
    fn children_that_ended_at_once_have_their_functions_named() {
        let pin = |pid| Some(Arc::new(Pin::new(pid).unwrap()));
        let this = std::process::id();
        let mut ended = std::process::Command::new("true").spawn().expect("starting true");
        let gone = pin(ended.id());
        ended.wait().unwrap();
        let (out, events) = mpsc::sync_channel(16);
        let of_ended =
            || Symbols::spawn(ended.id(), gone.clone(), out.clone(), || 0, EventSource::Agent, Default::default());
        let of_this = Symbols::spawn(this, pin(this), out.clone(), || 0, EventSource::Agent, Default::default());
        let mut parent = Translator::new(None, |_, _| None).with_symbolizer(of_this.asker());
        parent.program_started(10, None, Reading::take(this, pin(this).as_deref()));
        let (childs, grandchilds) = (of_ended(), of_ended());
        let child = parent.fork(20, Some(childs.asker()), None, None);
        let mut grandchild = child.fork(30, Some(grandchilds.asker()), None, None);
        // As a return address: one byte past the start of the function.
        let here = children_that_ended_at_once_have_their_functions_named as fn() as usize as u64 + 1;
        let stack = grandchild.intern(&[here], 40, &mut Vec::new());
        grandchild.send_names(None);
        // Nobody can ask any more: each symbolizer ends once it has told every name.
        drop((parent, child, grandchild));
        drop((childs, grandchilds, of_this));
        let named = events.try_iter().find_map(|message| match message {
            Message::Events(events) => events.into_iter().find_map(|event| match event.body {
                Body::StackNames { id, names } if id == stack => Some(names),
                _ => None,
            }),
            _ => None,
        });
        let named = named.expect("the names of the stack");
        assert!(named[0].function().contains("children_that_ended_at_once"), "{named:?}");
    }

    /// A stack counts as named once its names were sent, at the time of their event. The
    /// copy that a child starts with leaves out what was sent too late for the model.
    #[test]
    fn a_stack_is_named_once_its_names_were_sent() {
        let this = std::process::id();
        let pin = Some(Arc::new(Pin::new(this).unwrap()));
        // Room for nothing: the names are sent as they are received.
        let (out, events) = mpsc::sync_channel(0);
        let symbols = Symbols::spawn(this, pin, out, || 50, EventSource::Agent, Default::default());
        let (asker, childs) = (symbols.asker(), Asker::from(mpsc::channel().0));
        let here = a_stack_is_named_once_its_names_were_sent as fn() as usize as u64 + 1;
        asker.ask(Ask::Stack(7, vec![here]));
        std::thread::sleep(Duration::from_millis(100));
        assert!(asker.named.lock().is_empty(), "nobody took the names yet");
        assert!(matches!(events.recv(), Ok(Message::Events(_))));
        let deadline = Instant::now() + Duration::from_secs(10);
        while asker.named.lock().is_empty() {
            assert!(Instant::now() < deadline, "the names were taken");
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(childs.named_before(Some(&asker), 50).is_empty());
        assert_eq!(*childs.named_before(Some(&asker), 51), HashMap::from([(7, 50)]));
        drop(asker);
        drop(symbols);
    }

    /// Two identities differ only where both know a part.
    #[test]
    fn identities_differ_only_by_parts_both_know() {
        let id = |vdso, exe_inode| Identity { vdso, exe_inode };
        assert!(!id(1, 2).differs(&id(1, 2)));
        assert!(id(1, 2).differs(&id(3, 2)));
        assert!(id(1, 2).differs(&id(1, 3)));
        assert!(!id(1, 0).differs(&id(1, 3)));
        assert!(!id(0, 0).differs(&id(1, 3)));
        assert!(!id(1, 2).differs(&id(0, 0)));
        assert_eq!(id(1, 0).or(id(5, 6)), id(1, 6));
    }

    /// The mappings are read again at once for a frame in none of them, and
    /// otherwise every 500 ms, or 1000 times what a reading takes when that
    /// is longer.
    #[test]
    fn the_mappings_are_read_again_when_a_frame_needs_it_and_seldom_else() {
        let ms = Duration::from_millis;
        assert!(read_again(None, ms(0), false), "never read");
        // A few hundred mappings: 0.3 ms a reading.
        let quick = Duration::from_micros(300);
        assert!(read_again(Some(ms(0)), quick, true));
        assert!(!read_again(Some(ms(499)), quick, false));
        assert!(read_again(Some(ms(500)), quick, false));
        // 20 000 mappings: 50 ms a reading.
        let slow = ms(50);
        assert!(read_again(Some(ms(0)), slow, true));
        assert!(!read_again(Some(ms(49_999)), slow, false));
        assert!(read_again(Some(ms(50_000)), slow, false));
    }

    /// The timed reading waits for the program to have run since the last
    /// reading began; a time unknown (it ended) counts as run.
    #[test]
    fn the_mappings_of_a_program_that_has_not_run_are_not_read_again() {
        assert!(!ran_since(Some(5), Some(5)));
        assert!(ran_since(Some(6), Some(5)));
        assert!(ran_since(None, Some(5)));
        assert!(ran_since(Some(5), None));
        assert!(ran_since(None, None));
    }

    /// Among 20 000 mappings with gaps between them, each address is found
    /// in the one that holds it, and one in a gap or past the last in none.
    #[test]
    fn a_frame_is_found_in_its_mapping_among_many() {
        let one = mapped::read(std::process::id()).unwrap().remove(0);
        let maps: Vec<Mapping> = (0..20_000u64)
            .map(|i| Mapping { start: 0x1000_0000 + i * 0x3000, end: 0x1000_0000 + i * 0x3000 + 0x2000, ..one.clone() })
            .collect();
        for (i, m) in maps.iter().enumerate().step_by(997) {
            for a in [m.start, m.start + 0x1234, m.end - 1] {
                assert_eq!(mapping_at(&maps, a).map(|m| m.start), Some(m.start), "mapping {i}, {a:#x}");
            }
            assert_eq!(mapping_at(&maps, m.end), None, "the gap after mapping {i}");
        }
        assert_eq!(mapping_at(&maps, 0x0fff_ffff), None, "below the first");
        assert_eq!(mapping_at(&maps, maps[19_999].end), None, "past the last");
        assert_eq!(mapping_at(&[], 0x1000_0000), None);
    }

    #[test]
    fn a_file_that_is_not_the_mapped_one_names_nothing() {
        // The same path with another inode: the file was replaced, or the
        // path is a container's and names another file here.
        let mut maps = mapped::read(std::process::id()).unwrap();
        for m in &mut maps {
            m.inode += 1;
        }
        let here = a_file_that_is_not_the_mapped_one_names_nothing as fn() as usize as u64;
        for pid in [Some(std::process::id()), None] {
            let mut n = vec![None];
            names_from_files(&symbolizer(), pid, &maps, &mut Files::default(), &[here + 1], &mut n);
            assert_eq!(n[0], None, "{pid:?}");
        }
    }
}
