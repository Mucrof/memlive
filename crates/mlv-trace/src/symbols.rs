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
//! file mapped; blazesym's own reading of the process names the others. The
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
//! - The preload agent's reader reads them too, as it takes the record of
//!   the program's start, and that [`Reading`] comes with the start: a
//!   program that has ended by the time the symbolizer looks is named from
//!   it. The agent holds a program at its exit until its reader has taken
//!   that record.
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
use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use blazesym::Pid;
use blazesym::symbolize::cache::{self, Cache};
use blazesym::symbolize::source::{Elf, Process, Source};
use blazesym::symbolize::{CodeInfo, Input, Sym, Symbolized, Symbolizer};
use mlv_core::heap::StackId;
use mlv_core::symbols::bare_name;
use mlv_core::{Body, Collector, Event, FrameName, Layer, Layers, Message, Source as EventSource, SourceLine};
use mlv_proc::mapped::{self, Mapping};
use mlv_proc::target::Pin;

use crate::demangle::{COPIED, SAME, demangle, without};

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
    maps: Vec<Mapping>,
    id: Identity,
}

impl Reading {
    /// Reads the mappings of process `pid`, pinned by `pin`: none once it
    /// has ended, or without a pin, since its pid may then name another
    /// process.
    pub fn take(pid: u32, pin: Option<&Pin>) -> Option<Reading> {
        refresh(pid, pin, &mut false).map(|(maps, id)| Reading { maps, id })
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
    fn differs(&self, other: &Identity) -> bool {
        let apart = |a: u64, b: u64| a != 0 && b != 0 && a != b;
        apart(self.vdso, other.vdso) || apart(self.exe_inode, other.exe_inode)
    }

    /// This identity, with the parts it does not know taken from `other`.
    fn or(self, other: Identity) -> Identity {
        let pick = |a: u64, b: u64| if a != 0 { a } else { b };
        Identity { vdso: pick(self.vdso, other.vdso), exe_inode: pick(self.exe_inode, other.exe_inode) }
    }
}

pub struct Symbols {
    tx: Option<Sender<Ask>>,
    thread: Option<JoinHandle<()>>,
}

impl Symbols {
    /// Names stacks of `pid`, pinned by `pin` if it was; the names go to
    /// `out` as events from `source`.
    pub fn spawn(
        pid: u32,
        pin: Option<Arc<Pin>>,
        out: SyncSender<Message>,
        clock: fn() -> u64,
        source: EventSource,
    ) -> Symbols {
        let (tx, rx) = mpsc::channel();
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
                    run(pid, pin.as_deref(), rx, out, clock, source)
                });
            })
            .expect("spawning the symbolizer thread");
        Symbols { tx: Some(tx), thread: Some(thread) }
    }

    pub fn sender(&self) -> Sender<Ask> {
        self.tx.clone().expect("present until dropped")
    }
}

impl Drop for Symbols {
    fn drop(&mut self) {
        self.tx = None;
        if let Some(t) = self.thread.take() {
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
    /// Who it is: as its start said it, with the parts the start did not
    /// know taken from the first reading of the program.
    id: Identity,
    /// Its mappings, as last read while it ran; none before.
    maps: Vec<Mapping>,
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
    fn new(id: Option<Identity>) -> Program {
        Program { id: id.unwrap_or_default(), ..Program::default() }
    }

    /// Keeps `maps`, read from a program of identity `id`, if that is this
    /// one; false if it is another, which replaced this one.
    fn take(&mut self, maps: Vec<Mapping>, id: Identity) -> bool {
        if self.id.differs(&id) {
            self.replaced = true;
            return false;
        }
        self.id = self.id.or(id);
        self.maps = maps;
        true
    }
}

/// The mappings of process `pid`, and the identity of the program they
/// belong to: the address of its vDSO, and its executable's inode if the
/// mappings hold that file. The executable is looked up apart from the
/// mappings, so an exec in between gives a file the mappings do not hold,
/// whose inode is then left out.
fn read_identified(pid: u32) -> Option<(Vec<Mapping>, Identity)> {
    let maps = mapped::read(pid).ok().filter(|m| !m.is_empty())?;
    let vdso = maps.iter().find(|m| m.path == b"[vdso]").map_or(0, |m| m.start);
    let exe = std::fs::metadata(mlv_proc::target::memory_file(pid, "exe")).map_or(0, |m| m.ino());
    let exe_inode = if exe != 0 && maps.iter().any(|m| m.inode == exe) { exe } else { 0 };
    Some((maps, Identity { vdso, exe_inode }))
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
                Symbolized::Sym(sym) => source_of(sym),
                Symbolized::Unknown(_) => address(a),
            })
            .collect(),
        Err(_) => frames.iter().map(|&a| address(a)).collect(),
    }
}

/// How a frame that nothing names reads: as its return address.
pub(crate) fn address(a: u64) -> FrameName {
    format!("{a:#x}").into()
}

/// blazesym as memlive asks it: for names as the files have them, which
/// [`demangle`] then makes readable.
pub(crate) fn symbolizer() -> Symbolizer {
    Symbolizer::builder().enable_demangling(false).build()
}

/// A frame's source from blazesym's answer for its address: the functions
/// inlined there, innermost first, then `sym`'s own. blazesym lists the
/// inlined ones outermost first, and gives each function the location of
/// its own code at the address: for an inlined one, the call to the next
/// inlined one, or the address itself for the innermost; for `sym`'s, the
/// call to the first inlined one.
/// A part of a function that was moved away has the function's name.
fn source_of(sym: &Sym<'_>) -> FrameName {
    let line = |function: &str, code: Option<&CodeInfo<'_>>| SourceLine {
        function: demangle(without(function, SAME)).into(),
        file: code.map(|c| c.to_path().to_string_lossy().into()),
        line: code.and_then(|c| c.line).unwrap_or(0),
    };
    let mut lines: Vec<SourceLine> = sym.inlined.iter().rev().map(|f| line(&f.name, f.code_info.as_ref())).collect();
    lines.push(line(&sym.name, sym.code_info.as_deref()));
    FrameName::new(lines).unwrap_or_else(|| demangle(&sym.name).into())
}

/// The most files kept open to name frames; past it, all are closed.
const MAX_OPEN_FILES: usize = 256;

/// The files frames are named from, each opened as the very file mapped
/// (`mlv_proc::mapped::open`) and kept, by its identity, while it is mapped:
/// the path of its descriptor stays the same meanwhile, and blazesym,
/// which keeps what it parsed by path and identity, parses it once.
#[derive(Default)]
struct Files(HashMap<((u32, u32), u64), OpenFile>);

/// A file of [`Files`], and how the frames in it are named so far.
///
/// A program's stacks share most of their return addresses: in a compile
/// of C++, 5.17 million frames have 18 810 addresses between them. Each
/// offset is named once, and every frame there shares the name. Asking
/// blazesym costs about 10 µs a frame. Half of that is the kernel looking
/// up the descriptor's path, which blazesym stats on every call to see
/// whether the file changed. A fifth is demangling the name.
struct OpenFile {
    file: mapped::MappedFile,
    /// How the frames at each offset asked for are named. While the file
    /// is open, no other file can take its identity, so the names hold.
    names: HashMap<u64, Named>,
}

/// How the frames at an offset of a file are named.
enum Named {
    /// By the source the file has there: the functions at the offset, with
    /// their files and lines where its debug information says.
    Function(FrameName),
    /// By the return address `at`, as the file has no function there: a
    /// stripped binary keeps no names for its local functions. The same
    /// offset mapped at another address stands as that address.
    Address { at: u64, text: FrameName },
}

impl Files {
    /// The file mapping `m` of `pid` maps, if it could be confirmed; once
    /// the process has ended (`pid` None), by its path alone.
    fn get(&mut self, pid: Option<u32>, m: &Mapping) -> Option<&mut OpenFile> {
        let key = (m.dev, m.inode);
        if !self.0.contains_key(&key) {
            let file = match pid {
                Some(pid) => mapped::open(pid, m, mapped::MAX_FILE_BYTES),
                None => mapped::open_here(m, mapped::MAX_FILE_BYTES),
            }
            .ok()?;
            if self.0.len() >= MAX_OPEN_FILES {
                self.0.clear();
            }
            self.0.insert(key, OpenFile { file, names: HashMap::new() });
        }
        self.0.get_mut(&key)
    }

    /// Closes the files no longer in `maps`.
    fn keep(&mut self, maps: &[Mapping]) {
        self.0.retain(|&(dev, inode), _| maps.iter().any(|m| (m.dev, m.inode) == (dev, inode)));
    }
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
/// [`OpenFile`]): as its function, or as the frame's address where the
/// file has none.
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
        let Some(OpenFile { file, names: found }) = files.get(pid, m) else { continue };
        let offset = addr - m.start + m.offset;
        let named = found.entry(offset).or_insert_with(|| match name_at(symbolizer, &file.path(), offset) {
            Some(name) => Named::Function(name),
            None => Named::Address { at: a, text: address(a) },
        });
        names[i] = Some(match named {
            Named::Function(name) => name.clone(),
            Named::Address { at, text } if *at == a => text.clone(),
            Named::Address { .. } => address(a),
        });
    }
}

/// Names through blazesym's own reading of the process (`src`), for the
/// frames still unnamed that lie in no file of `maps`: code made at run
/// time, which a perf map names, and the vDSO. It opens a file it meets
/// only through `/proc/PID/map_files` (root's), never by its path. These
/// names are not kept: code made at run time can be replaced by other
/// code at the same address.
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
    for (i, name) in rest.into_iter().zip(self::names(symbolizer, src, &picked)) {
        names[i] = Some(name);
    }
}

/// The source at `offset` in the file at `path`.
///
/// blazesym says that a function starts at address 0 in two cases:
///
/// - the linker removed it: GNU ld and LLD write 0 for the address of code
///   they discard. Its range then covers the start of the file, where the
///   ELF header lies, and in a small program the first functions too, such
///   as `_start`, which has no debug information of its own;
/// - its code lies in two ranges, as GCC moves a function's rarely run part
///   to a section of its own at `-O2` (`main.cold`), and its debug
///   information then gives it no single start.
///
/// The symbol table, which names only code the file holds, tells them
/// apart. Where it names the same function (see [`same_function`]) or a copy
/// of it, the answer stands, with its files, lines and inlined functions,
/// under the table's name for the function, which can be the fuller;
/// elsewhere the symbol table's name is taken.
///
/// A stripped file keeps a table of the functions it exports only. The full
/// one is in its debug file, which blazesym reads the debug information of
/// and not the table. Where no table names the function, its size tells: one
/// that was removed has a size, and one in two ranges has none.
pub(crate) fn name_at(symbolizer: &Symbolizer, path: &Path, offset: u64) -> Option<FrameName> {
    let found = symbol_at(symbolizer, path, offset, true)?;
    if found.start != 0 {
        return Some(found.named);
    }
    match symbol_at(symbolizer, path, offset, false).filter(|table| table.start != 0) {
        Some(table) if same_function(found.named.function(), &table.function) => {
            let mut lines = found.named.lines().to_vec();
            if let Some(own) = lines.last_mut() {
                own.function = table.function.into();
            }
            FrameName::new(lines)
        }
        Some(table) => Some(table.named),
        None => (!found.sized).then_some(found.named),
    }
}

/// Whether `debug`, the name the debug information gives a function, and
/// `table`, the symbol table's, name the same function: alike, or alike
/// without parameters and template arguments, or the table's then ends with
/// the other's, as for a member function the debug information names
/// alone (`_M_run` for `std::thread::_State_impl<…>::_M_run()`).
fn same_function(debug: &str, table: &str) -> bool {
    let (debug, table) = (bare_name(debug), bare_name(table));
    table == debug || table.strip_suffix(&debug).is_some_and(|scope| scope.ends_with("::"))
}

/// What blazesym finds at an offset of a file.
struct Found {
    /// The address in the file where the function starts, or 0 (see
    /// [`name_at`]).
    start: u64,
    /// Whether it says how large the function is.
    sized: bool,
    named: FrameName,
    /// The function, by its own name where this is a copy of it.
    function: String,
}

/// The function holding `offset` in the file at `path`, from the symbol table
/// and, with `debug_syms`, the debug information too.
fn symbol_at(symbolizer: &Symbolizer, path: &Path, offset: u64, debug_syms: bool) -> Option<Found> {
    let mut elf = Elf::new(path);
    elf.debug_syms = debug_syms;
    match symbolizer.symbolize_single(&Source::Elf(elf), Input::FileOffset(offset)) {
        Ok(Symbolized::Sym(sym)) => {
            let function = demangle(without(&sym.name, COPIED));
            Some(Found { start: sym.addr, sized: sym.size.is_some(), named: source_of(&sym), function })
        }
        _ => None,
    }
}

fn run(
    pid: u32,
    pin: Option<&Pin>,
    rx: Receiver<Ask>,
    out: SyncSender<Message>,
    clock: fn() -> u64,
    source: EventSource,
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
        let fresh = refresh(pid, pin, over).is_some_and(|(maps, id)| program.take(maps, id));
        if fresh {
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
    loop {
        let first = match rx.recv_timeout(READ_EVERY) {
            Ok(first) => first,
            Err(RecvTimeoutError::Timeout) => {
                if ran_since(mlv_proc::target::cpu_time(pid), read_cpu.get()) {
                    read(&mut program, &mut files, &mut over, false);
                }
                continue;
            }
            Err(RecvTimeoutError::Disconnected) => return,
        };
        // Everything waiting, in one go: the stacks of each program from the
        // files that program maps, each opened as the very file mapped, and
        // through blazesym's reading of the process by its pid while it runs
        // that program.
        let asks: Vec<Ask> = std::iter::once(first).chain(rx.try_iter()).collect();
        let mut later = asks.iter().filter(|a| matches!(a, Ask::Program(..))).count();
        let mut asks = asks.into_iter().peekable();
        let mut events = Vec::new();
        loop {
            let stacks: Vec<(StackId, Vec<u64>)> =
                std::iter::from_fn(|| match asks.next_if(|a| matches!(a, Ask::Stack(..)))? {
                    Ask::Stack(id, frames) => Some((id, frames)),
                    Ask::Program(..) => None,
                })
                .collect();
            if !stacks.is_empty() {
                let addrs = || stacks.iter().flat_map(|(_, frames)| frames).map(|a| a.saturating_sub(1));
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
                    names_from_files(&symbolizer, by_pid.then_some(pid), &program.maps, &mut files, frames, &mut n);
                    // blazesym reads the process as it is now, which is this
                    // program's no longer once it has been replaced.
                    if by_pid && !program.replaced {
                        names_elsewhere(&symbolizer, &src, &program.maps, frames, &mut n);
                    }
                    n.into_iter().zip(frames).map(|(n, &a)| n.unwrap_or_else(|| address(a))).collect::<Vec<_>>()
                };
                let by_pid = !over;
                let mut named: Vec<Vec<FrameName>> = stacks.iter().map(|(_, frames)| name(frames, by_pid)).collect();
                if by_pid && ended() {
                    over = true;
                    named = stacks.iter().map(|(_, frames)| name(frames, false)).collect();
                }
                let names = stacks.into_iter().zip(named);
                events.extend(names.map(|((id, _), names)| Event::new(now, source, Body::StackNames { id, names })));
            }
            // The next program, whose mappings are read at once: its
            // stacks may reach the symbolizer only after it has executed
            // another program in turn. Unless a program it started is known
            // already: the process runs that one, or a later one, by now.
            // The mappings read as its start was taken, if they show it,
            // stand until a reading of its own: the process may have
            // ended since.
            match asks.next() {
                Some(Ask::Program(id, reading)) => {
                    later -= 1;
                    program = Program::new(id);
                    program.replaced = later > 0;
                    if let Some(Reading { maps, id }) = reading.map(|r| *r)
                        && program.take(maps, id)
                    {
                        files.keep(&program.maps);
                    }
                    read(&mut program, &mut files, &mut over, true);
                }
                Some(Ask::Stack(..)) => unreachable!("stacks are taken above"),
                None => break,
            }
        }
        if !events.is_empty() && out.send(Message::Events(events)).is_err() {
            return;
        }
    }
}

/// Reads the mappings of `pid` again, with the identity of the program they
/// belong to, while the pinned process runs: what is read by the pid is its
/// own only if it had not ended once the reading was over, since until then
/// no other process can have its pid. Once it has (`over`), or with no pin
/// (it was gone already), nothing more is read by the pid.
fn refresh(pid: u32, pin: Option<&Pin>, over: &mut bool) -> Option<(Vec<Mapping>, Identity)> {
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
    use super::*;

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
    /// function's, and the address's where the file has no function. The
    /// names go when the file is no longer mapped.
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
        assert_eq!(**first[1].function(), format!("{:#x}", frames[1]));
        for (a, b) in first.iter().zip(second) {
            assert!(Arc::ptr_eq(a.function(), b.expect("named").function()), "named twice: {a:?}");
        }
        files.keep(&[]);
        assert!(files.0.is_empty(), "files kept, with their names, after their mappings went");
    }

    /// A function the linker removed, whose debug information says it
    /// starts at address 0, names no frame: an address in the ELF header
    /// has no name, and one in `_start`, which that function's range covers
    /// too, is named `_start`. `_start` is the outermost frame of every
    /// stack of a program's first thread.
    #[test]
    fn a_function_the_linker_removed_names_no_frame() {
        use object::{Object, ObjectSymbol};
        let Some(path) = mlv_testkit::programs::removed_code() else { return };
        let path = Path::new(path);
        let data = std::fs::read(path).unwrap();
        let file = object::File::parse(&*data).unwrap();
        let start = file.symbols().find(|s| s.name() == Ok("_start")).expect("_start").address();
        let start = crate::frameless::file_offset(&file, start).expect("_start loaded") + 4;
        let symbolizer = symbolizer();
        // What the debug information alone says of both.
        for offset in [0x10, start] {
            let said = symbol_at(&symbolizer, path, offset, true);
            let said = said.map(|f| (f.start, f.named.function().to_string()));
            assert_eq!(said, Some((0, "never_called".into())), "at {offset:#x}");
        }
        assert_eq!(name_at(&symbolizer, path, 0x10), None);
        assert_eq!(name_at(&symbolizer, path, start).as_ref().map(|n| &**n.function()), Some("_start"));
    }

    /// A function whose rarely run part the compiler moved away lies in two
    /// ranges of code, and blazesym says it starts at address 0, as it says
    /// of a function the linker removed. Its frames keep their file and
    /// line, in both parts: the symbol table names the function there.
    #[test]
    fn a_function_in_two_ranges_keeps_its_lines() {
        use object::{Object, ObjectSymbol};
        let Some(path) = mlv_testkit::programs::split_code() else { return };
        let path = Path::new(path);
        let data = std::fs::read(path).unwrap();
        let file = object::File::parse(&*data).unwrap();
        assert!(file.symbols().any(|s| s.name() == Ok("split_work.cold")), "the rarely run part moved away");
        let symbolizer = symbolizer();
        for part in ["split_work", "split_work.cold"] {
            let at = file.symbols().find(|s| s.name() == Ok(part)).expect(part).address();
            let offset = crate::frameless::file_offset(&file, at).expect("loaded") + 4;
            let said = symbol_at(&symbolizer, path, offset, true).map(|f| (f.start, f.sized));
            assert_eq!(said, Some((0, false)), "blazesym gives a function in two ranges neither start nor size");
            let named = name_at(&symbolizer, path, offset).expect("named");
            let own = named.lines().last().unwrap();
            assert_eq!(&*own.function, "split_work", "{part}");
            assert!(own.file.as_deref().is_some_and(|f| f.ends_with("split_code.c")) && own.line > 0, "{named:?}");
        }
    }

    /// The same in a stripped program: the table that names the function is in
    /// its debug file, like the debug information.
    #[test]
    fn a_function_in_two_ranges_is_named_from_a_debug_file() {
        use object::{Object, ObjectSymbol};
        let Some(whole) = mlv_testkit::programs::split_code() else { return };
        let Some(stripped) = mlv_testkit::programs::split_code_stripped() else { return };
        let data = std::fs::read(whole).unwrap();
        let file = object::File::parse(&*data).unwrap();
        let symbolizer = symbolizer();
        for part in ["split_work", "split_work.cold"] {
            let at = file.symbols().find(|s| s.name() == Ok(part)).expect(part).address();
            let offset = crate::frameless::file_offset(&file, at).expect("loaded") + 4;
            let named = name_at(&symbolizer, Path::new(stripped), offset).expect("named");
            assert_eq!(&**named.function(), "split_work");
            assert_eq!(Some(named), name_at(&symbolizer, Path::new(whole), offset));
        }
    }

    /// A C function has its own name, also one that stands for a type in C++'s
    /// mangled names, where `f` is `float`.
    #[test]
    fn a_c_function_is_not_taken_for_a_type() {
        use object::{Object, ObjectSymbol};
        let Some(path) = mlv_testkit::programs::split_code() else { return };
        let path = Path::new(path);
        let data = std::fs::read(path).unwrap();
        let file = object::File::parse(&*data).unwrap();
        let f = file.symbols().find(|s| s.name() == Ok("f")).expect("f").address();
        let offset = crate::frameless::file_offset(&file, f).expect("f loaded");
        assert_eq!(&**name_at(&symbolizer(), path, offset).expect("named").function(), "f");
    }

    #[test]
    fn functions_are_the_same_by_their_names_however_qualified() {
        assert!(same_function("make_vector(unsigned long)", "make_vector(unsigned long)"));
        let member = "std::thread::_State_impl<std::thread::_Invoker<std::tuple<main::{lambda()#1}> > >::_M_run()";
        assert!(same_function("_M_run", member));
        assert!(!same_function("never_called", "_start") && !same_function("run", member));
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
        let (maps, id) = read_identified(std::process::id()).expect("reading this process");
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
        let one = mapped::read(std::process::id()).unwrap();
        let id = |vdso, exe_inode| Identity { vdso, exe_inode };
        let mut p = Program::new(Some(id(0x7000, 42)));
        assert!(p.take(one.clone(), id(0x7000, 42)));
        assert_eq!(p.maps, one);
        // Not the executable known, or no executable in the mappings read:
        // the vDSO's address tells.
        assert!(p.take(one.clone(), id(0x7000, 0)));
        assert!(!p.replaced);
        // Another vDSO: another program, whose mappings are not kept.
        assert!(!p.take(Vec::new(), id(0x9000, 42)));
        assert!(p.replaced);
        assert_eq!(p.maps, one, "the program's own mappings are kept");
        // Without randomized addresses, the same vDSO: the executable tells.
        let mut p = Program::new(Some(id(0x7000, 42)));
        assert!(!p.take(Vec::new(), id(0x7000, 43)));
        // A program the agent did not name: its first reading names it.
        let mut p = Program::new(None);
        assert!(p.take(one.clone(), id(0x7000, 42)));
        assert!(!p.take(Vec::new(), id(0x9000, 42)));
        // What the agent did not know is learnt.
        let mut p = Program::new(Some(id(0x7000, 0)));
        assert!(p.take(one, id(0x7000, 42)));
        assert_eq!(p.id, id(0x7000, 42));
        assert!(!p.take(Vec::new(), id(0x7000, 43)));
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
