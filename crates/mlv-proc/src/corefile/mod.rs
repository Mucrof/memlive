//! Opening an ELF core file: a program's memory, threads and registers at one
//! moment, written by the kernel when a signal ended it, or by gdb (`gcore`)
//! while it ran.
//!
//! [`CoreFile::open`] reads what the file says into the types a live program
//! is described with, so that what works on those works on a core file too:
//! the heap walker ([`crate::heapwalk::walk`]), the pointer scans
//! ([`crate::pointers::scan`]) and the hex view.
//!
//! # What a core file does not say
//!
//! Far less than `/proc` does: not which pages were in RAM, not the threads'
//! names, not whether a mapping was shared, nor its device and inode. Nothing
//! here stands in for what is not known: an unknown permission is none of the
//! two ([`Access`]), memory the file does not hold cannot be read, and what is
//! missing is named ([`CoreFile::missing`], [`CoreMapping::missing`]).
//!
//! What follows from what the file says is worked out. The kernel lists
//! mappings without the names it gives some in `/proc`: the stack is where the
//! program's arguments are, the vdso where the kernel told the program it is,
//! and the heap where glibc's main arena has its memory.
//!
//! # Who wrote it
//!
//! The kernel and gdb write different files. The kernel lists every mapping
//! with its permissions, whether it holds their contents or not. gdb leaves out
//! the mappings it writes no contents of, marks all others readable, guard
//! pages too, and writes zeros where reading the program failed. That happens
//! to the stacks of threads: with glibc 2.42 and later they are parts of one
//! mapping, each with guard pages inside, at the first of which gdb gives up on
//! the rest of the mapping. A thread's control block starts with its own
//! address, so a zero there tells (see [`Missing::Lost`]).
//!
//! # An untrusted file
//!
//! A core file can be cut short (`ulimit -c`, a full disk), damaged, or made to
//! mislead. Each offset, count and size is checked before use (see `elf.rs`),
//! what cannot be is left out and said, and nothing is set aside for what the
//! file only claims to hold.

pub(crate) mod elf;
mod files;
mod memory;
mod notes;
mod signal;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use mlv_core::leaks::KnownHeap;
use mlv_core::leaks::moment::HeapAsker;
use mlv_core::memory::MemoryReader;
use mlv_core::pointers::{PointerScanner, Pointers, Reachability};
use mlv_core::symbols::VariableFinder;
use mlv_core::units::format_size;
use mlv_core::vma::{Perms, Vma, classify};

use self::elf::{Headers, Identity, Segment, Source};
use self::files::Search;
pub use self::files::{FileInfo, OnDisk};
pub use self::memory::CoreMemory;
use self::memory::{Part, Place};
use self::notes::{AT_ENTRY, AT_EXECFN, AT_PAGESZ, AT_PHDR, AT_RANDOM, AT_SYSINFO_EHDR, FileRange, Notes};
pub use self::signal::{Cause, Signal};
use crate::heapwalk::{self, Glibc};
use crate::mapped::{self, MappedFile};
use crate::pointers::scan::{NotMade, Scan};
use crate::search::CoreContents;
use crate::stop::StoppedThread;
use crate::written::{Written, areas};

/// How long finding the heap may take while the file is opened: glibc's data is
/// searched for its records, a few hundred KiB in most programs.
const HEAP_SEARCH: Duration = Duration::from_secs(2);

/// gdb copies a mapping in pieces of this size, and gives up on the rest of it
/// at the first it cannot read.
const GDB_PIECE: u64 = 1 << 20;

/// Bytes read at most, while the file is opened, to find that some of its
/// memory is all zeros.
const MAX_ZEROS: u64 = 1 << 30;

/// Who wrote a core file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Writer {
    /// The kernel, when a signal ended the program.
    Kernel,
    /// gdb, or its `gcore`.
    Gdb,
    /// Another program, or one that cannot be told.
    Other,
}

/// What a core file says of a mapping's permissions: `None` for one it does not
/// tell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Access {
    pub read: Option<bool>,
    pub write: Option<bool>,
    pub exec: Option<bool>,
    /// Those the core file does not tell are the ones the dynamic loader gave
    /// this part of a program or library, as its program headers say. The
    /// program may have changed them since.
    pub as_loaded: bool,
}

impl Access {
    const UNKNOWN: Access = Access { read: None, write: None, exec: None, as_loaded: false };

    /// Whether every permission is known.
    pub fn is_known(&self) -> bool {
        self.read.is_some() && self.write.is_some() && self.exec.is_some()
    }
}

/// As `/proc` writes them, `?` for one not known: "rw-", "?--". There is no
/// letter for shared or private, which no core file tells.
impl std::fmt::Display for Access {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut put = |known: Option<bool>, letter: char| match known {
            Some(true) => write!(f, "{letter}"),
            Some(false) => write!(f, "-"),
            None => write!(f, "?"),
        };
        put(self.read, 'r')?;
        put(self.write, 'w')?;
        put(self.exec, 'x')
    }
}

/// Why contents of a mapping are not known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Missing {
    /// Whoever wrote the file left them out: pages the program never changed,
    /// or kinds of memory its settings exclude (`/proc/PID/coredump_filter`).
    LeftOut,
    /// The file ends before them.
    CutOff,
    /// gdb could not read them and left zeros in their place.
    Lost,
}

/// A mapping of the program.
#[derive(Clone, Debug)]
pub struct CoreMapping {
    /// As a live program's, with two differences: `inode` numbers the files of
    /// this core file from 1, as it does not give their own, and `perms` has
    /// `access`'s unknown ones as they most likely were.
    pub vma: Vma,
    /// Where the file it is of was loaded: the address of that file's first
    /// byte, the nearest at or below this mapping. None for a mapping of no
    /// file, or of one whose start is not mapped.
    pub loaded: Option<u64>,
    /// What was added to the file's own addresses, those that `addr2line` and
    /// a disassembler have, when it was loaded: nothing for a program built
    /// for a fixed address.
    pub bias: u64,
    pub access: Access,
    /// Bytes whose contents are in the core file.
    pub held: u64,
    /// Bytes read from the file mapped, which is still the very file.
    pub from_file: u64,
    /// Why the others are not known, if there are others.
    pub missing: Option<Missing>,
}

impl CoreMapping {
    /// The last part of its name, as messages have it: `libc.so.6`, `[vdso]`,
    /// `[anon]`.
    pub fn file_name(&self) -> &str {
        let name = self.vma.display_name();
        name.trim_end_matches(" (deleted)").rsplit('/').next().unwrap_or(name)
    }
}

/// An open core file.
pub struct CoreFile {
    pub writer: Writer,
    /// The program's process id; 0 when the file does not say.
    pub pid: u32,
    /// The name of its main thread, of 15 letters at most.
    pub name: Arc<str>,
    /// The start of its command line: the kernel keeps 80 bytes.
    pub arguments: Option<String>,
    /// The path of the program itself.
    pub program: Option<Arc<str>>,
    /// In address order.
    pub mappings: Vec<CoreMapping>,
    /// The thread that got the signal first.
    pub threads: Vec<StoppedThread>,
    /// The signal that ended the program, or that it had got when gdb wrote the
    /// file: `None` for a program stopped for its core file alone.
    pub signal: Option<Signal>,
    /// The files it had mapped; `vma.inode - 1` of a mapping is its place here.
    pub files: Vec<FileInfo>,
    /// What the file does not hold though it should, each in a sentence.
    pub missing: Vec<String>,
    /// glibc's malloc in the program, or why its heap cannot be walked.
    pub glibc: Result<Glibc, String>,
    /// The bits of a return address that sign it, which are no part of the
    /// address: some 64-bit ARM processors sign them (pointer authentication).
    pub signature: u64,
    memory: CoreMemory,
    directories: Vec<PathBuf>,
}

impl CoreFile {
    /// Opens the core file at `path`. Fails for a file that is no core file of
    /// this machine's 64-bit programs, saying what it is, and for a compressed
    /// one, with the command that unpacks it.
    pub fn open(path: &Path) -> Result<CoreFile> {
        CoreFile::open_with(path, &[])
    }

    /// The same, with the directories in `named` looked through for the program
    /// and its libraries before the paths they had.
    pub fn open_with(path: &Path, named: &[PathBuf]) -> Result<CoreFile> {
        // Looked at before it is opened: opening a FIFO waits for its writer.
        if !std::fs::metadata(path)?.is_file() {
            bail!("not a regular file");
        }
        let src = Source::new(File::open(path)?)?;
        if let Some(how) = packed(&src, path)? {
            bail!(how);
        }
        let headers = elf::headers(&src)?.map_err(anyhow::Error::msg)?;
        let notes = Notes::read(&src, &headers.notes)?;
        if let Some(size) = notes.aux(AT_PAGESZ).filter(|&s| s != 4096) {
            bail!("the program used pages of {size} bytes, but memlive only supports pages of 4096 bytes");
        }
        Ok(build(Arc::new(src), &headers, notes, Search::new(named, path)))
    }

    /// The directories the program's files were looked for in, besides the
    /// paths they had: those the user named, and the core file's own.
    pub fn directories(&self) -> &[PathBuf] {
        &self.directories
    }

    /// The program's memory, as far as it is known.
    pub fn memory(&self) -> CoreMemory {
        self.memory.clone()
    }

    /// The mapping `addr` is in.
    pub fn mapping(&self, addr: u64) -> Option<&CoreMapping> {
        mapping_at(&self.mappings, addr)
    }

    /// Whether the file lists every mapping the program had. The kernel does;
    /// gdb leaves out those it was told to or cannot read, without a word: the
    /// kernel's own `[vvar]`, and memory the program marked not to be dumped
    /// (`MADV_DONTDUMP`). Where such a file lists none, there can be one.
    pub fn lists_every_mapping(&self) -> bool {
        self.writer == Writer::Kernel
    }

    /// The program's mappings.
    pub fn vmas(&self) -> Vec<Vma> {
        self.mappings.iter().map(|m| m.vma.clone()).collect()
    }

    /// The memory whose contents are known, `[start, end)`, in address order.
    pub fn known(&self) -> Vec<(u64, u64)> {
        self.memory.known()
    }

    /// What is known of the file that a mapping's `vma.inode` numbers; `None`
    /// for a mapping of no file.
    pub fn file_info(&self, number: u64) -> Option<&FileInfo> {
        self.files.get(usize::try_from(number).ok()?.checked_sub(1)?)
    }

    /// The file that a mapping's `vma.inode` numbers, when the one here is the
    /// very file the program had; the error says why it is not taken.
    pub fn file(&self, number: u64) -> std::io::Result<MappedFile> {
        match self.file_info(number).map(FileInfo::why_not) {
            Some(Some(why)) => Err(std::io::Error::other(why)),
            Some(None) => self.memory.file(number as usize - 1).expect("it was opened").try_clone(),
            None => Err(std::io::Error::other("the core file names no such file")),
        }
    }

    /// The pointer scans over this file.
    pub fn pointers(&self) -> CorePointers {
        // Pointers can be wherever the program may have written.
        let written = self.mappings.iter().filter(|m| m.access.write != Some(false));
        let unknown = written.map(|m| m.vma.len().saturating_sub(m.held + m.from_file)).sum();
        CorePointers { memory: self.memory(), maps: self.vmas(), threads: self.threads.clone(), unknown, names: None }
    }

    /// The search for contents in this file.
    pub fn contents(&self) -> CoreContents {
        CoreContents::new(self.memory(), &self.vmas())
    }
}

/// The pointer scans over a core file, which nothing changes meanwhile.
pub struct CorePointers {
    memory: CoreMemory,
    maps: Vec<Vma>,
    threads: Vec<StoppedThread>,
    /// Bytes that the program could write, and so keep pointers in, whose
    /// contents are not known.
    unknown: u64,
    names: Option<Arc<dyn VariableFinder>>,
}

impl CorePointers {
    /// What keeps memory alive is named by `names` where it is a variable. Without
    /// it, only the file is told.
    pub fn with_names(mut self, names: Arc<dyn VariableFinder>) -> CorePointers {
        self.names = Some(names);
        self
    }

    /// Has `scan` look at what the program wrote.
    fn scan<T>(&self, scan: impl FnOnce(&Scan) -> T) -> T {
        let mut written = Written { unknown: self.unknown, ..Written::default() };
        for (area, v) in areas(&self.maps) {
            written.areas.push(area);
            // Of memory that the program cannot write any more, only what the
            // core file has: the rest is as in the file mapped there.
            let ranges = match v.perms.write {
                true => self.memory.worth_reading(v.start, v.end),
                false => self.memory.held_in(v.start, v.end),
            };
            written.ranges.extend(ranges);
        }
        let (maps, memory, threads) = (&self.maps, &self.memory, &self.threads);
        scan(&Scan { maps, written: &written, memory, threads, deadline: None })
    }
}

impl PointerScanner for CorePointers {
    fn who_points(&self, start: u64, end: u64, limit: usize) -> Result<Pointers, String> {
        Ok(self.scan(|scan| scan.who_points(start, end, limit)))
    }

    fn reachability(&self, heap: &KnownHeap, _: Option<&HeapAsker>) -> Result<Reachability, String> {
        match self.scan(|scan| scan.leaks(&heap.blocks)) {
            Ok(read) => Ok(Reachability { at_ns: u64::MAX, ..read.reachability(heap, self.names.as_deref()) }),
            Err(NotMade::Failed(why)) => Err(why),
            Err(NotMade::TooSlow(_)) => unreachable!("nothing waits for the scan of a core file"),
        }
    }
}

/// What to say of a file that holds a core file packed: how it is packed, and
/// the command that unpacks it.
fn packed(src: &Source, path: &Path) -> Result<Option<String>> {
    let mut b = [0u8; 16];
    let n = src.read(0, &mut b)?;
    let b = &b[..n];
    let file = quoted(path);
    let (with, command) = if b.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        ("compressed with zstd", format!("zstd -d {file} -o core"))
    } else if b.starts_with(&[0x04, 0x22, 0x4d, 0x18]) {
        ("compressed with lz4", format!("lz4 -d {file} core"))
    } else if b.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0]) {
        ("compressed with xz", format!("xz -dc {file} > core"))
    } else if b.starts_with(&[0x1f, 0x8b]) {
        ("compressed with gzip", format!("gzip -dc {file} > core"))
    } else if b.starts_with(b"BZh") {
        ("compressed with bzip2", format!("bzip2 -dc {file} > core"))
    } else if b.starts_with(b"ProblemType:") {
        return Ok(Some(format!(
            "it is a report of Ubuntu's apport, which holds the core file packed. Unpack it first:\n  apport-unpack \
             {file} report\nand open report/CoreDump"
        )));
    } else {
        return Ok(None);
    };
    Ok(Some(format!("it is {with}. Unpack it first:\n  {command}\nand open core")))
}

/// `path` as a shell takes it for one word.
fn quoted(path: &Path) -> String {
    let path = path.to_string_lossy();
    let plain = |c: char| c.is_ascii_alphanumeric() || "/._-+,:@%=".contains(c);
    match !path.is_empty() && path.chars().all(plain) && !path.starts_with('-') {
        true => path.into_owned(),
        false if path.starts_with('-') => format!("'./{}'", path.replace('\'', r"'\''")),
        false => format!("'{}'", path.replace('\'', r"'\''")),
    }
}

fn mapping_at(mappings: &[CoreMapping], addr: u64) -> Option<&CoreMapping> {
    let i = mappings.partition_point(|m| m.vma.end <= addr);
    mappings.get(i).filter(|m| m.vma.start <= addr)
}

/// Puts together what the headers and notes say.
fn build(src: Arc<Source>, headers: &Headers, mut notes: Notes, mut search: Search<'_>) -> CoreFile {
    let writer = match notes.file_unit {
        _ if notes.gdb || headers.sections => Writer::Gdb,
        Some(4096) => Writer::Kernel,
        _ => Writer::Other,
    };
    let names = notes::texts(&notes.names);
    // gdb marks every mapping it writes readable. Where one is not, the writer
    // tells them apart.
    let read_told = writer == Writer::Kernel || headers.segments.iter().any(|s| !s.read);
    let mut mappings = mappings(&headers.segments, &notes, &names, read_told);
    name_special(&mut mappings, &notes);
    let mut zeros = MAX_ZEROS;
    let mut parts = held_parts(&headers.segments, src.size());
    let lost = match writer {
        Writer::Gdb => lost(&src, &parts, &notes, &mut zeros),
        _ => Vec::new(),
    };
    remove(&mut parts, &lost);
    // The kernel cannot read its own data for the file, and leaves zeros.
    let unread: Vec<(u64, u64)> = mappings
        .iter()
        .filter(|m| m.vma.name.as_deref().is_some_and(|n| n.starts_with("[vvar")))
        .map(|m| (m.vma.start, m.vma.end))
        .collect();
    remove(&mut parts, &unread);
    if !read_told {
        name_reservations(&src, &mut mappings, &parts, &mut zeros);
    }

    // The files it mapped, known by the first page each has in the core file.
    let bare = CoreMemory::new(src.clone(), Arc::default(), parts.clone());
    let bases = Bases::find(&bare, &notes.files);
    bases.give_places(&mut mappings);
    bases.give_access(&mut mappings);
    let mut on_disk: Vec<Option<MappedFile>> = Vec::with_capacity(names.len());
    let mut files: Vec<FileInfo> = Vec::with_capacity(names.len());
    for (i, path) in notes.names.iter().enumerate() {
        let (file, is, elsewhere) = match bases.identity(i as u32) {
            Some(identity) => search.find(path, identity),
            None if bases.is_program(i as u32) => (None, OnDisk::NoBuildId, None),
            None => (None, OnDisk::Data, None),
        };
        on_disk.push(file);
        files.push(FileInfo { name: names[i].clone(), on_disk: is, elsewhere });
    }
    let on_disk = Arc::new(on_disk);
    add_file_parts(&mut parts, &mappings, &headers.segments, &on_disk);
    count_parts(&mut mappings, &parts, &lost, &headers.segments, src.size());
    let memory = CoreMemory::new(src.clone(), on_disk.clone(), parts);

    let program = [AT_PHDR, AT_ENTRY]
        .into_iter()
        .filter_map(|key| mapping_at(&mappings, notes.aux(key)?))
        .find_map(|m| Some(m.vma.inode).filter(|&i| i != 0))
        .map(|inode| inode as usize - 1);
    let glibc = find_glibc(&notes, &names, &on_disk, program).map_err(|e| format!("{e:#}"));
    if let Ok(glibc) = &glibc {
        name_heap(&mut mappings, &memory, glibc);
    }
    let signal = notes.threads.first().filter(|t| t.signal != 0).map(|t| match &t.info {
        // A core file has the signal in two places. The other belongs to
        // another signal when they differ (gdb keeps that of its own stop).
        Some(info) if info.number == t.signal => info.clone(),
        _ => Signal::bare(t.signal),
    });
    let missing = missing(&src, headers, &notes, &mappings, &lost, &files);
    let threads: Vec<StoppedThread> = notes.threads.iter().map(|t| t.regs).collect();
    let (pid, name) = notes.process.take().unwrap_or_default();
    let name = match (name.is_empty(), program) {
        (false, _) => name.into(),
        (true, Some(p)) => String::from_utf8_lossy(files::file_name(&notes.names[p])).into(),
        (true, None) => "unknown program".into(),
    };
    CoreFile {
        writer,
        pid,
        name,
        arguments: notes.arguments.take(),
        program: program.map(|p| names[p].clone()),
        mappings,
        threads,
        signal,
        files,
        missing,
        glibc,
        signature: notes.signature,
        memory,
        directories: search.directories(),
    }
}

/// The program's mappings: those the program headers list, cut where the note
/// of mapped files says another file or part of one begins, and those only the
/// note lists, whose permissions are not known.
fn mappings(segments: &[Segment], notes: &Notes, names: &[Arc<str>], read_told: bool) -> Vec<CoreMapping> {
    let mut out = Vec::with_capacity(segments.len() + notes.files.len());
    let mut add = |start: u64, end: u64, s: Option<&Segment>, f: Option<&FileRange>| {
        let access = s.map_or(Access::UNKNOWN, |s| Access {
            // A mapping that can be written can be read, on these machines.
            read: (read_told || s.write).then_some(s.read || s.write),
            write: Some(s.write),
            exec: Some(s.exec),
            as_loaded: false,
        });
        let name = f.map(|f| names[f.file as usize].clone());
        let shared = f.is_some_and(|f| files::is_shared_memory(&notes.names[f.file as usize]));
        let perms = Perms {
            read: access.read.unwrap_or(true),
            write: access.write.unwrap_or(false),
            exec: access.exec.unwrap_or(false),
            shared,
        };
        let inode = f.map_or(0, |f| u64::from(f.file) + 1);
        let kind = classify(perms, inode, name.as_deref());
        let offset = f.map_or(0, |f| f.offset + (start - f.start));
        let vma = Vma { start, end, perms, offset, dev: (0, 0), inode, name, kind };
        out.push(CoreMapping { vma, loaded: None, bias: start, access, held: 0, from_file: 0, missing: None });
    };
    let (mut segments, mut files) = (segments.iter().peekable(), notes.files.iter().peekable());
    let mut at = 0;
    loop {
        while segments.next_if(|s| s.end <= at).is_some() {}
        while files.next_if(|f| f.end <= at).is_some() {}
        let (s, f) = (segments.peek().copied(), files.peek().copied());
        // The next place where either begins or ends.
        let starts = [s.map(|s| s.start), f.map(|f| f.start)];
        let Some(start) = starts.into_iter().flatten().map(|s| s.max(at)).min() else { return out };
        let (s, f) = (s.filter(|s| s.start <= start), f.filter(|f| f.start <= start));
        let ends = [s.map(|s| s.end), f.map(|f| f.end), starts[0], starts[1]];
        let end = ends.into_iter().flatten().filter(|&e| e > start).min().expect("one of them begins here");
        add(start, end, s, f);
        at = end;
    }
}

/// Where x86-64's `[vsyscall]` is in every program.
#[cfg(target_arch = "x86_64")]
const VSYSCALL: Option<u64> = Some(0xffff_ffff_ff60_0000);
#[cfg(not(target_arch = "x86_64"))]
const VSYSCALL: Option<u64> = None;

/// Gives the mappings the kernel names in `/proc` those names, where what it
/// told the program says which they are.
fn name_special(mappings: &mut [CoreMapping], notes: &Notes) {
    // The anonymous mapping that holds what entry `key` points at.
    let holding = |mappings: &[CoreMapping], addr: Option<u64>| {
        let addr = addr.filter(|&a| a != 0)?;
        let i = mappings.partition_point(|m| m.vma.end <= addr);
        mappings.get(i).is_some_and(|m| m.vma.start <= addr && m.vma.inode == 0).then_some(i)
    };
    // The kernel puts the random bytes and the path it gives a program on the
    // main thread's stack.
    if let Some(i) = [AT_RANDOM, AT_EXECFN].into_iter().find_map(|key| holding(mappings, notes.aux(key))) {
        rename(&mut mappings[i], "[stack]");
    }
    if let Some(i) = holding(mappings, notes.aux(AT_SYSINFO_EHDR)) {
        rename(&mut mappings[i], "[vdso]");
        // The kernel's own data that the vdso reads lies right below it, in
        // one mapping or, in newer kernels, two.
        let below = |mappings: &[CoreMapping], i: usize| {
            let (under, v) = (&mappings.get(i.checked_sub(1)?)?, &mappings[i].vma);
            let data =
                under.vma.end == v.start && under.vma.inode == 0 && !under.vma.perms.write && !under.vma.perms.exec;
            data.then_some(i - 1)
        };
        match below(mappings, i).map(|i| (below(mappings, i), i)) {
            Some((Some(first), second)) => {
                rename(&mut mappings[first], "[vvar]");
                rename(&mut mappings[second], "[vvar_vclock]");
            }
            Some((None, only)) => rename(&mut mappings[only], "[vvar]"),
            None => {}
        }
    }
    if let Some(i) = holding(mappings, VSYSCALL) {
        rename(&mut mappings[i], "[vsyscall]");
    }
}

/// Names a mapping as the kernel does in `/proc`.
fn rename(m: &mut CoreMapping, name: &str) {
    m.vma.name = Some(name.into());
    m.vma.kind = classify(m.vma.perms, m.vma.inode, Some(name));
}

/// The parts of the program's memory whose bytes are in the core file, which
/// has `size` bytes.
fn held_parts(segments: &[Segment], size: u64) -> Vec<Part> {
    let part = |s: &Segment| {
        let len = s.file_len.min(size.saturating_sub(s.offset));
        (len > 0).then_some(Part { start: s.start, end: s.start + len, place: Place::Core(s.offset) })
    };
    segments.iter().filter_map(part).collect()
}

/// The stretches of memory gdb could not read and wrote as zeros, told by the
/// threads whose control blocks lie there: a control block is never zeros (it
/// starts with its own address on x86-64, and with that of the table of the
/// thread's storage on aarch64). gdb copies a mapping in pieces of
/// [`GDB_PIECE`] and writes nothing of it from the first it cannot read on, so
/// each stretch goes to its mapping's end, all of it zeros.
fn lost(src: &Source, parts: &[Part], notes: &Notes, budget: &mut u64) -> Vec<(u64, u64)> {
    let mut out: Vec<(u64, u64)> = Vec::new();
    for tp in notes.threads.iter().map(|t| t.regs.tp).filter(|&tp| tp != 0) {
        let i = parts.partition_point(|p| p.end <= tp);
        let Some(Part { start, end, place: Place::Core(offset) }) = parts.get(i).filter(|p| p.start <= tp) else {
            continue;
        };
        if out.iter().any(|&(s, e)| (s..e).contains(&tp)) {
            continue;
        }
        let at = |addr: u64| offset + (addr - start);
        // Enough for most files.
        if !src.is_zero(at(tp), at(tp.saturating_add(8).min(*end)), budget) {
            continue;
        }
        let mut from = start + (tp - start) / GDB_PIECE * GDB_PIECE;
        if !src.is_zero(at(from), at(*end), budget) {
            continue;
        }
        // Where the pieces before it are zeros too, gdb may have stopped at any
        // of them.
        while from > *start && src.is_zero(at(from - GDB_PIECE), at(from), budget) {
            from -= GDB_PIECE;
        }
        out.push((from, *end));
    }
    out.sort_unstable();
    out
}

/// Takes `[start, end)` of each of `holes`, in address order, out of `parts`.
fn remove(parts: &mut Vec<Part>, holes: &[(u64, u64)]) {
    for &(start, end) in holes {
        let first = parts.partition_point(|p| p.end <= start);
        let last = first + parts[first..].partition_point(|p| p.start < end);
        let mut left = Vec::new();
        for p in &parts[first..last] {
            if p.start < start {
                left.push(Part { end: start, ..*p });
            }
            if p.end > end {
                left.push(Part { start: end, place: p.place.after(end - p.start), ..*p });
            }
        }
        parts.splice(first..last, left);
    }
}

/// Where the first bytes of the files the program had mapped were, and what
/// the core file has there.
struct Bases {
    /// By the file's number, in address order.
    at: BTreeMap<u32, Vec<Base>>,
    /// The programs and libraries whose first bytes it has.
    elf: BTreeSet<u32>,
}

/// One place where a file was loaded.
struct Base {
    start: u64,
    /// What was added to the file's own addresses.
    bias: u64,
    /// What tells the file from another, where the core file has it.
    identity: Option<Identity>,
}

impl Bases {
    fn find(mem: &CoreMemory, files: &[FileRange]) -> Bases {
        let mut out = Bases { at: BTreeMap::new(), elf: BTreeSet::new() };
        for f in files.iter().filter(|f| f.offset == 0) {
            let read = |at: u64, buf: &mut [u8]| {
                let inside = at.checked_add(buf.len() as u64).is_some_and(|end| end <= f.end - f.start);
                inside && mem.read(f.start + at, buf) == Ok(buf.len())
            };
            let bias = f.start.wrapping_sub(elf::first_address(&read).unwrap_or(0));
            out.at.entry(f.file).or_default().push(Base { start: f.start, bias, identity: Identity::read(&read) });
            let mut magic = [0u8; 4];
            if read(0, &mut magic) && &magic == b"\x7fELF" {
                out.elf.insert(f.file);
            }
        }
        out
    }

    /// What tells `file` from another, where the core file has it.
    fn identity(&self, file: u32) -> Option<&Identity> {
        self.at.get(&file)?.iter().find_map(|base| base.identity.as_ref())
    }

    /// The place that the part of `file` mapped at `addr` belongs to: of a file
    /// loaded twice, the copy that begins right below.
    fn of(&self, file: u32, addr: u64) -> Option<&Base> {
        let bases = self.at.get(&file)?;
        bases[..bases.partition_point(|base| base.start <= addr)].last()
    }

    /// Notes for each part of a file where that was loaded.
    fn give_places(&self, mappings: &mut [CoreMapping]) {
        for m in mappings.iter_mut().filter(|m| m.vma.inode != 0) {
            let base = self.of(m.vma.inode as u32 - 1, m.vma.start);
            m.loaded = base.map(|base| base.start);
            m.bias = base.map_or(m.vma.start.wrapping_sub(m.vma.offset), |base| base.bias);
        }
    }

    /// Whether `file` is a program or a library. The writer of a core file
    /// keeps the first page of all of them, or of none when it is told to:
    /// where it kept none, any file may be one.
    fn is_program(&self, file: u32) -> bool {
        self.elf.is_empty() || self.elf.contains(&file)
    }

    /// Fills in the permissions not told of mapped programs and libraries: the
    /// dynamic loader gives each part those its file asks for, in the program
    /// headers, which the core file has.
    fn give_access(&self, mappings: &mut [CoreMapping]) {
        for m in mappings.iter_mut().filter(|m| m.vma.inode != 0 && !m.access.is_known()) {
            let Some(base) = self.of(m.vma.inode as u32 - 1, m.vma.start) else { continue };
            let Some(id) = &base.identity else { continue };
            let Some(loaded) = id.permissions(base.start, m.vma.start, m.vma.offset) else { continue };
            let known = &mut m.access;
            known.read.get_or_insert(loaded.read);
            known.write.get_or_insert(loaded.write);
            known.exec.get_or_insert(loaded.exec);
            known.as_loaded = true;
            let [read, write, exec] = [known.read, known.write, known.exec].map(|k| k == Some(true));
            m.vma.perms = Perms { read, write, exec, ..m.vma.perms };
            m.vma.kind = classify(m.vma.perms, m.vma.inode, m.vma.name.as_deref());
        }
    }
}

/// Marks private memory gdb wrote that can neither be written nor run, and
/// that holds nothing but zeros, as without access: address space the program
/// reserved, such as glibc does for a thread's arena to grow into, and guard
/// pages. gdb marks them readable like all it writes, so they might be pages
/// of zeros that can be read only; [`Access`] keeps that open.
fn name_reservations(src: &Source, mappings: &mut [CoreMapping], parts: &[Part], budget: &mut u64) {
    for m in mappings {
        let v = &mut m.vma;
        if m.access.read.is_some() || v.inode != 0 || v.name.is_some() || v.perms.write || v.perms.exec {
            continue;
        }
        let i = parts.partition_point(|p| p.end <= v.start);
        let whole = parts.get(i).filter(|p| p.start <= v.start && v.end <= p.end);
        let Some(&Part { start, place: Place::Core(offset), .. }) = whole else { continue };
        let at = |addr: u64| offset + (addr - start);
        if src.is_zero(at(v.start), at(v.end), budget) {
            v.perms.read = false;
            v.kind = classify(v.perms, 0, None);
        }
    }
}

/// The segment `[start, end)` lies in.
fn segment_of(segments: &[Segment], start: u64) -> Option<&Segment> {
    let i = segments.partition_point(|s| s.end <= start);
    segments.get(i).filter(|s| s.start <= start)
}

/// Adds the parts of mapped programs and libraries that the core file leaves
/// out because the program never changed them, from the files themselves where
/// those are the very ones. Memory that can be written is left as it is: shared
/// with another program, it can have changed without this core file's writer
/// taking it for the program's own.
fn add_file_parts(
    parts: &mut Vec<Part>,
    mappings: &[CoreMapping],
    segments: &[Segment],
    on_disk: &[Option<MappedFile>],
) {
    // The writer leaves out a file's pages the program changed, too, where it is
    // told to leave out private memory (`/proc/PID/coredump_filter`). Then no
    // other private memory is there either.
    let private_kept = mappings.iter().any(|m| {
        let v = &m.vma;
        v.inode == 0 && v.perms.write && segment_of(segments, v.start).is_some_and(|s| s.file_len > 0)
    });
    if !private_kept {
        return;
    }
    for m in mappings.iter().filter(|m| m.vma.inode != 0 && m.access.write == Some(false)) {
        let v = &m.vma;
        let Some(Some(file)) = on_disk.get(v.inode as usize - 1) else { continue };
        // What its segment says the core file has of it is the core file's to
        // give, though it may end before that.
        let held = segment_of(segments, v.start).map_or(v.start, |s| s.start + s.file_len);
        let start = held.clamp(v.start, v.end);
        let offset = v.offset + (start - v.start);
        let end = v.end.min(start.saturating_add(file.size().next_multiple_of(4096).saturating_sub(offset)));
        if start < end {
            parts.push(Part { start, end, place: Place::Mapped(v.inode as u32 - 1, offset) });
        }
    }
    parts.sort_unstable_by_key(|p| p.start);
}

/// Counts for each mapping the bytes known, and says why the others are not.
fn count_parts(mappings: &mut [CoreMapping], parts: &[Part], lost: &[(u64, u64)], segments: &[Segment], size: u64) {
    for m in mappings {
        let (start, end) = (m.vma.start, m.vma.end);
        let first = parts.partition_point(|p| p.end <= start);
        for p in parts[first..].iter().take_while(|p| p.start < end) {
            let len = p.end.min(end) - p.start.max(start);
            match p.place {
                Place::Core(_) => m.held += len,
                Place::Mapped(..) => m.from_file += len,
            }
        }
        if m.held + m.from_file < end - start {
            let cut = segment_of(segments, start).is_some_and(|s| s.file_len > 0 && s.offset + s.file_len > size);
            m.missing = Some(match lost.iter().any(|&(s, e)| s < end && start < e) {
                true => Missing::Lost,
                false if cut => Missing::CutOff,
                false => Missing::LeftOut,
            });
        }
    }
}

/// glibc's malloc in the program, as its C library's file says, or the
/// program's own where it maps none.
fn find_glibc(
    notes: &Notes,
    names: &[Arc<str>],
    on_disk: &[Option<MappedFile>],
    program: Option<usize>,
) -> Result<Glibc> {
    let libc = notes.names.iter().position(|n| mapped::is_libc(files::file_name(n)));
    if let Some(i) = libc {
        if mapped::is_musl(files::file_name(&notes.names[i])) {
            bail!(heapwalk::uses_musl(&names[i]));
        }
        return match &on_disk[i] {
            Some(file) => {
                let contents =
                    file.read().with_context(|| format!("cannot read {}, the program's C library", names[i]))?;
                Glibc::of_library(&names[i], &contents)
            }
            None => Ok(Glibc::of_unknown_version(&names[i])),
        };
    }
    if notes.names.iter().any(|n| files::file_name(n).starts_with(b"ld-")) {
        bail!(heapwalk::OTHER_C_LIBRARY);
    }
    let Some(program) = program else { bail!("the core file does not say which C library the program uses") };
    match &on_disk[program] {
        Some(file) => Glibc::of_program(&names[program], file),
        None => Ok(Glibc::statically_linked(&names[program])),
    }
}

/// Names the heap as the kernel does, where glibc's records say it is.
fn name_heap(mappings: &mut [CoreMapping], memory: &CoreMemory, glibc: &Glibc) {
    let maps: Vec<Vma> = mappings.iter().map(|m| m.vma.clone()).collect();
    let Some((start, end)) = heapwalk::brk_heap_by_records(memory, &maps, glibc, Instant::now() + HEAP_SEARCH) else {
        return;
    };
    for m in mappings.iter_mut().filter(|m| start <= m.vma.start && m.vma.end <= end) {
        rename(m, "[heap]");
    }
}

/// What the file does not hold though it should, in sentences.
fn missing(
    src: &Source,
    headers: &Headers,
    notes: &Notes,
    mappings: &[CoreMapping],
    lost: &[(u64, u64)],
    files: &[FileInfo],
) -> Vec<String> {
    let mut out = Vec::new();
    // Bytes of each reason, and the mappings they are in.
    let of = |why: Missing| {
        let of = mappings.iter().filter(|m| m.missing == Some(why));
        of.fold((0, 0), |(n, bytes), m| (n + 1, bytes + m.vma.len() - m.held - m.from_file))
    };
    if let Some(end) = headers.short {
        let (n, bytes) = of(Missing::CutOff);
        let is = format!("the file is cut short: it has only {} of {}", format_size(src.size()), format_size(end));
        out.push(match n {
            0 => is,
            1 => format!("{is}, and {} of one mapping are missing", format_size(bytes)),
            n => format!("{is}, and {} of {n} mappings are missing", format_size(bytes)),
        });
    }
    if !lost.is_empty() {
        let bytes = lost.iter().map(|&(s, e)| e - s).sum();
        let within = |a: u64| lost.iter().any(|&(s, e)| (s..e).contains(&a));
        let threads = notes.threads.iter().filter(|t| within(t.regs.sp()) || within(t.regs.tp)).count();
        let whose = match threads {
            1 => "the stack of one thread".to_string(),
            n => format!("the stacks of {n} threads"),
        };
        out.push(format!(
            "gdb could not read {} of the program and wrote zeros instead, also for {whose}",
            format_size(bytes)
        ));
    }
    if headers.damaged + headers.too_many > 0 {
        out.push(format!(
            "the file is damaged: memlive left out {} of its program headers, because they make no sense",
            headers.damaged + headers.too_many
        ));
    }
    if notes.threads_left > 0 {
        out.push(format!(
            "memlive left out {} threads, because it reads {} at most",
            notes.threads_left,
            notes.threads.len()
        ));
    }
    if !notes.any {
        out.push("it has no notes, so the threads, the signal and the mapped files are not known".into());
    } else if notes.threads.is_empty() {
        out.push("it has no threads, so their registers and the signal are not known".into());
    } else if !notes.whole {
        out.push("its notes are cut short, so some threads or files may be missing".into());
    }
    // Programs and libraries alone: a file of data has no code to miss.
    let mut not_here =
        files.iter().filter(|f| matches!(f.on_disk, OnDisk::Another | OnDisk::Gone | OnDisk::NotRead(_)));
    if let Some(first) = not_here.next() {
        let name = String::from_utf8_lossy(files::file_name(first.name.as_bytes()));
        out.push(match not_here.count() {
            0 => format!(
                "memlive does not have the code of {name}: {}. To look for it in DIR, use --files DIR",
                first.why_not().unwrap_or_default()
            ),
            n => format!(
                "memlive does not have the code of {name} and {n} other{}: the files on this machine are different \
                 or missing. To look for them in DIR, use --files DIR",
                if n == 1 { "" } else { "s" }
            ),
        });
    }
    out
}
