//! The files blazesym is given to read.
//!
//! It names an address from the symbol tables and the debug information of an
//! ELF file, and takes the file at its word. It follows the file's links to
//! others, wherever they lead: to a FIFO, which it would wait on for ever. It
//! sets aside what a compressed section claims to hold, which ends memlive
//! where the claim is absurd, and inflates as much as comes. A damaged table
//! can end in a panic. And the files come from the program watched, from a
//! package, or from a server: nobody vouches for them.
//!
//! So blazesym gets a file as it is only where that has no links and nothing
//! compressed. Otherwise it gets a copy in memory, made here: the sections it
//! reads, inflated within a limit, and no link but the one to the file of
//! shared parts (see [`mlv_proc::debugfile`]), which leads to the very file that
//! was found and checked. How deep the debug information nests is looked at first
//! (see [`Information::look`]). A panic is caught, and costs the file its
//! debug information, not the session its names. Nor does memlive end where a file
//! is cut short while it is read (see [`crate::cut_short`]); a file that was
//! changed in any way names nothing more.

use std::cell::{Cell, RefCell};
use std::fs::File;
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::ops::ControlFlow;
use std::os::fd::FromRawFd;
use std::path::Path;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};

use blazesym::helper::ElfResolver;
use blazesym::inspect::{self, Inspector};
use blazesym::symbolize::{CodeInfo, FindSymOpts, InlinedFn, SrcLang, Symbolize, Symbolizer};
use blazesym::symbolize::{Input, Symbolized, source};
use mlv_core::{FrameName, SourceLine};
use mlv_proc::elffile::{Contents, ElfHeaders, Section};
use mlv_proc::mapped::{MAX_FILE_BYTES, MappedFile};
use mlv_proc::symtab::{self, Symbol};

use crate::cut_short::{Failure, reading};
use crate::demangle::{COPIED, SAME, demangle, without, without_version};
use crate::dwarf::{Information, Names};
use crate::split::Split;

/// The symbol tables: of all functions, and of those that are exported.
const TABLES: [&str; 4] = [".symtab", ".strtab", ".dynsym", ".dynstr"];

/// The sections blazesym reads to name an address. It asks for more, about
/// macros and the places of variables, and does without.
const READ: [&str; 14] = [
    ".symtab",
    ".strtab",
    ".dynsym",
    ".dynstr",
    ".debug_abbrev",
    ".debug_addr",
    ".debug_aranges",
    ".debug_info",
    ".debug_line",
    ".debug_line_str",
    ".debug_ranges",
    ".debug_rnglists",
    ".debug_str",
    ".debug_str_offsets",
];

/// The sections of a file of split debug information (see [`crate::split`]) that
/// [`crate::dwarf`] reads.
const SPLIT: [&str; 7] = [
    ".debug_abbrev.dwo",
    ".debug_cu_index",
    ".debug_info.dwo",
    ".debug_line.dwo",
    ".debug_rnglists.dwo",
    ".debug_str.dwo",
    ".debug_str_offsets.dwo",
];

/// The build ID, by which blazesym knows the file of shared parts.
const BUILD_ID: &str = ".note.gnu.build-id";

/// The link to the file of shared parts.
const SHARED: &str = ".gnu_debugaltlink";

/// Memory that inflating a small symbol table (see [`ElfHeaders::small_table`])
/// may take, besides what comes out: what `xz -9` needs, twice.
const XZ_MEMORY: u64 = 128 << 20;

/// A function at an address, as a file names it.
pub(crate) struct Answer {
    /// Where it starts; 0 where the debug information does not say.
    pub start: u64,
    /// Whether its size is known: it is not for one in several parts.
    pub sized: bool,
    /// Its name as the file has it.
    pub raw: String,
    /// The functions inlined at the address, innermost first, then itself.
    lines: Vec<SourceLine>,
    /// A name among them may be only a part of the function's, or is missing:
    /// see [`crate::dwarf`].
    partial: bool,
    /// The debug information has told the function's name with what it belongs
    /// to.
    pub whole: bool,
    /// Its name, or that of the function it is a copy of (see [`COPIED`]).
    pub original: String,
}

impl Answer {
    /// blazesym's answer as memlive keeps it. It lists the inlined functions
    /// outermost first, and gives each function the location of its own code at
    /// the address: for an inlined one, the call to the next inlined one, or the
    /// address itself for the innermost; for the function itself, the call to the
    /// first inlined one. A part of a function that was moved away has the
    /// function's name.
    fn new(
        start: u64,
        size: Option<usize>,
        name: &str,
        lang: SrcLang,
        code: Option<&CodeInfo<'_>>,
        inlined: &[InlinedFn<'_>],
    ) -> Answer {
        let name = without_version(name);
        let line = |function: &str, code: Option<&CodeInfo<'_>>| SourceLine {
            function: demangle(without(function, SAME)).into(),
            file: code.map(|c| c.to_path().to_string_lossy().into()),
            line: code.and_then(|c| c.line).unwrap_or(0),
        };
        let inner = inlined.iter().rev().map(|f| line(&f.name, f.code_info.as_ref()));
        let lines = inner.chain([line(name, code)]).collect();
        let raw = || inlined.iter().map(|f| &*f.name).chain([name]);
        let partial = raw().any(str::is_empty) || lang == SrcLang::Cpp && !raw().all(is_linkage_name);
        let original = demangle(without(name, COPIED));
        Answer { start, sized: size.is_some(), raw: name.into(), lines, partial, whole: false, original }
    }

    /// Its name; empty where the file leaves it to another.
    pub(crate) fn function(&self) -> &str {
        self.lines.last().map_or("", |l| &l.function)
    }

    /// The same, the function called `name`.
    pub(crate) fn called(mut self, name: &str) -> Answer {
        if let Some(own) = self.lines.last_mut() {
            own.function = name.into();
        }
        self
    }

    /// The name of a frame there. An inlined function whose name is not known is
    /// left out: the line of its call remains, in the function around it.
    pub(crate) fn name(self) -> Option<FrameName> {
        FrameName::new(self.lines.into_iter().filter(|l| !l.function.is_empty()).collect())
    }
}

/// Whether `raw` names a function as the linker knows it, what it belongs to
/// included: C++'s and Rust's names so.
fn is_linkage_name(raw: &str) -> bool {
    ["_Z", "_R"].iter().any(|prefix| raw.starts_with(prefix))
}

/// Bytes that the copies of files take now, all together.
static TAKEN: AtomicU64 = AtomicU64::new(0);

/// A file with nothing compressed, and no link that blazesym would follow but the
/// one to a file of shared parts that was checked: one found, or a copy.
pub(crate) struct Plain {
    /// Its path leads there for as long as it is open.
    file: Rc<MappedFile>,
    /// Bytes of memory it takes as a copy.
    copied: u64,
}

impl Plain {
    /// `file` as blazesym can read it, with a link to `shared`.
    pub(crate) fn of(file: &Rc<MappedFile>, headers: &ElfHeaders, shared: Option<&Plain>) -> io::Result<Plain> {
        let links = [".gnu_debuglink", SHARED, ".debug_sup"];
        let is_plain = !headers.has_small_table()
            && !headers.sections().iter().any(is_packed)
            && !links.iter().any(|l| headers.section(l).is_some());
        if is_plain { Ok(Plain::as_it_is(file)) } else { Plain::copy(file, headers, &READ, shared) }
    }

    /// `file`, one of split debug information, as [`crate::dwarf`] can read it.
    pub(crate) fn of_split(file: &Rc<MappedFile>, headers: &ElfHeaders) -> io::Result<Plain> {
        let packed = headers.sections().iter().any(is_packed);
        if packed { Plain::copy(file, headers, &SPLIT, None) } else { Ok(Plain::as_it_is(file)) }
    }

    pub(crate) fn file(&self) -> &MappedFile {
        &self.file
    }

    fn as_it_is(file: &Rc<MappedFile>) -> Plain {
        Plain { file: file.clone(), copied: 0 }
    }

    fn copy(file: &MappedFile, headers: &ElfHeaders, wanted: &[&str], shared: Option<&Plain>) -> io::Result<Plain> {
        let file = copy(file, headers, wanted, shared.map(|s| &*s.file))?;
        let copied = file.size();
        TAKEN.fetch_add(copied, Ordering::Relaxed);
        Ok(Plain { file: Rc::new(file), copied })
    }
}

impl Drop for Plain {
    fn drop(&mut self) {
        TAKEN.fetch_sub(self.copied, Ordering::Relaxed);
    }
}

/// Whether blazesym would inflate the contents of the section.
fn is_packed(section: &Section) -> bool {
    section.size > 0 && (section.compressed || section.name.starts_with(".zdebug_"))
}

/// Bytes that one more copy may take: what blazesym reads of a file, and, of the
/// memory there would be without any copies, a quarter for all of them.
pub(crate) fn room() -> u64 {
    let copied = TAKEN.load(Ordering::Relaxed);
    let available = mlv_proc::limits::room(std::process::id());
    (available.saturating_add(copied) / 4).saturating_sub(copied).min(MAX_FILE_BYTES)
}

/// A file blazesym can read.
pub(crate) struct Readable {
    file: Plain,
    /// Its debug information, parsed: none where it has none, or once reading it
    /// has failed.
    debug: RefCell<Option<ElfResolver>>,
    /// The names that blazesym does not give whole, and the file that its debug
    /// information shares parts with, which stays open for both.
    names: Option<(Names, Option<Plain>)>,
    /// It has the table that names all its functions.
    symbols: bool,
    /// It was changed, or cut short, since memlive opened it: what it holds now
    /// is not what the program has, and is not read any more.
    gone: Cell<bool>,
}

impl Readable {
    /// Makes `file` readable, with the file it shares parts with in `shared`, and
    /// `split` to find what it has stubs of. The error says why its debug
    /// information cannot be read; its symbol tables may still be
    /// ([`Readable::tables_of`]).
    pub(crate) fn new(
        file: &Rc<MappedFile>,
        headers: &ElfHeaders,
        shared: Option<Plain>,
        split: Split,
    ) -> Result<Readable, String> {
        let file = Plain::of(file, headers, shared.as_ref()).map_err(|e| e.to_string())?;
        let symbols = headers.has_symbols();
        if !headers.has_debug_information() {
            return Ok(Readable { file, debug: RefCell::new(None), names: None, symbols, gone: Cell::new(false) });
        }
        let own = Information::of(&file.file).ok_or("it cannot be mapped")?;
        let look = reading(|| own.look()).map_err(|e| e.to_string())?;
        if look.too_deep {
            return Err("its entries nest deeper than those of any program".into());
        }
        // No directories to look for links in: there are no links.
        let parsed = reading(|| ElfResolver::open_with_debug_dirs(file.file.path(), [] as [&Path; 0]));
        let debug = RefCell::new(Some(parsed.map_err(|e| e.to_string())?.map_err(|e| format!("{e:#}"))?));
        let names = Names::new(own, shared.as_ref().map(|s| &*s.file), look.split.then_some(split));
        reading(|| names.look_for_a_part()).map_err(|e| e.to_string())?;
        Ok(Readable { file, debug, names: Some((names, shared)), symbols, gone: Cell::new(false) })
    }

    /// The symbol tables of `file` alone.
    pub(crate) fn tables_of(file: &Rc<MappedFile>, headers: &ElfHeaders) -> io::Result<Readable> {
        let small = headers.has_small_table();
        let packed = TABLES.iter().any(|name| headers.section(name).is_some_and(is_packed));
        let file = if small || packed { Plain::copy(file, headers, &TABLES, None)? } else { Plain::as_it_is(file) };
        let symbols = small || headers.has_symbols();
        Ok(Readable { file, debug: RefCell::new(None), names: None, symbols, gone: Cell::new(false) })
    }

    /// Runs `f`, which reads the file, unless the file has changed since it was
    /// opened.
    fn read<T>(&self, f: impl FnOnce() -> T) -> Result<T, String> {
        let shared = self.names.iter().filter_map(|(_, shared)| shared.as_ref());
        if !self.gone.get() && [&self.file].into_iter().chain(shared).any(|file| file.file.has_changed()) {
            self.gone.set(true);
        }
        if self.gone.get() {
            return Err("it has changed since memlive opened it".into());
        }
        reading(f).map_err(|e| {
            self.gone.set(e == Failure::CutShort);
            e.to_string()
        })
    }

    /// Whether the file is not read any more, since it has changed.
    pub(crate) fn is_gone(&self) -> bool {
        self.gone.get()
    }

    /// Whether it has the table that names all its functions.
    pub(crate) fn has_symbols(&self) -> bool {
        self.symbols
    }

    /// The first file with a part of its debug information that was looked for
    /// and is not here.
    pub(crate) fn missing_part(&self) -> Option<&Path> {
        self.names.as_ref()?.0.missing_part()
    }

    /// The function at `address` by the debug information, or by the symbol
    /// table of the file where that has none there. An error says why the debug
    /// information cannot be read; it is not asked again.
    pub(crate) fn debug(&self, address: u64) -> Result<Option<Answer>, String> {
        let asked = self.debug.borrow();
        let Some(parsed) = asked.as_ref() else { return Ok(None) };
        let found = self.read(|| {
            let sym = parsed.find_sym(address, &FindSymOpts::CodeInfoAndInlined).ok()?.ok()?;
            Some(Answer::new(sym.addr, sym.size, sym.name, sym.lang, sym.code_info.as_deref(), &sym.inlined))
        });
        drop(asked);
        let mut found = found.inspect_err(|_| drop(self.debug.take()))?;
        // Where neither helps, the names stay as blazesym gave them.
        if let (Some(answer), Some((names, _))) = (&mut found, &self.names) {
            let there = answer.lines.first().filter(|_| names.has_stubs());
            let split = there.and_then(|there| self.read(|| names.of_split(address, there)).ok().flatten());
            if let Some(lines) = split {
                (answer.lines, answer.whole) = (lines, true);
            } else if answer.partial {
                answer.whole = self.read(|| names.complete(address, &mut answer.lines)).unwrap_or(false);
            }
        }
        Ok(found)
    }

    /// The function at `address` by the symbol tables. A table that cannot be
    /// read names nothing.
    pub(crate) fn table(&self, symbolizer: &Symbolizer, address: u64) -> Option<Answer> {
        let mut elf = source::Elf::new(self.file.file.path());
        elf.debug_syms = false;
        let asked = source::Source::Elf(elf);
        let found = self.read(|| match symbolizer.symbolize_single(&asked, Input::VirtOffset(address)) {
            Ok(Symbolized::Sym(sym)) => Some(Answer::new(sym.addr, sym.size, &sym.name, SrcLang::Unknown, None, &[])),
            _ => None,
        });
        found.ok().flatten()
    }

    /// Whether the symbol tables have one called `name` at `start`.
    pub(crate) fn has(&self, inspector: &Inspector, name: &str, start: u64) -> bool {
        let there = self.read(|| {
            let found = inspector.lookup(&self.to_inspect(), &[name]).ok()?;
            Some(found.iter().flatten().any(|symbol| symbol.addr == start))
        });
        there == Ok(Some(true))
    }

    fn to_inspect(&self) -> inspect::source::Source {
        let mut elf = inspect::source::Elf::new(self.file.file.path());
        elf.debug_syms = false;
        inspect::source::Source::Elf(elf)
    }

    /// Gives `each` the symbols of the tables in turn.
    pub(crate) fn for_each_symbol(&self, each: &mut dyn FnMut(&Symbol<'_>) -> ControlFlow<()>) -> Result<(), String> {
        let file = &self.file.file;
        let headers = ElfHeaders::read(file).unwrap_or_default();
        self.read(|| symtab::for_each(file, &headers, each))?.map_err(|e| e.to_string())
    }
}

/// A copy in memory of the sections of `file` named in `wanted`, inflated, with
/// its build ID and a link to `shared`.
fn copy(
    file: &MappedFile,
    headers: &ElfHeaders,
    wanted: &[&str],
    shared: Option<&MappedFile>,
) -> io::Result<MappedFile> {
    let mut left = room();
    let mut out = Copy::new()?;
    for name in wanted.iter().copied().chain([BUILD_ID]) {
        if let Some(section) = headers.section(name).or_else(|| headers.section(&old_name(name))) {
            out.add(name, section.kind, &mut inflated(section, file)?, &mut left)?;
        }
    }
    if let Some(section) = headers.small_table() {
        let stream = xz2::stream::Stream::new_stream_decoder(XZ_MEMORY, 0)?;
        let inner = memory_file(&mut xz2::read::XzDecoder::new_stream(Contents::of(section, file), stream), &mut left)?;
        let headers =
            ElfHeaders::read(&inner).ok_or_else(|| damaged("its compressed symbol table is not an ELF file"))?;
        for name in [".symtab", ".strtab"] {
            if let Some(section) = headers.section(name) {
                out.add(name, section.kind, &mut Contents::of(section, &inner), &mut left)?;
            }
        }
    }
    if let (Some(shared), Some(link)) = (shared, headers.section(SHARED)) {
        let mut text = Vec::new();
        Contents::of(link, file).take(64 << 10).read_to_end(&mut text)?;
        let id = text.iter().position(|&b| b == 0).map_or(&[][..], |end| &text[end + 1..]);
        let link = [shared.path().as_os_str().as_encoded_bytes(), &[0], id].concat();
        out.add(SHARED, 1, &mut &link[..], &mut left)?;
    }
    out.finish(headers.header())
}

/// The contents of the section of `file` called `name`, inflated: nothing if it
/// has none, or none that can be read, or one of more than `limit` bytes.
pub(crate) fn contents(file: &MappedFile, headers: &ElfHeaders, name: &str, limit: u64) -> Option<Vec<u8>> {
    let section = headers.section(name).or_else(|| headers.section(&old_name(name)))?;
    let (mut out, mut left) = (Vec::new(), limit);
    fill(&mut inflated(section, file).ok()?, &mut out, &mut left).ok()?;
    Some(out)
}

/// What older tools call a section they compressed: `.zdebug_info`.
fn old_name(name: &str) -> String {
    name.replacen(".debug_", ".zdebug_", 1)
}

fn damaged(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why)
}

/// The contents of `section`, inflated if they are compressed.
fn inflated<'a>(section: &Section, file: &'a MappedFile) -> io::Result<Box<dyn Read + 'a>> {
    const ZLIB: u32 = 1;
    const ZSTD: u32 = 2;
    let mut contents = Contents::of(section, file);
    if section.name.starts_with(".zdebug_") {
        // "ZLIB" and the size, then the stream.
        contents.read_exact(&mut [0; 12])?;
        return Ok(Box::new(flate2::read::ZlibDecoder::new(contents)));
    }
    if !section.compressed {
        return Ok(Box::new(contents));
    }
    let mut header = [0; 24];
    contents.read_exact(&mut header)?;
    match u32::from_le_bytes([header[0], header[1], header[2], header[3]]) {
        ZLIB => Ok(Box::new(flate2::read::ZlibDecoder::new(contents))),
        ZSTD => Ok(Box::new(zstd::stream::read::Decoder::new(contents)?)),
        _ => Err(damaged("a section is compressed in a way memlive does not know")),
    }
}

/// An empty file in memory.
fn memory() -> io::Result<File> {
    // SAFETY: a valid name; the descriptor is checked, and owned by the file.
    unsafe {
        match libc::memfd_create(c"memlive-debug".as_ptr(), libc::MFD_CLOEXEC) {
            -1 => Err(io::Error::last_os_error()),
            fd => Ok(File::from_raw_fd(fd)),
        }
    }
}

/// Copies all that `from` gives to `out`, which may take as many bytes as are
/// `left`, and says how many there were.
fn fill(from: &mut dyn Read, out: &mut dyn Write, left: &mut u64) -> io::Result<u64> {
    let n = io::copy(&mut from.take(*left + 1), out)?;
    *left = left.checked_sub(n).ok_or_else(|| damaged("it inflates to more than memlive takes"))?;
    Ok(n)
}

/// A file in memory of all that `from` gives.
fn memory_file(from: &mut dyn Read, left: &mut u64) -> io::Result<MappedFile> {
    let mut file = memory()?;
    fill(from, &mut file, left)?;
    MappedFile::of(file)
}

/// An ELF file in the making: sections and nothing else.
struct Copy {
    out: BufWriter<File>,
    at: u64,
    /// The section headers so far, the first of which stands for none.
    table: Vec<[u8; 64]>,
    names: Vec<u8>,
}

impl Copy {
    fn new() -> io::Result<Copy> {
        let mut out = BufWriter::with_capacity(256 << 10, memory()?);
        out.write_all(&[0; 64])?;
        Ok(Copy { out, at: 64, table: vec![[0; 64]], names: vec![0] })
    }

    /// Adds the section called `name` with the contents that `from` gives.
    fn add(&mut self, name: &str, kind: u32, from: &mut dyn Read, left: &mut u64) -> io::Result<()> {
        let at = self.names.len();
        self.names.extend_from_slice(name.as_bytes());
        self.names.push(0);
        if [".symtab", ".dynsym"].contains(&name) {
            return self.add_named(at, kind, &mut InNoSection { table: from, at: 0, before: 0 }, left);
        }
        self.add_named(at, kind, from, left)
    }

    /// The same for a section whose name is at `name` among the names.
    fn add_named(&mut self, name: usize, kind: u32, from: &mut dyn Read, left: &mut u64) -> io::Result<()> {
        // Tables are read in place, as arrays of what they hold.
        let at = self.at.next_multiple_of(16);
        self.out.write_all(&[0; 16][..(at - self.at) as usize])?;
        let size = fill(from, &mut self.out, left)?;
        self.at = at + size;
        let mut header = [0; 64];
        header[..4].copy_from_slice(&(name as u32).to_le_bytes());
        header[4..8].copy_from_slice(&kind.to_le_bytes());
        header[24..32].copy_from_slice(&at.to_le_bytes());
        header[32..40].copy_from_slice(&size.to_le_bytes());
        self.table.push(header);
        Ok(())
    }

    /// The file, for the machine and of the kind that `like`, an ELF header,
    /// says.
    fn finish(mut self, like: &[u8]) -> io::Result<MappedFile> {
        const STRINGS: u32 = 3;
        let last = self.table.len();
        let at = self.names.len();
        let names = [&self.names[..], b".shstrtab\0"].concat();
        self.add_named(at, STRINGS, &mut &names[..], &mut names.len().try_into().unwrap_or(u64::MAX))?;
        let table = self.at.next_multiple_of(16);
        self.out.write_all(&[0; 16][..(table - self.at) as usize])?;
        for header in &self.table {
            self.out.write_all(header)?;
        }
        let mut header = [0; 64];
        // What the file is, and for which machine; no program headers.
        header[..24].copy_from_slice(&like[..24]);
        header[40..48].copy_from_slice(&table.to_le_bytes());
        header[52..54].copy_from_slice(&64u16.to_le_bytes());
        header[58..60].copy_from_slice(&64u16.to_le_bytes());
        header[60..62].copy_from_slice(&(self.table.len() as u16).to_le_bytes());
        header[62..64].copy_from_slice(&(last as u16).to_le_bytes());
        let mut file = self.out.into_inner().map_err(|e| e.into_error())?;
        file.seek(SeekFrom::Start(0))?;
        file.write_all(&header)?;
        MappedFile::of(file)
    }
}

/// A symbol table as a copy has it. A symbol says by its number which section it
/// is in, and blazesym looks for that section as it looks a name up. A copy has
/// other sections than the file, and fewer: the numbers become such as stand for
/// none.
struct InNoSection<'a> {
    table: &'a mut dyn Read,
    /// How far into a symbol the next byte is, and the byte before that.
    at: usize,
    before: u8,
}

impl Read for InNoSection<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        const SYMBOL: usize = 24;
        let read = self.table.read(buf)?;
        for byte in &mut buf[..read] {
            // The second byte of the number: 0xff00 and more are no sections, and 0
            // is for a symbol that the file does not define.
            if self.at == 7 && (self.before, *byte) != (0, 0) {
                *byte = 0xff;
            }
            (self.at, self.before) = ((self.at + 1) % SYMBOL, *byte);
        }
        Ok(read)
    }
}
