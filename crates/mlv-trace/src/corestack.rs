//! The call stacks of a core file's threads, and the names of their functions.
//!
//! [`CoreUnwinder::walk`] follows a thread's stack from its registers out to
//! its first function, with the call frame information that compilers put into
//! programs and libraries for exceptions (`.eh_frame`). For each instruction
//! that says where the caller's stack pointer was and where the function saved
//! the caller's registers, its return address among them, so functions that
//! keep no frame pointer are no obstacle. Nothing is guessed: where a stack
//! cannot be followed it ends, and [`CoreStack::cut`] says why.
//!
//! # Where the information is read
//!
//! In the program's memory, where the program's own unwinder would find it.
//! The core file leaves out what the program never changed, and there memory is
//! read from the file mapped, if that is provably the very one (see
//! `mlv_proc::corefile`). So a library replaced since says nothing, and the
//! vdso, which is no file, is read like any other.
//!
//! What has no entry there can have one for debuggers alone (`.debug_frame`):
//! Go's compiler writes no other, nor does GCC for a C program where it is told
//! to leave `.eh_frame` out. That section is not loaded with the program. It is
//! read from the very file, or, where that is stripped, from its debug file.
//!
//! # Signals
//!
//! To call a signal's handler the kernel puts a frame of its own on the stack,
//! with every register of the code it interrupted, and has the handler return
//! to code that asks for them back. The call frame information of that code
//! tells, or where there is none its instructions do. The stack goes on from
//! those registers: at the instruction interrupted itself, not after a call,
//! and on another stack if the handler had one to itself.
//!
//! # An untrusted file
//!
//! Each frame must lie above the one before it and go on in memory that can
//! hold code, so a damaged stack soon ends. What a crafted file can cost is
//! limited: the frames of a thread and of all, the length of an entry read, the
//! operations of an expression, and the time for all stacks.

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt;
use std::rc::Rc;
use std::time::{Duration, Instant};

use blazesym::symbolize::Symbolizer;
use gimli::{
    BaseAddresses, CfaRule, CieOrFde, DebugFrame, EhFrame, Encoding, EvaluationResult, LittleEndian, ReaderOffsetId,
    RegisterRule, UnwindContext, UnwindExpression, UnwindSection, Value,
};
use mlv_core::FrameName;
use mlv_core::memory::MemoryReader;
use mlv_ebpf_common::arch::native;
use mlv_proc::corefile::{CoreFile, CoreMapping, CoreMemory, Missing};
use mlv_proc::debugfile::Places;
use mlv_proc::elffile::ElfHeaders;
use mlv_proc::mapped::MappedFile;
use mlv_proc::stop::StoppedThread;

use crate::codefile::CodeFile;
use crate::fetch::DebugFiles;
use crate::later::Later;
use crate::readable;
use crate::symbols::{self, FileId};

/// Frames of one thread kept at most: a stack of 8 MiB, the usual limit, full
/// of the smallest frames a compiler makes.
const MAX_FRAMES: usize = 1 << 19;

/// Frames of all threads kept at most.
const MAX_FRAMES_IN_ALL: usize = 1 << 20;

/// How long following all the stacks may take. Those of a thousand threads,
/// twenty functions deep, take some 20 ms.
const TIME: Duration = Duration::from_secs(20);

/// Bytes of one entry of the call frame information read at most. A function's
/// has a few dozen.
const MAX_ENTRY: usize = 1 << 20;

/// Functions listed at most of a file that has no table of them.
const MAX_LISTED: usize = 1 << 22;

/// Bytes of a file's `.debug_frame` at most: a million functions take some 50
/// MiB.
const MAX_DEBUG_FRAME: u64 = 128 << 20;

/// Operations of one expression at most. Those in use have about ten.
const MAX_OPERATIONS: u32 = 1000;

/// Signals' frames in one stack at most: each a handler interrupted by another
/// signal.
const MAX_SIGNALS: usize = 64;

/// Addresses named at most. The stacks of a thousand threads have a few
/// thousand between them.
const MAX_NAMES: usize = 1 << 16;

/// Instructions whose rules are kept at once.
const MAX_RULES_KEPT: usize = 1 << 14;

/// Pages of the program's memory kept at once: 16 MiB.
const MAX_PAGES_KEPT: usize = 1 << 12;

const PAGE: u64 = 4096;

/// What a frame's instruction is to its thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameKind {
    /// The one after a call: the function it is in had called that of the frame
    /// before.
    Called,
    /// The very one the thread was at: in the first frame, and in one that a
    /// signal interrupted.
    Stopped,
    /// The frame the kernel made to call a signal's handler, that of the frame
    /// before.
    Signal,
}

/// One function's frame on a thread's stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoreFrame {
    pub kind: FrameKind,
    /// Its instruction.
    pub ip: u64,
    /// Its stack pointer, where the frame begins.
    pub sp: u64,
    /// Where it ends, at its caller's stack pointer; 0 where that is not known.
    pub end: u64,
    /// Where on the stack its return address is; 0 for one still in a register,
    /// or not known.
    pub returns_at: u64,
}

impl CoreFrame {
    /// An address in the code that the frame was at: for a call, in the call
    /// itself. What follows a call that never returns can be another function.
    pub fn code(&self) -> u64 {
        match self.kind {
            FrameKind::Called => self.ip.wrapping_sub(1),
            FrameKind::Stopped | FrameKind::Signal => self.ip,
        }
    }
}

/// A thread's call stack, from where the thread was outwards.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CoreStack {
    pub frames: Vec<CoreFrame>,
    /// Why it ends before the thread's first function, if it does.
    pub cut: Option<String>,
}

/// General registers by their numbers in the call frame information, and the
/// instruction pointer: `None` for one whose value is not known.
#[derive(Clone, Debug)]
struct Registers {
    ip: u64,
    general: [Option<u64>; native::REGISTER_NAMES.len()],
}

impl Registers {
    fn of(thread: &StoppedThread) -> Registers {
        let mut general = [None; native::REGISTER_NAMES.len()];
        for (number, value) in native::DWARF_REGISTERS.iter().zip(thread.regs) {
            general[usize::from(*number)] = Some(value);
        }
        Registers { ip: thread.ip, general }
    }

    fn get(&self, number: u16) -> Option<u64> {
        match number {
            native::DWARF_INSTRUCTION_POINTER => Some(self.ip),
            n => *self.general.get(usize::from(n))?,
        }
    }

    fn set(&mut self, number: u16, value: Option<u64>) {
        self.general[usize::from(number)] = value;
    }

    fn sp(&self) -> Option<u64> {
        self.get(native::DWARF_STACK_POINTER)
    }
}

/// The program's memory, a page at a time: a stack and the functions on it are
/// on few.
struct Pages {
    memory: CoreMemory,
    kept: RefCell<HashMap<u64, Option<Rc<[u8]>>>>,
}

impl Pages {
    /// What is known of the page at `start`.
    fn page(&self, start: u64) -> Option<Rc<[u8]>> {
        let mut kept = self.kept.borrow_mut();
        if let Some(page) = kept.get(&start) {
            return page.clone();
        }
        let mut bytes = [0u8; PAGE as usize];
        let page = self.memory.read(start, &mut bytes).ok().map(|n| Rc::from(&bytes[..n]));
        if kept.len() >= MAX_PAGES_KEPT {
            kept.clear();
        }
        kept.insert(start, page.clone());
        page
    }

    /// Fills `buf` from `addr` on; false where not all of it is known.
    fn read(&self, addr: u64, buf: &mut [u8]) -> bool {
        let mut done = 0;
        while done < buf.len() {
            let Some(at) = addr.checked_add(done as u64) else { return false };
            let Some(page) = self.page(at - at % PAGE) else { return false };
            let Some(there) = page.get((at % PAGE) as usize..).filter(|b| !b.is_empty()) else { return false };
            let n = there.len().min(buf.len() - done);
            buf[done..done + n].copy_from_slice(&there[..n]);
            done += n;
        }
        true
    }

    fn bytes<const N: usize>(&self, addr: u64) -> Option<[u8; N]> {
        let mut b = [0; N];
        self.read(addr, &mut b).then_some(b)
    }

    fn word(&self, addr: u64) -> Option<u64> {
        self.bytes(addr).map(u64::from_le_bytes)
    }
}

/// What a section is read from.
trait Place {
    /// Fills `buf` from `at` on; false where not all of it is there.
    fn read(&self, at: u64, buf: &mut [u8]) -> bool;
}

impl Place for Pages {
    fn read(&self, at: u64, buf: &mut [u8]) -> bool {
        Pages::read(self, at, buf)
    }
}

/// The contents of a file's section, counted from its start.
struct Contents(Vec<u8>);

impl Place for Contents {
    fn read(&self, at: u64, buf: &mut [u8]) -> bool {
        let there = usize::try_from(at).ok().and_then(|at| self.0.get(at..at.checked_add(buf.len())?));
        there.map(|bytes| buf.copy_from_slice(bytes)).is_some()
    }
}

/// `[at, end)` of the program's memory, or of a section by itself, as gimli
/// reads it: of memory only the pages it comes to are read.
#[derive(Clone)]
struct Stretch<'a> {
    place: &'a dyn Place,
    at: u64,
    end: u64,
}

impl fmt::Debug for Stretch<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#x}..{:#x}", self.at, self.end)
    }
}

impl Stretch<'_> {
    fn over(&self) -> gimli::Error {
        gimli::Error::UnexpectedEof(gimli::Reader::offset_id(self))
    }
}

impl gimli::Reader for Stretch<'_> {
    type Endian = LittleEndian;
    type Offset = usize;

    fn endian(&self) -> LittleEndian {
        LittleEndian
    }

    fn len(&self) -> usize {
        (self.end - self.at) as usize
    }

    fn empty(&mut self) {
        self.end = self.at;
    }

    fn truncate(&mut self, len: usize) -> gimli::Result<()> {
        if len > self.len() {
            return Err(self.over());
        }
        self.end = self.at + len as u64;
        Ok(())
    }

    fn offset_from(&self, base: &Self) -> usize {
        self.at.saturating_sub(base.at) as usize
    }

    fn offset_id(&self) -> ReaderOffsetId {
        ReaderOffsetId(self.at)
    }

    fn lookup_offset_id(&self, id: ReaderOffsetId) -> Option<usize> {
        (self.at..=self.end).contains(&id.0).then(|| (id.0 - self.at) as usize)
    }

    /// The only text in this section is a few letters long: how an entry is
    /// extended.
    fn find(&self, byte: u8) -> gimli::Result<usize> {
        let mut near = vec![0; self.len().min(64)];
        if !self.place.read(self.at, &mut near) {
            return Err(gimli::Error::Io);
        }
        near.iter().position(|&b| b == byte).ok_or_else(|| self.over())
    }

    fn skip(&mut self, len: usize) -> gimli::Result<()> {
        if len > self.len() {
            return Err(self.over());
        }
        self.at += len as u64;
        Ok(())
    }

    fn split(&mut self, len: usize) -> gimli::Result<Self> {
        let mut first = self.clone();
        first.truncate(len)?;
        self.at = first.end;
        Ok(first)
    }

    fn to_slice(&self) -> gimli::Result<Cow<'_, [u8]>> {
        let mut bytes = vec![0; self.len().min(MAX_ENTRY)];
        match self.len() <= MAX_ENTRY && self.place.read(self.at, &mut bytes) {
            true => Ok(bytes.into()),
            false => Err(gimli::Error::Io),
        }
    }

    fn to_string(&self) -> gimli::Result<Cow<'_, str>> {
        String::from_utf8(self.to_slice()?.into_owned()).map(Cow::Owned).map_err(|_| gimli::Error::BadUtf8)
    }

    fn to_string_lossy(&self) -> gimli::Result<Cow<'_, str>> {
        Ok(String::from_utf8_lossy(&self.to_slice()?).into_owned().into())
    }

    fn read_slice(&mut self, buf: &mut [u8]) -> gimli::Result<()> {
        let from = self.at;
        self.skip(buf.len())?;
        self.place.read(from, buf).then_some(()).ok_or(gimli::Error::Io)
    }
}

/// The call frame information of a program or library.
struct Module {
    entries: Entries,
    /// What was added, when it was loaded, to the addresses that the entries
    /// give: nothing for those in memory, which count from where they are.
    bias: u64,
    functions: Functions,
}

/// A section of entries.
enum Entries {
    /// `.eh_frame`, loaded: `[start, end)` in the program's memory.
    Loaded(u64, u64),
    /// `.debug_frame`, which only the file has.
    InFile(Contents),
}

impl Entries {
    /// Those that are loaded, as gimli reads them.
    fn loaded(pages: &Pages, start: u64, end: u64) -> EhFrame<Stretch<'_>> {
        #[allow(unused_mut)]
        let mut section = EhFrame::from(Stretch { place: pages, at: start, end });
        // Code that signs its return addresses says so with an instruction of
        // this machine's own.
        #[cfg(target_arch = "aarch64")]
        section.set_vendor(gimli::Vendor::AArch64);
        section
    }

    /// Those of a file, as gimli reads them.
    fn in_file(contents: &Contents) -> DebugFrame<Stretch<'_>> {
        #[allow(unused_mut)]
        let mut section = DebugFrame::from(Stretch { place: contents, at: 0, end: contents.0.len() as u64 });
        #[cfg(target_arch = "aarch64")]
        section.set_vendor(gimli::Vendor::AArch64);
        section
    }
}

impl Module {
    /// That of the program or library whose first byte is at `base`, if it has
    /// a table of its functions as the linkers in use write it. `bias` was
    /// added to its own addresses when it was loaded.
    fn with_table(pages: &Pages, base: u64, bias: u64) -> Option<Module> {
        const PT_LOAD: u32 = 1;
        const PT_GNU_EH_FRAME: u32 = 0x6474_e550;
        /// Program headers read at most.
        const MAX_SEGMENTS: u16 = 256;
        let header = pages.bytes::<64>(base)?;
        if header[..6] != *b"\x7fELF\x02\x01" {
            return None;
        }
        let (at, count) = (u64_at(&header, 32), u16::from_le_bytes([header[56], header[57]]));
        let segment = |i: u16| pages.bytes::<56>(base.checked_add(at)?.checked_add(56 * u64::from(i))?);
        let segments: Vec<[u8; 56]> = (0..count.min(MAX_SEGMENTS)).map_while(segment).collect();
        // `[start, end)` of those of one kind.
        let of_kind = |kind: u32| {
            segments.iter().filter(move |s| u32_at(*s, 0) == kind).filter_map(move |s| {
                let start = bias.wrapping_add(u64_at(s, 16));
                Some((start, start.checked_add(u64_at(s, 40))?))
            })
        };
        let (table, table_end) = of_kind(PT_GNU_EH_FRAME).next()?;
        let b = pages.bytes::<12>(table)?;
        // The version, and how three kinds of numbers are written: in four
        // bytes each, the place of the entries as the distance from itself, the
        // count as it is, and the pairs as distances from the table.
        if b[..4] != [1, 0x1b, 0x03, 0x3b] {
            return None;
        }
        let start = table.wrapping_add(4).wrapping_add_signed(i64::from(u32_at(&b, 4) as i32));
        let (_, end) = of_kind(PT_LOAD).find(|&(s, e)| (s..e).contains(&start))?;
        let count = u64::from(u32_at(&b, 8)).min(table_end.saturating_sub(table) / 8);
        let functions = Functions::Table { base: table, start, end, count };
        Some(Module { entries: Entries::Loaded(start, end), bias: 0, functions })
    }

    /// The offset of the entry of the function that can hold `addr`.
    fn entry(&self, pages: &Pages, addr: u64) -> Option<usize> {
        let addr = addr.wrapping_sub(self.bias);
        match &self.functions {
            Functions::Table { base, start, end, count } => {
                let address = |i: u64, of: u64| {
                    let distance = pages.bytes(base.checked_add(12 + 8 * i + of)?)?;
                    Some(base.wrapping_add_signed(i64::from(i32::from_le_bytes(distance))))
                };
                // The last function that begins at `addr` or before it.
                let (mut low, mut high) = (0, *count);
                while low < high {
                    let middle = low + (high - low) / 2;
                    if address(middle, 0)? <= addr {
                        low = middle + 1;
                    } else {
                        high = middle;
                    }
                }
                let entry = address(low.checked_sub(1)?, 4)?;
                (entry < *end).then_some(entry.checked_sub(*start)? as usize)
            }
            Functions::Listed(functions) => {
                let i = functions.partition_point(|&(start, ..)| start <= addr);
                functions[..i].last().filter(|&&(_, end, _)| addr < end).map(|&(.., entry)| entry)
            }
        }
    }
}

/// Where the entry of each function is.
enum Functions {
    /// In the table the linker made, sorted by address: `.eh_frame_hdr` at
    /// `base`, with `count` pairs of numbers from 12 bytes on, a function's
    /// address and that of its entry, both relative to `base`. The entries are
    /// at `[start, end)`.
    Table { base: u64, start: u64, end: u64, count: u64 },
    /// Listed here: `[start, end)` of each function and the offset of its entry.
    Listed(Vec<(u64, u64, usize)>),
}

/// How the code at one instruction keeps its frame.
struct Rules {
    cfa: CfaRule<usize>,
    /// Those of general registers, by number.
    registers: Vec<(u16, RegisterRule<usize>)>,
    /// The number the return address goes by.
    returns: u16,
    /// The code that a signal's handler returns to.
    signal: bool,
    encoding: Encoding,
    /// What has the entry, and the expressions in it.
    module: Rc<Module>,
}

impl Rules {
    /// Those for the instruction at `addr` by the entry at `offset` in
    /// `section`, one of `module`, if that is the entry of the function there.
    fn read<'a, S: UnwindSection<Stretch<'a>>>(
        section: &S,
        bases: &BaseAddresses,
        module: &Rc<Module>,
        offset: usize,
        addr: u64,
        context: &mut UnwindContext<usize>,
    ) -> Option<Rules> {
        let addr = addr.wrapping_sub(module.bias);
        let entry = section.fde_from_offset(bases, offset.into(), S::cie_from_offset).ok()?;
        if !entry.contains(addr) || entry.entry_len() > MAX_ENTRY || entry.cie().entry_len() > MAX_ENTRY {
            return None;
        }
        let row = entry.unwind_info_for_address(section, bases, context, addr).ok()?;
        let returns = entry.cie().return_address_register().0;
        let wanted = |n: u16| n == returns || usize::from(n) < native::REGISTER_NAMES.len();
        Some(Rules {
            cfa: row.cfa().clone(),
            registers: row.registers().filter(|(n, _)| wanted(n.0)).map(|(n, rule)| (n.0, rule.clone())).collect(),
            returns,
            signal: entry.is_signal_trampoline(),
            encoding: entry.cie().encoding(),
            module: module.clone(),
        })
    }

    fn of(&self, number: u16) -> Option<&RegisterRule<usize>> {
        self.registers.iter().find(|(n, _)| *n == number).map(|(_, rule)| rule)
    }
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("4 bytes"))
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("8 bytes"))
}

/// The address and the size that `file`'s section headers give `.eh_frame`.
fn section_of_entries(file: &MappedFile) -> Option<(u64, u64)> {
    const NAME: &[u8] = b".eh_frame\0";
    /// The size of a section header.
    const SECTION: u64 = 64;
    let read = |at: u64, b: &mut [u8]| file.read_at(at, b).is_ok_and(|n| n == b.len()).then_some(());
    let mut header = [0; 64];
    read(0, &mut header)?;
    let u16_at = |at: usize| u64::from(u16::from_le_bytes([header[at], header[at + 1]]));
    let (table, size, count, names) = (u64_at(&header, 40), u16_at(58), u16_at(60), u16_at(62));
    let section = |i: u64| {
        let mut b = [0; SECTION as usize];
        read(table.checked_add(i * SECTION)?, &mut b)?;
        Some(b)
    };
    if size != SECTION || table == 0 {
        return None;
    }
    let names = u64_at(&section(names)?, 24);
    (0..count).filter_map(section).find_map(|s| {
        let mut name = [0; NAME.len()];
        read(names.checked_add(u64::from(u32_at(&s, 0)))?, &mut name)?;
        (name == NAME).then(|| (u64_at(&s, 16), u64_at(&s, 32)))
    })
}

/// Where a signal's `ucontext` is in the kernel's frame, whose place is the
/// stack pointer as the handler returns.
fn context(sp: u64) -> Option<u64> {
    sp.checked_add(if cfg!(target_arch = "aarch64") { 128 } else { 0 })
}

/// Names the functions on the stacks, from the files that are the very ones the
/// program had.
pub struct CoreNames<'a> {
    core: &'a CoreFile,
    symbolizer: Symbolizer,
    /// Where their debug files can be.
    places: Places,
    /// By number, as the core file numbers them.
    files: HashMap<u64, Option<CodeFile>>,
    /// Those whose debug files are on their way.
    later: Later,
    /// By the address of the code.
    names: HashMap<u64, FrameName>,
}

impl<'a> CoreNames<'a> {
    pub fn new(core: &'a CoreFile) -> CoreNames<'a> {
        CoreNames {
            core,
            symbolizer: symbols::symbolizer(),
            places: places_of_core(core),
            files: HashMap::new(),
            later: Later::default(),
            names: HashMap::new(),
        }
    }

    /// The functions at `frame`'s instruction, or its address where nothing
    /// names them.
    pub fn name(&mut self, frame: &CoreFrame) -> FrameName {
        let code = frame.code();
        if let Some(name) = self.names.get(&code) {
            return name.clone();
        }
        let address = || symbols::address(frame.ip);
        if self.names.len() >= MAX_NAMES {
            return address();
        }
        let name = self.in_file(code).unwrap_or_else(address);
        self.names.insert(code, name.clone());
        name
    }

    fn in_file(&mut self, code: u64) -> Option<FrameName> {
        let v = &self.core.mapping(code)?.vma;
        let file = self.files.entry(v.inode).or_insert_with(|| {
            let path = self.core.file_info(v.inode)?.path();
            let file = CodeFile::open(self.core.file(v.inode).ok()?, &path, &self.places);
            self.later.ask(file_id(v.inode), &file);
            Some(file)
        });
        file.as_mut()?.name(&self.symbolizer, code - v.start + v.offset)
    }

    /// Whether debug files are on their way, with which frames will have other
    /// names.
    pub fn is_waiting(&self) -> bool {
        !self.later.is_over()
    }

    /// Takes the debug files that have come since. Whether frames have other
    /// names now.
    pub fn renews(&mut self) -> bool {
        let arrived = self.later.arrived();
        for id in &arrived {
            let Some(Some(file)) = self.files.get_mut(&id.1) else { continue };
            *file = file.again();
            self.later.ask(*id, file);
        }
        let is_in = |code: &u64| self.core.mapping(*code).is_some_and(|m| arrived.contains(&file_id(m.vma.inode)));
        self.names.retain(|code, _| !is_in(code));
        !arrived.is_empty()
    }

    /// What there is to say of debug files, each thing once: what is wrong with
    /// one, unless a better one is on its way, and which did not come.
    pub fn said(&mut self) -> Vec<String> {
        let settled = self.files.iter_mut().filter(|(number, _)| !self.later.awaits(&file_id(**number)));
        let trouble: Vec<String> = settled.filter_map(|(_, file)| file.as_mut()?.trouble()).collect();
        trouble.into_iter().chain(self.later.report()).collect()
    }
}

/// Where the debug files of the program of `core` can be: where its files are
/// looked for, and among those fetched.
pub(crate) fn places_of_core(core: &CoreFile) -> Places {
    Places { named: core.directories().to_vec(), fetched: DebugFiles::of_process().fetched.clone(), root: None }
}

/// The file of number `inode` in the core file, as [`Later`] knows files.
fn file_id(inode: u64) -> FileId {
    ((0, 0), inode)
}

/// Follows the stacks of a core file's threads.
pub struct CoreUnwinder<'a> {
    core: &'a CoreFile,
    pages: Pages,
    /// By where each was loaded, or why it has no information.
    modules: HashMap<u64, Result<Rc<Module>, Rc<str>>>,
    /// The same for what is there for debuggers alone, of those in which
    /// something was missing.
    for_debuggers: HashMap<u64, Option<Rc<Module>>>,
    /// By address, or why there are none.
    rules: HashMap<u64, Result<Rc<Rules>, Rc<str>>>,
    context: Box<UnwindContext<usize>>,
    /// Frames that may still be kept.
    left: usize,
    until: Instant,
}

impl<'a> CoreUnwinder<'a> {
    /// The time and the number of frames allowed for all stacks count from
    /// here.
    pub fn new(core: &'a CoreFile) -> CoreUnwinder<'a> {
        CoreUnwinder {
            core,
            pages: Pages { memory: core.memory(), kept: RefCell::default() },
            modules: HashMap::new(),
            for_debuggers: HashMap::new(),
            rules: HashMap::new(),
            context: Box::default(),
            left: MAX_FRAMES_IN_ALL,
            until: Instant::now() + TIME,
        }
    }

    /// The call stack of `thread`.
    pub fn walk(&mut self, thread: &StoppedThread) -> CoreStack {
        let mut at = Registers::of(thread);
        let mut kind = FrameKind::Stopped;
        let mut frames: Vec<CoreFrame> = Vec::new();
        let mut signals: Vec<u64> = Vec::new();
        let cut = loop {
            let mut frame = CoreFrame { kind, ip: at.ip, sp: at.sp().unwrap_or(0), end: 0, returns_at: 0 };
            // Past the limits, where the thread was is still worth a frame.
            let caller = match self.limit(frames.len() + 1) {
                Some(why) => Err(why),
                None => self.caller(&at, &mut frame),
            };
            frames.push(frame);
            if frame.kind == FrameKind::Signal {
                // Each is on a stack in use: a second one at the same place
                // can only be the first again.
                if signals.contains(&frame.sp) || signals.len() == MAX_SIGNALS {
                    break Some("the stack is damaged: its signal frames point back to each other".into());
                }
                signals.push(frame.sp);
            }
            (at, kind) = match caller {
                Ok(Some(caller)) => caller,
                Ok(None) => break None,
                Err(why) => break Some(why),
            };
        };
        CoreStack { frames, cut }
    }

    /// Why a stack of `frames` frames is followed no further, for what it would
    /// cost.
    fn limit(&mut self, frames: usize) -> Option<String> {
        self.left = self.left.saturating_sub(1);
        if frames == MAX_FRAMES || self.left == 0 {
            return Some(format!(
                "memlive reads {MAX_FRAMES} frames per stack at most, and {MAX_FRAMES_IN_ALL} in total"
            ));
        }
        let late = Instant::now() >= self.until;
        late.then(|| format!("reading the stacks took longer than {} seconds", TIME.as_secs()))
    }

    /// The registers of the caller of the function with registers `at`, whose
    /// frame is `frame`: fills in where that ends. `None` for the thread's
    /// first function, which nothing called; the error says why the caller is
    /// not known.
    fn caller(&mut self, at: &Registers, frame: &mut CoreFrame) -> Result<Option<(Registers, FrameKind)>, String> {
        if frame.kind == FrameKind::Stopped && !self.can_be_code(at.ip) {
            return self.before_a_bad_jump(at, frame).map(Some);
        }
        let rules = match self.rules(frame.code()) {
            Ok(rules) => rules,
            Err(why) => {
                let interrupted = self.interrupted(at).ok_or_else(|| why.to_string())?;
                frame.kind = FrameKind::Signal;
                frame.end = self.signal_frame_end(frame.sp, &interrupted);
                return Ok(Some((interrupted, FrameKind::Stopped)));
            }
        };
        let not_known =
            || format!("the unwind information of {} needs a value that memlive does not know", self.name(at.ip));
        let cfa = match rules.cfa {
            CfaRule::RegisterAndOffset { register, offset } => {
                at.get(register.0).map(|r| r.wrapping_add_signed(offset))
            }
            CfaRule::Expression(e) => self.evaluate(&rules, e, at, None),
        };
        let cfa = cfa.ok_or_else(not_known)?;
        let returns = match rules.of(rules.returns) {
            Some(RegisterRule::Undefined) => {
                frame.end = if cfa > frame.sp { cfa } else { 0 };
                return Ok(None);
            }
            Some(rule) => {
                if let RegisterRule::Offset(offset) = rule {
                    frame.returns_at = cfa.wrapping_add_signed(*offset);
                }
                self.value(&rules, rule, at, rules.returns, cfa)
            }
            // Still in its register, where the machine has one for it.
            None if rules.returns != native::DWARF_INSTRUCTION_POINTER => at.get(rules.returns),
            None => None,
        };
        let Some(returns) = returns else {
            return Err(match frame.returns_at {
                0 => not_known(),
                at => self.why_not_read(at),
            });
        };
        let general = std::array::from_fn(|n| match (n as u16, rules.of(n as u16)) {
            // The call that the caller was in left its own return address
            // there.
            (n, _) if n == rules.returns && !rules.signal => None,
            (n, Some(rule)) => self.value(&rules, rule, at, n, cfa),
            (native::DWARF_STACK_POINTER, None) => Some(cfa),
            (n, None) => at.get(n).filter(|_| native::DWARF_CALLEE_SAVED.contains(&n)),
        });
        let caller = Registers { ip: returns & !self.core.signature, general };
        if rules.signal {
            frame.kind = FrameKind::Signal;
            frame.returns_at = 0;
            frame.end = self.signal_frame_end(frame.sp, &caller);
            return Ok(Some((caller, FrameKind::Stopped)));
        }
        let sp = caller.sp().ok_or_else(not_known)?;
        // A function that calls nothing can do without a frame: its return
        // address is in a register then.
        if sp < frame.sp || sp == frame.sp && frame.returns_at != 0 {
            return Err("the stack is damaged: the next frame would not be above this one".into());
        }
        frame.end = sp;
        match caller.ip {
            0 => Err("the return address is 0, so this is the first function, or the stack is damaged".into()),
            // Go starts its threads without a return address: what lies there
            // comes from before.
            ip if !self.can_be_code(ip - 1) => Err(format!(
                "the return address, {ip:#x}, is not in code, so this is the first function, or the stack is damaged"
            )),
            _ => Ok(Some((caller, FrameKind::Called))),
        }
    }

    /// What `rule` says register `n` was in the caller of the function with
    /// registers `at`.
    fn value(&self, rules: &Rules, rule: &RegisterRule<usize>, at: &Registers, n: u16, cfa: u64) -> Option<u64> {
        match rule {
            RegisterRule::SameValue => at.get(n),
            RegisterRule::Offset(offset) => self.pages.word(cfa.wrapping_add_signed(*offset)),
            RegisterRule::ValOffset(offset) => Some(cfa.wrapping_add_signed(*offset)),
            RegisterRule::Register(other) => at.get(other.0),
            RegisterRule::Expression(e) => self.pages.word(self.evaluate(rules, *e, at, Some(cfa))?),
            RegisterRule::ValExpression(e) => self.evaluate(rules, *e, at, Some(cfa)),
            RegisterRule::Constant(value) => Some(*value),
            _ => None,
        }
    }

    /// The value of expression `e` in the function with registers `at`, which
    /// starts from `cfa` if that is known yet.
    fn evaluate(&self, rules: &Rules, e: UnwindExpression<usize>, at: &Registers, cfa: Option<u64>) -> Option<u64> {
        let expression = match &rules.module.entries {
            Entries::Loaded(start, end) => e.get(&Entries::loaded(&self.pages, *start, *end)),
            Entries::InFile(contents) => e.get(&Entries::in_file(contents)),
        };
        let mut evaluation = expression.ok()?.evaluation(rules.encoding);
        evaluation.set_max_iterations(MAX_OPERATIONS);
        if let Some(cfa) = cfa {
            evaluation.set_initial_value(cfa);
        }
        let mut needs = evaluation.evaluate().ok()?;
        loop {
            needs = match needs {
                EvaluationResult::Complete => return evaluation.value_result()?.to_u64(u64::MAX).ok(),
                EvaluationResult::RequiresRegister { register, .. } => {
                    evaluation.resume_with_register(Value::Generic(at.get(register.0)?)).ok()?
                }
                EvaluationResult::RequiresMemory { address, size, .. } => {
                    let mut b = [0; 8];
                    if !self.pages.read(address, b.get_mut(..usize::from(size))?) {
                        return None;
                    }
                    evaluation.resume_with_memory(Value::Generic(u64::from_le_bytes(b))).ok()?
                }
                EvaluationResult::RequiresCallFrameCfa => evaluation.resume_with_call_frame_cfa(cfa?).ok()?,
                _ => return None,
            };
        }
    }

    /// The registers of the code that called an address where no code is, which
    /// the thread with registers `at` was at: the call left its return address
    /// as any call does. It must follow a call, so that what a return to a bad
    /// address left there is not taken for one.
    fn before_a_bad_jump(&self, at: &Registers, frame: &mut CoreFrame) -> Result<(Registers, FrameKind), String> {
        let mut caller = at.clone();
        #[cfg(target_arch = "x86_64")]
        let returns = {
            let returns = self.pages.word(frame.sp).ok_or_else(|| self.why_not_read(frame.sp))?;
            frame.returns_at = frame.sp;
            caller.set(native::DWARF_STACK_POINTER, frame.sp.checked_add(8));
            returns
        };
        #[cfg(target_arch = "aarch64")]
        let returns = {
            let link = at.get(native::DWARF_RETURN_ADDRESS).unwrap_or(0);
            caller.set(native::DWARF_RETURN_ADDRESS, None);
            link & !self.core.signature
        };
        // A return to a bad address leaves that address in the register it came
        // from.
        if returns == at.ip || !self.follows_a_call(returns) {
            frame.returns_at = 0;
            return Err(format!("there is no code at {:#x}, and nothing shows how the program got there", at.ip));
        }
        frame.end = caller.sp().unwrap_or(0);
        caller.ip = returns;
        Ok((caller, FrameKind::Called))
    }

    /// Whether the instruction before `addr` is a call.
    #[cfg(target_arch = "x86_64")]
    fn follows_a_call(&self, addr: u64) -> bool {
        let Some(before) = addr.checked_sub(7).filter(|&a| self.can_be_code(a)) else { return false };
        let Some(b) = self.pages.bytes::<7>(before) else { return false };
        // To a distance, or through a register or memory: as long as the bytes
        // that say which make it.
        let indirect = |len: usize| {
            let (opcode, how) = (b[7 - len], b[8 - len]);
            let (mode, through, base) = (how >> 6, how >> 3 & 7, how & 7);
            let index = usize::from(mode != 3 && base == 4);
            let distance = match mode {
                0 if base == 5 => 4,
                0 if index == 1 && b[(9 - len).min(6)] & 7 == 5 => 4,
                1 => 1,
                2 => 4,
                _ => 0,
            };
            opcode == 0xff && through == 2 && len == 2 + index + distance
        };
        b[2] == 0xe8 || (2..=7).any(indirect)
    }

    /// Whether the instruction before `addr` is a call.
    #[cfg(target_arch = "aarch64")]
    fn follows_a_call(&self, addr: u64) -> bool {
        let Some(before) = addr.checked_sub(4).filter(|&a| a % 4 == 0 && self.can_be_code(a)) else { return false };
        // To a distance (bl), or through a register (blr, and its forms that
        // check the address).
        let call = |i: u32| i >> 26 == 0b100101 || i & 0xfeff_f000 == 0xd63f_0000;
        self.pages.bytes(before).map(u32::from_le_bytes).is_some_and(call)
    }

    /// The registers that a signal interrupted, for a thread whose registers
    /// `at` are those of the code its handler returns to, told by its
    /// instructions: they ask the kernel for `rt_sigreturn`.
    #[cfg(target_arch = "x86_64")]
    fn interrupted(&self, at: &Registers) -> Option<Registers> {
        // mov $15, %rax; syscall
        if self.pages.bytes::<9>(at.ip)? != [0x48, 0xc7, 0xc0, 15, 0, 0, 0, 0x0f, 0x05] {
            return None;
        }
        /// The registers in the kernel's `struct sigcontext`, by their numbers
        /// in the call frame information; the instruction pointer follows.
        const ORDER: [u16; 16] = [8, 9, 10, 11, 12, 13, 14, 15, 5, 4, 6, 3, 1, 0, 2, 7];
        let saved = |i: usize| self.pages.word(context(at.sp()?)?.checked_add(40 + 8 * i as u64)?);
        let mut general = [None; native::REGISTER_NAMES.len()];
        for (i, &n) in ORDER.iter().enumerate() {
            general[usize::from(n)] = saved(i);
        }
        Some(Registers { ip: saved(ORDER.len())?, general })
    }

    /// The registers that a signal interrupted, for a thread whose registers
    /// `at` are those of the code its handler returns to, told by its
    /// instructions: they ask the kernel for `rt_sigreturn`.
    #[cfg(target_arch = "aarch64")]
    fn interrupted(&self, at: &Registers) -> Option<Registers> {
        // mov x8, #139; svc #0
        if self.pages.bytes::<8>(at.ip)? != [0x68, 0x11, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4] {
            return None;
        }
        // x0 to x30, the stack pointer and the instruction pointer, after the
        // address of a fault.
        let saved = |i: usize| self.pages.word(context(at.sp()?)?.checked_add(184 + 8 * i as u64)?);
        Some(Registers { ip: saved(native::REGISTER_NAMES.len())?, general: std::array::from_fn(saved) })
    }

    /// Where the kernel's frame for a signal ends that begins at `sp`, with the
    /// registers it interrupted: at the top of the stack the handler had to
    /// itself, or at the stack pointer of what it interrupted.
    fn signal_frame_end(&self, sp: u64, interrupted: &Registers) -> u64 {
        // `uc_stack`: where that stack is, its flags and its size.
        let own = || {
            let [start, _, size] = [16, 24, 32].map(|at| self.pages.word(context(sp)?.checked_add(at)?));
            let (start, size) = (start?, size?);
            start.checked_add(size).filter(|&end| start <= sp && sp < end)
        };
        own().or(interrupted.sp()).filter(|&end| end > sp).unwrap_or(0)
    }

    /// Whether code can be at `addr`: in memory that can run, or of which the
    /// core file does not tell whether it can.
    fn can_be_code(&self, addr: u64) -> bool {
        self.core.mapping(addr).is_some_and(|m| m.access.exec != Some(false))
    }

    /// The name of what is mapped at `addr`.
    fn name(&self, addr: u64) -> &str {
        self.core.mapping(addr).map_or("the code there", CoreMapping::file_name)
    }

    /// Why the stack at `addr` cannot be read.
    fn why_not_read(&self, addr: u64) -> String {
        let why = match self.core.mapping(addr).map(|m| m.missing) {
            None => return format!("the stack pointer points to {addr:#x}, where nothing is mapped"),
            Some(Some(Missing::Lost)) => "gdb could not read it and wrote zeros",
            Some(Some(Missing::CutOff)) => "the file is cut short",
            Some(_) => "the file does not have it",
        };
        format!("the stack at {addr:#x} is not in the core file: {why}")
    }

    /// How the code at `addr` keeps its frame, or why that is not known.
    fn rules(&mut self, addr: u64) -> Result<Rc<Rules>, Rc<str>> {
        if let Some(known) = self.rules.get(&addr) {
            return known.clone();
        }
        let rules = self.read_rules(addr).map(Rc::new);
        if self.rules.len() >= MAX_RULES_KEPT {
            self.rules.clear();
        }
        self.rules.insert(addr, rules.clone());
        rules
    }

    fn read_rules(&mut self, addr: u64) -> Result<Rules, Rc<str>> {
        let core = self.core;
        let none = |this: &Self| Rc::from(format!("{} has no unwind information for this code", this.name(addr)));
        let mapping = core.mapping(addr).ok_or_else(|| none(self))?;
        let module = self.module(mapping);
        let rules = module.as_ref().ok().and_then(|module| self.rules_by(module, addr));
        let rules = rules.or_else(|| self.for_debuggers(mapping).and_then(|module| self.rules_by(&module, addr)));
        rules.ok_or_else(|| module.err().unwrap_or_else(|| none(self)))
    }

    /// What `module` says of the instruction at `addr`.
    fn rules_by(&mut self, module: &Rc<Module>, addr: u64) -> Option<Rules> {
        let offset = module.entry(&self.pages, addr)?;
        let bases = BaseAddresses::default();
        match &module.entries {
            &Entries::Loaded(start, end) => {
                let bases = bases.set_eh_frame(start);
                let section = Entries::loaded(&self.pages, start, end);
                Rules::read(&section, &bases, module, offset, addr, &mut self.context)
            }
            Entries::InFile(contents) => {
                Rules::read(&Entries::in_file(contents), &bases, module, offset, addr, &mut self.context)
            }
        }
    }

    /// The call frame information of what is mapped at `mapping`, or why there
    /// is none.
    fn module(&mut self, mapping: &CoreMapping) -> Result<Rc<Module>, Rc<str>> {
        let base = first_byte(mapping);
        if let Some(known) = self.modules.get(&base) {
            return known.clone();
        }
        let module = self.read_module(mapping, base).map(Rc::new).map_err(Rc::from);
        self.modules.insert(base, module.clone());
        module
    }

    /// The call frame information that is in the file alone, or in its debug
    /// file.
    fn for_debuggers(&mut self, mapping: &CoreMapping) -> Option<Rc<Module>> {
        let base = first_byte(mapping);
        if let Some(known) = self.for_debuggers.get(&base) {
            return known.clone();
        }
        let module = debug_frame(self.core, mapping).map(|contents| {
            let functions = list(&Entries::in_file(&contents), &BaseAddresses::default(), self.until);
            Rc::new(Module { entries: Entries::InFile(contents), bias: mapping.bias, functions })
        });
        self.for_debuggers.insert(base, module.clone());
        module
    }

    fn read_module(&self, mapping: &CoreMapping, base: u64) -> Result<Module, String> {
        let name = mapping.file_name();
        if mapping.vma.inode == 0 && mapping.vma.name.as_deref() != Some("[vdso]") {
            let start = mapping.vma.start;
            return Err(format!(
                "the code at {start:#x} was made while the program ran, and has no unwind information"
            ));
        }
        // The file's own reason, if it is not the very one, is why its parts
        // cannot be read.
        let why_not = self.core.file_info(mapping.vma.inode).and_then(|f| f.why_not());
        let why_not =
            why_not.map_or_else(|| format!("{name} has no unwind information"), |why| format!("{name}: {why}"));
        let module = Module::with_table(&self.pages, base, mapping.bias);
        module.or_else(|| self.list_functions(mapping)).ok_or(why_not)
    }

    /// The call frame information of a file without a table of its functions,
    /// as programs linked statically have none: from the section that its own
    /// section headers name.
    fn list_functions(&self, mapping: &CoreMapping) -> Option<Module> {
        let file = self.core.file(mapping.vma.inode).ok()?;
        let (address, size) = section_of_entries(&file)?;
        let start = mapping.bias.wrapping_add(address);
        let end = start.checked_add(size)?;
        let bases = BaseAddresses::default().set_eh_frame(start);
        let functions = list(&Entries::loaded(&self.pages, start, end), &bases, self.until);
        Some(Module { entries: Entries::Loaded(start, end), bias: 0, functions })
    }
}

/// Where the first byte of what is mapped at `mapping` is. The vdso is one
/// mapping, its headers at its start.
fn first_byte(mapping: &CoreMapping) -> u64 {
    mapping.loaded.unwrap_or(mapping.vma.start)
}

/// The functions that the entries of `section` are of, as many as are listed by
/// `until`.
fn list<'a, S: UnwindSection<Stretch<'a>>>(section: &S, bases: &BaseAddresses, until: Instant) -> Functions {
    let mut functions = Vec::new();
    let mut iter = section.entries(bases);
    while let Ok(Some(entry)) = iter.next() {
        let CieOrFde::Fde(entry) = entry else { continue };
        let Ok(entry) = entry.parse(S::cie_from_offset) else { continue };
        // Of a function that the linker left out, the entry stays in
        // `.debug_frame`, with 0 for its address.
        if entry.initial_address() != 0 {
            functions.push((entry.initial_address(), entry.end_address(), entry.offset()));
        }
        if functions.len() == MAX_LISTED || Instant::now() >= until {
            break;
        }
    }
    functions.sort_unstable();
    Functions::Listed(functions)
}

/// The section `.debug_frame` of the file mapped at `mapping`: its own, or that
/// of its debug file.
fn debug_frame(core: &CoreFile, mapping: &CoreMapping) -> Option<Contents> {
    let inode = mapping.vma.inode;
    let file = core.file(inode).ok()?;
    let headers = ElfHeaders::read(&file)?;
    let of = |file: &MappedFile, headers: &ElfHeaders| {
        readable::contents(file, headers, ".debug_frame", MAX_DEBUG_FRAME).map(Contents)
    };
    of(&file, &headers).or_else(|| {
        let found = places_of_core(core).debug_file(&file, &headers, &core.file_info(inode)?.path()).found?;
        of(&found.file, &found.headers)
    })
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::path::Path;
    use std::time::Instant;

    use mlv_testkit::corefile::*;
    use mlv_testkit::elf::{COMPRESSED, compressed, with_sections};
    use proptest::prelude::*;

    use super::{CoreFile, CoreFrame, CoreStack, CoreUnwinder, FrameKind, MAX_FRAMES};

    const CODE: u64 = PROGRAM + PAGE;
    /// Where the stack of the test's thread begins.
    const TOP: u64 = STACK + 0x1000;
    /// The thread's number, which is also the kernel's number of the registers
    /// below in its `struct user_regs_struct`.
    const THREAD: u32 = 12;
    const FRAME_POINTER: usize = if cfg!(target_arch = "aarch64") { 29 } else { 4 };

    /// Function `n` of the test's program: 256 bytes of code each.
    fn function(n: u64) -> u64 {
        CODE + 0x100 * n
    }

    /// An instruction in function `n` that a call there would return to.
    fn inside(n: u64) -> u64 {
        function(n) + 0x20
    }

    /// The core file of a program whose functions keep their frames as `keeps`
    /// says, its first thread at `ip` with its stack pointer at [`TOP`].
    fn program_of(keeps: &[Vec<u8>], ip: u64) -> Image {
        let functions = keeps.iter().enumerate().map(|(i, keeps)| Function {
            start: 0x1000 + 0x100 * i as u32,
            len: 0x100,
            keeps: keeps.clone(),
            signal: false,
        });
        with_program(&functions.collect::<Vec<_>>(), ip)
    }

    fn with_program(functions: &[Function], ip: u64) -> Image {
        let mut file = program(1, 0xc3);
        add_functions(&mut file, functions, true);
        let mut image = kernel(b"/no/such/prog");
        image.loads[0].bytes = file[..PAGE as usize].to_vec();
        image.loads[1].bytes = file[PAGE as usize..2 * PAGE as usize].to_vec();
        image.notes.retain(|n| ![1, 0x401].contains(&n.1));
        thread(&mut image, THREAD, 11, ip, TOP, HEAP);
        image
    }

    fn put_word(image: &mut Image, at: u64, word: u64) {
        put(image.at(at), 0, &word.to_le_bytes());
    }

    fn walk(image: &Image) -> CoreStack {
        let core = with_file(&image.bytes(), |path| CoreFile::open(path).unwrap());
        CoreUnwinder::new(&core).walk(&core.threads[0])
    }

    fn places(stack: &CoreStack) -> Vec<(u64, u64, u64)> {
        stack.frames.iter().map(|f| (f.ip, f.sp, f.end)).collect()
    }

    /// Functions with and without a frame pointer, whatever is on the stack
    /// between their return addresses, up to the one that says it has none.
    #[test]
    fn a_stack_is_followed_to_its_first_function() {
        let mut image = program_of(&[frame(24), frame_by_pointer(), frame(64), first_frame()], function(0) + 4);
        image.set_register(THREAD, FRAME_POINTER, TOP + 56);
        for (at, word) in [(16, inside(1)), (56, 0xbeef), (64, inside(2)), (128, inside(3))] {
            put_word(&mut image, TOP + at, word);
        }
        let stack = walk(&image);
        let frame = |kind, ip, start: u64, end: u64, returns: u64| CoreFrame {
            kind,
            ip,
            sp: TOP + start,
            end: TOP + end,
            returns_at: if returns == 0 { 0 } else { TOP + returns },
        };
        let expected = vec![
            frame(FrameKind::Stopped, function(0) + 4, 0, 24, 16),
            frame(FrameKind::Called, inside(1), 24, 72, 64),
            frame(FrameKind::Called, inside(2), 72, 136, 128),
            frame(FrameKind::Called, inside(3), 136, 144, 0),
        ];
        assert_eq!(stack, CoreStack { frames: expected, cut: None });
        assert_eq!((stack.frames[0].code(), stack.frames[1].code()), (function(0) + 4, inside(1) - 1));
    }

    /// The code after a call that never returns belongs to the next function,
    /// which keeps its frame otherwise: the call itself is what counts.
    #[test]
    fn a_call_at_the_end_of_a_function_is_that_functions() {
        let mut image = program_of(&[frame(16), frame(32), first_frame()], function(0));
        put_word(&mut image, TOP + 8, function(2));
        put_word(&mut image, TOP + 40, inside(2));
        let stack = walk(&image);
        assert_eq!(stack.cut, None);
        let expected =
            [(function(0), TOP, TOP + 16), (function(2), TOP + 16, TOP + 48), (inside(2), TOP + 48, TOP + 56)];
        assert_eq!(places(&stack), expected);
    }

    /// Where a stack cannot be followed, it ends with the reason, and nothing
    /// is made up.
    #[test]
    fn a_stack_that_cannot_be_followed_says_why() {
        // By the machine's first register, and up to 4 KiB on, past its end.
        let by_first_register = vec![0x0c, 0, 16, 0x80 | RETURNS, 1, 0x04, 0, 0x10, 0, 0];
        let keeps = [frame(24), frame_by_pointer(), vec![0x0f, 3, 0x2f, 0xfd, 0xff], by_first_register];
        type Change = fn(&mut Image);
        let cases: [(Change, usize, &str); 10] = [
            (
                |i| put_word(i, TOP + 16, 0x4141_4141_4141_4141),
                1,
                "the return address, 0x4141414141414141, is not in code",
            ),
            (|i| put_word(i, TOP + 16, HEAP + 8), 1, "0x555510000008, is not in code"),
            (|i| put_word(i, TOP + 16, 0), 1, "the return address is 0"),
            (|i| put_word(i, TOP + 16, inside(7)), 2, "prog has no unwind information for this code"),
            // The frame pointer saved points below the frame.
            (|i| put_word(i, TOP + 16, inside(1)), 2, "would not be above this one"),
            // An expression that goes round for ever.
            (|i| put_word(i, TOP + 16, inside(2)), 2, "the unwind information of prog needs a value"),
            // A register that the function called may have changed since.
            (|i| put_word(i, TOP + 16, inside(3)), 2, "the unwind information of prog needs a value"),
            // The vdso of this file is no program.
            (|i| put_word(i, TOP + 16, VDSO + 8), 2, "[vdso] has no unwind information"),
            (|i| i.loads.last_mut().unwrap().bytes.truncate(PAGE as usize), 1, "the file does not have it"),
            (|i| i.loads[0].bytes.clear(), 1, "prog: the core file has no build ID to recognize the file"),
        ];
        for (change, frames, why) in cases {
            let mut image = program_of(&keeps, function(0));
            image.set_register(THREAD, FRAME_POINTER, TOP - 0x100);
            change(&mut image);
            let stack = walk(&image);
            let cut = stack.cut.as_deref().unwrap_or("it was not cut");
            assert!(cut.contains(why), "{cut:?}, not {why:?}");
            assert_eq!(stack.frames.len(), frames, "{why}");
            assert_eq!(stack.frames[0].ip, function(0));
        }
    }

    /// A thread at an address without code came there by a call, whose return
    /// address is where any call leaves it: the stack goes on there. What is
    /// there after a return to a bad address follows no call.
    #[test]
    fn a_call_of_an_address_without_code_goes_on_from_its_caller() {
        // call *%rax; call *8(%rax); call *(%rip); call *(%rsp,%rax,8);
        // call somewhere, and blr x8; bl somewhere.
        let calls: &[&[u8]] = match cfg!(target_arch = "aarch64") {
            true => &[&[0x00, 0x01, 0x3f, 0xd6], &[4, 0, 0, 0x94]],
            false => &[
                &[0xff, 0xd0],
                &[0x41, 0xff, 0xd3],
                &[0xff, 0x50, 8],
                &[0xff, 0x15, 1, 2, 3, 4],
                &[0xff, 0x14, 0xc4],
                &[0xe8, 1, 2, 3, 4],
            ],
        };
        let bad_jump = |before: &[u8], ip: u64| {
            let mut image = program_of(&[frame(24), first_frame()], ip);
            put(image.at(inside(0) - before.len() as u64), 0, before);
            #[cfg(target_arch = "x86_64")]
            put_word(&mut image, TOP, inside(0));
            #[cfg(target_arch = "aarch64")]
            image.set_register(THREAD, 30, inside(0));
            let caller = if cfg!(target_arch = "aarch64") { TOP } else { TOP + 8 };
            put_word(&mut image, caller + 16, inside(1));
            (walk(&image), caller)
        };
        for (before, ip) in calls.iter().zip([0, 0x1234, HEAP + 8].into_iter().cycle()) {
            let (stack, caller) = bad_jump(before, ip);
            assert_eq!(stack.cut, None, "{before:x?}");
            let expected = [(ip, TOP, caller), (inside(0), caller, caller + 24), (inside(1), caller + 24, caller + 32)];
            assert_eq!(places(&stack), expected, "{before:x?}");
        }
        for before in [&[0xc3; 4][..], &[0x90, 0xff, 0xe0, 0x90], &[0x55, 0x48, 0x89, 0xe5]] {
            let (stack, _) = bad_jump(before, 0x1234);
            assert_eq!(stack.frames.len(), 1);
            assert_eq!(
                stack.cut.as_deref(),
                Some("there is no code at 0x1234, and nothing shows how the program got there")
            );
        }
    }

    /// Signed and unsigned numbers of any length, as expressions have them.
    fn leb128(mut value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            // One more byte where this one's top bit would say the number is
            // negative.
            if value == 0 && byte & 0x40 == 0 {
                out.push(byte);
                return out;
            }
            out.push(byte | 0x80);
        }
    }

    /// Where the kernel's frame for a signal holds a register, by its number in
    /// the call frame information, from the stack pointer on; and where the
    /// handler's own stack.
    fn saved(register: u8) -> u64 {
        match (cfg!(target_arch = "aarch64"), register) {
            (true, RETURNS) => 568,
            (true, n) => 312 + 8 * u64::from(n),
            (false, SP) => 160,
            (false, FP) => 120,
            (false, _) => 168,
        }
    }

    const OWN_STACK: u64 = if cfg!(target_arch = "aarch64") { 144 } else { 16 };

    /// A signal came in function 2, and its handler, function 0, calls function
    /// 1: the stack goes on at the very instruction the signal interrupted,
    /// with the registers it had, whether the code the handler returns to has
    /// call frame information or is known by its instructions, and also where
    /// the handler has a stack of its own.
    #[test]
    fn a_signals_frame_leads_to_what_it_interrupted() {
        let from_sp = |offset: u64| [vec![0x70 + SP], leb128(offset)].concat();
        let in_expression = |e: Vec<u8>| [vec![e.len() as u8], e].concat();
        let mut by_expressions = [vec![0x0f], in_expression([from_sp(saved(SP)), vec![0x06]].concat())].concat();
        for register in [SP, FP, RETURNS] {
            by_expressions.extend([vec![0x10, register], in_expression(from_sp(saved(register)))].concat());
        }
        let instructions: &[u8] = match cfg!(target_arch = "aarch64") {
            true => &[0x68, 0x11, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4],
            false => &[0x48, 0xc7, 0xc0, 15, 0, 0, 0, 0x0f, 0x05],
        };
        let keeps = |keeps: &[Vec<u8>]| -> Vec<Function> {
            let function = |(i, k): (usize, &Vec<u8>)| Function {
                start: 0x1000 + 0x100 * i as u32,
                len: 0x100,
                keeps: k.clone(),
                signal: i == 4,
            };
            keeps.iter().enumerate().map(function).collect()
        };
        let known = [frame(16), frame(32), frame_by_pointer(), first_frame()];
        let told = keeps(&[&known[..], &[by_expressions]].concat());
        for (functions, own_stack) in [(&told, false), (&told, true), (&keeps(&known), false), (&keeps(&known), true)] {
            let mut image = with_program(functions, inside(1));
            put(image.at(inside(4)), 0, instructions);
            // On its own stack, the handler's frames lie in the heap.
            let at = if own_stack { HEAP + 0x100 } else { TOP };
            let interrupted = TOP + 0xa00;
            image.set_register(THREAD, if cfg!(target_arch = "aarch64") { 31 } else { 19 }, at);
            put_word(&mut image, at + 24, inside(0));
            put_word(&mut image, at + 40, inside(4));
            let signal = at + 48;
            if own_stack {
                put_word(&mut image, signal + OWN_STACK, HEAP);
                put_word(&mut image, signal + OWN_STACK + 16, 0x1800);
            }
            // At the first instruction of a function, where the one before it
            // is another's.
            for (register, value) in [(SP, interrupted), (FP, interrupted + 0x10), (RETURNS, function(2))] {
                put_word(&mut image, signal + saved(register), value);
            }
            put_word(&mut image, interrupted + 0x18, inside(3));
            let stack = walk(&image);
            assert_eq!(stack.cut, None);
            let kinds: Vec<FrameKind> = stack.frames.iter().map(|f| f.kind).collect();
            use FrameKind::*;
            assert_eq!(kinds, [Stopped, Called, Signal, Stopped, Called]);
            let expected = [
                (inside(1), at, at + 32),
                (inside(0), at + 32, signal),
                (inside(4), signal, if own_stack { HEAP + 0x1800 } else { interrupted }),
                (function(2), interrupted, interrupted + 0x20),
                (inside(3), interrupted + 0x20, interrupted + 0x28),
            ];
            assert_eq!(places(&stack), expected, "told: {}, its own stack: {own_stack}", functions.len() == 5);
            // A frame of a signal's that says it interrupted the handler itself.
            put_word(&mut image, signal + saved(SP), at);
            put_word(&mut image, signal + saved(RETURNS), inside(1));
            let stack = walk(&image);
            assert!(stack.cut.unwrap().contains("point back to each other"));
            assert_eq!(stack.frames.len(), 6);
        }
    }

    /// A program without a table of its functions, as one linked statically:
    /// they are listed from its file, if that is the very one.
    #[test]
    fn functions_without_a_table_are_listed_from_the_file() {
        let function = |i: u32, keeps| Function { start: 0x1000 + 0x100 * i, len: 0x100, keeps, signal: false };
        let mut file = program(1, 0xc3);
        // Not in the order of their addresses.
        add_functions(&mut file, &[function(2, first_frame()), function(0, frame(24))], false);
        let image = |path: &Path| {
            let mut image = kernel(path.to_str().unwrap().as_bytes());
            image.loads[0].bytes = file[..PAGE as usize].to_vec();
            image.notes.retain(|n| ![1, 0x401].contains(&n.1));
            thread(&mut image, THREAD, 11, CODE, TOP, HEAP);
            put_word(&mut image, TOP + 16, inside(2));
            image
        };
        let stack = with_file(&file, |path| walk(&image(path)));
        assert_eq!(stack.cut, None);
        assert_eq!(places(&stack), [(CODE, TOP, TOP + 24), (inside(2), TOP + 24, TOP + 32)]);
        let stack = walk(&image(Path::new("/no/such/prog")));
        assert!(stack.cut.unwrap().starts_with("prog: there is no file at its path"));
        assert_eq!(stack.frames.len(), 1);
    }

    /// A function without an entry in what is loaded can have one for debuggers,
    /// in the file or in its debug file, compressed or not; those of a program
    /// that Go's compiler made are all there. The entry of a function that the
    /// linker left out is for no code, whatever its length.
    #[test]
    fn information_for_debuggers_is_read_from_the_file() {
        let function = |i: u32, keeps| Function { start: 0x1000 + 0x100 * i, len: 0x100, keeps, signal: false };
        let left_out = Function { start: 0, len: 0x4000, keeps: frame(40), signal: false };
        let two = debug_frame(&[left_out.clone(), function(1, frame(32)), function(0, frame(24))]);
        let all = debug_frame(&[function(0, frame(24)), function(1, frame(32)), function(2, first_frame())]);
        let mut zlib = Vec::new();
        flate2::read::ZlibEncoder::new(&two[..], flate2::Compression::default()).read_to_end(&mut zlib).unwrap();
        let mut stripped = program(1, 0xc3);
        add_functions(&mut stripped, &[function(2, first_frame())], false);
        let with = |name: &str, flags: u64, contents: &[u8]| {
            with_sections(&stripped, &[(name, Some((flags, contents))), (".debug_info", Some((0, &[0; 4])))])
        };
        let gos = with_sections(&with(".debug_frame", 0, &all), &[(".eh_frame", None)]);
        let whole = with(".debug_frame", 0, &two);
        let packed = with(".debug_frame", COMPRESSED, &compressed(1, &two, &zlib));
        let nothing = with(".debug_line", 0, &[0; 4]);
        let no_function = with(".debug_frame", 0, &debug_frame(&[left_out, function(1, frame(32))]));
        let dir = std::env::temp_dir().join(format!("mlv-corestack-debug-frame-{}", std::process::id()));
        let walk = |file: &[u8], debug_file: Option<&[u8]>| {
            let path = dir.join("prog");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(&path, file).unwrap();
            if let Some(debug_file) = debug_file {
                std::fs::write(dir.join("prog.debug"), debug_file).unwrap();
            }
            let mut image = kernel(path.to_str().unwrap().as_bytes());
            image.loads[0].bytes = file[..PAGE as usize].to_vec();
            image.notes.retain(|n| ![1, 0x401].contains(&n.1));
            thread(&mut image, THREAD, 11, CODE, TOP, HEAP);
            put_word(&mut image, TOP + 16, inside(1));
            put_word(&mut image, TOP + 48, inside(2));
            let named = [dir.clone()];
            let core = with_file(&image.bytes(), |path| CoreFile::open_with(path, &named).unwrap());
            let stack = CoreUnwinder::new(&core).walk(&core.threads[0]);
            std::fs::remove_dir_all(&dir).unwrap();
            (places(&stack), stack.cut)
        };
        let expected = vec![(CODE, TOP, TOP + 24), (inside(1), TOP + 24, TOP + 56), (inside(2), TOP + 56, TOP + 64)];
        let cases = [
            ("in the file", &whole, None),
            ("compressed", &packed, None),
            ("in the debug file", &stripped, Some(&whole[..])),
            ("a program of Go", &gos, None),
        ];
        for (case, file, debug_file) in cases {
            assert_eq!(walk(file, debug_file), (expected.clone(), None), "{case}");
        }
        for file in [&stripped, &nothing, &no_function] {
            let (frames, cut) = walk(file, None);
            assert_eq!(frames, [(CODE, TOP, 0)]);
            assert_eq!(cut.as_deref(), Some("prog has no unwind information for this code"));
        }
    }

    /// A thread out of stack has as many frames as fit in it; a crafted file
    /// can claim more, of which the first are kept.
    #[test]
    fn a_deep_stack_is_followed_as_far_as_memlive_keeps_it() {
        let mut image = program_of(&[frame(16), first_frame()], function(0));
        let frames = MAX_FRAMES + 10;
        let stack = words(&[0, inside(0)]).repeat(frames);
        let start = 0x7e00_0000_0000;
        image.load(start, (stack.len() as u64).div_ceil(PAGE), R | W, stack);
        image.set_register(THREAD, if cfg!(target_arch = "aarch64") { 31 } else { 19 }, start);
        let mut whole = image.clone();
        put_word(&mut whole, start + 16 * 100_000 + 8, inside(1));
        let stack = walk(&whole);
        assert_eq!((stack.frames.len(), stack.cut), (100_002, None));
        // Of a third such stack there is no more than where its thread was.
        let core = with_file(&image.bytes(), |path| CoreFile::open(path).unwrap());
        let mut unwinder = CoreUnwinder::new(&core);
        for frames in [MAX_FRAMES, MAX_FRAMES, 1] {
            let stack = unwinder.walk(&core.threads[0]);
            assert_eq!(stack.frames.len(), frames);
            assert_eq!((stack.frames[0].ip, stack.frames[0].sp), (function(0), start));
            assert!(stack.cut.unwrap().contains("frames per stack"));
        }
        // Nor is there once the time is up.
        let mut late = CoreUnwinder { until: Instant::now(), ..CoreUnwinder::new(&core) };
        let stack = late.walk(&core.threads[0]);
        assert!(stack.frames.len() == 1 && stack.cut.unwrap().contains("20 seconds"));
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2000))]

        /// Whatever is damaged of the program's headers, its call frame
        /// information, its registers and its stack: the walk ends, and what it
        /// gives holds together.
        #[test]
        fn damaged_files_give_no_more_than_they_hold(
            header in prop::collection::vec((0usize..0x900, any::<u8>()), 0..6),
            stack in prop::collection::vec((0u64..0x100, 0usize..9), 0..6),
            sp in 0u64..0x40,
        ) {
            let keeps = [frame(24), frame_by_pointer(), frame(64), first_frame(), vec![0x0f, 2, 0x70 + SP, 8]];
            let mut image = program_of(&keeps, function(0) + 4);
            image.set_register(THREAD, FRAME_POINTER, TOP + 56);
            for (at, word) in [(16, inside(1)), (56, TOP + 120), (64, inside(2)), (128, inside(3))] {
                put_word(&mut image, TOP + at, word);
            }
            for (at, byte) in header {
                image.loads[0].bytes[at] = byte;
            }
            let values = [0, 8, u64::MAX, TOP, TOP + 64, STACK, inside(0), inside(4), PROGRAM + 4 * PAGE];
            for (at, value) in stack {
                put_word(&mut image, TOP + 8 * at, values[value]);
            }
            image.set_register(THREAD, if cfg!(target_arch = "aarch64") { 31 } else { 19 }, TOP + 8 * sp);
            let stack = walk(&image);
            prop_assert!(!stack.frames.is_empty() && stack.frames.len() < 1000);
            for pair in stack.frames.windows(2) {
                prop_assert!(pair[0].kind == FrameKind::Signal || pair[0].end == pair[1].sp && pair[0].sp < pair[1].sp);
                prop_assert!(pair[1].kind != FrameKind::Called || pair[1].ip != 0);
            }
        }
    }
}
