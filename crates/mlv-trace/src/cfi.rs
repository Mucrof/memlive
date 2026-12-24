//! Call stacks walked after the fact, with the call frame information of the
//! program's files.
//!
//! The kernel walks a stack through frame pointers. A function that keeps none
//! breaks that walk: its caller is left out, and where the program computes with
//! the register, the walk goes on from any number. Release builds of C and Rust
//! programs keep none, nor do the C libraries of many distributions, nor
//! Fedora's libstdc++ (see [`crate::frameless`]). So the kernel side sends a piece
//! of the stack too, from the stack pointer on, with the registers that a walk
//! needs: with each change of the address space (`MapWindowRecord`), and with each
//! allocation where the target has such functions (`AllocWindowRecord`).
//!
//! This module walks that piece with the call frame information (`.eh_frame`) of
//! the files mapped there. It tells for each return address how that very
//! function keeps its frame: where its own return address is, above the stack
//! pointer or the frame pointer, and where it saved its caller's frame pointer.
//! The registers are the machine's: rsp and rbp on x86-64, sp and x29 on
//! aarch64, where a return address is first in the link register.
//!
//! The kernel's walk still serves, where the frame pointer register is known to
//! hold a frame that it went through: above the piece of the stack, and for
//! the return addresses that the kernel replaced (see below).
//!
//! # Where a stack ends
//!
//! At a function that nothing called, which the call frame information marks, or
//! after as many frames as are kept. Where nothing tells the caller, the stack
//! ends too, and is marked as cut. Nothing is guessed: a caller left out is no
//! harm next to a wrong one.
//!
//! # Code without call frame information
//!
//! Go's compiler writes none, and keeps a frame pointer in every function that calls
//! another. Code that a program makes as it runs is in no file, and most compilers
//! of that kind keep one too. Both are followed through the frame pointer, as long
//! as that leads to code: up to a function that no other called, whose frame pointer
//! is 0. Of the other files' functions without such information, as musl's C library
//! has them, nothing is known.
//!
//! # Probed returns
//!
//! For a probe on a function's return (a uretprobe, as on malloc's), the kernel
//! replaces the function's return address with that of a page of its own,
//! `[uprobes]`. The right one comes with the record, which the kernel side finds
//! where the kernel keeps it.

use std::collections::HashMap;
use std::fs::File;
use std::os::unix::fs::FileExt;
use std::sync::Arc;

use gimli::{BaseAddresses, CfaRule, EhFrame, EhFrameHdr, LittleEndian, RegisterRule, UnwindContext, UnwindSection};
use mlv_core::heap::FastMap;
use mlv_ebpf_common::arch::native;
use mlv_ebpf_common::{ALLOC_WALK, Record, kind};
use mlv_proc::clock::monotonic_ns;
use mlv_proc::mapped::{self, MappedFile, Mapping};
use mlv_proc::target::Pin;
use object::{Object, ObjectSection, ObjectSegment};

use crate::cut_short::reading;
use crate::symbols::{Identity, Reading};

/// The stack pointer and the frame pointer in the machine's call frame
/// information.
pub(crate) const STACK_POINTER: gimli::Register = gimli::Register(native::DWARF_STACK_POINTER);
pub(crate) const FRAME_POINTER: gimli::Register = gimli::Register(native::DWARF_FRAME_POINTER);

/// How a function keeps its frame at one of its instructions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    /// No frame pointer: the canonical frame address (the stack pointer
    /// before the call into the function) is the stack pointer plus `cfa`;
    /// the return address is at the canonical frame address plus `ra`
    /// (a negative number: -8 on x86-64, where the call put it), and the
    /// caller's frame pointer, if the function saved it, at the canonical
    /// frame address plus `fp`.
    Frameless { cfa: i64, ra: i64, fp: Option<i64> },
    /// As `Frameless`, but the return address is still in the link register
    /// (aarch64: a function that has not saved it yet, or calls nothing),
    /// so only the first frame of a stack, whose registers are known, can
    /// be unwound past it.
    LinkRegister { cfa: i64, fp: Option<i64> },
    /// It keeps a frame pointer: the canonical frame address is the frame
    /// pointer plus `cfa`. The register points to where the caller's is saved,
    /// and the return address lies above that.
    Framed { cfa: i64 },
    /// It keeps a frame pointer, as code of its kind does, though no call frame
    /// information says so (see the module documentation).
    Chained,
    /// As `Chained`, by Go's compiler. The functions there that make a system call
    /// are written in assembly, and keep no frame.
    Go,
    /// The outermost frame: its call frame information says it has no
    /// return address (`.cfi_undefined`), as a program's start and a
    /// thread's have it.
    Outermost,
    /// Nothing is known of how it keeps its frame.
    Unknown,
    /// No function is there.
    NoCode,
}

/// What the kernel side sent of a thread's stack.
#[derive(Clone, Copy, Debug, Default)]
pub struct Stack<'a> {
    /// The kernel's walk by frame pointers. The first is where the thread was: a
    /// return address, or the instruction after a system call.
    pub frames: &'a [u64],
    /// The stack pointer there, 0 if it is not known.
    pub sp: u64,
    /// The frame pointer register.
    pub fp: u64,
    /// Where the thread made a system call: the return address of that function if it
    /// keeps no frame, 0 if it is not known (see `MapRecord::link`). None where it
    /// called an allocator.
    pub link: Option<u64>,
    /// The stack from the stack pointer on.
    pub words: &'a [u64],
    /// Of functions with a probe on their return, whose return addresses the
    /// kernel replaced: the stack pointer as each was called, and the address.
    pub probed: &'a [[u64; 2]],
}

impl Stack<'_> {
    /// The word of the stack at the address `at`, if it was sent.
    fn word(&self, at: u64) -> Option<u64> {
        let above = at.checked_sub(self.sp).filter(|above| self.sp != 0 && above % 8 == 0)?;
        self.words.get(usize::try_from(above / 8).ok()?).copied()
    }
}

/// The frames of a stack, innermost first, at most [`ALLOC_WALK`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Walked {
    pub frames: Vec<u64>,
    /// Nothing tells who called the last function, or there are more frames than
    /// were walked.
    pub cut: bool,
}

/// Bytes between the stack pointer as a function starts and the canonical frame
/// address: on x86-64, the call pushed the return address.
const AT_ENTRY: u64 = if cfg!(target_arch = "x86_64") { 8 } else { 0 };

/// Walks `stack`, with `rule` telling how the function that a return address
/// leads into keeps its frame at the call.
pub fn walk(stack: Stack<'_>, mut rule: impl FnMut(u64) -> Rule) -> Walked {
    let Some(&first) = stack.frames.first() else { return Walked::default() };
    let mut frames = Vec::with_capacity(ALLOC_WALK);
    frames.push(first);
    // The registers as the function at hand has them, as far as they are known.
    // Offsets come from the program's files: one that overflows makes them
    // unknown.
    let (mut sp, mut fp) = (Some(stack.sp).filter(|&sp| sp != 0), Some(stack.fp));
    // As long as the frame pointer is on the kernel's walk, which return address of
    // that lies in the frame it points to.
    let mut chain = Some(1);
    let mut how = rule(first);
    while frames.len() < ALLOC_WALK {
        let keeps_a_frame = matches!(how, Rule::Framed { .. } | Rule::Chained | Rule::Go);
        // Where the caller's stack pointer was, the return address, and where the
        // caller's frame pointer is saved, if it is.
        let (top, ret, saved) = match how {
            Rule::Frameless { cfa, ra, fp: saved } => {
                let top = sp.and_then(|sp| sp.checked_add_signed(cfa));
                let at = |offset: i64| top.and_then(|top| top.checked_add_signed(offset));
                // aarch64's compilers keep a frame pointer and describe the frame by
                // the stack pointer: the register then points to where the caller's
                // is saved.
                let record = saved.is_some_and(|saved| fp.is_some() && fp == at(saved) && ra == saved + 8);
                let chained = chain.filter(|_| record).and_then(|n: usize| stack.frames.get(n)).copied();
                (top, chained.or_else(|| stack.word(at(ra)?)), saved.map(at))
            }
            Rule::LinkRegister { cfa, fp: saved } if frames.len() == 1 => {
                let top = sp.and_then(|sp| sp.checked_add_signed(cfa));
                let at = |offset: i64| top.and_then(|top| top.checked_add_signed(offset));
                (top, stack.link, saved.map(at))
            }
            Rule::Go if frames.len() == 1 && stack.link.is_some() => {
                (sp.and_then(|sp| sp.checked_add(AT_ENTRY)), stack.link, None)
            }
            // Whether it has a frame at a system call of its own, nothing tells.
            Rule::Chained if frames.len() == 1 && stack.link.is_some() => break,
            Rule::Framed { .. } | Rule::Chained | Rule::Go => {
                let top = match how {
                    Rule::Framed { cfa } => fp.and_then(|fp| fp.checked_add_signed(cfa)),
                    // The frame lies right below the caller's on x86-64, and anywhere
                    // in the function's own on aarch64.
                    _ if cfg!(target_arch = "x86_64") => fp.and_then(|fp| fp.checked_add(16)),
                    _ => None,
                };
                if !matches!(how, Rule::Framed { .. }) && fp == Some(0) {
                    // The outermost frame, as code of this kind marks it.
                    return Walked { frames, cut: false };
                }
                let chained = chain.and_then(|n: usize| stack.frames.get(n)).copied();
                (top, chained.or_else(|| stack.word(fp?.checked_add(8)?)), Some(fp))
            }
            Rule::Outermost => return Walked { frames, cut: false },
            Rule::LinkRegister { .. } | Rule::Unknown | Rule::NoCode => break,
        };
        let Some(mut ret) = ret.map(native::strip_signature).filter(|&ret| ret != 0) else { break };
        how = rule(ret);
        if how == Rule::NoCode {
            let called_at = top.and_then(|top| top.checked_sub(AT_ENTRY));
            let Some(probed) = stack.probed.iter().find(|p| Some(p[0]) == called_at) else { break };
            ret = native::strip_signature(probed[1]);
            how = rule(ret);
        }
        if how == Rule::NoCode {
            break;
        }
        if let Some(place) = saved {
            // The next frame of the kernel's walk if this is one of its, also where
            // the stack that was sent does not reach. Else the function computes with
            // the register, and that walk started from no frame, unless the register
            // held the caller's still.
            let callers = place.and_then(|at| stack.word(at));
            if keeps_a_frame || place.is_some() && place == fp {
                chain = chain.map(|n| n + 1);
            } else if callers.is_none() || callers != fp {
                chain = None;
            }
            fp = callers;
        }
        sp = top;
        frames.push(ret);
    }
    Walked { frames, cut: true }
}

/// What a file tells of how its functions keep their frames.
#[derive(Default)]
struct FileCfi {
    /// Its call frame information, `.eh_frame`, and where that is loaded.
    eh_frame: Option<(Vec<u8>, u64)>,
    /// `.eh_frame_hdr`, the sorted table of the functions in it.
    eh_frame_hdr: Option<(Vec<u8>, u64)>,
    text: u64,
    /// Loaded segments: (address, file offset, size in the file).
    segments: Vec<(u64, u64, u64)>,
    /// Where the program starts, or the loader.
    entry: u64,
    /// How its functions keep their frames that have no such information.
    others: Others,
    /// The file itself if Go's compiler made it, for the code in it.
    go: Option<File>,
}

/// How the functions of a file without call frame information keep their frames.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Others {
    #[default]
    Unknown,
    /// Go's compiler made the file.
    Go,
    /// The file is no program: a program wrote its code into it as it ran.
    Made,
}

/// The code at a file's entry point that calls functions, in bytes at most.
/// glibc's loader has no call frame information for its own, and nothing called
/// it.
const ENTRY_CODE: u64 = 128;

impl FileCfi {
    /// Reads it from the very file mapped. The file is mapped here too, so that
    /// only the parts that tell are read: a browser's library takes hundreds of
    /// megabytes.
    fn read(file: &MappedFile) -> Option<FileCfi> {
        // SAFETY: the mapping is only read. Who may write the file can change it
        // meanwhile: what is read is checked as it is read, and `reading` takes a
        // file that is cut short.
        let map = unsafe { memmap2::Mmap::map(file.file()) }.ok()?;
        let cfi = reading(|| FileCfi::parse(&map)).ok()??;
        let go = (cfi.others == Others::Go).then(|| file.file().try_clone().ok()).flatten();
        Some(FileCfi { go, ..cfi })
    }

    /// As [`FileCfi::read`], of the file whose bytes are `data`. The places its
    /// headers give are checked against the file: a section that would lie past its
    /// end is taken for absent.
    fn parse(data: &[u8]) -> Option<FileCfi> {
        if !data.starts_with(b"\x7fELF") {
            return Some(FileCfi { others: Others::Made, ..FileCfi::default() });
        }
        let file = object::File::parse(data).ok()?;
        let section = |name: &str| {
            let s = file.section_by_name(name)?;
            Some((s.data().ok()?.to_vec(), s.address()))
        };
        // Go's table of functions: the second name in programs that can be loaded at
        // any address.
        let go = [".gopclntab", ".data.rel.ro.gopclntab"].iter().any(|name| file.section_by_name(name).is_some());
        Some(FileCfi {
            eh_frame: section(".eh_frame"),
            eh_frame_hdr: section(".eh_frame_hdr"),
            text: file.section_by_name(".text").map_or(0, |s| s.address()),
            segments: file.segments().map(|s| (s.address(), s.file_range().0, s.file_range().1)).collect(),
            entry: file.entry(),
            others: if go { Others::Go } else { Others::Unknown },
            go: None,
        })
    }

    fn vaddr(&self, file_offset: u64) -> Option<u64> {
        self.segments
            .iter()
            .find(|&&(_, off, size)| off.checked_add(size).is_some_and(|end| (off..end).contains(&file_offset)))
            .and_then(|&(addr, off, _)| addr.checked_add(file_offset - off))
    }

    /// The rule at `file_offset`.
    fn rule(&self, file_offset: u64) -> Rule {
        let at = self.vaddr(file_offset);
        if let Some(rule) = at.and_then(|at| self.described(at)) {
            return rule;
        }
        match self.others {
            Others::Made => Rule::Chained,
            Others::Go if self.is_goexit(file_offset) => Rule::Outermost,
            Others::Go => Rule::Go,
            Others::Unknown => {
                let from_entry = at.and_then(|at| at.checked_sub(self.entry));
                if from_entry.is_some_and(|n| n < ENTRY_CODE) { Rule::Outermost } else { Rule::Unknown }
            }
        }
    }

    /// Whether the return address after `file_offset` leads into `runtime.goexit`. Go
    /// starts each goroutine as if this function had called the goroutine's first. But
    /// no call is before that address: an instruction is there that does nothing, and
    /// the function's only call comes after it.
    fn is_goexit(&self, file_offset: u64) -> bool {
        let mut code = [0; 8];
        let mut read = |from: u64| self.go.as_ref().is_some_and(|file| file.read_exact_at(&mut code, from).is_ok());
        if cfg!(target_arch = "x86_64") {
            read(file_offset) && code[..2] == [0x90, 0xe8] && code[6] == 0x90
        } else {
            read(file_offset & !3) && code[..4] == [0xe0, 0x03, 0x00, 0xaa] && code[7] >> 2 == 0x25
        }
    }

    /// The rule at the address `at` of the file by its call frame information, if
    /// that has an entry for it.
    fn described(&self, at: u64) -> Option<Rule> {
        let (section, addr) = self.eh_frame.as_ref()?;
        #[allow(unused_mut)]
        let mut eh_frame = EhFrame::new(section, LittleEndian);
        // Code signed with pointer authentication marks it in its call
        // frame information with an instruction of aarch64's own, which
        // gimli knows only when told the machine: otherwise no rule of
        // such a function can be read.
        #[cfg(target_arch = "aarch64")]
        eh_frame.set_vendor(gimli::Vendor::AArch64);
        let mut bases = BaseAddresses::default().set_eh_frame(*addr).set_text(self.text);
        let mut table = None;
        if let Some((hdr, addr)) = &self.eh_frame_hdr {
            bases = bases.set_eh_frame_hdr(*addr);
            table = EhFrameHdr::new(hdr, LittleEndian).parse(&bases, 8).ok();
        }
        // The table has every function of the section, so what is not in it has no
        // entry there either.
        let fde = match table.as_ref().and_then(|hdr| hdr.table()) {
            Some(table) => table.fde_for_address(&eh_frame, &bases, at, EhFrame::cie_from_offset),
            None => eh_frame.fde_for_address(&bases, at, EhFrame::cie_from_offset),
        }
        .ok()?;
        let mut ctx = Box::new(UnwindContext::new());
        let Ok(row) = fde.unwind_info_for_address(&eh_frame, &bases, &mut ctx, at) else { return Some(Rule::Unknown) };
        let ra = row.register(fde.cie().return_address_register());
        if ra == Some(RegisterRule::Undefined) {
            return Some(Rule::Outermost);
        }
        // Where the caller's frame pointer is saved, if the function saved it.
        let fp = match row.register(FRAME_POINTER) {
            Some(RegisterRule::Offset(o)) => Some(o),
            None | Some(RegisterRule::SameValue) => None,
            _ => return Some(Rule::Unknown),
        };
        Some(match *row.cfa() {
            CfaRule::RegisterAndOffset { register, offset } if register == STACK_POINTER => {
                // Where the return address is: saved relative to the
                // canonical frame address (x86-64's call put it there; on
                // aarch64 the function saved its link register), or, on
                // aarch64, still in the link register if no rule moved it.
                match ra {
                    Some(RegisterRule::Offset(ra)) => Rule::Frameless { cfa: offset, ra, fp },
                    None | Some(RegisterRule::SameValue) if cfg!(target_arch = "aarch64") => {
                        Rule::LinkRegister { cfa: offset, fp }
                    }
                    _ => Rule::Unknown,
                }
            }
            // A frame pointer as every compiler keeps it.
            CfaRule::RegisterAndOffset { register, offset }
                if register == FRAME_POINTER
                    && fp == offset.checked_neg()
                    && ra == fp.map(|fp| RegisterRule::Offset(fp + 8)) =>
            {
                Rule::Framed { cfa: offset }
            }
            _ => Rule::Unknown,
        })
    }
}

/// A file by its identity: device and inode, as maps prints them.
type FileKey = ((u32, u32), u64);

/// How often the mappings are read again while stacks are walked, in ns: a
/// library closed and another opened in its place change no address the
/// lookups miss.
const REFRESH_EVERY_NS: u64 = 1_000_000_000;

/// The rules of the functions of one program that a process runs, from the files it
/// maps. The files' rules are kept by the files' identity, and both they and the
/// rules of each address are dropped with the mappings: a library loaded where a
/// closed one lay gets its own.
pub struct Unwinder {
    pid: u32,
    /// Tells the process from a later one with its pid. None for one that memlive
    /// keeps from ending while it is read.
    pin: Option<Arc<Pin>>,
    /// The program, as far as it is known.
    program: Identity,
    /// The process has ended, or runs another program: its stacks are walked with
    /// the mappings last read, and the files they name, opened by their paths as the
    /// very files mapped (see `mapped::open_here`).
    over: bool,
    /// The mappings that hold code.
    code: Vec<Mapping>,
    files: HashMap<FileKey, Option<Arc<FileCfi>>>,
    rules: FastMap<u64, Rule>,
    /// When the mappings were read last, and when the process last may have mapped
    /// code, both by the events' clock.
    read_ns: Option<u64>,
    mapped_ns: u64,
}

impl Unwinder {
    /// Of a process that memlive keeps from ending meanwhile. Nothing tells when it
    /// maps code.
    pub fn new(pid: u32) -> Unwinder {
        Unwinder {
            pid,
            pin: None,
            program: Identity::default(),
            over: false,
            code: Vec::new(),
            files: HashMap::new(),
            rules: FastMap::default(),
            read_ns: None,
            mapped_ns: u64::MAX,
        }
    }

    /// Of the program `program` in the process that `pin` pins: None if it was gone
    /// already. [`Unwinder::changed`] gets its system calls.
    pub fn pinned(pid: u32, pin: Option<Arc<Pin>>, program: Identity) -> Unwinder {
        Unwinder { over: pin.is_none(), pin, program, mapped_ns: 0, ..Unwinder::new(pid) }
    }

    /// Of a process that starts as a copy of this one's, pinned as in
    /// [`Unwinder::pinned`].
    pub fn copied(&self, pid: u32, pin: Option<Arc<Pin>>) -> Unwinder {
        Unwinder {
            code: self.code.clone(),
            files: self.files.clone(),
            rules: self.rules.clone(),
            read_ns: self.read_ns,
            mapped_ns: self.mapped_ns,
            ..Unwinder::pinned(pid, pin, self.program)
        }
    }

    /// Nothing more is read by the pid: the process has ended.
    pub fn freeze(&mut self) {
        self.over = true;
    }

    /// As [`walk`], with the rules of this process's files.
    pub fn walk(&mut self, stack: Stack<'_>) -> Walked {
        if self.read_ns.is_some_and(|read| monotonic_ns().saturating_sub(read) >= REFRESH_EVERY_NS) {
            self.refresh();
        }
        // A return address tells of the call before it. A call that never returns can
        // be the end of its function: what comes after it is another one.
        walk(stack, |ret| self.rule(ret.saturating_sub(1)))
    }

    /// How the function at `ip` of the process keeps its frame there.
    pub fn rule(&mut self, ip: u64) -> Rule {
        if let Some(&rule) = self.rules.get(&ip) {
            return rule;
        }
        // Not each time: a program can use the frame pointer in a way that leads to
        // such an address with every call, and may have thousands of mappings.
        if self.mapping(ip).is_none() && self.read_ns.is_none_or(|read| read <= self.mapped_ns) {
            self.refresh();
        }
        let Some(m) = self.mapping(ip).cloned() else { return Rule::NoCode };
        let rule = self.rule_in(&m, ip);
        self.rules.insert(ip, rule);
        rule
    }

    /// The rule at `ip` in the mapping `m`.
    fn rule_in(&mut self, m: &Mapping, ip: u64) -> Rule {
        if !m.is_file() {
            // The kernel's own, such as `[vdso]`, else what the program made.
            let kernels = m.path.starts_with(b"[v") || m.path == b"[uprobes]";
            return if kernels { Rule::Unknown } else { Rule::Chained };
        }
        let (pid, over) = (self.pid, self.over);
        let cfi = self.files.entry((m.dev, m.inode)).or_insert_with(|| {
            let file = match over {
                false => mapped::open(pid, m, mapped::MAX_FILE_BYTES),
                true => mapped::open_here(m, mapped::MAX_FILE_BYTES),
            };
            FileCfi::read(&file.ok()?).map(Arc::new)
        });
        cfi.as_ref().map_or(Rule::Unknown, |cfi| cfi.rule(ip - m.start + m.offset))
    }

    fn mapping(&self, ip: u64) -> Option<&Mapping> {
        self.code.iter().find(|m| m.contains(ip))
    }

    /// The process made the system call `r`, which changed its mappings.
    pub fn changed(&mut self, r: &Record) {
        const PROT_EXEC: u64 = libc::PROT_EXEC as u64;
        let [start, len, access, ..] = r.args;
        match r.kind {
            kind::MMAP | kind::MPROTECT if access & PROT_EXEC != 0 => self.mapped_ns = r.ts_ns,
            kind::MREMAP | kind::SHMAT => self.mapped_ns = r.ts_ns,
            // Where code was, other code may be next.
            kind::MUNMAP if self.code.iter().any(|m| m.start < start.saturating_add(len) && start < m.end) => {
                // Long ago: the next walk reads them again.
                self.read_ns = Some(0);
            }
            _ => {}
        }
    }

    fn refresh(&mut self) {
        if self.pin.is_some() || self.over {
            self.read();
            return;
        }
        self.read_ns = Some(monotonic_ns());
        if let Ok(maps) = mapped::read(self.pid) {
            self.take(&maps);
        }
    }

    /// Reads the mappings of the pinned process again, and gives them: None if they
    /// are not this program's any more.
    pub(crate) fn read(&mut self) -> Option<Reading> {
        // Before they are read: what is mapped meanwhile may be missing in them.
        self.read_ns = Some(monotonic_ns());
        if self.over {
            return None;
        }
        let Some(reading) = Reading::take(self.pid, self.pin.as_deref()) else {
            self.over = self.pin.as_deref().is_none_or(Pin::ended);
            return None;
        };
        if self.program.differs(&reading.id) {
            self.over = true;
            return None;
        }
        self.program = self.program.or(reading.id);
        self.take(&reading.maps);
        Some(reading)
    }

    /// The process has the mappings `maps`. Rules of mappings that changed are
    /// dropped, and files no longer mapped, including those that could not be read.
    fn take(&mut self, maps: &[Mapping]) {
        let code: Vec<Mapping> = maps.iter().filter(|m| m.executable()).cloned().collect();
        if code != self.code {
            self.rules.clear();
            self.files.retain(|&(dev, inode), _| code.iter().any(|m| (m.dev, m.inode) == (dev, inode)));
            self.code = code;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How the functions of these tests keep their frames, by the return addresses
    /// into them. malloc returned into operator new at 0x100 (no frame pointer: its
    /// return address 8 bytes up), which was called from _M_construct at 0x200 (no
    /// frame pointer, 24 more bytes, its caller's frame pointer saved 16 below its
    /// canonical frame address), called from make_string at 0x300, which keeps a frame
    /// pointer. Code that the program made is at 0x400 and 0x500, and 0x600 is where
    /// the program starts. Of the function at 0x700 nothing is known, 0x800 and 0x801
    /// are in functions of Go.
    fn rules(ip: u64) -> Rule {
        match ip {
            0x100 => Rule::Frameless { cfa: 16, ra: -8, fp: None },
            0x200 => Rule::Frameless { cfa: 32, ra: -8, fp: Some(-16) },
            0x300 => Rule::Framed { cfa: 16 },
            0x400 | 0x500 => Rule::Chained,
            0x600 => Rule::Outermost,
            0x700 => Rule::Unknown,
            0x800 | 0x801 => Rule::Go,
            _ => Rule::NoCode,
        }
    }

    /// Where the stack pointer is in these tests.
    const SP: u64 = 0x7000;

    /// The address of the word `n` above the stack pointer.
    fn at(n: u64) -> u64 {
        SP + 8 * n
    }

    /// The stack of a thread in an allocator's caller, where the stack pointer is
    /// [`SP`].
    fn stack<'a>(frames: &'a [u64], fp: u64, words: &'a [u64]) -> Stack<'a> {
        Stack { frames, sp: SP, fp, words, ..Stack::default() }
    }

    /// `frames`, after which nothing is missing.
    fn whole(frames: &[u64]) -> Walked {
        Walked { frames: frames.to_vec(), cut: false }
    }

    /// `frames`, the caller of whose last function nothing tells.
    fn cut(frames: &[u64]) -> Walked {
        Walked { frames: frames.to_vec(), cut: true }
    }

    #[test]
    fn frameless_frames_are_unwound_and_the_chain_goes_on_above() {
        // Words above the stack pointer: [0] scratch, [1] return into
        // _M_construct, [2..] _M_construct's frame: [4] the saved frame
        // pointer (canonical frame address 16 + 32 = 48, minus 16 = 32),
        // [5] its return into make_string.
        let words = [7, 0x200, 0, 0, 0xbeef, 0x300, 0];
        // The kernel's walk: operator new, then make_string's caller...
        let frames = [0x100, 0x400, 0x500];
        let from = |fp| walk(stack(&frames, fp, &words), rules);
        assert_eq!(from(0xbeef), cut(&[0x100, 0x200, 0x300, 0x400, 0x500]));
        // The frame pointer register was not make_string's any more: the
        // kernel's chain started elsewhere, and is left out.
        assert_eq!(from(0xdead), cut(&[0x100, 0x200, 0x300]));
    }

    /// Through functions that keep a frame pointer, and code of a kind that does, the
    /// kernel's walk holds.
    #[test]
    fn a_stack_with_frame_pointers_is_as_the_kernel_walked_it() {
        let from = |frames: &[u64], fp| walk(stack(frames, fp, &[0; 4]), rules);
        assert_eq!(from(&[0x300, 0x400, 0x300, 0x500], 0xbeef), cut(&[0x300, 0x400, 0x300, 0x500]));
        assert_eq!(from(&[0x400], 0xbeef), cut(&[0x400]));
        assert_eq!(from(&[], 0), whole(&[]));
        // Nothing called the start of a program, whatever the register held.
        assert_eq!(from(&[0x300, 0x600, 0x500], 0xbeef), whole(&[0x300, 0x600]));
        // Also where the stack that was sent does not reach: a thread of Go goes on
        // from one stack to another.
        assert_eq!(from(&[0x800, 0x801, 0x300, 0x800, 0x600], 0xbeef), whole(&[0x800, 0x801, 0x300, 0x800, 0x600]));
        // Made code ends the chain with a frame pointer of 0.
        assert_eq!(walk(stack(&[0x400, 0x500], at(0), &[0, 0x500]), rules), whole(&[0x400, 0x500]));
        assert_eq!(from(&[0x400], 0), whole(&[0x400]));
    }

    /// Where nothing tells the caller, the stack ends and says so: what the kernel's
    /// walk has there is any frame.
    #[test]
    fn a_stack_is_cut_where_nothing_tells_the_caller() {
        let from = |frames: &[u64]| walk(stack(frames, 0xbeef, &[0; 4]), rules);
        assert_eq!(from(&[0x300, 0x700, 0x300]), cut(&[0x300, 0x700]));
        // No code is at 0x1000: the register led anywhere.
        assert_eq!(from(&[0x300, 0x1000, 0x300]), cut(&[0x300]));
    }

    /// Of a function without a frame pointer, called through one that keeps
    /// one: a static program's own, and the C library's that it calls. The
    /// kernel's walk goes on above it with whatever the register held.
    #[test]
    fn a_function_without_a_frame_pointer_is_judged_for_itself() {
        // [2] the saved register of the function at 0x300, where the register
        // points, and [3] its return into 0x200, whose frame is [4] to [7],
        // with the saved register in [6] and its return into 0x300 in [7]:
        // that one's frame pointer led to [9], and its return address, [10],
        // leads to the start.
        let words = [0, 0, 77, 0x200, 0, 0, at(9), 0x300, 0, 0, 0x600];
        let from = |words: &[u64]| walk(stack(&[0x300, 0x200, 0x999], at(2), words), rules);
        assert_eq!(from(&words), whole(&[0x300, 0x200, 0x300, 0x600]));
        // As far as the window reaches; never on to what follows in the
        // kernel's walk, which did not call it.
        assert_eq!(from(&words[..8]), cut(&[0x300, 0x200, 0x300]));
        assert_eq!(from(&words[..4]), cut(&[0x300, 0x200]));
        assert_eq!(from(&[]), cut(&[0x300, 0x200]));
    }

    #[test]
    fn a_walk_that_leaves_the_window_keeps_what_it_found() {
        // _M_construct's return address would be beyond these four words.
        let words = [7, 0x200, 0, 0];
        assert_eq!(walk(stack(&[0x100, 0x400], 0, &words), rules), cut(&[0x100, 0x200]));
        // Nor is anything read where the stack pointer is not known.
        let unknown = Stack { sp: 0, ..stack(&[0x100, 0x400], 0, &words) };
        assert_eq!(walk(unknown, rules), cut(&[0x100]));
    }

    /// aarch64's compilers keep a frame pointer and describe the frame by the
    /// stack pointer: the register then points to where the caller's is saved.
    #[test]
    fn a_frame_pointer_described_by_the_stack_pointer_is_followed() {
        // A frame of six words, the caller's register saved at its bottom
        // and the return address next to it.
        let rules = |_| Rule::Frameless { cfa: 48, ra: -40, fp: Some(-48) };
        let frames = [0x100, 0x200, 0x300, 0x400];
        // The window holds the first frame alone; the kernel read them all.
        let words = [at(6), 0x200, 0, 0, 0, 0];
        assert_eq!(walk(stack(&frames, SP, &words), rules).frames[..3], [0x100, 0x200, 0x300]);
    }

    /// A function that makes a system call before it saved its return address has it
    /// in the link register (aarch64). Further up a stack, that register is gone.
    #[test]
    fn a_return_address_in_the_link_register_is_known_of_the_first_function() {
        let rules = |ip| match ip {
            0x100 | 0x200 => Rule::LinkRegister { cfa: 0, fp: None },
            ip => rules(ip),
        };
        let from = |frames: &[u64], link| walk(Stack { link, ..stack(frames, 0xbeef, &[]) }, rules);
        assert_eq!(from(&[0x100, 0x500], Some(0x300)), cut(&[0x100, 0x300, 0x500]));
        assert_eq!(from(&[0x100, 0x500], Some(0)), cut(&[0x100]));
        assert_eq!(from(&[0x300, 0x200, 0x500], Some(0x300)), cut(&[0x300, 0x200]));
    }

    /// Go's functions that make a system call have no frame: their caller is where
    /// the call left it, and the frame pointer is that caller's. The outermost function
    /// has 0 there.
    #[test]
    fn a_system_call_of_go_has_its_caller() {
        let calls = |link| Stack { link, ..stack(&[0x800, 0x801], at(2), &[0x802, 0, 0, 0x803]) };
        let rules = |ip| if ip & !0xf == 0x800 { Rule::Go } else { rules(ip) };
        assert_eq!(walk(calls(Some(0x802)), rules), whole(&[0x800, 0x802, 0x801]));
        // Not where the function called another: it has a frame then.
        assert_eq!(walk(calls(None), rules), whole(&[0x800, 0x801]));
        // Whether other code without call frame information has one, nothing tells.
        let made = Stack { link: Some(0x300), ..stack(&[0x400, 0x500], at(2), &[0x300, 0, 0, 0x500]) };
        assert_eq!(walk(made, rules), cut(&[0x400]));
    }

    /// A function with a probe on its return has the kernel's return address on the
    /// stack: the right one comes with the record. The kernel's walk may have either.
    #[test]
    fn a_probed_return_leads_to_the_caller() {
        // mmap, called from malloc, whose frame is [1] to [4]. Its return into
        // make_string is 0x900, in the kernel's page, where no function is. The kernel
        // has it as called where [4] is.
        let words = [0x200, 0, 0, at(6), 0x900, 0, 0, 0x600];
        let first = |ip| if ip == 0x101 { Rule::Frameless { cfa: 8, ra: -8, fp: None } } else { rules(ip) };
        let called_at = at(5) - AT_ENTRY;
        let from = |probed: &[[u64; 2]]| walk(Stack { probed, ..stack(&[0x101], at(6), &words) }, first);
        assert_eq!(from(&[[called_at, 0x300]]), whole(&[0x101, 0x200, 0x300, 0x600]));
        assert_eq!(from(&[[SP, 0x500], [called_at, 0x300], [0, 0]]), whole(&[0x101, 0x200, 0x300, 0x600]));
        // One that is not known, or of another call.
        assert_eq!(from(&[]), cut(&[0x101, 0x200]));
        assert_eq!(from(&[[at(9), 0x300], [0, 0]]), cut(&[0x101, 0x200]));
    }

    /// The rules of this process, read from its own files: at a function's
    /// first instruction the return address is where the call left it
    /// (x86-64) or still in the link register (aarch64), and the program's
    /// start, which the C library marks so, is the outermost frame.
    #[test]
    fn the_rules_of_this_process_are_read_from_its_files() {
        unsafe extern "C" {
            fn _start();
        }
        #[inline(never)]
        extern "C" fn leaf() {}
        let mut u = Unwinder::new(std::process::id());
        let entry = leaf as extern "C" fn() as usize as u64;
        #[cfg(target_arch = "x86_64")]
        assert_eq!(u.rule(entry), Rule::Frameless { cfa: 8, ra: -8, fp: None });
        #[cfg(target_arch = "aarch64")]
        assert_eq!(u.rule(entry), Rule::LinkRegister { cfa: 0, fp: None });
        let start = _start as unsafe extern "C" fn() as usize as u64;
        assert_eq!(u.rule(start + 4), Rule::Outermost);
        assert_eq!(u.rule(&u as *const Unwinder as u64), Rule::NoCode, "a stack is not code");
    }

    /// The mappings are read again where no code is known, but only once the program
    /// may have mapped some. Where it unmapped code, the next walk reads them.
    #[test]
    fn the_mappings_are_read_again_once_code_may_have_changed() {
        let pid = std::process::id();
        let mut u = Unwinder::pinned(pid, Some(Arc::new(Pin::new(pid).unwrap())), Identity::default());
        let made = |kind, args| Record { kind, args, ts_ns: monotonic_ns(), ..Record::default() };
        let (page, data, code) = (4096, libc::PROT_READ as u64, (libc::PROT_READ | libc::PROT_EXEC) as u64);
        let mut read = || {
            assert_eq!(u.rule(16), Rule::NoCode);
            u.read_ns.unwrap()
        };
        let first = read();
        assert_eq!(read(), first);
        u.changed(&made(kind::MMAP, [0, page, data, 0, 0, 0]));
        assert_eq!(u.rule(16), Rule::NoCode);
        assert_eq!(u.read_ns, Some(first));
        u.changed(&made(kind::MPROTECT, [page, page, code, 0, 0, 0]));
        assert_eq!(u.rule(16), Rule::NoCode);
        let second = u.read_ns.unwrap();
        assert!(second > first);
        u.changed(&made(kind::MUNMAP, [page, page, 0, 0, 0, 0]));
        assert_eq!(u.read_ns, Some(second));
        let start = u.code[0].start;
        u.changed(&made(kind::MUNMAP, [start - page, page + 1, 0, 0, 0, 0]));
        u.walk(stack(&[start], 0, &[]));
        assert!(u.read_ns.unwrap() > second);
    }

    /// A goroutine's stack ends in a function of Go's, by its code.
    #[test]
    fn the_end_of_a_goroutine_is_known_by_its_code() {
        // Three functions, each at the start of 16 bytes: one that calls another at
        // once, `runtime.goexit`, and one that does nothing first and calls no other.
        // Then the last byte before a return address into each.
        let (code, before): ([&[u8]; 3], [u64; 3]) = if cfg!(target_arch = "x86_64") {
            let goexit = &[0x90, 0xe8, 1, 0, 0, 0, 0x90];
            ([&[0xe8, 1, 0, 0, 0, 0x90, 0xc3], goexit, &[0x90, 0x48, 0x89, 0xc8, 0xc3]], [4, 0, 0])
        } else {
            let goexit = &[0xe0, 3, 0, 0xaa, 1, 0, 0, 0x94];
            ([&[1, 0, 0, 0x94, 0xc0, 3, 0x5f, 0xd6], goexit, &[0xe0, 3, 0, 0xaa, 0xc0, 3, 0x5f, 0xd6]], [3; 3])
        };
        let mut bytes = [0; 64];
        for (i, code) in code.iter().enumerate() {
            bytes[16 * i..][..code.len()].copy_from_slice(code);
        }
        let path = std::env::temp_dir().join(format!("mlv-goexit-{}", std::process::id()));
        std::fs::write(&path, bytes).unwrap();
        let go = File::open(&path).ok();
        std::fs::remove_file(&path).unwrap();
        let file = FileCfi { others: Others::Go, segments: vec![(0x1000, 0, 0x2000)], go, ..FileCfi::default() };
        let rules = [0, 1, 2].map(|i| file.rule(16 * i + before[i as usize]));
        assert_eq!(rules, [Rule::Go, Rule::Outermost, Rule::Go]);
        assert_eq!(file.rule(0x1fff), Rule::Go, "beyond the file's end");
    }

    /// Without call frame information, a file's kind tells how its functions keep
    /// their frames, if anything does. The loader's first code is called by nothing.
    #[test]
    fn a_file_without_call_frame_information_is_judged_by_its_kind() {
        let file =
            |others| FileCfi { others, segments: vec![(0x1000, 0, 0x2000)], entry: 0x1500, ..FileCfi::default() };
        assert_eq!(file(Others::Go).rule(0x510), Rule::Go);
        assert_eq!(file(Others::Unknown).rule(0x4ff), Rule::Unknown);
        assert_eq!(file(Others::Unknown).rule(0x510), Rule::Outermost);
        assert_eq!(file(Others::Unknown).rule(0x500 + ENTRY_CODE), Rule::Unknown);
        let made = FileCfi::parse(b"\x55\x48\x89\xe5").expect("code that a program wrote is no error");
        assert_eq!(made.rule(0), Rule::Chained);
        assert!(FileCfi::parse(b"\x7fELF and no more").is_none());
    }
}
