//! Unwinding, after the fact, the frames that keep no frame pointer near the
//! top of an allocation's stack.
//!
//! The kernel walks stacks through frame pointers. A function that keeps none
//! breaks that walk: a library's between the code that allocated and malloc
//! (in Fedora's libstdc++ `operator new`, see [`crate::frameless`], and also
//! functions such as std::string's out-of-line constructor, which call it),
//! or the program's own, whatever the functions of its libraries do. When the
//! target has such functions, the return probe sends, with each allocation,
//! the stack above the stack pointer and the frame pointer register
//! (`AllocWindowRecord`).
//!
//! This module unwinds the stack with the call frame information
//! (`.eh_frame`) of the files mapped there, which tells for each return
//! address how that very function keeps its frame. One without a frame
//! pointer has its return address at a distance from the stack pointer, and
//! may have saved its caller's frame pointer. One that keeps a frame pointer
//! is where the kernel's chain goes on, as long as the frame pointer register
//! held that function's frame, which the saved value tells. The registers are
//! the machine's: rsp and rbp on x86-64, sp and x29 on aarch64, where the
//! return address is the link register's value that the function saved.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use gimli::{BaseAddresses, CfaRule, EhFrame, EhFrameHdr, LittleEndian, RegisterRule, UnwindContext, UnwindSection};
use mlv_core::heap::FastMap;
use mlv_ebpf_common::ALLOC_WALK;
use mlv_ebpf_common::arch::native;
use mlv_proc::mapped::{self, Mapping};
use object::{Object, ObjectSection, ObjectSegment};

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
    /// pointer plus `cfa`.
    Framed { cfa: i64 },
    /// The outermost frame: its call frame information says it has no
    /// return address (`.cfi_undefined`), as a program's start and a
    /// thread's have it.
    Outermost,
    /// No call frame information for it.
    Unknown,
}

/// The stack as malloc returned: what the kernel sent of it.
#[derive(Clone, Copy, Debug)]
pub struct Window<'a> {
    /// The stack pointer, 0 if it is not known.
    pub sp: u64,
    /// The frame pointer register.
    pub fp: u64,
    /// The stack from the stack pointer on.
    pub words: &'a [u64],
}

impl Window<'_> {
    /// The word of the stack at the address `at`, if the window holds it.
    fn word(&self, at: u64) -> Option<u64> {
        let above = at.checked_sub(self.sp).filter(|above| self.sp != 0 && above % 8 == 0)?;
        self.words.get(usize::try_from(above / 8).ok()?).copied()
    }
}

/// The frames of an allocation's stack, innermost first, at most
/// [`ALLOC_WALK`]: from the kernel's walk by frame pointers (`frames`, the
/// first being the return address into malloc's caller) and the stack at that
/// return (`window`), with `rule` telling how each function keeps its frame.
///
/// The kernel's walk holds as long as it goes through functions that keep a
/// frame pointer. At one that keeps none, the register still has the frame of
/// a function further up, so that this one's caller is missing, or any number
/// that the program computes with. There the caller is read from the window;
/// where that does not reach it, the stack ends, since nothing tells what
/// comes next.
pub fn walk(frames: &[u64], window: Window<'_>, mut rule: impl FnMut(u64) -> Rule) -> Vec<u64> {
    let Some(&first) = frames.first() else { return Vec::new() };
    let mut out = Vec::with_capacity(ALLOC_WALK);
    out.push(first);
    // The registers as the function at `ip` has them, as far as they are
    // known. Offsets come from the program's files: one that overflows makes
    // them unknown.
    let (mut ip, mut sp, mut fp) = (first, Some(window.sp), Some(window.fp));
    // As long as the frame pointer is on the kernel's chain, which return
    // address of `frames` lies in the frame it points to.
    let mut link = Some(1);
    while out.len() < ALLOC_WALK {
        // Preferred to the window's word, which may be the kernel's own: it
        // replaces the return address of a function with a probe on its
        // return, and puts the original into the stacks it walks.
        let chained = link.and_then(|n: usize| frames.get(n)).copied();
        let ret = match rule(ip) {
            Rule::Frameless { cfa, ra, fp: saved } => {
                let top = sp.and_then(|sp| sp.checked_add_signed(cfa));
                let word = |offset: i64| window.word(top?.checked_add_signed(offset)?);
                let mut ret = word(ra);
                if let Some(saved) = saved {
                    let callers = word(saved);
                    if fp.is_some() && fp == top.and_then(|top| top.checked_add_signed(saved)) {
                        // The register points to where the caller's is saved:
                        // it is a frame pointer all the same, as aarch64's
                        // compilers describe theirs.
                        ret = chained.or(ret);
                        link = link.map(|n| n + 1);
                    } else if callers.is_none() || callers != fp {
                        // This function computes with the register, so the
                        // kernel's chain started from no frame.
                        link = None;
                    }
                    fp = callers;
                }
                sp = top;
                ret
            }
            // Code without call frame information, such as what a program
            // makes as it runs, is taken to keep a frame pointer where the
            // chain leads through it.
            rule @ (Rule::Framed { .. } | Rule::Unknown) => {
                let cfa = match rule {
                    Rule::Framed { cfa } => Some(cfa),
                    _ => None,
                };
                let framed = fp.filter(|_| cfa.is_some());
                let ret = chained.or_else(|| window.word(framed?.checked_add(8)?));
                sp = fp.zip(cfa).and_then(|(fp, cfa)| fp.checked_add_signed(cfa));
                fp = fp.and_then(|fp| window.word(fp));
                link = link.map(|n| n + 1);
                ret
            }
            Rule::LinkRegister { .. } | Rule::Outermost => None,
        };
        let Some(ret) = ret.map(native::strip_signature).filter(|&ret| ret != 0) else { break };
        out.push(ret);
        ip = ret;
    }
    out
}

/// What a file's call frame information needs, kept for its lookups.
struct FileCfi {
    data: Vec<u8>,
    /// `.eh_frame`'s place in `data` and its address.
    eh_frame: (usize, usize, u64),
    /// `.eh_frame_hdr`'s, with its sorted table of functions, if any.
    eh_frame_hdr: Option<(usize, usize, u64)>,
    text: u64,
    /// Loaded segments: (address, file offset, size in the file).
    segments: Vec<(u64, u64, u64)>,
}

impl FileCfi {
    /// The call frame information of the file whose bytes are `data`. The
    /// places its headers give are checked against the file: a section that
    /// would lie past its end is taken for absent, as the one that lies nowhere
    /// in it.
    fn parse(data: Vec<u8>) -> Option<FileCfi> {
        let file = object::File::parse(&*data).ok()?;
        let place = |name: &str| {
            let s = file.section_by_name(name)?;
            let (off, size) = s.file_range()?;
            let (off, size) = (usize::try_from(off).ok()?, usize::try_from(size).ok()?);
            (off.checked_add(size)? <= data.len()).then_some((off, size, s.address()))
        };
        let eh_frame = place(".eh_frame")?;
        let eh_frame_hdr = place(".eh_frame_hdr");
        let text = file.section_by_name(".text").map_or(0, |s| s.address());
        let segments = file.segments().map(|s| (s.address(), s.file_range().0, s.file_range().1)).collect();
        Some(FileCfi { data, eh_frame, eh_frame_hdr, text, segments })
    }

    fn vaddr(&self, file_offset: u64) -> Option<u64> {
        self.segments
            .iter()
            .find(|&&(_, off, size)| off.checked_add(size).is_some_and(|end| (off..end).contains(&file_offset)))
            .and_then(|&(addr, off, _)| addr.checked_add(file_offset - off))
    }

    /// The rule at the address `at` of the file.
    fn rule(&self, at: u64) -> Rule {
        let (off, size, addr) = self.eh_frame;
        // Checked when parsed; a range out of the file is no rule.
        let Some(section) = off.checked_add(size).and_then(|end| self.data.get(off..end)) else { return Rule::Unknown };
        #[allow(unused_mut)]
        let mut eh_frame = EhFrame::new(section, LittleEndian);
        // Code signed with pointer authentication marks it in its call
        // frame information with an instruction of aarch64's own, which
        // gimli knows only when told the machine: otherwise no rule of
        // such a function can be read.
        #[cfg(target_arch = "aarch64")]
        eh_frame.set_vendor(gimli::Vendor::AArch64);
        let mut bases = BaseAddresses::default().set_eh_frame(addr).set_text(self.text);
        let hdr = self.eh_frame_hdr.and_then(|(hoff, hsize, haddr)| {
            Some((hoff.checked_add(hsize).and_then(|end| self.data.get(hoff..end))?, haddr))
        });
        let fde = match hdr {
            Some((hdr, haddr)) => {
                bases = bases.set_eh_frame_hdr(haddr);
                let hdr = EhFrameHdr::new(hdr, LittleEndian);
                match hdr.parse(&bases, 8).ok().and_then(|h| {
                    h.table().and_then(|t| t.fde_for_address(&eh_frame, &bases, at, EhFrame::cie_from_offset).ok())
                }) {
                    Some(fde) => Ok(fde),
                    None => eh_frame.fde_for_address(&bases, at, EhFrame::cie_from_offset),
                }
            }
            None => eh_frame.fde_for_address(&bases, at, EhFrame::cie_from_offset),
        };
        let Ok(fde) = fde else { return Rule::Unknown };
        let mut ctx = Box::new(UnwindContext::new());
        let Ok(row) = fde.unwind_info_for_address(&eh_frame, &bases, &mut ctx, at) else { return Rule::Unknown };
        let ra = row.register(fde.cie().return_address_register());
        if ra == Some(RegisterRule::Undefined) {
            return Rule::Outermost;
        }
        match *row.cfa() {
            CfaRule::RegisterAndOffset { register, offset } if register == STACK_POINTER => {
                // Where the return address is: saved relative to the
                // canonical frame address (x86-64's call put it there; on
                // aarch64 the function saved its link register), or, on
                // aarch64, still in the link register if no rule moved it.
                let fp = match row.register(FRAME_POINTER) {
                    Some(RegisterRule::Offset(o)) => Some(o),
                    _ => None,
                };
                match ra {
                    Some(RegisterRule::Offset(ra)) => Rule::Frameless { cfa: offset, ra, fp },
                    None | Some(RegisterRule::SameValue) if cfg!(target_arch = "aarch64") => {
                        Rule::LinkRegister { cfa: offset, fp }
                    }
                    _ => Rule::Unknown,
                }
            }
            CfaRule::RegisterAndOffset { register, offset } if register == FRAME_POINTER => {
                Rule::Framed { cfa: offset }
            }
            _ => Rule::Unknown,
        }
    }
}

/// A file by its identity: device and inode, as maps prints them.
type FileKey = ((u32, u32), u64);

/// How often the mappings are read again while stacks are unwound: a
/// library closed and another opened in its place change no address the
/// lookups miss.
const REFRESH_EVERY: Duration = Duration::from_secs(1);

/// The rules of the functions of one process, from the files it maps. The
/// files' rules are kept by the files' identity, and both they and the rules
/// of each address are dropped with the mappings: a library loaded where a
/// closed one lay gets its own.
pub struct Unwinder {
    pid: u32,
    maps: Vec<Mapping>,
    files: HashMap<FileKey, Option<Arc<FileCfi>>>,
    rules: FastMap<u64, Rule>,
    refreshed: Option<Instant>,
    /// The process has ended: its mappings are not read again.
    frozen: bool,
}

impl Unwinder {
    pub fn new(pid: u32) -> Unwinder {
        Unwinder {
            pid,
            maps: Vec::new(),
            files: HashMap::new(),
            rules: FastMap::default(),
            refreshed: None,
            frozen: false,
        }
    }

    /// The process has ended, and its pid may name another process by now: its
    /// stacks are unwound with the mappings last read, and the files they name,
    /// opened by their paths as the very files mapped (see
    /// `mapped::open_here`).
    pub fn freeze(&mut self) {
        self.frozen = true;
    }

    /// As [`Unwinder::new`], with the process's mappings read now, while it
    /// runs: its stacks can then be unwound after it has ended, from the
    /// files themselves.
    pub fn with_maps(pid: u32) -> Unwinder {
        let mut u = Unwinder::new(pid);
        u.refresh();
        u
    }

    /// As [`walk`], with the rules of this process's files.
    pub fn walk(&mut self, frames: &[u64], window: Window<'_>) -> Vec<u64> {
        if self.refreshed.is_some_and(|t| t.elapsed() >= REFRESH_EVERY) {
            self.refresh();
        }
        // Each frame is where a call returns to, and the rule is that of the call. A
        // call that never returns can be the end of its function: what comes after it
        // is another one.
        walk(frames, window, |ip| self.rule(ip.saturating_sub(1)))
    }

    /// How the function at `ip` of the process keeps its frame there.
    pub fn rule(&mut self, ip: u64) -> Rule {
        if let Some(&r) = self.rules.get(&ip) {
            return r;
        }
        let r = self.lookup(ip).unwrap_or(Rule::Unknown);
        self.rules.insert(ip, r);
        r
    }

    fn lookup(&mut self, ip: u64) -> Option<Rule> {
        let m = match self.mapping(ip) {
            Some(m) => m,
            None => {
                self.refresh();
                self.mapping(ip)?
            }
        };
        let key = (m.dev, m.inode);
        if !self.files.contains_key(&key) {
            // Once the process has ended, by the file's path alone: its pid
            // may name another process.
            let file = match self.frozen {
                false => mapped::open(self.pid, &m, mapped::MAX_FILE_BYTES),
                true => mapped::open_here(&m, mapped::MAX_FILE_BYTES),
            };
            let data = file.and_then(|f| f.read()).ok();
            let cfi = data.and_then(FileCfi::parse).map(Arc::new);
            self.files.insert(key, cfi);
        }
        let cfi = self.files.get(&key)?.as_ref()?;
        Some(cfi.rule(cfi.vaddr(ip - m.start + m.offset)?))
    }

    fn mapping(&self, ip: u64) -> Option<Mapping> {
        self.maps.iter().find(|m| (m.start..m.end).contains(&ip)).cloned()
    }

    /// Reads the mappings again (as bytes: a path need not be UTF-8). Rules
    /// of mappings that changed are dropped, and files no longer mapped,
    /// including those that could not be read. A process that has ended
    /// keeps the mappings last read.
    fn refresh(&mut self) {
        self.refreshed = Some(Instant::now());
        if self.frozen {
            return;
        }
        let Ok(maps) = mapped::read(self.pid) else { return };
        let maps: Vec<Mapping> = maps.into_iter().filter(Mapping::is_file).collect();
        if maps != self.maps {
            self.rules.clear();
            self.files.retain(|&(dev, inode), _| maps.iter().any(|m| (m.dev, m.inode) == (dev, inode)));
            self.maps = maps;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stack: malloc returned into operator new at 0x100 (no frame
    /// pointer: its return address 8 bytes up), which was called from
    /// _M_construct at 0x200 (no frame pointer, 24 more bytes, its caller's
    /// frame pointer saved 16 below its canonical frame address), called
    /// from make_string at 0x300, which keeps a frame pointer. At 0x400 and
    /// 0x500 is code without call frame information, and 0x600 is where the
    /// program starts.
    fn rules(ip: u64) -> Rule {
        match ip {
            0x100 => Rule::Frameless { cfa: 16, ra: -8, fp: None },
            0x200 => Rule::Frameless { cfa: 32, ra: -8, fp: Some(-16) },
            0x300 => Rule::Framed { cfa: 16 },
            0x600 => Rule::Outermost,
            _ => Rule::Unknown,
        }
    }

    /// Where the stack pointer is in these tests.
    const SP: u64 = 0x7000;

    /// The address of the word `n` above the stack pointer.
    fn at(n: u64) -> u64 {
        SP + 8 * n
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
        let from = |fp| walk(&frames, Window { sp: SP, fp, words: &words }, rules);
        assert_eq!(from(0xbeef), [0x100, 0x200, 0x300, 0x400, 0x500]);
        // The frame pointer register was not make_string's any more: the
        // kernel's chain started elsewhere, and is left out.
        assert_eq!(from(0xdead), [0x100, 0x200, 0x300]);
    }

    /// Through functions that keep a frame pointer, and code that nothing is
    /// known of, the kernel's walk holds.
    #[test]
    fn a_stack_with_frame_pointers_is_as_the_kernel_walked_it() {
        let from = |frames: &[u64], fp| walk(frames, Window { sp: SP, fp, words: &[0; 4] }, rules);
        assert_eq!(from(&[0x300, 0x400, 0x300, 0x500], 0xbeef), [0x300, 0x400, 0x300, 0x500]);
        assert_eq!(from(&[0x400], 0), [0x400]);
        assert_eq!(from(&[], 0), [0; 0]);
        // Nothing called the start of a program, whatever the register held.
        assert_eq!(from(&[0x300, 0x600, 0x500], 0xbeef), [0x300, 0x600]);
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
        let stack = |words: &[u64]| walk(&[0x300, 0x200, 0x999], Window { sp: SP, fp: at(2), words }, rules);
        assert_eq!(stack(&words), [0x300, 0x200, 0x300, 0x600]);
        // As far as the window reaches; never on to what follows in the
        // kernel's walk, which did not call it.
        assert_eq!(stack(&words[..8]), [0x300, 0x200, 0x300]);
        assert_eq!(stack(&words[..4]), [0x300, 0x200]);
        assert_eq!(stack(&[]), [0x300, 0x200]);
    }

    #[test]
    fn a_walk_that_leaves_the_window_keeps_what_it_found() {
        // _M_construct's return address would be beyond these four words.
        let words = [7, 0x200, 0, 0];
        assert_eq!(walk(&[0x100, 0x400], Window { sp: SP, fp: 0, words: &words }, rules), [0x100, 0x200]);
        // Nor is anything read where the stack pointer is not known.
        assert_eq!(walk(&[0x100, 0x400], Window { sp: 0, fp: 0, words: &words }, rules), [0x100]);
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
        assert_eq!(walk(&frames, Window { sp: SP, fp: SP, words: &words }, rules)[..3], [0x100, 0x200, 0x300]);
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
    }
}
