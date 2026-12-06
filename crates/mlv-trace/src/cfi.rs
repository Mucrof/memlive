//! Unwinding, after the fact, the frames that keep no frame pointer at the
//! top of an allocation's stack.
//!
//! The kernel walks stacks through frame pointers. A library built without
//! them (Fedora's libstdc++) breaks that walk between the code that
//! allocated and malloc: `operator new` (see [`crate::frameless`]), and also
//! functions such as std::string's out-of-line constructor, which call it.
//! When such a library is mapped, the return probe sends, with each
//! allocation, the stack above the stack pointer and the frame pointer
//! register (`AllocWindowRecord`). This module unwinds those frames with the
//! call frame information (`.eh_frame`) of the files mapped there: at each
//! return address, where the function's return address is relative to the
//! stack pointer, and where it saved its caller's frame pointer, if it did.
//! Where the walk reaches a function that keeps a frame pointer, the
//! kernel's chain takes over, if the frame pointer register still held that
//! function's frame, which the saved value tells. The registers are the
//! machine's: rsp and rbp on x86-64, sp and x29 on aarch64, where the
//! return address is the link register's value that the function saved.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use gimli::{BaseAddresses, CfaRule, EhFrame, EhFrameHdr, LittleEndian, RegisterRule, UnwindContext, UnwindSection};
use mlv_proc::mapped::{self, Mapping};
use object::{Object, ObjectSection, ObjectSegment};

/// The stack pointer and the frame pointer in the machine's call frame
/// information.
#[cfg(not(target_arch = "aarch64"))]
pub(crate) const STACK_POINTER: gimli::Register = gimli::X86_64::RSP;
#[cfg(not(target_arch = "aarch64"))]
pub(crate) const FRAME_POINTER: gimli::Register = gimli::X86_64::RBP;
#[cfg(target_arch = "aarch64")]
pub(crate) const STACK_POINTER: gimli::Register = gimli::AArch64::SP;
#[cfg(target_arch = "aarch64")]
pub(crate) const FRAME_POINTER: gimli::Register = gimli::AArch64::X29;

/// A return address read from a program's stack, without the signature
/// that pointer authentication puts in its top bits on aarch64: `xpaclri`
/// strips it as the machine's settings say, and does nothing on a processor
/// without the feature. Other machines' return addresses come as they are.
pub fn strip_signature(ret: u64) -> u64 {
    #[cfg(target_arch = "aarch64")]
    let ret = {
        let stripped: u64;
        // SAFETY: moves a value through x30, which is declared clobbered.
        unsafe {
            core::arch::asm!("mov x30, {r}", "xpaclri", "mov {s}, x30", r = in(reg) ret, s = out(reg) stripped,
                out("x30") _, options(nomem, nostack, preserves_flags))
        };
        stripped
    };
    ret
}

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

/// The frames of an allocation's stack, from the kernel's walk (`frames`,
/// the first being the return address into malloc's caller), the stack
/// above the stack pointer at that return (`window`) and the frame pointer
/// register then (`bp`), with `rule` telling how each function keeps its
/// frame. None when the first function keeps a frame pointer, or nothing
/// could be unwound: the kernel's walk stands.
pub fn walk(frames: &[u64], window: &[u64], bp: u64, mut rule: impl FnMut(u64) -> Rule) -> Option<Vec<u64>> {
    let first = *frames.first()?;
    let word = |pos: i64| -> Option<u64> {
        if pos < 0 || pos % 8 != 0 {
            return None;
        }
        window.get((pos / 8) as usize).copied()
    };
    let mut out = vec![first];
    let (mut ip, mut sp, mut fp) = (first, 0i64, bp);
    let mut ended_framed = false;
    for _ in 0..16 {
        match rule(ip) {
            Rule::Frameless { cfa, ra, fp: saved } => {
                // The offsets come from the program's files: one that
                // overflows ends the walk.
                let Some(cfa) = sp.checked_add(cfa) else { break };
                if let Some(at) = saved
                    && let Some(v) = cfa.checked_add(at).and_then(word)
                {
                    fp = v;
                }
                // Beyond the window, the walk stops there.
                let Some(ret) = cfa.checked_add(ra).and_then(word).map(strip_signature).filter(|&r| r != 0) else {
                    break;
                };
                out.push(ret);
                sp = cfa;
                ip = ret;
            }
            Rule::Framed { .. } => {
                ended_framed = true;
                break;
            }
            Rule::LinkRegister { .. } | Rule::Outermost | Rule::Unknown => break,
        }
    }
    if out.len() == 1 {
        return None;
    }
    // Above, the kernel's chain holds if it started from the frame of the
    // function reached: the frame pointer the frameless functions left
    // untouched, or saved for it.
    if ended_framed && fp == bp {
        out.extend_from_slice(&frames[1..]);
    }
    Some(out)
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
    rules: HashMap<u64, Rule>,
    refreshed: Option<Instant>,
    /// The process has ended: its mappings are not read again.
    frozen: bool,
}

impl Unwinder {
    pub fn new(pid: u32) -> Unwinder {
        Unwinder { pid, maps: Vec::new(), files: HashMap::new(), rules: HashMap::new(), refreshed: None, frozen: false }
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
    pub fn walk(&mut self, frames: &[u64], window: &[u64], bp: u64) -> Option<Vec<u64>> {
        if self.refreshed.is_some_and(|t| t.elapsed() >= REFRESH_EVERY) {
            self.refresh();
        }
        walk(frames, window, bp, |ip| self.rule(ip))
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
    /// from make_string at 0x300, which keeps a frame pointer.
    fn rules(ip: u64) -> Rule {
        match ip {
            0x100 => Rule::Frameless { cfa: 16, ra: -8, fp: None },
            0x200 => Rule::Frameless { cfa: 32, ra: -8, fp: Some(-16) },
            0x300 => Rule::Framed { cfa: 16 },
            _ => Rule::Unknown,
        }
    }

    #[test]
    fn frameless_frames_are_unwound_and_the_chain_goes_on_above() {
        // Words above the stack pointer: [0] scratch, [1] return into
        // _M_construct, [2..] _M_construct's frame: [4] the saved frame
        // pointer (canonical frame address 16 + 32 = 48, minus 16 = 32),
        // [5] its return into make_string.
        let window = [7, 0x200, 0, 0, 0xbeef, 0x300, 0];
        // The kernel's walk: operator new, then make_string's caller...
        let frames = [0x100, 0x400, 0x500];
        assert_eq!(walk(&frames, &window, 0xbeef, rules), Some(vec![0x100, 0x200, 0x300, 0x400, 0x500]));
        // The frame pointer register was not make_string's any more: the
        // kernel's chain started elsewhere, and is left out.
        assert_eq!(walk(&frames, &window, 0xdead, rules), Some(vec![0x100, 0x200, 0x300]));
    }

    #[test]
    fn a_first_function_with_a_frame_pointer_changes_nothing() {
        assert_eq!(walk(&[0x300, 0x400], &[0; 4], 0, rules), None);
        assert_eq!(walk(&[0x999], &[0; 4], 0, rules), None);
    }

    #[test]
    fn a_walk_that_leaves_the_window_keeps_what_it_found() {
        // _M_construct's return address would be beyond these four words.
        let window = [7, 0x200, 0, 0];
        assert_eq!(walk(&[0x100, 0x400], &window, 0, rules), Some(vec![0x100, 0x200]));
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
