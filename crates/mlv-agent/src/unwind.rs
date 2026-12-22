//! Call stacks walked with the call frame information of the code in them
//! (`.eh_frame`), inside the program.
//!
//! # Why not frame pointers
//!
//! A walk by frame pointers needs every function on the stack to keep one.
//! Code built without them (plain `gcc -O2`, Rust's release builds, some
//! C++ libraries) uses that register for anything, and the walk then skips
//! frames or ends after the first.
//!
//! Compilers also emit call frame information, for exceptions and
//! debuggers. For each instruction of a function it says:
//!
//! - where the caller's stack pointer was: the canonical frame address
//!   (CFA), as the stack pointer or the frame pointer plus a constant;
//! - where the function saved its return address and its caller's frame
//!   pointer.
//!
//! Following it frame by frame gives the whole stack, whatever each function
//! does with its frame pointer.
//!
//! # Cost
//!
//! Finding a function's rule takes a few microseconds: the loaded object
//! that holds the address (`dl_iterate_phdr`), its binary search table
//! (`.eh_frame_hdr`), the function's entry, and the instructions that build
//! its rules. So rules are kept in a table shared by the program's threads,
//! keyed by return address. The same few hundred return addresses come back
//! on every stack, so after the first calls a frame costs a lookup in that
//! table and two reads of the stack.
//!
//! # What is followed
//!
//! The rules followed are those compilers emit where a function makes a
//! call: the CFA is the stack pointer or the frame pointer plus a constant,
//! and the return address and the caller's frame pointer are saved at
//! constant distances from it, or the frame pointer is left as it was.
//! Anything else (expressions, which signal frames and some hand-written
//! code use) ends the walk rather than guessing.
//!
//! An address that no loaded object holds (code made at run time) is
//! stepped over by its frame pointer on x86-64, where such code keeps one,
//! as the walk by frame pointers would. On aarch64 the walk ends there.
//!
//! # Libraries closed
//!
//! A library closed and another loaded where it was would make the rules
//! kept for its addresses wrong. The agent forgets them all when the program
//! calls `dlclose`, and when the dynamic loader's counts of the objects it
//! loaded and unloaded have changed since the last rule found. The latter
//! also catches the libraries the C library closes itself.
//!
//! # Safety
//!
//! Every word read lies above the walk's own stack pointer, and only as far up
//! as the stack can be read (module `reach`), as for the walk by frame
//! pointers: a wrong rule gives wrong frames, never a bad memory access.
//!
//! Nothing here allocates or takes a lock, apart from `dl_iterate_phdr`'s lock
//! on a rule not yet known. The C runtime's own unwinder takes it in the same
//! way, and the rule is read under it, so that its object stays loaded.

use core::ffi::{c_int, c_void};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use gimli::{
    BaseAddresses, CfaRule, EhFrame, EhFrameHdr, NativeEndian, Pointer, ReaderOffset, Register, RegisterRule,
    UnwindContext, UnwindContextStorage, UnwindSection, UnwindTableRow,
};
use mlv_ebpf_common::agent::MAX_FRAMES;
use mlv_ebpf_common::arch::native;

use crate::reach::{OwnStack, Reach};

/// The stack pointer and the frame pointer in the machine's call frame
/// information.
pub(crate) const SP: Register = Register(native::DWARF_STACK_POINTER);
const FP: Register = Register(native::DWARF_FRAME_POINTER);

/// How a function keeps its frame at one of its instructions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rule {
    /// The CFA is the frame pointer (`from_fp`) or the stack pointer plus
    /// `cfa`; the return address is saved at the CFA plus `ra`, and the
    /// caller's frame pointer at the CFA plus `fp` if the function saved
    /// it (otherwise the register still holds it).
    Frame { from_fp: bool, cfa: i32, ra: i32, fp: Option<i32> },
    /// The outermost frame, whose return address is undefined (`_start`,
    /// a thread's start), or a signal frame, whose caller's registers lie
    /// in the signal's context: the walk ends.
    End,
    /// An address in no loaded object: code made at run time.
    Outside,
    /// A rule this walk does not follow, or no rule: the walk ends.
    Unknown,
}

const KIND_FRAME: u64 = 1;
const KIND_END: u64 = 2;
const KIND_OUTSIDE: u64 = 3;
const KIND_UNKNOWN: u64 = 4;

impl Rule {
    /// The rule in one word, for the table: the kind in bits 0 to 2 (0
    /// never is one), whether the CFA comes from the frame pointer in bit 3
    /// and whether the frame pointer is saved in bit 4, the distances of
    /// the return address and of the saved frame pointer in words, as
    /// 12-bit numbers, in bits 8 to 19 and 20 to 31, and the CFA's offset
    /// in bits 32 to 63. A frame whose numbers do not fit is `Unknown`.
    fn pack(self) -> u64 {
        let word = |v: i32| (v % 8 == 0 && (-2048..2048).contains(&(v / 8))).then_some((v / 8) as u64 & 0xfff);
        match self {
            Rule::Frame { from_fp, cfa, ra, fp } => {
                let (Some(ra), Some(fp_word)) = (word(ra), word(fp.unwrap_or(0))) else {
                    return KIND_UNKNOWN;
                };
                KIND_FRAME
                    | (from_fp as u64) << 3
                    | (fp.is_some() as u64) << 4
                    | ra << 8
                    | fp_word << 20
                    | (cfa as u32 as u64) << 32
            }
            Rule::End => KIND_END,
            Rule::Outside => KIND_OUTSIDE,
            Rule::Unknown => KIND_UNKNOWN,
        }
    }

    fn unpack(v: u64) -> Option<Rule> {
        let signed = |bits: u64| (((bits as i32) << 20) >> 20) * 8;
        match v & 7 {
            KIND_FRAME => Some(Rule::Frame {
                from_fp: v & 1 << 3 != 0,
                cfa: (v >> 32) as u32 as i32,
                ra: signed(v >> 8 & 0xfff),
                fp: (v & 1 << 4 != 0).then(|| signed(v >> 20 & 0xfff)),
            }),
            KIND_END => Some(Rule::End),
            KIND_OUTSIDE => Some(Rule::Outside),
            KIND_UNKNOWN => Some(Rule::Unknown),
            _ => None,
        }
    }
}

// ----- the table of rules ------------------------------------------------------

/// Entries of the table: 16 bytes each, 256 KiB in all, for a few thousand
/// return addresses at most a quarter full.
const BITS: u32 = 14;
const ENTRIES: usize = 1 << BITS;
/// Entries looked at for one address before giving up: a rule that finds
/// no room is not kept, only found again next time.
const PROBES: usize = 8;
/// The key of an entry being written.
const CLAIMED: u64 = 1;

#[repr(C)]
struct Entry {
    /// The address with the generation in its top byte, 0 when empty.
    key: AtomicU64,
    rule: AtomicU64,
}

/// The table, in memory of the program's own (0: not made).
static TABLE: AtomicUsize = AtomicUsize::new(0);
/// Bumped when a library is closed: rules found before then may describe
/// code that is no longer at their addresses. Keys carry it.
static GENERATION: AtomicU64 = AtomicU64::new(0);
/// The objects the dynamic loader had loaded plus those it had unloaded
/// when the latest rule was found (0 before the first): a change means
/// forgetting.
static LOADS: AtomicU64 = AtomicU64::new(0);

/// Makes the table: a private mapping of a memory file named after the
/// agent, so that memlive counts it as its own, not the program's (as it
/// does the rings). The kernel would end a program whose limit of the size of
/// a file is smaller (SIGXFSZ): its table has no file, and counts as the
/// program's. After a fork the child has a copy, which holds for its
/// code, the same until it executes another program. Returns whether the
/// table is there.
pub(crate) unsafe fn init() -> bool {
    if TABLE.load(Ordering::Acquire) != 0 {
        return true;
    }
    let len = ENTRIES * size_of::<Entry>();
    let mut limit: libc::rlimit = core::mem::zeroed();
    let fd = if libc::getrlimit(libc::RLIMIT_FSIZE, &mut limit) == 0 && limit.rlim_cur >= len as libc::rlim_t {
        libc::syscall(libc::SYS_memfd_create, c"memlive-agent-unwind".as_ptr(), libc::MFD_CLOEXEC) as c_int
    } else {
        -1
    };
    let mut table = libc::MAP_FAILED;
    if fd >= 0 {
        if libc::ftruncate(fd, len as libc::off_t) == 0 {
            table = crate::sys_mmap(
                core::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE,
                fd,
                0,
            );
        }
        libc::close(fd);
    }
    if table == libc::MAP_FAILED {
        let anon = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
        table = crate::sys_mmap(core::ptr::null_mut(), len, libc::PROT_READ | libc::PROT_WRITE, anon, -1, 0);
    }
    if table == libc::MAP_FAILED {
        return false;
    }
    TABLE.store(table as usize, Ordering::Release);
    true
}

fn entries() -> Option<&'static [Entry]> {
    let at = TABLE.load(Ordering::Acquire);
    // SAFETY: the table, once made, stays mapped for the program's life.
    (at != 0).then(|| unsafe { core::slice::from_raw_parts(at as *const Entry, ENTRIES) })
}

fn slot(key: u64) -> usize {
    (key.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> (64 - BITS)) as usize
}

#[cfg(test)]
fn cached(table: &[Entry], key: u64) -> Option<Rule> {
    let mut i = slot(key);
    for _ in 0..PROBES {
        let e = &table[i];
        match e.key.load(Ordering::Acquire) {
            0 => return None,
            k if k == key => return Rule::unpack(e.rule.load(Ordering::Relaxed)),
            _ => i = (i + 1) % ENTRIES,
        }
    }
    None
}

fn keep(table: &[Entry], key: u64, rule: Rule) {
    let mut i = slot(key);
    for _ in 0..PROBES {
        let e = &table[i];
        match e.key.load(Ordering::Relaxed) {
            0 if e.key.compare_exchange(0, CLAIMED, Ordering::Acquire, Ordering::Relaxed).is_ok() => {
                e.rule.store(rule.pack(), Ordering::Relaxed);
                e.key.store(key, Ordering::Release);
                return;
            }
            k if k == key => return,
            _ => i = (i + 1) % ENTRIES,
        }
    }
}

/// Forgets every rule: called after a library was closed, since another
/// may be loaded at its addresses, and after one was opened, which may lie
/// where code made at run time was. An entry being written meanwhile keeps
/// the old generation in its key, which no lookup asks for any more.
pub(crate) fn forget() {
    GENERATION.fetch_add(1, Ordering::AcqRel);
    if let Some(table) = entries() {
        for e in table {
            e.key.store(0, Ordering::Relaxed);
        }
    }
}

/// The rule at `at`, as the table's word: from the table, or found and
/// kept.
#[inline(always)]
unsafe fn rule_word(table: &[Entry], at: u64, generation: u64) -> u64 {
    let key = at & ((1 << 56) - 1) | generation << 56;
    let mut i = slot(key);
    for _ in 0..PROBES {
        // SAFETY: `i` is masked to the table's length.
        let e = unsafe { table.get_unchecked(i) };
        let k = e.key.load(Ordering::Acquire);
        if k == key {
            return e.rule.load(Ordering::Relaxed);
        }
        if k == 0 {
            break;
        }
        i = (i + 1) & (ENTRIES - 1);
    }
    found(table, at)
}

/// A rule not in the table yet: found and kept, under the generation that
/// finding it may have started.
#[cold]
#[inline(never)]
unsafe fn found(table: &[Entry], at: u64) -> u64 {
    let r = find(at);
    keep(table, at & ((1 << 56) - 1) | GENERATION.load(Ordering::Acquire) << 56, r);
    r.pack()
}

// ----- finding a rule ----------------------------------------------------------

/// Room for the register rules of one row: the few a function saves, on
/// either machine (gimli's own default holds 192, on the heap).
pub(crate) struct Store;

impl<T: ReaderOffset> UnwindContextStorage<T> for Store {
    type Rules = [(Register, RegisterRule<T>); 32];
    type Stack = [UnwindTableRow<T, Self>; 2];
}

/// What `dl_iterate_phdr` finds for an address: the rule there, read while
/// the loader's lock keeps the object that holds it loaded (`Outside` if
/// none does), and the objects loaded plus those unloaded so far.
struct Search {
    at: u64,
    rule: Rule,
    loads: u64,
}

unsafe extern "C" fn each_object(info: *mut libc::dl_phdr_info, size: usize, data: *mut c_void) -> c_int {
    let s = &mut *(data as *mut Search);
    let info = &*info;
    // glibc counts them in fields after those every C library fills.
    if size >= core::mem::offset_of!(libc::dl_phdr_info, dlpi_subs) + 8 {
        s.loads = info.dlpi_adds.wrapping_add(info.dlpi_subs);
    }
    if info.dlpi_phdr.is_null() {
        return 0;
    }
    let base = info.dlpi_addr;
    let phdrs = core::slice::from_raw_parts(info.dlpi_phdr, info.dlpi_phnum as usize);
    let span = |p: &libc::Elf64_Phdr| base.wrapping_add(p.p_vaddr)..base.wrapping_add(p.p_vaddr + p.p_memsz);
    if !phdrs.iter().any(|p| p.p_type == libc::PT_LOAD && span(p).contains(&s.at)) {
        return 0;
    }
    s.rule = rule_in(s.at, base, phdrs);
    1
}

/// Finds the rule at the address `at`.
unsafe fn find(at: u64) -> Rule {
    let mut s = Search { at, rule: Rule::Outside, loads: 0 };
    libc::dl_iterate_phdr(Some(each_object), &mut s as *mut Search as *mut c_void);
    // The first rule found has nothing to forget: emptying the table then
    // would only touch all its pages.
    let before = LOADS.swap(s.loads, Ordering::Relaxed);
    if before != 0 && before != s.loads {
        forget();
    }
    s.rule
}

/// The rule at the address `at` from the call frame information of the
/// loaded object at `base` whose program headers are `phdrs`, which holds
/// it.
unsafe fn rule_in(at: u64, base: u64, phdrs: &[libc::Elf64_Phdr]) -> Rule {
    with_row(at, base, phdrs, |row, ra_register, signal| if signal { Rule::End } else { convert(row, ra_register) })
        .unwrap_or(Rule::Unknown)
}

/// What `f` makes of the row of call frame information at the address `at`,
/// of the register that holds the return address there, and of whether the
/// code is a signal's trampoline. The row is that of the loaded object at
/// `base` whose program headers are `phdrs`, which holds the address; `None`
/// if it has none there.
pub(crate) unsafe fn with_row<T>(
    at: u64,
    base: u64,
    phdrs: &[libc::Elf64_Phdr],
    f: impl FnOnce(&UnwindTableRow<usize, Store>, Register, bool) -> T,
) -> Option<T> {
    let hdr = phdrs.iter().find(|p| p.p_type == libc::PT_GNU_EH_FRAME && p.p_memsz != 0)?;
    let hdr_at = base.wrapping_add(hdr.p_vaddr);
    // SAFETY: the segment is loaded, hence mapped and readable, for as long
    // as the object is; the slices bound every read gimli makes.
    let hdr_bytes = core::slice::from_raw_parts(hdr_at as *const u8, hdr.p_memsz as usize);
    let bases = BaseAddresses::default().set_eh_frame_hdr(hdr_at);
    let hdr = EhFrameHdr::new(hdr_bytes, NativeEndian).parse(&bases, 8).ok()?;
    let Pointer::Direct(eh_at) = hdr.eh_frame_ptr() else { return None };
    // `.eh_frame` up to the end of the segment that holds it: its own length
    // is not recorded anywhere loaded, and reads go only where the binary
    // search table points.
    let span = |p: &libc::Elf64_Phdr| base.wrapping_add(p.p_vaddr)..base.wrapping_add(p.p_vaddr + p.p_memsz);
    let end = phdrs.iter().filter(|p| p.p_type == libc::PT_LOAD).map(span).find(|r| r.contains(&eh_at))?;
    let eh_bytes = core::slice::from_raw_parts(eh_at as *const u8, (end.end - eh_at) as usize);
    #[allow(unused_mut)]
    let mut eh_frame = EhFrame::new(eh_bytes, NativeEndian);
    // Code signed with pointer authentication marks it in its call frame
    // information with an instruction of the machine's own.
    #[cfg(target_arch = "aarch64")]
    eh_frame.set_vendor(gimli::Vendor::AArch64);
    let bases = bases.set_eh_frame(eh_at);
    let fde = hdr.table()?.fde_for_address(&eh_frame, &bases, at, EhFrame::cie_from_offset).ok()?;
    let mut ctx = UnwindContext::<usize, Store>::new_in();
    let row = fde.unwind_info_for_address(&eh_frame, &bases, &mut ctx, at).ok()?;
    Some(f(row, fde.cie().return_address_register(), fde.cie().is_signal_trampoline()))
}

/// The rule of a row of call frame information, if this walk follows it.
fn convert<S: UnwindContextStorage<usize>>(row: &UnwindTableRow<usize, S>, ra_register: Register) -> Rule {
    let (from_fp, cfa) = match *row.cfa() {
        CfaRule::RegisterAndOffset { register, offset } if register == SP => (false, offset),
        CfaRule::RegisterAndOffset { register, offset } if register == FP => (true, offset),
        _ => return Rule::Unknown,
    };
    let Ok(cfa) = i32::try_from(cfa) else { return Rule::Unknown };
    // A return address that is not saved is undefined (the outermost
    // frame) or, on aarch64, still in the link register, which only the
    // innermost frame can do: either way nothing above can be found.
    let ra = match row.register(ra_register) {
        Some(RegisterRule::Offset(o)) => o,
        None | Some(RegisterRule::Undefined) => return Rule::End,
        _ => return Rule::Unknown,
    };
    let fp = match row.register(FP) {
        Some(RegisterRule::Offset(o)) => Some(o),
        None | Some(RegisterRule::SameValue) => None,
        _ => return Rule::Unknown,
    };
    let (Ok(ra), Ok(fp)) = (i32::try_from(ra), fp.map(i32::try_from).transpose()) else { return Rule::Unknown };
    let rule = Rule::Frame { from_fp, cfa, ra, fp };
    // The table holds what fits in a word, as most frames do.
    if Rule::unpack(rule.pack()) == Some(rule) { rule } else { Rule::Unknown }
}

// ----- the walk ----------------------------------------------------------------

/// Frames of the agent's own between the walk and the function the program
/// called (the wrapper of malloc, free or another), at most.
const AGENT_FRAMES: usize = 8;

/// This function's program counter, stack pointer and frame pointer, at
/// one instruction of its body.
#[cfg(any(test, target_arch = "aarch64"))]
#[inline(always)]
fn registers() -> (u64, u64, u64) {
    let (pc, sp, fp): (u64, u64, u64);
    // SAFETY: reads registers.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("lea {pc}, [rip]", "mov {sp}, rsp", "mov {fp}, rbp", pc = out(reg) pc, sp = out(reg) sp,
            fp = out(reg) fp, options(nomem, nostack, preserves_flags))
    };
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("adr {pc}, .", "mov {sp}, sp", "mov {fp}, x29", pc = out(reg) pc, sp = out(reg) sp,
            fp = out(reg) fp, options(nomem, nostack, preserves_flags))
    };
    (pc, sp, fp)
}

/// Return addresses, innermost first, of the call into the agent's
/// function whose frame record is at `fp` (a wrapper of malloc, free or
/// another, built with frame pointers) and of the calls above it, at most
/// `max`, into `out`; `own` is the thread's own stack. Returns 0 when the walk
/// could not be made (no table) or did not reach the wrapper's caller: the
/// caller then walks by frame pointers.
///
/// On x86-64 a function with a frame pointer always lays its frame out
/// the same way: the record holds its caller's frame pointer, then its
/// return address, and its caller's stack pointer is just above the
/// record. The walk starts there. On aarch64 the record may lie anywhere
/// in the frame, so the walk starts in this function and goes through
/// the agent's own frames, which have call frame information as any code
/// does, up to the wrapper's return address.
#[inline(always)]
pub(crate) unsafe fn walk(fp: usize, own: &OwnStack, out: &mut [u64; MAX_FRAMES], max: usize) -> usize {
    #[cfg(target_arch = "x86_64")]
    {
        let Some(table) = entries() else { return 0 };
        if max == 0 {
            return 0;
        }
        let stack = own.from(crate::stack_pointer(), fp + 8);
        let fp = fp as u64;
        // SAFETY: the wrapper's own frame record, on this thread's stack.
        let (caller_fp, ret) = unsafe { (*(fp as *const u64), *((fp + 8) as *const u64)) };
        out[0] = ret;
        1 + frames(table, (ret, fp + 16, caller_fp), true, &stack, 0, &mut out[1..], max - 1)
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: the wrapper's own frame record, on this thread's stack.
        let first = native::strip_signature(unsafe { *((fp + 8) as *const u64) });
        walk_here(first, own, out, max)
    }
}

/// As [`walk`], from this function itself: the frames above it are walked
/// until the return address `first` comes up (with `first` 0, from this
/// function's caller on), and recorded from there.
#[cfg(any(test, target_arch = "aarch64"))]
#[inline(never)]
pub(crate) unsafe fn walk_here(first: u64, own: &OwnStack, out: &mut [u64; MAX_FRAMES], max: usize) -> usize {
    let Some(table) = entries() else { return 0 };
    let (pc, sp, fp) = registers();
    frames(table, (pc, sp, fp), false, &own.from(sp as usize, sp as usize), first, out, max.min(MAX_FRAMES))
}

/// The walk itself, from the frame where the program counter, stack
/// pointer and frame pointer are `regs` (the program counter is a return
/// address if `returned`), reading only what `stack` allows: return
/// addresses into `out`, at most `max`, from the one equal to `first` on
/// (from the first if `first` is 0). Returns how many, or 0 if `first`
/// never came up.
#[inline(always)]
unsafe fn frames(
    table: &[Entry],
    regs: (u64, u64, u64),
    mut returned: bool,
    stack: &Reach,
    first: u64,
    out: &mut [u64],
    max: usize,
) -> usize {
    let (mut pc, mut sp, mut fp) = regs;
    let max = max.min(out.len());
    let generation = GENERATION.load(Ordering::Acquire);
    let mut started = first == 0;
    let mut n = 0;
    let read = |at: u64| stack.word(at);
    for _ in 0..max + AGENT_FRAMES {
        if n == max {
            break;
        }
        // A return address is the instruction after the call, which may
        // belong to the next function, or to another row: the call itself
        // is one byte earlier.
        let at = if returned { pc.wrapping_sub(1) } else { pc };
        let v = rule_word(table, at, generation);
        let (cfa, ra, caller_fp) = if v & 7 == KIND_FRAME {
            // The fields of `Rule::pack`, read straight from the word.
            let cfa = if v & 1 << 3 != 0 { fp } else { sp }.wrapping_add((v >> 32) as i32 as i64 as u64);
            let Some(ra) = read(cfa.wrapping_add((((v << 44) as i64 >> 52) << 3) as u64)) else { break };
            let caller_fp = if v & 1 << 4 != 0 {
                let Some(saved) = read(cfa.wrapping_add((((v << 32) as i64 >> 52) << 3) as u64)) else { break };
                saved
            } else {
                fp
            };
            (cfa, ra, caller_fp)
        } else if cfg!(target_arch = "x86_64") && v & 7 == KIND_OUTSIDE {
            // Code made at run time keeps a frame pointer, or nothing can
            // walk it: its frame record holds the caller's frame pointer
            // and the return address, and the caller's stack pointer is
            // just above it.
            let (Some(saved), Some(ra)) = (read(fp), read(fp.wrapping_add(8))) else { break };
            (fp + 16, ra, saved)
        } else {
            break;
        };
        // Each frame lies above the one it called.
        if cfa <= sp {
            break;
        }
        (pc, sp, fp, returned) = (native::strip_signature(ra), cfa, caller_fp, true);
        if pc == 0 {
            break;
        }
        if !started {
            if pc != first {
                continue;
            }
            started = true;
        }
        out[n] = pc;
        n += 1;
    }
    if started { n } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_survive_the_table_word() {
        let rules = [
            Rule::Frame { from_fp: false, cfa: 8, ra: -8, fp: None },
            Rule::Frame { from_fp: true, cfa: 16, ra: -8, fp: Some(-16) },
            Rule::Frame { from_fp: false, cfa: 1 << 20, ra: -8, fp: Some(-48) },
            Rule::Frame { from_fp: true, cfa: -32, ra: 8, fp: Some(0) },
            Rule::Frame { from_fp: false, cfa: 64, ra: -16376, fp: Some(16368) },
            Rule::End,
            Rule::Outside,
            Rule::Unknown,
        ];
        for r in rules {
            assert_eq!(Rule::unpack(r.pack()), Some(r), "{r:?}");
        }
        // Offsets that are not whole words, or too far, do not fit.
        assert_eq!(Rule::unpack(Rule::Frame { from_fp: false, cfa: 8, ra: -4, fp: None }.pack()), Some(Rule::Unknown));
        let far = Rule::Frame { from_fp: false, cfa: 8, ra: -8, fp: Some(-1 << 15) };
        assert_eq!(Rule::unpack(far.pack()), Some(Rule::Unknown));
        assert_eq!(Rule::unpack(0), None);
    }

    #[test]
    fn the_table_keeps_rules_by_address_and_generation() {
        let table: Vec<Entry> =
            (0..ENTRIES).map(|_| Entry { key: AtomicU64::new(0), rule: AtomicU64::new(0) }).collect();
        let r = Rule::Frame { from_fp: false, cfa: 24, ra: -8, fp: None };
        let key = |at: u64, generation: u64| at | generation << 56;
        assert_eq!(cached(&table, key(0x1234, 0)), None);
        keep(&table, key(0x1234, 0), r);
        assert_eq!(cached(&table, key(0x1234, 0)), Some(r));
        assert_eq!(cached(&table, key(0x1234, 1)), None, "another generation");
        // Addresses that share a slot take the next ones.
        let crowd: Vec<u64> =
            (1..1 << 20).map(|a| a * 16).filter(|&a| slot(a) == slot(key(0x1234, 0))).take(4).collect();
        for &a in &crowd {
            keep(&table, a, Rule::End);
        }
        for &a in &crowd {
            assert_eq!(cached(&table, a), Some(Rule::End));
        }
        assert_eq!(cached(&table, key(0x1234, 0)), Some(r));
    }

    /// Return addresses into `outer`, `middle` and `inner` in that order,
    /// whatever the frame pointers: these functions are built like the
    /// rest of the test, with or without them.
    #[inline(never)]
    fn inner(out: &mut [u64; MAX_FRAMES]) -> usize {
        let own = OwnStack::unknown();
        // SAFETY: the test's thread, which is not the main one.
        let n = unsafe {
            own.ends_at(crate::stack_top(false));
            walk_here(0, &own, out, 8)
        };
        core::hint::black_box(n)
    }

    #[inline(never)]
    fn middle(out: &mut [u64; MAX_FRAMES]) -> usize {
        core::hint::black_box(inner(out)) + core::hint::black_box(0)
    }

    #[inline(never)]
    fn outer(out: &mut [u64; MAX_FRAMES]) -> usize {
        core::hint::black_box(middle(out)) + core::hint::black_box(0)
    }

    #[test]
    fn a_walk_finds_its_callers_in_order() {
        // SAFETY: makes the table once for this test process.
        assert!(unsafe { init() });
        let mut out = [0u64; MAX_FRAMES];
        let n = outer(&mut out);
        assert!(n >= 3, "frames found: {:x?}", &out[..n]);
        // Each return address lies in the function the frame belongs to:
        // after its start, and before the next function's start, which is
        // not known here, so within a few hundred bytes.
        let (inner, middle, outer) = (inner as *const () as u64, middle as *const () as u64, outer as *const () as u64);
        let within = |ret: u64, f: u64| ret > f && ret < f + 512;
        assert!(within(out[0], inner), "{:x} in inner at {inner:x}", out[0]);
        assert!(within(out[1], middle), "{:x} in middle at {middle:x}", out[1]);
        assert!(within(out[2], outer), "{:x} in outer at {outer:x}", out[2]);
    }
}
