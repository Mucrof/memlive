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
//! Finding a function's rule takes about a microsecond: the loaded object that
//! holds the address (module `object`), then the function's entry and the
//! instructions that build its rules (module `cfi`). So rules are kept in a
//! table shared by the program's threads, keyed by return address. The same few
//! hundred return addresses come back on every stack, so after the first calls a
//! frame costs a lookup in that table and two reads of the stack.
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
//! calls `dlclose`. The C library closes some libraries itself, for conversions
//! between character sets. So the table also keeps which object the rules of
//! each part of the address space were found in ([`check_object`]): a rule to be
//! found there in another object makes it forget them too.
//!
//! Code made at run time can go, and a library be loaded there. That no object
//! holds an address is therefore asked again each time, where asking is quick.
//!
//! # Safety
//!
//! Every word read lies above the walk's own stack pointer, and only as far up
//! as the stack can be read (module `reach`), as for the walk by frame
//! pointers: a wrong rule gives wrong frames, never a bad memory access.
//!
//! Nothing here allocates or waits (with a C library older than glibc 2.35, a
//! rule not yet known takes a lock of the loader's). An object stays loaded while
//! its rules are read: one of its functions is on the stack, and will be returned
//! to.

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use mlv_ebpf_common::agent::MAX_FRAMES;
use mlv_ebpf_common::arch::native;

use crate::cfi::{self, Row, Saved};
use crate::object::{self, Object};
use crate::reach::{OwnStack, Reach};

/// The stack pointer and the frame pointer in the machine's call frame
/// information.
const SP: u16 = native::DWARF_STACK_POINTER;
const FP: u16 = native::DWARF_FRAME_POINTER;

/// How a function keeps its frame at one of its instructions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rule {
    /// The CFA is the frame pointer (`from_fp`) or the stack pointer plus
    /// `cfa`; the return address is saved at the CFA plus `ra`, and the
    /// caller's frame pointer at the CFA plus `fp` if the function saved
    /// it (otherwise the register still holds it).
    Frame { from_fp: bool, cfa: i32, ra: i32, fp: Option<i32> },
    /// The outermost frame, whose return address is undefined (`_start`,
    /// a thread's start): the walk ends.
    End,
    /// A signal frame, whose caller's registers lie in the signal's context: the
    /// walk ends.
    Signal,
    /// An address in no loaded object: code made at run time.
    Outside,
    /// A rule this walk does not follow, or no rule: the walk ends.
    Unknown,
}

const KIND_FRAME: u64 = 1;
const KIND_END: u64 = 2;
const KIND_OUTSIDE: u64 = 3;
const KIND_UNKNOWN: u64 = 4;
const KIND_SIGNAL: u64 = 5;

// The bits of a rule in the table: whether the CFA is counted from the frame pointer, whether
// the caller's frame pointer is saved, and whether the place of the return address is counted
// from the register that the CFA is counted from.
const FROM_FP: u64 = 1 << 3;
const HAS_FP: u64 = 1 << 4;
const RA_FROM_REGISTER: u64 = 1 << 5;

/// Where a distance lies in a rule: its first bit, and how many it has. Distances count
/// words of eight bytes.
type Bits = (u32, u32);
/// From the return address to the saved frame pointer.
const TO_FP: Bits = (6, 14);
/// To the return address, from the CFA or from the register.
const TO_RA: Bits = (20, 15);
/// From the register to the CFA.
const TO_CFA: Bits = (35, 29);

/// The distance in `bits` of the rule `v`, in bytes, to be added to an address.
#[inline(always)]
const fn distance(v: u64, (first, count): Bits) -> u64 {
    ((v << (64 - first - count)) as i64 >> (64 - count) << 3) as u64
}

impl Rule {
    /// The rule in one word, for the table: the kind in bits 0 to 2 (0 never is one), then the
    /// bits and the distances above. A frame whose numbers do not fit is `Unknown`.
    ///
    /// A function can have megabytes of variables. The return address is always close to one
    /// end of the frame: on x86-64 and in code of LLVM's to the CFA, and in GCC's code for
    /// aarch64, where it lies below the variables, to the stack pointer.
    fn pack(self) -> u64 {
        let put = |v: i32, (first, count): Bits| {
            let most = 1 << (count - 1);
            let fits = v % 8 == 0 && (-most..most).contains(&(v / 8));
            fits.then_some(((v / 8) as u64 & ((1 << count) - 1)) << first)
        };
        match self {
            Rule::Frame { from_fp, cfa, ra, fp } => {
                let from_register = || put(cfa.checked_add(ra)?, TO_RA).map(|ra| ra | RA_FROM_REGISTER);
                let to_fp = fp.map_or(Some(0), |fp| Some(put(fp.checked_sub(ra)?, TO_FP)? | HAS_FP));
                let (Some(cfa), Some(ra), Some(to_fp)) =
                    (put(cfa, TO_CFA), put(ra, TO_RA).or_else(from_register), to_fp)
                else {
                    return KIND_UNKNOWN;
                };
                KIND_FRAME | if from_fp { FROM_FP } else { 0 } | to_fp | ra | cfa
            }
            Rule::End => KIND_END,
            Rule::Signal => KIND_SIGNAL,
            Rule::Outside => KIND_OUTSIDE,
            Rule::Unknown => KIND_UNKNOWN,
        }
    }

    fn unpack(v: u64) -> Option<Rule> {
        match v & 7 {
            KIND_FRAME => {
                let cfa = distance(v, TO_CFA) as i32;
                let ra = distance(v, TO_RA) as i32 - if v & RA_FROM_REGISTER != 0 { cfa } else { 0 };
                let fp = (v & HAS_FP != 0).then(|| ra + distance(v, TO_FP) as i32);
                Some(Rule::Frame { from_fp: v & FROM_FP != 0, cfa, ra, fp })
            }
            KIND_END => Some(Rule::End),
            KIND_SIGNAL => Some(Rule::Signal),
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
    /// The rule there ([`Rule::pack`]), or which object ([`check_object`]).
    word: AtomicU64,
}

/// The table, in memory of the program's own (0: not made).
static TABLE: AtomicUsize = AtomicUsize::new(0);
/// Bumped when a library is closed: rules found before then may describe
/// code that is no longer at their addresses. Keys carry it, but for the
/// value [`OBJECT`].
static GENERATION: AtomicU64 = AtomicU64::new(0);
/// In place of a generation in the keys of entries that say which object is at
/// an address, not a rule.
const OBJECT: u64 = 0xff;

/// Makes the table, in memory of the agent's own ([`crate::own_memory`]). After a
/// fork the child has a copy, which holds for its code, the same until it executes
/// another program. Returns whether the table is there.
pub(crate) unsafe fn init() -> bool {
    if TABLE.load(Ordering::Acquire) == 0 {
        let table = crate::own_memory(c"memlive-agent-unwind", ENTRIES * size_of::<Entry>());
        TABLE.store(table as usize, Ordering::Release);
    }
    TABLE.load(Ordering::Acquire) != 0
}

fn entries() -> Option<&'static [Entry]> {
    let at = TABLE.load(Ordering::Acquire);
    // SAFETY: the table, once made, stays mapped for the program's life.
    (at != 0).then(|| unsafe { core::slice::from_raw_parts(at as *const Entry, ENTRIES) })
}

fn slot(key: u64) -> usize {
    (key.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> (64 - BITS)) as usize
}

/// Puts a word into the table, if there is room and none for `key` yet.
fn keep(table: &[Entry], key: u64, word: u64) {
    let mut i = slot(key);
    for _ in 0..PROBES {
        let e = &table[i];
        match e.key.load(Ordering::Relaxed) {
            0 if e.key.compare_exchange(0, CLAIMED, Ordering::Acquire, Ordering::Relaxed).is_ok() => {
                e.word.store(word, Ordering::Relaxed);
                e.key.store(key, Ordering::Release);
                return;
            }
            k if k == key => return,
            _ => i = (i + 1) % ENTRIES,
        }
    }
}

/// Forgets every rule: called after a library was closed, since another
/// may be loaded at its addresses. An entry being written meanwhile keeps the
/// old generation in its key, which no lookup asks for any more.
pub(crate) fn forget() {
    let next = |g: u64| Some((g + 1) % OBJECT);
    let _ = GENERATION.try_update(Ordering::AcqRel, Ordering::Relaxed, next);
    if let Some(table) = entries() {
        for e in table {
            e.key.store(0, Ordering::Relaxed);
        }
    }
}

/// The table's word for `key`, if it is there.
#[inline(always)]
fn word(table: &[Entry], key: u64) -> Option<u64> {
    let mut i = slot(key);
    for _ in 0..PROBES {
        // SAFETY: `i` is masked to the table's length.
        let e = unsafe { table.get_unchecked(i) };
        match e.key.load(Ordering::Acquire) {
            k if k == key => return Some(e.word.load(Ordering::Relaxed)),
            0 => return None,
            _ => i = (i + 1) & (ENTRIES - 1),
        }
    }
    None
}

/// The key of the address `at` in a generation.
fn key(at: u64, generation: u64) -> u64 {
    at & ((1 << 56) - 1) | generation << 56
}

/// The rule at `at`, as the table's word: from the table, or found and
/// kept.
#[inline(always)]
unsafe fn rule_word(table: &[Entry], at: u64, generation: u64) -> u64 {
    match word(table, key(at, generation)) {
        Some(v) => v,
        None => found(table, at),
    }
}

/// A rule not in the table yet: found and kept, under the generation that
/// finding it may have started.
#[cold]
#[inline(never)]
unsafe fn found(table: &[Entry], at: u64) -> u64 {
    let object = object::at(at);
    let rule = match &object {
        Some(o) => rule_in(at, o),
        None => Rule::Outside,
    };
    if let Some(o) = &object {
        check_object(table, at, o);
    }
    if object.is_some() || !object::is_quick() {
        keep(table, key(at, GENERATION.load(Ordering::Acquire)), rule.pack());
    }
    rule.pack()
}

// ----- finding a rule ----------------------------------------------------------

/// The part of the address space for which one entry says which object is there:
/// the smallest page that a machine has. Objects are mapped in whole pages, but
/// two small ones often lie within a few pages of each other. Were a part any
/// larger, a stack through both would have each lookup in one forget the rules
/// of the other, at every allocation.
const PART: u64 = 1 << 12;

/// Forgets every rule if those of the addresses around `at` were found in another
/// object than `object`, which is there now.
fn check_object(table: &[Entry], at: u64, object: &Object) {
    let around = key(at & !(PART - 1), OBJECT);
    let now = identity(object);
    match word(table, around) {
        Some(then) if then == now => return,
        Some(_) => forget(),
        None => {}
    }
    keep(table, around, now);
}

/// A number that tells `object` from others.
fn identity(object: &Object) -> u64 {
    [object.start, object.end, object.frames.map_or(0, |frames| frames.header), object.kept_at]
        .iter()
        .fold(0, |h: u64, &v| (h.rotate_left(5) ^ v).wrapping_mul(0x517c_c1b7_2722_0a95))
}

/// The rule at the address `at` from the call frame information of `object`,
/// which holds it.
unsafe fn rule_in(at: u64, object: &Object) -> Rule {
    let Some(frames) = object.frames else { return Rule::Unknown };
    match cfi::frame_at(at, frames.header, frames.end, &[native::DWARF_RETURN_ADDRESS, FP]) {
        Some(frame) if frame.signal => Rule::Signal,
        Some(frame) => rule_of(&frame.row),
        None => Rule::Unknown,
    }
}

/// The rule of a row of call frame information, if this walk follows it.
fn rule_of(row: &Row<2>) -> Rule {
    let (from_fp, cfa) = match row.cfa {
        Some((SP, offset)) => (false, offset),
        Some((FP, offset)) => (true, offset),
        _ => return Rule::Unknown,
    };
    let [ra, fp] = row.saved;
    // A return address that is not saved is undefined (the outermost
    // frame) or, on aarch64, still in the link register, which only the
    // innermost frame can do: either way nothing above can be found.
    let ra = match ra {
        Saved::At(offset) => offset,
        Saved::Unsaid | Saved::Undefined => return Rule::End,
        Saved::Same | Saved::Elsewhere => return Rule::Unknown,
    };
    let fp = match fp {
        Saved::At(offset) => Some(offset),
        Saved::Unsaid | Saved::Same => None,
        Saved::Undefined | Saved::Elsewhere => return Rule::Unknown,
    };
    let (Ok(cfa), Ok(ra), Ok(fp)) = (cfa.try_into(), ra.try_into(), fp.map(i32::try_from).transpose()) else {
        return Rule::Unknown;
    };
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

/// A frame that a walk has come to: where its code goes on, and its stack pointer
/// and frame pointer there.
#[derive(Clone, Copy)]
struct At {
    pc: u64,
    sp: u64,
    fp: u64,
    /// `pc` is a return address.
    returned: bool,
}

/// The frame above `at`, by the rule of the code there, reading only what `stack`
/// allows. If there is none, the kind of the rule that ends the walk.
#[inline(always)]
unsafe fn above(table: &[Entry], at: At, generation: u64, stack: &Reach) -> Result<At, u64> {
    let read = |at: u64| stack.word(at).ok_or(KIND_UNKNOWN);
    // A return address is the instruction after the call, which may
    // belong to the next function, or to another row: the call itself
    // is one byte earlier.
    let v = rule_word(table, if at.returned { at.pc.wrapping_sub(1) } else { at.pc }, generation);
    let (cfa, ra, fp) = if v & 7 == KIND_FRAME {
        // The fields of `Rule::pack`, read straight from the word.
        let register = if v & FROM_FP != 0 { at.fp } else { at.sp };
        let cfa = register.wrapping_add(distance(v, TO_CFA));
        let ra_at = if v & RA_FROM_REGISTER != 0 { register } else { cfa }.wrapping_add(distance(v, TO_RA));
        let ra = read(ra_at)?;
        let fp = if v & HAS_FP != 0 { read(ra_at.wrapping_add(distance(v, TO_FP)))? } else { at.fp };
        (cfa, ra, fp)
    } else if cfg!(target_arch = "x86_64") && v & 7 == KIND_OUTSIDE {
        // Code made at run time keeps a frame pointer, or nothing can
        // walk it: its frame record holds the caller's frame pointer
        // and the return address, and the caller's stack pointer is
        // just above it.
        let saved = read(at.fp)?;
        (at.fp + 16, read(at.fp + 8)?, saved)
    } else {
        return Err(v & 7);
    };
    // Each frame lies above the one it called.
    if cfa <= at.sp {
        return Err(KIND_UNKNOWN);
    }
    match native::strip_signature(ra) {
        0 => Err(KIND_END),
        pc => Ok(At { pc, sp: cfa, fp, returned: true }),
    }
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
    returned: bool,
    stack: &Reach,
    first: u64,
    out: &mut [u64],
    max: usize,
) -> usize {
    let (pc, sp, fp) = regs;
    let mut at = At { pc, sp, fp, returned };
    let max = max.min(out.len());
    let generation = GENERATION.load(Ordering::Acquire);
    let mut started = first == 0;
    let mut n = 0;
    for _ in 0..max + AGENT_FRAMES {
        if n == max {
            break;
        }
        let Ok(next) = above(table, at, generation, stack) else { break };
        at = next;
        if !started {
            if at.pc != first {
                continue;
            }
            started = true;
        }
        out[n] = at.pc;
        n += 1;
    }
    if started { n } else { 0 }
}

// ----- up to a frame -------------------------------------------------------------

/// Where a walk that looks for a frame ended (see [`up_to`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Came {
    /// At the frame, whose stack pointer was this one as it made its call.
    There(u64),
    /// At the outermost frame of the stack: it is not there.
    Through,
    /// At a frame that the walk cannot go on from, as a signal's.
    Lost,
}

/// Walks the stack from the caller of the agent's function whose frame record is at
/// `fp` to the frame for which `stop` returns true, `most` frames at most. `stop` is
/// given the return address and the stack pointer of each frame. `own` is the thread's
/// own stack, and `stack` what may be read of the one that it is on.
#[inline(always)]
pub(crate) unsafe fn up_to(
    fp: usize,
    own: &OwnStack,
    stack: &Reach,
    most: usize,
    mut stop: impl FnMut(u64, u64) -> bool,
) -> Came {
    let Some(table) = entries() else { return Came::Lost };
    let generation = GENERATION.load(Ordering::Acquire);
    let Some(mut at) = caller(fp, own, table, generation) else { return Came::Lost };
    for _ in 0..most {
        if stop(at.pc, at.sp) {
            return Came::There(at.sp);
        }
        at = match above(table, at, generation, stack) {
            Ok(next) => next,
            Err(KIND_END) => return Came::Through,
            Err(_) => return Came::Lost,
        };
    }
    Came::Lost
}

/// The frame of the function that called the agent's, whose frame record is at `fp`
/// (see [`walk`]).
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn caller(fp: usize, _: &OwnStack, _: &[Entry], _: u64) -> Option<At> {
    // SAFETY: the wrapper's own frame record, on this thread's stack.
    let (caller_fp, pc) = unsafe { (*(fp as *const u64), *((fp + 8) as *const u64)) };
    Some(At { pc, sp: fp as u64 + 16, fp: caller_fp, returned: true })
}

#[cfg(target_arch = "aarch64")]
#[inline(never)]
unsafe fn caller(fp: usize, own: &OwnStack, table: &[Entry], generation: u64) -> Option<At> {
    // SAFETY: the wrapper's own frame record, on this thread's stack.
    let first = native::strip_signature(unsafe { *((fp + 8) as *const u64) });
    let (pc, sp, fp) = registers();
    let stack = own.from(sp as usize, sp as usize);
    let mut at = At { pc, sp, fp, returned: false };
    for _ in 0..AGENT_FRAMES {
        at = above(table, at, generation, &stack).ok()?;
        if at.pc == first {
            return Some(at);
        }
    }
    None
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
            // Functions with large variables, whose return address is close to the stack
            // pointer or to the CFA.
            Rule::Frame { from_fp: false, cfa: 69_728, ra: -69_720, fp: Some(-69_728) },
            Rule::Frame { from_fp: true, cfa: 2_000_000_000, ra: -1_999_990_000, fp: Some(-1_999_990_008) },
            Rule::Frame { from_fp: false, cfa: 2_000_000_000, ra: -8, fp: Some(-65_544) },
            Rule::Frame { from_fp: false, cfa: 8, ra: -(128 << 10), fp: None },
            Rule::End,
            Rule::Signal,
            Rule::Outside,
            Rule::Unknown,
        ];
        for r in rules {
            assert_eq!(Rule::unpack(r.pack()), Some(r), "{r:?}");
        }
        // Distances that are not whole words, or too far, do not fit.
        let unfit = [
            (8, -4, None),
            (12, -8, None),
            (300_000, -150_000, None),
            (8, -8, Some(-65_552)),
            (8, i32::MIN, Some(i32::MAX)),
            (i32::MAX - 7, i32::MAX - 7, None),
        ];
        for (cfa, ra, fp) in unfit {
            let packed = Rule::Frame { from_fp: false, cfa, ra, fp }.pack();
            assert_eq!(Rule::unpack(packed), Some(Rule::Unknown), "{cfa} {ra} {fp:?}");
        }
        assert_eq!(Rule::unpack(0), None);
    }

    fn a_table() -> Vec<Entry> {
        (0..ENTRIES).map(|_| Entry { key: AtomicU64::new(0), word: AtomicU64::new(0) }).collect()
    }

    #[test]
    fn the_table_keeps_words_by_address_and_generation() {
        let table = a_table();
        assert_eq!(word(&table, key(0x1234, 0)), None);
        keep(&table, key(0x1234, 0), 7);
        assert_eq!(word(&table, key(0x1234, 0)), Some(7));
        assert_eq!(word(&table, key(0x1234, 1)), None, "another generation");
        // Addresses that share a slot take the next ones.
        let crowd: Vec<u64> =
            (1..1 << 20).map(|a| a * 16).filter(|&a| slot(a) == slot(key(0x1234, 0))).take(4).collect();
        for &a in &crowd {
            keep(&table, a, a + 1);
        }
        for &a in &crowd {
            assert_eq!(word(&table, a), Some(a + 1));
        }
        assert_eq!(word(&table, key(0x1234, 0)), Some(7));
    }

    /// Rules found in one object are not used for another that is loaded in its
    /// place, though no `dlclose` was seen. Objects elsewhere change nothing,
    /// however close to each other they are.
    #[test]
    fn another_object_in_the_place_of_one_is_noticed() {
        let table = a_table();
        let generation = || GENERATION.load(Ordering::Relaxed);
        let frames = Some(object::Frames { header: 0x17_0000, end: 0x18_0000 });
        let library = Object { start: 0x10_0000, end: 0x18_0000, frames, kept_at: 0x5000 };
        let before = generation();
        for at in [0x10_0010, 0x10_0020, 0x12_0000] {
            check_object(&table, at, &library);
        }
        for start in [0x20_0000, 0x20_5000, 0x20_0000, 0x20_5000] {
            check_object(&table, start + 0x1010, &Object { start, end: start + 0x5000, kept_at: start, ..library });
        }
        assert_eq!(generation(), before);
        check_object(&table, 0x10_0010, &Object { kept_at: 0x6000, ..library });
        assert_eq!(generation(), before + 1);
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
        unsafe {
            object::init();
            assert!(init());
        }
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
