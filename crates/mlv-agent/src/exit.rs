//! The hold at the process's exit while memlive copies its memory, from
//! which it tells which blocks nothing points at any more.
//!
//! # The hold
//!
//! The process asks at the place memlive keeps for it in the shared header
//! ([`ExitPlace`]); one that memlive does not follow, or does not want to
//! copy, has none and goes on at once. memlive then stops the threads, copies
//! what they wrote, and lets them go. The copy is asked for beside the rings,
//! not in them, so that the process waits for the copy and not for what
//! memlive has yet to read.
//!
//! The wait ends at three things: memlive is done; memlive has ended, which
//! the kernel tells at once ([`Header::keeper`]); or [`EXIT_WAIT_NS`] have
//! passed.
//!
//! # The frames that count
//!
//! What a stack holds above its stack pointer keeps blocks from counting as
//! leaked, and at this point the exiting thread's holds more than the
//! program's frames. The functions that run the exit handlers lie where the
//! program's last calls did, and leave parts of their frames as those calls
//! left them, the pointer to a block just leaked among them. And once `main`
//! has returned, nothing of the program's is on the stack. So the stack is
//! walked, with the call frame information of the code on it, past the
//! frames of the agent, the dynamic loader and the C library, to the function
//! that called `exit`, or to the program's start if `main` returned. memlive
//! takes the stack from there up, and the registers as that function had
//! them.

use core::ffi::{c_char, c_int, c_void};
use core::sync::atomic::Ordering;

use gimli::{CfaRule, Register, RegisterRule};
use mlv_ebpf_common::agent::{
    EXIT_ASKED, EXIT_LEFT, EXIT_READY, EXIT_REGISTERS, EXIT_TAKEN, EXIT_WAIT_NS, ExitPlace, Header,
};
use mlv_ebpf_common::arch::native;

use crate::{ACTIVE, MEMLIVE_THERE_NS, PID, STATE, after_writing, beat_still_ns, header, now, unwind};

unsafe extern "C" {
    /// Defined by the C library alone: its address tells the C library from
    /// the other objects.
    fn gnu_get_libc_version() -> *const c_char;
}

/// Whether memlive's thread that answers here has ended, as the kernel
/// leaves its word then, or there is none.
fn gone(keeper: u32) -> bool {
    keeper & libc::FUTEX_TID_MASK == 0 || keeper & libc::FUTEX_OWNER_DIED != 0
}

/// Whether memlive has ended since it made the rings, where it copies what
/// processes leave: known at once, where its heartbeat tells it a second
/// later.
pub(crate) fn memlive_ended() -> bool {
    header().keeper.load(Ordering::Relaxed) & libc::FUTEX_OWNER_DIED != 0
}

/// Asks memlive to copy the process's memory, at its exit, and waits until
/// it has, if memlive keeps a place for the process (see the module).
pub(crate) unsafe fn hold_for_copy() {
    if STATE.load(Ordering::Acquire) != ACTIVE || header().detached.load(Ordering::Relaxed) != 0 {
        return;
    }
    let h = header();
    let pid = PID.load(Ordering::Relaxed);
    // A child made without the fork handlers (a raw `clone`, `_Fork`) has a
    // copy of its parent's state: the place is the parent's.
    if libc::getpid() as u32 == pid
        && let Some(place) = h.exits.iter().find(|p| p.pid.load(Ordering::Acquire) == pid)
    {
        // A memlive that stands still (stopped by job control, say) copies
        // nothing, and finds later that the process did not wait.
        if beat_still_ns(h.heartbeat_ns.load(Ordering::Relaxed), now()) < MEMLIVE_THERE_NS {
            ask(h, place);
        } else {
            place.state.store(EXIT_LEFT, Ordering::SeqCst);
            h.exit_wake.fetch_add(1, Ordering::SeqCst);
            wake(h.exit_wake.as_ptr(), 1);
        }
    }
    after_writing();
}

/// Asks at `place`, and waits for the answer.
///
/// The futex is the word `keeper`, which the kernel changes and wakes when
/// memlive's thread ends. memlive is done with several processes one after
/// the other, so it wakes them all each time, and each looks at its own
/// place. The waiters' bit is set before the place is read, and memlive
/// writes the place before it clears the bit: either this thread sees the
/// place done, or its wait finds the word changed and returns.
unsafe fn ask(h: &Header, place: &ExitPlace) {
    if let Some(caller) = caller_of_exit() {
        for (slot, r) in place.regs.iter().zip(caller.regs) {
            slot.store(r, Ordering::Relaxed);
        }
        place.sp.store(caller.sp, Ordering::Relaxed);
    }
    place.tid.store(libc::syscall(libc::SYS_gettid) as u32, Ordering::Relaxed);
    if place.state.compare_exchange(EXIT_READY, EXIT_ASKED, Ordering::SeqCst, Ordering::Relaxed).is_err() {
        return;
    }
    h.exit_wake.fetch_add(1, Ordering::SeqCst);
    wake(h.exit_wake.as_ptr(), 1);
    let until = now() + EXIT_WAIT_NS;
    loop {
        let keeper = h.keeper.fetch_or(libc::FUTEX_WAITERS, Ordering::SeqCst) | libc::FUTEX_WAITERS;
        if gone(keeper) {
            // The kernel wakes one process: it wakes the others.
            wake(h.keeper.as_ptr(), c_int::MAX);
            return;
        }
        if !matches!(place.state.load(Ordering::SeqCst), EXIT_ASKED | EXIT_TAKEN) {
            return;
        }
        let left = until.saturating_sub(now());
        if left == 0 {
            place.state.store(EXIT_LEFT, Ordering::SeqCst);
            return;
        }
        let ts = libc::timespec { tv_sec: 0, tv_nsec: left as libc::c_long };
        // SAFETY: a futex wait on a valid, aligned word of the shared
        // mapping, with a valid timespec, below a second. An early return (a
        // signal, the word changed) is harmless: the loop looks again.
        libc::syscall(libc::SYS_futex, h.keeper.as_ptr(), libc::FUTEX_WAIT, keeper, &ts);
    }
}

/// Wakes `n` of the threads that wait on the futex at `word`, in any
/// process: it lies in the shared memory.
unsafe fn wake(word: *mut u32, n: c_int) {
    // SAFETY: a futex wake on a valid, aligned word of the shared mapping.
    libc::syscall(libc::SYS_futex, word, libc::FUTEX_WAKE, n);
}

// ----- the frames that count ---------------------------------------------------

/// The registers a call keeps, as the call frame information numbers them.
const SAVED: [u16; native::DWARF_CALLEE_SAVED.len()] = native::DWARF_CALLEE_SAVED;
const _: () = assert!(SAVED.len() <= EXIT_REGISTERS);

/// Where a function was at one of its instructions: the stack pointer, and
/// the registers a call keeps.
struct Caller {
    sp: u64,
    regs: [u64; SAVED.len()],
}

/// A frame on the way to the caller of `exit`.
struct Frame {
    pc: u64,
    at: Caller,
}

/// What [`dl_iterate_phdr`](libc::dl_iterate_phdr) is asked for an address:
/// the start of the object that holds it, and the frame of the caller of the
/// function there.
struct Step<'a> {
    at: u64,
    from: Option<&'a Frame>,
    object: Option<u64>,
    to: Next,
}

/// What lies above a frame.
enum Next {
    Frame(Frame),
    /// Nothing: the first frame of a thread, or of a signal's handler.
    End,
    /// The code does not say, in a way this walk follows.
    Unknown,
}

/// Frames between the agent and the program's at the exit, at most: the
/// agent's, the dynamic loader's and the C library's take about eight.
const EXIT_FRAMES: usize = 32;

/// How large a frame may be: a wrong rule is taken for one, not followed
/// out of the stack.
const MOST_FRAME: u64 = 1 << 20;

/// The function of the program that called `exit`, as it was then, or as it
/// was when `main` returned: the first frame above this one that is neither
/// the agent's, nor the C library's, nor of the object that called the
/// agent, which is the one that runs the destructors at the exit, the
/// dynamic loader. A thread the last of its process, whose start routine
/// returned, has none of the program's: then where its first frame ends.
/// `None` if the walk does not get there.
#[inline(never)]
unsafe fn caller_of_exit() -> Option<Caller> {
    let agent = object_of(caller_of_exit as *const () as u64);
    let libc = object_of(gnu_get_libc_version as *const () as u64);
    let mut loader = None;
    let mut frame = here();
    let mut returned = false;
    for _ in 0..EXIT_FRAMES {
        // A return address is the instruction after the call, which may
        // belong to the next function: the call itself is one byte earlier.
        let mut s = Step { at: frame.pc - u64::from(returned), from: Some(&frame), object: None, to: Next::Unknown };
        libc::dl_iterate_phdr(Some(each_object), &mut s as *mut Step as *mut c_void);
        let exits = s.object.is_some()
            && (s.object == agent || s.object == libc || *loader.get_or_insert(s.object) == s.object);
        let to = s.to;
        if !exits {
            return Some(frame.at);
        }
        frame = match to {
            Next::Frame(f) => f,
            Next::End => return Some(Caller { sp: frame.at.sp, regs: [0; SAVED.len()] }),
            Next::Unknown => return None,
        };
        returned = true;
    }
    None
}

/// The start of the loaded object that holds `at`.
unsafe fn object_of(at: u64) -> Option<u64> {
    let mut s = Step { at, from: None, object: None, to: Next::Unknown };
    libc::dl_iterate_phdr(Some(each_object), &mut s as *mut Step as *mut c_void);
    s.object
}

unsafe extern "C" fn each_object(info: *mut libc::dl_phdr_info, _: usize, data: *mut c_void) -> c_int {
    let s = &mut *(data as *mut Step);
    let info = &*info;
    if info.dlpi_phdr.is_null() {
        return 0;
    }
    let base = info.dlpi_addr;
    let phdrs = core::slice::from_raw_parts(info.dlpi_phdr, info.dlpi_phnum as usize);
    let span = |p: &libc::Elf64_Phdr| base.wrapping_add(p.p_vaddr)..base.wrapping_add(p.p_vaddr + p.p_memsz);
    if !phdrs.iter().any(|p| p.p_type == libc::PT_LOAD && span(p).contains(&s.at)) {
        return 0;
    }
    s.object = Some(base);
    if let Some(from) = s.from {
        s.to = unwind::with_row(s.at, base, phdrs, |row, ra, signal| match signal {
            true => Next::End,
            false => above(from, row.cfa(), |r| row.register(r), ra),
        })
        .unwrap_or(Next::Unknown);
    }
    1
}

/// The frame of the caller of the function whose frame is `from`, by the
/// rules of its call frame information: `cfa` for where the caller's stack
/// pointer was, and `rule` for where each register was saved, the return
/// address `ra` among them.
unsafe fn above(
    from: &Frame,
    cfa: &CfaRule<usize>,
    rule: impl Fn(Register) -> Option<RegisterRule<usize>>,
    ra: Register,
) -> Next {
    let CfaRule::RegisterAndOffset { register, offset } = *cfa else { return Next::Unknown };
    let base = match SAVED.iter().position(|&r| Register(r) == register) {
        Some(i) => from.at.regs[i],
        None if register == unwind::SP => from.at.sp,
        None => return Next::Unknown,
    };
    let cfa = base.wrapping_add_signed(offset);
    if cfa <= from.at.sp || cfa - from.at.sp > MOST_FRAME || cfa & 7 != 0 {
        return Next::Unknown;
    }
    // SAFETY: a word of the frame itself, between its function's stack
    // pointer and its caller's: the part of the stack in use.
    let saved = |offset: i64| {
        let at = cfa.wrapping_add_signed(offset);
        (at >= from.at.sp && at < cfa && at & 7 == 0).then(|| unsafe { *(at as *const u64) })
    };
    let pc = match rule(ra) {
        Some(RegisterRule::Offset(o)) => saved(o),
        None | Some(RegisterRule::Undefined) => return Next::End,
        _ => None,
    };
    let Some(pc) = pc.map(native::strip_signature) else { return Next::Unknown };
    if pc == 0 {
        return Next::End;
    }
    let mut regs = from.at.regs;
    for (r, &n) in regs.iter_mut().zip(&SAVED) {
        match rule(Register(n)) {
            None | Some(RegisterRule::SameValue) => {}
            Some(RegisterRule::Offset(o)) => match saved(o) {
                Some(v) => *r = v,
                None => return Next::Unknown,
            },
            _ => return Next::Unknown,
        }
    }
    Next::Frame(Frame { pc, at: Caller { sp: cfa, regs } })
}

/// The calling function, at one instruction of its body.
#[inline(always)]
unsafe fn here() -> Frame {
    // The program counter, the stack pointer, then the registers of `SAVED`.
    let mut v = [0u64; 2 + SAVED.len()];
    // SAFETY: stores registers into `v`, which has room for them. A register
    // the compiler gave the block is one this function saved first, and its
    // call frame information then says where.
    #[cfg(target_arch = "x86_64")]
    core::arch::asm!(
        "lea {t}, [rip]",
        "mov [{v}], {t}",
        "mov [{v} + 8], rsp",
        "mov [{v} + 16], rbx",
        "mov [{v} + 24], rbp",
        "mov [{v} + 32], r12",
        "mov [{v} + 40], r13",
        "mov [{v} + 48], r14",
        "mov [{v} + 56], r15",
        v = in(reg) v.as_mut_ptr(),
        t = out(reg) _,
        options(nostack, preserves_flags)
    );
    #[cfg(target_arch = "aarch64")]
    core::arch::asm!(
        "adr {t}, .",
        "mov {u}, sp",
        "stp {t}, {u}, [{v}]",
        "stp x19, x20, [{v}, #16]",
        "stp x21, x22, [{v}, #32]",
        "stp x23, x24, [{v}, #48]",
        "stp x25, x26, [{v}, #64]",
        "stp x27, x28, [{v}, #80]",
        "str x29, [{v}, #96]",
        v = in(reg) v.as_mut_ptr(),
        t = out(reg) _,
        u = out(reg) _,
        options(nostack, preserves_flags)
    );
    let mut regs = [0; SAVED.len()];
    regs.copy_from_slice(&v[2..]);
    Frame { pc: v[0], at: Caller { sp: v[1], regs } }
}
