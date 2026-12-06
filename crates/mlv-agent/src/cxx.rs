//! C++'s operators new and delete.
//!
//! A program on the C library's malloc gets them from its C++ runtime,
//! whose operators call malloc and free, which the agent records. A malloc
//! library (jemalloc, mimalloc and the like) defines operators of its own
//! that do not, so the agent stands in for them too: each operator here is
//! a trampoline that jumps straight to the next definition when the
//! program's malloc is the C library's, without a frame of its own (stacks
//! stay as they were), and otherwise calls [`operator`], which records the
//! call around the next definition.
//!
//! The agent is built to abort on unwinding, so no C++ exception may cross
//! a frame of its own. A new that throws is therefore made with the next
//! definition of its form that does not (`std::nothrow`), and when that
//! returns null, the trampoline, its frame gone, jumps to the throwing
//! form, which throws `std::bad_alloc` to the program (or finds room with
//! the program's new handler: that block goes unrecorded). Deletes do not
//! throw.

use core::ffi::{CStr, c_void};
use core::sync::atomic::{AtomicUsize, Ordering};

use mlv_ebpf_common::func;

use crate::{THREAD, active, allocation, next, record_free};

/// The operators, as mangled for x86-64: the eight news, then the twelve
/// deletes, in the order of the trampolines below.
pub(crate) const NAMES: [&CStr; 20] = [
    c"_Znwm",
    c"_Znam",
    c"_ZnwmRKSt9nothrow_t",
    c"_ZnamRKSt9nothrow_t",
    c"_ZnwmSt11align_val_t",
    c"_ZnamSt11align_val_t",
    c"_ZnwmSt11align_val_tRKSt9nothrow_t",
    c"_ZnamSt11align_val_tRKSt9nothrow_t",
    c"_ZdlPv",
    c"_ZdaPv",
    c"_ZdlPvRKSt9nothrow_t",
    c"_ZdaPvRKSt9nothrow_t",
    c"_ZdlPvSt11align_val_t",
    c"_ZdaPvSt11align_val_t",
    c"_ZdlPvSt11align_val_tRKSt9nothrow_t",
    c"_ZdaPvSt11align_val_tRKSt9nothrow_t",
    c"_ZdlPvm",
    c"_ZdaPvm",
    c"_ZdlPvmSt11align_val_t",
    c"_ZdaPvmSt11align_val_t",
];
const NEWS: usize = 8;

/// The next definition of each operator, looked up on its first call.
static NEXT: [AtomicUsize; 20] = [const { AtomicUsize::new(0) }; 20];
/// The same, for the trampolines to jump to without recording: set where
/// the program's malloc is the C library's.
static FORWARD: [AtomicUsize; 20] = [const { AtomicUsize::new(0) }; 20];

fn next_of(i: usize) -> usize {
    let f = NEXT[i].load(Ordering::Acquire);
    if f != 0 {
        return f;
    }
    // SAFETY: a valid name; RTLD_NEXT from a function of this library.
    let f = unsafe { libc::dlsym(libc::RTLD_NEXT, NAMES[i].as_ptr()) } as usize;
    if f == 0 {
        // C++ code calling an operator that no C++ runtime defines: it
        // could not have been loaded without the agent.
        // SAFETY: ends the process.
        unsafe { libc::abort() }
    }
    NEXT[i].store(f, Ordering::Release);
    if next::glibc() {
        FORWARD[i].store(f, Ordering::Release);
    }
    f
}

/// Loaded into the running program, the next operators are those the program
/// called until then, from its own lookup (see `next::look_up_in_program`);
/// those it does not define stay unknown, and no slot of theirs is taken.
pub fn look_up_in_program() {
    for (i, name) in NAMES.iter().enumerate() {
        // SAFETY: a valid name, looked up in the program's global scope,
        // past an executable's canonical PLT entries.
        let f = unsafe { crate::got::definition(name) };
        NEXT[i].store(f, Ordering::Release);
        if f != 0 && next::glibc() {
            FORWARD[i].store(f, Ordering::Release);
        }
    }
}

/// The trampoline standing in for the operator named `name`, and the next
/// definition of that operator (0 if unknown).
pub fn trampoline(name: &[u8]) -> Option<(usize, usize)> {
    let i = NAMES.iter().position(|n| n.to_bytes() == name)?;
    Some((TRAMPOLINES[i] as usize, NEXT[i].load(Ordering::Acquire)))
}

/// The form of new `i` that returns null instead of throwing (itself if it
/// is one).
const fn nothrow(i: usize) -> usize {
    match i {
        0 | 1 | 4 | 5 => i + 2,
        _ => i,
    }
}

/// Any object will do for `std::nothrow`, which only selects the overload.
static NOTHROW: u8 = 0;

/// What the trampoline does next: return `ptr`, or, when `jump` is not 0,
/// jump there with the operator's own arguments.
#[repr(C)]
struct Then {
    ptr: *mut c_void,
    jump: usize,
}

/// Operator `i` with its arguments (as many as it takes), called by its
/// trampoline, whose frame `fp` is: the stack is walked from there.
unsafe extern "C" fn operator(i: usize, a0: u64, a1: u64, a2: u64, fp: usize) -> Then {
    let f = next_of(i);
    let forward = Then { ptr: core::ptr::null_mut(), jump: f };
    if next::glibc() || !active() {
        return forward;
    }
    THREAD.with(|t| {
        // Called by the next definition of an operator: theirs to make.
        if t.in_operator.get() {
            return forward;
        }
        if i < NEWS {
            let (size, align) = if i < 4 { (a0, 0) } else { (a0, a1) };
            let nt = &raw const NOTHROW as u64;
            let args = if align == 0 { [size, nt, 0] } else { [size, align, nt] };
            // SAFETY: the next definition of the nothrow form, which takes
            // (size, nothrow) or (size, alignment, nothrow).
            let quiet = unsafe {
                core::mem::transmute::<usize, unsafe extern "C" fn(u64, u64, u64) -> *mut c_void>(next_of(nothrow(i)))
            };
            // The next operator's own malloc and free calls are not the
            // program's.
            t.in_operator.set(true);
            let p = unsafe { quiet(args[0], args[1], args[2]) };
            t.in_operator.set(false);
            if p.is_null() {
                return Then { ptr: p, jump: if nothrow(i) == i { 0 } else { f } };
            }
            let (kind, args) =
                if align == 0 { (func::MALLOC, [size, 0, 0]) } else { (func::ALIGNED_ALLOC, [align, size, 0]) };
            unsafe { allocation(fp, kind, args, || p) };
            Then { ptr: p, jump: 0 }
        } else {
            let p = a0 as *mut c_void;
            if !p.is_null() {
                // Before the block is released, as free does; a malloc
                // library has no chunk header to read.
                unsafe { record_free(t, fp, p, 0) };
            }
            // SAFETY: the next definition of this delete, which takes up to
            // three arguments and ignores the others.
            let next = unsafe { core::mem::transmute::<usize, unsafe extern "C" fn(u64, u64, u64)>(f) };
            t.in_operator.set(true);
            unsafe { next(a0, a1, a2) };
            t.in_operator.set(false);
            Then { ptr: core::ptr::null_mut(), jump: 0 }
        }
    })
}

/// The trampolines. Each jumps to the operator's next definition when the
/// program's malloc is the C library's; otherwise it builds a frame,
/// calls [`operator`] with the operator's index and arguments and its
/// frame, takes the frame down, and returns the block or jumps where
/// [`operator`] said. The stack is aligned to 16 bytes at the call. On
/// x86-64 the frame is rbp's, on aarch64 the frame record x29 points at, which
/// holds the caller's frame pointer and the return address as rbp's does;
/// [`Then`] comes back in rax and rdx, or in x0 and x1.
macro_rules! trampolines {
    ($($i:literal $name:ident),* $(,)?) => {$(
        #[unsafe(naked)]
        #[unsafe(no_mangle)]
        #[allow(non_snake_case)]
        pub unsafe extern "C" fn $name() {
            #[cfg(target_arch = "x86_64")]
            core::arch::naked_asm!(
                "mov rax, qword ptr [rip + {forward} + {offset}]",
                "test rax, rax",
                "jz 2f",
                "jmp rax",
                "2:",
                "push rbp",
                "mov rbp, rsp",
                "push rdi",
                "push rsi",
                "push rdx",
                "sub rsp, 8",
                "mov rcx, rdx",
                "mov rdx, rsi",
                "mov rsi, rdi",
                "mov edi, {index}",
                "mov r8, rbp",
                "call {operator}",
                "mov r11, rdx",
                "add rsp, 8",
                "pop rdx",
                "pop rsi",
                "pop rdi",
                "pop rbp",
                "test r11, r11",
                "jz 3f",
                "jmp r11",
                "3:",
                "ret",
                forward = sym FORWARD,
                offset = const $i * 8,
                index = const $i,
                operator = sym operator,
            );
            #[cfg(target_arch = "aarch64")]
            core::arch::naked_asm!(
                "adrp x16, {forward}",
                "add x16, x16, :lo12:{forward}",
                "ldr x16, [x16, #{offset}]",
                "cbz x16, 2f",
                "br x16",
                "2:",
                "stp x29, x30, [sp, #-48]!",
                "mov x29, sp",
                "stp x0, x1, [sp, #16]",
                "str x2, [sp, #32]",
                "mov x3, x2",
                "mov x2, x1",
                "mov x1, x0",
                "mov x0, #{index}",
                "mov x4, x29",
                "bl {operator}",
                "cbz x1, 3f",
                "mov x16, x1",
                "ldp x0, x1, [sp, #16]",
                "ldr x2, [sp, #32]",
                "ldp x29, x30, [sp], #48",
                "br x16",
                "3:",
                "ldp x29, x30, [sp], #48",
                "ret",
                forward = sym FORWARD,
                offset = const $i * 8,
                index = const $i,
                operator = sym operator,
            );
        }
    )*};
}

/// The trampolines, in the order of [`NAMES`].
const TRAMPOLINES: [unsafe extern "C" fn(); 20] = [
    _Znwm,
    _Znam,
    _ZnwmRKSt9nothrow_t,
    _ZnamRKSt9nothrow_t,
    _ZnwmSt11align_val_t,
    _ZnamSt11align_val_t,
    _ZnwmSt11align_val_tRKSt9nothrow_t,
    _ZnamSt11align_val_tRKSt9nothrow_t,
    _ZdlPv,
    _ZdaPv,
    _ZdlPvRKSt9nothrow_t,
    _ZdaPvRKSt9nothrow_t,
    _ZdlPvSt11align_val_t,
    _ZdaPvSt11align_val_t,
    _ZdlPvSt11align_val_tRKSt9nothrow_t,
    _ZdaPvSt11align_val_tRKSt9nothrow_t,
    _ZdlPvm,
    _ZdaPvm,
    _ZdlPvmSt11align_val_t,
    _ZdaPvmSt11align_val_t,
];

trampolines! {
    0 _Znwm,
    1 _Znam,
    2 _ZnwmRKSt9nothrow_t,
    3 _ZnamRKSt9nothrow_t,
    4 _ZnwmSt11align_val_t,
    5 _ZnamSt11align_val_t,
    6 _ZnwmSt11align_val_tRKSt9nothrow_t,
    7 _ZnamSt11align_val_tRKSt9nothrow_t,
    8 _ZdlPv,
    9 _ZdaPv,
    10 _ZdlPvRKSt9nothrow_t,
    11 _ZdaPvRKSt9nothrow_t,
    12 _ZdlPvSt11align_val_t,
    13 _ZdaPvSt11align_val_t,
    14 _ZdlPvSt11align_val_tRKSt9nothrow_t,
    15 _ZdaPvSt11align_val_tRKSt9nothrow_t,
    16 _ZdlPvm,
    17 _ZdaPvm,
    18 _ZdlPvmSt11align_val_t,
    19 _ZdaPvmSt11align_val_t,
}
