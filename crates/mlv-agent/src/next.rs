//! The functions the agent's stand in for: after recording a call, the agent
//! calls the next definition of the same function in the program's search
//! order, which is the C library's, or that of a malloc library the program
//! uses (jemalloc, mimalloc and the like, which come before the C library).
//! They are looked up with `dlsym` once, on the first call or when the agent is
//! loaded.
//!
//! `dlsym` may allocate (an error message, for instance). A call that
//! arrives while the functions are being looked up goes to the C library's
//! own under its second name (`__libc_malloc` and so on), and the blocks
//! made that way are kept apart: when the program's allocator is another,
//! only the C library may free them.

use core::ffi::{CStr, c_int, c_void};
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};

use crate::{
    __libc_calloc, __libc_free, __libc_malloc, __libc_memalign, __libc_pvalloc, __libc_realloc, __libc_valloc,
};

pub const MALLOC: usize = 0;
pub const CALLOC: usize = 1;
pub const REALLOC: usize = 2;
pub const FREE: usize = 3;
pub const MEMALIGN: usize = 4;
pub const ALIGNED_ALLOC: usize = 5;
pub const POSIX_MEMALIGN: usize = 6;
pub const VALLOC: usize = 7;
pub const PVALLOC: usize = 8;

const NAMES: [&CStr; 9] = [
    c"malloc",
    c"calloc",
    c"realloc",
    c"free",
    c"memalign",
    c"aligned_alloc",
    c"posix_memalign",
    c"valloc",
    c"pvalloc",
];

static NEXT: [AtomicUsize; 9] = [const { AtomicUsize::new(0) }; 9];

const UNKNOWN: u8 = 0;
const LOOKING: u8 = 1;
const KNOWN: u8 = 2;
static STATE: AtomicU8 = AtomicU8::new(UNKNOWN);

/// Whether the next malloc is the C library's, whose chunk headers the
/// agent may read. Until the functions are known, they are the C library's.
static GLIBC: AtomicBool = AtomicBool::new(true);

/// Looks the functions up, once: false while that is under way (in this
/// thread, from inside `dlsym`, or in another).
pub fn look_up() -> bool {
    match STATE.compare_exchange(UNKNOWN, LOOKING, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => {
            let _errno = crate::KeepErrno::new();
            // SAFETY: as `dlsym` below, which the loader is not busy for.
            unsafe { crate::object::init() };
            for (slot, name) in NEXT.iter().zip(NAMES) {
                // SAFETY: a valid name; RTLD_NEXT from a function of this library.
                slot.store(unsafe { libc::dlsym(libc::RTLD_NEXT, name.as_ptr()) } as usize, Ordering::Relaxed);
            }
            GLIBC.store(in_c_library(NEXT[MALLOC].load(Ordering::Relaxed)), Ordering::Relaxed);
            STATE.store(KNOWN, Ordering::Release);
            // At once, before the program can open a library.
            crate::cxx::look_up();
            true
        }
        Err(state) => state == KNOWN,
    }
}

/// Loaded into the running program, the next definitions are what the program
/// called until then: its own lookup, from which the agent, opened with
/// RTLD_LOCAL, is absent, past an executable's canonical PLT entries (see
/// `got::definition`). RTLD_NEXT from a library opened late would find the C
/// library's even for a program with a malloc of its own. Called before the
/// program's calls can reach the agent.
pub fn look_up_in_program() {
    // SAFETY: the loader is not busy in this thread, which loads the agent.
    unsafe { crate::object::init() };
    for (slot, name) in NEXT.iter().zip(NAMES) {
        // SAFETY: a valid name, looked up in the program's global scope.
        slot.store(unsafe { crate::got::definition(name) }, Ordering::Relaxed);
    }
    GLIBC.store(in_c_library(NEXT[MALLOC].load(Ordering::Relaxed)), Ordering::Relaxed);
    STATE.store(KNOWN, Ordering::Release);
}

/// Calls `f` with the name of each function and its next definition.
pub fn each(mut f: impl FnMut(&CStr, usize)) {
    for (name, next) in NAMES.iter().zip(&NEXT) {
        f(name, next.load(Ordering::Relaxed));
    }
}

/// Whether the function at `f` is the C library's, by the file that
/// defines it. Comparing it with `__libc_malloc` would not do: mimalloc
/// defines that name too. `dladdr` does not allocate.
fn in_c_library(f: usize) -> bool {
    let mut info = libc::Dl_info {
        dli_fname: core::ptr::null(),
        dli_fbase: core::ptr::null_mut(),
        dli_sname: core::ptr::null(),
        dli_saddr: core::ptr::null_mut(),
    };
    // SAFETY: a valid out-pointer; the name dladdr gives is the loader's.
    if f == 0 || unsafe { libc::dladdr(f as *const c_void, &mut info) } == 0 || info.dli_fname.is_null() {
        return false;
    }
    let path = unsafe { CStr::from_ptr(info.dli_fname) }.to_bytes();
    let name = path.rsplit(|&b| b == b'/').next().unwrap_or(path);
    name.starts_with(b"libc.so")
}

/// Whether the program's malloc is the C library's (see [`GLIBC`]).
#[inline(always)]
pub fn glibc() -> bool {
    if STATE.load(Ordering::Acquire) != KNOWN {
        look_up();
    }
    GLIBC.load(Ordering::Relaxed)
}

/// The next definition of function `i`, or 0 while it is not known: the
/// caller then calls the C library's and keeps the block apart.
#[inline(always)]
fn get(i: usize) -> usize {
    if STATE.load(Ordering::Acquire) == KNOWN || look_up() { NEXT[i].load(Ordering::Relaxed) } else { 0 }
}

// ----- blocks made before the functions were known ---------------------------

/// The blocks made by the C library while the functions were looked up.
/// A few at most (`dlsym`'s error messages): 32 places are plenty.
static APART: [AtomicUsize; 32] = [const { AtomicUsize::new(0) }; 32];
static APART_COUNT: AtomicUsize = AtomicUsize::new(0);

fn keep_apart(p: *mut c_void) -> *mut c_void {
    if !p.is_null() {
        for slot in &APART {
            if slot.compare_exchange(0, p as usize, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
                APART_COUNT.fetch_add(1, Ordering::Release);
                break;
            }
        }
    }
    p
}

/// Whether `p` is a block kept apart that the C library must free, which
/// matters only when the program's allocator is another.
#[inline(always)]
fn kept_apart(p: *mut c_void) -> bool {
    APART_COUNT.load(Ordering::Acquire) != 0
        && !glibc()
        && APART.iter().any(|s| s.load(Ordering::Acquire) == p as usize)
}

fn forget_apart(p: *mut c_void) {
    for slot in &APART {
        if slot.compare_exchange(p as usize, 0, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
            APART_COUNT.fetch_sub(1, Ordering::Release);
            return;
        }
    }
}

// ----- the calls -------------------------------------------------------------

macro_rules! next_fn {
    ($i:expr, fn($($t:ty),*) -> $r:ty) => {
        // SAFETY: the slot holds the address dlsym gave for that name, a
        // function of that signature.
        unsafe { core::mem::transmute::<usize, unsafe extern "C" fn($($t),*) -> $r>(NEXT[$i].load(Ordering::Relaxed)) }
    };
}

pub unsafe fn malloc(size: usize) -> *mut c_void {
    match get(MALLOC) {
        0 => keep_apart(__libc_malloc(size)),
        _ => next_fn!(MALLOC, fn(usize) -> *mut c_void)(size),
    }
}

pub unsafe fn calloc(count: usize, size: usize) -> *mut c_void {
    match get(CALLOC) {
        0 => keep_apart(__libc_calloc(count, size)),
        _ => next_fn!(CALLOC, fn(usize, usize) -> *mut c_void)(count, size),
    }
}

pub unsafe fn realloc(ptr: *mut c_void, size: usize) -> *mut c_void {
    if !ptr.is_null() && kept_apart(ptr) {
        let new = __libc_realloc(ptr, size);
        if !new.is_null() || size == 0 {
            forget_apart(ptr);
            keep_apart(new);
        }
        return new;
    }
    match get(REALLOC) {
        0 => keep_apart(__libc_realloc(ptr, size)),
        _ => next_fn!(REALLOC, fn(*mut c_void, usize) -> *mut c_void)(ptr, size),
    }
}

pub unsafe fn free(ptr: *mut c_void) {
    if !ptr.is_null() && kept_apart(ptr) {
        forget_apart(ptr);
        return __libc_free(ptr);
    }
    match get(FREE) {
        0 => __libc_free(ptr),
        _ => next_fn!(FREE, fn(*mut c_void) -> ())(ptr),
    }
}

pub unsafe fn memalign(alignment: usize, size: usize) -> *mut c_void {
    match get(MEMALIGN) {
        0 => keep_apart(__libc_memalign(alignment, size)),
        _ => next_fn!(MEMALIGN, fn(usize, usize) -> *mut c_void)(alignment, size),
    }
}

/// The C library's checks before its memalign while the functions are
/// looked up (it does not export aligned_alloc under a second name).
pub unsafe fn aligned_alloc(alignment: usize, size: usize) -> *mut c_void {
    match get(ALIGNED_ALLOC) {
        0 if !alignment.is_power_of_two() => {
            *libc::__errno_location() = libc::EINVAL;
            core::ptr::null_mut()
        }
        0 => keep_apart(__libc_memalign(alignment, size)),
        _ => next_fn!(ALIGNED_ALLOC, fn(usize, usize) -> *mut c_void)(alignment, size),
    }
}

pub unsafe fn posix_memalign(out: *mut *mut c_void, alignment: usize, size: usize) -> c_int {
    if get(POSIX_MEMALIGN) != 0 {
        return next_fn!(POSIX_MEMALIGN, fn(*mut *mut c_void, usize, usize) -> c_int)(out, alignment, size);
    }
    let word = core::mem::size_of::<*mut c_void>();
    if !alignment.is_multiple_of(word) || !(alignment / word).is_power_of_two() {
        return libc::EINVAL;
    }
    let p = keep_apart(__libc_memalign(alignment, size));
    if p.is_null() {
        return libc::ENOMEM;
    }
    *out = p;
    0
}

pub unsafe fn valloc(size: usize) -> *mut c_void {
    match get(VALLOC) {
        0 => keep_apart(__libc_valloc(size)),
        _ => next_fn!(VALLOC, fn(usize) -> *mut c_void)(size),
    }
}

pub unsafe fn pvalloc(size: usize) -> *mut c_void {
    match get(PVALLOC) {
        0 => keep_apart(__libc_pvalloc(size)),
        _ => next_fn!(PVALLOC, fn(usize) -> *mut c_void)(size),
    }
}
