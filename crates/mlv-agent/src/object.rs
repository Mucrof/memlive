//! The objects that the dynamic loader has loaded: the program and its
//! libraries.
//!
//! The C library's `dl_iterate_phdr` lists them. Another library can define that
//! function too, and the program's calls then go there first. The one of
//! ThreadSanitizer jumps to address 0 until its runtime has started, and the
//! runtime allocates memory while it starts, which has the agent ask for the
//! objects. So the agent calls the C library's own, whoever else defines one.

use core::ffi::{c_char, c_int, c_void};
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::got;

type Visit = unsafe extern "C" fn(*mut libc::dl_phdr_info, usize, *mut c_void) -> c_int;
type Iterate = unsafe extern "C" fn(Option<Visit>, *mut c_void) -> c_int;

/// The C library's own `dl_iterate_phdr`, once [`init`] has found it.
static ITERATE: AtomicUsize = AtomicUsize::new(0);

/// What the loader keeps of an object, as far as `<link.h>` declares it.
#[repr(C)]
struct LinkMap {
    base: usize,
    _name: *const c_char,
    dynamic: usize,
}

/// `RTLD_DL_LINKMAP` of `<dlfcn.h>`.
const LINK_MAP: c_int = 2;

/// Finds the C library's own `dl_iterate_phdr`, in the C library's symbol table.
/// Takes the loader's lock of loading, as `dlsym` does.
pub(crate) unsafe fn init() {
    let mut info: libc::Dl_info = core::mem::zeroed();
    let mut map: *const LinkMap = core::ptr::null();
    // Of the C library alone: no other library defines this one.
    let its_own: unsafe extern "C" fn() -> *const c_char = libc::gnu_get_libc_version;
    if libc::dladdr1(its_own as *const c_void, &mut info, (&raw mut map).cast(), LINK_MAP) != 0 && !map.is_null() {
        let iterate = got::defined_at((*map).base, (*map).dynamic, c"dl_iterate_phdr");
        ITERATE.store(iterate, Ordering::Relaxed);
    }
}

/// Calls `visit` with each loaded object and `data`, in the order in which the
/// objects were loaded, until `visit` returns something other than 0. The
/// loader's lock of its list is held meanwhile.
pub(crate) unsafe fn each(visit: Visit, data: *mut c_void) {
    match ITERATE.load(Ordering::Relaxed) {
        0 => libc::dl_iterate_phdr(Some(visit), data),
        // SAFETY: the C library's function of that name.
        own => core::mem::transmute::<usize, Iterate>(own)(Some(visit), data),
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The C library's function is found: nothing stands in front of it here,
    /// so it is the one that the test itself calls.
    #[test]
    fn the_c_librarys_own_function() {
        let linked: unsafe extern "C" fn(Option<Visit>, *mut c_void) -> c_int = libc::dl_iterate_phdr;
        // SAFETY: looks at the C library, which stays loaded.
        unsafe { init() };
        assert_eq!(ITERATE.load(Ordering::Relaxed), linked as usize);
    }
}
