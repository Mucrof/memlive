//! The objects that the dynamic loader has loaded: the program and its
//! libraries.
//!
//! # Which object holds an address
//!
//! The agent asks this inside malloc, where it must not wait. `dl_iterate_phdr`
//! takes a lock of the dynamic loader's. The program can hold that lock in one
//! thread and wait there for a lock of its own, while another thread allocates
//! under that one: both would wait for ever. `_dl_find_object` takes none. glibc
//! has it since version 2.35, for the same reason: C++ exceptions ask it too.
//! Older C libraries leave only the other way.
//!
//! A program linked for huge pages, or for ARM's largest pages, has gaps between
//! its segments. Of such a program, and of a dynamic loader like that,
//! `_dl_find_object` tells the segment that holds the address, since glibc 2.41.
//! The call frame information of the code there can lie in another segment.
//!
//! # All the objects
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

/// Finds the C library's own `dl_iterate_phdr`, in its symbol table, and
/// `_dl_find_object`, if it has that. Takes the loader's lock of loading, as
/// `dlsym` does.
pub(crate) unsafe fn init() {
    let mut info: libc::Dl_info = core::mem::zeroed();
    let mut map: *const LinkMap = core::ptr::null();
    // Of the C library alone: no other library defines this one.
    let its_own: unsafe extern "C" fn() -> *const c_char = libc::gnu_get_libc_version;
    if libc::dladdr1(its_own as *const c_void, &mut info, (&raw mut map).cast(), LINK_MAP) != 0 && !map.is_null() {
        let iterate = got::defined_at((*map).base, (*map).dynamic, c"dl_iterate_phdr");
        ITERATE.store(iterate, Ordering::Relaxed);
    }
    let find = libc::dlsym(libc::RTLD_DEFAULT, c"_dl_find_object".as_ptr());
    FIND.store(find as usize, Ordering::Relaxed);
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

/// The loaded object that holds an address.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Object {
    /// Where its mappings start, and where they end: all of them, or those of the
    /// segment that holds the address.
    pub(crate) start: u64,
    pub(crate) end: u64,
    /// Its call frame information, if it has any.
    pub(crate) frames: Option<Frames>,
    /// What the loader keeps of it: an object loaded where another one was seldom
    /// has the same.
    pub(crate) kept_at: u64,
}

/// Where an object has its call frame information.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Frames {
    /// The `.eh_frame_hdr`. Linkers put the `.eh_frame` beside it.
    pub(crate) header: u64,
    /// Where the mappings that hold it end.
    pub(crate) end: u64,
}

/// What `_dl_find_object` fills. The C library may use the reserved words for
/// more.
#[repr(C)]
struct Found {
    flags: u64,
    start: u64,
    end: u64,
    link_map: u64,
    eh_frame: u64,
    reserved: [u64; 11],
}

type FindObject = unsafe extern "C" fn(*const c_void, *mut Found) -> c_int;

/// `_dl_find_object`, if the C library has it.
static FIND: AtomicUsize = AtomicUsize::new(0);

/// Whether [`at`] answers without a lock, and fast.
pub(crate) fn is_quick() -> bool {
    FIND.load(Ordering::Relaxed) != 0
}

/// The loaded object that holds the address `at`.
pub(crate) unsafe fn at(at: u64) -> Option<Object> {
    let find = FIND.load(Ordering::Relaxed);
    if find == 0 {
        return listed(at);
    }
    // SAFETY: the C library's function of that name.
    let find: FindObject = core::mem::transmute(find);
    let mut found: Found = core::mem::zeroed();
    if find(at as *const c_void, &mut found) != 0 {
        return None;
    }
    let Found { start, end, link_map: kept_at, eh_frame: header, .. } = found;
    // In another segment: that one tells where it ends.
    let known = header != 0 && ((start..end).contains(&header) || find(header as *const c_void, &mut found) == 0);
    Some(Object { start, end, frames: known.then_some(Frames { header, end: found.end }), kept_at })
}

/// The same from the loader's list of objects, under its lock.
unsafe fn listed(at: u64) -> Option<Object> {
    struct Search {
        at: u64,
        found: Option<Object>,
    }
    unsafe extern "C" fn visit(info: *mut libc::dl_phdr_info, _: usize, data: *mut c_void) -> c_int {
        let search = &mut *(data as *mut Search);
        search.found = described(&*info).filter(|o| (o.start..o.end).contains(&search.at));
        search.found.is_some() as c_int
    }
    let mut search = Search { at, found: None };
    each(visit, &raw mut search as *mut c_void);
    search.found
}

/// The path of the loaded object that holds the address `at`, as the loader has it: empty
/// for the program itself. Null if there is no such object. Takes the loader's lock.
pub(crate) unsafe fn path(at: u64) -> *const c_char {
    struct Search {
        at: u64,
        path: *const c_char,
    }
    unsafe extern "C" fn visit(info: *mut libc::dl_phdr_info, _: usize, data: *mut c_void) -> c_int {
        let search = &mut *(data as *mut Search);
        let holds = described(&*info).is_some_and(|o| (o.start..o.end).contains(&search.at));
        if holds {
            search.path = (*info).dlpi_name;
        }
        holds as c_int
    }
    let mut search = Search { at, path: core::ptr::null() };
    each(visit, &raw mut search as *mut c_void);
    search.path
}

/// The object that `info` describes.
unsafe fn described(info: &libc::dl_phdr_info) -> Option<Object> {
    if info.dlpi_phdr.is_null() {
        return None;
    }
    let segments = core::slice::from_raw_parts(info.dlpi_phdr, info.dlpi_phnum as usize);
    let at = |p: &libc::Elf64_Phdr| info.dlpi_addr.wrapping_add(p.p_vaddr);
    let loaded = || segments.iter().filter(|p| p.p_type == libc::PT_LOAD);
    let frames = segments.iter().find(|p| p.p_type == libc::PT_GNU_EH_FRAME && p.p_memsz != 0);
    let end = loaded().map(|p| at(p).wrapping_add(p.p_memsz)).max()?;
    Some(Object {
        start: loaded().map(at).min()?,
        end,
        frames: frames.map(|p| Frames { header: at(p), end }),
        kept_at: info.dlpi_name as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Both ways find the same object, for code of the test's and of the C
    /// library's, and none for an address on the stack. One way can tell only a
    /// part of it, which must hold what is read there.
    #[test]
    fn both_ways_agree() {
        // SAFETY: looks at the objects of the test process, which stay loaded.
        unsafe {
            init();
            let function: unsafe extern "C" fn() -> c_int = libc::getpid;
            for address in [both_ways_agree as *const () as u64, function as *const () as u64] {
                let quick = at(address).expect("a loaded object");
                let slow = listed(address).expect("a loaded object");
                let (theirs, ours) = (quick.frames.unwrap(), slow.frames.unwrap());
                let said = format!("{quick:x?} {slow:x?}");
                for object in [quick, slow] {
                    assert!((object.start..object.end).contains(&address), "{said}");
                }
                assert!(quick.start <= slow.end && slow.start <= quick.end, "{said}");
                assert_eq!(theirs.header, ours.header, "{said}");
                assert!(theirs.header < theirs.end && ours.header < ours.end, "{said}");
            }
            let here = 0u8;
            assert!(at(&raw const here as u64).is_none() && listed(&raw const here as u64).is_none());
        }
    }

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
