//! The agent loaded into a running program by mviewer, as root, rather
//! than preloaded: the program's calls reach it through its global offset
//! tables (GOT), whose slots for the malloc family are pointed at the agent's
//! functions.
//!
//! Every loaded object but the agent and the dynamic loader is looked at:
//! its relocations of the types that fill GOT slots (`R_X86_64_JUMP_SLOT`,
//! `R_X86_64_GLOB_DAT`) that name one of those functions, or `dlopen`, whose
//! wrapper does the same for the objects opened later. The C library's own
//! calls to malloc go through its slots too, as they reach a preloaded
//! malloc. A slot in the object's RELRO segment, read-only once relocated,
//! is written with its page made writable for the moment. The old values are
//! kept, and written back when mviewer detaches; the agent stays loaded,
//! since a thread may still be inside it. x86-64 only, as the rest of the
//! injection.

use core::ffi::{CStr, c_char, c_int, c_void};
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

/// Most slots kept.
const MAX: usize = 4096;

static SLOT_AT: [AtomicUsize; MAX] = [const { AtomicUsize::new(0) }; MAX];
static SLOT_OLD: [AtomicUsize; MAX] = [const { AtomicUsize::new(0) }; MAX];
/// Whether the slot lies in a RELRO segment, read-only but while written.
static SLOT_RELRO: [AtomicU32; MAX] = [const { AtomicU32::new(0) }; MAX];
static COUNT: AtomicUsize = AtomicUsize::new(0);
/// Taken while slots are written or restored: the dlopen wrapper may run
/// in several threads at once.
static LOCK: AtomicU32 = AtomicU32::new(0);
/// Whether the slots point at the agent: the dlopen wrapper patches what it
/// opens only then.
static ATTACHED: AtomicU32 = AtomicU32::new(0);
/// The program's dlopen.
static REAL_DLOPEN: AtomicUsize = AtomicUsize::new(0);

/// The agent's function for a slot of `name`.
fn hook(name: &[u8]) -> Option<usize> {
    use crate as a;
    Some(match name {
        b"malloc" => a::malloc as unsafe extern "C" fn(usize) -> *mut c_void as usize,
        b"free" => a::free as unsafe extern "C" fn(*mut c_void) as usize,
        b"calloc" => a::calloc as unsafe extern "C" fn(usize, usize) -> *mut c_void as usize,
        b"realloc" => a::realloc as unsafe extern "C" fn(*mut c_void, usize) -> *mut c_void as usize,
        b"memalign" => a::memalign as unsafe extern "C" fn(usize, usize) -> *mut c_void as usize,
        b"aligned_alloc" => a::aligned_alloc as unsafe extern "C" fn(usize, usize) -> *mut c_void as usize,
        b"posix_memalign" => {
            a::posix_memalign as unsafe extern "C" fn(*mut *mut c_void, usize, usize) -> c_int as usize
        }
        b"valloc" => a::valloc as unsafe extern "C" fn(usize) -> *mut c_void as usize,
        b"pvalloc" => a::pvalloc as unsafe extern "C" fn(usize) -> *mut c_void as usize,
        b"dlopen" => dlopen_hook as unsafe extern "C" fn(*const c_char, c_int) -> *mut c_void as usize,
        _ => return None,
    })
}

fn lock() {
    while LOCK.compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed).is_err() {
        core::hint::spin_loop();
    }
}

fn unlock() {
    LOCK.store(0, Ordering::Release);
}

/// Points the program's slots at the agent; the number of slots written.
pub unsafe fn attach() -> usize {
    REAL_DLOPEN.store(libc::dlsym(libc::RTLD_DEFAULT, c"dlopen".as_ptr()) as usize, Ordering::Relaxed);
    ATTACHED.store(1, Ordering::Release);
    patch()
}

/// Writes the old values back; the number of slots restored. Only slots of
/// objects still loaded: a library closed since took its own away.
pub unsafe fn detach() -> usize {
    lock();
    ATTACHED.store(0, Ordering::Release);
    let n = COUNT.load(Ordering::Relaxed);
    let mut restored = 0;
    for i in 0..n {
        let at = SLOT_AT[i].load(Ordering::Relaxed);
        if at != 0 && loaded(at) {
            write(at as *mut usize, SLOT_OLD[i].load(Ordering::Relaxed), SLOT_RELRO[i].load(Ordering::Relaxed) != 0);
            restored += 1;
        }
    }
    COUNT.store(0, Ordering::Relaxed);
    unlock();
    restored
}

/// Points the slots of every loaded object not seen yet at the agent.
unsafe fn patch() -> usize {
    lock();
    let before = COUNT.load(Ordering::Relaxed);
    libc::dl_iterate_phdr(Some(patch_object), core::ptr::null_mut());
    let n = COUNT.load(Ordering::Relaxed) - before;
    unlock();
    n
}

unsafe extern "C" fn dlopen_hook(name: *const c_char, flags: c_int) -> *mut c_void {
    // SAFETY: the program's own dlopen.
    let real: unsafe extern "C" fn(*const c_char, c_int) -> *mut c_void =
        core::mem::transmute(REAL_DLOPEN.load(Ordering::Relaxed));
    let h = real(name, flags);
    if !h.is_null() && ATTACHED.load(Ordering::Acquire) != 0 {
        patch();
    }
    h
}

/// The agent's own base address, whose object is left alone.
fn own_base() -> usize {
    let mut info = libc::Dl_info {
        dli_fname: core::ptr::null(),
        dli_fbase: core::ptr::null_mut(),
        dli_sname: core::ptr::null(),
        dli_saddr: core::ptr::null_mut(),
    };
    // SAFETY: dladdr fills `info` for an address of this library.
    unsafe { libc::dladdr(own_base as fn() -> usize as *const c_void, &mut info) };
    info.dli_fbase as usize
}

unsafe extern "C" fn patch_object(info: *mut libc::dl_phdr_info, _: usize, _: *mut c_void) -> c_int {
    let info = &*info;
    let base = info.dlpi_addr as usize;
    if base == own_base() || is_loader(info.dlpi_name) {
        return 0;
    }
    let phdrs = core::slice::from_raw_parts(info.dlpi_phdr, info.dlpi_phnum as usize);
    let mut dynamic = None;
    let mut relro = (0usize, 0usize);
    for p in phdrs {
        match p.p_type {
            libc::PT_DYNAMIC => dynamic = Some(base + p.p_vaddr as usize),
            libc::PT_GNU_RELRO => relro = (base + p.p_vaddr as usize, base + (p.p_vaddr + p.p_memsz) as usize),
            _ => {}
        }
    }
    let Some(dynamic) = dynamic else { return 0 };
    let (mut symtab, mut strtab, mut jmprel, mut jmpsz, mut rela, mut relasz) = (0, 0, 0, 0, 0, 0);
    let mut d = dynamic as *const Dyn;
    while (*d).d_tag != DT_NULL {
        // The dynamic loader has made these addresses absolute.
        let v = (*d).d_un as usize;
        match (*d).d_tag {
            DT_SYMTAB => symtab = v,
            DT_STRTAB => strtab = v,
            DT_JMPREL => jmprel = v,
            DT_PLTRELSZ => jmpsz = v,
            DT_RELA => rela = v,
            DT_RELASZ => relasz = v,
            _ => {}
        }
        d = d.add(1);
    }
    if symtab == 0 || strtab == 0 {
        return 0;
    }
    for (table, bytes) in [(jmprel, jmpsz), (rela, relasz)] {
        if table == 0 {
            continue;
        }
        let relocs = core::slice::from_raw_parts(table as *const Rela, bytes / size_of::<Rela>());
        for r in relocs {
            let kind = (r.r_info & 0xffff_ffff) as u32;
            if kind != R_X86_64_JUMP_SLOT && kind != R_X86_64_GLOB_DAT {
                continue;
            }
            let sym = &*(symtab as *const libc::Elf64_Sym).add((r.r_info >> 32) as usize);
            let name = CStr::from_ptr((strtab + sym.st_name as usize) as *const c_char).to_bytes();
            let Some(target) = hook(name) else { continue };
            let at = base + r.r_offset as usize;
            let old = *(at as *const usize);
            let n = COUNT.load(Ordering::Relaxed);
            if old == target || old == 0 || n >= MAX {
                continue;
            }
            let in_relro = (relro.0..relro.1).contains(&at);
            SLOT_AT[n].store(at, Ordering::Relaxed);
            SLOT_OLD[n].store(old, Ordering::Relaxed);
            SLOT_RELRO[n].store(in_relro as u32, Ordering::Relaxed);
            COUNT.store(n + 1, Ordering::Relaxed);
            write(at as *mut usize, target, in_relro);
        }
    }
    0
}

/// An entry of an object's dynamic section, and a relocation with addend.
#[repr(C)]
struct Dyn {
    d_tag: i64,
    d_un: u64,
}

#[repr(C)]
struct Rela {
    r_offset: u64,
    r_info: u64,
    r_addend: i64,
}

const R_X86_64_GLOB_DAT: u32 = 6;
const R_X86_64_JUMP_SLOT: u32 = 7;
// ELF's dynamic tags (the libc crate's DT_ names are directory entries').
const DT_NULL: i64 = 0;
const DT_PLTRELSZ: i64 = 2;
const DT_STRTAB: i64 = 5;
const DT_SYMTAB: i64 = 6;
const DT_RELA: i64 = 7;
const DT_RELASZ: i64 = 8;
const DT_JMPREL: i64 = 23;

/// Whether `name` is the dynamic loader's, whose allocations the agent must
/// not see (it makes thread-local storage blocks, the agent's included).
unsafe fn is_loader(name: *const c_char) -> bool {
    if name.is_null() {
        return false;
    }
    let n = CStr::from_ptr(name).to_bytes();
    let file = n.rsplit(|&b| b == b'/').next().unwrap_or(n);
    file.starts_with(b"ld-linux") || file.starts_with(b"ld.so")
}

/// Writes a slot, an aligned word that threads may be calling through, its
/// page made writable for the moment if it is read-only.
unsafe fn write(at: *mut usize, value: usize, read_only: bool) {
    let page = 4096usize;
    let start = (at as usize) & !(page - 1);
    if read_only {
        libc::mprotect(start as *mut c_void, page, libc::PROT_READ | libc::PROT_WRITE);
    }
    core::ptr::write_volatile(at, value);
    if read_only {
        libc::mprotect(start as *mut c_void, page, libc::PROT_READ);
    }
}

/// Whether `at` lies in a segment of an object loaded now.
unsafe fn loaded(at: usize) -> bool {
    unsafe extern "C" fn find(info: *mut libc::dl_phdr_info, _: usize, data: *mut c_void) -> c_int {
        let info = &*info;
        let at = *(data as *const usize);
        let phdrs = core::slice::from_raw_parts(info.dlpi_phdr, info.dlpi_phnum as usize);
        let base = info.dlpi_addr as usize;
        let hit = phdrs.iter().any(|p| {
            p.p_type == libc::PT_LOAD
                && (base + p.p_vaddr as usize..base + (p.p_vaddr + p.p_memsz) as usize).contains(&at)
        });
        hit as c_int
    }
    let mut at = at;
    libc::dl_iterate_phdr(Some(find), &mut at as *mut usize as *mut c_void) != 0
}
