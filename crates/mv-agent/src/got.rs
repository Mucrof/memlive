//! The agent loaded into a running program by mviewer, as root, rather
//! than preloaded: the program's calls reach it through its global offset
//! tables (GOT), whose slots for the functions the agent stands in for are
//! pointed at the agent's own.
//!
//! Those functions are the malloc family, the C++ operators new and delete
//! (through the trampolines of `cxx`), `dlopen`, `dlclose` (whose wrapper
//! forgets the rules of module `unwind`), and the exec family, whose
//! wrappers start the program executed with the agent preloaded. Every
//! loaded object but the agent and the dynamic loader is looked at: its
//! relocations of the types that fill GOT slots that name one of them. The
//! C library's own calls to malloc go through its slots too, as they reach
//! a preloaded malloc. Objects loaded later, however (the C library opens
//! some itself: NSS, iconv), bind to the agent too: the entries of those
//! functions in the symbol table of the object that defines them are
//! pointed at it. A slot in a RELRO segment, read-only once relocated, and
//! a symbol in a read-only segment, are written with their page made
//! writable for the moment.
//!
//! Detaching writes the symbols' old values back, then gives every slot
//! that points at the agent, whoever wrote it, the program's definition;
//! the agent stays loaded, since a thread may still be inside it. The agent
//! detaches by itself when mviewer is gone, from inside whatever call of the
//! program noticed it.
//!
//! Slots and symbols are written with the dynamic loader's lock of its list
//! of objects held, which `dl_iterate_phdr` holds while it calls back: the
//! dlopen wrapper may patch in several threads at once, and the lock is
//! recursive, so a thread that detaches from inside a call the program made
//! in such a callback does not wait for itself.

use core::ffi::{CStr, c_char, c_int, c_void};
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicUsize, Ordering};

/// The functions taken over besides the C++ operators, by name.
const NAMES: [&CStr; 15] = [
    c"malloc",
    c"free",
    c"calloc",
    c"realloc",
    c"memalign",
    c"aligned_alloc",
    c"posix_memalign",
    c"valloc",
    c"pvalloc",
    c"dlopen",
    c"execve",
    c"execv",
    c"execvp",
    c"execvpe",
    c"dlclose",
];
const DLOPEN: usize = 9;
const EXECVE: usize = 10;
const EXECVPE: usize = 13;

/// The program's definition of each of [`NAMES`], from its own lookup
/// when the agent was attached (0: it has none).
static REAL: [AtomicUsize; 15] = [const { AtomicUsize::new(0) }; 15];

/// The agent's function for each of [`NAMES`].
fn ours(i: usize) -> usize {
    use crate as a;
    match i {
        0 => a::malloc as unsafe extern "C" fn(usize) -> *mut c_void as usize,
        1 => a::free as unsafe extern "C" fn(*mut c_void) as usize,
        2 => a::calloc as unsafe extern "C" fn(usize, usize) -> *mut c_void as usize,
        3 => a::realloc as unsafe extern "C" fn(*mut c_void, usize) -> *mut c_void as usize,
        4 => a::memalign as unsafe extern "C" fn(usize, usize) -> *mut c_void as usize,
        5 => a::aligned_alloc as unsafe extern "C" fn(usize, usize) -> *mut c_void as usize,
        6 => a::posix_memalign as unsafe extern "C" fn(*mut *mut c_void, usize, usize) -> c_int as usize,
        7 => a::valloc as unsafe extern "C" fn(usize) -> *mut c_void as usize,
        8 => a::pvalloc as unsafe extern "C" fn(usize) -> *mut c_void as usize,
        DLOPEN => dlopen_hook as unsafe extern "C" fn(*const c_char, c_int) -> *mut c_void as usize,
        EXECVE => execve_hook as unsafe extern "C" fn(*const c_char, Argv, Argv) -> c_int as usize,
        11 => execv_hook as unsafe extern "C" fn(*const c_char, Argv) -> c_int as usize,
        12 => execvp_hook as unsafe extern "C" fn(*const c_char, Argv) -> c_int as usize,
        EXECVPE => execvpe_hook as unsafe extern "C" fn(*const c_char, Argv, Argv) -> c_int as usize,
        _ => a::dlclose as unsafe extern "C" fn(*mut c_void) -> c_int as usize,
    }
}

/// For a function the agent takes over: its own function, and the
/// program's definition (0 if it has none: nothing of it is taken).
fn hook(name: &[u8]) -> Option<(usize, usize)> {
    if let Some(i) = NAMES.iter().position(|n| n.to_bytes() == name) {
        return Some((ours(i), REAL[i].load(Ordering::Relaxed)));
    }
    crate::cxx::trampoline(name)
}

/// Every name taken over, the operators included.
fn each_name(mut f: impl FnMut(&[u8])) {
    for n in NAMES {
        f(n.to_bytes());
    }
    for n in crate::cxx::NAMES {
        f(n.to_bytes());
    }
}

/// Whether the agent is attached: the wrappers take over only then.
static ATTACHED: AtomicU32 = AtomicU32::new(0);
/// The memory files the program made for the agent: its rings and its
/// library, open while attached (an exec needs them), closed on detaching.
static RINGS_FD: AtomicI32 = AtomicI32::new(-1);
static LIB_FD: AtomicI32 = AtomicI32::new(-1);

/// Symbols whose value the agent wrote: where, the old value, and the
/// protection of their page.
const MAX_SYMS: usize = 64;
static SYM_AT: [AtomicUsize; MAX_SYMS] = [const { AtomicUsize::new(0) }; MAX_SYMS];
static SYM_OLD: [AtomicUsize; MAX_SYMS] = [const { AtomicUsize::new(0) }; MAX_SYMS];
static SYM_PROT: [AtomicI32; MAX_SYMS] = [const { AtomicI32::new(0) }; MAX_SYMS];
static SYMS: AtomicUsize = AtomicUsize::new(0);

/// What the agent could not point at itself, the pages read-only and
/// sealed against `mprotect` (`mseal`): the slots the latest pass over the
/// loaded objects left (every pass sees all of them), and the symbols its
/// attach left. Their sum goes to the shared header after each pass, so a slot
/// counts once however many libraries the program opens.
static SKIPPED_SLOTS: AtomicU32 = AtomicU32::new(0);
static SKIPPED_SYMS: AtomicU32 = AtomicU32::new(0);

fn publish_skipped() {
    crate::set_skipped_slots(SKIPPED_SLOTS.load(Ordering::Relaxed) + SKIPPED_SYMS.load(Ordering::Relaxed));
}

/// Runs `f` with the dynamic loader's lock of its list of objects held: it
/// is called back by `dl_iterate_phdr`, for the first object only.
unsafe fn locked(f: &mut dyn FnMut()) {
    unsafe extern "C" fn first(_: *mut libc::dl_phdr_info, _: usize, data: *mut c_void) -> c_int {
        let f = &mut *(data as *mut &mut dyn FnMut());
        f();
        1
    }
    let mut f = f;
    libc::dl_iterate_phdr(Some(first), &mut f as *mut &mut dyn FnMut() as *mut c_void);
}

/// Whether the program's slots point at the agent.
pub fn attached() -> bool {
    ATTACHED.load(Ordering::Acquire) != 0
}

/// Points the program's slots and symbols at the agent; the number of
/// slots written. `rings_fd` and `lib_fd` are the program's descriptors of
/// the agent's memory files.
pub unsafe fn attach(rings_fd: c_int, lib_fd: c_int) -> usize {
    for (i, name) in NAMES.iter().enumerate() {
        REAL[i].store(libc::dlsym(libc::RTLD_DEFAULT, name.as_ptr()) as usize, Ordering::Relaxed);
    }
    RINGS_FD.store(rings_fd, Ordering::Relaxed);
    LIB_FD.store(lib_fd, Ordering::Relaxed);
    ATTACHED.store(1, Ordering::Release);
    SKIPPED_SYMS.store(0, Ordering::Relaxed);
    let n = patch();
    locked(&mut || {
        each_name(|name| bind(name));
        publish_skipped();
    });
    n
}

/// Writes the old values back: the symbols, then every slot that points at
/// the agent; closes the memory files. The number of slots restored.
pub unsafe fn detach() -> usize {
    let mut restored = 0usize;
    locked(&mut || {
        ATTACHED.store(0, Ordering::Release);
        for k in 0..SYMS.load(Ordering::Relaxed) {
            let at = SYM_AT[k].load(Ordering::Relaxed);
            // Registered only once written, its page could be made
            // writable then; nothing else to do if it cannot now.
            let _ =
                write(at as *mut usize, SYM_OLD[k].load(Ordering::Relaxed), Some(SYM_PROT[k].load(Ordering::Relaxed)));
        }
        SYMS.store(0, Ordering::Relaxed);
        libc::dl_iterate_phdr(Some(restore_object), &mut restored as *mut usize as *mut c_void);
        for fd in [&RINGS_FD, &LIB_FD] {
            let f = fd.swap(-1, Ordering::Relaxed);
            if f >= 0 {
                libc::close(f);
            }
        }
    });
    restored
}

/// Points the slots of every loaded object at the agent, while it is
/// attached (it may have detached since the caller looked).
unsafe fn patch() -> usize {
    let mut pass = Pass::default();
    locked(&mut || {
        if ATTACHED.load(Ordering::Acquire) != 0 {
            libc::dl_iterate_phdr(Some(patch_object), &mut pass as *mut Pass as *mut c_void);
            // Every object was visited: the slots it left are all those
            // sealed now.
            SKIPPED_SLOTS.store(pass.skipped, Ordering::Relaxed);
            publish_skipped();
        }
    });
    pass.written
}

/// What a pass of [`patch_object`] over the loaded objects counts: the
/// slots it pointed at the agent, and those it could not, sealed.
#[derive(Default)]
struct Pass {
    written: usize,
    skipped: u32,
}

unsafe extern "C" fn dlopen_hook(name: *const c_char, flags: c_int) -> *mut c_void {
    // SAFETY: the program's own dlopen.
    let real: unsafe extern "C" fn(*const c_char, c_int) -> *mut c_void =
        core::mem::transmute(REAL[DLOPEN].load(Ordering::Relaxed));
    let h = real(name, flags);
    // Its slots bind to the agent through the symbols already; this also
    // takes those it bound to another definition of the same name.
    if !h.is_null() && ATTACHED.load(Ordering::Acquire) != 0 {
        patch();
    }
    h
}

// ----- exec ---------------------------------------------------------------------

type Argv = *const *const c_char;

unsafe extern "C" {
    static environ: Argv;
}

/// Most entries of an environment passed on with the agent's variables; a
/// larger one is passed on as it is (the program executed then runs
/// without the agent, and mviewer says so).
const MAX_ENV: usize = 1024;
/// Room for the two variables, the program's own LD_PRELOAD included.
const MAX_TEXT: usize = 2048;

/// `envp` with `LD_PRELOAD` naming the agent's library first and
/// `MVIEWER_AGENT_FD` its rings, built in `out` and `text`, on the caller's
/// stack: an exec may come from a child of vfork, which must not allocate.
unsafe fn with_agent(envp: Argv, out: &mut [*const c_char; MAX_ENV + 3], text: &mut [u8; MAX_TEXT]) -> Argv {
    let (rings, lib) = (RINGS_FD.load(Ordering::Relaxed), LIB_FD.load(Ordering::Relaxed));
    if envp.is_null() || rings < 0 || lib < 0 {
        return envp;
    }
    let mut n = 0;
    let mut theirs: &[u8] = b"";
    let mut i = 0;
    loop {
        let e = *envp.add(i);
        if e.is_null() {
            break;
        }
        i += 1;
        let entry = CStr::from_ptr(e).to_bytes();
        if let Some(v) = entry.strip_prefix(b"LD_PRELOAD=") {
            theirs = v;
            continue;
        }
        if entry.starts_with(b"MVIEWER_AGENT_FD=") {
            continue;
        }
        if n == MAX_ENV {
            return envp;
        }
        out[n] = e;
        n += 1;
    }
    let (fd, end) = {
        let mut w = Writer { buf: text, at: 0 };
        w.bytes(b"LD_PRELOAD=/proc/self/fd/");
        w.number(lib as u64);
        if !theirs.is_empty() {
            w.bytes(b":");
            w.bytes(theirs);
        }
        w.bytes(b"\0");
        let fd = w.at;
        w.bytes(b"MVIEWER_AGENT_FD=");
        w.number(rings as u64);
        w.bytes(b"\0");
        (fd, w.at)
    };
    if end > MAX_TEXT {
        return envp;
    }
    out[n] = text.as_ptr().cast();
    out[n + 1] = text.as_ptr().add(fd).cast();
    out[n + 2] = core::ptr::null();
    out.as_ptr()
}

/// Bytes written into a buffer, past whose end nothing is written (`at`
/// then tells that it was too small).
struct Writer<'a> {
    buf: &'a mut [u8; MAX_TEXT],
    at: usize,
}

impl Writer<'_> {
    fn bytes(&mut self, b: &[u8]) {
        for &c in b {
            if self.at < MAX_TEXT {
                self.buf[self.at] = c;
            }
            self.at += 1;
        }
    }

    fn number(&mut self, mut v: u64) {
        let mut digits = [0u8; 20];
        let mut n = 0;
        loop {
            digits[n] = b'0' + (v % 10) as u8;
            n += 1;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        for k in (0..n).rev() {
            self.bytes(&[digits[k]]);
        }
    }
}

/// Whether an exec should carry the agent: attached, recording, and
/// mviewer there.
fn carrying() -> bool {
    ATTACHED.load(Ordering::Acquire) != 0 && crate::recording() && crate::header().detached.load(Ordering::Relaxed) == 0
}

unsafe extern "C" fn execve_hook(path: *const c_char, argv: Argv, envp: Argv) -> c_int {
    // SAFETY: the program's own execve.
    let real: unsafe extern "C" fn(*const c_char, Argv, Argv) -> c_int =
        core::mem::transmute(REAL[EXECVE].load(Ordering::Relaxed));
    if !carrying() {
        return real(path, argv, envp);
    }
    let mut out = [core::ptr::null(); MAX_ENV + 3];
    let mut text = [0u8; MAX_TEXT];
    let env = with_agent(envp, &mut out, &mut text);
    real(path, argv, env)
}

unsafe extern "C" fn execv_hook(path: *const c_char, argv: Argv) -> c_int {
    execve_hook(path, argv, environ)
}

unsafe extern "C" fn execvpe_hook(file: *const c_char, argv: Argv, envp: Argv) -> c_int {
    // SAFETY: the program's own execvpe.
    let real: unsafe extern "C" fn(*const c_char, Argv, Argv) -> c_int =
        core::mem::transmute(REAL[EXECVPE].load(Ordering::Relaxed));
    if !carrying() {
        return real(file, argv, envp);
    }
    let mut out = [core::ptr::null(); MAX_ENV + 3];
    let mut text = [0u8; MAX_TEXT];
    let env = with_agent(envp, &mut out, &mut text);
    real(file, argv, env)
}

unsafe extern "C" fn execvp_hook(file: *const c_char, argv: Argv) -> c_int {
    execvpe_hook(file, argv, environ)
}

// ----- the tables -----------------------------------------------------------------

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

/// What an object's dynamic section says, as the dynamic loader left it
/// (its addresses made absolute).
struct Dynamic {
    base: usize,
    symtab: usize,
    strtab: usize,
    gnu_hash: usize,
    jmprel: usize,
    jmpsz: usize,
    rela: usize,
    relasz: usize,
    relro: (usize, usize),
}

/// The dynamic section of the object `info` describes, unless it is the
/// agent or the dynamic loader, or has none.
unsafe fn dynamic(info: &libc::dl_phdr_info) -> Option<Dynamic> {
    let base = info.dlpi_addr as usize;
    if base == own_base() || is_loader(info.dlpi_name) {
        return None;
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
    let mut d = Dynamic { base, symtab: 0, strtab: 0, gnu_hash: 0, jmprel: 0, jmpsz: 0, rela: 0, relasz: 0, relro };
    let mut e = dynamic? as *const Dyn;
    while (*e).d_tag != DT_NULL {
        let v = (*e).d_un as usize;
        match (*e).d_tag {
            DT_SYMTAB => d.symtab = v,
            DT_STRTAB => d.strtab = v,
            DT_GNU_HASH => d.gnu_hash = v,
            DT_JMPREL => d.jmprel = v,
            DT_PLTRELSZ => d.jmpsz = v,
            DT_RELA => d.rela = v,
            DT_RELASZ => d.relasz = v,
            _ => {}
        }
        e = e.add(1);
    }
    (d.symtab != 0 && d.strtab != 0).then_some(d)
}

/// Calls `f` with the slot and the symbol name of each relocation of `d`
/// that fills a GOT slot.
unsafe fn each_slot(d: &Dynamic, mut f: impl FnMut(*mut usize, &[u8])) {
    for (table, bytes) in [(d.jmprel, d.jmpsz), (d.rela, d.relasz)] {
        if table == 0 {
            continue;
        }
        let relocs = core::slice::from_raw_parts(table as *const Rela, bytes / size_of::<Rela>());
        for r in relocs {
            let kind = (r.r_info & 0xffff_ffff) as u32;
            if kind != GLOB_DAT && kind != JUMP_SLOT {
                continue;
            }
            let sym = &*(d.symtab as *const libc::Elf64_Sym).add((r.r_info >> 32) as usize);
            let name = CStr::from_ptr((d.strtab + sym.st_name as usize) as *const c_char).to_bytes();
            f((d.base + r.r_offset as usize) as *mut usize, name);
        }
    }
}

unsafe extern "C" fn patch_object(info: *mut libc::dl_phdr_info, _: usize, data: *mut c_void) -> c_int {
    let Some(d) = dynamic(&*info) else { return 0 };
    let pass = &mut *(data as *mut Pass);
    each_slot(&d, |at, name| {
        let Some((target, real)) = hook(name) else { return };
        let old = *at;
        if real == 0 || old == target || old == 0 {
            return;
        }
        let in_relro = (d.relro.0..d.relro.1).contains(&(at as usize));
        if write(at, target, in_relro.then_some(libc::PROT_READ)) {
            pass.written += 1;
        } else {
            pass.skipped += 1;
        }
    });
    0
}

unsafe extern "C" fn restore_object(info: *mut libc::dl_phdr_info, _: usize, data: *mut c_void) -> c_int {
    let Some(d) = dynamic(&*info) else { return 0 };
    let count = &mut *(data as *mut usize);
    each_slot(&d, |at, name| {
        let Some((ours, real)) = hook(name) else { return };
        if real != 0 && *at == ours {
            let in_relro = (d.relro.0..d.relro.1).contains(&(at as usize));
            if write(at, real, in_relro.then_some(libc::PROT_READ)) {
                *count += 1;
            }
        }
    });
    0
}

/// What [`bind_object`] looks for: a name, the agent's function, and the
/// program's definition.
struct Wanted<'a> {
    name: &'a [u8],
    ours: usize,
    real: usize,
}

/// Points the entries of `name` in the symbol table of the object that
/// holds the program's definition at the agent's function, so that the
/// objects bound later bind to it.
unsafe fn bind(name: &[u8]) {
    let Some((ours, real)) = hook(name) else { return };
    if real == 0 {
        return;
    }
    let mut want = Wanted { name, ours, real };
    libc::dl_iterate_phdr(Some(bind_object), &mut want as *mut Wanted as *mut c_void);
}

unsafe extern "C" fn bind_object(info: *mut libc::dl_phdr_info, _: usize, data: *mut c_void) -> c_int {
    let info = &*info;
    let want = &*(data as *const Wanted);
    let phdrs = core::slice::from_raw_parts(info.dlpi_phdr, info.dlpi_phnum as usize);
    let base = info.dlpi_addr as usize;
    let segment = |at: usize| {
        phdrs.iter().find(|p| {
            p.p_type == libc::PT_LOAD
                && (base + p.p_vaddr as usize..base + (p.p_vaddr + p.p_memsz) as usize).contains(&at)
        })
    };
    // Not the object whose loaded segments hold the definition: the next.
    if segment(want.real).is_none() {
        return 0;
    }
    let Some(d) = dynamic(info) else { return 1 };
    if d.gnu_hash == 0 {
        return 1;
    }
    each_symbol(&d, want.name, |sym| {
        let value = &raw mut (*sym).st_value;
        // Several versions of a name may be defined: only those that are
        // the program's definition.
        if (base as u64).wrapping_add(*value) != want.real as u64 {
            return;
        }
        let Some(p) = segment(value as usize) else { return };
        let k = SYMS.load(Ordering::Relaxed);
        if k == MAX_SYMS {
            return;
        }
        let prot = prot_of(p.p_flags);
        let old = *value as usize;
        // Registered for the detach to undo only once it is actually
        // redirected: a sealed, read-only symbol is counted as skipped and
        // left pointing at the program's own definition.
        if write(value.cast(), (want.ours as u64).wrapping_sub(base as u64) as usize, Some(prot)) {
            SYM_AT[k].store(value as usize, Ordering::Relaxed);
            SYM_OLD[k].store(old, Ordering::Relaxed);
            SYM_PROT[k].store(prot, Ordering::Relaxed);
            SYMS.store(k + 1, Ordering::Relaxed);
        } else {
            SKIPPED_SYMS.fetch_add(1, Ordering::Relaxed);
        }
    });
    1
}

/// Calls `f` with each entry of the symbol table of `d` named `name`,
/// found through its GNU hash table.
unsafe fn each_symbol(d: &Dynamic, name: &[u8], mut f: impl FnMut(*mut libc::Elf64_Sym)) {
    let table = d.gnu_hash as *const u32;
    let (nbuckets, symoffset, bloom_words) = (*table, *table.add(1), *table.add(2));
    if nbuckets == 0 {
        return;
    }
    let buckets = (d.gnu_hash + 16 + bloom_words as usize * 8) as *const u32;
    let chains = buckets.add(nbuckets as usize);
    let hash = name.iter().fold(5381u32, |h, &c| h.wrapping_mul(33).wrapping_add(c as u32));
    let mut i = *buckets.add((hash % nbuckets) as usize);
    if i < symoffset {
        return;
    }
    loop {
        let chain = *chains.add((i - symoffset) as usize);
        if chain | 1 == hash | 1 {
            let sym = (d.symtab as *mut libc::Elf64_Sym).add(i as usize);
            if CStr::from_ptr((d.strtab + (*sym).st_name as usize) as *const c_char).to_bytes() == name {
                f(sym);
            }
        }
        if chain & 1 != 0 {
            return;
        }
        i += 1;
    }
}

/// The protection of a loaded segment with program header flags `flags`.
fn prot_of(flags: u32) -> c_int {
    // ELF's PF_X, PF_W and PF_R.
    let mut prot = 0;
    if flags & 4 != 0 {
        prot |= libc::PROT_READ;
    }
    if flags & 2 != 0 {
        prot |= libc::PROT_WRITE;
    }
    if flags & 1 != 0 {
        prot |= libc::PROT_EXEC;
    }
    prot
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

// The relocations that fill GOT slots.
#[cfg(target_arch = "x86_64")]
const GLOB_DAT: u32 = 6;
#[cfg(target_arch = "x86_64")]
const JUMP_SLOT: u32 = 7;
#[cfg(target_arch = "aarch64")]
const GLOB_DAT: u32 = 1025;
#[cfg(target_arch = "aarch64")]
const JUMP_SLOT: u32 = 1026;
// ELF's dynamic tags (the libc crate's DT_ names are directory entries').
const DT_NULL: i64 = 0;
const DT_PLTRELSZ: i64 = 2;
const DT_STRTAB: i64 = 5;
const DT_SYMTAB: i64 = 6;
const DT_RELA: i64 = 7;
const DT_RELASZ: i64 = 8;
const DT_JMPREL: i64 = 23;
const DT_GNU_HASH: i64 = 0x6fff_fef5;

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

/// Writes a word that threads may be reading or calling through, its page
/// made writable for the moment when it has protection `prot` (`None`:
/// writable already). Through the system call itself: the C library's
/// mprotect is the agent's wrapper, which may stop the agent, and so
/// detach, from inside a detach.
///
/// Whether the word was written: a read-only page that `mprotect` cannot
/// make writable, because it is sealed (`mseal`), is left alone (writing it
/// would fault and kill the program); false then, and the caller counts it.
#[must_use]
unsafe fn write(at: *mut usize, value: usize, prot: Option<c_int>) -> bool {
    let page = 4096usize;
    let start = (at as usize) & !(page - 1);
    if let Some(p) = prot
        && sys_mprotect(start, page, p | libc::PROT_WRITE) != 0
    {
        return false;
    }
    core::ptr::write_volatile(at, value);
    if let Some(p) = prot {
        sys_mprotect(start, page, p);
    }
    true
}

unsafe fn sys_mprotect(start: usize, len: usize, prot: c_int) -> libc::c_long {
    libc::syscall(libc::SYS_mprotect, start, len, prot as libc::c_long)
}
