//! The agent loaded into a running program by memlive, as root, rather
//! than preloaded. The program's calls reach it through the program's
//! global offset tables (GOT): the agent points the slots of the functions
//! it stands in for at its own.
//!
//! # What is taken over
//!
//! The functions are:
//!
//! - the malloc family;
//! - the C++ operators new and delete (through the trampolines of `cxx`);
//! - `dlopen`;
//! - `dlclose`, whose wrapper forgets the rules of module `unwind`;
//! - the exec family, whose wrappers start the program executed with the
//!   agent preloaded.
//!
//! Every loaded object but the agent and the dynamic loader is looked at.
//! Among its relocations of the types that fill GOT slots, those that name
//! one of these functions give the slots; a slot is taken only if it holds
//! the program's definition. A slot bound to another definition of the name
//! keeps it: an allocator of a library's own, opened with `RTLD_DEEPBIND`,
//! whose blocks the C library's `free` cannot take. Such slots are counted
//! for memlive, which warns that calls through them are not traced.
//!
//! The C library's own calls to malloc go through its slots too, as they
//! reach a preloaded malloc. Objects loaded later (the C library opens some
//! itself: NSS, iconv) bind to the agent as well, because the entries of
//! these functions in the symbol table of the object that defines them are
//! pointed at it.
//!
//! A slot in a RELRO segment (read-only once relocated), and a symbol in a
//! read-only segment, are written with their page made writable for the
//! moment.
//!
//! # Detaching
//!
//! Detaching writes the symbols' old values back, then gives every slot that
//! points at the agent, whoever wrote it, the program's definition. That is
//! what each held: a slot bound through a symbol the agent wrote would have
//! been bound to that definition. The agent stays loaded, since a thread may
//! still be inside it. When memlive is gone, the agent detaches by itself,
//! from inside whatever call of the program noticed it.
//!
//! # Locks
//!
//! Slots and symbols are written while holding the dynamic loader's lock on
//! its list of objects, which `dl_iterate_phdr` holds while it calls back.
//! The dlopen wrapper may patch in several threads at once. The lock is
//! recursive, so a thread that detaches from inside a call the program made
//! in such a callback does not wait for itself.
//!
//! Nothing called back takes the loader's other lock, the one for loading,
//! as `dladdr`, `dlsym` and `dlopen` do. `dlopen` and `dlclose` take that
//! lock first and the list's second, so a callback that took it could wait
//! for a thread that waits for the callback's own.
//!
//! The loader lists an object it opens before it relocates it, so slots are
//! written only once no listed object can still be awaiting its relocation
//! ([`settled`]).

use core::ffi::{CStr, c_char, c_int, c_void};
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicUsize, Ordering};

use mlv_ebpf_common::agent::ASAN_OPTION;

use crate::object;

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
/// is called back by `dl_iterate_phdr`, for the first object only, with the
/// count of objects the loader has ever added to its lists (`dlpi_adds`).
unsafe fn locked(f: &mut dyn FnMut(u64)) {
    unsafe extern "C" fn first(info: *mut libc::dl_phdr_info, _: usize, data: *mut c_void) -> c_int {
        let f = &mut *(data as *mut &mut dyn FnMut(u64));
        f((*info).dlpi_adds);
        1
    }
    let mut f = f;
    object::each(first, &mut f as *mut &mut dyn FnMut(u64) as *mut c_void);
}

/// How many times [`settled`] tries before it gives up.
const SETTLE_TRIES: u32 = 1000;

/// Runs `f` as [`locked`] does, once no object on the loader's lists can
/// still be awaiting its relocation; false if it could not (`f` did not
/// run). The loader lists an object it opens before it relocates it: a
/// slot written then would be written over, or, bound lazily, have the
/// object's base added to the agent's address, a jump into nowhere, and a
/// RELRO page the agent made read-only again would fault the loader still
/// writing it. The loader holds its lock of loading from before it lists an
/// object until it is done relocating it. So the count of objects ever
/// listed is read, that lock taken and let go (outside any callback), and
/// `f` runs only if the count has not moved meanwhile: every object listed
/// then was listed before the lock was taken, by a load that had ended.
/// Otherwise all again: a thread that opened a library in between.
unsafe fn settled(f: &mut dyn FnMut()) -> bool {
    let mut before = 0u64;
    locked(&mut |adds| before = adds);
    for _ in 0..SETTLE_TRIES {
        wait_for_loading();
        let (mut ran, mut now) = (false, before);
        locked(&mut |adds| {
            now = adds;
            if adds == before {
                f();
                ran = true;
            }
        });
        if ran {
            return true;
        }
        before = now;
    }
    false
}

/// Waits for a `dlopen` or `dlclose` under way in another thread to end:
/// `dladdr` takes the loader's lock of loading, which they hold throughout.
/// Never from a callback of `dl_iterate_phdr` (see the module's
/// documentation).
unsafe fn wait_for_loading() {
    let mut info: libc::Dl_info = core::mem::zeroed();
    libc::dladdr(wait_for_loading as unsafe fn() as *const c_void, &mut info);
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
        REAL[i].store(definition(name), Ordering::Relaxed);
    }
    RINGS_FD.store(rings_fd, Ordering::Relaxed);
    LIB_FD.store(lib_fd, Ordering::Relaxed);
    ATTACHED.store(1, Ordering::Release);
    SKIPPED_SYMS.store(0, Ordering::Relaxed);
    let n = patch();
    // The symbols are those of the objects that hold the program's
    // definitions, loaded before: none is awaiting its relocation.
    locked(&mut |_| {
        each_name(|name| bind(name));
        publish_skipped();
    });
    n
}

/// Forgets the memory files' descriptors, which memlive closes itself: an
/// agent that took no slot stops without closing them (see
/// `memlive_agent_attach`).
pub fn forget_files() {
    RINGS_FD.store(-1, Ordering::Relaxed);
    LIB_FD.store(-1, Ordering::Relaxed);
}

/// Writes the old values back: the symbols, then every slot that points at
/// the agent; closes the memory files. The number of slots restored.
pub unsafe fn detach() -> usize {
    let mut restored = 0usize;
    // Only slots and symbols that hold the agent's address are written,
    // which it wrote itself into objects then relocated: no need to wait
    // for the loader, which a thread that stops the agent from inside a
    // callback of the program's could not do (see `wait_for_loading`).
    locked(&mut |_| {
        ATTACHED.store(0, Ordering::Release);
        for k in 0..SYMS.load(Ordering::Relaxed) {
            let at = SYM_AT[k].load(Ordering::Relaxed);
            // Registered only once written, its page could be made
            // writable then; nothing else to do if it cannot now.
            let _ =
                write(at as *mut usize, SYM_OLD[k].load(Ordering::Relaxed), Some(SYM_PROT[k].load(Ordering::Relaxed)));
        }
        SYMS.store(0, Ordering::Relaxed);
        object::each(restore_object, &mut restored as *mut usize as *mut c_void);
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
    settled(&mut || {
        if ATTACHED.load(Ordering::Acquire) != 0 {
            object::each(patch_object, &mut pass as *mut Pass as *mut c_void);
            // Every object was visited: the slots it left are all those
            // sealed now, and all those bound to another definition.
            SKIPPED_SLOTS.store(pass.skipped, Ordering::Relaxed);
            publish_skipped();
            crate::set_foreign_slots(pass.foreign);
        }
    });
    pass.written
}

/// What a pass of [`patch_object`] over the loaded objects counts: the
/// slots it pointed at the agent, those it could not, sealed, and those
/// bound to another definition than the program's, which it left.
#[derive(Default)]
struct Pass {
    written: usize,
    skipped: u32,
    foreign: u32,
}

unsafe extern "C" fn dlopen_hook(name: *const c_char, flags: c_int) -> *mut c_void {
    // SAFETY: the program's own dlopen.
    let real: unsafe extern "C" fn(*const c_char, c_int) -> *mut c_void =
        core::mem::transmute(REAL[DLOPEN].load(Ordering::Relaxed));
    let h = real(name, flags);
    // Its slots bind to the agent through the symbols already; this also
    // takes those it bound to the program's definition all the same (its
    // symbol sealed, say), and counts those bound to another.
    if !h.is_null() && ATTACHED.load(Ordering::Acquire) != 0 {
        let _errno = crate::KeepErrno::new();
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
/// without the agent, and memlive says so).
const MAX_ENV: usize = 1024;
/// Room for the three variables, with what the program has in them itself.
const MAX_TEXT: usize = 2048;

/// `envp` with `LD_PRELOAD` naming the agent's library first and
/// `MEMLIVE_AGENT_FD` its rings, and with [`ASAN_OPTION`] among the program's
/// `ASAN_OPTIONS`, built in `out` and `text`, on the caller's stack: an exec may
/// come from a child of vfork, which must not allocate.
unsafe fn with_agent(envp: Argv, out: &mut [*const c_char; MAX_ENV + 4], text: &mut [u8; MAX_TEXT]) -> Argv {
    let (rings, lib) = (RINGS_FD.load(Ordering::Relaxed), LIB_FD.load(Ordering::Relaxed));
    if envp.is_null() || rings < 0 || lib < 0 {
        return envp;
    }
    let mut n = 0;
    let (mut theirs, mut options): (&[u8], &[u8]) = (b"", b"");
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
        if let Some(v) = entry.strip_prefix(b"ASAN_OPTIONS=") {
            options = v;
            continue;
        }
        if entry.starts_with(b"MEMLIVE_AGENT_FD=") {
            continue;
        }
        if n == MAX_ENV {
            return envp;
        }
        out[n] = e;
        n += 1;
    }
    let (fd, asan, end) = {
        let mut w = Writer { buf: text, at: 0 };
        w.bytes(b"LD_PRELOAD=/proc/self/fd/");
        w.number(lib as u64);
        if !theirs.is_empty() {
            w.bytes(b":");
            w.bytes(theirs);
        }
        w.bytes(b"\0");
        let fd = w.at;
        w.bytes(b"MEMLIVE_AGENT_FD=");
        w.number(rings as u64);
        w.bytes(b"\0");
        let asan = w.at;
        w.bytes(b"ASAN_OPTIONS=");
        if !options.is_empty() {
            w.bytes(options);
            w.bytes(b":");
        }
        w.bytes(ASAN_OPTION.as_bytes());
        w.bytes(b"\0");
        (fd, asan, w.at)
    };
    if end > MAX_TEXT {
        return envp;
    }
    out[n] = text.as_ptr().cast();
    out[n + 1] = text.as_ptr().add(fd).cast();
    out[n + 2] = text.as_ptr().add(asan).cast();
    out[n + 3] = core::ptr::null();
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
/// memlive there.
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
    let mut out = [core::ptr::null(); MAX_ENV + 4];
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
    let mut out = [core::ptr::null(); MAX_ENV + 4];
    let mut text = [0u8; MAX_TEXT];
    let env = with_agent(envp, &mut out, &mut text);
    real(file, argv, env)
}

unsafe extern "C" fn execvp_hook(file: *const c_char, argv: Argv) -> c_int {
    execvpe_hook(file, argv, environ)
}

// ----- the tables -----------------------------------------------------------------

/// Whether `info` describes the agent's own object: one of its loaded
/// segments holds this function. From the program headers alone: `dladdr`,
/// which would say it, takes the loader's lock of loading, never taken in a
/// callback (see the module's documentation).
unsafe fn is_own(info: &libc::dl_phdr_info) -> bool {
    let here = is_own as unsafe fn(&libc::dl_phdr_info) -> bool as usize;
    let base = info.dlpi_addr as usize;
    core::slice::from_raw_parts(info.dlpi_phdr, info.dlpi_phnum as usize).iter().any(|p| {
        p.p_type == libc::PT_LOAD
            && (base + p.p_vaddr as usize..base + (p.p_vaddr + p.p_memsz) as usize).contains(&here)
    })
}

/// The system's page size: 4 KiB on x86-64, 4, 16 or 64 KiB on aarch64.
fn page_size() -> usize {
    // SAFETY: no argument to check; the C library returns a number it
    // keeps, taking no lock.
    (unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).max(4096) as usize
}

/// The pages the dynamic loader made read-only for a RELRO segment from
/// `start` to `end`: both ends rounded down to a page, as the loader
/// rounds them, so that the segment's last page, which it shares with the
/// data that follows when the segment does not end on a page boundary,
/// stays writable. Taking the segment's own end, or assuming 4 KiB pages,
/// would make that shared page read-only again after a slot in it is
/// written (with 64 KiB pages, say), and the program would fault at its
/// next write to that data.
fn relro_pages(start: usize, end: usize, page: usize) -> (usize, usize) {
    (start & !(page - 1), end & !(page - 1))
}

/// What an object's dynamic section says, its addresses made absolute.
struct Dynamic {
    base: usize,
    symtab: usize,
    strtab: usize,
    gnu_hash: usize,
    jmprel: usize,
    jmpsz: usize,
    rela: usize,
    relasz: usize,
    /// The pages of its RELRO segment that are read-only ([`relro_pages`]).
    relro: (usize, usize),
}

/// The dynamic section of the object `info` describes, unless it is the
/// agent or the dynamic loader, or has none.
unsafe fn dynamic(info: &libc::dl_phdr_info) -> Option<Dynamic> {
    if is_own(info) || is_loader(info.dlpi_name) { None } else { dynamic_section(info) }
}

/// The dynamic section of the object `info` describes, if it has one.
unsafe fn dynamic_section(info: &libc::dl_phdr_info) -> Option<Dynamic> {
    let base = info.dlpi_addr as usize;
    let phdrs = core::slice::from_raw_parts(info.dlpi_phdr, info.dlpi_phnum as usize);
    let mut dynamic = None;
    // Whether the dynamic loader made the section's addresses absolute in
    // place, which it does only where the section's segment is writable:
    // the kernel's vDSO has it read-only (`PF_R` alone), and its addresses
    // stay offsets from its base (0x248 for its symbols here).
    let mut relocated = true;
    let mut relro = (0usize, 0usize);
    for p in phdrs {
        match p.p_type {
            libc::PT_DYNAMIC => {
                dynamic = Some(base + p.p_vaddr as usize);
                relocated = p.p_flags & libc::PF_W != 0;
            }
            libc::PT_GNU_RELRO => {
                relro = relro_pages(base + p.p_vaddr as usize, base + (p.p_vaddr + p.p_memsz) as usize, page_size())
            }
            _ => {}
        }
    }
    read_section(base, dynamic?, relocated, relro)
}

/// Reads the dynamic section at `at` of the object that is loaded at `base`.
/// `relocated` says whether the addresses in it are absolute already.
unsafe fn read_section(base: usize, at: usize, relocated: bool, relro: (usize, usize)) -> Option<Dynamic> {
    let mut d = Dynamic { base, symtab: 0, strtab: 0, gnu_hash: 0, jmprel: 0, jmpsz: 0, rela: 0, relasz: 0, relro };
    let mut e = at as *const Dyn;
    while (*e).d_tag != DT_NULL {
        let v = (*e).d_un as usize;
        let at = if relocated || v == 0 { v } else { base + v };
        match (*e).d_tag {
            DT_SYMTAB => d.symtab = at,
            DT_STRTAB => d.strtab = at,
            DT_GNU_HASH => d.gnu_hash = at,
            DT_JMPREL => d.jmprel = at,
            DT_PLTRELSZ => d.jmpsz = v,
            DT_RELA => d.rela = at,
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
        // Only a slot that holds the program's definition. A slot bound to an
        // allocator of a library's own is left alone: taken, its calls would be
        // passed on to the C library, whose free aborts on the library's
        // blocks, and detaching would write the C library's functions into it
        // for good. One bound to another definition keeps it, counted; one not
        // bound yet, which holds its object's PLT code, binds to the agent
        // through the definition's symbol at its first call ([`bind`]).
        if old != real {
            if defines(old, name) {
                pass.foreign += 1;
            }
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
    object::each(bind_object, &mut want as *mut Wanted as *mut c_void);
}

/// The loaded segment of the object `info` describes that holds the address
/// `at`.
unsafe fn segment(info: &libc::dl_phdr_info, at: usize) -> Option<&libc::Elf64_Phdr> {
    let base = info.dlpi_addr as usize;
    core::slice::from_raw_parts(info.dlpi_phdr, info.dlpi_phnum as usize).iter().find(|p| {
        p.p_type == libc::PT_LOAD && (base + p.p_vaddr as usize..base + (p.p_vaddr + p.p_memsz) as usize).contains(&at)
    })
}

unsafe extern "C" fn bind_object(info: *mut libc::dl_phdr_info, _: usize, data: *mut c_void) -> c_int {
    let info = &*info;
    let want = &*(data as *const Wanted);
    let base = info.dlpi_addr as usize;
    let segment = |at: usize| segment(info, at);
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

/// The address of `name` in the library that is loaded at `base`, with its
/// dynamic section at `section`; 0 if the library does not define it.
pub(crate) unsafe fn defined_at(base: usize, section: usize, name: &CStr) -> usize {
    let mut at = 0;
    if let Some(d) = read_section(base, section, true, (0, 0)).filter(|d| d.gnu_hash != 0) {
        each_symbol(&d, name.to_bytes(), |sym| {
            if (*sym).st_shndx != SHN_UNDEF {
                at = base + (*sym).st_value as usize;
            }
        });
    }
    at
}

/// Where the program's calls of `name` end up: the definition the dynamic
/// loader's lookup in the program finds (`dlsym` with `RTLD_DEFAULT`), or,
/// when that is an executable's canonical PLT entry, the first other
/// loaded object that defines the name. A non-PIE executable that takes
/// the address of a function it imports (python3 takes `malloc`'s and
/// `free`'s) carries an undefined symbol whose value is the PLT stub it
/// calls the function through, so that the function has one address
/// everywhere, and the lookup returns that stub. The stub jumps through
/// the executable's own slot for the function, which the agent points at
/// itself: called as the next function, it led back into the agent, which
/// called it again, until the thread's stack ran out. The object the
/// executable's slot was bound to is the first in load order, after the
/// executable, that defines the name; the agent and the dynamic loader are
/// passed over. Calls the dynamic loader, which must not be busy in this
/// thread.
pub(crate) unsafe fn definition(name: &CStr) -> usize {
    let found = libc::dlsym(libc::RTLD_DEFAULT, name.as_ptr()) as usize;
    if found == 0 || !plt_entry(found, name.to_bytes()) {
        return found;
    }
    first_definitions(&[name])[0]
}

/// Whether `addr` is a definition of `name` in a loaded object (but the
/// agent and the dynamic loader): the value of a defined entry of that name
/// in its symbol table. A slot that holds such an address is bound to that
/// definition; one that holds an executable's canonical PLT entry, or its
/// own object's PLT code (not bound yet), is not.
unsafe fn defines(addr: usize, name: &[u8]) -> bool {
    struct Look<'a> {
        addr: usize,
        name: &'a [u8],
        found: bool,
    }
    unsafe extern "C" fn visit(info: *mut libc::dl_phdr_info, _: usize, data: *mut c_void) -> c_int {
        let look = &mut *(data as *mut Look);
        let Some(d) = dynamic(&*info) else { return 0 };
        if d.gnu_hash == 0 {
            return 0;
        }
        each_symbol(&d, look.name, |sym| {
            if (*sym).st_shndx != SHN_UNDEF && d.base.wrapping_add((*sym).st_value as usize) == look.addr {
                look.found = true;
            }
        });
        look.found as c_int
    }
    let mut look = Look { addr, name, found: false };
    // Called back by `dl_iterate_phdr` already: the loader's lock of its
    // list is recursive, and no other is taken.
    object::each(visit, &mut look as *mut Look as *mut c_void);
    look.found
}

/// Whether `addr` is the value of an undefined symbol named `name` in a
/// loaded object: an executable's canonical PLT entry for the function.
unsafe fn plt_entry(addr: usize, name: &[u8]) -> bool {
    struct Look<'a> {
        addr: usize,
        name: &'a [u8],
        stub: bool,
    }
    unsafe extern "C" fn visit(info: *mut libc::dl_phdr_info, _: usize, data: *mut c_void) -> c_int {
        let look = &mut *(data as *mut Look);
        let Some(d) = dynamic(&*info) else { return 0 };
        if d.gnu_hash == 0 {
            return 0;
        }
        each_symbol(&d, look.name, |sym| {
            if (*sym).st_shndx == SHN_UNDEF && d.base.wrapping_add((*sym).st_value as usize) == look.addr {
                look.stub = true;
            }
        });
        look.stub as c_int
    }
    let mut look = Look { addr, name, stub: false };
    object::each(visit, &mut look as *mut Look as *mut c_void);
    look.stub
}

/// The address of the first definition of each of `names` among the loaded
/// objects, in load order, the agent and the dynamic loader aside. It is 0 if
/// there is none, or if it is an indirect function (`STT_GNU_IFUNC`), whose
/// address only its resolver knows: the name is then not taken over.
pub(crate) unsafe fn first_definitions<const N: usize>(names: &[&CStr; N]) -> [usize; N] {
    struct Find<'a, const N: usize> {
        names: &'a [&'a CStr; N],
        found: [Option<usize>; N],
    }
    unsafe extern "C" fn visit<const N: usize>(info: *mut libc::dl_phdr_info, _: usize, data: *mut c_void) -> c_int {
        let find = &mut *(data as *mut Find<N>);
        let Some(d) = dynamic(&*info) else { return 0 };
        if d.gnu_hash == 0 {
            return 0;
        }
        for (name, found) in find.names.iter().zip(&mut find.found) {
            if found.is_some() {
                continue;
            }
            each_symbol(&d, name.to_bytes(), |sym| {
                let s = &*sym;
                // STB_GLOBAL (1) or STB_WEAK (2); STT_GNU_IFUNC is type 10.
                let binding = s.st_info >> 4;
                if found.is_none() && s.st_shndx != SHN_UNDEF && s.st_value != 0 && (binding == 1 || binding == 2) {
                    *found = Some(if (s.st_info & 0xf) == 10 { 0 } else { d.base + s.st_value as usize });
                }
            });
        }
        find.found.iter().all(Option::is_some) as c_int
    }
    let mut find = Find { names, found: [None; N] };
    object::each(visit::<N>, &mut find as *mut Find<N> as *mut c_void);
    find.found.map(|f| f.unwrap_or(0))
}

/// Takes those of the agent's own functions `names` that `which` picks out
/// of its symbol table. The dynamic loader's lookups pass over the agent from
/// then on, and find the definition they would find without it, or none. A slot
/// bound to the agent's function before keeps it.
///
/// Nothing changes where the page cannot be made writable. No other thread may
/// be looking symbols up: it could find the symbol and then read its value as 0.
pub(crate) unsafe fn withdraw<const N: usize>(names: &[&CStr; N], which: impl Fn(usize) -> bool) {
    struct Own<'a, const N: usize> {
        names: &'a [&'a CStr; N],
        symbols: [*mut libc::Elf64_Sym; N],
        prot: c_int,
    }
    unsafe extern "C" fn visit<const N: usize>(info: *mut libc::dl_phdr_info, _: usize, data: *mut c_void) -> c_int {
        let info = &*info;
        if !is_own(info) {
            return 0;
        }
        let own = &mut *(data as *mut Own<N>);
        if let Some(d) = dynamic_section(info)
            && d.gnu_hash != 0
            && let Some(p) = segment(info, d.symtab)
        {
            own.prot = prot_of(p.p_flags);
            for (name, symbol) in own.names.iter().zip(&mut own.symbols) {
                each_symbol(&d, name.to_bytes(), |sym| *symbol = sym);
            }
        }
        1
    }
    let mut own = Own { names, symbols: [core::ptr::null_mut(); N], prot: 0 };
    object::each(visit::<N>, &mut own as *mut Own<N> as *mut c_void);
    let symbols = || own.symbols.iter().enumerate().filter(|&(i, s)| !s.is_null() && which(i)).map(|(_, &s)| s);
    let (Some(first), Some(last)) = (symbols().min(), symbols().max()) else { return };
    // One change of protection for all of them: the table is a page or two.
    let start = first as usize & !(page_size() - 1);
    let len = last.add(1) as usize - start;
    if sys_mprotect(start, len, own.prot | libc::PROT_WRITE) != 0 {
        return;
    }
    for symbol in symbols() {
        core::ptr::write_volatile(&raw mut (*symbol).st_value, 0);
        core::ptr::write_volatile(&raw mut (*symbol).st_shndx, SHN_UNDEF);
    }
    sys_mprotect(start, len, own.prot);
}

/// An undefined symbol's section index.
const SHN_UNDEF: u16 = 0;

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
const GLOB_DAT: u32 = mlv_ebpf_common::arch::native::R_GLOB_DAT;
const JUMP_SLOT: u32 = mlv_ebpf_common::arch::native::R_JUMP_SLOT;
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

/// The dynamic loader's code, its executable segment (start and end), or
/// (0, 0) if no loaded object is named as the loader. Found by name, as
/// [`dynamic`] passes the loader over: the auxiliary vector's `AT_BASE`,
/// the kernel's word for where the loader is, is 0 in a program started
/// through the loader (`ld-linux-x86-64.so.2 ./program`), which lists it
/// under its usual name all the same.
pub(crate) unsafe fn loader_code() -> (usize, usize) {
    unsafe extern "C" fn visit(info: *mut libc::dl_phdr_info, _: usize, data: *mut c_void) -> c_int {
        let info = &*info;
        if !is_loader(info.dlpi_name) {
            return 0;
        }
        let base = info.dlpi_addr as usize;
        for p in core::slice::from_raw_parts(info.dlpi_phdr, info.dlpi_phnum as usize) {
            if p.p_type == libc::PT_LOAD && p.p_flags & libc::PF_X != 0 {
                *(data as *mut (usize, usize)) = (base + p.p_vaddr as usize, base + (p.p_vaddr + p.p_memsz) as usize);
                return 1;
            }
        }
        0
    }
    let mut code = (0usize, 0usize);
    object::each(visit, &mut code as *mut (usize, usize) as *mut c_void);
    code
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
    let page = page_size();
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The lookups read the symbols of every loaded object, the kernel's
    /// vDSO included, whose dynamic section holds offsets where the others
    /// hold addresses (read as addresses, they faulted in every program the
    /// agent was loaded into): in this position-independent test program,
    /// the C library's `malloc` is what the dynamic loader finds, no
    /// canonical PLT entry stands in for it, and it is the first definition
    /// in load order.
    #[test]
    fn the_c_librarys_malloc_is_found_through_every_loaded_object() {
        // SAFETY: valid names and a valid handle; the dynamic loader is not
        // busy in this thread.
        unsafe {
            let c = libc::dlopen(c"libc.so.6".as_ptr(), libc::RTLD_NOW | libc::RTLD_NOLOAD);
            assert!(!c.is_null(), "the C library is loaded");
            let in_c = libc::dlsym(c, c"malloc".as_ptr()) as usize;
            let found = libc::dlsym(libc::RTLD_DEFAULT, c"malloc".as_ptr()) as usize;
            assert_ne!(in_c, 0);
            assert!(!plt_entry(found, b"malloc"), "no undefined symbol has the value of malloc");
            assert_eq!(definition(c"malloc"), found);
            assert_eq!(first_definitions(&[c"mlv_agent_no_such_function", c"malloc"]), [0, in_c]);
            libc::dlclose(c);
        }
    }

    /// The pages taken as read-only for a RELRO segment are those the
    /// dynamic loader protected, both ends rounded down to the system's
    /// page: with 64 KiB pages (aarch64), a segment that ends inside a page
    /// leaves that page, which holds data, writable, and one that fits in a
    /// page leaves nothing read-only. In this process, every page taken so
    /// is read-only.
    #[test]
    fn relro_pages_are_those_the_loader_protected() {
        assert_eq!(relro_pages(0x2_0d10, 0x2_ff00, 0x1_0000), (0x2_0000, 0x2_0000));
        assert_eq!(relro_pages(0x2_0d10, 0x4_0100, 0x1_0000), (0x2_0000, 0x4_0000));
        assert_eq!(relro_pages(0x2_0d10, 0x2_ff00, 4096), (0x2_0000, 0x2_f000));
        assert_eq!(relro_pages(0x2_0000, 0x3_0000, 4096), (0x2_0000, 0x3_0000));
        let maps = std::fs::read_to_string("/proc/self/maps").expect("reading this process's mappings");
        let writable: Vec<(usize, usize)> = maps
            .lines()
            .filter_map(|l| {
                let (range, rest) = l.split_once(' ')?;
                if rest.as_bytes().get(1) != Some(&b'w') {
                    return None;
                }
                let (lo, hi) = range.split_once('-')?;
                Some((usize::from_str_radix(lo, 16).ok()?, usize::from_str_radix(hi, 16).ok()?))
            })
            .collect();
        unsafe extern "C" fn visit(info: *mut libc::dl_phdr_info, _: usize, data: *mut c_void) -> c_int {
            let found = &mut *(data as *mut Vec<(usize, usize)>);
            if let Some(d) = dynamic(&*info)
                && d.relro.0 < d.relro.1
            {
                found.push(d.relro);
            }
            0
        }
        let mut relro: Vec<(usize, usize)> = Vec::new();
        // SAFETY: the callback only reads the program headers and dynamic
        // sections the loader lists.
        unsafe { libc::dl_iterate_phdr(Some(visit), &mut relro as *mut Vec<(usize, usize)> as *mut c_void) };
        assert!(!relro.is_empty(), "no loaded object has a RELRO segment");
        let page = page_size();
        for (lo, hi) in relro {
            assert!(lo % page == 0 && hi % page == 0, "{lo:#x}..{hi:#x} is not made of whole pages");
            assert!(
                !writable.iter().any(|&(a, b)| a < hi && lo < b),
                "{lo:#x}..{hi:#x}, taken as read-only, overlaps a writable mapping"
            );
        }
    }

    /// The dynamic loader's code is found, and holds the function through
    /// which this test program reaches a thread's dynamic thread-local
    /// storage, which the loader exports.
    #[test]
    fn the_loaders_code_is_found() {
        // SAFETY: the dynamic loader is not busy in this thread.
        let (start, end) = unsafe { loader_code() };
        assert!(start != 0 && start < end, "the loader's code: {start:#x}..{end:#x}");
        // SAFETY: a valid name.
        let get = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"__tls_get_addr".as_ptr()) } as usize;
        assert!((start..end).contains(&get), "__tls_get_addr at {get:#x}, the loader's code at {start:#x}..{end:#x}");
    }
}
