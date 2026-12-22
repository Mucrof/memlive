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
//! - `dlopen` and `dlsym`, to look at the slots of a library that the program
//!   opened;
//! - `dlclose`, whose wrapper forgets the rules of module `unwind`;
//! - `mlockall`, whose wrapper unlocks the rings;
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
//! Many libraries call malloc and free through variables that a program may set:
//! libxml2, libuv and GnuTLS do. The loader writes the functions' addresses
//! there as it fills the slots, and the agent points these words at itself as
//! well. Such a variable lies in the program itself if the program uses it: the
//! loader copies it there from the library. So every word of such a copy is
//! looked at.
//!
//! What the program stored itself before the attach is not looked for: the
//! pointer to `free` in an object that it made, say. Calls through it are not
//! traced.
//!
//! The C library's own calls to malloc go through its slots too, as they
//! reach a preloaded malloc. Objects loaded later (the C library opens some
//! itself: NSS, iconv) bind to the agent as well, because the entries of
//! these functions in the symbol table of the object that defines them are
//! pointed at it.
//!
//! A word in a RELRO segment (read-only once relocated), and a symbol in a
//! read-only segment, are written with their page made writable for the
//! moment. A page of its data that the program made read-only itself is left
//! alone.
//!
//! # Detaching
//!
//! Detaching writes the symbols' old values back, then gives every slot and
//! every such word of data that points at the agent, whoever wrote it, the
//! program's definition. That is what each held: a slot bound through a symbol
//! the agent wrote would have been bound to that definition. The agent stays
//! loaded, since a thread may still be inside it. When memlive is gone, the
//! agent detaches by itself, from inside whatever call of the program noticed
//! it.
//!
//! # Locks
//!
//! Slots and symbols are written while holding the dynamic loader's lock on
//! its list of objects, which `dl_iterate_phdr` holds while it calls back.
//! Several threads may do that at once, each after it opened a library. The lock
//! is recursive, so a thread that detaches from inside a call the program made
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
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicUsize, Ordering};

use crate::environment::{self, Argv, Room};
use crate::{next, object};

/// The functions taken over besides the C++ operators, by name.
const NAMES: [&CStr; 17] = [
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
    c"dlsym",
    c"mlockall",
];
const DLOPEN: usize = 9;
const EXECVE: usize = 10;
const EXECVPE: usize = 13;
const DLCLOSE: usize = 14;
const DLSYM: usize = 15;

/// The program's definition of each of [`NAMES`], from its own lookup
/// when the agent was attached (0: it has none).
static REAL: [AtomicUsize; NAMES.len()] = [const { AtomicUsize::new(0) }; NAMES.len()];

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
        DLOPEN => dlopen_hook as unsafe extern "C" fn() as usize,
        DLSYM => dlsym_hook as unsafe extern "C" fn() as usize,
        EXECVE => execve_hook as unsafe extern "C" fn(*const c_char, Argv, Argv) -> c_int as usize,
        11 => execv_hook as unsafe extern "C" fn(*const c_char, Argv) -> c_int as usize,
        12 => execvp_hook as unsafe extern "C" fn(*const c_char, Argv) -> c_int as usize,
        EXECVPE => execvpe_hook as unsafe extern "C" fn(*const c_char, Argv, Argv) -> c_int as usize,
        DLCLOSE => a::dlclose as unsafe extern "C" fn(*mut c_void) -> c_int as usize,
        _ => a::mlockall as unsafe extern "C" fn(c_int) -> c_int as usize,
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

/// The same for the function that is at `at`, be it the agent's own or the
/// program's definition.
fn hook_at(at: usize) -> Option<(usize, usize)> {
    let named = (0..NAMES.len()).map(|i| (ours(i), REAL[i].load(Ordering::Relaxed)));
    named.chain(crate::cxx::trampolines()).find(|&(ours, real)| real != 0 && (at == ours || at == real))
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

/// Symbols whose value the agent wrote: where, the old value, and the
/// protection of their page.
const MAX_SYMS: usize = 64;
static SYM_AT: [AtomicUsize; MAX_SYMS] = [const { AtomicUsize::new(0) }; MAX_SYMS];
static SYM_OLD: [AtomicUsize; MAX_SYMS] = [const { AtomicUsize::new(0) }; MAX_SYMS];
static SYM_PROT: [AtomicI32; MAX_SYMS] = [const { AtomicI32::new(0) }; MAX_SYMS];
static SYMS: AtomicUsize = AtomicUsize::new(0);

/// What the agent could not point at itself, in pages that cannot be written:
/// read-only and sealed against `mprotect` (`mseal`), or made read-only by the
/// program. The slots and words of data that the latest pass over the loaded
/// objects left (every pass sees all of them), and the symbols that its attach
/// left. Their sum goes to the shared header after each pass, so a slot counts
/// once however many libraries the program opens.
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

/// Whether the program was started with the agent, rather than given it while it
/// ran. The loader lists its objects in the order in which it loaded them, and
/// itself among those that the program was started with.
pub unsafe fn preloaded() -> bool {
    unsafe extern "C" fn visit(info: *mut libc::dl_phdr_info, _: usize, data: *mut c_void) -> c_int {
        let own = is_own(&*info);
        *(data as *mut bool) = own;
        (own || is_loader((*info).dlpi_name)) as c_int
    }
    let mut own = false;
    object::each(visit, &raw mut own as *mut c_void);
    own
}

/// Whether the program's slots point at the agent.
pub fn attached() -> bool {
    ATTACHED.load(Ordering::Acquire) != 0
}

/// Points the program's slots and symbols at the agent; the number of
/// slots written. A function that is the agent's in the program already, which
/// was started with it, needs none.
pub unsafe fn attach() -> usize {
    for (i, name) in NAMES.iter().enumerate() {
        let theirs = definition(name);
        REAL[i].store(if theirs == ours(i) { 0 } else { theirs }, Ordering::Relaxed);
    }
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

/// Writes the old values back: the symbols, then every slot that points at
/// the agent. The number of slots restored.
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
        C_LIBRARY_BOUND.store(false, Ordering::Release);
        object::each(restore_object, &mut restored as *mut usize as *mut c_void);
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
/// slots and words of data it pointed at the agent, those it could not write,
/// and the slots bound to another definition than the program's, which it left.
#[derive(Default)]
struct Pass {
    written: usize,
    skipped: u32,
    foreign: u32,
}

// ----- opening libraries ----------------------------------------------------------

/// A wrapper that calls `$before`, and then jumps to the function whose address
/// this returns, with the arguments that it got itself.
///
/// dlopen and dlsym act for the library that calls them. The loader knows it by
/// the return address, and has dlopen search the directories that this very
/// library names (its RUNPATH). A wrapper that called them would have the loader
/// search for the agent. So the return address stays where it is.
macro_rules! jumps_after {
    ($before:ident, $(#[$attribute:meta])* $visible:vis $name:ident) => {
        $(#[$attribute])*
        #[unsafe(naked)]
        $visible unsafe extern "C" fn $name() {
            #[cfg(target_arch = "x86_64")]
            core::arch::naked_asm!(
                ".cfi_startproc",
                "push rdi",
                "push rsi",
                // The stack is aligned to 16 bytes at the call.
                "sub rsp, 8",
                ".cfi_adjust_cfa_offset 24",
                "call {before}",
                "add rsp, 8",
                "pop rsi",
                "pop rdi",
                ".cfi_adjust_cfa_offset -24",
                "jmp rax",
                ".cfi_endproc",
                before = sym $before,
            );
            #[cfg(target_arch = "aarch64")]
            core::arch::naked_asm!(
                ".cfi_startproc",
                "stp x29, x30, [sp, #-32]!",
                ".cfi_def_cfa_offset 32",
                ".cfi_offset x29, -32",
                ".cfi_offset x30, -24",
                "mov x29, sp",
                "stp x0, x1, [sp, #16]",
                "bl {before}",
                "mov x16, x0",
                "ldp x0, x1, [sp, #16]",
                "ldp x29, x30, [sp], #32",
                ".cfi_def_cfa_offset 0",
                ".cfi_restore x29",
                ".cfi_restore x30",
                "br x16",
                ".cfi_endproc",
                before = sym $before,
            );
        }
    };
}

jumps_after!(opening, dlopen_hook);
jumps_after!(looking_up, dlsym_hook);

/// The thread that opened a library last, until the library's slots have been
/// looked at; then 0.
///
/// The slots bind to the agent through the symbols already. A pass over them
/// takes those that bound to the program's definition all the same (its symbol
/// sealed, say), and counts those bound to another. The wrapper of dlopen is gone
/// by the time that the library is there. So the pass is made when the thread
/// looks for a function in the library, or when any thread opens the next one.
/// Both are calls of the loader, which take its locks themselves.
static OPENED_BY: AtomicU32 = AtomicU32::new(0);

/// The calling thread, by the kernel's number.
fn this_thread() -> u32 {
    // SAFETY: a plain system call.
    unsafe { crate::sys(libc::SYS_gettid, [0; 6]) as u32 }
}

unsafe fn look_at_opened() {
    let _errno = crate::KeepErrno::new();
    OPENED_BY.store(0, Ordering::Relaxed);
    patch();
}

/// Before the program opens a library; its dlopen.
unsafe extern "C" fn opening() -> usize {
    if ATTACHED.load(Ordering::Acquire) != 0 {
        // Another thread may still be opening one: this waits for it.
        if OPENED_BY.load(Ordering::Relaxed) != 0 {
            look_at_opened();
        }
        OPENED_BY.store(this_thread(), Ordering::Relaxed);
    }
    REAL[DLOPEN].load(Ordering::Relaxed)
}

/// Before the program looks a function up; its dlsym.
unsafe extern "C" fn looking_up() -> usize {
    let by = OPENED_BY.load(Ordering::Relaxed);
    if by != 0 && by == this_thread() {
        look_at_opened();
    }
    REAL[DLSYM].load(Ordering::Relaxed)
}

// The dlopen of a program that was started with the agent. Loaded into a running
// one, the agent is in no scope where the program would find it.
jumps_after!(opening_after_a_start, #[unsafe(no_mangle)] pub dlopen);

/// Before a program that was started with the agent opens a library; the dlopen
/// that comes after the agent's.
///
/// Every library finds the agent's malloc before the C library's, except one
/// opened with `RTLD_DEEPBIND`, as PHP opens its extensions. That one looks in
/// itself and in the libraries that it names first, so its calls would pass the
/// agent by, and the program would free blocks that the agent never saw. For
/// such a library, the C library's symbols are pointed at the agent, as in a
/// program that the agent was loaded into.
unsafe extern "C" fn opening_after_a_start(_file: *const c_char, flags: c_int) -> usize {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let _errno = crate::KeepErrno::new();
    if flags & libc::RTLD_DEEPBIND != 0 {
        bind_c_library();
    }
    if NEXT.load(Ordering::Relaxed) == 0 {
        let found = libc::dlsym(libc::RTLD_NEXT, c"dlopen".as_ptr()) as usize;
        let none = no_dlopen as unsafe extern "C" fn(*const c_char, c_int) -> *mut c_void as usize;
        NEXT.store(if found == 0 { none } else { found }, Ordering::Relaxed);
    }
    NEXT.load(Ordering::Relaxed)
}

/// For a program that has no dlopen, and so cannot call it.
unsafe extern "C" fn no_dlopen(_file: *const c_char, _flags: c_int) -> *mut c_void {
    core::ptr::null_mut()
}

/// Whether the C library's symbols of malloc and its like are the agent's.
static C_LIBRARY_BOUND: AtomicBool = AtomicBool::new(false);

/// Points the C library's symbols of malloc and its like at the agent. Only if
/// they are the program's malloc: the agent would pass a library's calls on to
/// another allocator otherwise, which the library does not use without it.
unsafe fn bind_c_library() {
    if !next::glibc() || C_LIBRARY_BOUND.load(Ordering::Acquire) {
        return;
    }
    // Under the lock, so that another thread that opens a library as well goes
    // on only once it is done. The C library is long relocated.
    locked(&mut |_| {
        if C_LIBRARY_BOUND.load(Ordering::Relaxed) {
            return;
        }
        next::each(|name, real| {
            let Some(i) = NAMES.iter().position(|n| *n == name) else { return };
            let mut want = Wanted { name: name.to_bytes(), ours: ours(i), real };
            object::each(bind_object, &mut want as *mut Wanted as *mut c_void);
        });
        publish_skipped();
        C_LIBRARY_BOUND.store(true, Ordering::Release);
    });
}

// ----- exec ---------------------------------------------------------------------

unsafe extern "C" {
    static environ: Argv;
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
    let mut room = Room::new();
    let failed = real(path, argv, environment::with_agent(envp, &mut room));
    environment::exec_failed();
    failed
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
    let mut room = Room::new();
    let failed = real(file, argv, environment::with_agent(envp, &mut room));
    environment::exec_failed();
    failed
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

impl Dynamic {
    /// Puts `new` in the place of `old` in a word of the object. False if the
    /// word cannot be written: it is left as it is then.
    unsafe fn write(&self, at: *mut usize, old: usize, new: usize, word: Word) -> bool {
        if (self.relro.0..self.relro.1).contains(&(at as usize)) {
            return write(at, new, Some(libc::PROT_READ));
        }
        match word {
            Word::Slot(_) => write(at, new, None),
            Word::Data => {
                let can = writable(at);
                if can {
                    // The program may be setting the variable: its own value
                    // stays.
                    let word = AtomicUsize::from_ptr(at);
                    let _ = word.compare_exchange(old, new, Ordering::AcqRel, Ordering::Relaxed);
                }
                can
            }
        }
    }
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

/// A word that the dynamic loader filled.
enum Word<'a> {
    /// A GOT slot, for the function of this name.
    Slot(&'a [u8]),
    /// A word of data: the address of a symbol, or a part of a variable that
    /// was copied from a library.
    Data,
}

/// Calls `f` with each word of `d` that the dynamic loader filled with the
/// address of a symbol, or with a copy of a library's data.
unsafe fn each_word(d: &Dynamic, mut f: impl FnMut(*mut usize, Word)) {
    const WORD: usize = size_of::<usize>();
    for (table, bytes) in [(d.jmprel, d.jmpsz), (d.rela, d.relasz)] {
        if table == 0 {
            continue;
        }
        let relocs = core::slice::from_raw_parts(table as *const Rela, bytes / size_of::<Rela>());
        for r in relocs {
            let at = d.base + r.r_offset as usize;
            let symbol = (d.symtab as *const libc::Elf64_Sym).add((r.r_info >> 32) as usize);
            match (r.r_info & 0xffff_ffff) as u32 {
                GLOB_DAT | JUMP_SLOT => {
                    let name = CStr::from_ptr((d.strtab + (*symbol).st_name as usize) as *const c_char);
                    f(at as *mut usize, Word::Slot(name.to_bytes()));
                }
                // A packed structure can hold an address at any place.
                ABS64 if at.is_multiple_of(WORD) => f(at as *mut usize, Word::Data),
                COPY => {
                    let end = (at + (*symbol).st_size as usize) & !(WORD - 1);
                    (at.next_multiple_of(WORD)..end).step_by(WORD).for_each(|at| f(at as *mut usize, Word::Data));
                }
                _ => {}
            }
        }
    }
}

unsafe extern "C" fn patch_object(info: *mut libc::dl_phdr_info, _: usize, data: *mut c_void) -> c_int {
    let Some(d) = dynamic(&*info) else { return 0 };
    let pass = &mut *(data as *mut Pass);
    each_word(&d, |at, word| {
        let old = *at;
        let found = match word {
            Word::Slot(name) => hook(name),
            Word::Data => hook_at(old),
        };
        let Some((target, real)) = found else { return };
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
            if let Word::Slot(name) = word
                && defines(old, name)
            {
                pass.foreign += 1;
            }
            return;
        }
        if d.write(at, old, target, word) {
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
    each_word(&d, |at, word| {
        let old = *at;
        let found = match word {
            Word::Slot(name) => hook(name),
            Word::Data => hook_at(old),
        };
        let Some((ours, real)) = found else { return };
        if real != 0 && old == ours && d.write(at, old, real, word) {
            *count += 1;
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

// The relocations that fill GOT slots, and those that fill data.
const GLOB_DAT: u32 = mlv_ebpf_common::arch::native::R_GLOB_DAT;
const JUMP_SLOT: u32 = mlv_ebpf_common::arch::native::R_JUMP_SLOT;
const ABS64: u32 = mlv_ebpf_common::arch::native::R_ABS64;
const COPY: u32 = mlv_ebpf_common::arch::native::R_COPY;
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

/// Whether the page of the word at `at` can be written. The kernel is asked to
/// set no bit of the word, and says that it could not (EFAULT) where writing it
/// would end the program.
unsafe fn writable(at: *mut usize) -> bool {
    // The operation, whose operand is 0, and the comparison that comes with it.
    const SET_NONE: c_int = libc::FUTEX_OP_OR << 28 | libc::FUTEX_OP_CMP_EQ << 24;
    const CHANGE: c_int = libc::FUTEX_WAKE_OP | libc::FUTEX_PRIVATE_FLAG;
    libc::syscall(libc::SYS_futex, at, CHANGE, 0usize, 0usize, at, SET_NONE as libc::c_long) >= 0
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

    /// A page that cannot be written is told from one that can, and the kernel
    /// leaves the word that it is asked about as it is.
    #[test]
    fn a_page_that_cannot_be_written_is_told() {
        const VALUE: usize = 0x5a5a_1234_0000_ffff;
        // SAFETY: a mapping of the test's own, given back at the end.
        unsafe {
            let (read, both) = (libc::PROT_READ, libc::PROT_READ | libc::PROT_WRITE);
            let private = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
            let page = libc::mmap(core::ptr::null_mut(), page_size(), both, private, -1, 0);
            assert_ne!(page, libc::MAP_FAILED);
            let word: *mut usize = page.cast();
            word.write(VALUE);
            assert!(writable(word));
            libc::mprotect(page, page_size(), read);
            assert!(!writable(word));
            assert_eq!(word.read(), VALUE);
            libc::munmap(page, page_size());
        }
    }

    /// The functions that stand in for the program's all differ, so a word that
    /// holds the address of one says which function it stood for.
    #[test]
    fn no_two_functions_of_the_agent_share_an_address() {
        let named = (0..NAMES.len()).map(ours);
        let mut all: Vec<usize> = named.chain(crate::cxx::trampolines().map(|(ours, _)| ours)).collect();
        let count = all.len();
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), count);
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
