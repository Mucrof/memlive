//! The functions of a Python program in its call stacks.
//!
//! # Why the return addresses do not do
//!
//! The interpreter runs a function of the program with a loop of its own
//! (`_PyEval_EvalFrameDefault`). The return addresses on the stack lie in that
//! loop, whichever function runs, and one round of it can hold many functions that
//! call each other. So the interpreter's own list of frames is read instead: for
//! each function that runs, its code and the instruction that it is at.
//!
//! # Where the interpreter has what
//!
//! Python publishes the offsets in its structures for debuggers and profilers, from
//! version 3.13 on: `_Py_DebugOffsets`, at the start of `_PyRuntime`. The
//! interpreter is read only if that is there, of a version whose layout is known
//! ([`PUBLISHED`]), and if the offsets are as they are in such a version
//! ([`Offsets::read`]). Every other program keeps the names of its C functions.
//!
//! So does a program that has the interpreter in its own file ([`is_only_python`]). The
//! C functions of the interpreter are left out of a stack with functions of Python, and
//! there they could not be told from the program's.
//!
//! # Why reading is safe
//!
//! The frames are those of the calling thread, which is inside a call that the
//! interpreter made. They change only by what this thread does, and stay for as long
//! as it is in that call. This needs three things, and without one of them nothing is
//! read:
//!
//! - The thread belongs to the interpreter now: `PyThreadState_GetUnchecked` tells.
//!   It reads a thread-local variable, which is null in a thread of C code, in one
//!   that has let go of the interpreter's lock, and before and after the
//!   interpreter's life.
//!
//!   A thread lets go of the lock while a library works for it, such as SQLite or
//!   OpenSSL. Its frames stay as they are meanwhile, but an interpreter that ends frees
//!   those of the threads that it does not wait for. The thread that runs the program
//!   (`Py_RunMain`) ends the interpreter itself, so its frames are read then too
//!   ([`MAIN`]). Of any other thread it is only read whether it has frames, and only since
//!   3.14: from then on, its state is there for as long as the thread.
//! - The interpreter is not in the middle of changing its frames. Only a signal
//!   handler could allocate there. So the stack is first walked from the call up to
//!   the interpreter's loop: a signal's frame on the way ends it.
//! - The frames are of this stack. A program can change stacks (`greenlet`), and
//!   the interpreter's state is behind for a moment. Each round of the interpreter's
//!   loop has an entry in the list that lies on the stack itself. The list has to
//!   lead to one that is where it belongs.
//!
//! Nothing here takes a lock, allocates, or calls a function of the interpreter that
//! does more than read.
//!
//! # A damaged interpreter
//!
//! A bug in a library written in C can write into the interpreter's memory, and programs
//! with such bugs are the ones that people look at with memlive. The interpreter goes on
//! until it comes to what is damaged itself. That can be much later, or never. So a pointer
//! found in its memory is followed only once it is certain that something can be read there
//! ([`Memory`]). Otherwise the stack is that of any other program.
//!
//! Only the kernel can tell. Asking it takes longer than all the rest of a walk, so its
//! answers are kept for each page, but only where a frame or a code object was found. They
//! hold for about a tenth of a second, and no longer than until the program gives memory
//! back ([`unmapped`]). Two cases remain, both only with a damaged pointer to the very
//! memory that goes: another thread gives it back in the middle of the walk, or it goes in a
//! way that the agent does not see. The C library, for example, unmaps a part of a thread's
//! heap by itself.
//!
//! # Python itself
//!
//! The interpreter allocates about 1 MB before it runs the first function of Python, and
//! some more later: for the text of the main module, for example. Such a stack has its C
//! functions, after a word that says so ([`ITSELF`]). It is given only where that is
//! certain ([`itself`]). Where a function of Python may run and could not be read, the
//! stack is that of any other program.
//!
//! An `import` is carried out by functions of Python too, five or more for each module.
//! They allocate for the module that they load, and are left out of stacks: a module is
//! there with the line that imports the next one.
//!
//! # Numbers for functions
//!
//! A code object can be freed, and another one made at its address. So a stack does
//! not have the address, but a number that the agent gives the code
//! ([`mlv_ebpf_common::python::Frame`]). A table tells the number of a code object
//! that was seen before. Its entry is found by the object's address together with
//! its version, which the interpreter gives only once, and by its first line and the
//! names that it points to ([`Interpreter::mark`]). For a code object that is not in the table, the
//! agent first writes what memlive needs to name it into the thread's ring
//! ([`define`]), so it is known even if the program ends right after.
//!
//! A program can make the same code again and again, with `eval` for example. A
//! second table finds the number by what the code says of itself.

use core::cell::UnsafeCell;
use core::ffi::CStr;
use core::mem::MaybeUninit;
use core::ops::Range;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering, fence};

use mlv_ebpf_common::agent::{MAX_FRAMES, MOST_FRAMES, RECORD_HEADER_BYTES};
use mlv_ebpf_common::kind;
use mlv_ebpf_common::python::{Code, Frame, ITSELF, MOST_CODES, MOST_NAME_BYTES, MOST_TABLE_BYTES};

use crate::reach::{Reach, readable};
use crate::unwind::{self, Came};
use crate::{
    __sbrk, Local, PID, RINGS, ThreadState, got, header, new_record, object, own_memory, put, stamp_again, sys,
};

// ----- where the interpreter has what --------------------------------------------

/// Where a version of Python has each offset in `_Py_DebugOffsets`, counted in
/// words of eight bytes from its start. 0 for what a version does not have.
struct Published {
    /// The upper half of the version's number: 3.14 is 0x030e.
    version: u64,
    interpreter_id: u8,
    /// The thread that runs the main module, and how many bytes behind the offset it is:
    /// 3.13 only publishes where the threads' list begins, which is just before it.
    main_thread: u8,
    main_thread_behind: u8,
    thread_size: u8,
    interpreter: u8,
    current_frame: u8,
    base_frame: u8,
    frame_size: u8,
    previous: u8,
    executable: u8,
    instruction: u8,
    owner: u8,
    copy: u8,
    code_size: u8,
    file: u8,
    name: u8,
    full_name: u8,
    lines: u8,
    first_line: u8,
    bytecode: u8,
    copies: u8,
    kind: u8,
    bytes_length: u8,
    bytes: u8,
    text_state: u8,
    text_length: u8,
    text: u8,
}

/// The versions that can be read. The layout of what a version publishes does not
/// change any more once the version has a release candidate.
static PUBLISHED: [Published; 3] = [
    Published {
        version: 0x030d,
        interpreter_id: 7,
        main_thread: 9,
        main_thread_behind: 8,
        thread_size: 19,
        interpreter: 22,
        current_frame: 23,
        base_frame: 0,
        frame_size: 28,
        previous: 29,
        executable: 30,
        instruction: 31,
        owner: 33,
        copy: 0,
        code_size: 34,
        file: 35,
        name: 36,
        full_name: 37,
        lines: 38,
        first_line: 39,
        bytecode: 43,
        copies: 0,
        kind: 45,
        bytes_length: 65,
        bytes: 66,
        text_state: 68,
        text_length: 69,
        text: 70,
    },
    Published {
        version: 0x030e,
        interpreter_id: 7,
        main_thread: 10,
        main_thread_behind: 0,
        thread_size: 22,
        interpreter: 25,
        current_frame: 26,
        base_frame: 0,
        frame_size: 31,
        previous: 32,
        executable: 33,
        instruction: 34,
        owner: 36,
        copy: 38,
        code_size: 39,
        file: 40,
        name: 41,
        full_name: 42,
        lines: 43,
        first_line: 44,
        bytecode: 48,
        copies: 49,
        kind: 51,
        bytes_length: 75,
        bytes: 76,
        text_state: 78,
        text_length: 79,
        text: 80,
    },
    Published {
        version: 0x030f,
        interpreter_id: 7,
        main_thread: 10,
        main_thread_behind: 0,
        thread_size: 22,
        interpreter: 25,
        current_frame: 26,
        base_frame: 27,
        frame_size: 39,
        previous: 40,
        executable: 41,
        instruction: 42,
        owner: 44,
        copy: 46,
        code_size: 47,
        file: 48,
        name: 49,
        full_name: 50,
        lines: 51,
        first_line: 52,
        bytecode: 56,
        copies: 57,
        kind: 59,
        bytes_length: 87,
        bytes: 88,
        text_state: 90,
        text_length: 91,
        text: 92,
    },
];

/// The words of `_Py_DebugOffsets` that are read, in the version with the most.
const WORDS: usize = 93;

/// Where the interpreter has what is read of it, in bytes from the start of each
/// structure.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Offsets {
    // Of a thread: its interpreter, the frame of the function that runs, and the frame
    // that ends the list (0 if the list ends with null).
    interpreter: u32,
    current_frame: u32,
    base_frame: u32,
    // Of an interpreter: its number, and the thread that runs the main module.
    interpreter_id: u32,
    main_thread: u32,
    // Of a frame: its size, the one of its caller, its code, the instruction it is at,
    // whose it is, and which copy of the bytecode it runs.
    frame_size: u32,
    previous: u32,
    executable: u32,
    instruction: u32,
    owner: u32,
    copy: u32,
    // Of a code object.
    code_size: u32,
    version: u32,
    first_line: u32,
    file: u32,
    name: u32,
    full_name: u32,
    lines: u32,
    /// How many instructions come before the function's own.
    prologue: u32,
    bytecode: u32,
    /// The copies of the bytecode that threads have of their own, 0 if they have
    /// none.
    copies: u32,
    /// How many instructions it has.
    instructions: u32,
    /// Of every object: its type.
    kind: u32,
    // Of an object with bytes.
    bytes_length: u32,
    bytes: u32,
    // Of a text: how its characters are kept, how many there are, and where they
    // are if they are all ASCII.
    text_state: u32,
    text_length: u32,
    text: u32,
    /// Where the bits of a text's state begin that say how it is kept.
    text_state_shift: u32,
    /// Whether a thread's state is there for as long as the thread. Before 3.14, an
    /// interpreter that ends frees those of all threads.
    state_stays: bool,
}

impl Offsets {
    /// Reads the offsets from the words of `_Py_DebugOffsets`. None if the version is
    /// not known, or if they are not as they are in that version.
    fn read(words: &[u64; WORDS]) -> Option<Offsets> {
        const COOKIE: u64 = u64::from_le_bytes(*b"xdebugpy");
        /// A release candidate. Alphas and betas have a smaller number here.
        const CANDIDATE: u64 = 0xc;
        let version = words[1];
        if words[0] != COOKIE || version >> 4 & 0xf < CANDIDATE {
            return None;
        }
        let of = PUBLISHED.iter().find(|p| p.version == version >> 16)?;
        // Threads that run at the same time, without the interpreter's lock.
        let free_threaded = match words[2] {
            0 => false,
            1 => true,
            _ => return None,
        };
        // An offset of something of `size` bytes in a structure of `whole` bytes.
        let within = |word: u8, size: u64, whole: u64| {
            let offset = words[word as usize];
            (word != 0 && offset.is_multiple_of(size) && offset.checked_add(size)? <= whole).then_some(offset as u32)
        };
        let (thread, frame, code) =
            (words[of.thread_size as usize], words[of.frame_size as usize], words[of.code_size as usize]);
        if thread > 1 << 16 || frame > 1 << 12 || code > 1 << 12 {
            return None;
        }
        let copied = free_threaded && of.copies != 0;
        let first_line = within(of.first_line, 4, code)?;
        let bytecode = within(of.bytecode, 2, code)?;
        let offsets = Offsets {
            interpreter: within(of.interpreter, 8, thread)?,
            current_frame: within(of.current_frame, 8, thread)?,
            base_frame: if of.base_frame != 0 { within(of.base_frame, 8, thread)? } else { 0 },
            interpreter_id: within(of.interpreter_id, 8, 1 << 24)?,
            main_thread: within(of.main_thread, 8, 1 << 24)? + of.main_thread_behind as u32,
            frame_size: frame as u32,
            previous: within(of.previous, 8, frame)?,
            executable: within(of.executable, 8, frame)?,
            instruction: within(of.instruction, 8, frame)?,
            owner: within(of.owner, 1, frame)?,
            copy: if copied { within(of.copy, 4, frame)? } else { 0 },
            code_size: code as u32,
            // Neither is published. Five numbers lie between the first line and the
            // version, and what comes before the bytecode is the pointer to its
            // copies, one to other data, and the length of the prologue.
            version: first_line + 24,
            prologue: bytecode.checked_sub(if copied { 24 } else { 16 })?,
            first_line,
            file: within(of.file, 8, code)?,
            name: within(of.name, 8, code)?,
            full_name: within(of.full_name, 8, code)?,
            lines: within(of.lines, 8, code)?,
            bytecode,
            copies: if copied { within(of.copies, 8, code)? } else { 0 },
            instructions: within(of.bytes_length, 8, 64)?,
            kind: within(of.kind, 8, 64)?,
            bytes_length: within(of.bytes_length, 8, 64)?,
            bytes: within(of.bytes, 1, 128)?,
            text_state: within(of.text_state, 4, 128)?,
            text_length: within(of.text_length, 8, 128)?,
            text: within(of.text, 8, 128)?,
            // Such an interpreter keeps in a byte of its own whether the text is the
            // only one like it, since 3.14, and in two bits before.
            text_state_shift: if copied { 8 } else { 2 },
            state_stays: of.version >= 0x030e,
        };
        // The version lies where it is taken to be: the fields around it are where
        // they are in all these versions.
        let around = offsets.file == first_line + 44 && offsets.name == offsets.file + 8;
        (around && offsets.prologue > offsets.lines).then_some(offsets)
    }
}

/// Whose a frame is: a generator's, which can run it in several goes.
const OF_GENERATOR: u8 = 1;
/// The interpreter's own: an entry of the list for a round of its loop, or for the
/// start of the list. It stands for no function of the program.
const OF_INTERPRETER: u8 = 3;

/// The interpreter of the program.
struct Interpreter {
    offsets: Offsets,
    /// `PyThreadState_GetUnchecked`, and `PyGILState_GetThisThreadState`, which gives the
    /// state of a thread that has let go of the lock too.
    state: unsafe extern "C" fn() -> usize,
    last_state: unsafe extern "C" fn() -> usize,
    /// The code of its loop, that of the functions with which it runs a program, and all of
    /// its code.
    run: Range<u64>,
    begin: [Range<u64>; 3],
    all: Range<u64>,
    /// The C library's, and the agent's, which has a function between the two in each thread
    /// that the program starts.
    c_library: Range<u64>,
    agent: Range<u64>,
    /// Its object for nothing, and the types of the objects that are read.
    none: usize,
    code: usize,
    text: usize,
    bytes: usize,
}

/// The interpreter, once [`FOUND`] says so.
static INTERPRETER: Place = Place(UnsafeCell::new(MaybeUninit::uninit()));
static FOUND: AtomicU32 = AtomicU32::new(0);

struct Place(UnsafeCell<MaybeUninit<Interpreter>>);

// SAFETY: it is written once, before `FOUND` is set, and read only after.
unsafe impl Sync for Place {}

/// Whether the program is an interpreter of Python that can be read. A program that is
/// none pays no more than this for its calls.
#[inline(always)]
pub(crate) fn found() -> bool {
    FOUND.load(Ordering::Acquire) != 0
}

/// Looks for the interpreter, once the agent records and before another thread could
/// ask for it.
///
/// It has to be among the objects that the program was started with. The variable that
/// tells the thread's state is then part of each thread from its start. For an
/// interpreter that the program opens later, the first look at the variable in a
/// thread would allocate it.
///
/// `running` says that the agent was loaded into a running program, which can have opened
/// libraries since.
pub(crate) unsafe fn look_up(running: bool) {
    if found() {
        // The agent recorded before, and has seen nothing since.
        unmapped();
        return;
    }
    let Some(interpreter) = find(running) else { return };
    if !unwind::init() || !init() {
        return;
    }
    (*INTERPRETER.0.get()).write(interpreter);
    FOUND.store(1, Ordering::Release);
}

unsafe fn find(running: bool) -> Option<Interpreter> {
    const NAMES: [&CStr; 11] = [
        c"_PyRuntime",
        c"PyThreadState_GetUnchecked",
        c"PyGILState_GetThisThreadState",
        c"_PyEval_EvalFrameDefault",
        c"_Py_NoneStruct",
        c"PyCode_Type",
        c"PyUnicode_Type",
        c"PyBytes_Type",
        c"Py_BytesMain",
        c"Py_RunMain",
        c"Py_Main",
    ];
    let symbols = got::first_symbols(&NAMES, running);
    if symbols.iter().any(|s| s.at == 0) {
        return None;
    }
    let [runtime, state, last_state, run, none, code, text, bytes, begin @ ..] = symbols;
    // The runtime begins with the offsets.
    if runtime.size < WORDS * 8 || run.size == 0 || !is_only_python(run.at as u64) {
        return None;
    }
    // SAFETY: data of an object that is loaded, of the size that its symbol says.
    let words: [u64; WORDS] = core::array::from_fn(|i| core::ptr::read_volatile((runtime.at as *const u64).add(i)));
    let code_of = |s: got::Symbol| s.at as u64..(s.at + s.size) as u64;
    let all_of = |at: usize| object::at(at as u64).map(|o| o.start..o.end);
    let of_c: unsafe extern "C" fn() -> *const core::ffi::c_char = libc::gnu_get_libc_version;
    Some(Interpreter {
        offsets: Offsets::read(&words)?,
        // SAFETY: the functions of these names take nothing and return a state.
        state: core::mem::transmute::<usize, unsafe extern "C" fn() -> usize>(state.at),
        last_state: core::mem::transmute::<usize, unsafe extern "C" fn() -> usize>(last_state.at),
        run: code_of(run),
        begin: begin.map(code_of),
        all: all_of(run.at)?,
        c_library: all_of(of_c as usize)?,
        agent: all_of(look_up as *const () as usize).unwrap_or_default(),
        none: none.at,
        code: code.at,
        text: text.at,
        bytes: bytes.at,
    })
}

/// Whether the object that holds the address `at` is the interpreter and no more: Python's
/// own library, or a program that is named after Python.
unsafe fn is_only_python(at: u64) -> bool {
    let path = object::path(at);
    if path.is_null() {
        return false;
    }
    let is_named =
        |path: &[u8], start: &[u8]| path.rsplit(|&b| b == b'/').next().is_some_and(|name| name.starts_with(start));
    let path = CStr::from_ptr(path).to_bytes();
    if !path.is_empty() {
        return is_named(path, b"libpython3");
    }
    let mut program = [0u8; 1024];
    let link = c"/proc/self/exe".as_ptr() as u64;
    let to = [libc::AT_FDCWD as u64, link, program.as_mut_ptr() as u64, program.len() as u64, 0, 0];
    let len = usize::try_from(sys(libc::SYS_readlinkat, to)).unwrap_or(0);
    // A path that fills all of it may go on.
    len < program.len() && is_named(&program[..len], b"python")
}

// ----- reading ---------------------------------------------------------------------

/// The smallest size of a page: a larger one is asked about in parts.
const PAGE: usize = 4096;

/// The pages that are remembered: sets of a few that a page can be in.
const SETS: usize = 1 << 10;
const WAYS: usize = 4;
type Pages = [[AtomicU64; WAYS]; SETS];

/// An entry has the number of the page above these bits, and in them the time at which the
/// kernel said that it can be read (that of [`Memory`]).
const TIME_BITS: u32 = 28;
/// The unit of that time, as a power of two of nanoseconds: 67 milliseconds. An answer
/// holds for one of them, and up to two.
const TIME_UNIT: u32 = 26;

/// The most pages that a walk asks the kernel about and then remembers.
const MOST_ASKED: usize = 16;

/// How often the program has unmapped memory, or closed it to reading.
static UNMAPPED: AtomicU64 = AtomicU64::new(0);
/// The furthest that the C library's heap has reached.
static HEAP_END: AtomicUsize = AtomicUsize::new(0);

/// Some memory of the program can be read no more: what the kernel said before holds no
/// longer.
#[inline(always)]
pub(crate) fn unmapped() {
    if found() {
        UNMAPPED.fetch_add(1, Ordering::AcqRel);
    }
}

/// What a walk may read of the interpreter's memory, whatever is written there.
struct Memory {
    pages: &'static Pages,
    /// The time of the walk. It leaps two units ahead whenever memory was unmapped, past
    /// all the answers from before.
    now: u64,
    /// What the C library has given back of its heap. It does so by itself, and the agent
    /// does not see it. So the pages here are asked about each time.
    given_back: Range<usize>,
    /// The pages that the kernel was asked about, until it is clear that the interpreter
    /// has there what was looked for ([`Memory::was_right`]).
    asked: [usize; MOST_ASKED],
    n: usize,
}

impl Memory {
    /// For a walk at the time `ns`.
    #[inline(always)]
    fn new(ns: u64) -> Memory {
        // SAFETY: only asks where the heap ends.
        let end = unsafe { __sbrk(0) } as usize;
        let mut furthest = HEAP_END.load(Ordering::Relaxed);
        if end > furthest {
            HEAP_END.fetch_max(end, Ordering::Relaxed);
            furthest = end;
        }
        let now = (ns >> TIME_UNIT).wrapping_add(2 * UNMAPPED.load(Ordering::Acquire)) & ((1 << TIME_BITS) - 1);
        Memory { pages: &known().pages, now, given_back: end..furthest, asked: [0; MOST_ASKED], n: 0 }
    }

    /// Whether an object with fields of eight bytes can be at `at`, and the first `len`
    /// bytes from there, at most a page, can be read.
    #[inline(always)]
    fn holds(&mut self, at: usize, len: usize) -> bool {
        // An entry has no room for the pages from here on, and no program has any.
        const TOP: usize = 1 << (64 - TIME_BITS + PAGE.trailing_zeros());
        let (page, last) = (at / PAGE, at.wrapping_add(len - 1) / PAGE);
        at.is_multiple_of(8)
            && (PAGE..TOP - PAGE).contains(&at)
            && self.reads(page)
            && (page == last || self.reads(last))
    }

    /// The word at `at`, if it can be read.
    #[inline(always)]
    unsafe fn word(&mut self, at: usize) -> Option<usize> {
        self.holds(at, 8).then(|| word(at))
    }

    #[inline(always)]
    fn reads(&mut self, page: usize) -> bool {
        let wanted = (page as u64) << TIME_BITS | self.now;
        let is_known = self.pages[page % SETS].iter().any(|p| wanted.wrapping_sub(p.load(Ordering::Relaxed)) < 2);
        is_known && !self.given_back.contains(&(page * PAGE)) || self.asks(page)
    }

    /// Asks the kernel about a page.
    #[cold]
    #[inline(never)]
    fn asks(&mut self, page: usize) -> bool {
        if self.asked[..self.n].contains(&page) {
            return true;
        }
        if !readable(page * PAGE) {
            return false;
        }
        if self.n < MOST_ASKED {
            self.asked[self.n] = page;
            self.n += 1;
        }
        true
    }

    /// What was read so far was a frame, a code object or the interpreter's state, and what
    /// led there: the interpreter has it in use, so its pages are remembered.
    ///
    /// A pointer that is damaged stays so. One to memory of somebody else is asked about
    /// each time, as nobody knows when that goes.
    #[inline(always)]
    fn was_right(&mut self) {
        if self.n != 0 {
            self.remember();
        }
    }

    #[cold]
    #[inline(never)]
    fn remember(&mut self) {
        for &page in &self.asked[..self.n] {
            // In its own place, or in that of the oldest answer.
            let age = |p: &&AtomicU64| {
                let p = p.load(Ordering::Relaxed);
                if p >> TIME_BITS == page as u64 { u64::MAX } else { self.now.wrapping_sub(p) % (1 << TIME_BITS) }
            };
            if let Some(oldest) = self.pages[page % SETS].iter().max_by_key(age) {
                oldest.store((page as u64) << TIME_BITS | self.now, Ordering::Relaxed);
            }
        }
        self.n = 0;
    }
}

// Other threads may write next to what is read, never to it: each read is one of a
// whole field, as the processor does it.

#[inline(always)]
unsafe fn word(at: usize) -> usize {
    (*(at as *const AtomicUsize)).load(Ordering::Relaxed)
}

#[inline(always)]
unsafe fn half(at: usize) -> u32 {
    (*(at as *const AtomicU32)).load(Ordering::Relaxed)
}

/// An object that a frame refers to: the lowest bits of the word say how it does.
#[inline(always)]
fn object_of(word: usize) -> usize {
    word & !7
}

/// The product of two numbers with its upper half folded into the lower: each bit of
/// it depends on all bits of both.
#[inline(always)]
fn fold(a: u64, b: u64) -> u64 {
    let product = a as u128 * b as u128;
    product as u64 ^ (product >> 64) as u64
}

/// Numbers without a pattern, the digits of pi.
const PI: [u64; 4] = [0x243f_6a88_85a3_08d3, 0x1319_8a2e_0370_7344, 0xa409_3822_299f_31d0, 0x082e_fa98_ec4e_6c89];

impl Interpreter {
    /// A number for the code object at `code`, which no other one has: not one that
    /// was there before, nor one of another interpreter in the same process (`whose`
    /// tells those apart). 0 if there is no telling: the interpreter has no versions
    /// left after four billion, and then gives 0. None if it cannot be read.
    #[inline(always)]
    unsafe fn mark(&self, memory: &mut Memory, code: usize, whose: u64) -> Option<u64> {
        let at = &self.offsets;
        // What is read lies between the first line and the name.
        let from = at.first_line as usize & !7;
        if !memory.holds(code.wrapping_add(from), at.name as usize + 8 - from) {
            return None;
        }
        let version = half(code + at.version as usize) as u64;
        if version == 0 {
            return Some(0);
        }
        let version = version | (half(code + at.first_line as usize) as u64) << 32;
        let (file, name) = (word(code + at.file as usize) as u64, word(code + at.name as usize) as u64);
        Some(fold(code as u64 ^ PI[0], version ^ PI[1]) ^ fold(file ^ whose ^ PI[2], name ^ PI[3]))
    }

    /// The first instruction of the bytecode that the frame `frame` runs, of the code
    /// object at `code`. None if it cannot be read where that is.
    #[inline(always)]
    unsafe fn bytecode(&self, memory: &mut Memory, frame: usize, code: usize) -> Option<usize> {
        let at = &self.offsets;
        if at.copies != 0 {
            let copy = half(frame + at.copy as usize) as usize;
            // Their number, and then a pointer to each. The first is the code object's
            // own.
            let copies = memory.word(code + at.copies as usize)?;
            if copy != 0 && copies != 0 && copy < memory.word(copies)? {
                return memory.word(copies.wrapping_add(8 + copy * 8));
            }
        }
        Some(code + at.bytecode as usize)
    }
}

// ----- the walk ----------------------------------------------------------------------

/// The most calls of C functions between the call and the interpreter's loop: a deep
/// structure that is copied or written out in C can take hundreds.
const MOST_CALLS: usize = 512;

/// The most frames that are looked at for the entry of the interpreter's loop.
const MOST_LOOKED_AT: usize = 1024;

/// The most frames of a stack: one more than memlive keeps, which tells that a stack goes
/// on. A function of the program can lie deep under those of libraries, and a frame costs
/// less here than one of C does.
const MOST: usize = MOST_FRAMES + 1;

/// The interpreter that the process's main thread belongs to, or 0 if that is not known. The
/// thread itself writes it, at each stack for which it reads its state.
static MAIN: AtomicUsize = AtomicUsize::new(0);

/// The stack of the call into the agent's function whose frame record is at `fp`, by
/// the thread `t`, into the frames of `rec`, at most [`MOST`]: first the C functions
/// outside the interpreter that led to the call, then the functions of Python, each from
/// the innermost on. If the thread runs no function of Python, it can be the interpreter's
/// own ([`itself`]), with at most `max` of its functions. Returns how many. 0 if it is
/// neither, or if that cannot be told for certain.
///
/// `rec` is the record that is being made. What memlive has not heard yet of a
/// function in it is written before it ([`define`]).
#[inline(never)]
pub(crate) unsafe fn stack(fp: usize, t: &ThreadState, rec: &mut Local, max: usize) -> u32 {
    // SAFETY: set before `found` said so.
    let python = (*INTERPRETER.0.get()).assume_init_ref();
    let at = &python.offsets;
    // SAFETY: the interpreter's functions, which read a variable of the thread's own.
    let mut state = (python.state)();
    let is_main = t.tid.get() == PID.load(Ordering::Relaxed);
    let mut memory = Memory::new(rec.h.ts_ns);
    let mut frames_stay = true;
    if state == 0 {
        state = (python.last_state)();
        // A thread that has none is not running a function of Python.
        if state == 0 {
            return itself(python, fp, t, rec, max);
        }
        if is_main {
            // The interpreter knows the thread that runs the main module. While it starts
            // and while it ends there is none, and the stack tells who runs the program.
            let main = MAIN.load(Ordering::Relaxed);
            let known = main != 0 && memory.word(main.wrapping_add(at.main_thread as usize)) == Some(state);
            if !known && itself(python, fp, t, rec, max) == 0 {
                return 0;
            }
        } else if at.state_stays {
            frames_stay = false;
        } else {
            return 0;
        }
    }
    let mut of_state = |offset: u32| memory.word(state.wrapping_add(offset as usize));
    let last = if at.base_frame != 0 { of_state(at.base_frame) } else { Some(0) };
    let (Some(last), Some(mut frame), Some(interpreter)) = (last, of_state(at.current_frame), of_state(at.interpreter))
    else {
        return 0;
    };
    let Some(number) = memory.word(interpreter.wrapping_add(at.interpreter_id as usize)) else { return 0 };
    if is_main {
        MAIN.store(interpreter, Ordering::Relaxed);
    }
    // The interpreter that the program starts with is a part of Python's own data.
    if python.all.contains(&(interpreter as u64)) {
        memory.was_right();
    }
    if frame == last {
        return itself(python, fp, t, rec, max);
    }
    if !frames_stay {
        return 0;
    }

    // The C functions, up to the interpreter's loop. They leave room for as many of
    // Python; those further out are left out.
    let own = t.own_stack.from(crate::stack_pointer(), fp + 8);
    let room = MOST / 2;
    let mut functions = 0;
    let came = unwind::up_to(fp, &t.own_stack, &own, MOST_CALLS, |pc, _| {
        if python.run.contains(&pc) {
            return true;
        }
        if !python.all.contains(&pc) && functions < room {
            rec.frames[functions] = pc;
            functions += 1;
        }
        false
    });
    let run_at = match came {
        Came::There(sp) => sp as usize,
        Came::Through => usize::MAX,
        Came::Lost => return 0,
    };

    let whose = number as u64 ^ (RINGS.session() as u64) << 32;
    let mut n = functions;
    // The last entry of the interpreter's loop, on the stack.
    let mut entry = 0;
    for _ in 0..MOST_LOOKED_AT {
        // Where the C functions belong is certain only once the first entry is found.
        if frame == last || n >= MOST && (entry != 0 || functions == 0) {
            break;
        }
        if !own.has(frame, at.frame_size as usize) && !memory.holds(frame, at.frame_size as usize) {
            return 0;
        }
        // SAFETY: a frame of this thread, which is in use (see the module's
        // documentation), or at least memory that can be read.
        let owner = *((frame + at.owner as usize) as *const u8);
        if owner >= OF_INTERPRETER {
            if frame <= entry || !is_entry(python, &own, frame) {
                break;
            }
            if entry == 0 && frame < run_at {
                let inner = before(python, fp, t, &own, frame).min(functions);
                // Frames that found no room would be missing in between.
                if inner < functions && n >= MOST {
                    return 0;
                }
                rec.frames.copy_within(functions..n, inner);
                n -= functions - inner;
                functions = inner;
            }
            entry = frame;
        } else {
            let code = object_of(word(frame + at.executable as usize));
            let instruction = word(frame + at.instruction as usize);
            let Some(mark) = python.mark(&mut memory, code, whose) else { return 0 };
            let known = match known().find(mark) {
                Some(known) => known,
                None => match define(python, t, rec, code, mark) {
                    Some(known) => known,
                    None => return 0,
                },
            };
            let Some(bytecode) = python.bytecode(&mut memory, frame, code) else { return 0 };
            let done = instruction.wrapping_sub(bytecode) as isize / 2;
            // A frame that is being made, or that only cleans up after a call, has not
            // come to its function yet. The interpreter leaves it out of its own
            // tracebacks too, and so it does with the functions that carry out an `import`.
            let is_there = owner == OF_GENERATOR || done >= known.prologue as isize;
            if is_there && known.prologue != LEFT_OUT && n < MOST {
                let instruction = u32::try_from(done).ok().filter(|&i| i < known.instructions);
                rec.frames[n] = Frame { code: known.id, instruction }.word();
                n += 1;
            }
        }
        memory.was_right();
        frame = word(frame + at.previous as usize);
    }
    // Without an entry on this stack, the frames are another stack's: a program that
    // changes stacks is just doing so. A list of which the first [`MOST`] fill the record
    // is not followed that far.
    if entry == 0 && (n < MOST || functions != 0) {
        return 0;
    }
    if n > functions { n as u32 } else { itself(python, fp, t, rec, max) }
}

/// The stack of a call that the interpreter makes for itself, by a thread that runs no
/// function of Python, or only some that carry out an `import` for the interpreter:
/// [`ITSELF`], and then the C functions, at most `max`. 0 if a function of somebody else led
/// to the call, or if that cannot be told.
///
/// The interpreter has to run the program (`Py_BytesMain`), or every function on the stack
/// is its own or the C library's: in a thread that it started, for example. Where the
/// compiler split the function that runs the program, its parts have no names, so the start
/// of the program can look like this too. The outermost function is then the one that the
/// linker adds. In a program that only uses the interpreter, the program's own functions
/// call it, and they are the interesting ones.
#[cold]
unsafe fn itself(python: &Interpreter, fp: usize, t: &ThreadState, rec: &mut Local, max: usize) -> u32 {
    let own = t.own_stack.from(crate::stack_pointer(), fp + 8);
    rec.frames[0] = ITSELF;
    let (mut n, mut is_its_own) = (1, false);
    // Whether the interpreter's functions were on the way, whether the last function was the
    // C library's, and whether one of neither called that.
    let (mut of_python, mut of_c_library, mut of_the_start) = (false, false, false);
    let came = unwind::up_to(fp, &t.own_stack, &own, MOST_CALLS, |pc, _| {
        if n <= max {
            rec.frames[n] = pc;
            n += 1;
        }
        is_its_own |= python.begin.iter().any(|f| f.contains(&pc));
        let is_python = python.all.contains(&pc);
        let is_other = !is_python && !python.c_library.contains(&pc) && !python.agent.contains(&pc);
        // Nothing calls the function that starts the program.
        let is_foreign = of_the_start || is_other && !(of_python && of_c_library);
        of_the_start = is_other;
        of_python |= is_python;
        of_c_library = !is_python && !is_other;
        if is_its_own { n > max } else { is_foreign }
    });
    if is_its_own || came == Came::Through && of_python { n as u32 } else { 0 }
}

/// Whether the interpreter's own frame at `frame` is the entry of a round of its loop
/// on this stack: the loop has it among its variables.
unsafe fn is_entry(python: &Interpreter, own: &Reach, frame: usize) -> bool {
    let at = &python.offsets;
    own.word((frame + at.executable as usize) as u64).is_some_and(|w| object_of(w as usize) == python.none)
}

/// How many C functions outside the interpreter are further in than the round of its
/// loop whose entry is at `entry`. The compiler puts some of the loop's code in a
/// place of its own, which has no name. A call from there is not seen as the loop's,
/// and the walk goes on to a round further out.
#[cold]
unsafe fn before(python: &Interpreter, fp: usize, t: &ThreadState, own: &Reach, entry: usize) -> usize {
    let mut functions = 0;
    unwind::up_to(fp, &t.own_stack, own, MOST_CALLS, |pc, sp| {
        if sp as usize > entry {
            return true;
        }
        functions += !python.all.contains(&pc) as usize;
        false
    });
    functions
}

// ----- the numbers of functions --------------------------------------------------------

/// What is known of a code object that was seen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Seen {
    /// Its number, never 0.
    id: u32,
    /// How many instructions it has, and how many of them come before the function's
    /// own, or [`LEFT_OUT`].
    instructions: u32,
    prologue: u32,
}

/// Stands for the prologue of a function that is left out of stacks: one of those that carry
/// out an `import`.
const LEFT_OUT: u32 = u32::MAX;

/// An entry of the table of code objects.
#[repr(C, align(32))]
struct Entry {
    /// Odd while a thread writes the entry, and another number after it.
    turn: AtomicU32,
    id: AtomicU32,
    /// Which object it is for ([`Interpreter::mark`]).
    mark: AtomicU64,
    instructions: AtomicU32,
    prologue: AtomicU32,
}

/// An entry of the table that finds a number by what the code says.
#[repr(C)]
struct Said {
    /// A number made from what it says, and part of another, above the code's own
    /// number: 100 bits, so no two are taken for the same.
    first: AtomicU64,
    second: AtomicU64,
}

/// The entries of each table: enough for a large program. When one is full, its
/// entries are used again.
const ENTRIES: usize = 1 << 15;
/// The entries that a code object can be in.
const PROBES: usize = 8;

struct Tables {
    seen: [Entry; ENTRIES],
    said: [Said; ENTRIES],
    /// What can be read ([`Memory`]).
    pages: Pages,
}

/// Where the tables are, in memory of the agent's own. After a fork the child has a copy.
/// It holds there too: no two processes give the same number.
static TABLES: AtomicUsize = AtomicUsize::new(0);

unsafe fn init() -> bool {
    if TABLES.load(Ordering::Acquire) != 0 {
        return true;
    }
    let memory = own_memory(c"memlive-agent-python", size_of::<Tables>());
    TABLES.store(memory as usize, Ordering::Release);
    !memory.is_null()
}

#[inline(always)]
fn known() -> &'static Tables {
    // SAFETY: mapped before the interpreter was found, and for the program's life.
    // Every field is an atomic one, and all of them may be zeros.
    unsafe { &*(TABLES.load(Ordering::Relaxed) as *const Tables) }
}

impl Entry {
    /// What the entry says, if it is for `mark` and no thread is writing it.
    #[inline(always)]
    fn read(&self, mark: u64) -> Option<Seen> {
        let turn = self.turn.load(Ordering::Acquire);
        let is_it = self.mark.load(Ordering::Relaxed) == mark;
        let seen = Seen {
            id: self.id.load(Ordering::Relaxed),
            instructions: self.instructions.load(Ordering::Relaxed),
            prologue: self.prologue.load(Ordering::Relaxed),
        };
        fence(Ordering::Acquire);
        (is_it && seen.id != 0 && turn.is_multiple_of(2) && self.turn.load(Ordering::Relaxed) == turn).then_some(seen)
    }

    /// Writes the entry, unless another thread does.
    fn write(&self, mark: u64, seen: Seen) -> bool {
        let turn = self.turn.load(Ordering::Relaxed);
        let taken = turn.is_multiple_of(2)
            && self.turn.compare_exchange(turn, turn + 1, Ordering::Acquire, Ordering::Relaxed).is_ok();
        if taken {
            fence(Ordering::Release);
            self.mark.store(mark, Ordering::Relaxed);
            self.id.store(seen.id, Ordering::Relaxed);
            self.instructions.store(seen.instructions, Ordering::Relaxed);
            self.prologue.store(seen.prologue, Ordering::Relaxed);
            self.turn.store(turn.wrapping_add(2), Ordering::Release);
        }
        taken
    }
}

impl Tables {
    /// The entries of a table that `mark` can be in.
    #[inline(always)]
    fn places(mark: u64) -> impl Iterator<Item = usize> + Clone {
        (0..PROBES).map(move |i| (mark as usize).wrapping_add(i) % ENTRIES)
    }

    /// What is known of the code object with `mark`.
    #[inline(always)]
    fn find(&self, mark: u64) -> Option<Seen> {
        Self::places(mark).find_map(|i| self.seen[i].read(mark))
    }

    /// Keeps what is known of a code object: in an empty entry, or in the place of
    /// another one.
    fn keep(&self, mark: u64, seen: Seen) {
        let empty = |&i: &usize| self.seen[i].id.load(Ordering::Relaxed) == 0;
        if !Self::places(mark).filter(empty).any(|i| self.seen[i].write(mark, seen)) {
            // A different one each time: an entry can stay half written for good, if
            // the program forked meanwhile.
            let from = seen.id as usize % PROBES;
            Self::places(mark).cycle().skip(from).take(PROBES).any(|i| self.seen[i].write(mark, seen));
        }
    }

    /// The number of a code that says what `said` was made from.
    fn find_said(&self, said: (u64, u64)) -> Option<u32> {
        Self::places(said.0).find_map(|i| {
            let e = &self.said[i];
            let second = e.second.load(Ordering::Acquire);
            let is_it = e.first.load(Ordering::Relaxed) == said.0 && (second ^ said.1) & !(MOST_CODES as u64) == 0;
            (is_it && second as u32 & MOST_CODES != 0).then_some(second as u32 & MOST_CODES)
        })
    }

    fn keep_said(&self, said: (u64, u64), id: u32) {
        let empty = |&i: &usize| self.said[i].second.load(Ordering::Relaxed) == 0;
        let i =
            Self::places(said.0).find(empty).unwrap_or((said.0 as usize).wrapping_add(id as usize % PROBES) % ENTRIES);
        self.said[i].first.store(said.0, Ordering::Relaxed);
        self.said[i].second.store(said.1 & !(MOST_CODES as u64) | id as u64, Ordering::Release);
    }
}

// ----- telling memlive ---------------------------------------------------------------

/// Some bytes in the interpreter's memory.
#[derive(Clone, Copy)]
struct Part {
    at: usize,
    len: usize,
}

/// Whether all of the memory from `at` on can be read.
fn all_readable(at: usize, len: usize) -> bool {
    at != 0 && at.checked_add(len).is_some_and(|end| (at / PAGE * PAGE..end).step_by(PAGE).all(readable))
}

impl Interpreter {
    /// Whether an object of type `kind` is at `at`. Its first `len` bytes can be read
    /// then.
    unsafe fn is_a(&self, at: usize, kind: usize, len: usize) -> bool {
        at.is_multiple_of(8) && all_readable(at, len) && word(at + self.offsets.kind as usize) == kind
    }

    /// The characters of the text at `at`, at most [`MOST_NAME_BYTES`], and how many
    /// bytes each has.
    unsafe fn text(&self, at: usize) -> Option<(Part, u8)> {
        let o = &self.offsets;
        // What follows the structure of a text that has other characters than ASCII's.
        const MORE: usize = 16;
        if !self.is_a(at, self.text, o.text as usize + MORE) {
            return None;
        }
        // Three bits with how many bytes a character has, one if they follow the
        // structure, and one if all are ASCII's.
        let state = half(at + o.text_state as usize) >> o.text_state_shift;
        let (width, follows, ascii) = (state & 7, state >> 3 & 1, state >> 4 & 1);
        if follows == 0 || !matches!(width, 1 | 2 | 4) || ascii == 1 && width != 1 {
            return None;
        }
        let len = word(at + o.text_length as usize).min(MOST_NAME_BYTES / width as usize) * width as usize;
        let characters = at + o.text as usize + if ascii == 1 { 0 } else { MORE };
        all_readable(characters, len).then_some((Part { at: characters, len }, width as u8))
    }

    /// The bytes of the object at `at`, at most [`MOST_TABLE_BYTES`].
    unsafe fn bytes(&self, at: usize) -> Option<Part> {
        let o = &self.offsets;
        if !self.is_a(at, self.bytes, o.bytes as usize) {
            return None;
        }
        let part = Part { at: at + o.bytes as usize, len: word(at + o.bytes_length as usize).min(MOST_TABLE_BYTES) };
        all_readable(part.at, part.len).then_some(part)
    }
}

/// Learns the code object at `code`, whose mark is `mark`, and tells memlive what it is,
/// unless it knows a code that says the same of itself: before the record `rec`, which
/// the calling thread `t` is making and whose stack it is in. None if that is not
/// possible.
///
/// Every page is asked about before it is read. The interpreter has the object in use,
/// so this only guards against one whose structures are not as it says.
#[cold]
#[inline(never)]
unsafe fn define(python: &Interpreter, t: &ThreadState, rec: &mut Local, code: usize, mark: u64) -> Option<Seen> {
    let _errno = crate::KeepErrno::new();
    let at = &python.offsets;
    if !python.is_a(code, python.code, at.code_size as usize) {
        return None;
    }
    // What is of another type, as a program can make it, is said to be empty.
    const NOTHING: Part = Part { at: 0, len: 0 };
    let (name, name_width) = python.text(word(code + at.full_name as usize)).unwrap_or((NOTHING, 1));
    let (file, file_width) = python.text(word(code + at.file as usize)).unwrap_or((NOTHING, 1));
    let lines = python.bytes(word(code + at.lines as usize)).unwrap_or(NOTHING);
    let about = Code {
        first_line: half(code + at.first_line as usize) as i32,
        name_width,
        file_width,
        name_bytes: name.len as u32,
        file_bytes: file.len as u32,
        table_bytes: lines.len as u32,
        ..Default::default()
    };
    let parts = [Part { at: &raw const about as usize, len: size_of::<Code>() }, name, file, lines];
    let said = said(&parts);
    let id = match known().find_said(said) {
        Some(id) => id,
        None => {
            let id = tell(t, rec, &parts)?;
            known().keep_said(said, id);
            id
        }
    };
    // Of the modules `importlib._bootstrap` and `importlib._bootstrap_external`.
    let carries_out_imports = begins(file, b"<frozen importlib._bootstrap");
    let seen = Seen {
        id,
        instructions: word(code + at.instructions as usize).min(u32::MAX as usize) as u32,
        prologue: if carries_out_imports { LEFT_OUT } else { half(code + at.prologue as usize) },
    };
    if mark != 0 {
        known().keep(mark, seen);
    }
    Some(seen)
}

/// Whether the bytes of `part` begin with `start`.
unsafe fn begins(part: Part, start: &[u8]) -> bool {
    part.len >= start.len() && core::slice::from_raw_parts(part.at as *const u8, start.len()) == start
}

/// Two numbers made from the bytes of `parts`, and from the agent's session: memlive has
/// not heard what was said in an earlier one.
unsafe fn said(parts: &[Part]) -> (u64, u64) {
    let (mut a, mut b) = (RINGS.session() as u64 ^ PI[0], PI[1]);
    for part in parts {
        a = fold(a ^ part.len as u64, PI[2]);
        for i in (0..part.len).step_by(8) {
            let mut bytes = [0u8; 8];
            let len = (part.len - i).min(8);
            core::ptr::copy_nonoverlapping((part.at + i) as *const u8, bytes.as_mut_ptr(), len);
            let word = u64::from_le_bytes(bytes);
            (a, b) = (fold(a ^ word, PI[2] ^ b), fold(b ^ word, PI[3] ^ a));
        }
    }
    (a, b)
}

/// Gives a code a number, and writes the bytes of `parts`, which say what it is, into
/// the ring of thread `t`, in as many records as they take. They have the time of the
/// record `rec`, which comes after them; if a record waited for room, `rec` is stamped
/// again, as if it had waited itself. None if memlive does not get them all.
unsafe fn tell(t: &ThreadState, rec: &mut Local, parts: &[Part]) -> Option<u32> {
    let next = |last: u32| (last < MOST_CODES).then_some(last + 1);
    let id = header().python_codes.try_update(Ordering::Relaxed, Ordering::Relaxed, next).ok()? + 1;
    let total = parts.iter().map(|p| p.len).sum::<usize>();
    let mut said = 0;
    while said < total {
        let mut one = new_record(kind::PYTHON_CODE, 0, [id as u64, said as u64, total as u64]);
        let when = rec.h.entry_ns.min(rec.h.ts_ns);
        (one.h.entry_ns, one.h.ts_ns) = (when, when);
        let len = (total - said).min(MAX_FRAMES * 8);
        copy_from(parts, said, one.frames.as_mut_ptr().cast(), len);
        one.h.payload = len as u16;
        one.h.len = (RECORD_HEADER_BYTES + len.next_multiple_of(8)) as u16;
        let put = put(t, &mut one)?;
        if !put.written {
            return None;
        }
        if put.waited != 0 {
            stamp_again(rec, one.h.ts_ns);
        }
        said += len;
    }
    Some(id)
}

/// Copies `len` bytes to `to`, from the bytes of `parts` one after the other, past the
/// first `skip`.
unsafe fn copy_from(parts: &[Part], mut skip: usize, mut to: *mut u8, mut len: usize) {
    for part in parts {
        if skip >= part.len {
            skip -= part.len;
            continue;
        }
        let n = (part.len - skip).min(len);
        core::ptr::copy_nonoverlapping((part.at + skip) as *const u8, to, n);
        (skip, to, len) = (0, to.add(n), len - n);
        if len == 0 {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What CPython 3.14.4 publishes on x86-64.
    const PYTHON_3_14: [u64; WORDS] = [
        8750607829840520312,
        51250416,
        0,
        316592,
        784,
        808,
        225840,
        7280,
        7272,
        7344,
        7360,
        7408,
        7664,
        7648,
        7656,
        16,
        7760,
        0,
        7776,
        7768,
        7968,
        0,
        832,
        0,
        8,
        16,
        72,
        152,
        160,
        232,
        32,
        88,
        8,
        0,
        56,
        80,
        74,
        64,
        0,
        216,
        112,
        120,
        128,
        136,
        68,
        52,
        96,
        104,
        208,
        0,
        16,
        8,
        416,
        24,
        88,
        168,
        40,
        32,
        16,
        40,
        24,
        16,
        200,
        24,
        40,
        32,
        48,
        32,
        40,
        24,
        16,
        32,
        16,
        24,
        40,
        16,
        32,
        64,
        32,
        16,
        40,
        240,
        192,
        160,
        24,
        72,
        67,
        0,
        8,
        24,
        304,
        8052,
        0,
    ];

    #[test]
    fn offsets_are_taken_from_a_version_that_is_known_and_as_it_is() {
        let offsets = Offsets::read(&PYTHON_3_14).expect("a known version");
        let frame = (offsets.current_frame, offsets.previous, offsets.executable, offsets.instruction, offsets.owner);
        assert_eq!(frame, (72, 8, 0, 56, 74));
        let code = (offsets.first_line, offsets.version, offsets.file, offsets.name, offsets.full_name, offsets.lines);
        assert_eq!(code, (68, 92, 112, 120, 128, 136));
        assert_eq!((offsets.prologue, offsets.bytecode, offsets.copies, offsets.text_state_shift), (192, 208, 0, 2));
        assert_eq!((offsets.interpreter_id, offsets.main_thread, offsets.state_stays), (7280, 7360, true));

        let with = |changes: &[(usize, u64)]| {
            let mut words = PYTHON_3_14;
            changes.iter().for_each(|&(at, word)| words[at] = word);
            Offsets::read(&words)
        };
        assert_eq!(with(&[(1, 0x030e_00c1)]), Some(offsets), "a release candidate");
        for (changes, why) in [
            (&[(0, 1)][..], "no cookie"),
            (&[(1, 0x030e_00b4)], "a beta"),
            (&[(1, 0x030c_0af0)], "a version that publishes nothing"),
            (&[(1, 0x0310_00f0)], "a version that is not known"),
            (&[(2, 2)], "neither with the lock nor without"),
            (&[(26, 836)], "a frame past the thread's end"),
            (&[(32, 12)], "a pointer that is not aligned"),
            (&[(34, 0x1_0000_0038)], "an instruction far away"),
            (&[(40, 104)], "a code object of another layout"),
            (&[(22, u64::MAX)], "a thread without end"),
        ] {
            assert_eq!(with(changes), None, "{why}");
        }
        // Without the lock, a thread has bytecode of its own, and a text's state begins
        // a byte further on.
        let free = with(&[(2, 1), (38, 76), (39, 232), (48, 224), (49, 200)]).expect("a free-threaded build");
        assert_eq!((free.copy, free.copies, free.prologue, free.text_state_shift), (76, 200, 200, 8));
    }

    /// Pages that nothing is known of.
    fn pages() -> &'static Pages {
        // SAFETY: every field is an integer, and a test does without the memory.
        unsafe { &*std::alloc::alloc_zeroed(std::alloc::Layout::new::<Pages>()).cast::<Pages>() }
    }

    /// A walk at the time `now`, in the units of the answers.
    fn walk_at(pages: &'static Pages, now: u64) -> Memory {
        Memory { pages, now, given_back: 0..0, asked: [0; MOST_ASKED], n: 0 }
    }

    /// New memory, of which the pages that `closed` names cannot be read. It is left mapped,
    /// for the test's process ends soon.
    fn mapped(pages: usize, closed: &[usize]) -> usize {
        // SAFETY: a new mapping, and its own pages.
        unsafe {
            let access = libc::PROT_READ | libc::PROT_WRITE;
            let new = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
            let at = libc::mmap(core::ptr::null_mut(), pages * PAGE, access, new, -1, 0);
            assert_ne!(at, libc::MAP_FAILED);
            closed.iter().for_each(|i| assert_eq!(libc::mprotect(at.byte_add(i * PAGE), PAGE, 0), 0));
            at as usize
        }
    }

    /// Whatever a pointer holds: it is followed only to memory that can be read.
    #[test]
    fn a_pointer_is_followed_only_to_what_can_be_read() {
        let at = mapped(3, &[1]);
        let pages = pages();
        // At a time at which an entry that was never written looks like an answer for page 0.
        for now in [0, 1, 1000] {
            let mut walk = walk_at(pages, now);
            assert!(walk.holds(at, 8) && walk.holds(at + PAGE - 8, 8) && walk.holds(at + 2 * PAGE, PAGE));
            walk.was_right();
            for (bad, len, why) in [
                (0, 8, "null"),
                (8, 8, "nearly null"),
                (PAGE - 8, 8, "the end of the first page"),
                (at + 4, 4, "no address of an object"),
                (at + PAGE, 8, "closed"),
                (at + PAGE - 8, 16, "the second half closed"),
                (at + 2 * PAGE - 8, 16, "the first half closed"),
                (at + (1 << 48), 8, "a page that is known, but for the highest bits"),
                (at | 1 << 63, 8, "in the kernel"),
                (0xdead_beef_dead_bee8, 8, "no address at all"),
                (usize::MAX - 7, 8, "the last word"),
                (usize::MAX - 7, 64, "past the end of all memory"),
            ] {
                assert!(!walk.holds(bad, len), "{why}, at {now}");
            }
        }
    }

    /// An answer of the kernel holds for a moment, if there was what the walk looked for,
    /// and never for what the C library has given back.
    #[test]
    fn an_answer_holds_until_memory_goes() {
        let at = mapped(2, &[]);
        let close = |page: usize| {
            // SAFETY: a page of the mapping made above, which nothing refers to.
            unsafe { assert_eq!(libc::mprotect((at + page * PAGE) as *mut libc::c_void, PAGE, libc::PROT_NONE), 0) }
        };
        let pages = pages();
        let holds = |now, page: usize| walk_at(pages, now).holds(at + page * PAGE, 8);

        let mut walk = walk_at(pages, 1000);
        assert!(walk.holds(at, 8));
        walk.was_right();
        // Something can be read there, but it was not what the walk looked for.
        assert!(walk.holds(at + PAGE, 8));
        close(0);
        close(1);
        assert_eq!([1000, 1001, 1002, 999].map(|now| holds(now, 0)), [true, true, false, false]);
        assert!(!holds(1000, 1));

        let mut walk = walk_at(pages, 1000);
        walk.given_back = at..at + PAGE;
        assert!(!walk.holds(at, 8));
        // Each time that memory went, the walks are so much later.
        // SAFETY: only this test needs the tables.
        assert!(unsafe { init() });
        let before = Memory::new(5 << TIME_UNIT).now;
        UNMAPPED.fetch_add(1, Ordering::Relaxed);
        assert_eq!(Memory::new(5 << TIME_UNIT).now, before + 2);
        assert_eq!(Memory::new(6 << TIME_UNIT).now, before + 3);
    }

    /// Of more pages than there is room for, the last ones are remembered.
    #[test]
    fn the_oldest_answer_makes_room() {
        let pages = pages();
        // Pages that belong in the same places. Nothing is there: they are only written down.
        let page = |i: usize| 5 + i * SETS;
        for i in 1..=WAYS + 2 {
            let mut walk = walk_at(pages, 100 + i as u64 / 4);
            (walk.asked[0], walk.n) = (page(i), 1);
            walk.was_right();
        }
        let known = |i: usize| pages[5].iter().any(|p| p.load(Ordering::Relaxed) >> TIME_BITS == page(i) as u64);
        assert!((WAYS..=WAYS + 2).all(known));
        assert_eq!((1..=WAYS + 2).filter(|&i| known(i)).count(), WAYS);
        // The same page again takes its own place.
        let mut walk = walk_at(pages, 101);
        (walk.asked[0], walk.n) = (page(WAYS + 2), 1);
        walk.was_right();
        assert_eq!((1..=WAYS + 2).filter(|&i| known(i)).count(), WAYS);
    }

    fn tables() -> &'static Tables {
        // SAFETY: every field is an integer, and a test does without the memory.
        unsafe { &*std::alloc::alloc_zeroed(std::alloc::Layout::new::<Tables>()).cast::<Tables>() }
    }

    #[test]
    fn a_table_knows_the_last_code_objects_and_never_takes_one_for_another() {
        let table = tables();
        let seen = |id| Seen { id, instructions: id * 10, prologue: id % 3 };
        // Many that belong in the same places.
        let mark = |id: u32| 77 + (id as u64) * ENTRIES as u64;
        for id in 1..=100 {
            assert_eq!(table.find(mark(id)), None);
            table.keep(mark(id), seen(id));
            assert_eq!(table.find(mark(id)), Some(seen(id)));
        }
        let found: Vec<u32> = (1..=100).filter(|&id| table.find(mark(id)).is_some()).collect();
        assert_eq!(found.len(), PROBES);
        assert!(found.iter().all(|&id| table.find(mark(id)) == Some(seen(id))));

        // An entry that a thread is writing says nothing, and keeps nobody waiting.
        for entry in &table.seen {
            entry.turn.fetch_add(1, Ordering::Relaxed);
        }
        assert!(found.iter().all(|&id| table.find(mark(id)).is_none()));
        table.keep(mark(200), seen(200));
        assert_eq!(table.find(mark(200)), None);
    }

    #[test]
    fn code_that_says_the_same_has_one_number() {
        let table = tables();
        let of = |texts: &[&str]| {
            let parts: Vec<Part> = texts.iter().map(|t| Part { at: t.as_ptr() as usize, len: t.len() }).collect();
            // SAFETY: the parts are of texts that live.
            unsafe { said(&parts) }
        };
        let said = [of(&["fetch", "a.py"]), of(&["fetch", "b.py"]), of(&["fetcha", ".py"]), of(&["fetch", "a.py", ""])];
        for (i, &one) in said.iter().enumerate() {
            assert_eq!(table.find_said(one), None);
            table.keep_said(one, i as u32 + 1);
        }
        for (i, &one) in said.iter().enumerate() {
            assert_eq!(table.find_said(one), Some(i as u32 + 1));
        }
        assert_eq!(of(&["fetch", "a.py"]), said[0]);
    }

    /// An interpreter whose types are at made-up addresses.
    fn interpreter() -> Interpreter {
        unsafe extern "C" fn none() -> usize {
            0
        }
        Interpreter {
            offsets: Offsets::read(&PYTHON_3_14).unwrap(),
            state: none,
            last_state: none,
            run: 0..0,
            begin: [0..0, 0..0, 0..0],
            all: 0..0,
            c_library: 0..0,
            agent: 0..0,
            none: 8,
            code: 16,
            text: 24,
            bytes: 32,
        }
    }

    #[test]
    fn a_text_is_read_only_if_it_is_as_the_interpreter_keeps_it() {
        let python = interpreter();
        // The count of references, the type, the length, the hash, the state, and for what
        // is not ASCII two words more; then the characters.
        let read = |words: &[u64]| {
            // SAFETY: the words are at least as many as a text has.
            unsafe { python.text(words.as_ptr() as usize) }.map(|(part, width)| {
                // SAFETY: the part that was read lies in the words.
                (unsafe { core::slice::from_raw_parts(part.at as *const u8, part.len) }.to_vec(), width)
            })
        };
        let state = |width: u64, compact: u64, ascii: u64| (width | compact << 3 | ascii << 4) << 2 | 1;
        let characters = u64::from_le_bytes(*b"fetch\0\0\0");
        let ascii = [1, 24, 5, 0, state(1, 1, 1), characters, 0, 0];
        assert_eq!(read(&ascii), Some((b"fetch".to_vec(), 1)));
        let two_bytes = [1, 24, 3, 0, state(2, 1, 0), 0, 0, u64::from_le_bytes([0x41, 0, 0xa9, 3, 0x42, 0, 0, 0])];
        assert_eq!(read(&two_bytes), Some((vec![0x41, 0, 0xa9, 3, 0x42, 0], 2)));
        for (at, word, why) in [
            (1, 16, "of another type"),
            (4, state(1, 0, 1), "with its characters elsewhere"),
            (4, state(3, 1, 0), "with three bytes a character"),
            (4, state(2, 1, 1), "ASCII with two bytes a character"),
        ] {
            let mut other = ascii;
            other[at] = word;
            assert_eq!(read(&other), None, "{why}");
        }
        // SAFETY: nothing is at these addresses, which are only asked about.
        unsafe {
            assert!(python.text(0).is_none() && python.text(8).is_none() && python.text(24 << 40).is_none());
        }
    }

    #[test]
    fn a_text_that_goes_on_past_its_memory_is_not_read() {
        let python = interpreter();
        let text = mapped(2, &[1]) + PAGE - 128;
        let length = |length: u64| {
            let words = [1, 24, length, 0, (1 | 1 << 3 | 1 << 4) << 2];
            // SAFETY: the words lie in the page.
            unsafe {
                core::ptr::copy_nonoverlapping(words.as_ptr(), text as *mut u64, words.len());
                python.text(text).map(|(part, _)| part.len)
            }
        };
        assert_eq!(length(128 - 40), Some(88));
        assert_eq!(length(128 - 40 + 1), None);
    }
}
