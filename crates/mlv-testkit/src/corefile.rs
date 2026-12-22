//! Core files made here, for the tests that read them: as the kernel and gdb
//! write them, of a program of two threads that a null pointer ended. A test
//! changes what it needs, or writes the file cut short or damaged.

use std::path::Path;

pub const PAGE: u64 = 4096;
/// This machine's number in an ELF header.
pub const MACHINE: u16 = if cfg!(target_arch = "aarch64") { 183 } else { 62 };
/// The numbers of the stack pointer, the frame pointer and a function's return
/// address in the call frame information.
pub const SP: u8 = if cfg!(target_arch = "aarch64") { 31 } else { 7 };
pub const FP: u8 = if cfg!(target_arch = "aarch64") { 29 } else { 6 };
pub const RETURNS: u8 = if cfg!(target_arch = "aarch64") { 30 } else { 16 };
/// The flags of a program header: readable, writable, executable.
pub const R: u32 = 4;
pub const W: u32 = 2;
pub const X: u32 = 1;

/// The program of the files below: where its parts are.
pub const PROGRAM: u64 = 0x5555_0000_0000;
pub const DATA: u64 = PROGRAM + 3 * PAGE;
pub const HEAP: u64 = 0x5555_1000_0000;
pub const THREADS: u64 = 0x7f00_0000_0000;
pub const VDSO: u64 = 0x7f10_0000_4000;
pub const STACK: u64 = 0x7ffc_0000_0000;

/// A mapping in a core file: where, with which flags, and the bytes the file
/// holds of it.
#[derive(Clone)]
pub struct Load {
    pub start: u64,
    pub len: u64,
    pub flags: u32,
    pub bytes: Vec<u8>,
}

/// A core file to write.
#[derive(Clone, Default)]
pub struct Image {
    pub loads: Vec<Load>,
    pub notes: Vec<(&'static [u8], u32, Vec<u8>)>,
    /// The count of section headers, of which only gdb's files have any.
    pub sections: u16,
}

pub fn put(b: &mut [u8], at: usize, v: &[u8]) {
    b[at..at + v.len()].copy_from_slice(v);
}

pub fn words(w: &[u64]) -> Vec<u8> {
    w.iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// An ELF header of a core file with `n` program headers.
pub fn elf_header(n: u16) -> Vec<u8> {
    let mut h = vec![0u8; 64];
    put(&mut h, 0, b"\x7fELF\x02\x01\x01");
    put(&mut h, 16, &4u16.to_le_bytes());
    put(&mut h, 18, &MACHINE.to_le_bytes());
    put(&mut h, 32, &64u64.to_le_bytes());
    put(&mut h, 54, &56u16.to_le_bytes());
    put(&mut h, 56, &n.to_le_bytes());
    h
}

pub fn program_header(kind: u32, flags: u32, offset: u64, start: u64, file_len: u64, len: u64) -> Vec<u8> {
    let mut p = vec![0u8; 56];
    put(&mut p, 0, &kind.to_le_bytes());
    put(&mut p, 4, &flags.to_le_bytes());
    put(&mut p, 8, &offset.to_le_bytes());
    put(&mut p, 16, &start.to_le_bytes());
    put(&mut p, 32, &file_len.to_le_bytes());
    put(&mut p, 40, &len.to_le_bytes());
    put(&mut p, 48, &4u64.to_le_bytes());
    p
}

impl Image {
    pub fn load(&mut self, start: u64, pages: u64, flags: u32, bytes: Vec<u8>) {
        self.loads.push(Load { start, len: pages * PAGE, flags, bytes });
    }

    pub fn note(&mut self, name: &'static [u8], kind: u32, contents: Vec<u8>) {
        self.notes.push((name, kind, contents));
    }

    pub fn note_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, kind, contents) in &self.notes {
            for v in [name.len() as u32, contents.len() as u32, *kind] {
                out.extend(v.to_le_bytes());
            }
            out.extend(*name);
            out.resize(out.len().next_multiple_of(4), 0);
            out.extend(contents);
            out.resize(out.len().next_multiple_of(4), 0);
        }
        out
    }

    /// The file: headers, notes, then each mapping's bytes on pages of their
    /// own.
    pub fn bytes(&self) -> Vec<u8> {
        let notes = self.note_bytes();
        let n = self.loads.len() as u16 + 1;
        let mut out = elf_header(n);
        put(&mut out, 60, &self.sections.to_le_bytes());
        let notes_at = 64 + 56 * u64::from(n);
        out.extend(program_header(4, 0, notes_at, 0, notes.len() as u64, 0));
        let mut at = (notes_at + notes.len() as u64).next_multiple_of(PAGE);
        for l in &self.loads {
            out.extend(program_header(1, l.flags, at, l.start, l.bytes.len() as u64, l.len));
            at += (l.bytes.len() as u64).next_multiple_of(PAGE);
        }
        out.extend(notes);
        for l in &self.loads {
            out.resize(out.len().next_multiple_of(PAGE as usize), 0);
            out.extend(&l.bytes);
        }
        out
    }

    /// The bytes it has of the program's memory at `addr`, to be changed.
    pub fn at(&mut self, addr: u64) -> &mut [u8] {
        let load = self.loads.iter_mut().find(|l| (l.start..l.start + l.bytes.len() as u64).contains(&addr));
        let load = load.expect("memory the file holds");
        &mut load.bytes[(addr - load.start) as usize..]
    }

    /// Sets register `n` of thread `tid`, by its number in the kernel's `struct
    /// user_regs_struct`.
    pub fn set_register(&mut self, tid: u32, n: usize, value: u64) {
        let of_thread = |b: &[u8]| b[32..36] == tid.to_le_bytes();
        let (.., b) = self.notes.iter_mut().find(|(_, kind, b)| *kind == 1 && of_thread(b)).expect("the thread's note");
        put(b, 112 + 8 * n, &value.to_le_bytes());
    }
}

/// Calls `f` with the path of a file that holds `bytes`, and removes it.
pub fn with_file<T>(bytes: &[u8], f: impl FnOnce(&Path) -> T) -> T {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    struct Temp(std::path::PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let name = format!("memlive-made-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed));
    let file = Temp(std::env::temp_dir().join(name));
    std::fs::write(&file.0, bytes).expect("writing a file for the test");
    f(&file.0)
}

/// `struct elf_prstatus` of thread `tid` that got `signal`, with its
/// registers: each holds 0x100 and its number, but the stack, instruction and
/// thread pointers.
pub fn prstatus(tid: u32, signal: u16, ip: u64, sp: u64, tp: u64) -> Vec<u8> {
    #[cfg(target_arch = "x86_64")]
    let regs: Vec<u64> = (0..27u64)
        .map(|i| match i {
            16 => ip,
            19 => sp,
            21 => tp,
            i => 0x100 + i,
        })
        .collect();
    #[cfg(target_arch = "aarch64")]
    let regs: Vec<u64> = (0..34u64)
        .map(|i| match i {
            31 => sp,
            32 => ip,
            i => 0x100 + i,
        })
        .collect();
    let _ = tp;
    let mut b = vec![0u8; 112];
    put(&mut b, 0, &u32::from(signal).to_le_bytes());
    put(&mut b, 12, &signal.to_le_bytes());
    put(&mut b, 32, &tid.to_le_bytes());
    b.extend(words(&regs));
    b.extend([0u8; 8]);
    b
}

/// Adds a thread's notes: its registers, and on aarch64 its thread pointer.
pub fn thread(image: &mut Image, tid: u32, signal: u16, ip: u64, sp: u64, tp: u64) {
    image.note(b"CORE\0", 1, prstatus(tid, signal, ip, sp, tp));
    #[cfg(target_arch = "aarch64")]
    image.note(b"LINUX\0", 0x401, words(&[tp]));
}

pub fn siginfo(signal: i32, code: i32, addr: u64) -> Vec<u8> {
    let mut b = vec![0u8; 128];
    put(&mut b, 0, &signal.to_le_bytes());
    put(&mut b, 8, &code.to_le_bytes());
    put(&mut b, 16, &addr.to_le_bytes());
    b
}

pub fn prpsinfo(pid: u32, name: &str, arguments: &str) -> Vec<u8> {
    let mut b = vec![0u8; 136];
    put(&mut b, 24, &pid.to_le_bytes());
    put(&mut b, 40, name.as_bytes());
    put(&mut b, 56, arguments.as_bytes());
    b
}

/// The note of mapped files: start, end, offset in bytes and path of each.
pub fn mapped(unit: u64, files: &[(u64, u64, u64, &[u8])]) -> Vec<u8> {
    let mut b = words(&[files.len() as u64, unit]);
    for &(start, end, offset, _) in files {
        b.extend(words(&[start, end, offset / unit]));
    }
    for (_, _, _, path) in files {
        b.extend(*path);
        b.push(0);
    }
    b
}

/// A program of four parts as its file has it: headers and constants, code,
/// then data of which the first page is made read-only once relocated. `id` is
/// its build ID, `code` fills its code.
pub fn program(id: u8, code: u8) -> Vec<u8> {
    let mut b = elf_header(5);
    put(&mut b, 16, &3u16.to_le_bytes());
    b.extend(program_header(4, R, 0x200, 0x200, 36, 36));
    b.extend(program_header(1, R, 0, 0, 0x300, 0x300));
    b.extend(program_header(1, R | X, PAGE, PAGE, PAGE, PAGE));
    b.extend(program_header(1, R | W, 2 * PAGE, 2 * PAGE, 2 * PAGE, 2 * PAGE));
    b.extend(program_header(0x6474_e552, R, 2 * PAGE, 2 * PAGE, PAGE, PAGE));
    b.resize(0x200, 0);
    for v in [4u32, 20, 3] {
        b.extend(v.to_le_bytes());
    }
    b.extend(b"GNU\0");
    b.extend([id; 20]);
    b.resize(PAGE as usize, 0);
    b.resize(2 * PAGE as usize, code);
    b.resize(4 * PAGE as usize, 0xdd);
    b
}

/// A function of a made program, for its call frame information.
#[derive(Clone)]
pub struct Function {
    /// Where its code is, in the file's own addresses.
    pub start: u32,
    pub len: u32,
    /// How it keeps its frame: the instructions of its entry.
    pub keeps: Vec<u8>,
    /// It is the code that a signal's handler returns to.
    pub signal: bool,
}

/// How a function keeps its frame whose caller's stack pointer is `size` bytes
/// above its own, with its return address in the last eight of them.
pub fn frame(size: u8) -> Vec<u8> {
    vec![0x0c, SP, size, 0x80 | RETURNS, 1]
}

/// How a function does that keeps a frame pointer: it points to the caller's,
/// which lies below the return address.
pub fn frame_by_pointer() -> Vec<u8> {
    vec![0x0c, FP, 16, 0x80 | FP, 2, 0x80 | RETURNS, 1]
}

/// How a thread's first function does: it has no return address.
pub fn first_frame() -> Vec<u8> {
    vec![0x0c, SP, 8, 0x07, RETURNS]
}

/// Puts the call frame information of `functions`, given in address order, into
/// the first page of the program `file` (see [`program`]): with the table of
/// them that linkers make, or with section headers that name it, as programs
/// linked statically have it.
pub fn add_functions(file: &mut Vec<u8>, functions: &[Function], table: bool) {
    const TABLE: usize = 0x400;
    const ENTRIES: usize = 0x600;
    let mut entries: Vec<u8> = Vec::new();
    let mut add = |id: u32, contents: &[u8]| {
        let at = entries.len();
        let len = (4 + contents.len()).next_multiple_of(8) + 4;
        entries.extend((len as u32).to_le_bytes());
        // An entry names its common one by the distance back to it.
        entries.extend(if id == u32::MAX { 0 } else { at as u32 + 4 - id }.to_le_bytes());
        entries.extend(contents);
        entries.resize(at + 4 + len, 0);
        at
    };
    // Addresses relative to where they stand, in four bytes.
    let common = |extends: &[u8]| {
        let mut b = vec![1];
        b.extend(extends);
        b.extend([0, 1, 0x78, RETURNS, 1, 0x1b, 0x0c, SP, if cfg!(target_arch = "aarch64") { 0 } else { 8 }]);
        b
    };
    let common = [add(u32::MAX, &common(b"zR")), add(u32::MAX, &common(b"zRS"))];
    let mut pairs = Vec::new();
    for f in functions {
        let mut b = vec![0; 4];
        b.extend(f.len.to_le_bytes());
        b.push(0);
        b.extend(&f.keeps);
        let at = add(common[usize::from(f.signal)] as u32, &b);
        pairs.push((f.start, at));
    }
    for &(start, at) in &pairs {
        put(&mut entries, at + 8, &start.wrapping_sub((ENTRIES + at + 8) as u32).to_le_bytes());
    }
    // An entry of no length ends them.
    entries.extend([0; 4]);
    assert!(ENTRIES + entries.len() <= PAGE as usize, "more functions than the first page has room for");
    put(file, ENTRIES, &entries);
    // The first part then reaches to its page's end.
    let first = program_header(1, R, 0, 0, PAGE, PAGE);
    put(file, 64 + 56, &first);
    if table {
        let mut b = vec![1, 0x1b, 0x03, 0x3b];
        b.extend(((ENTRIES - TABLE - 4) as u32).to_le_bytes());
        b.extend((pairs.len() as u32).to_le_bytes());
        for (start, at) in pairs {
            b.extend(start.wrapping_sub(TABLE as u32).to_le_bytes());
            b.extend(((ENTRIES - TABLE + at) as u32).to_le_bytes());
        }
        put(file, TABLE, &b);
        put(file, 56, &6u16.to_le_bytes());
        put(
            file,
            64 + 5 * 56,
            &program_header(0x6474_e550, R, TABLE as u64, TABLE as u64, b.len() as u64, b.len() as u64),
        );
        return;
    }
    let names = file.len() as u64;
    file.extend(b"\0.eh_frame\0.shstrtab\0");
    file.resize(file.len().next_multiple_of(8), 0);
    let headers = file.len() as u64;
    put(file, 40, &headers.to_le_bytes());
    for v in [(58, 64u16), (60, 3), (62, 2)] {
        put(file, v.0, &v.1.to_le_bytes());
    }
    for (name, address, at, len) in
        [(0u32, 0, 0, 0), (1, ENTRIES as u64, ENTRIES as u64, entries.len() as u64), (11, 0, names, 21)]
    {
        let mut b = vec![0; 64];
        put(&mut b, 0, &name.to_le_bytes());
        put(&mut b, 16, &words(&[address, at, len]));
        file.extend(b);
    }
}

/// The call frame information of `functions` as debuggers have it
/// (`.debug_frame`): with the addresses that the file itself gives them.
pub fn debug_frame(functions: &[Function]) -> Vec<u8> {
    let mut entries: Vec<u8> = Vec::new();
    let mut add = |contents: &[u8]| {
        let end = (entries.len() + 4 + contents.len()).next_multiple_of(8);
        entries.extend(((end - entries.len() - 4) as u32).to_le_bytes());
        entries.extend(contents);
        entries.resize(end, 0);
    };
    // What they have in common: version 4, for addresses of eight bytes.
    let at_call = if cfg!(target_arch = "aarch64") { 0 } else { 8 };
    add(&[&[0xff; 4][..], &[4, 0, 8, 0, 1, 0x78, RETURNS, 0x0c, SP, at_call]].concat());
    for f in functions {
        add(&[&[0; 4][..], &words(&[u64::from(f.start), u64::from(f.len)]), &f.keeps].concat());
    }
    entries
}

/// A core file as the kernel writes it, of a program of two threads killed by a
/// null pointer: its file at `path`.
pub fn kernel(path: &[u8]) -> Image {
    let mut c = Image::default();
    let file = program(1, 0xc3);
    c.load(PROGRAM, 1, R, file[..PAGE as usize].to_vec());
    c.load(PROGRAM + PAGE, 1, R | X, Vec::new());
    c.load(PROGRAM + 2 * PAGE, 1, R, vec![0xee; PAGE as usize]);
    c.load(DATA, 1, R | W, vec![0xdd; PAGE as usize]);
    c.load(HEAP, 2, R | W, vec![0x11; 2 * PAGE as usize]);
    c.load(THREADS, 1, 0, Vec::new());
    c.load(THREADS + PAGE, 2, R | W, vec![0x22; 2 * PAGE as usize]);
    c.load(VDSO - 3 * PAGE, 2, R, vec![0; 2 * PAGE as usize]);
    c.load(VDSO - PAGE, 1, R, vec![0; PAGE as usize]);
    c.load(VDSO, 1, R | X, vec![0x33; PAGE as usize]);
    c.load(STACK, 2, R | W, vec![0x44; 2 * PAGE as usize]);
    thread(&mut c, 12, 11, PROGRAM + PAGE + 8, THREADS + 2 * PAGE, THREADS + 2 * PAGE + 0x100);
    c.note(b"CORE\0", 3, prpsinfo(11, "prog", "prog --crash "));
    c.note(b"CORE\0", 0x5349_4749, siginfo(11, 1, 0x10));
    c.note(b"CORE\0", 6, words(&[33, VDSO, 6, 4096, 3, PROGRAM + 64, 25, STACK + 0x1800, 0, 0]));
    let at = |n: u64| PROGRAM + n * PAGE;
    let files: Vec<_> = (0..4u64).map(|i| (at(i), at(i + 1), i * PAGE, path)).collect();
    c.note(b"CORE\0", 0x4649_4c45, mapped(4096, &files));
    thread(&mut c, 11, 11, PROGRAM + PAGE + 16, STACK + 0x1000, THREADS + 2 * PAGE + 0x200);
    c
}

/// The same program as gdb writes it: all it writes is marked readable, code is
/// in the note of files alone, and the second thread's stack could not be read.
pub fn gdb(path: &[u8]) -> Image {
    let mut c = kernel(path);
    c.sections = 3;
    c.note(b"GDB\0", 0xff00_0000, vec![0; 8]);
    let of = |note: &(&'static [u8], u32, Vec<u8>)| note.1 == 0x4649_4c45;
    let at = |n: u64| PROGRAM + n * PAGE;
    let files: Vec<_> = (0..4u64).map(|i| (at(i), at(i + 1), i * PAGE, path)).collect();
    c.notes.iter_mut().find(|n| of(n)).unwrap().2 = mapped(1, &files);
    c.loads.retain(|l| l.start != PROGRAM + PAGE && !(VDSO - 3 * PAGE..VDSO).contains(&l.start));
    for l in &mut c.loads {
        l.flags |= R;
        l.bytes.resize(l.len as usize, 0);
    }
    c
}
