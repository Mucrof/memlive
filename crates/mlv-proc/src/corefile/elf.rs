//! The ELF layer of a core file: its header, its program headers and its
//! notes, as untrusted bytes.
//!
//! Every offset, count and size the file gives is checked before it is used,
//! and nothing is read whole for being said to be large: headers and notes
//! are read a piece at a time, and only as many as the file really holds, up
//! to limits far above what a program needs. What lies past the end of the
//! file is not there, which [`Headers::short`] says.

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;

use mlv_core::Perms;

/// Where a program's addresses end: at 2^47 on most machines, at 2^56 on the
/// x86-64 processors with the most address bits.
pub(super) const ADDRESSES: u64 = 1 << 56;

/// Where the kernel's own pages that programs can read begin, x86-64's
/// `[vsyscall]`.
const KERNELS: u64 = 0xffff_ffff_ff60_0000;

/// Program headers read at most: one for each mapping, of which the kernel
/// allows a program 65 530 by default, and some distributions 1 048 576.
const MAX_SEGMENTS: u64 = 1 << 20;

/// Notes looked at in all, at most: several for each thread.
const MAX_NOTES: u32 = 1 << 21;

/// Most bytes of one note's contents read: the kernel writes a list of
/// mapped files of 4 MiB at most, and 16 MiB where it is told to.
const MAX_NOTE_BYTES: u64 = 64 << 20;

/// The size of a 64-bit file's header and of a program header.
const HEADER: usize = 64;
const PROGRAM_HEADER: usize = 56;

/// `e_phnum` when the count does not fit in it: the first section header
/// then holds it.
const PN_XNUM: u64 = 0xffff;

const PT_LOAD: u32 = 1;
const PT_NOTE: u32 = 4;
/// What the dynamic loader makes read-only once it has relocated it.
const PT_GNU_RELRO: u32 = 0x6474_e552;

const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;

const ET_CORE: u16 = 4;

/// A core file open for reading.
#[derive(Debug)]
pub(super) struct Source {
    file: File,
    size: u64,
}

impl Source {
    /// `file`, if it is a regular file: a pipe cannot be read at an offset.
    pub(super) fn new(file: File) -> io::Result<Source> {
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::other("not a regular file"));
        }
        Ok(Source { size: meta.len(), file })
    }

    /// The file's size when it was opened.
    pub(super) fn size(&self) -> u64 {
        self.size
    }

    /// Reads into `buf` from `at` on, and returns how many bytes there were:
    /// fewer than asked at the file's end.
    pub(super) fn read(&self, at: u64, buf: &mut [u8]) -> io::Result<usize> {
        crate::mapped::read_at(&self.file, at, buf)
    }

    /// Calls `f` with each stretch of `[from, to)` that has data in the file,
    /// in order, until it returns false. What lies between them are holes,
    /// which read as zeros without taking room on the disk: a program's
    /// untouched memory, most often.
    pub(super) fn for_each_extent(&self, from: u64, to: u64, f: &mut dyn FnMut(u64, u64) -> bool) {
        let to = to.min(self.size);
        let seek = |at: u64, whence: i32| {
            // SAFETY: a plain call on a descriptor that `self` keeps open. It
            // moves the descriptor's position, which nothing here reads from.
            let n = unsafe { libc::lseek(self.file.as_raw_fd(), i64::try_from(at).ok()?, whence) };
            u64::try_from(n).ok()
        };
        let mut at = from;
        while at < to {
            // No data from here to the file's end (ENXIO).
            let Some(data) = seek(at, libc::SEEK_DATA).filter(|&d| d >= at && d < to) else { return };
            let hole = seek(data, libc::SEEK_HOLE).filter(|&h| h > data).unwrap_or(to).min(to);
            if !f(data, hole) {
                return;
            }
            at = hole;
        }
    }

    /// Whether the file is known to hold nothing but zeros in `[from, to)`:
    /// holes, or zeros read. The bytes read are taken from `budget`, and once
    /// it is spent nothing more is known: a file copied without its holes can
    /// have any number of zeros.
    pub(super) fn is_zero(&self, from: u64, to: u64, budget: &mut u64) -> bool {
        let mut buf = vec![0u8; 64 << 10];
        let mut zero = to <= self.size;
        self.for_each_extent(from, to, &mut |start, end| {
            let mut at = start;
            while zero && at < end {
                let want = buf.len().min((end - at) as usize);
                match self.read(at, &mut buf[..want]) {
                    Ok(n) if n > 0 && *budget >= n as u64 => {
                        zero = buf[..n].iter().all(|&b| b == 0);
                        at += n as u64;
                        *budget -= n as u64;
                    }
                    _ => zero = false,
                }
            }
            zero
        });
        zero
    }

    /// `N` bytes at `at`, if the file holds them all.
    fn bytes<const N: usize>(&self, at: u64) -> io::Result<Option<[u8; N]>> {
        let mut b = [0u8; N];
        Ok((self.read(at, &mut b)? == N).then_some(b))
    }
}

pub(crate) fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().expect("2 bytes"))
}

pub(crate) fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("4 bytes"))
}

pub(super) fn i32_at(b: &[u8], at: usize) -> i32 {
    u32_at(b, at) as i32
}

pub(crate) fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("8 bytes"))
}

/// A part of the program's address space, from a `PT_LOAD` program header:
/// `[start, end)`, of which the file holds the first `file_len` bytes at
/// `offset`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Segment {
    pub(super) start: u64,
    pub(super) end: u64,
    pub(super) read: bool,
    pub(super) write: bool,
    pub(super) exec: bool,
    pub(super) offset: u64,
    pub(super) file_len: u64,
}

/// What a core file's headers say.
#[derive(Debug, Default)]
pub(super) struct Headers {
    /// In address order, apart from each other.
    pub(super) segments: Vec<Segment>,
    /// Where the notes are: `(offset, length)`.
    pub(super) notes: Vec<(u64, u64)>,
    /// The file has sections of its own, which gdb writes and the kernel
    /// does not.
    pub(super) sections: bool,
    /// Where the file must end to hold all its headers name, if it ends
    /// before that.
    pub(super) short: Option<u64>,
    /// Program headers left out because they cannot be: they do not lie on
    /// pages, pass the end of a program's addresses, overlap one before them,
    /// or name the same bytes of the file as another.
    pub(super) damaged: u64,
    /// Program headers left out because there are too many.
    pub(super) too_many: u64,
}

/// What is wrong with the start of a file that is no core file memlive
/// reads, in words.
pub(super) type Refusal = String;

/// The machine's name, by its number in an ELF header, as people write it.
fn machine_name(machine: u16) -> String {
    match machine {
        3 => "32-bit x86".into(),
        8 => "MIPS".into(),
        20 => "32-bit PowerPC".into(),
        21 => "64-bit PowerPC".into(),
        22 => "s390x".into(),
        40 => "32-bit ARM".into(),
        62 => "x86-64".into(),
        183 => "64-bit ARM (aarch64)".into(),
        243 => "RISC-V".into(),
        258 => "LoongArch".into(),
        n => format!("an unknown architecture (ELF machine {n})"),
    }
}

/// The number this build's machine has in an ELF header.
#[cfg(target_arch = "x86_64")]
pub(super) const MACHINE: u16 = 62;
#[cfg(target_arch = "aarch64")]
pub(super) const MACHINE: u16 = 183;

/// Reads the file's header and program headers. `Err` for a file that is no
/// core file of this machine's 64-bit programs, with what it is instead.
pub(super) fn headers(src: &Source) -> io::Result<Result<Headers, Refusal>> {
    let mut h = [0u8; HEADER];
    let n = src.read(0, &mut h)?;
    if n < 4 || &h[..4] != b"\x7fELF" {
        return Ok(Err(if n == 0 { "it is empty".into() } else { "it is not a core file".into() }));
    }
    if n < HEADER {
        return Ok(Err("it ends within its header".into()));
    }
    let (class, order) = (h[4], h[5]);
    if order != 1 {
        return Ok(Err(format!(
            "it is from a big-endian machine, but this memlive was built for {} and only reads core files from such \
             machines",
            machine_name(MACHINE)
        )));
    }
    let (kind, machine) = (u16_at(&h, 16), u16_at(&h, 18));
    if kind != ET_CORE {
        let what = match kind {
            1 => "an object file",
            2 | 3 => "a program or a library",
            _ => "an ELF file of another kind",
        };
        return Ok(Err(format!("it is {what}, not a core file")));
    }
    if class != 2 || machine != MACHINE {
        let of = if class != 2 && machine == MACHINE { "a 32-bit program".into() } else { machine_name(machine) };
        return Ok(Err(format!(
            "it is a core file from {of}, but this memlive was built for {} and only reads core files of 64-bit \
             programs from such machines",
            machine_name(MACHINE)
        )));
    }
    let (at, sections_at) = (u64_at(&h, 32), u64_at(&h, 40));
    let (entry, mut count, sections) = (u16_at(&h, 54) as usize, u64::from(u16_at(&h, 56)), u16_at(&h, 60));
    if count == PN_XNUM {
        // The first section header's `sh_info`.
        match sections_at.checked_add(44).map(|at| src.bytes::<4>(at)).transpose()?.flatten() {
            Some(b) => count = u64::from(u32::from_le_bytes(b)),
            None => return Ok(Err("it ends before its program headers".into())),
        }
    }
    if entry != PROGRAM_HEADER {
        return Ok(Err(format!("its program headers have {entry} bytes each, not {PROGRAM_HEADER}")));
    }
    let mut out = Headers { sections: sections > 1, ..Headers::default() };
    out.too_many = count.saturating_sub(MAX_SEGMENTS);
    read_segments(src, at, count.min(MAX_SEGMENTS), &mut out)?;
    Ok(Ok(out))
}

/// Reads `count` program headers from `at` on into `out`.
fn read_segments(src: &Source, at: u64, count: u64, out: &mut Headers) -> io::Result<()> {
    let mut need = |end: Option<u64>| {
        // An end past the address space is past any file's end.
        let end = end.unwrap_or(u64::MAX);
        if end > src.size {
            out.short = Some(out.short.unwrap_or(0).max(end));
        }
    };
    need(at.checked_add(count * PROGRAM_HEADER as u64));
    let mut segments = Vec::new();
    let mut buf = vec![0u8; PROGRAM_HEADER * 1024];
    let mut done = 0;
    while done < count {
        let want = buf.len().min(((count - done) as usize) * PROGRAM_HEADER);
        let Some(from) = at.checked_add(done * PROGRAM_HEADER as u64) else { break };
        let n = src.read(from, &mut buf[..want])?;
        for p in buf[..n].as_chunks::<PROGRAM_HEADER>().0 {
            let (kind, flags) = (u32_at(p, 0), u32_at(p, 4));
            let (offset, start, file_len, len) = (u64_at(p, 8), u64_at(p, 16), u64_at(p, 32), u64_at(p, 40));
            match kind {
                PT_NOTE => {
                    need(offset.checked_add(file_len));
                    out.notes.push((offset, file_len));
                }
                PT_LOAD if len == 0 => {}
                PT_LOAD => {
                    let end = start
                        .checked_add(len)
                        .filter(|&e| start % 4096 == 0 && e % 4096 == 0 && (e <= ADDRESSES || start >= KERNELS));
                    match end {
                        Some(end) if file_len <= len && offset.checked_add(file_len).is_some() => {
                            need(offset.checked_add(file_len));
                            segments.push(Segment {
                                start,
                                end,
                                read: flags & PF_R != 0,
                                write: flags & PF_W != 0,
                                exec: flags & PF_X != 0,
                                offset,
                                file_len,
                            });
                        }
                        _ => out.damaged += 1,
                    }
                }
                _ => {}
            }
        }
        done += 1024;
        if n < want {
            break;
        }
    }
    // Two mappings never hold the same bytes of a core file. A crafted one
    // could otherwise claim any amount of memory with a few pages of data.
    segments.sort_by_key(|s| (s.offset, s.file_len));
    let mut end = 0;
    let before = segments.len();
    segments.retain(|s| {
        let apart = s.file_len == 0 || s.offset >= end;
        if apart && s.file_len > 0 {
            end = s.offset + s.file_len;
        }
        apart
    });
    // Nor do mappings overlap.
    segments.sort_by_key(|s| s.start);
    let mut end = 0;
    segments.retain(|s| {
        let apart = s.start >= end;
        if apart {
            end = s.end;
        }
        apart
    });
    out.damaged += (before - segments.len()) as u64;
    out.segments = segments;
    Ok(())
}

/// A note: who defined its type, the type, and where its contents are.
#[derive(Debug)]
pub(super) struct Note {
    pub(super) name: Vec<u8>,
    pub(super) kind: u32,
    at: u64,
    len: u64,
}

impl Note {
    /// The first bytes of its contents, up to `limit`, as many as the file
    /// holds.
    pub(super) fn contents(&self, src: &Source, limit: u64) -> io::Result<Vec<u8>> {
        // What the file holds of it, so that no more is set aside for it.
        let held = src.size.saturating_sub(self.at);
        let mut b = vec![0u8; self.len.min(limit).min(MAX_NOTE_BYTES).min(held) as usize];
        let n = src.read(self.at, &mut b)?;
        b.truncate(n);
        Ok(b)
    }
}

/// Calls `f` with each note of the parts `at` of the file, in order, until it
/// returns false. Returns whether they were gone through to their end: not
/// where one's header cannot be, or past the number of notes looked at.
pub(super) fn for_each_note(
    src: &Source,
    at: &[(u64, u64)],
    f: &mut dyn FnMut(&Note) -> io::Result<bool>,
) -> io::Result<bool> {
    let mut seen = 0;
    for &(start, len) in at {
        let Some(end) = start.checked_add(len) else { return Ok(false) };
        let mut pos = start;
        // Less than a note's header is padding.
        while end - pos >= 12 {
            let Some(h) = src.bytes::<12>(pos)? else { return Ok(false) };
            let (name_len, desc_len, kind) = (u64::from(u32_at(&h, 0)), u64::from(u32_at(&h, 4)), u32_at(&h, 8));
            let name_at = pos + 12;
            let desc_at = name_at.checked_add(name_len.next_multiple_of(4));
            let desc_end = desc_at.and_then(|at| at.checked_add(desc_len));
            seen += 1;
            // Every note of a core file has a name, of a few letters. A note
            // without one is a stretch of zeros: a hole in the file, through
            // which a walk from note to note would go twelve bytes a step.
            let whole = (1..=64).contains(&name_len) && seen <= MAX_NOTES && desc_end.is_some_and(|e| e <= end);
            let (Some(desc_at), Some(desc_end), true) = (desc_at, desc_end, whole) else { return Ok(false) };
            let mut name = vec![0u8; name_len as usize];
            if src.read(name_at, &mut name)? < name.len() {
                return Ok(false);
            }
            while name.last() == Some(&0) {
                name.pop();
            }
            if !f(&Note { name, kind, at: desc_at, len: desc_len })? {
                return Ok(true);
            }
            pos = desc_end.checked_next_multiple_of(4).map_or(end, |next| next.min(end));
        }
    }
    Ok(true)
}

/// What tells one build of a program or library from another: its build ID,
/// which the linker puts into a note, and its program headers, as they are in
/// the file, which say where each part of it goes.
///
/// Go's linker writes a note of its own, which ends in a hash of the whole
/// program. Newer versions write one like other linkers' too, but behind the
/// segment that the program headers have for notes, where nothing leads to it.
/// So Go's is taken where there is no other.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Identity {
    pub(super) build_id: Vec<u8>,
    pub(super) program_headers: Vec<u8>,
}

/// Program headers of a program or library read at most.
const MAX_FILE_SEGMENTS: usize = 256;

/// The program headers of a program or library, read through `read`, which
/// fills a buffer from an offset of the file and says whether it could. `None`
/// for a file that is not ELF, or whose headers cannot be read.
pub(crate) fn program_headers(read: &dyn Fn(u64, &mut [u8]) -> bool) -> Option<Vec<u8>> {
    let mut h = [0u8; HEADER];
    if !read(0, &mut h) || &h[..4] != b"\x7fELF" || h[4] != 2 || h[5] != 1 {
        return None;
    }
    let (at, entry, count) = (u64_at(&h, 32), u16_at(&h, 54) as usize, u16_at(&h, 56) as usize);
    if entry != PROGRAM_HEADER || count == 0 || count > MAX_FILE_SEGMENTS {
        return None;
    }
    let mut program_headers = vec![0u8; count * PROGRAM_HEADER];
    read(at, &mut program_headers).then_some(program_headers)
}

/// The address that a program or library itself gives its first page: 0, but
/// for a program built for a fixed address. `read` is as [`program_headers`]
/// takes it.
pub(super) fn first_address(read: &dyn Fn(u64, &mut [u8]) -> bool) -> Option<u64> {
    let headers = program_headers(read)?;
    let mut headers = headers.as_chunks::<PROGRAM_HEADER>().0.iter();
    let first = headers.find(|p| u32_at(*p, 0) == PT_LOAD && u64_at(*p, 8) < 4096)?;
    Some(u64_at(first, 16) & !4095)
}

/// Whether a file holds the debug information of a program or library without
/// its code: its section headers then say that the code has no contents there.
/// Some tools leave the program headers in it as the program has them. `read`
/// is as [`program_headers`] takes it.
pub(super) fn is_debug_information_alone(read: &dyn Fn(u64, &mut [u8]) -> bool) -> bool {
    const SECTION_HEADER: usize = 64;
    const NO_CONTENTS: u32 = 8;
    const CODE: u64 = 4;
    let mut h = [0u8; HEADER];
    if !read(0, &mut h) || u16_at(&h, 58) as usize != SECTION_HEADER {
        return false;
    }
    let (at, count) = (u64_at(&h, 40), u64::from(u16_at(&h, 60)));
    let section = |i: u64| {
        let mut b = [0u8; SECTION_HEADER];
        at.checked_add(i * SECTION_HEADER as u64).is_some_and(|at| read(at, &mut b)).then_some(b)
    };
    // Code comes before all that can be left out, so among the first sections.
    let mut code = (0..count.min(256)).map_while(section).filter(|s| u64_at(s, 8) & CODE != 0);
    code.any(|s| u32_at(&s, 4) == NO_CONTENTS)
}

impl Identity {
    /// Reads it through `read`, as [`program_headers`] takes it. `None` for a
    /// file that is not ELF, or has no build ID, or not where it can be read.
    pub(super) fn read(read: &dyn Fn(u64, &mut [u8]) -> bool) -> Option<Identity> {
        let program_headers = program_headers(read)?;
        let among_notes = |id: &IdNote| {
            let headers = program_headers.as_chunks::<PROGRAM_HEADER>().0.iter();
            let mut notes = headers.filter(|p| u32_at(*p, 0) == PT_NOTE);
            notes.find_map(|p| id_in(read, id, u64_at(p, 8), u64_at(p, 32), u64_at(p, 48)))
        };
        let build_id = among_notes(&GNU_ID).or_else(|| among_notes(&GO_ID))?;
        Some(Identity { build_id, program_headers })
    }

    /// The permissions the dynamic loader gives the part of the file that a
    /// program maps from `offset` on at `start`, when the file's first byte
    /// lies at `base`: those of the segment loaded there, read-only where
    /// the loader takes writing away once it has relocated it (RELRO).
    pub(super) fn permissions(&self, base: u64, start: u64, offset: u64) -> Option<Perms> {
        let first = self.of_kind(PT_LOAD).map(|s| s.start & !4095).min()?;
        let s = self.of_kind(PT_LOAD).find(|s| {
            let page = s.offset & !4095;
            let end = (s.offset + s.file_len).next_multiple_of(4096);
            let at = base.wrapping_add((s.start & !4095).wrapping_sub(first));
            (page..end).contains(&offset) && start == at.wrapping_add(offset - page)
        })?;
        let in_file = start.wrapping_sub(base).wrapping_add(first);
        let relro = self.of_kind(PT_GNU_RELRO).any(|r| r.start & !4095 <= in_file && in_file < r.end);
        Some(Perms { read: s.read, write: s.write && !relro, exec: s.exec, shared: false })
    }

    /// The file's segments of kind `kind`.
    fn of_kind(&self, kind: u32) -> impl Iterator<Item = Segment> + '_ {
        self.program_headers.as_chunks::<PROGRAM_HEADER>().0.iter().filter(move |p| u32_at(*p, 0) == kind).filter_map(
            |p| {
                let flags = u32_at(p, 4);
                let (offset, start, file_len, len) = (u64_at(p, 8), u64_at(p, 16), u64_at(p, 32), u64_at(p, 40));
                offset.checked_add(file_len)?.checked_next_multiple_of(4096)?;
                let (read, write, exec) = (flags & PF_R != 0, flags & PF_W != 0, flags & PF_X != 0);
                Some(Segment { start, end: start.saturating_add(len), read, write, exec, offset, file_len })
            },
        )
    }
}

/// A kind of note that holds a build ID.
struct IdNote {
    name: [u8; 4],
    kind: u32,
    /// Bytes the ID has at most.
    longest: usize,
}

/// What linkers in general write: a SHA-1 of 20 bytes, most often.
const GNU_ID: IdNote = IdNote { name: *b"GNU\0", kind: 3, longest: 64 };

/// What Go's linker writes: four hashes in letters, 83 bytes in all.
const GO_ID: IdNote = IdNote { name: *b"Go\0\0", kind: 4, longest: 256 };

/// The build ID among the notes of `len` bytes at `at`, each aligned to
/// `align` (4, or 8 for some).
pub(crate) fn build_id_in(read: &dyn Fn(u64, &mut [u8]) -> bool, at: u64, len: u64, align: u64) -> Option<Vec<u8>> {
    id_in(read, &GNU_ID, at, len, align)
}

fn id_in(read: &dyn Fn(u64, &mut [u8]) -> bool, note: &IdNote, at: u64, len: u64, align: u64) -> Option<Vec<u8>> {
    let align = if align == 8 { 8 } else { 4 };
    let end = at.checked_add(len.min(64 << 10))?;
    let mut pos = at;
    while pos.checked_add(16)? <= end {
        let mut h = [0u8; 16];
        if !read(pos, &mut h) {
            return None;
        }
        let (name_len, desc_len, kind) = (u64::from(u32_at(&h, 0)), u64::from(u32_at(&h, 4)), u32_at(&h, 8));
        let desc_at = (pos + 12).checked_add(name_len)?.checked_next_multiple_of(align)?;
        if kind == note.kind && name_len == 4 && h[12..] == note.name {
            let mut id = vec![0u8; usize::try_from(desc_len).ok().filter(|n| (1..=note.longest).contains(n))?];
            return read(desc_at, &mut id).then_some(id);
        }
        if name_len == 0 {
            return None;
        }
        pos = desc_at.checked_add(desc_len)?.checked_next_multiple_of(align)?;
    }
    None
}
