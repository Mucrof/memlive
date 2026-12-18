//! What a core file's notes say: the threads with their registers, the
//! signal, the files the program had mapped, and what the kernel told the
//! program at its start (the auxiliary vector).
//!
//! The kernel writes them in one order and gdb in another, but both put a
//! thread's other notes after its registers, and the thread that got the
//! signal first.

use std::collections::HashMap;
use std::io;
use std::sync::Arc;

use mlv_ebpf_common::arch::native::REGISTER_NAMES;

use super::elf::{self, Source, u16_at, u32_at, u64_at};
use super::signal::Signal;
use crate::stop::StoppedThread;

const NT_PRSTATUS: u32 = 1;
const NT_PRPSINFO: u32 = 3;
const NT_AUXV: u32 = 6;
const NT_SIGINFO: u32 = 0x5349_4749;
const NT_FILE: u32 = 0x4649_4c45;
#[cfg(target_arch = "aarch64")]
const NT_ARM_TLS: u32 = 0x401;
#[cfg(target_arch = "aarch64")]
const NT_ARM_PAC_MASK: u32 = 0x406;

/// Threads read at most: Linux has at most 4 million processes and threads in
/// all, and 32 768 by default; a file can claim any number.
const MAX_THREADS: usize = 1 << 17;

/// The longest path the kernel has, with its end.
const MAX_PATH: usize = 4096;

/// A thread as the core file has it.
#[derive(Clone, Debug)]
pub(super) struct CoreThread {
    pub(super) regs: StoppedThread,
    /// The signal the thread got, 0 for none. The kernel writes the one that
    /// ended the program for every thread.
    pub(super) signal: i32,
    /// What came with it.
    pub(super) info: Option<Signal>,
}

/// Addresses `[start, end)` where the program had a file mapped, from
/// `offset` on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct FileRange {
    pub(super) start: u64,
    pub(super) end: u64,
    pub(super) offset: u64,
    /// Its place among [`Notes::names`].
    pub(super) file: u32,
}

/// What the notes of a core file say.
#[derive(Debug, Default)]
pub(super) struct Notes {
    pub(super) threads: Vec<CoreThread>,
    /// Threads left out because there are too many.
    pub(super) threads_left: usize,
    /// The process id, and the name of the main thread (15 letters at most).
    pub(super) process: Option<(u32, String)>,
    /// The start of the command line: 80 bytes at most.
    pub(super) arguments: Option<String>,
    /// In address order, apart from each other.
    pub(super) files: Vec<FileRange>,
    /// The paths of the files, as bytes, each once.
    pub(super) names: Vec<Vec<u8>>,
    /// The unit the note of files gives its offsets in: the kernel's is a
    /// page, gdb's a byte.
    pub(super) file_unit: Option<u64>,
    auxv: Vec<(u64, u64)>,
    /// The bits of a return address that sign it, the same for every thread.
    pub(super) signature: u64,
    /// gdb left a note of its own.
    pub(super) gdb: bool,
    /// The notes were read to their end.
    pub(super) whole: bool,
    /// Whether the file has notes at all.
    pub(super) any: bool,
}

/// Entries of the auxiliary vector (`include/uapi/linux/auxvec.h`).
pub(super) const AT_PHDR: u64 = 3;
pub(super) const AT_PAGESZ: u64 = 6;
pub(super) const AT_ENTRY: u64 = 9;
pub(super) const AT_RANDOM: u64 = 25;
pub(super) const AT_EXECFN: u64 = 31;
pub(super) const AT_SYSINFO_EHDR: u64 = 33;

impl Notes {
    /// Reads the notes at `at` in the file.
    pub(super) fn read(src: &Source, at: &[(u64, u64)]) -> io::Result<Notes> {
        let mut out = Notes::default();
        let whole = elf::for_each_note(src, at, &mut |note| {
            out.any = true;
            match (note.name.as_slice(), note.kind) {
                (b"CORE", NT_PRSTATUS) => match thread(&note.contents(src, 4096)?) {
                    Some(_) if out.threads.len() >= MAX_THREADS => out.threads_left += 1,
                    Some(t) => out.threads.push(t),
                    None => {}
                },
                (b"CORE", NT_PRPSINFO) if out.process.is_none() => {
                    let b = note.contents(src, 4096)?;
                    // pr_pid, pr_fname and pr_psargs.
                    if b.len() >= 136 {
                        out.process = Some((u32_at(&b, 24), text(&b[40..56])));
                        out.arguments = Some(text(&b[56..136]).trim_end().to_string()).filter(|a| !a.is_empty());
                    }
                }
                (b"CORE", NT_AUXV) if out.auxv.is_empty() => {
                    let b = note.contents(src, 4096)?;
                    out.auxv = b
                        .as_chunks::<16>()
                        .0
                        .iter()
                        .map(|e| (u64_at(e, 0), u64_at(e, 8)))
                        .take_while(|e| e.0 != 0)
                        .collect();
                }
                (b"CORE", NT_SIGINFO) => {
                    // The last thread's, whose registers came just before.
                    if let Some(t) = out.threads.last_mut().filter(|t| t.info.is_none()) {
                        t.info = Signal::from_siginfo(&note.contents(src, 128)?);
                    }
                }
                (b"CORE", NT_FILE) if out.file_unit.is_none() => out.mapped_files(&note.contents(src, u64::MAX)?),
                #[cfg(target_arch = "aarch64")]
                (b"LINUX", NT_ARM_TLS) => {
                    let b = note.contents(src, 16)?;
                    if let Some(t) = out.threads.last_mut().filter(|_| b.len() >= 8) {
                        t.regs.tp = u64_at(&b, 0);
                    }
                }
                // The mask of data addresses, then that of code's.
                #[cfg(target_arch = "aarch64")]
                (b"LINUX", NT_ARM_PAC_MASK) if out.signature == 0 => {
                    let b = note.contents(src, 16)?;
                    out.signature = if b.len() == 16 { u64_at(&b, 8) } else { 0 };
                }
                (b"GDB", _) => out.gdb = true,
                _ => {}
            }
            Ok(true)
        })?;
        out.whole = whole;
        Ok(out)
    }

    /// The value of entry `key` of the auxiliary vector.
    pub(super) fn aux(&self, key: u64) -> Option<u64> {
        self.auxv.iter().find(|e| e.0 == key).map(|e| e.1)
    }

    /// Reads the list of mapped files: how many there are and the unit of
    /// their offsets, the start, end and offset of each, then their paths, each
    /// ended by a zero.
    fn mapped_files(&mut self, b: &[u8]) {
        if b.len() < 16 {
            return;
        }
        let (count, unit) = (u64_at(b, 0), u64_at(b, 8));
        self.file_unit = Some(unit);
        let Some(table) = usize::try_from(count).ok().and_then(|n| n.checked_mul(24)).and_then(|n| b[16..].get(..n))
        else {
            self.whole = false;
            return;
        };
        let mut known: HashMap<&[u8], u32> = HashMap::new();
        let mut paths = b[16 + table.len()..].split(|&c| c == 0);
        for e in table.as_chunks::<24>().0 {
            // A list cut short: the files without a path are still files.
            let path = paths.next().unwrap_or_default();
            let path = &path[..path.len().min(MAX_PATH)];
            let (start, end, offset) = (u64_at(e, 0), u64_at(e, 8), u64_at(e, 16).checked_mul(unit));
            let Some(offset) = offset.filter(|o| o % 4096 == 0 && o.checked_add(end.wrapping_sub(start)).is_some())
            else {
                continue;
            };
            if start >= end || start % 4096 != 0 || end % 4096 != 0 || end > elf::ADDRESSES {
                continue;
            }
            let file = *known.entry(path).or_insert_with(|| {
                self.names.push(path.to_vec());
                self.names.len() as u32 - 1
            });
            self.files.push(FileRange { start, end, offset, file });
        }
        self.files.sort_by_key(|f| f.start);
        let mut end = 0;
        self.files.retain(|f| {
            let apart = f.start >= end;
            if apart {
                end = f.end;
            }
            apart
        });
    }
}

/// Bytes up to the first zero, as text.
fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b.split(|&c| c == 0).next().unwrap_or_default()).into_owned()
}

/// Where the registers are in a thread's `struct elf_prstatus`, after its
/// signals, ids and times.
const REGS: usize = 112;

/// A thread from its `struct elf_prstatus`.
#[cfg(target_arch = "x86_64")]
fn thread(b: &[u8]) -> Option<CoreThread> {
    /// Where the general registers are among those of the kernel's `struct
    /// user_regs_struct`, in the order of [`REGISTER_NAMES`].
    const AT: [usize; REGISTER_NAMES.len()] = [10, 5, 11, 12, 13, 14, 4, 19, 9, 8, 7, 6, 3, 2, 1, 0];
    const RIP: usize = 16;
    const FS_BASE: usize = 21;
    if b.len() < REGS + 27 * 8 {
        return None;
    }
    let reg = |i: usize| u64_at(b, REGS + 8 * i);
    thread_of(b, AT.map(reg), reg(RIP), reg(FS_BASE))
}

/// A thread from its `struct elf_prstatus`, whose thread pointer is in a note
/// of its own.
#[cfg(target_arch = "aarch64")]
fn thread(b: &[u8]) -> Option<CoreThread> {
    if b.len() < REGS + 34 * 8 {
        return None;
    }
    let reg = |i: usize| u64_at(b, REGS + 8 * i);
    thread_of(b, std::array::from_fn(reg), reg(32), 0)
}

fn thread_of(b: &[u8], regs: [u64; REGISTER_NAMES.len()], ip: u64, tp: u64) -> Option<CoreThread> {
    let tid = u32_at(b, 32);
    // `pr_cursig`; gdb leaves it 0 for a program that got no signal.
    let signal = i32::from(u16_at(b, 12));
    (tid != 0).then_some(CoreThread { regs: StoppedThread { tid, tp, ip, regs, signal: 0 }, signal, info: None })
}

/// The paths as text, to show and to compare with names: bytes that are not
/// UTF-8 become U+FFFD.
pub(super) fn texts(names: &[Vec<u8>]) -> Vec<Arc<str>> {
    names.iter().map(|n| String::from_utf8_lossy(n).into()).collect()
}
