//! Virtual memory areas (VMAs): the address-space layer of the model.

use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

/// Access permissions of a mapping, as shown in `/proc/<pid>/maps`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Perms {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
    /// `s` (shared) as opposed to `p` (private, copy-on-write).
    pub shared: bool,
}

impl Perms {
    /// Parses the four-character permission field, e.g. `r-xp`.
    pub fn parse(field: &str) -> Option<Perms> {
        let b = field.as_bytes();
        if b.len() != 4 {
            return None;
        }
        Some(Perms { read: b[0] == b'r', write: b[1] == b'w', exec: b[2] == b'x', shared: b[3] == b's' })
    }

    pub fn is_none(&self) -> bool {
        !self.read && !self.write && !self.exec
    }
}

impl fmt::Display for Perms {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let c = |on: bool, ch: char| if on { ch } else { '-' };
        write!(
            f,
            "{}{}{}{}",
            c(self.read, 'r'),
            c(self.write, 'w'),
            c(self.exec, 'x'),
            if self.shared { 's' } else { 'p' }
        )
    }
}

/// What a mapping is used for. Drives the default colors of the grid.
///
/// The classification is a best effort from what `/proc/<pid>/maps` exposes.
/// Tracing refines it: a mapping made while a thread was inside malloc
/// becomes [`VmaKind::Malloc`] rather than [`VmaKind::Anon`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum VmaKind {
    /// File-backed and executable: program or library text.
    Code,
    /// File-backed, read-only: rodata, relro after relocation, mapped files.
    ReadOnly,
    /// File-backed, writable private: initialized data of a binary.
    Data,
    /// The brk heap, `[heap]`.
    Heap,
    /// The main thread stack, `[stack]`.
    Stack,
    /// Anonymous private memory: malloc arenas, mmap'd buffers, bss, thread stacks.
    Anon,
    /// Shared memory: `s` mappings, memfd, `/dev/shm`, SysV segments.
    Shared,
    /// Anonymous executable memory, typically JIT-compiled code.
    Jit,
    /// No access at all (`---p`): guard pages and address reservations.
    Guard,
    /// Kernel-provided pages: `[vdso]`, `[vvar]`, `[vsyscall]`, `[uprobes]`.
    Kernel,
    /// Memory the allocator mapped for itself: glibc's arenas of other
    /// threads, and blocks too large for an arena (known from tracing: the
    /// mapping was made while a thread was inside malloc). What is shown as
    /// an arena follows from its shape too (see
    /// [`crate::arena::Arenas::kind_of`]).
    Malloc,
}

impl VmaKind {
    pub const ALL: [VmaKind; 11] = [
        VmaKind::Code,
        VmaKind::ReadOnly,
        VmaKind::Data,
        VmaKind::Heap,
        VmaKind::Stack,
        VmaKind::Anon,
        VmaKind::Shared,
        VmaKind::Jit,
        VmaKind::Guard,
        VmaKind::Kernel,
        VmaKind::Malloc,
    ];

    pub fn label(self) -> &'static str {
        match self {
            VmaKind::Code => "code",
            VmaKind::ReadOnly => "read-only",
            VmaKind::Data => "data",
            VmaKind::Heap => "heap",
            VmaKind::Stack => "stack",
            VmaKind::Anon => "anonymous",
            VmaKind::Shared => "shared",
            VmaKind::Jit => "jit (anon x)",
            VmaKind::Guard => "guard/reserve",
            VmaKind::Kernel => "vdso/kernel",
            VmaKind::Malloc => "malloc arena",
        }
    }

    /// Kinds given by what made a mapping rather than by what /proc shows;
    /// a /proc snapshot reports them as plain anonymous memory, and the
    /// label must survive that.
    pub fn is_label(self) -> bool {
        matches!(self, VmaKind::Stack | VmaKind::Malloc)
    }
}

/// One mapping of the target's address space, `[start, end)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vma {
    pub start: u64,
    pub end: u64,
    pub perms: Perms,
    /// Offset into the backing file (0 for anonymous mappings).
    pub offset: u64,
    /// Device of the backing file as `major:minor`.
    pub dev: (u32, u32),
    /// Inode of the backing file (0 for anonymous mappings).
    pub inode: u64,
    /// Path or pseudo-name (`[heap]`, `[anon:name]`, `/usr/lib/libc.so.6`).
    pub name: Option<Arc<str>>,
    pub kind: VmaKind,
}

impl Vma {
    /// Its bytes; none where a damaged recording has the end before the start.
    pub fn len(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    pub fn is_empty(&self) -> bool {
        self.end <= self.start
    }

    pub fn contains(&self, addr: u64) -> bool {
        self.start <= addr && addr < self.end
    }

    pub fn is_file_backed(&self) -> bool {
        self.inode != 0
    }

    /// Whether this is memory without a file, whatever name the program gave it:
    /// `[anon:name]`, as glibc names its own if it is asked to. The memory that
    /// the kernel names, the brk heap and the main stack, is not counted.
    pub fn is_anonymous(&self) -> bool {
        self.inode == 0 && self.name.as_deref().is_none_or(|n| n.starts_with("[anon:"))
    }

    /// Whether memlive's agent mapped this for itself in the program: its
    /// rings and its table of unwind rules, memory files named after it. It
    /// is memlive's, not the program's.
    pub fn is_the_agents(&self) -> bool {
        self.name.as_deref().is_some_and(|n| n.starts_with("/memfd:memlive-agent"))
    }

    /// Where the System V shared memory segment this mapping is a piece of
    /// was attached, if it is one. The kernel names a segment's mappings
    /// `/SYSV` and the segment's key in eight hex digits, gives them the
    /// segment's id for inode, and maps a segment whole at offset 0. A later
    /// `mprotect` splits it and `munmap` takes pieces out, but each piece
    /// stays at its offset from where it was attached: `shmdt` finds the
    /// pieces it removes so.
    pub fn attached_at(&self) -> Option<u64> {
        self.name.as_deref().is_some_and(|n| n.starts_with("/SYSV")).then(|| self.start.checked_sub(self.offset))?
    }

    /// The name of the file, without its directories (see [`file_path`]). Of a
    /// mapping without a file, the bracketed name.
    pub fn file_name(&self) -> Option<&str> {
        file_path(self.name.as_deref()?).rsplit('/').next()
    }

    /// Display name: the path, the bracketed pseudo-name, or `[anon]`.
    pub fn display_name(&self) -> &str {
        self.name.as_deref().unwrap_or("[anon]")
    }

    /// The part of this VMA inside `[start, end)`, with the file offset
    /// adjusted so that it still points at the same file bytes.
    pub fn clipped(&self, start: u64, end: u64) -> Option<Vma> {
        let s = self.start.max(start);
        let e = self.end.min(end);
        if s >= e {
            return None;
        }
        let mut piece = self.clone();
        if self.is_file_backed() {
            // Any offset may come from a program that writes into the agent's
            // ring buffers.
            piece.offset = self.offset.wrapping_add(s - self.start);
        }
        piece.start = s;
        piece.end = e;
        Some(piece)
    }

    /// `Some(self)` unless the range is empty.
    pub fn into_nonempty(self) -> Option<Vma> {
        (!self.is_empty()).then_some(self)
    }

    /// Whether `later`, a newer description of addresses this mapping
    /// covers, can be the same memory, so that what is known about its
    /// pages still holds. Permissions, boundaries and names may differ:
    /// mprotect, merges and splits change them, and a mapping is sometimes
    /// named only later. Memory known to be private and anonymous is not a
    /// file, and a file is only the same memory as the same bytes of the
    /// same file. When the identity of either is unknown (a file mapped
    /// through a descriptor that was closed before tracing could look it
    /// up, or shared memory that tracing saw without its name), it is
    /// taken to be the same.
    pub fn may_be_same_memory(&self, later: &Vma) -> bool {
        // 0: private anonymous memory, 1: identity unknown, 2: a known file.
        let identity = |v: &Vma| {
            if v.inode != 0 {
                2
            } else if v.perms.shared || v.name.as_deref().is_some_and(|n| n.starts_with('/') || n.starts_with("[file"))
            {
                1
            } else {
                0
            }
        };
        match (identity(self), identity(later)) {
            (2, 2) => {
                (self.dev, self.inode) == (later.dev, later.inode)
                    && self.offset.wrapping_sub(self.start) == later.offset.wrapping_sub(later.start)
            }
            (0, 2) | (2, 0) => false,
            _ => true,
        }
    }

    /// Whether two snapshots describe the very same mapping. Used by the
    /// snapshot diff: anything that differs is reported as unmap + map.
    pub fn same_mapping(&self, other: &Vma) -> bool {
        self.start == other.start
            && self.end == other.end
            && self.perms == other.perms
            && self.offset == other.offset
            && self.dev == other.dev
            && self.inode == other.inode
            && self.named_as(other)
    }

    /// Whether the name of `other` makes it no other mapping than this one: it is
    /// the same, or both are paths of the same file. The path in /proc is where the
    /// file is now, with ` (deleted)` once it has no name any more. It changes
    /// when the file is moved, or when a build puts another file in its place. The
    /// program keeps the file it mapped.
    pub fn named_as(&self, other: &Vma) -> bool {
        let is_path = |v: &Vma| v.name.as_deref().is_some_and(|name| name.starts_with('/'));
        let same_file = self.inode != 0 && (self.dev, self.inode) == (other.dev, other.inode);
        self.name == other.name || same_file && is_path(self) && is_path(other)
    }
}

/// The path of the file that a mapping is named after. The kernel adds
/// ` (deleted)` to it once another file has its place, or none.
pub fn file_path(name: &str) -> &str {
    name.strip_suffix(" (deleted)").unwrap_or(name)
}

/// Classifies a mapping from its permissions and name.
pub fn classify(perms: Perms, inode: u64, name: Option<&str>) -> VmaKind {
    if let Some(n) = name {
        match n {
            "[heap]" => return VmaKind::Heap,
            "[stack]" => return VmaKind::Stack,
            "[vdso]" | "[vvar]" | "[vvar_vclock]" | "[vsyscall]" | "[uprobes]" => {
                return VmaKind::Kernel;
            }
            _ => {}
        }
        if n.starts_with("[anon_shmem:")
            || n.starts_with("/memfd:")
            || n.starts_with("/dev/shm/")
            || n.starts_with("/SYSV")
        {
            return VmaKind::Shared;
        }
    }
    if perms.is_none() {
        return VmaKind::Guard;
    }
    if perms.shared {
        return VmaKind::Shared;
    }
    let file_backed = inode != 0 || name.is_some_and(|n| n.starts_with('/'));
    if file_backed {
        if perms.exec {
            VmaKind::Code
        } else if perms.write {
            VmaKind::Data
        } else {
            VmaKind::ReadOnly
        }
    } else if perms.exec {
        VmaKind::Jit
    } else {
        VmaKind::Anon
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Perms {
        Perms::parse(s).unwrap()
    }

    #[test]
    fn perms_round_trip() {
        for s in ["r-xp", "rw-p", "---p", "rw-s", "r--p"] {
            assert_eq!(p(s).to_string(), s);
        }
        assert!(Perms::parse("rwx").is_none());
    }

    #[test]
    fn classifies_common_mappings() {
        assert_eq!(classify(p("r-xp"), 42, Some("/usr/lib/libc.so.6")), VmaKind::Code);
        assert_eq!(classify(p("r--p"), 42, Some("/usr/lib/libc.so.6")), VmaKind::ReadOnly);
        assert_eq!(classify(p("rw-p"), 42, Some("/usr/lib/libc.so.6")), VmaKind::Data);
        assert_eq!(classify(p("rw-p"), 0, Some("[heap]")), VmaKind::Heap);
        assert_eq!(classify(p("rw-p"), 0, Some("[stack]")), VmaKind::Stack);
        assert_eq!(classify(p("r-xp"), 0, Some("[vdso]")), VmaKind::Kernel);
        assert_eq!(classify(p("rw-p"), 0, None), VmaKind::Anon);
        assert_eq!(classify(p("rw-p"), 0, Some("[anon:arena]")), VmaKind::Anon);
        assert_eq!(classify(p("rwxp"), 0, None), VmaKind::Jit);
        assert_eq!(classify(p("---p"), 0, None), VmaKind::Guard);
        assert_eq!(classify(p("rw-s"), 7, Some("/memfd:ring (deleted)")), VmaKind::Shared);
        assert_eq!(classify(p("rw-s"), 7, Some("/home/u/data.bin")), VmaKind::Shared);
    }

    #[test]
    fn same_memory_ignores_permissions_names_and_boundaries_only() {
        let file = |start, offset, inode| Vma {
            start,
            end: start + 0x4000,
            perms: p("r--p"),
            offset,
            dev: (8, 1),
            inode,
            name: Some("/f".into()),
            kind: VmaKind::ReadOnly,
        };
        let anon = |start, perms: &str| Vma {
            start,
            end: start + 0x4000,
            perms: p(perms),
            offset: 0,
            dev: (0, 0),
            inode: 0,
            name: None,
            kind: classify(p(perms), 0, None),
        };
        assert!(anon(0x1000, "---p").may_be_same_memory(&anon(0x1000, "rw-p")), "mprotect");
        assert!(file(0x1000, 0, 9).may_be_same_memory(&file(0x3000, 0x2000, 9)), "a later part of the file");
        assert!(!file(0x1000, 0, 9).may_be_same_memory(&file(0x1000, 0x2000, 9)), "another part of it");
        assert!(!file(0x1000, 0, 9).may_be_same_memory(&file(0x1000, 0, 10)), "another file");
        assert!(!anon(0x1000, "rw-p").may_be_same_memory(&file(0x1000, 0, 9)));
        // Tracing saw a file mapped through a descriptor it could not look up.
        let unknown = Vma { inode: 0, name: Some("[file, fd 3]".into()), ..file(0x1000, 0, 0) };
        assert!(unknown.may_be_same_memory(&file(0x1000, 0, 9)));
    }

    #[test]
    fn clipping_adjusts_file_offset() {
        let v = Vma {
            start: 0x1000,
            end: 0x5000,
            perms: p("r--p"),
            offset: 0x10000,
            dev: (8, 1),
            inode: 9,
            name: Some("/f".into()),
            kind: VmaKind::ReadOnly,
        };
        let piece = v.clipped(0x3000, 0x9000).unwrap();
        assert_eq!((piece.start, piece.end, piece.offset), (0x3000, 0x5000, 0x12000));
        assert!(v.clipped(0x5000, 0x6000).is_none());
    }
}
