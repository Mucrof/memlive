//! Offsets of fields in the kernel's own structures, read from the
//! description of its types that the kernel publishes (BTF, the BPF Type
//! Format) in `/sys/kernel/btf/vmlinux`.
//!
//! A structure's layout changes with the kernel's version and its
//! configuration, so no offset into one can be compiled in. The eBPF
//! programs follow a few pointers from the current task, at offsets found
//! here once and passed to them in their configuration. A kernel built
//! without BTF publishes no such file: those offsets are then unknown, and
//! the programs leave out what they would have read.
//!
//! # The format
//!
//! A header, then a section of types and a section of strings, each placed
//! by the header. A type is a record of three 32-bit words (its name, its
//! kind with a count, and its size or the type it refers to), followed by
//! data whose size its kind gives:
//!
//! - a structure or a union has a member per count: the member's name, its
//!   type, and its offset in bits;
//! - a typedef, `const`, `volatile`, `restrict` or type tag only refers to
//!   another type;
//! - the other kinds are stepped over by their size.
//!
//! Types are numbered from 1 in the order they come; 0 is `void`. A name is
//! an offset into the string section, where 0 is the empty name of an
//! unnamed type or member.

use std::ops::Range;
use std::sync::OnceLock;

/// Where the running kernel publishes its types.
const VMLINUX: &str = "/sys/kernel/btf/vmlinux";

/// The first two bytes of a BTF file, in the byte order of its machine.
const MAGIC: u16 = 0xeb9f;

/// The kinds of types this module reads or steps over.
mod kind {
    pub const INT: u32 = 1;
    pub const PTR: u32 = 2;
    pub const ARRAY: u32 = 3;
    pub const STRUCT: u32 = 4;
    pub const UNION: u32 = 5;
    pub const ENUM: u32 = 6;
    pub const FWD: u32 = 7;
    pub const TYPEDEF: u32 = 8;
    pub const VOLATILE: u32 = 9;
    pub const CONST: u32 = 10;
    pub const RESTRICT: u32 = 11;
    pub const FUNC: u32 = 12;
    pub const FUNC_PROTO: u32 = 13;
    pub const VAR: u32 = 14;
    pub const DATASEC: u32 = 15;
    pub const FLOAT: u32 = 16;
    pub const DECL_TAG: u32 = 17;
    pub const TYPE_TAG: u32 = 18;
    pub const ENUM64: u32 = 19;
}

/// How deep unnamed structures and unions are looked into for a member.
/// The kernel nests two levels (`struct mm_struct`); the bound keeps a
/// malformed file from recursing without end.
const MAX_NESTING: u32 = 8;

/// How many typedefs and qualifiers are followed to reach a type.
const MAX_REFERENCES: u32 = 32;

/// A kernel's types, as its BTF describes them.
pub struct Btf {
    data: Vec<u8>,
    /// Where each type's record starts in `data`, by its number less one.
    types: Vec<usize>,
    /// The string section, in `data`.
    strings: Range<usize>,
}

/// A type's record.
#[derive(Clone, Copy)]
struct Type {
    name: u32,
    kind: u32,
    /// How many members, values or parameters follow the record.
    count: u32,
    /// Whether a member's offset holds the size of a bit field in its top
    /// eight bits.
    bit_fields: bool,
    /// The size of the type, or the type it refers to, by its kind.
    size_or_type: u32,
    /// Where its data starts in the file.
    data: usize,
}

impl Btf {
    /// The running kernel's types; None when the kernel publishes none, or
    /// when the file does not parse.
    pub fn kernel() -> Option<Btf> {
        Btf::parse(std::fs::read(VMLINUX).ok()?)
    }

    /// Reads a BTF file in this machine's byte order. None if it is not
    /// one, or if a section or a type does not fit in it, or if a type is
    /// of a kind this module does not know the size of.
    pub fn parse(data: Vec<u8>) -> Option<Btf> {
        let half = u16::from_ne_bytes(data.get(..2)?.try_into().ok()?);
        if half != MAGIC || *data.get(2)? != 1 {
            return None;
        }
        let at = |i: usize| word(&data, i);
        let header = at(4)? as usize;
        let section = |off: usize, len: usize| -> Option<Range<usize>> {
            let start = header.checked_add(at(off)? as usize)?;
            let end = start.checked_add(at(len)? as usize)?;
            (end <= data.len()).then_some(start..end)
        };
        let (section_types, strings) = (section(8, 12)?, section(16, 20)?);
        let mut types = Vec::new();
        let mut i = section_types.start;
        while i < section_types.end {
            let info = at(i + 4)?;
            let count = (info & 0xffff) as usize;
            let extra = match (info >> 24) & 0x1f {
                kind::INT | kind::VAR | kind::DECL_TAG => 4,
                kind::PTR
                | kind::FWD
                | kind::TYPEDEF
                | kind::VOLATILE
                | kind::CONST
                | kind::RESTRICT
                | kind::FUNC
                | kind::FLOAT
                | kind::TYPE_TAG => 0,
                kind::ARRAY => 12,
                kind::STRUCT | kind::UNION | kind::DATASEC | kind::ENUM64 => 12 * count,
                kind::ENUM | kind::FUNC_PROTO => 8 * count,
                _ => return None,
            };
            types.push(i);
            i += 12 + extra;
        }
        (i == section_types.end).then_some(Btf { data, types, strings })
    }

    /// The byte offset of the field that `path` names in the structure
    /// called `name`: each step names a member of the structure or union
    /// the step before leads to, found also inside unnamed structures and
    /// unions among its members. The field is a pointer or an integer of
    /// eight bytes, which the eBPF programs read as one; None for anything
    /// else, or if a step names no member.
    pub fn offset(&self, name: &str, path: &[&str]) -> Option<u32> {
        let [id] = self.named_structs([name]);
        self.field(id?, path)
    }

    /// The byte offset of the field `path` names in structure `id`, as
    /// [`Btf::offset`] finds it.
    fn field(&self, id: u32, path: &[&str]) -> Option<u32> {
        let mut ty = id;
        let mut bits = 0u64;
        for step in path {
            let (offset, member) = self.member(self.resolve(ty)?, step, 0)?;
            bits += u64::from(offset);
            ty = member;
        }
        let field = self.record(self.resolve(ty)?)?;
        let word = field.kind == kind::PTR || (field.kind == kind::INT && field.size_or_type == 8);
        (word && bits.is_multiple_of(8)).then(|| u32::try_from(bits / 8).ok()).flatten()
    }

    /// The record of type `id`.
    fn record(&self, id: u32) -> Option<Type> {
        let at = *self.types.get((id as usize).checked_sub(1)?)?;
        let info = word(&self.data, at + 4)?;
        Some(Type {
            name: word(&self.data, at)?,
            kind: (info >> 24) & 0x1f,
            count: info & 0xffff,
            bit_fields: info >> 31 != 0,
            size_or_type: word(&self.data, at + 8)?,
            data: at + 12,
        })
    }

    /// The name at `offset` in the string section.
    fn name(&self, offset: u32) -> Option<&str> {
        let start = self.strings.start.checked_add(offset as usize)?;
        let rest = self.data.get(start..self.strings.end)?;
        std::str::from_utf8(&rest[..rest.iter().position(|&b| b == 0)?]).ok()
    }

    /// The first structure called each of `names`, found in one pass over
    /// the types: the kernel's are about 150 000.
    fn named_structs<const N: usize>(&self, names: [&str; N]) -> [Option<u32>; N] {
        let mut found = [None; N];
        for id in 1..=self.types.len() as u32 {
            let Some(t) = self.record(id).filter(|t| t.kind == kind::STRUCT && t.name != 0) else { continue };
            let Some(i) = self.name(t.name).and_then(|name| names.iter().position(|n| *n == name)) else { continue };
            if found[i].is_none() {
                found[i] = Some(id);
                if found.iter().all(Option::is_some) {
                    break;
                }
            }
        }
        found
    }

    /// Type `id` once its typedefs and qualifiers are followed.
    fn resolve(&self, mut id: u32) -> Option<u32> {
        for _ in 0..MAX_REFERENCES {
            let t = self.record(id)?;
            match t.kind {
                kind::TYPEDEF | kind::VOLATILE | kind::CONST | kind::RESTRICT | kind::TYPE_TAG => id = t.size_or_type,
                _ => return Some(id),
            }
        }
        None
    }

    /// The member called `name` of structure or union `id`, or of an
    /// unnamed structure or union among its members (`depth` levels in so
    /// far): its offset in bits from the start of `id`, and its type.
    fn member(&self, id: u32, name: &str, depth: u32) -> Option<(u32, u32)> {
        let t = self.record(id)?;
        if t.kind != kind::STRUCT && t.kind != kind::UNION {
            return None;
        }
        (0..t.count as usize).find_map(|i| {
            let at = t.data + 12 * i;
            let (member_name, ty, offset) =
                (word(&self.data, at)?, word(&self.data, at + 4)?, word(&self.data, at + 8)?);
            let bits = if t.bit_fields { offset & 0x00ff_ffff } else { offset };
            if member_name != 0 {
                return (self.name(member_name) == Some(name)).then_some((bits, ty));
            }
            if depth >= MAX_NESTING {
                return None;
            }
            let (inner, ty) = self.member(self.resolve(ty)?, name, depth + 1)?;
            Some((bits.checked_add(inner)?, ty))
        })
    }
}

/// The 32-bit word at `at` in `data`, in this machine's byte order.
fn word(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(data.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

/// Where the eBPF programs find what they read in the kernel's structures
/// (see `mlv_ebpf_common::Config`): who the program a task runs is, by the
/// pointers they follow from the task, the bounds of a mapping, and the return
/// addresses that the kernel replaced for a task's probes. Each a byte offset,
/// `u32::MAX` where unknown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelOffsets {
    /// `mm` in `struct task_struct`: the task's address space.
    pub task_mm: u32,
    /// `exe_file` in `struct mm_struct`: the executable the address space
    /// was made for.
    pub mm_exe_file: u32,
    /// `context.vdso` in `struct mm_struct`: the address of its vDSO.
    pub mm_vdso: u32,
    /// `f_inode` in `struct file`: the file's inode.
    pub file_inode: u32,
    /// `i_ino` in `struct inode`: the inode's number.
    pub inode_ino: u32,
    /// `vm_start` and `vm_end` in `struct vm_area_struct`: where a mapping
    /// begins and ends.
    pub vma_start: u32,
    pub vma_end: u32,
    /// `utask` in `struct task_struct`: what the kernel knows of the task's
    /// probes, `struct uprobe_task`.
    pub task_utask: u32,
    /// `return_instances` in that: the calls in progress of functions with a probe
    /// on their return, the innermost first.
    pub utask_returns: u32,
    /// `stack`, `orig_ret_vaddr` and `next` in `struct return_instance`: the stack
    /// pointer as such a function was entered, its return address, and the call
    /// around it.
    pub return_stack: u32,
    pub return_address: u32,
    pub return_next: u32,
    /// `uprobes_state.xol_area` in `struct mm_struct` and `vaddr` in `struct
    /// xol_area`: the page that the kernel maps for its probes, and its address.
    pub mm_xol: u32,
    pub xol_address: u32,
    /// `kprobe_multi.missed` in `struct bpf_link_info`, which the eBPF programs do not
    /// read: it says what the kernel counts (see [`crate::skips::are_counted`]).
    pub link_missed: u32,
}

impl KernelOffsets {
    /// All unknown.
    pub const UNKNOWN: KernelOffsets = KernelOffsets {
        task_mm: u32::MAX,
        mm_exe_file: u32::MAX,
        mm_vdso: u32::MAX,
        file_inode: u32::MAX,
        inode_ino: u32::MAX,
        vma_start: u32::MAX,
        vma_end: u32::MAX,
        task_utask: u32::MAX,
        utask_returns: u32::MAX,
        return_stack: u32::MAX,
        return_address: u32::MAX,
        return_next: u32::MAX,
        mm_xol: u32::MAX,
        xol_address: u32::MAX,
        link_missed: u32::MAX,
    };

    /// Whether the eBPF programs can find the return addresses that the kernel
    /// replaced, and put them back.
    pub fn tell_return_addresses(&self) -> bool {
        let needed = [
            self.task_mm,
            self.mm_xol,
            self.xol_address,
            self.task_utask,
            self.utask_returns,
            self.return_stack,
            self.return_address,
            self.return_next,
        ];
        !needed.contains(&u32::MAX)
    }

    /// The offsets `btf` gives.
    pub fn of(btf: &Btf) -> KernelOffsets {
        let [task, mm, file, inode, vma, utask, ret, xol, link] = btf.named_structs([
            "task_struct",
            "mm_struct",
            "file",
            "inode",
            "vm_area_struct",
            "uprobe_task",
            "return_instance",
            "xol_area",
            "bpf_link_info",
        ]);
        let get = |id: Option<u32>, path: &[&str]| id.and_then(|id| btf.field(id, path)).unwrap_or(u32::MAX);
        KernelOffsets {
            task_mm: get(task, &["mm"]),
            mm_exe_file: get(mm, &["exe_file"]),
            mm_vdso: get(mm, &["context", "vdso"]),
            file_inode: get(file, &["f_inode"]),
            inode_ino: get(inode, &["i_ino"]),
            vma_start: get(vma, &["vm_start"]),
            vma_end: get(vma, &["vm_end"]),
            task_utask: get(task, &["utask"]),
            utask_returns: get(utask, &["return_instances"]),
            return_stack: get(ret, &["stack"]),
            return_address: get(ret, &["orig_ret_vaddr"]),
            return_next: get(ret, &["next"]),
            mm_xol: get(mm, &["uprobes_state", "xol_area"]),
            xol_address: get(xol, &["vaddr"]),
            link_missed: get(link, &["kprobe_multi", "missed"]),
        }
    }

    /// The running kernel's, read once: its file of types takes a few
    /// megabytes.
    pub fn kernel() -> KernelOffsets {
        static KERNEL: OnceLock<KernelOffsets> = OnceLock::new();
        *KERNEL.get_or_init(|| Btf::kernel().map_or(KernelOffsets::UNKNOWN, |btf| KernelOffsets::of(&btf)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mlv_testkit::{Need, skip};

    /// A BTF file of `types`, each a record's three words and its data, and
    /// of `strings`.
    fn file(types: &[&[u32]], strings: &[u8]) -> Vec<u8> {
        let words: Vec<u32> = types.iter().flat_map(|t| t.iter().copied()).collect();
        let type_len = 4 * words.len() as u32;
        let mut out = Vec::new();
        out.extend_from_slice(&MAGIC.to_ne_bytes());
        out.extend_from_slice(&[1, 0]);
        for w in [24, 0, type_len, type_len, strings.len() as u32] {
            out.extend_from_slice(&w.to_ne_bytes());
        }
        for w in words {
            out.extend_from_slice(&w.to_ne_bytes());
        }
        out.extend_from_slice(strings);
        out
    }

    /// A record's second word: its kind, its count, and whether its members'
    /// offsets hold bit fields.
    fn info(kind: u32, count: u32, bit_fields: bool) -> u32 {
        (u32::from(bit_fields) << 31) | (kind << 24) | count
    }

    /// The layout of `struct mm_struct`, in small: a member reached through
    /// an unnamed structure and a typedef, after members of other kinds.
    #[test]
    fn a_member_is_found_through_unnamed_structures_and_typedefs() {
        // Names: 1 "long", 6 "inner", 12 "inner_t", 20 "outer", 26 "first",
        // 32 "x", 34 "context", 42 "vdso", 47 "a", 49 "flags", 55 "small".
        let strings = b"\0long\0inner\0inner_t\0outer\0first\0x\0context\0vdso\0a\0flags\0small\0";
        let types: [&[u32]; 9] = [
            // 1: long, 8 bytes; 2: a pointer to it.
            &[1, info(kind::INT, 0, false), 8, 64],
            &[0, info(kind::PTR, 0, false), 1],
            // 3: struct inner { long a; long *vdso; }, then 4: its typedef.
            &[6, info(kind::STRUCT, 2, false), 16, 47, 1, 0, 42, 2, 64],
            &[12, info(kind::TYPEDEF, 0, false), 3],
            // 5: an unnamed struct { long x; inner_t context; }.
            &[0, info(kind::STRUCT, 2, false), 24, 32, 1, 0, 34, 4, 64],
            // 6: an enum of one value, stepped over.
            &[0, info(kind::ENUM, 1, false), 4, 49, 7],
            // 7: a 4-byte int, unnamed here, and 8: a struct with bit
            // fields, struct flags { int flags:3; int small; }.
            &[0, info(kind::INT, 0, false), 4, 32],
            &[49, info(kind::STRUCT, 2, true), 8, 49, 7, 3 << 24, 55, 7, 32],
            // 9: struct outer { long first; struct { ... }; } at byte 16.
            &[20, info(kind::STRUCT, 2, false), 40, 26, 1, 0, 0, 5, 128],
        ];
        let btf = Btf::parse(file(&types, strings)).expect("the file parses");
        assert_eq!(btf.offset("outer", &["first"]), Some(0));
        assert_eq!(btf.offset("outer", &["x"]), Some(16), "a member of the unnamed structure");
        assert_eq!(btf.offset("outer", &["context", "vdso"]), Some(32), "through the typedef");
        assert_eq!(btf.offset("outer", &["context", "a"]), Some(24));
        assert_eq!(btf.offset("outer", &["context"]), None, "a structure is not a word");
        assert_eq!(btf.offset("outer", &["missing"]), None);
        assert_eq!(btf.offset("inner", &["vdso"]), Some(8));
        assert_eq!(btf.offset("nothing", &["vdso"]), None);
        // Not a word: a 4-byte int.
        assert_eq!(btf.offset("flags", &["small"]), None);
        assert_eq!(btf.member(8, "flags", 0), Some((0, 7)), "a bit field's size is not part of its offset");
        assert_eq!(btf.member(8, "small", 0), Some((32, 7)));
    }

    /// A file that is not BTF, or that is cut short, gives no types.
    #[test]
    fn a_damaged_file_parses_to_nothing() {
        let strings = b"\0long\0";
        let good = file(&[&[1, info(kind::INT, 0, false), 8, 64]], strings);
        assert!(Btf::parse(good.clone()).is_some());
        assert!(Btf::parse(good[..good.len() - 1].to_vec()).is_none(), "cut short");
        let mut wrong = good.clone();
        wrong[0] ^= 0xff;
        assert!(Btf::parse(wrong).is_none(), "another magic number");
        let unknown = file(&[&[1, info(31, 0, false), 8]], strings);
        assert!(Btf::parse(unknown).is_none(), "a kind of unknown size");
    }

    /// The running kernel's types give every offset the eBPF programs
    /// follow, each inside its structure.
    #[test]
    fn the_running_kernel_gives_every_offset() {
        if !std::path::Path::new(VMLINUX).exists() {
            return skip(Need::Kernel, "the kernel publishes no BTF (CONFIG_DEBUG_INFO_BTF)");
        }
        let start = std::time::Instant::now();
        let btf = Btf::kernel().expect("the kernel's BTF parses");
        let offsets = KernelOffsets::of(&btf);
        eprintln!("{offsets:?}, read in {:?}", start.elapsed());
        let size = |name: &str| btf.record(btf.named_structs([name])[0].unwrap()).unwrap().size_or_type;
        for (offset, of) in [
            (offsets.task_mm, "task_struct"),
            (offsets.mm_exe_file, "mm_struct"),
            (offsets.mm_vdso, "mm_struct"),
            (offsets.file_inode, "file"),
            (offsets.inode_ino, "inode"),
            (offsets.vma_start, "vm_area_struct"),
            (offsets.vma_end, "vm_area_struct"),
            (offsets.task_utask, "task_struct"),
            (offsets.utask_returns, "uprobe_task"),
            (offsets.return_stack, "return_instance"),
            (offsets.return_address, "return_instance"),
            (offsets.return_next, "return_instance"),
            (offsets.mm_xol, "mm_struct"),
            (offsets.xol_address, "xol_area"),
        ] {
            assert!(offset != u32::MAX && offset + 8 <= size(of), "{offsets:?}: not in struct {of}");
        }
        assert_eq!(offsets.vma_end, offsets.vma_start + 8, "the end follows the start");
        assert_eq!(KernelOffsets::kernel(), offsets);
    }
}
