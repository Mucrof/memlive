//! How much stack each program of the eBPF object uses, read from its
//! instructions, and whether the kernel would give it a private stack.
//!
//! Since Linux 6.13 the verifier runs a program of the kprobe, tracepoint,
//! perf-event or raw-tracepoint type whose stack, rounded up to 16 bytes, is
//! 64 bytes or more (`BPF_PRIV_STACK_MIN_SIZE`) on a private stack: one
//! area per CPU instead of the kernel stack of the task. That is safe where
//! the kernel never runs the same program twice at once on a CPU, which is
//! the case at tracepoints (preemption is disabled and `bpf_prog_active`
//! skips nested runs). Uprobe programs, which have the kprobe type, run
//! with preemption enabled and no such guard (`bpf_prog_run_array_uprobe`
//! only disables migration), still on Linux 7.4: when a thread is preempted
//! inside one and another thread runs the same program on the same CPU, the
//! second overwrites the first one's stack. That crashed the kernel with
//! mviewer's `free` probe. The uprobe programs therefore keep their stack under
//! that size, and [`private_stack_risk`] checks it.

/// One program of the object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgramStack {
    pub name: String,
    /// The ELF section, which says the program type (`uprobe`,
    /// `uretprobe`, `tracepoint`, ...).
    pub section: String,
    /// Bytes of stack below the frame pointer that the program touches.
    pub depth: u32,
    /// Whether it calls BPF subprograms. The compiler puts those (copies
    /// and fills of memory, `memcpy` and `memset`) in `.text`, and the
    /// kernel decides for each of them on its own whether it gets a private
    /// stack.
    pub calls_subprograms: bool,
}

/// Stack size at which the kernel switches a program to a private stack,
/// after rounding the depth up to 16 bytes (`BPF_PRIV_STACK_MIN_SIZE` and
/// `round_up_stack_depth` in kernel/bpf/verifier.c).
pub const PRIVATE_STACK_FROM: u32 = 64;

impl ProgramStack {
    /// Whether the kernel runs the program with preemption enabled and
    /// without guarding against a second run on the same CPU.
    pub fn preemptible(&self) -> bool {
        self.section.starts_with("uprobe") || self.section.starts_with("uretprobe")
    }

    /// Whether this is a subprogram that programs call rather than a
    /// program of its own.
    pub fn subprogram(&self) -> bool {
        self.section == ".text"
    }

    /// Whether kernels since 6.13 run the program on a per-CPU private
    /// stack.
    pub fn private_stack(&self) -> bool {
        self.depth.next_multiple_of(16) >= PRIVATE_STACK_FROM
    }
}

/// Why a preemptible program of the object must not be attached: it, or a
/// subprogram it may call, would run on a private stack. `None` when all
/// are safe.
pub fn private_stack_risk(object: &[u8]) -> Option<String> {
    let programs = match program_stacks(object) {
        Ok(p) => p,
        Err(e) => return Some(format!("reading the eBPF object: {e}")),
    };
    let why = |p: &ProgramStack| {
        format!(
            "{} uses {} bytes of stack; from {PRIVATE_STACK_FROM} the kernel gives it a per-CPU stack that preempted \
             uprobe runs overwrite, which can crash the kernel",
            p.name, p.depth
        )
    };
    // Which subprogram a call goes to is not resolved: all must be safe.
    let large_subprogram = programs.iter().find(|p| p.subprogram() && p.private_stack());
    programs.iter().filter(|p| p.preemptible()).find_map(|p| {
        if p.private_stack() {
            Some(why(p))
        } else if p.calls_subprograms
            && let Some(sub) = large_subprogram
        {
            Some(format!("{} calls subprograms, and {}", p.name, why(sub)))
        } else {
            None
        }
    })
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

fn c_str(b: &[u8], at: usize) -> Option<&str> {
    let rest = b.get(at..)?;
    std::str::from_utf8(&rest[..rest.iter().position(|&c| c == 0)?]).ok()
}

/// A section header of a 64-bit ELF file: name offset, type, file offset,
/// size, link.
struct Section {
    name: u32,
    kind: u32,
    offset: usize,
    size: usize,
    link: u32,
}

/// The stack use of every function in the object's program sections, from
/// its symbol table.
pub fn program_stacks(object: &[u8]) -> Result<Vec<ProgramStack>, String> {
    if object.get(..6) != Some(b"\x7fELF\x02\x01".as_slice()) {
        return Err("not a 64-bit little-endian ELF file".into());
    }
    let bad = || "truncated ELF file".to_string();
    let shoff = u64_at(object, 0x28).ok_or_else(bad)? as usize;
    let shentsize = u16_at(object, 0x3a).ok_or_else(bad)? as usize;
    let shnum = u16_at(object, 0x3c).ok_or_else(bad)? as usize;
    let shstrndx = u16_at(object, 0x3e).ok_or_else(bad)? as usize;
    let sections: Vec<Section> = (0..shnum)
        .map(|i| {
            let h = shoff + i * shentsize;
            Some(Section {
                name: u32_at(object, h)?,
                kind: u32_at(object, h + 4)?,
                offset: u64_at(object, h + 24)? as usize,
                size: u64_at(object, h + 32)? as usize,
                link: u32_at(object, h + 40)?,
            })
        })
        .collect::<Option<_>>()
        .ok_or_else(bad)?;
    let names = sections.get(shstrndx).ok_or_else(bad)?;
    let section_name = |s: &Section| c_str(object, names.offset + s.name as usize).unwrap_or("");
    const SYMTAB: u32 = 2;
    let symtab = sections.iter().find(|s| s.kind == SYMTAB).ok_or("no symbol table")?;
    let strtab = sections.get(symtab.link as usize).ok_or_else(bad)?;
    let mut out = Vec::new();
    for at in (symtab.offset..symtab.offset + symtab.size).step_by(24) {
        const FUNC: u8 = 2;
        let info = *object.get(at + 4).ok_or_else(bad)?;
        let index = u16_at(object, at + 6).ok_or_else(bad)? as usize;
        let Some(section) = sections.get(index) else { continue };
        let section = section_name(section);
        if info & 0xf != FUNC {
            continue;
        }
        let name = c_str(object, strtab.offset + u32_at(object, at).ok_or_else(bad)? as usize).unwrap_or("");
        let start = sections[index].offset + u64_at(object, at + 8).ok_or_else(bad)? as usize;
        let size = u64_at(object, at + 16).ok_or_else(bad)? as usize;
        let code = object.get(start..start + size).ok_or_else(bad)?;
        let (depth, calls_subprograms) = stack_depth(code);
        out.push(ProgramStack { name: name.into(), section: section.into(), depth, calls_subprograms });
    }
    Ok(out)
}

/// The deepest byte below the frame pointer (r10) that the instructions
/// touch, as the verifier counts it: loads and stores through r10 or
/// through a register holding r10 plus a constant, and memory handed to a
/// helper through such a register. Also whether they call subprograms.
fn stack_depth(code: &[u8]) -> (u32, bool) {
    // For each register, its value as an offset from r10, when known.
    let mut from_fp: [Option<i64>; 11] = [None; 11];
    from_fp[10] = Some(0);
    let mut depth: i64 = 0;
    let mut calls = false;
    let mut i = 0;
    while i + 8 <= code.len() {
        let ins = &code[i..i + 8];
        let op = ins[0];
        let dst = (ins[1] & 0xf) as usize % 11;
        let src = (ins[1] >> 4) as usize % 11;
        let off = i16::from_le_bytes([ins[2], ins[3]]) as i64;
        let imm = i32::from_le_bytes([ins[4], ins[5], ins[6], ins[7]]) as i64;
        let mut touch = |base: Option<i64>, off: i64| {
            if let Some(b) = base {
                depth = depth.max(-(b + off));
            }
        };
        i += 8;
        match op & 0x07 {
            // LD: only the 16-byte load of a 64-bit constant is still used.
            0x00 => {
                if op == 0x18 {
                    i += 8;
                }
                from_fp[dst] = None;
            }
            // LDX: dst = *(src + off).
            0x01 => {
                touch(from_fp[src], off);
                from_fp[dst] = None;
            }
            // ST and STX: *(dst + off) = imm or src, and atomic operations,
            // which may also write a register.
            0x02 | 0x03 => {
                touch(from_fp[dst], off);
                if op & 0xe0 == 0xc0 {
                    from_fp[src] = None;
                    from_fp[0] = None;
                }
            }
            // ALU64 and ALU.
            class @ (0x04 | 0x07) => {
                let alu = op & 0xf0;
                let by_register = op & 0x08 != 0;
                from_fp[dst] = match (class, alu, by_register) {
                    (0x07, 0xb0, true) if off == 0 => from_fp[src],
                    (0x07, 0x00, false) => from_fp[dst].map(|v| v + imm),
                    (0x07, 0x10, false) => from_fp[dst].map(|v| v - imm),
                    _ => None,
                };
            }
            // JMP: helper calls get their arguments in r1 to r5 and
            // overwrite r0 to r5; a call with source 1 is a subprogram.
            0x05 if op == 0x85 => {
                if src == 1 {
                    calls = true;
                }
                for &arg in &from_fp[1..=5] {
                    touch(arg, 0);
                }
                for r in from_fp.iter_mut().take(6) {
                    *r = None;
                }
            }
            _ => {}
        }
    }
    (depth.max(0) as u32, calls)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Assembles BPF instructions: (opcode, dst, src, off, imm).
    fn asm(ins: &[(u8, u8, u8, i16, i32)]) -> Vec<u8> {
        ins.iter()
            .flat_map(|&(op, dst, src, off, imm)| {
                let mut b = vec![op, dst | src << 4];
                b.extend(off.to_le_bytes());
                b.extend(imm.to_le_bytes());
                b
            })
            .collect()
    }

    #[test]
    fn depth_counts_direct_and_derived_stack_accesses() {
        // *(u64 *)(r10 - 8) = r1; r2 = r10; r2 += -40; call helper; exit.
        let code = asm(&[
            (0x7b, 10, 1, -8, 0),
            (0xbf, 2, 10, 0, 0),
            (0x07, 2, 0, 0, -40),
            (0x85, 0, 0, 0, 1),
            (0x95, 0, 0, 0, 0),
        ]);
        assert_eq!(stack_depth(&code), (40, false));
        // A pointer moved on from r10 and then used with an offset.
        let code = asm(&[(0xbf, 3, 10, 0, 0), (0x07, 3, 0, 0, -16), (0x79, 0, 3, -8, 0)]);
        assert_eq!(stack_depth(&code), (24, false));
        // After a helper call r1-r5 no longer point into the stack.
        let code = asm(&[(0xbf, 1, 10, 0, 0), (0x07, 1, 0, 0, -8), (0x85, 0, 0, 0, 1), (0x79, 0, 1, -100, 0)]);
        assert_eq!(stack_depth(&code), (8, false));
        // A call to a subprogram is reported.
        assert!(stack_depth(&asm(&[(0x85, 0, 1, 0, 3)])).1);
    }

    #[test]
    fn the_private_stack_starts_at_64_bytes_rounded_to_16() {
        let p = |depth| ProgramStack { name: "p".into(), section: "uprobe".into(), depth, calls_subprograms: false };
        assert!(!p(48).private_stack());
        assert!(p(49).private_stack(), "rounds up to 64");
        assert!(p(64).private_stack());
        assert!(p(0).preemptible());
        assert!(!p(0).subprogram());
    }
}
