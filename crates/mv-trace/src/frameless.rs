//! Allocator functions that keep no frame pointer.
//!
//! Stacks are walked through frame pointers: each function's frame holds
//! its caller's frame pointer and its own return address. A function built
//! without a frame pointer leaves the register as its caller set it, so the
//! walk goes from that function straight to its caller's caller. For most
//! frames this loses one name, but when the function is an allocator's,
//! such as C++'s `operator new` in a C++ library built without frame
//! pointers (Fedora's libstdc++ is), the frame lost is the one that matters
//! most: the code that allocated, the allocation's site. Every C++ `new`
//! would then be put on the site of its caller's caller.
//!
//! The probe on malloc's return sees the return address into `operator new`
//! as the first frame. This module finds, from the library's call frame
//! information (`.eh_frame`, which a C++ library always has, as exceptions
//! need it), how far above the stack pointer `operator new` keeps its own
//! return address at each of its instructions; the kernel side gets the
//! table (`FRAMELESS`) and reads that one word at the return, and the
//! translator puts it after the first frame.

use anyhow::{Context, Result};
use gimli::{BaseAddresses, CfaRule, EhFrame, LittleEndian, UnwindContext, UnwindSection};
use object::{Object, ObjectSection, ObjectSegment, ObjectSymbol};

/// C++'s operators new, which call malloc for the code that allocates.
pub const OPERATORS_NEW: [&str; 8] = [
    "_Znwm",
    "_Znam",
    "_ZnwmRKSt9nothrow_t",
    "_ZnamRKSt9nothrow_t",
    "_ZnwmSt11align_val_t",
    "_ZnamSt11align_val_t",
    "_ZnwmSt11align_val_tRKSt9nothrow_t",
    "_ZnamSt11align_val_tRKSt9nothrow_t",
];

/// Whether `path` is a C++ library whose operators new call malloc: GNU's
/// libstdc++ or LLVM's libc++, by name.
pub fn is_cxx_library(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.starts_with("libstdc++.so") || name.starts_with("libc++.so")
}

/// The operators new of the ELF file `data` that keep no frame pointer, as
/// (file offset, distance) for each of their bytes: at an instruction there
/// the function's own return address is `distance` bytes above the stack
/// pointer. A function is left out if its call frame information uses the
/// frame pointer anywhere: it keeps one, and the walk finds its caller. So
/// is one that never moves the stack pointer: a function must move it
/// before it calls anything (the stack is aligned to 16 bytes at every
/// call), so it only jumps on, as Ubuntu's `operator new[]` does to
/// `operator new`, or calls nothing, and hides no frame from the walk. Only
/// x86-64 is known; elsewhere the table is empty.
pub fn table(data: &[u8]) -> Result<Vec<(u64, u32)>> {
    if !cfg!(target_arch = "x86_64") {
        return Ok(Vec::new());
    }
    let file = object::File::parse(data).context("not an ELF file")?;
    let section = file.section_by_name(".eh_frame").context("no .eh_frame")?;
    let eh_frame = EhFrame::new(section.data()?, LittleEndian);
    let text = file.section_by_name(".text").map_or(0, |s| s.address());
    let bases = BaseAddresses::default().set_eh_frame(section.address()).set_text(text);
    let mut ctx = Box::new(UnwindContext::new());
    let mut out = Vec::new();
    for sym in file.dynamic_symbols() {
        let Ok(name) = sym.name() else { continue };
        if !OPERATORS_NEW.contains(&name) || sym.size() == 0 {
            continue;
        }
        let (start, end) = (sym.address(), sym.address() + sym.size());
        let Ok(fde) = eh_frame.fde_for_address(&bases, start, EhFrame::cie_from_offset) else { continue };
        let mut rows = fde.rows(&eh_frame, &bases, &mut ctx)?;
        let mut bytes = Vec::new();
        let (mut framed, mut moves) = (false, false);
        let ra_register = fde.cie().return_address_register();
        while let Some(row) = rows.next_row()? {
            // The canonical frame address is the stack pointer before the
            // call into the function: the return address is saved relative
            // to it (just below it on x86-64, where the call put it; on
            // aarch64 where the function saved its link register).
            let ra = match row.register(ra_register) {
                Some(gimli::RegisterRule::Offset(o)) => Some(o),
                _ => None,
            };
            match (row.cfa(), ra) {
                (&CfaRule::RegisterAndOffset { register, offset }, Some(ra))
                    if register == crate::cfi::STACK_POINTER && offset + ra >= 0 =>
                {
                    // At a function's first instruction the canonical frame
                    // address is the stack pointer plus 8: the call pushed
                    // the return address.
                    moves |= offset > 8;
                    for a in row.start_address().max(start)..row.end_address().min(end) {
                        bytes.push((a, (offset + ra) as u32));
                    }
                }
                // Before the function saved its return address it is still
                // in the link register: no stack slot holds it there.
                (&CfaRule::RegisterAndOffset { register, .. }, None) if register == crate::cfi::STACK_POINTER => {}
                _ => framed = true,
            }
        }
        if !framed && moves {
            out.extend(bytes.into_iter().filter_map(|(a, d)| Some((file_offset(&file, a)?, d))));
        }
    }
    Ok(out)
}

/// Whether the code of the ELF file `data` keeps no frame pointers: fewer
/// than half of its functions with call frame information set one up (the
/// canonical frame address is the frame pointer plus a constant somewhere
/// in them). Then stacks walked by frame pointers lose every frame above
/// the one that called malloc, and follow whatever the program keeps in
/// the register.
pub fn keeps_no_frame_pointers(data: &[u8]) -> bool {
    if !cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
        return false;
    }
    let Ok(file) = object::File::parse(data) else { return false };
    let Some(section) = file.section_by_name(".eh_frame") else { return false };
    let Ok(bytes) = section.data() else { return false };
    #[allow(unused_mut)]
    let mut eh_frame = EhFrame::new(bytes, LittleEndian);
    // As in `cfi`: aarch64's own instruction for signed return addresses.
    #[cfg(target_arch = "aarch64")]
    eh_frame.set_vendor(gimli::Vendor::AArch64);
    let text = file.section_by_name(".text").map_or(0, |s| s.address());
    let bases = BaseAddresses::default().set_eh_frame(section.address()).set_text(text);
    let mut ctx = Box::new(UnwindContext::new());
    let (mut functions, mut framed) = (0u32, 0u32);
    let mut entries = eh_frame.entries(&bases);
    while let Ok(Some(entry)) = entries.next() {
        let gimli::CieOrFde::Fde(partial) = entry else { continue };
        let Ok(fde) = partial.parse(EhFrame::cie_from_offset) else { continue };
        let Ok(mut rows) = fde.rows(&eh_frame, &bases, &mut ctx) else { continue };
        let mut uses_fp = false;
        while let Ok(Some(row)) = rows.next_row() {
            if let CfaRule::RegisterAndOffset { register, .. } = *row.cfa()
                && register == crate::cfi::FRAME_POINTER
            {
                uses_fp = true;
            }
        }
        functions += 1;
        framed += uses_fp as u32;
    }
    functions > 0 && framed * 2 < functions
}

/// The file offset of the virtual address `vaddr`, through the segment
/// that loads it.
fn file_offset(file: &object::File, vaddr: u64) -> Option<u64> {
    file.segments().find_map(|s| {
        let (offset, size) = s.file_range();
        (s.address()..s.address() + size).contains(&vaddr).then(|| vaddr - s.address() + offset)
    })
}

/// A file mapping of a process: `[start, end)` maps `path` from `offset`.
struct Mapping {
    start: u64,
    end: u64,
    offset: u64,
    path: String,
}

fn mappings(maps: &str) -> Vec<Mapping> {
    maps.lines()
        .filter_map(|line| {
            let mut f = line.split_whitespace();
            let (range, _perms, offset, _dev, _inode) = (f.next()?, f.next()?, f.next()?, f.next()?, f.next()?);
            let (s, e) = range.split_once('-')?;
            Some(Mapping {
                start: u64::from_str_radix(s, 16).ok()?,
                end: u64::from_str_radix(e, 16).ok()?,
                offset: u64::from_str_radix(offset, 16).ok()?,
                path: f.collect::<Vec<_>>().join(" "),
            })
        })
        .collect()
}

/// The entries for the C++ libraries `pid` maps, as addresses in it, for
/// the files not in `done` (identified by `id`), which are added to it.
pub fn entries<F: Eq>(pid: u32, done: &mut Vec<F>, id: impl Fn(&str) -> Option<F>) -> Vec<(u64, u32)> {
    let Ok(maps) = std::fs::read_to_string(format!("/proc/{pid}/maps")) else { return Vec::new() };
    let maps = mappings(&maps);
    let mut out = Vec::new();
    for m in &maps {
        if !is_cxx_library(&m.path) {
            continue;
        }
        // Through the process's root: in a container, its paths name other
        // files here, or none.
        let file = format!("/proc/{pid}/root{}", m.path);
        let Some(fid) = id(&file) else { continue };
        if done.contains(&fid) {
            continue;
        }
        done.push(fid);
        let Ok(table) = std::fs::read(&file).map_err(anyhow::Error::from).and_then(|data| table(&data)) else {
            continue;
        };
        for (offset, distance) in table {
            let at =
                maps.iter().find(|n| n.path == m.path && (n.offset..n.offset + (n.end - n.start)).contains(&offset));
            if let Some(n) = at {
                out.push((n.start + offset - n.offset, distance));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cxx_libraries_are_known_by_name() {
        assert!(is_cxx_library("/usr/lib64/libstdc++.so.6"));
        assert!(is_cxx_library("/usr/lib/x86_64-linux-gnu/libstdc++.so.6.0.34"));
        assert!(is_cxx_library("/usr/lib/libc++.so.1"));
        assert!(!is_cxx_library("/usr/lib/x86_64-linux-gnu/libc.so.6"));
        assert!(!is_cxx_library("/usr/lib/libstdc++fs.a"));
    }

    /// `operator new(size_t)` made with malloc.
    const OPERATOR_NEW: &str =
        "#include <stdlib.h>\nvoid *_Znwm(unsigned long n) { void *p = malloc(n); if (!p) abort(); return p; }\n";

    /// `operator new[](size_t)` as Ubuntu 26.04's libstdc++ has it: a jump
    /// to `operator new`.
    const ARRAY_NEW_STUB: &str = "void *_Znwm(unsigned long n);\nvoid *_Znam(unsigned long n) { return _Znwm(n); }\n";

    /// A shared library defining `operator new(size_t)` with malloc, built
    /// with `flags`; None without gcc.
    fn library(flags: &str) -> Option<Vec<u8>> {
        build(OPERATOR_NEW, flags)
    }

    /// A shared library built from the C source `code` with `flags`; None
    /// without gcc.
    fn build(code: &str, flags: &str) -> Option<Vec<u8>> {
        let tag = format!("{}-{}-{}", std::process::id(), flags.len(), code.len());
        let dir = std::env::temp_dir().join(format!("mv-frameless-{tag}"));
        std::fs::create_dir_all(&dir).ok()?;
        let src = dir.join("new.c");
        std::fs::write(&src, code).ok()?;
        let out = dir.join("libnew.so");
        let ok = std::process::Command::new("gcc")
            .args(["-O2", "-shared", "-fPIC", "-fasynchronous-unwind-tables", flags])
            .arg(&src)
            .arg("-o")
            .arg(&out)
            .status()
            .is_ok_and(|s| s.success());
        let data = ok.then(|| std::fs::read(&out).ok()).flatten();
        let _ = std::fs::remove_dir_all(&dir);
        data
    }

    #[test]
    fn only_operators_new_without_a_frame_pointer_have_entries() {
        let (Some(without), Some(with)) = (library("-fomit-frame-pointer"), library("-fno-omit-frame-pointer")) else {
            eprintln!("skipped: needs gcc");
            return;
        };
        let t = table(&without).unwrap();
        assert!(!t.is_empty(), "operator new without a frame pointer has no entries");
        // The return address is a whole number of words above the stack
        // pointer, within the small frame of this function.
        assert!(t.iter().all(|&(_, d)| d % 8 == 0 && d < 64), "{t:?}");
        assert!(table(&with).unwrap().is_empty(), "operator new keeps a frame pointer, yet has entries");
    }

    /// A stub that only jumps on to `operator new` keeps no frame pointer,
    /// but hides no frame from a walk by frame pointers: it has no entries,
    /// and does not make the agent walk C++ programs with the unwind tables.
    #[test]
    fn operators_new_that_only_jump_on_have_no_entries() {
        let Some(stub) = build(ARRAY_NEW_STUB, "-fomit-frame-pointer") else {
            eprintln!("skipped: needs gcc");
            return;
        };
        let elf = object::File::parse(&*stub).unwrap();
        let size = elf.dynamic_symbols().find(|s| s.name().ok() == Some("_Znam")).map(|s| s.size()).unwrap();
        assert!(size <= 16, "_Znam is {size} bytes: gcc did not make it a jump");
        assert!(table(&stub).unwrap().is_empty(), "a stub that jumps on has entries");
    }
}
