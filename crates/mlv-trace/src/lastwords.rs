//! What glibc said before it ended a program: "free(): double free detected in
//! tcache 2", "Assertion \`n > 0' failed.".
//!
//! glibc writes such a message to the program's standard error, which no core
//! file holds, and keeps a copy for whoever looks at one: its variable
//! `__abort_msg` points to it. The checks of malloc, of `assert`, of functions
//! that know the size of what they write to (`_FORTIFY_SOURCE`) and of smashed
//! stacks leave theirs there. An exception of C++ that nothing caught does not.
//!
//! The variable is found by its name in the symbol table of the C library, or of
//! the program that has glibc linked into it, where that file is the very one
//! the program had. What it points to is the program's memory, which a damaged
//! heap can have overwritten: the size it names is checked, and the text is
//! whatever bytes are there, cut where they get long.

use blazesym::inspect::Inspector;
use blazesym::inspect::source::{Elf, Source};
use mlv_core::memory::MemoryReader;
use mlv_core::text::printable;
use mlv_proc::corefile::{CoreFile, CoreMapping};
use mlv_proc::mapped;

use crate::cut_short::reading;

const VARIABLE: &str = "__abort_msg";

/// Bytes of a message read at most. Most are a line; one of `assert` has an
/// expression of the program's in it, as long as that is.
const MAX_MESSAGE: usize = 1024;

/// glibc's message in the program of `core`, on one line and safe to show;
/// `None` if it left none, or that cannot be told.
pub fn last_words(core: &CoreFile) -> Option<String> {
    let first = |wanted: &dyn Fn(&CoreMapping) -> bool| core.mappings.iter().find(|m| wanted(m));
    let libc = first(&|m| m.vma.inode != 0 && mapped::is_libc(m.file_name().as_bytes()));
    let mapping = libc.or_else(|| first(&|m| m.vma.inode != 0 && m.vma.name == core.program))?;
    let file = core.file(mapping.vma.inode).ok()?;
    let mut elf = Elf::new(file.path());
    elf.debug_syms = false;
    let found = reading(|| {
        let inspector = Inspector::new();
        let found = inspector.lookup(&Source::Elf(elf), &[VARIABLE]).ok()?;
        Some(found.first()?.first()?.addr)
    });
    message_at(&core.memory(), mapping.bias.wrapping_add(found.ok()??))
}

/// The message that the variable at `variable` points to: glibc's `struct
/// abort_msg_s`, the size of the whole in four bytes, then the text with a zero
/// at its end.
fn message_at(memory: &dyn MemoryReader, variable: u64) -> Option<String> {
    let mut pointer = [0; 8];
    memory.read(variable, &mut pointer).ok().filter(|&n| n == pointer.len())?;
    let at = Some(u64::from_le_bytes(pointer)).filter(|&at| at != 0)?;
    let mut buf = [0; 4 + MAX_MESSAGE];
    let n = memory.read(at, &mut buf).ok().filter(|&n| n > 4)?;
    let size = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let text = &buf[4..n.min(size.max(4))];
    let end = text.iter().position(|&b| b == 0);
    let text = String::from_utf8_lossy(&text[..end.unwrap_or(text.len())]);
    let words = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let more = if end.is_none() { "…" } else { "" };
    (!words.is_empty()).then(|| format!("{}{more}", printable(&words)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Memory from address 0x1000 on.
    struct Bytes(Vec<u8>);

    impl MemoryReader for Bytes {
        fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize, String> {
            let from = addr.checked_sub(0x1000).map(|a| a as usize).filter(|&a| a < self.0.len());
            let there = &self.0[from.ok_or("nothing is there")?..];
            let n = there.len().min(buf.len());
            buf[..n].copy_from_slice(&there[..n]);
            Ok(n)
        }
    }

    /// The variable at 0x1000, with the message it points to behind it.
    fn said(pointer: u64, size: u32, text: &[u8]) -> Option<String> {
        let bytes = [&pointer.to_le_bytes()[..], &size.to_le_bytes(), text].concat();
        message_at(&Bytes(bytes), 0x1000)
    }

    /// The message is one line whatever breaks it has. Bytes that are no text,
    /// and what a terminal would act on, are shown as such.
    #[test]
    fn the_message_is_read_as_glibc_keeps_it() {
        let said = |text: &[u8]| said(0x1008, 4096, text);
        assert_eq!(
            said(b"double free or corruption (!prev)\n\0\0\0").as_deref(),
            Some("double free or corruption (!prev)")
        );
        assert_eq!(said(b"a:\n  Assertion `x'\tfailed.\n\0").as_deref(), Some("a: Assertion `x' failed."));
        assert_eq!(said(b"\xff\xfe!\x1b[2J\0").as_deref(), Some("\u{fffd}\u{fffd}!\\u{1b}[2J"));
        assert_eq!(said(b"\n\0junk"), None);
    }

    /// No message, a pointer into nothing, and a size or a text that cannot be
    /// right give no message, or the start of one that says it is cut.
    #[test]
    fn what_a_damaged_program_left_is_not_believed() {
        assert_eq!(said(0, 4096, b"left over\0"), None);
        assert_eq!(said(0xdead_0000, 4096, b"far away\0"), None);
        assert_eq!(said(u64::MAX - 2, 4096, b"at the end of all addresses\0"), None);
        assert_eq!(said(0x1008, 0, b"of no size\0"), None);
        assert_eq!(said(0x1008, 4 + 5, b"hello, and no end\0").as_deref(), Some("hello…"));
        let long = said(0x1008, u32::MAX, &[b'a'; 5000]).unwrap();
        assert_eq!((long.len(), long.ends_with("aaa…")), (MAX_MESSAGE + "…".len(), true));
    }
}
