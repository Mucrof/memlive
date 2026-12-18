//! What a session opened from a core file has that a live program's has not,
//! and what it lacks.
//!
//! Such a session shows one moment that never changes. Its model is made of the
//! same events as a live program's: mappings, threads, stack pointers, a heap
//! walk. What differs is here: what ended the program, what the file tells of
//! each mapping, and which contents are known. The interface asks [`App::core`]
//! wherever a live session's words would claim what no core file says, such as
//! which pages were in RAM.

use std::sync::Arc;

use mlv_core::heap::StackId;
use mlv_core::{Collector, Event, Message, Vma};

use crate::app::App;
use crate::heapview::line_text;

/// What a core file says besides the events its model is made of.
#[derive(Clone, Debug, Default)]
pub struct CoreView {
    /// The core file's name, and who wrote it ("the kernel", "gdb").
    pub file: String,
    pub writer: &'static str,
    /// The signal that ended the program, in short ("SIGSEGV at 0x10"); none
    /// for a program stopped for its core file alone.
    pub signal: Option<String>,
    /// What happened: the signal, the address it names and what it means.
    pub what: String,
    /// What else follows from it, each in a sentence.
    pub more: Vec<String>,
    /// Where the map starts and `E` goes, and what is there: the address the
    /// signal names, or else the thread's stack.
    pub start: Option<(u64, String)>,
    /// What is known of each mapping, in address order.
    pub mappings: Vec<CoreMap>,
    /// Whether the file can leave a mapping out altogether, as gdb's do: where
    /// it lists none, there can be one.
    pub omits: bool,
    /// The memory whose contents are known, `[start, end)`, in address order.
    pub known: Vec<(u64, u64)>,
    /// The thread that got the signal first.
    pub threads: Vec<CoreThread>,
    /// The names of their general registers.
    pub registers: &'static [&'static str],
    /// What the file lacks though it should have it, each in a sentence.
    pub missing: Vec<String>,
}

/// What a core file tells of a mapping.
#[derive(Clone, Debug)]
pub struct CoreMap {
    pub start: u64,
    pub end: u64,
    /// Read, write and execute as `/proc` writes them, `?` for one not told:
    /// "rw-", "?--".
    pub access: [u8; 3],
    /// Some of them are as the dynamic loader set them, not told by the file.
    pub as_loaded: bool,
    /// Bytes whose contents are in the core file, and bytes read from the file
    /// mapped, which is still the very file.
    pub held: u64,
    pub from_file: u64,
    /// Why the contents of the rest are not known.
    pub missing: Option<Arc<str>>,
}

impl CoreMap {
    /// Bytes whose contents are not known.
    pub fn unknown(&self) -> u64 {
        (self.end - self.start).saturating_sub(self.held + self.from_file)
    }

    /// The permissions as text. There is no letter for shared or private, which
    /// no core file tells.
    pub fn access(&self) -> &str {
        std::str::from_utf8(&self.access).unwrap_or("???")
    }

    /// Whether the core file tells every permission.
    pub fn access_known(&self) -> bool {
        !self.access.contains(&b'?')
    }

    /// Whether the program could do nothing with it: there are no contents to
    /// know.
    pub fn no_access(&self) -> bool {
        self.access == *b"---"
    }
}

/// A thread of a core file.
#[derive(Clone, Debug, Default)]
pub struct CoreThread {
    pub tid: u32,
    /// Its instruction pointer, and where that is in the file mapped there
    /// ("libc.so.6+0x9cf2").
    pub ip: u64,
    pub place: String,
    /// The stack of the model whose one frame is the instruction, named once
    /// its file was read.
    pub stack: StackId,
    pub sp: u64,
    /// Its general registers, in the order of [`CoreView::registers`].
    pub regs: Vec<u64>,
}

impl CoreView {
    /// What is known of the mapping `addr` is in.
    pub fn mapping(&self, addr: u64) -> Option<&CoreMap> {
        let i = self.mappings.partition_point(|m| m.end <= addr);
        self.mappings.get(i).filter(|m| m.start <= addr)
    }

    /// Bytes of `[start, end)` whose contents are known.
    pub fn known_in(&self, start: u64, end: u64) -> u64 {
        let first = self.known.partition_point(|&(_, e)| e <= start);
        let inside = self.known[first..].iter().take_while(|&&(s, _)| s < end);
        inside.map(|&(s, e)| e.min(end) - s.max(start)).sum()
    }

    /// Why the contents at `addr` are not known.
    pub fn why_not_known(&self, addr: u64) -> String {
        match self.mapping(addr) {
            Some(m) if m.no_access() => "no access".into(),
            Some(m) => format!("not known: {}", m.missing.as_deref().unwrap_or("not in the core file")),
            None => "not in the core file".into(),
        }
    }

    /// Bytes of memory the program could write, and so keep pointers in, whose
    /// contents are not known.
    pub fn pointers_not_known(&self) -> u64 {
        self.mappings.iter().filter(|m| m.access[1] != b'-').map(CoreMap::unknown).sum()
    }

    /// Whether the program could use memory in `[start, end)`, of which
    /// nothing is known.
    pub fn lacks(&self, start: u64, end: u64) -> bool {
        let first = self.mappings.partition_point(|m| m.end <= start);
        let mut inside = self.mappings[first..].iter().take_while(|m| m.start < end);
        inside.any(|m| !m.no_access()) && self.known_in(start, end) == 0
    }
}

impl App {
    /// Shows what `core` says of a program that is no more. The map starts at
    /// the crash.
    pub fn with_core(mut self, core: CoreView) -> App {
        // Not by a jump, which would round the address to a cell of the size
        // the map has before its first frame: that frame finds the cell from
        // the address itself.
        if let Some((addr, _)) = &core.start {
            self.grid.cursor = Some(*addr);
            self.grid.aim = Some(*addr);
        }
        // As messages, too: the header counts them until Help is opened.
        let now = self.live().last_ts_ns();
        let lacks = core.missing.iter().map(|text| Event::warning(now, Collector::Setup, text.as_str()));
        self.ingest(Message::Events(lacks.collect()));
        self.core = Some(core);
        self
    }

    /// A mapping's permissions as they are shown: "rw-p", or in a core file
    /// "rw-", which tells neither shared from private nor always all three.
    pub fn access_text(&self, v: &Vma) -> String {
        match self.core.as_ref().and_then(|c| c.mapping(v.start)) {
            Some(m) => m.access().to_string(),
            None => v.perms.to_string(),
        }
    }

    /// What the addresses are that a mapping is known for: "mapped", or in a
    /// core file that can leave mappings out, "listed".
    pub fn mapped(&self) -> &'static str {
        if self.core.as_ref().is_some_and(|c| c.omits) { "listed" } else { "mapped" }
    }

    /// What to call the others.
    pub fn unmapped(&self) -> &'static str {
        if self.mapped() == "listed" { "unlisted" } else { "unmapped" }
    }

    /// The code a core file's thread was in: its function with its file and
    /// line, once known ("read_null crash.c:12"), and the place in the file
    /// mapped.
    pub fn code_text(&self, t: &CoreThread) -> String {
        let named = self.view().heap().stack(t.stack).filter(|st| st.is_named());
        match named.and_then(|st| st.lines().next()) {
            Some(line) => format!("{} ({})", line_text(line, true), t.place),
            None => t.place.clone(),
        }
    }

    /// What a core file says happened, in sentences: the signal, the thread and
    /// the code it was in, what follows, and where the map starts.
    pub fn core_story(&self, core: &CoreView) -> Vec<String> {
        let mut out = vec![core.what.clone()];
        if let Some(t) = core.threads.first().filter(|_| core.signal.is_some()) {
            let whose = match t.tid == self.target.pid {
                true => format!("the main thread, {},", t.tid),
                false => format!("thread {}", t.tid),
            };
            out.push(match self.view().vma_at(t.ip) {
                Some(_) => format!("{whose} was in {}, at {:#x}", self.code_text(t), t.ip),
                None => format!("{whose} was at {:#x}, where nothing is {}", t.ip, self.mapped()),
            });
        }
        out.extend(core.more.iter().cloned());
        if let Some((addr, what)) = &core.start {
            out.push(format!("the map starts at {addr:#x}, {what} · E goes back"));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(start: u64, end: u64, access: &[u8; 3]) -> CoreMap {
        CoreMap { start, end, access: *access, as_loaded: false, held: 0, from_file: 0, missing: None }
    }

    /// A cell lacks contents when none of its bytes is known and the program
    /// could use some; memory without access has none to know.
    #[test]
    fn a_cell_lacks_what_neither_file_holds() {
        let core = CoreView {
            mappings: vec![map(0x1000, 0x4000, b"r-x"), map(0x4000, 0x8000, b"---"), map(0x9000, 0xa000, b"rw-")],
            known: vec![(0x1000, 0x2000), (0x9000, 0xa000)],
            ..CoreView::default()
        };
        assert!(!core.lacks(0x1000, 0x4000), "a part of it is known");
        assert!(core.lacks(0x2000, 0x3000));
        assert!(core.lacks(0x3000, 0x5000), "code and a reservation");
        assert!(!core.lacks(0x5000, 0x6000), "no access");
        assert!(!core.lacks(0x8000, 0x9000), "nothing mapped");
        assert!(!core.lacks(0x9000, 0xa000));
        assert_eq!(core.known_in(0, u64::MAX), 0x2000);
        assert_eq!(core.mapping(0x3fff).map(|m| m.start), Some(0x1000));
        assert!(core.mapping(0x8000).is_none());
    }
}
