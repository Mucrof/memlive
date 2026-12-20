//! What a session opened from a core file has that a live program's has not,
//! and what it lacks.
//!
//! Such a session shows one moment that never changes. Its model is made of the
//! same events as a live program's: mappings, threads, stack pointers, a heap
//! walk. What differs is here: what ended the program, what the file tells of
//! each mapping, and which contents are known. The interface asks [`App::core`]
//! wherever a live session's words would claim what no core file says, such as
//! which pages were in RAM.

use std::ops::Range;
use std::sync::{Arc, OnceLock};

use mlv_core::heap::StackId;
use mlv_core::{Collector, Event, Message, Vma};

use crate::app::App;
use crate::corestack::CoreStack;

/// What the line of the functions that had called a thread's code begins with.
const CALLED: &str = "called by ";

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
    /// The same without what it means, for a program that ended itself with
    /// `abort()`: what glibc said says it better, if it did.
    pub aborted: Option<String>,
    /// What glibc said before it ended the program, if anything, once that was
    /// looked for.
    pub said: Arc<OnceLock<String>>,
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
    /// The program's files that were found at other paths than it had them at,
    /// each with where: "libz.so.1.3.1: /home/me/cores/libz.so.1".
    pub elsewhere: Vec<String>,
}

/// What a core file tells of a mapping.
#[derive(Clone, Debug)]
pub struct CoreMap {
    pub start: u64,
    pub end: u64,
    /// What was added to the addresses of the file mapped when it was loaded
    /// there; its start, for a mapping of no file.
    pub bias: u64,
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
    pub ip: u64,
    pub sp: u64,
    /// Its call stack in the model, which has the names of its functions once
    /// their files were read, and as it lies in memory, once it was followed.
    pub stack: StackId,
    pub walked: Arc<OnceLock<CoreStack>>,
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

    /// Where the map starts, in a sentence; `None` where it is shown from its
    /// beginning.
    pub fn start_text(&self) -> Option<String> {
        let (addr, what) = self.start.as_ref()?;
        Some(format!("the map starts at {addr:#x}, {what} (E: come back here)"))
    }

    /// The frames that lie in `[start, end)` of a stack, or partly: each thread
    /// with those that follow each other in its call stack, by their places
    /// there.
    pub fn frames_in(&self, start: u64, end: u64) -> Vec<(&CoreThread, Range<usize>)> {
        let mut runs: Vec<(&CoreThread, Range<usize>)> = Vec::new();
        for t in &self.threads {
            let frames = t.walked.get().map_or(&[][..], CoreStack::frames);
            for (i, _) in frames.iter().enumerate().filter(|(_, f)| f.sp < end && start < f.end) {
                match runs.last_mut().filter(|(of, run)| of.tid == t.tid && run.end == i) {
                    Some((_, run)) => run.end += 1,
                    None => runs.push((t, i..i + 1)),
                }
            }
        }
        runs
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

    /// The name of the file mapped at `addr`, or of the mapping: `libc.so.6`,
    /// `[vdso]`.
    pub fn file_text(&self, addr: u64) -> String {
        let name = self.view().vma_at(addr).map_or("no mapping", Vma::display_name);
        name.trim_end_matches(" (deleted)").rsplit('/').next().unwrap_or(name).to_string()
    }

    /// Where `addr` is in the file mapped there, by the file's own addresses,
    /// as `addr2line` takes them: "libc.so.6+0x9cf2".
    pub fn place_text(&self, addr: u64) -> String {
        let bias = self.core.as_ref().and_then(|c| c.mapping(addr)).map(|m| m.bias);
        match bias {
            Some(bias) => format!("{}+{:#x}", self.file_text(addr), addr.wrapping_sub(bias)),
            None => format!("{addr:#x}"),
        }
    }

    /// The code a core file's thread was in: its function with its file and
    /// line, once known ("read_null crash.c:12"), and the place in the file
    /// mapped.
    pub fn code_text(&self, t: &CoreThread) -> String {
        let place = self.place_text(t.ip);
        match self.stack_rows(t).next().map(|row| self.row_text(t, &row)) {
            Some(function) if function != place => format!("{function} ({place})"),
            _ => place,
        }
    }

    /// What a core file says happened, in sentences: the signal, the thread and
    /// the code it was in, what had called that, as many functions as fit in
    /// `width` columns, and what follows.
    pub fn core_story(&self, core: &CoreView, width: usize) -> Vec<String> {
        let said = core.said.get();
        let mut out = vec![match (&core.aborted, said) {
            (Some(ended), Some(said)) => format!("{ended}: \"{said}\""),
            _ => core.what.clone(),
        }];
        if let Some((t, whose)) = self.crashed_thread(core) {
            out.push(match self.view().vma_at(t.ip) {
                Some(_) => format!("{whose} was in {}, at {:#x}", self.code_text(t), t.ip),
                None => format!("{whose} was at {:#x}, where nothing is {}", t.ip, self.mapped()),
            });
            let callers = self.functions_text(t, 1, width.saturating_sub(CALLED.len()));
            let cut = t.walked.get().and_then(CoreStack::cut);
            out.extend(match (callers, cut) {
                (Some(callers), _) => Some(format!("{CALLED}{callers}")),
                (None, Some(why)) => Some(format!("memlive does not know what called it: {why}")),
                // The line has its place while the stack is being followed.
                (None, None) => t.walked.get().is_none().then(|| format!("{CALLED}…")),
            });
        }
        out.extend(core.more.iter().cloned());
        // It ended by another signal, in a handler of SIGABRT perhaps.
        let before = said.filter(|_| core.aborted.is_none());
        out.extend(before.map(|said| format!("before that, glibc printed \"{said}\"")));
        out
    }

    /// The same for a panel of two lines: the code the thread was in and what
    /// had called it take one.
    pub fn short_core_story(&self, core: &CoreView, width: usize) -> Vec<String> {
        let mut out = self.core_story(core, width);
        out.retain(|line| !line.starts_with(CALLED));
        if let Some((t, whose)) = self.crashed_thread(core)
            && let Some(functions) = self.functions_text(t, 0, width.saturating_sub(whose.len() + 2))
        {
            out[1] = format!("{whose}: {functions}");
        }
        out
    }

    /// The thread that got the signal, and what a sentence calls it.
    fn crashed_thread<'a>(&self, core: &'a CoreView) -> Option<(&'a CoreThread, String)> {
        let t = core.threads.first().filter(|_| core.signal.is_some())?;
        let main = if t.tid == self.target.pid { "main " } else { "" };
        Some((t, format!("{main}thread {}", t.tid)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(start: u64, end: u64, access: &[u8; 3]) -> CoreMap {
        CoreMap { start, end, bias: start, access: *access, as_loaded: false, held: 0, from_file: 0, missing: None }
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
