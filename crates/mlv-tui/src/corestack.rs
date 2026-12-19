//! The call stacks of a core file's threads, as the interface shows them.
//!
//! The model holds each stack's return addresses and the names of their
//! functions, as it does those of allocations. Where each function's frame lies
//! on the stack, and why a stack ends early, is in no event: a [`CoreStack`]
//! says it, shared with the thread that follows the stacks while the interface
//! is up already.
//!
//! # Rows
//!
//! A stack is shown function by function ([`App::stack_rows`]): those the
//! compiler inlined at a frame's address have rows of their own, before the one
//! whose frame it is. They are counted from the innermost on as gdb counts them.
//! A recursion is shown once, with its number of rounds, so that what led to a
//! stack run full is in sight.

use std::ops::Range;

use mlv_core::heap::is_system_library;
use mlv_core::site::is_library_source;
use mlv_core::stacks::SourceRef;

use crate::app::App;
use crate::coreview::CoreThread;
use crate::heapview::{line_text, short_name};

/// Frames in one round of a recursion at most: of functions that call each
/// other in turn.
const MAX_ROUND: usize = 16;

/// Rounds from which on a recursion is shown once.
const MIN_ROUNDS: usize = 3;

/// The files of C++'s library and of what throws its exceptions, by how their
/// names begin: GCC's and LLVM's.
const CPP_LIBRARIES: [&str; 5] = ["libstdc++.so", "libgcc_s.so", "libc++.so", "libc++abi.so", "libunwind.so"];

/// Rows of a stack looked at for the program's own code.
const SEARCHED: usize = 4096;

/// What a name is worth that says nothing but the address, as the symbolizer
/// writes one for code without a name.
const ADDRESS: &str = "0x";

/// The rounds of a recursion, which come before its function's name: "500 × ".
pub(crate) fn rounds_text(row: &StackRow<'_>) -> String {
    if row.times > 1 { format!("{} × ", row.times) } else { String::new() }
}

/// A function's frame on a thread's stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoreFrame {
    /// The instruction the thread was at in it, or goes back to.
    pub ip: u64,
    /// `[sp, end)` on the stack. The end is 0 where it is not known.
    pub sp: u64,
    pub end: u64,
    /// Where on the stack its return address is, 0 for one that is not there.
    pub returns_at: u64,
    /// The kernel's own frame, made to call a signal's handler.
    pub signal: bool,
}

impl CoreFrame {
    /// Its bytes on the stack, if its end is known.
    pub fn size(&self) -> Option<u64> {
        self.end.checked_sub(self.sp).filter(|&size| size > 0)
    }
}

/// A thread's call stack as it lies in memory, from where the thread was
/// outwards.
#[derive(Clone, Debug, Default)]
pub struct CoreStack {
    frames: Vec<CoreFrame>,
    cut: Option<String>,
    stretches: Vec<Stretch>,
}

/// `len` frames from `first` on, which follow each other `times` times: more
/// than once for the rounds of a recursion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stretch {
    first: usize,
    len: usize,
    times: usize,
}

impl CoreStack {
    /// `cut` says why it ends before the thread's first function, if it does.
    pub fn new(frames: Vec<CoreFrame>, cut: Option<String>) -> CoreStack {
        let stretches = stretches(&frames);
        CoreStack { frames, cut, stretches }
    }

    pub fn frames(&self) -> &[CoreFrame] {
        &self.frames
    }

    /// Why it ends before the thread's first function, if it does.
    pub fn cut(&self) -> Option<&str> {
        self.cut.as_deref()
    }
}

/// `frames` in order, with each recursion as one stretch.
fn stretches(frames: &[CoreFrame]) -> Vec<Stretch> {
    let mut out: Vec<Stretch> = Vec::new();
    let mut at = 0;
    while at < frames.len() {
        // How often the next `len` frames follow each other.
        let times = |len: usize| {
            let same = (at + len..frames.len()).take_while(|&i| frames[i].ip == frames[i - len].ip).count();
            1 + same / len
        };
        let rounds = (1..=MAX_ROUND.min(frames.len() - at)).map(|len| (len, times(len)));
        // Of the rounds that go as far, the shortest.
        let best = rounds.filter(|&(_, times)| times >= MIN_ROUNDS).rev().max_by_key(|&(len, times)| len * times);
        let next = match (best, out.last_mut()) {
            (Some((len, times)), _) => Stretch { first: at, len, times },
            (None, Some(last)) if last.times == 1 => {
                last.len += 1;
                at += 1;
                continue;
            }
            (None, _) => Stretch { first: at, len: 1, times: 1 },
        };
        at += next.len * next.times;
        out.push(next);
    }
    out
}

/// A row of a call stack: one function.
#[derive(Clone, Copy, Debug)]
pub struct StackRow<'a> {
    /// Its number, counted from the innermost function on, inlined ones too.
    pub number: usize,
    /// Its frame, by its place in [`CoreStack::frames`].
    pub frame: usize,
    /// The function, once it is named.
    pub function: Option<SourceRef<'a>>,
    /// The frame is this function's: not one inlined in it.
    pub own: bool,
    /// How often it follows here, in the rounds of a recursion.
    pub times: usize,
}

impl App {
    /// The call stack of a core file's thread, function by function; nothing
    /// until it has been followed.
    pub fn stack_rows<'a>(&'a self, t: &'a CoreThread) -> impl Iterator<Item = StackRow<'a>> + 'a {
        let named = self.view().heap().stack(t.stack);
        let function = move |frame: usize, i: usize| named.and_then(|st| st.source(frame).nth(i));
        // One of no name is a function still.
        let functions = move |frame: usize| named.map_or(0, |st| st.source(frame).count()).max(1);
        let stretches = t.walked.get().map_or(&[][..], |stack| &stack.stretches[..]);
        let numbered = stretches.iter().scan(0, move |next, s| {
            let (number, frames) = (*next, s.first..s.first + s.len);
            *next += s.times * frames.clone().map(functions).sum::<usize>();
            Some((number, frames, s.times))
        });
        numbered.flat_map(move |(mut number, frames, times)| {
            frames.flat_map(move |frame| {
                let (first, count) = (number, functions(frame));
                number += count;
                (0..count).map(move |i| StackRow {
                    number: first + i,
                    frame,
                    function: function(frame, i),
                    own: i + 1 == count,
                    times,
                })
            })
        })
    }

    /// The function of a row in words, with its file and line where known
    /// ("load (inlined) config.c:24"), or else its place in the file mapped.
    pub fn row_text(&self, t: &CoreThread, row: &StackRow<'_>) -> String {
        let frame = t.walked.get().and_then(|stack| stack.frames.get(row.frame));
        if frame.is_some_and(|f| f.signal) {
            return "a signal".into();
        }
        match row.function.filter(|f| !f.function.starts_with(ADDRESS)) {
            Some(function) => line_text(function, true),
            None => frame.map_or(String::new(), |f| self.place_text(f.ip)),
        }
    }

    /// The functions whose frames are those at `frames` of the stack of `t`, each
    /// with its number: 6 and "load config.c:24".
    pub fn frame_names<'a>(
        &'a self,
        t: &'a CoreThread,
        frames: Range<usize>,
    ) -> impl Iterator<Item = (usize, String)> + 'a {
        let named = self.view().heap().stack(t.stack);
        let functions = move |frame: usize| named.map_or(0, |st| st.source(frame).count()).max(1);
        let before: usize = (0..frames.start).map(functions).sum();
        frames.scan(before, move |counted, frame| {
            *counted += functions(frame);
            let (number, function) = (*counted - 1, named.and_then(|st| st.source(frame).last()));
            let row = StackRow { number, frame, function, own: true, times: 1 };
            Some((number, self.row_text(t, &row)))
        })
    }

    /// Whether a row's function is a library's that programs are written with
    /// rather than the program's own. The C library, the dynamic loader, C++'s
    /// library and what the kernel maps for system calls are told by where the
    /// code is, as many of their functions have no name there. The code of C++'s
    /// and Rust's library that is compiled into the program is told by its name
    /// or its source file.
    pub fn is_library_row(&self, t: &CoreThread, row: &StackRow<'_>) -> bool {
        let ip = t.walked.get().and_then(|stack| Some(stack.frames.get(row.frame)?.ip));
        let path = ip.and_then(|ip| self.view().vma_at(ip)?.name.as_deref()).unwrap_or_default();
        let file = path.rsplit('/').next().unwrap_or(path);
        let rule = self.view().site_rule();
        let compiled_in =
            |f: SourceRef<'_>| rule.skips(f.function) || f.file.is_some_and(|file| is_library_source(file));
        is_system_library(path)
            || path == "[vdso]"
            || CPP_LIBRARIES.iter().any(|name| file.starts_with(name))
            || row.function.is_some_and(compiled_in)
    }

    /// The row of the first function of the program's own code: past those of
    /// the libraries, which are under every crash that glibc itself ends, and
    /// under an exception that nothing caught, and past an address where no code
    /// is, which a bad pointer had called. None while the functions have no names
    /// yet.
    pub fn own_row<'a>(&'a self, t: &'a CoreThread) -> Option<StackRow<'a>> {
        let frames = t.walked.get().map_or(&[][..], CoreStack::frames);
        let is_code = |row: &StackRow<'_>| frames.get(row.frame).is_some_and(|f| self.view().vma_at(f.ip).is_some());
        let mut rows = self.stack_rows(t).take(SEARCHED);
        rows.find(|row| row.function.is_some() && is_code(row) && !self.is_library_row(t, row))
    }

    /// The functions of the stack of `t` from number `from` on, as many as fit
    /// in `width` columns, the first one always: "load config.c:24 ← main ← …".
    /// Where those of the libraries would take the room of the program's own,
    /// they are counted, but for the one that the program's own code had called,
    /// if that has room too: "7 functions of libc.so.6 ← __assert_fail ← load
    /// config.c:24 ← …". A stack that ends before the thread's first function
    /// ends with a "?". None where it has no such function.
    pub fn functions_text(&self, t: &CoreThread, from: usize, width: usize) -> Option<String> {
        const NEXT: &str = " ← ";
        let wide = |text: &str| ratatui::text::Span::raw(text).width();
        let own = self.own_row(t).map(|row| row.number);
        let is_signal = |row: &StackRow<'_>| t.walked.get().is_some_and(|stack| stack.frames[row.frame].signal);
        let name = |row: &StackRow<'_>| {
            let text = match row.function.filter(|f| !f.function.starts_with(ADDRESS) && !is_signal(row)) {
                None => self.row_text(t, row),
                // The program's own functions come with their lines.
                Some(f) if own.is_some() && !self.is_library_row(t, row) => line_text(f, false),
                Some(f) => short_name(f.function).to_string(),
            };
            rounds_text(row) + &text
        };
        let cut = t.walked.get().is_some_and(|stack| stack.cut.is_some());
        // What fits of the rows from a number on after `lead`, and the number
        // of the last of them.
        let fitted = |lead: String, from: usize| {
            let (mut text, mut last) = (lead, None);
            let mut rows = self.stack_rows(t).skip_while(|row| row.number < from).peekable();
            while let Some(row) = rows.next() {
                let next = if text.is_empty() { name(&row) } else { format!("{NEXT}{}", name(&row)) };
                let is_last = rows.peek().is_none();
                let end = if !is_last || cut { wide(NEXT) + 1 } else { 0 };
                if wide(&text) + wide(&next) + end > width && last.is_some() {
                    text.push_str(NEXT);
                    text.push('…');
                    break;
                }
                text.push_str(&next);
                last = Some(row.number);
                if is_last && cut {
                    text.push_str(NEXT);
                    text.push('?');
                }
            }
            (text, last)
        };
        let (text, last) = fitted(String::new(), from);
        let last = last?;
        let Some(own) = own.filter(|&own| own > last) else { return Some(text) };
        let up_to = |end: usize| {
            self.stack_rows(t).skip_while(move |row| row.number < from).take_while(move |row| row.number < end)
        };
        let counted = |end: usize| {
            // All in one file, most often.
            let mut files =
                up_to(end).filter_map(|row| Some(self.file_text(t.walked.get()?.frames.get(row.frame)?.ip)));
            let file = files.next()?;
            let of = if files.all(|f| f == file) { file } else { "libraries".into() };
            Some(format!("{} function{} of {of}", end - from, if end - from == 1 { "" } else { "s" }))
        };
        // It says the most of them: `free`, `__assert_fail`, `__cxa_throw`.
        let called = up_to(own).last()?.number;
        if let Some(lead) = counted(called) {
            let (text, last) = fitted(lead, called);
            if last >= Some(own) {
                return Some(text);
            }
        }
        Some(fitted(counted(own)?, own).0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frames(ips: &[u64]) -> Vec<CoreFrame> {
        let frame = |&ip| CoreFrame { ip, sp: 0, end: 0, returns_at: 0, signal: false };
        ips.iter().map(frame).collect()
    }

    fn folded(ips: &[u64]) -> Vec<(usize, usize, usize)> {
        CoreStack::new(frames(ips), None).stretches.iter().map(|s| (s.first, s.len, s.times)).collect()
    }

    /// A frame without a known end has no size, nor one that would end before it
    /// starts.
    #[test]
    fn a_frame_has_a_size_where_its_end_is_known() {
        let size = |sp, end| CoreFrame { ip: 0, sp, end, returns_at: 0, signal: false }.size();
        assert_eq!(
            [size(0x100, 0x130), size(0x100, 0), size(0x100, 0x100), size(0x100, 0x80)],
            [Some(0x30), None, None, None]
        );
    }

    /// A recursion of one function or of several that call each other in turn
    /// is one stretch; what comes before and after it, and calls that only look
    /// alike twice, stand as they are.
    #[test]
    fn a_recursion_is_one_stretch() {
        assert_eq!(folded(&[]), []);
        assert_eq!(folded(&[1, 2, 3]), [(0, 3, 1)]);
        assert_eq!(folded(&[1, 2, 2, 3]), [(0, 4, 1)]);
        assert_eq!(folded(&[1, 2, 2, 2, 2, 3, 4]), [(0, 1, 1), (1, 1, 4), (5, 2, 1)]);
        assert_eq!(folded(&[9, 1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 8]), [(0, 1, 1), (1, 3, 3), (10, 2, 1)]);
        // The round is as short as it can be.
        assert_eq!(folded(&[1, 2, 1, 2, 1, 2, 1, 2, 1, 2, 1, 2]), [(0, 2, 6)]);
        let deep: Vec<u64> = (0..300_000).map(|i| i % 7).collect();
        assert_eq!(folded(&deep), [(0, 7, 42_857), (299_999, 1, 1)]);
    }
}
