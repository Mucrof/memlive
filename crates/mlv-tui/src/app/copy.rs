//! `y`: hands what the cursor is on to other programs, through the clipboard
//! ([`crate::clipboard`]): an address, a block, a call stack, or the command
//! that has gdb stop when the block changes. Where there is more than one, the
//! status line asks which, with a key for each.
//!
//! Everything goes as one line. A call stack then reads as the interface writes
//! one elsewhere, innermost first: "make_node node.h:12 ← build ← main". A line
//! for each function would read better in an issue, but pasted into a shell or a
//! debugger, each line would run as a command, and the program chooses the names
//! in them.

use mlv_core::heap::{Heap, StackId, TCACHE_STRUCT, WALKED};
use mlv_core::{Body, Event};

use crate::app::{App, BiographyState, BiographyView, Prompt, PromptKind, Tab};
use crate::clipboard::one_line;
use crate::corestack::rounds_text;
use crate::heapview::{self, CellBlock, SitesLine, line_text, site_text};
use crate::ui::{clip, in_order, start_of, thread_label};

/// The most bytes a processor watches at once: four words of eight, on x86-64
/// and on most aarch64 ones. gdb watches more than that by running the program
/// an instruction at a time.
const WATCHED: u64 = 32;

/// The most characters of what was copied that the status line repeats.
const REPEATED: usize = 160;

/// The most bytes of a call stack that are copied. Terminals take different
/// amounts at once, and say nothing of what is too much for them.
const LONGEST_PATH: usize = 16 * 1024;

/// Something that can be copied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    /// The key that takes it.
    pub(crate) key: char,
    /// What it is.
    pub(crate) what: &'static str,
    /// What to know of it besides.
    note: String,
    text: String,
}

impl Offer {
    fn new(key: char, what: &'static str, text: impl Into<String>) -> Offer {
        Offer { key, what, note: String::new(), text: text.into() }
    }

    fn address(addr: u64) -> Offer {
        Offer::new('a', "address", format!("{addr:#x}"))
    }

    fn range(start: u64, end: u64) -> Offer {
        Offer::new('r', "range", format!("{start:#x}-{end:#x}"))
    }

    /// A call stack, if its frames were kept.
    fn stack(heap: &Heap, stack: StackId) -> Option<Offer> {
        let st = heap.stack(stack).filter(|st| !st.frames.is_empty())?;
        let mut rows: Vec<String> = match st.is_named() {
            true => st.lines().map(|l| line_text(l, true)).collect(),
            false => st.frames.iter().map(|pc| format!("{pc:#x}")).collect(),
        };
        if st.cut {
            rows.push(format!("… (cut at {} frames)", st.frames.len()));
        }
        Some(Offer::new('s', "call stack", path_text(&rows)))
    }
}

/// The functions of a call stack as one line, innermost first. One that is too
/// long ends after a function, with how many more there are.
fn path_text(rows: &[String]) -> String {
    let mut text = String::new();
    for (i, row) in rows.iter().enumerate() {
        if i > 0 {
            text.push_str(" ← ");
            if text.len() + row.len() > LONGEST_PATH {
                return format!("{text}… ({} more)", rows.len() - i);
            }
        }
        text.push_str(row);
    }
    text
}

impl App {
    /// `y`: asks what to copy, or copies what there is where that is one thing.
    pub(super) fn offer_copies(&mut self) {
        let mut offers = self.offers();
        match offers.len() {
            0 => self.set_status(
                "there is nothing to copy here. y copies what is under the cursor, or the selected \
                                  row of a list",
            ),
            1 => self.copy(offers.remove(0)),
            _ => self.prompt = Some(Prompt { kind: PromptKind::Copy(offers), input: String::new() }),
        }
    }

    /// Has the loop hand the text to the terminal, and says what it is.
    pub(super) fn copy(&mut self, offer: Offer) {
        let Offer { what, note, text, .. } = offer;
        let text = one_line(&text);
        self.set_status(format!("copied the {what}{note}: {}", clip(&text, REPEATED)));
        self.copied = Some(text);
    }

    /// The text copied since the last call, for the terminal's clipboard.
    pub fn take_copied(&mut self) -> Option<String> {
        self.copied.take()
    }

    /// Adds to what the status line says of a copy.
    pub(crate) fn say_of_copy(&mut self, more: &str) {
        let said = self.status().unwrap_or_default().to_string();
        self.set_status(format!("{said} · {more}"));
    }

    /// What there is to copy where the cursor is, or in the selected row.
    fn offers(&self) -> Vec<Offer> {
        let heap = self.view().heap();
        // It lies over both.
        if self.time_view.is_some() {
            return Vec::new();
        }
        match self.tab {
            Tab::Map => self.map_offers(),
            Tab::Mappings => {
                let Some(v) = self.sorted_mappings().get(self.mappings.selected).copied().cloned() else {
                    return Vec::new();
                };
                let mut offers = vec![Offer::address(v.start), Offer::range(v.start, v.end)];
                offers.extend(v.name.as_deref().map(|name| Offer::new('n', "name", name)));
                offers.extend(self.view().origin_at(v.start).and_then(|o| Offer::stack(heap, o.stack)));
                offers
            }
            Tab::Sites => self.site_offers(),
            Tab::Threads => self.thread_offers(),
            Tab::Events => match (&self.findings, &self.biography) {
                (Some(view), _) => view.selected_address().map_or(Vec::new(), |at| self.block_offers(at)),
                (None, Some(BiographyView { state: BiographyState::Done(b), selected, .. })) => {
                    let shown = self.biography_shown();
                    let event = shown.get((*selected).min(shown.len().saturating_sub(1))).map(|&i| &b.events[i].1);
                    event.map_or(Vec::new(), |e| event_offers(heap, e))
                }
                _ => Vec::new(),
            },
            Tab::Malloc => {
                let Some(report) = &heap.malloc else { return Vec::new() };
                let arenas = in_order(report);
                let arena = arenas.get(self.malloc.selected.min(arenas.len().saturating_sub(1)));
                arena.map(|a| Offer::address(start_of(a))).into_iter().collect()
            }
            Tab::Stats | Tab::Help => Vec::new(),
        }
    }

    /// The map's cursor, or the hex view's, the range selected, and the block
    /// there that the inspector shows.
    fn map_offers(&self) -> Vec<Offer> {
        let cell = match &self.hex {
            Some(hex) => Some((hex.cursor, hex.cursor.saturating_add(1))),
            None => self.cursor_cell(),
        };
        let Some((start, end)) = cell else { return Vec::new() };
        let mut offers = vec![Offer::address(start)];
        let selected = self.selected_range().filter(|_| self.hex.is_none());
        offers.extend(selected.map(|(start, end)| Offer::range(start, end)));
        if end - start <= heapview::BLOCK_LIST_MAX_CELL {
            let blocks = heapview::cell_blocks(self.view().heap(), start, end);
            offers.extend(
                blocks.get(self.picked_block(start, &blocks)).map(|b| self.offers_of(b, start)).into_iter().flatten(),
            );
        }
        offers
    }

    /// The address `at`, and the block that holds it, if one does.
    fn block_offers(&self, at: u64) -> Vec<Offer> {
        let blocks = heapview::cell_blocks(self.view().heap(), at, at.saturating_add(1));
        let of_block = blocks.first().map(|b| self.offers_of(b, at));
        std::iter::once(Offer::address(at)).chain(of_block.into_iter().flatten()).collect()
    }

    /// The block `b`, its call stack, and the command that watches it, or where
    /// it is larger than that can be, the part of it from `at` on.
    fn offers_of(&self, b: &CellBlock, at: u64) -> Vec<Offer> {
        let heap = self.view().heap();
        let mut text = format!("{:#x}, {} bytes", b.addr, b.size);
        if let Some(pool) = &b.pool {
            text.push_str(&format!(" of pool {pool}"));
        }
        // What no tracer saw made has neither site nor thread.
        if !matches!(b.stack, WALKED | TCACHE_STRUCT) {
            text.push_str(&format!(", {}, thread {}", site_text(heap, b.stack), thread_label(self, b.tid)));
        }
        let mut offers = vec![Offer::new('b', "block", text)];
        offers.extend(Offer::stack(heap, b.stack));
        // Nothing in a core file changes.
        if self.core.is_none() {
            offers.push(watchpoint(b, at, self.hex.is_some()));
        }
        offers
    }

    /// Of a call path, its functions, and of a site, its name, with the call
    /// path too where it has only one.
    fn site_offers(&self) -> Vec<Offer> {
        let lines = self.sites_lines();
        let Some(line) = lines.get(self.sites.selected.min(lines.len().saturating_sub(1))) else { return Vec::new() };
        let path = |site: &str, callers: &[String]| {
            let site = heapview::short_name(site).to_string();
            let rows: Vec<String> = std::iter::once(site).chain(callers.iter().cloned()).collect();
            Offer::new('s', "call path", path_text(&rows))
        };
        match line {
            SitesLine::Path { site, path: p, .. } => vec![path(site, &p.callers)],
            SitesLine::Site(row) => {
                let name = Offer::new('n', "site's name", row.name.as_str());
                let paths = heapview::site_paths(self.view().heap(), None, &row.name, self.sites.sort);
                match &paths[..] {
                    [only] => vec![name, path(&row.name, &only.callers)],
                    _ => vec![name],
                }
            }
        }
    }

    /// A thread's stack: in a core file's session its functions, or where the
    /// cursor is in them, the one it is at; of a running program, where the
    /// stack is, since nobody has followed it.
    fn thread_offers(&self) -> Vec<Offer> {
        let nth = |tid: u32| Offer::new('t', "thread's id", tid.to_string());
        if let Some(core) = &self.core {
            let Some(t) = core.threads.get(self.threads.selected) else { return Vec::new() };
            let frames = t.walked.get().map_or(&[][..], |stack| stack.frames());
            let at = self.threads.in_stack.and_then(|row| frames.get(self.stack_rows(t).nth(row)?.frame));
            let mut rows: Vec<String> =
                self.stack_rows(t).map(|row| rounds_text(&row) + &self.row_text(t, &row)).collect();
            let mut offers = vec![Offer::address(at.map_or(t.sp, |frame| frame.sp))];
            offers.extend(at.map(|frame| Offer::new('i', "instruction", format!("{:#x}", frame.ip))));
            if !rows.is_empty() {
                let cut = t.walked.get().and_then(|stack| stack.cut());
                rows.extend(cut.map(|why| format!("… (the stack ends here: {why})")));
                offers.push(Offer::new('s', "call stack", path_text(&rows)));
            }
            offers.push(nth(t.tid));
            return offers;
        }
        let Some(t) = self.view().threads().values().nth(self.threads.selected) else { return Vec::new() };
        let stack = t.stack.map(|(start, end)| Offer::range(start, end));
        t.sp.map(Offer::address).into_iter().chain(stack).chain([nth(t.tid)]).collect()
    }
}

/// What an event of a biography changed, and the call stack that did.
fn event_offers(heap: &Heap, e: &Event) -> Vec<Offer> {
    let stack = match &e.body {
        Body::Alloc { stack, .. } | Body::PoolAlloc { stack, .. } | Body::Realloc { stack, .. } => Some(*stack),
        other => other.call_stack(),
    };
    let mut first = None;
    mlv_format::biography::touched_ranges(e, |start, _| first = first.or(Some(start)));
    let stack = stack.and_then(|stack| Offer::stack(heap, stack));
    first.map(Offer::address).into_iter().chain(stack).collect()
}

/// The command that has gdb stop when something in `b` changes, or in as much of
/// it as a processor watches: from `at` on, or the one word there (`word`). It
/// names its own language, as gdb reads commands in that of the code the
/// program is in.
fn watchpoint(b: &CellBlock, at: u64, word: bool) -> Offer {
    let end = b.addr.saturating_add(b.size.max(1));
    let (mut from, mut to) = (b.addr, end);
    if to - (from & !7) > WATCHED {
        let at = if (b.addr..end).contains(&at) { at & !7 } else { b.addr & !7 };
        let most = if word { 8 } else { WATCHED };
        (from, to) = (at.max(b.addr), at.saturating_add(most).min(end));
    }
    let note = match to - from < end - b.addr {
        true => format!(", for {} of the block's {} bytes", to - from, b.size),
        false => String::new(),
    };
    let text = format!("with language c -- watch *(char (*)[{}]){from:#x}", to - from);
    Offer { note, ..Offer::new('g', "gdb watchpoint", text) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_stack_ends_after_a_function() {
        let rows: Vec<String> = (0..2000).map(|i| format!("function_{i}")).collect();
        assert_eq!(path_text(&rows[..3]), "function_0 ← function_1 ← function_2");
        let text = path_text(&rows);
        let (kept, more) = text.rsplit_once(" ← … (").unwrap();
        let kept = kept.split(" ← ").count();
        assert!(text.len() <= LONGEST_PATH + 20 && kept > 900, "{}", text.len());
        assert_eq!(more, format!("{} more)", 2000 - kept));
    }

    #[test]
    fn a_watchpoint_fits_what_processors_watch() {
        let block = |addr, size| CellBlock { addr, size, tid: 1, born_ns: 0, stack: 0, pool: None };
        let of = |addr, size, at, word| {
            let offer = watchpoint(&block(addr, size), at, word);
            (offer.text.strip_prefix("with language c -- watch *(char (*)").unwrap().to_string(), offer.note)
        };
        let part = |n: u64, of: u64| format!(", for {n} of the block's {of} bytes");
        assert_eq!(of(0x1010, 24, 0x1000, false), ("[24])0x1010".into(), String::new()));
        assert_eq!(
            of(0x1010, 32, 0x1018, true),
            ("[32])0x1010".into(), String::new()),
            "whole, wherever the cursor is"
        );
        assert_eq!(of(0x1010, 0, 0x1010, false), ("[1])0x1010".into(), String::new()));
        // Too large: from the cursor on, or the word under it.
        assert_eq!(of(0x1010, 4000, 0x1000, false), ("[32])0x1010".into(), part(32, 4000)));
        assert_eq!(of(0x1010, 4000, 0x1400, false), ("[32])0x1400".into(), part(32, 4000)));
        assert_eq!(of(0x1010, 4000, 0x1403, true), ("[8])0x1400".into(), part(8, 4000)));
        assert_eq!(of(0x1010, 4000, 0x1faf, false), ("[8])0x1fa8".into(), part(8, 4000)), "up to its end");
        // A pool's blocks can begin anywhere; so many bytes can then take more words.
        assert_eq!(of(0x1014, 32, 0x1014, false), ("[28])0x1014".into(), part(28, 32)));
    }
}
