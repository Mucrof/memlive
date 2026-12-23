//! A session opened from a core file: the keys that would move in time, watch
//! for changes or read a running program answer why they cannot, `E` goes to
//! the crash, and on the Threads tab the cursor can go into a thread's call
//! stack.

use ratatui::crossterm::event::{KeyCode, KeyEvent};

use crate::app::keys::{is_scroll_key, list_nav};
use crate::app::{App, Tab};

/// Why nothing moves in time.
const ONE_MOMENT: &str = "a core file shows a single moment, so you cannot move in time";

impl App {
    /// The keys that mean something else in a core file's session, or nothing.
    /// Returns false for the others, and in any other session.
    pub(super) fn handle_core_key(&mut self, key: KeyEvent) -> bool {
        if self.core.is_some() && self.tab == Tab::Threads && self.handle_core_threads_key(key) {
            return true;
        }
        let Some(core) = &self.core else { return false };
        let on_map = self.tab == Tab::Map && self.hex.is_none();
        let why = match key.code {
            KeyCode::Char('E') => {
                match core.start.clone() {
                    Some((addr, what)) => {
                        self.jump_to(addr);
                        self.set_status(format!("{addr:#x}: {what}"));
                    }
                    None => self.set_status("the core file does not say where the program ended"),
                }
                return true;
            }
            KeyCode::Char(' ' | ',' | '.' | '<' | '>' | '(' | ')' | '^' | '$' | 'm' | '\'' | 'T' | 't') => ONE_MOMENT,
            KeyCode::Char('w') => "nothing changes in a core file, so there is nothing to watch",
            KeyCode::Char('F') if on_map => "nothing changes in a core file, so nothing flashes",
            KeyCode::Char('W' | 'A') if self.live.heap().last_walk.is_none() => {
                "memlive is still reading the heap in this core file, or could not read it (see Help)"
            }
            KeyCode::Char('W' | 'A') => "memlive already read the whole heap when it opened the core file",
            KeyCode::Char('X') => "these contents are already in the core file",
            KeyCode::Char('B') => "a core file shows a single moment, so there is no history",
            KeyCode::Char('d') => "a core file shows a single moment, so there is nothing to compare the heap with",
            KeyCode::Char('o') if on_map => "a core file does not say which pages were in RAM, so there are no shades",
            KeyCode::Char('s') if on_map && self.solo.is_none() => {
                "a core file does not say who allocated a block, so there is no site to \
                                             solo"
            }
            _ => return false,
        };
        self.set_status(why);
        true
    }

    /// The keys of a core file's Threads tab: `l` goes into the call stack of
    /// the thread selected, where the keys that choose a row choose a function
    /// and Enter shows its frame on the map. Returns false for a key that means
    /// there what it does elsewhere.
    fn handle_core_threads_key(&mut self, key: KeyEvent) -> bool {
        let Some(core) = &self.core else { return false };
        let selected = self.threads.selected.min(core.threads.len().saturating_sub(1));
        let Some(t) = core.threads.get(selected) else { return false };
        let page = self.grid.rows_visible as usize;
        let functions = self.stack_rows(t).count();
        match (key.code, self.threads.in_stack) {
            (KeyCode::Right | KeyCode::Char('l'), None) if functions > 0 => {
                (self.threads.in_stack, self.threads.registers) = (Some(0), false);
            }
            (KeyCode::Right | KeyCode::Char('l'), None) => {
                self.set_status("memlive is still reading the stack of this thread")
            }
            (KeyCode::Right | KeyCode::Char('l'), Some(_)) => {}
            (KeyCode::Left | KeyCode::Char('h') | KeyCode::Esc, Some(_)) => self.threads.in_stack = None,
            (KeyCode::Char('r'), _) => {
                (self.threads.in_stack, self.threads.registers) = (None, !self.threads.registers);
            }
            (KeyCode::Enter, Some(row)) => {
                let frame = self.stack_rows(t).nth(row).map(|row| (row.frame, self.row_text(t, &row)));
                let stack = t.walked.get().map_or(&[][..], |stack| stack.frames());
                let Some((sp, text)) = frame.and_then(|(i, text)| Some((stack.get(i)?.sp, text))) else { return true };
                // As with a stack pointer that was overwritten.
                if self.view().vma_at(sp).is_none() {
                    self.set_status(format!("the frame of {text} is at {sp:#x}, where nothing is {}", self.mapped()));
                    return true;
                }
                self.jump_to(sp);
                self.set_status(format!("{sp:#x}: the frame of {text}"));
            }
            (_, Some(row)) if is_scroll_key(key) => {
                self.threads.in_stack = Some(list_nav(key, row, functions, page));
            }
            (_, None) if is_scroll_key(key) => {
                self.threads.selected = list_nav(key, selected, core.threads.len(), page);
            }
            _ => return false,
        }
        true
    }
}
