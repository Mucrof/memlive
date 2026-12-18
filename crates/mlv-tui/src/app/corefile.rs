//! A session opened from a core file: the keys that would move in time, watch
//! for changes or read a running program answer why they cannot, and `E` goes to
//! the crash.

use ratatui::crossterm::event::{KeyCode, KeyEvent};

use crate::app::{App, Tab};

/// Why nothing moves in time.
const ONE_MOMENT: &str = "a core file holds one moment: there is no time to move in";

impl App {
    /// The keys that mean something else in a core file's session, or nothing.
    /// Returns false for the others, and in any other session.
    pub(super) fn handle_core_key(&mut self, key: KeyEvent) -> bool {
        let Some(core) = &self.core else { return false };
        let on_map = self.tab == Tab::Map && self.hex.is_none();
        let why = match key.code {
            KeyCode::Char('E') => {
                match core.start.clone() {
                    Some((addr, what)) => {
                        self.jump_to(addr);
                        self.set_status(format!("{addr:#x}: {what}"));
                    }
                    None => self.set_status("the core file names no place where the program ended"),
                }
                return true;
            }
            KeyCode::Char(' ' | ',' | '.' | '<' | '>' | '(' | ')' | '^' | '$' | 'm' | '\'' | 'T' | 't') => ONE_MOMENT,
            KeyCode::Char('w') => "nothing changes in a core file: there is nothing to watch for",
            KeyCode::Char('F') if on_map => "nothing changes in a core file: there is nothing to flash",
            KeyCode::Char('W' | 'A') if self.live.heap().last_walk.is_none() => {
                "the heap in the core file is being walked, or could not be: Help says why"
            }
            KeyCode::Char('W' | 'A') => {
                "the heap was walked whole when the core file was opened, and is the same still"
            }
            KeyCode::Char('X') => "the core file keeps these contents already",
            KeyCode::Char('B') => "a core file holds one moment, not the history of an address",
            KeyCode::Char('d') => "a core file holds one moment: there is no other to compare the heap with",
            KeyCode::Char('o') if on_map => {
                "which pages were in RAM is not in a core file: there are no shades to show"
            }
            KeyCode::Char('s') if on_map => "who allocated a block is not in a core file: there is no site to solo",
            _ => return false,
        };
        self.set_status(why);
        true
    }
}
