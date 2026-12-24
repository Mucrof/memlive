//! The hex view: where its bytes come from (the present's memory or a
//! capture), how they are read without faulting pages in, and its keys.

use std::sync::Arc;

use mlv_core::Model;
use mlv_core::contents::{Capture, Missing, PageCopy};
use mlv_core::memory::MemoryReader;
use mlv_core::pages::{PAGE_SIZE, PageFlags};
use mlv_core::units::format_size;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::app::App;
use crate::app::trail::Jump;
use crate::heapview::{short_name, site_name};
use crate::history::Mode;

/// Bytes per line of the hex view.
pub const HEX_ROW_BYTES: u64 = 16;

/// The highest line the hex view's window may start at, for `rows` rows:
/// it stops a page short of the end of the address space (kernel memory,
/// never a process's), so that no address the view computes overflows.
pub fn hex_top_limit(rows: u64) -> u64 {
    (u64::MAX - PAGE_SIZE - rows.max(1) * HEX_ROW_BYTES) & !(HEX_ROW_BYTES - 1)
}

/// State of the hex view of memory contents.
#[derive(Clone, Debug)]
pub struct HexState {
    /// Address of the byte under the hex cursor.
    pub cursor: u64,
    /// Address of the first line shown (16-aligned).
    pub top: u64,
    /// Lines that fit on screen, set by the renderer.
    pub rows: u64,
    /// Addresses to return to after following pointers.
    pub back: Vec<u64>,
}

/// Where the hex view's bytes come from.
#[derive(Clone, Debug, PartialEq)]
pub enum HexSource {
    /// The program, now (or, paused without a recording, still now).
    Present,
    /// A moment of the recording: the contents kept at a mark, taken at `ts`;
    /// the description, without its bytes.
    Captured { ts: u64, capture: Arc<Capture> },
    /// A moment of the recording with no contents kept at or before it
    /// for the lines shown.
    NotCaptured,
}

impl App {
    /// What a look at contents says at a moment of the recording before any were
    /// kept.
    pub(super) fn nothing_kept(&self) -> String {
        let what_now = if self.replay {
            "A replay only has the contents that were saved with X while the program ran"
        } else if self.live.exited().is_some() {
            "The program has ended, so memlive can no longer save them"
        } else {
            "Press $ to go back to live, where you can save them with X"
        };
        format!("no memory contents were saved before this moment. {what_now}")
    }

    /// Opens the hex view at the cursor's cell.
    pub(super) fn open_hex(&mut self) {
        let Some(cursor) = self.grid.cursor else { return };
        let past = matches!(self.mode, Mode::History { .. });
        if past && self.view().captures().is_empty() {
            self.set_status(self.nothing_kept());
            return;
        }
        if !past && self.memory.is_none() {
            self.set_status("memlive has no access to memory contents in this session");
            return;
        }
        if !past
            && self.refused_at_end(
                "memlive can no longer read its memory. Go back in time to see the contents \
                                         that you saved with X",
            )
        {
            return;
        }
        // Where `g` went, in this cell; or the cell's first mapped byte: a
        // cell can start before its mapping.
        let cell_end = cursor.saturating_add(self.grid.bytes_per_cell);
        let first = self.view().overlapping(cursor, cell_end).next().map_or(cursor, |v| v.start.max(cursor));
        let aim = self.grid.aim.filter(|a| (cursor..cell_end).contains(a) && self.view().vma_at(*a).is_some());
        let addr = aim.unwrap_or(first);
        let addr = addr.min(hex_top_limit(1));
        self.trail.hex_opened();
        self.hex = Some(HexState {
            cursor: addr,
            top: (addr & !(HEX_ROW_BYTES - 1)).min(hex_top_limit(16)),
            rows: 16,
            back: Vec::new(),
        });
        self.publish_hex_focus();
    }

    /// Closes the hex view, leaving the grid cursor on the hex cursor's cell.
    pub(super) fn close_hex(&mut self) {
        if let Some(hex) = self.hex.take() {
            self.move_to(hex.cursor);
        }
    }

    /// Called by the renderer with the number of lines the hex view has.
    pub fn hex_set_rows(&mut self, rows: u64) {
        if let Some(hex) = self.hex.as_mut() {
            hex.rows = rows;
        }
        self.hex_scroll();
    }

    fn publish_hex_focus(&self) {
        if let (Some(focus), Some(hex)) = (&self.focus, &self.hex) {
            let start = hex.top - hex.top % PAGE_SIZE;
            let end = (hex.top + hex.rows * HEX_ROW_BYTES).next_multiple_of(PAGE_SIZE);
            focus.set(start, end);
        }
    }

    /// Moves the hex cursor to the byte at `addr`, scrolling as needed, and
    /// shows the tab the hex view is on.
    pub(super) fn hex_jump(&mut self, addr: u64, remember: bool) {
        if self.hex.is_some() {
            self.show_map();
        }
        let Some(hex) = self.hex.as_mut() else { return };
        if remember {
            hex.back.push(hex.cursor);
        }
        hex.cursor = addr.min(hex_top_limit(1));
        self.hex_scroll();
    }

    fn hex_scroll(&mut self) {
        let Some(hex) = self.hex.as_mut() else { return };
        let line = hex.cursor & !(HEX_ROW_BYTES - 1);
        let rows = hex.rows.max(1);
        if line < hex.top {
            hex.top = line;
        } else if line >= hex.top + rows * HEX_ROW_BYTES {
            hex.top = line - (rows - 1) * HEX_ROW_BYTES;
        }
        // The window may grow (a taller terminal) past the limit.
        hex.top = hex.top.min(hex_top_limit(rows));
        self.publish_hex_focus();
    }

    /// The value of the 8-byte word that holds the hex cursor, which `f`
    /// follows as a pointer (see [`App::hex_read`]). Pointers sit on words
    /// of 8 bytes, which the view underlines whole: `f` follows one from
    /// any of its bytes.
    pub fn hex_word(&mut self) -> Result<u64, String> {
        let cursor = self.hex.as_ref().ok_or("hex view is closed")?.cursor;
        self.hex_read(cursor & !7, 8).map(|b| u64::from_le_bytes(b.try_into().expect("8 bytes")))
    }

    /// Where the hex view's bytes come from. In the past, from one capture
    /// at a time: the latest at or before the moment shown that covers the hex
    /// cursor, or else one of the lines on screen.
    pub fn hex_source(&self) -> HexSource {
        if !matches!(self.mode, Mode::History { .. }) {
            return HexSource::Present;
        }
        let Some(hex) = &self.hex else { return HexSource::NotCaptured };
        let view = self.view();
        let end = hex.top.saturating_add(hex.rows.max(1) * HEX_ROW_BYTES);
        let found = view
            .capture_covering(hex.cursor)
            .or_else(|| view.captures().iter().rev().find(|(_, c)| c.start < end && c.end > hex.top));
        match found {
            Some((ts, c)) => HexSource::Captured { ts: *ts, capture: c.clone() },
            None => HexSource::NotCaptured,
        }
    }

    /// `len` bytes at `addr`, within one page, for the hex view. In the
    /// present, read from the program, and only where its page is in RAM:
    /// reading any other page would bring it in, changing the very thing
    /// observed; not at all once it has ended, when its pid may name
    /// another process. In the past, from the capture [`App::hex_source`]
    /// picks, whose bytes the player reads from the recording.
    pub fn hex_read(&mut self, addr: u64, len: usize) -> Result<Vec<u8>, String> {
        let (ts, capture) = match self.hex_source() {
            HexSource::Present if self.core.is_some() => return self.read_core(addr, len),
            HexSource::Present if self.live.exited().is_some() => {
                return Err("the program has ended, so memlive can no longer read its memory".into());
            }
            HexSource::Present => return read_resident(self.view(), self.memory.as_deref(), addr, len),
            HexSource::NotCaptured => return Err("nothing was saved here before this moment".into()),
            HexSource::Captured { .. } if self.leaving_out_kept => {
                return Err("saved with X, so it is left out of a saved screen".into());
            }
            HexSource::Captured { ts, capture } => (ts, capture),
        };
        let at = &capture.label;
        match capture.read(addr, len as u64) {
            Err(Missing::Outside) => return Err(format!("not part of what was saved at {at}")),
            Err(Missing::Unmapped) => return Err(format!("not mapped at {at}")),
            Err(Missing::Page(state)) => return Err(format!("{} at {at}, so it was not saved", state.describe())),
            Ok(_) | Err(Missing::NotHeld) => {}
        }
        let held = self.player.as_mut().map(|p| p.capture(ts));
        let full = match held {
            Some(Ok(Some(full))) => full,
            Some(Ok(None)) => return Err(format!("the rewind buffer no longer has the contents saved at {at}")),
            Some(Err(e)) => return Err(format!("could not read the contents saved at {at}: {e:#}")),
            None => return Err("there is no recording to read from".into()),
        };
        match full.read(addr, len as u64) {
            Ok(bytes) if bytes.len() == len => Ok(bytes.to_vec()),
            Ok(_) | Err(_) => Err(format!("{} at {at}, so it was not saved", PageCopy::Unreadable.describe())),
        }
    }

    /// `len` bytes at `addr`, within one page, of a core file: reading it
    /// changes nothing, so what it holds is read whatever its page was.
    fn read_core(&self, addr: u64, len: usize) -> Result<Vec<u8>, String> {
        let memory = self.memory.as_deref().ok_or("memlive has no access to memory contents in this session")?;
        let mut buf = vec![0; len];
        match memory.read(addr, &mut buf) {
            Ok(n) if n == len => Ok(buf),
            _ => Err(self.core.as_ref().map_or_else(String::new, |c| c.why_not_known(addr))),
        }
    }

    /// The site of a block with call stack `stack` as a name, to follow its
    /// size ("24 B make_name"): a core file knows no block's, and says only
    /// that it is one.
    pub fn block_site(&self, stack: mlv_core::heap::StackId) -> String {
        match self.core {
            Some(_) if stack == mlv_core::heap::WALKED => "block".into(),
            _ => short_name(&site_name(self.view().heap(), stack)).to_string(),
        }
    }

    /// Where a pointer to `value` points: its address, and the block that
    /// holds that byte, by its size and site and the byte's offset in it
    /// ("24 B make_name +0x8"), or else the mapping, by its name and the
    /// offset. `None` for a value that points into no mapping.
    pub fn pointer_target(&self, value: u64) -> Option<(String, String)> {
        let view = self.view();
        let vma = view.vma_at(value).filter(|_| value != 0)?;
        let target = format!("{value:#x}");
        let heap = view.heap();
        Some(match heap.at(value) {
            Some((block, al)) => {
                let site = self.block_site(al.stack);
                (target, format!("{} {site} +{:#x}", format_size(al.size), value - block))
            }
            None => (target, format!("{} +{:#x}", vma.display_name(), value - vma.start)),
        })
    }

    /// Follows the pointer in the word that holds the hex cursor, if it
    /// points into a mapping, to the very byte it names.
    fn follow_pointer(&mut self) {
        match self.hex_word() {
            Ok(v) => match self.pointer_target(v) {
                Some((target, what)) => {
                    self.trail.went(Jump::Place);
                    self.hex_jump(v, true);
                    self.set_status(format!("followed {target} to {what} (Backspace: go back)"));
                }
                None => self.set_status(format!("{v:#x} does not point into any mapping")),
            },
            Err(e) => self.set_status(e),
        }
    }

    /// Keys of the hex view. Returns false for keys it does not handle.
    /// The cursor moves by a byte and a line, and with Shift eight times
    /// as far, as on the map: by a word of 8 bytes and 8 lines.
    pub(super) fn handle_hex_key(&mut self, key: KeyEvent) -> bool {
        let Some(hex) = self.hex.as_ref() else { return false };
        let page = hex.rows.saturating_sub(1).max(1) * HEX_ROW_BYTES;
        let cursor = hex.cursor;
        let step = |delta: i64| cursor.saturating_add_signed(delta);
        let times = if key.modifiers.contains(KeyModifiers::SHIFT) { 8 } else { 1 };
        let line = HEX_ROW_BYTES as i64;
        match key.code {
            KeyCode::Char('x') => self.close_hex(),
            KeyCode::Left | KeyCode::Char('h') => self.hex_jump(step(-times), false),
            KeyCode::Right | KeyCode::Char('l') => self.hex_jump(step(times), false),
            KeyCode::Up | KeyCode::Char('k') => self.hex_jump(step(-line * times), false),
            KeyCode::Down | KeyCode::Char('j') => self.hex_jump(step(line * times), false),
            KeyCode::Char('H') => self.hex_jump(step(-8), false),
            KeyCode::Char('L') => self.hex_jump(step(8), false),
            KeyCode::Char('K') => self.hex_jump(step(-line * 8), false),
            KeyCode::Char('J') => self.hex_jump(step(line * 8), false),
            KeyCode::PageUp => self.hex_jump(step(-(page as i64)), false),
            KeyCode::PageDown => self.hex_jump(step(page as i64), false),
            KeyCode::Char('f') | KeyCode::Enter => self.follow_pointer(),
            KeyCode::Backspace => {
                let back = self.hex.as_mut().and_then(|h| h.back.pop());
                match back {
                    Some(addr) => self.hex_jump(addr, false),
                    None => self.set_status("there is no previous position"),
                }
            }
            _ => {
                // The map's keys go on from here.
                (self.grid.cursor, self.grid.aim) = (Some(self.geometry().cell_base(cursor)), Some(cursor));
                return false;
            }
        }
        true
    }
}

/// Reads `len` bytes at `addr` (within one page) if the page is known to be
/// resident. Pages that are not resident are not read, because reading
/// would make the kernel fault them in (or swap them in).
pub fn read_resident(
    model: &Model,
    memory: Option<&dyn MemoryReader>,
    addr: u64,
    len: usize,
) -> Result<Vec<u8>, String> {
    let memory = memory.ok_or("memlive has no access to memory contents in this session")?;
    match model.residency().page(addr) {
        None => return Err("page not scanned yet".into()),
        Some(f) if !f.has(PageFlags::PRESENT) => {
            return Err(if f.has(PageFlags::GUARD) {
                "guard page (the program crashes if it touches this page)".into()
            } else if f.has(PageFlags::SWAPPED) {
                "page is swapped out (not read, to avoid swapping it in)".into()
            } else {
                "page is not in RAM (never used)".into()
            });
        }
        Some(_) => {}
    }
    let mut buf = vec![0; len];
    let n = memory.read(addr, &mut buf)?;
    if n < len {
        return Err("address not readable".into());
    }
    Ok(buf)
}
