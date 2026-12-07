//! The hex view, which takes the grid's place on the Map tab.
//!
//! Each byte is drawn as the map would draw it as a cell of one byte, in
//! the color mode of the map:
//!
//! - A byte of a live block has the block's color behind it, darkened so
//!   that its digits read. The space between two bytes of one block has it
//!   too, so that a block reads as one band.
//! - glibc's chunk headers are dimmed (`crate::chunks`).
//! - A word that points into a mapping is underlined, in the color of the
//!   byte it points to: `f` follows it.

use std::collections::HashMap;
use std::collections::hash_map::Entry;

use mlv_core::cells::{CellSummary, summarize_row};
use mlv_core::layout::Geometry;
use mlv_core::pages::PAGE_SIZE;
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Span;
use ratatui::widgets::Block;

use crate::app::{App, HEX_ROW_BYTES, HexSource};
use crate::chunks;
use crate::paint::{Painter, Seen};
use crate::palette::{Hue, darken, to_color};
use crate::ui::{cursor_style, dim, faint};

/// The lightness of the color behind a block's bytes, as a share of the
/// color's own: dark enough for the digits on it to read.
const BEHIND: f64 = 0.45;

/// Columns the hex view needs to show its lines whole: its borders, the
/// address, sixteen bytes and their text.
pub(super) const HEX_VIEW_WIDTH: u16 = 89;

pub(super) fn draw_hex(f: &mut Frame, area: Rect, app: &mut App) -> Seen {
    let mut seen = Seen { hex: true, ..Seen::default() };
    // The block's size does not depend on its title.
    let inner = Block::bordered().inner(area);
    let rows = inner.height.saturating_sub(2) as u64;
    app.hex_set_rows(rows.max(1));
    let Some(hex) = app.hex.clone() else { return seen };
    // In the past, the contents kept at a mark, named where they cannot be
    // missed.
    let source = app.hex_source();
    let title_style = match source {
        HexSource::Present => faint(),
        _ => Style::new().fg(Color::Yellow),
    };
    let title = match source {
        HexSource::Present => {
            " memory · hjkl move · f follow pointer · Backspace back · g address · x close ".to_string()
        }
        HexSource::Captured { ts, capture } => {
            let before = app.playhead().saturating_sub(ts) as f64 / 1e9;
            let when =
                if before < 0.001 { "this moment".to_string() } else { format!("{before:.3}s before this moment") };
            format!(
                " memory kept at {} (+{:.3}s, {when}) · hjkl move · f follow pointer · x close ",
                capture.label,
                app.timeline.rel(ts)
            )
        }
        HexSource::NotCaptured => " memory · nothing kept here up to this moment · x close ".to_string(),
    };
    let block = Block::bordered().title(Span::styled(title, title_style)).border_style(faint());
    f.render_widget(block, area);
    // One read per page per frame: of pages in RAM in the present, of the
    // capture shown in the past. The pages of the lines shown, and those
    // of the size words of chunks reaching into them.
    let bottom = hex.top + rows * HEX_ROW_BYTES;
    let mut wanted: Vec<u64> = (0..rows)
        .map(|i| hex.top + i * HEX_ROW_BYTES)
        .filter(|a| app.view().vma_at(*a).is_some())
        .map(|a| a - a % PAGE_SIZE)
        .collect();
    wanted.extend(chunks::header_pages(app.view().heap(), hex.top, bottom));
    let mut pages: HashMap<u64, Result<Vec<u8>, String>> = HashMap::new();
    for page in wanted {
        if let Entry::Vacant(e) = pages.entry(page) {
            e.insert(app.hex_read(page, PAGE_SIZE as usize));
        }
    }
    let footer = match app.hex_word() {
        Ok(v) => {
            let target = app
                .view()
                .vma_at(v)
                .map(|t| format!("  → {} +{:#x}", t.display_name(), v - t.start))
                .unwrap_or_default();
            let word = hex.cursor & !7;
            format!("{word:#x}: u64 {v}  i64 {}  f64 {:e}  hex {v:#x}{target}", v as i64, f64::from_bits(v))
        }
        Err(e) => format!("{:#x}: {e}", hex.cursor),
    };
    let app = &*app;
    let view = app.view();
    let word = |addr: u64| {
        let page = addr - addr % PAGE_SIZE;
        let off = (addr - page) as usize;
        let bytes = pages.get(&page)?.as_ref().ok()?.get(off..off + 8)?;
        Some(u64::from_le_bytes(bytes.try_into().ok()?))
    };
    let headers = chunks::chunk_headers(view, hex.top, bottom, word);
    let mut colors = Colors { painter: Painter::with_cells_of(app, 1), cells: Vec::new(), behind: HashMap::new() };
    let truecolor = app.truecolor;
    let buf = f.buffer_mut();
    // Everything within the view: on a narrow screen, the ASCII column
    // would run on into the inspector.
    let right = inner.right();
    let mut put = |x: u16, y: u16, text: &str, style: Style| {
        if x < right {
            buf.set_stringn(x, y, text, (right - x) as usize, style);
        }
    };
    let mut last_note_page = None;
    for i in 0..rows {
        let addr = hex.top + i * HEX_ROW_BYTES;
        let sy = inner.y + i as u16;
        let page = addr - addr % PAGE_SIZE;
        put(inner.x, sy, &format!("{addr:016x}"), dim());
        let x0 = inner.x + 18;
        if view.vma_at(addr).is_none() {
            put(x0, sy, "unmapped", faint());
            continue;
        }
        let Some(data) = pages.get(&page) else { continue };
        match data {
            Ok(bytes) => {
                let off = (addr - page) as usize;
                let line = &bytes[off..off + HEX_ROW_BYTES as usize];
                let behind = colors.behind_line(app, addr, truecolor, &mut seen);
                // Two bytes side by side share the color behind them, and
                // the space between them, while they are of one block.
                let joined: [bool; 15] =
                    std::array::from_fn(|b| behind[b].is_some() && behind[b + 1] == behind[b] && colors.same_block(b));
                for w in 0..2 {
                    let w_addr = addr + w as u64 * 8;
                    let bytes = &line[w * 8..w * 8 + 8];
                    let value = u64::from_le_bytes(bytes.try_into().expect("8 bytes"));
                    let text = if headers.binary_search(&w_addr).is_ok() {
                        seen.chunk_headers = true;
                        dim()
                    } else if value != 0 && view.vma_at(value).is_some() {
                        // Probably a pointer: in the color of what it
                        // points to, underlined.
                        let style = Style::new().add_modifier(Modifier::UNDERLINED);
                        match colors.target(app, value, truecolor, &mut seen) {
                            Some(color) => style.fg(color),
                            None => style,
                        }
                    } else if value == 0 {
                        faint()
                    } else {
                        Style::new()
                    };
                    let on_block = |b: usize| match behind[b] {
                        // Faint zeros would vanish into the color.
                        Some(bg) if value == 0 => dim().bg(bg),
                        Some(bg) => text.bg(bg),
                        None => text,
                    };
                    for (j, byte) in bytes.iter().enumerate() {
                        let b = w * 8 + j;
                        let x = x0 + w as u16 * 25 + j as u16 * 3;
                        let style = if addr + b as u64 == hex.cursor { cursor_style(truecolor) } else { on_block(b) };
                        put(x, sy, &format!("{byte:02x}"), style);
                        if j < 7 {
                            put(x + 2, sy, " ", if joined[b] { on_block(b) } else { text });
                        }
                    }
                }
                if joined[7] {
                    put(x0 + 23, sy, "  ", Style::new().bg(behind[7].expect("joined")));
                }
                put(x0 + 51, sy, "|", dim());
                for (b, &byte) in line.iter().enumerate() {
                    let ch = if byte.is_ascii_graphic() || byte == b' ' { byte as char } else { '.' };
                    let style = match behind[b] {
                        _ if addr + b as u64 == hex.cursor => cursor_style(truecolor),
                        Some(bg) => dim().bg(bg),
                        None => dim(),
                    };
                    put(x0 + 52 + b as u16, sy, ch.encode_utf8(&mut [0; 4]), style);
                }
                put(x0 + 68, sy, "|", dim());
            }
            Err(msg) => {
                put(x0, sy, "·· ".repeat(8).trim_end(), faint());
                put(x0 + 25, sy, "·· ".repeat(8).trim_end(), faint());
                if last_note_page != Some(page) {
                    put(x0 + 51, sy, msg.as_str(), dim());
                    last_note_page = Some(page);
                }
                if hex.cursor >= addr && hex.cursor < addr + HEX_ROW_BYTES {
                    let off = (hex.cursor - addr) as u16;
                    put(x0 + off / 8 * 25 + off % 8 * 3, sy, "▒▒", Style::new().fg(Color::White));
                }
            }
        }
    }
    // On the last row inside the border. A view too low to have a row
    // inside shows none: that row would lie outside it, and outside the
    // screen when the terminal has no row (3 cells by 0 found it).
    if inner.height > 0 {
        buf.set_stringn(inner.x, inner.bottom() - 1, footer, inner.width as usize, Style::new().fg(Color::Yellow));
    }
    seen
}

/// The colors of the hex view's bytes, as the map colors cells of one byte.
struct Colors<'a> {
    painter: Painter<'a>,
    /// The cells of the line drawn last.
    cells: Vec<CellSummary>,
    /// The colors behind blocks, by the color they darken: each is
    /// computed once per frame.
    behind: HashMap<(u8, u8, u8), Color>,
}

impl Colors<'_> {
    /// The color behind each byte of the line at `addr`: that of its block,
    /// darkened; none for a byte outside blocks. Records the hues drawn.
    fn behind_line(&mut self, app: &App, addr: u64, truecolor: bool, seen: &mut Seen) -> [Option<Color>; 16] {
        let painter = &self.painter;
        let geom = Geometry::new(1, HEX_ROW_BYTES);
        summarize_row(app.view(), addr, geom, |v| painter.class_of(v), |v| painter.is_allocator(v), &mut self.cells);
        let mut behind = [None; 16];
        for (b, cell) in self.cells.iter().enumerate() {
            let Some(look) = self.painter.look(addr + b as u64, cell) else { continue };
            // Memory a traced call mapped is colored by its site, as a
            // block is: the map does so in the site mode.
            if cell.heap.allocated == 0 && !matches!(look.hue, Hue::Site { .. }) {
                continue;
            }
            let color = *self.behind.entry(look.base).or_insert_with(|| to_color(darken(look.base, BEHIND), truecolor));
            behind[b] = Some(color);
            *seen.hues.entry(look.hue).or_default() += 1;
        }
        behind
    }

    /// Whether the bytes `b` and `b + 1` of the line drawn last are of
    /// one block.
    fn same_block(&self, b: usize) -> bool {
        self.cells[b].block == self.cells[b + 1].block
    }

    /// The color a pointer to `target` is drawn in: that of the byte it
    /// points to, unless the map leaves that byte without one. Records the
    /// hue drawn.
    fn target(&mut self, app: &App, target: u64, truecolor: bool, seen: &mut Seen) -> Option<Color> {
        let painter = &self.painter;
        let mut cell = Vec::with_capacity(1);
        let geom = Geometry::new(1, 1);
        summarize_row(app.view(), target, geom, |v| painter.class_of(v), |v| painter.is_allocator(v), &mut cell);
        let look = self.painter.look(target, cell.first()?)?;
        if matches!(look.hue, Hue::NoBlock | Hue::NotTracked) {
            return None;
        }
        let color = to_color(look.base, truecolor);
        *seen.hues.entry(look.hue).or_default() += 1;
        Some(color)
    }
}
