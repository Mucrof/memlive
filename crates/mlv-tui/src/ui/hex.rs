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
//! - Bytes of the contents that `/` looked for are black on gray.

use std::collections::HashMap;
use std::collections::hash_map::Entry;

use mlv_core::cells::{CellSummary, summarize_row};
use mlv_core::layout::Geometry;
use mlv_core::pages::PAGE_SIZE;
use mlv_core::search::Pattern;
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Block;

use crate::app::{App, HEX_ROW_BYTES, HexSource};
use crate::chunks;
use crate::paint::{CURSOR_BYTES, Painter, Seen};
use crate::palette::{Hue, darken, to_color};
use crate::spots::Spot;
use crate::ui::fit::{drop_to_fit, first_parts, wrapped};
use crate::ui::{MIN_WIDTH_FOR_INSPECTOR, addr_text, clip, cursor_style, dim, faint};

/// The lightness of the color behind a block's bytes, as a share of the
/// color's own: dark enough for the digits on it to read.
const BEHIND: f64 = 0.45;

/// Where a line has its parts: the address from its first column on, the
/// sixteen bytes, and their text.
struct LineLayout {
    /// Digits of the address.
    digits: usize,
    /// The column of the first byte.
    bytes: u16,
    /// The column of the text's first character.
    text: u16,
    /// Whether the text stands between bars.
    bars: bool,
}

/// The columns sixteen bytes take: two digits each, a space between two, and
/// one more between the two words of eight.
const BYTES_WIDTH: u16 = 16 * 3;

/// A line with room between its parts, and with none to spare: the
/// addresses of a program take twelve digits (see [`addr_text`]).
const ROOMY: LineLayout = LineLayout { digits: 16, bytes: 18, text: 18 + BYTES_WIDTH + 4, bars: true };
const CLOSE: LineLayout = LineLayout { digits: 12, bytes: 13, text: 13 + BYTES_WIDTH + 1, bars: false };

/// Columns the hex view takes to show its lines whole, its borders included:
/// laid out with room between their parts, and closed up.
pub(super) const ROOMY_WIDTH: u16 = 2 + ROOMY.text + 16 + 1;
pub(super) const CLOSE_WIDTH: u16 = 2 + CLOSE.text + 16;

impl LineLayout {
    /// That of a view `width` columns wide, its borders included.
    fn of(width: u16) -> LineLayout {
        if width >= ROOMY_WIDTH { ROOMY } else { CLOSE }
    }

    /// The column where the digits of byte `b` of a line begin.
    fn digits_of(&self, b: u16) -> u16 {
        self.bytes + b / 8 * 25 + b % 8 * 3
    }
}

/// Has a click on a byte of the hex view in `area`, or on its character, find
/// it. Not as the bytes are drawn: a frame can copy the view from the one
/// before.
pub(super) fn note_bytes(app: &App, area: Rect) {
    let Some(hex) = &app.hex else { return };
    let inner = Block::bordered().inner(area);
    let (layout, lines) = (LineLayout::of(area.width), inner.height.saturating_sub(2));
    for b in 0..HEX_ROW_BYTES as u16 {
        for (x, width) in [(layout.digits_of(b), 2), (layout.text + b, 1)] {
            let column = Rect { x: inner.x + x, y: inner.y, width, height: lines };
            app.note(column.intersection(inner), Spot::Byte(hex.top.saturating_add(b.into())));
        }
    }
}

/// How often the bytes of the program are read again while the hex view
/// shows them: four times a second.
const REREAD: std::time::Duration = std::time::Duration::from_millis(250);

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
    let present = matches!(source, HexSource::Present);
    let title_style = match source {
        HexSource::Present => faint(),
        _ => Style::new().fg(Color::Yellow),
    };
    let title = match source {
        HexSource::Present if app.core.is_some() => {
            " memory in the core file · hjkl move · f follow pointer · Backspace back · g go to · x close ".to_string()
        }
        HexSource::Present => {
            " memory · hjkl move · f follow pointer · Backspace back · g go to · x close ".to_string()
        }
        HexSource::Captured { ts, capture } => {
            let before = app.playhead().saturating_sub(ts) as f64 / 1e9;
            let when = if before < 0.001 { "now".to_string() } else { format!("{before:.3}s earlier") };
            format!(
                " memory saved at {} (+{:.3}s, {when}) · hjkl move · f follow pointer · x close ",
                capture.label,
                app.timeline.rel(ts)
            )
        }
        HexSource::NotCaptured => " memory · nothing was saved here before this moment · x close ".to_string(),
    };
    // A core file's title is longer than the bytes are wide at 120 columns.
    let title = match f.area().width < MIN_WIDTH_FOR_INSPECTOR || app.core.is_some() {
        true => first_parts(&title, inner.width as usize).to_string(),
        false => title,
    };
    let block = Block::bordered().title(Span::styled(title, title_style)).border_style(faint());
    f.render_widget(block, area);
    // The program's bytes change without an event saying so: while they are
    // read from the program, they are read again a few times a second.
    if present && app.memory.is_some() && app.core.is_none() && app.live().exited().is_none() {
        app.redraw_by(std::time::Instant::now() + REREAD);
    }
    // One read per page per frame: of pages in RAM in the present, of the
    // capture shown in the past. The pages of the lines shown, those of
    // the size words of chunks reaching into them, and the page after the
    // cursor's, where a string under the cursor may go on.
    let bottom = hex.top + rows * HEX_ROW_BYTES;
    let mut wanted: Vec<u64> = (0..rows)
        .map(|i| hex.top + i * HEX_ROW_BYTES)
        .filter(|a| app.view().vma_at(*a).is_some())
        .map(|a| a - a % PAGE_SIZE)
        .collect();
    wanted.extend(chunks::header_pages(app.view().heap(), hex.top, bottom));
    let last = hex.cursor.saturating_add(CURSOR_BYTES - 1);
    wanted.push(last - last % PAGE_SIZE);
    // What `/` looked for may begin above the lines shown, or end below.
    let looked_for = app.marked_contents().map(|found| found.pattern().clone());
    if let Some(what) = &looked_for {
        let around = what.longest() as u64 - 1;
        let ends = [hex.top.saturating_sub(around), bottom.saturating_add(around) - 1].map(|a| a - a % PAGE_SIZE);
        wanted.extend(ends.into_iter().filter(|a| app.view().vma_at(*a).is_some()));
    }
    let mut pages: HashMap<u64, Result<Vec<u8>, String>> = HashMap::new();
    for page in wanted {
        if let Entry::Vacant(e) = pages.entry(page) {
            e.insert(app.hex_read(page, PAGE_SIZE as usize));
        }
    }
    let under = app.hex_word();
    seen.hex_word = under.as_ref().ok().copied();
    let app = &*app;
    let layout = LineLayout::of(area.width);
    // Why bytes are missing, by the row it is written on in their place.
    let missing: Vec<Option<&str>> = (0..rows)
        .map(|i| hex.top + i * HEX_ROW_BYTES)
        .map(|a| app.view().vma_at(a).and_then(|_| pages.get(&(a - a % PAGE_SIZE))?.as_ref().err()).map(String::as_str))
        .collect();
    let reasons = reasons(&missing, inner.width.saturating_sub(layout.bytes).into());
    let room = inner.width as usize;
    // The word `f` follows: where it points, else its value.
    let at = hex.cursor & !7;
    let mut footer = match under {
        Ok(v) => match app.pointer_target(v) {
            Some((target, what)) => vec![(0, format!("{at:#x} → {target} {what}")), (1, "  (f: follow)".into())],
            None => vec![
                (0, format!("{at:#x}: u64 {v}")),
                (3, format!("  i64 {}", v as i64)),
                (2, format!("  f64 {}", float(v))),
                (1, format!("  hex {v:#x}")),
            ],
        },
        Err(e) => {
            let (at, row) = (format!("{:#x}", hex.cursor), hex.cursor.saturating_sub(hex.top) / HEX_ROW_BYTES);
            let whole = format!("{at}: {e}");
            // One too long for this row stands above it, on as many rows as it takes.
            let is_above = reasons.get(row as usize).is_some_and(|reason| reason.is_whole);
            vec![(0, if whole.chars().count() > room && is_above { at } else { whole })]
        }
    };
    drop_to_fit(&mut footer, room, |parts| parts.iter().map(|(_, text)| text.chars().count()).sum());
    let footer = clip(&footer.into_iter().map(|(_, text)| text).collect::<String>(), room);
    let view = app.view();
    let word = |addr: u64| {
        let page = addr - addr % PAGE_SIZE;
        let off = (addr - page) as usize;
        let bytes = pages.get(&page)?.as_ref().ok()?.get(off..off + 8)?;
        Some(u64::from_le_bytes(bytes.try_into().ok()?))
    };
    let headers = chunks::chunk_headers(view, hex.top, bottom, word);
    let found = looked_for.map_or(Vec::new(), |what| parts_of(&what, &pages));
    let is_found = |addr: u64| {
        let i = found.partition_point(|&(_, end)| end <= addr);
        found.get(i).is_some_and(|&(start, _)| start <= addr)
    };
    seen.hex_bytes = bytes_from(&pages, hex.cursor, CURSOR_BYTES);
    let mut colors = Colors { painter: Painter::with_cells_of(app, 1), cells: Vec::new(), behind: HashMap::new() };
    let truecolor = app.truecolor;
    let buf = f.buffer_mut();
    // Everything within the view: on a narrow screen, the text would run on
    // into the inspector.
    let right = inner.right();
    let mut put = |x: u16, y: u16, text: &str, style: Style| {
        if x < right {
            buf.set_stringn(x, y, text, (right - x) as usize, style);
        }
    };
    for i in 0..rows {
        let addr = hex.top + i * HEX_ROW_BYTES;
        let sy = inner.y + i as u16;
        let page = addr - addr % PAGE_SIZE;
        put(inner.x, sy, &addr_text(addr, layout.digits), dim());
        let (x0, text_x) = (inner.x + layout.bytes, inner.x + layout.text);
        if view.vma_at(addr).is_none() {
            put(x0, sy, app.unmapped(), faint());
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
                let hits: [bool; 16] = std::array::from_fn(|b| is_found(addr + b as u64));
                seen.hits |= hits.contains(&true);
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
                        let x = inner.x + layout.digits_of(b as u16);
                        let style = match () {
                            _ if addr + b as u64 == hex.cursor => cursor_style(truecolor),
                            _ if hits[b] => text.patch(hit_style()),
                            _ => on_block(b),
                        };
                        put(x, sy, &format!("{byte:02x}"), style);
                        if j < 7 {
                            let between = match () {
                                _ if hits[b] && hits[b + 1] => text.patch(hit_style()),
                                _ if joined[b] => on_block(b),
                                _ => text,
                            };
                            put(x + 2, sy, " ", between);
                        }
                    }
                }
                if hits[7] && hits[8] {
                    put(x0 + 23, sy, "  ", hit_style());
                } else if joined[7] {
                    put(x0 + 23, sy, "  ", Style::new().bg(behind[7].expect("joined")));
                }
                if layout.bars {
                    put(text_x - 1, sy, "|", dim());
                    put(text_x + 16, sy, "|", dim());
                }
                for (b, &byte) in line.iter().enumerate() {
                    let ch = if byte.is_ascii_graphic() || byte == b' ' { byte as char } else { '.' };
                    let style = match behind[b] {
                        _ if addr + b as u64 == hex.cursor => cursor_style(truecolor),
                        _ if hits[b] => hit_style(),
                        Some(bg) => dim().bg(bg),
                        None => dim(),
                    };
                    put(text_x + b as u16, sy, ch.encode_utf8(&mut [0; 4]), style);
                }
            }
            Err(_) => {
                let words = reasons.get(i as usize).and_then(|reason| reason.line.as_deref());
                match words {
                    Some(words) => put(x0, sy, words, Style::new()),
                    None => {
                        put(x0, sy, "·· ".repeat(8).trim_end(), faint());
                        put(x0 + 25, sy, "·· ".repeat(8).trim_end(), faint());
                    }
                }
                if hex.cursor >= addr && hex.cursor < addr + HEX_ROW_BYTES {
                    let column = layout.digits_of((hex.cursor - addr) as u16);
                    let x = inner.x + column;
                    match words {
                        // The words stay readable under the cursor.
                        Some(words) => {
                            let under =
                                words.chars().chain(std::iter::repeat(' ')).skip((column - layout.bytes).into());
                            put(x, sy, &under.take(2).collect::<String>(), cursor_style(truecolor));
                        }
                        None => put(x, sy, "▒▒", Style::new().fg(Color::White)),
                    }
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

/// What a row whose bytes are missing shows of the reason.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Reason {
    /// The part of it that stands on this row.
    line: Option<String>,
    /// All of it stands on this row and those around it.
    is_whole: bool,
}

/// Why bytes are missing (`missing`, by row), in lines of at most `width` columns. Rows
/// one after the other with the same reason tell it once. It starts on the second
/// of them if there is room, as the first is often the cursor's.
fn reasons(missing: &[Option<&str>], width: usize) -> Vec<Reason> {
    let mut rows = Vec::with_capacity(missing.len());
    for same in missing.chunk_by(|a, b| a == b) {
        let Some(why) = same[0] else {
            rows.extend(same.iter().map(|_| Reason::default()));
            continue;
        };
        let mut lines: Vec<String> = wrapped(Line::raw(why.to_string()), width).iter().map(Line::to_string).collect();
        let is_whole = lines.len() <= same.len();
        if !is_whole {
            let rest = lines.split_off(same.len() - 1).join(" ");
            lines.push(clip(&rest, width));
        }
        let first = usize::from(lines.len() < same.len());
        let mut lines = lines.into_iter();
        rows.extend((0..same.len()).map(|i| Reason { line: (i >= first).then(|| lines.next()).flatten(), is_whole }));
    }
    rows
}

/// Bytes that `/` looked for: as a pager shows them, in no color that a block
/// has.
pub(crate) fn hit_style() -> Style {
    Style::new().fg(Color::Black).bg(Color::Gray)
}

/// Which of the bytes read are part of `what`, as ranges in address order.
fn parts_of(what: &Pattern, pages: &HashMap<u64, Result<Vec<u8>, String>>) -> Vec<(u64, u64)> {
    let mut read: Vec<(u64, &Vec<u8>)> = pages.iter().filter_map(|(at, b)| Some((*at, b.as_ref().ok()?))).collect();
    read.sort_unstable_by_key(|r| r.0);
    let mut out = Vec::new();
    for pages in read.chunk_by(|a, b| a.0 + PAGE_SIZE == b.0) {
        let bytes: Vec<u8> = pages.iter().flat_map(|(_, bytes)| bytes.iter().copied()).collect();
        out.extend(what.covers(pages[0].0, &bytes));
    }
    out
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

/// Up to `len` bytes from `addr` on, from the pages read: as many as can
/// be read without a gap.
fn bytes_from(pages: &HashMap<u64, Result<Vec<u8>, String>>, addr: u64, len: u64) -> Vec<u8> {
    let mut out = Vec::new();
    let mut at = addr;
    while (out.len() as u64) < len {
        let page = at - at % PAGE_SIZE;
        let Some(Ok(bytes)) = pages.get(&page) else { break };
        let from = (at - page) as usize;
        let take = (len - out.len() as u64).min(PAGE_SIZE - (at - page)) as usize;
        out.extend_from_slice(&bytes[from..from + take]);
        let Some(next) = at.checked_add(take as u64) else { break };
        at = next;
    }
    out
}

/// A double, in the shortest form that reads it back: in full between a
/// millionth and a quadrillion, where that is short, else with an exponent.
pub(super) fn float(bits: u64) -> String {
    let x = f64::from_bits(bits);
    if x == 0.0 || !x.is_finite() || (1e-6..1e15).contains(&x.abs()) { format!("{x}") } else { format!("{x:e}") }
}

/// The C string at the start of `bytes`, quoted as C writes strings: up to
/// the zero that ends it, with `\n`, `\t`, `\r`, quotes and backslashes
/// escaped and other control bytes as `\x` and their value; bytes that are
/// not UTF-8 as `\x` too. "…" follows when no zero ends it within `bytes`.
pub(super) fn c_string(bytes: &[u8]) -> String {
    let (text, ended) = match bytes.iter().position(|&b| b == 0) {
        Some(n) => (&bytes[..n], true),
        None => (bytes, false),
    };
    let mut out = String::from("\"");
    match std::str::from_utf8(text) {
        Ok(s) => s.chars().for_each(|c| escaped(&mut out, c)),
        Err(_) => {
            for &b in text {
                if b.is_ascii() {
                    escaped(&mut out, b as char);
                } else {
                    out.push_str(&format!("\\x{b:02x}"));
                }
            }
        }
    }
    out.push('"');
    if !ended {
        out.push('…');
    }
    out
}

/// Adds `c` to `out` as a C string holds it.
fn escaped(out: &mut String, c: char) {
    match c {
        '\n' => out.push_str("\\n"),
        '\t' => out.push_str("\\t"),
        '\r' => out.push_str("\\r"),
        '"' | '\\' => {
            out.push('\\');
            out.push(c);
        }
        c if c.is_ascii_control() => out.push_str(&format!("\\x{:02x}", c as u32)),
        c if c.is_control() => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
        c => out.push(c),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_are_quoted_as_c_writes_them() {
        assert_eq!(c_string(b"record number 1\0junk"), "\"record number 1\"");
        assert_eq!(c_string(b"\0"), "\"\"");
        assert_eq!(c_string(b"a\tb\n\"q\"\\\x01\x7f\0"), r#""a\tb\n\"q\"\\\x01\x7f""#);
        assert_eq!(c_string("żółw\0".as_bytes()), "\"żółw\"", "UTF-8 text reads as it is");
        assert_eq!(c_string(b"\x90ab\0"), "\"\\x90ab\"", "other bytes are escaped");
        assert_eq!(c_string(b"no end"), "\"no end\"…");
    }

    /// Rows next to each other that miss their bytes for one reason tell it once.
    #[test]
    fn a_reason_takes_as_many_rows_as_it_needs() {
        let told = |missing: &[Option<&str>]| {
            let rows = reasons(missing, 12).into_iter();
            rows.map(|row| (row.line.unwrap_or_default(), row.is_whole)).collect::<Vec<_>>()
        };
        let why = Some("the page is not in RAM");
        let line = |text: &str, whole| (text.to_string(), whole);
        assert_eq!(
            told(&[why; 4]),
            [line("", true), line("the page is", true), line("not in RAM", true), line("", true)]
        );
        assert_eq!(told(&[None, why, why]), [line("", false), line("the page is", true), line("not in RAM", true)]);
        assert_eq!(
            told(&[why, Some("gone"), Some("gone")]),
            [line("the page is…", false), line("", true), line("gone", true)]
        );
        assert_eq!(told(&[]), []);
    }

    #[test]
    fn doubles_are_short() {
        assert_eq!(float(1.5f64.to_bits()), "1.5");
        assert_eq!(float(0.0f64.to_bits()), "0");
        assert_eq!(float(1e300f64.to_bits()), "1e300");
        assert_eq!(float(0x7f00_4000_0090), "6.8990857654882e-310");
    }
}
