//! The hex view, which takes the grid's place on the Map tab.

use mlv_core::pages::PAGE_SIZE;
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Span;
use ratatui::widgets::Block;

use crate::app::{App, HEX_ROW_BYTES, HexSource};
use crate::paint::Seen;
use crate::palette::{Hue, kind_rgb, to_color};
use crate::ui::{cursor_style, dim, faint};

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
    // One read per visible page per frame: of pages in RAM in the present,
    // of the capture shown in the past.
    let mut pages: std::collections::HashMap<u64, Result<Vec<u8>, String>> = std::collections::HashMap::new();
    for i in 0..rows {
        let page = (hex.top + i * HEX_ROW_BYTES) & !(PAGE_SIZE - 1);
        if !pages.contains_key(&page) && app.view().vma_at(hex.top + i * HEX_ROW_BYTES).is_some() {
            let read = app.hex_read(page, PAGE_SIZE as usize);
            pages.insert(page, read);
        }
    }
    let footer = match app.hex_word() {
        Ok(v) => {
            let target = app
                .view()
                .vma_at(v)
                .map(|t| format!("  → {} +{:#x}", t.display_name(), v - t.start))
                .unwrap_or_default();
            format!("{:#x}: u64 {v}  i64 {}  f64 {:e}  hex {v:#x}{target}", hex.cursor, v as i64, f64::from_bits(v))
        }
        Err(e) => format!("{:#x}: {e}", hex.cursor),
    };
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
        if app.view().vma_at(addr).is_none() {
            put(x0, sy, "unmapped", faint());
            continue;
        }
        let Some(data) = pages.get(&page) else { continue };
        match data {
            Ok(bytes) => {
                let off = (addr - page) as usize;
                let line = &bytes[off..off + HEX_ROW_BYTES as usize];
                for word in 0..2 {
                    let w_addr = addr + word * 8;
                    let w = &line[word as usize * 8..word as usize * 8 + 8];
                    let value = u64::from_le_bytes(w.try_into().expect("8 bytes"));
                    // A value that points into a mapping is probably a pointer:
                    // color it like its target and underline it.
                    let mut style = match app.view().vma_at(value) {
                        Some(t) if value != 0 => {
                            *seen.hues.entry(Hue::Kind(t.kind)).or_default() += 1;
                            Style::new().fg(to_color(kind_rgb(t.kind), truecolor)).add_modifier(Modifier::UNDERLINED)
                        }
                        _ if value == 0 => faint(),
                        _ => Style::new(),
                    };
                    if w_addr == hex.cursor {
                        style = cursor_style(truecolor);
                    }
                    let text = w.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ");
                    put(x0 + word as u16 * 25, sy, &text, style);
                }
                let ascii: String =
                    line.iter().map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { '.' }).collect();
                put(x0 + 51, sy, &format!("|{ascii}|"), dim());
            }
            Err(msg) => {
                put(x0, sy, "·· ".repeat(8).trim_end(), faint());
                put(x0 + 25, sy, "·· ".repeat(8).trim_end(), faint());
                if last_note_page != Some(page) {
                    put(x0 + 51, sy, msg.as_str(), dim());
                    last_note_page = Some(page);
                }
                if hex.cursor >= addr && hex.cursor < addr + HEX_ROW_BYTES {
                    put(x0 + ((hex.cursor - addr) / 8) as u16 * 25, sy, "▒▒", Style::new().fg(Color::White));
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
