//! What stands in for the inspector on a terminal too narrow for one beside
//! the map: two lines under the map. The first says where the cursor is, the
//! second what its cell looks like, which the cursor hides, and what it
//! holds. Over the hex view, they describe the byte under its cursor, and while
//! ripples spread, the second counts what they reached. Each line leaves out
//! whole parts where it has no room, and `e` shows the whole inspector.

use mlv_core::heap::WALKED;
use mlv_core::pages::PAGE_SIZE;
use mlv_core::units::{counted, format_size, format_size_short};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Style, Stylize};
use ratatui::text::Span;
use ratatui::widgets::Paragraph;

use crate::app::App;
use crate::heapview::{BLOCK_LIST_MAX_CELL, cell_blocks, error_summary, settled_errors, site_text};
use crate::legend;
use crate::paint::Seen;
use crate::palette::to_color;
use crate::ui::corefile::frames_in_short;
use crate::ui::fit::{Part, joined};
use crate::ui::inspector::{ERROR, little_endian, look_reasons, look_swatch, mostly, page_state, selection_totals};
use crate::ui::{CURSOR_RGB, clip, dim, mapping_name, named, names, ripples};

/// The rows the map keeps before the strip takes any: its borders, the ruler
/// and four rows of cells.
const MAP_ROWS: u16 = 7;

/// The most characters of a mapping's or a function's name.
const NAME: usize = 32;

/// The columns of a line that the functions and variables leave free: for an
/// address, what separates it from them, and the space at either end.
const BESIDE_NAMES: usize = 2 + 14 + 3;

/// The rows of the strip in a map tab `height` rows high.
pub(super) fn strip_rows(height: u16) -> u16 {
    height.saturating_sub(MAP_ROWS).min(2)
}

pub(super) fn draw_strip(f: &mut Frame, area: Rect, app: &App, seen: &Seen) {
    let width = area.width as usize;
    let parts = match (&app.hex, app.grid.cursor) {
        (Some(hex), _) => [byte_place(app, hex.cursor, width), byte_values(app, hex.cursor, seen)],
        (None, Some(cursor)) => {
            let (mut place, mut contents) = (cell_place(app, cursor, width), cell_contents(app, cursor, seen, width));
            // The cell takes one line then, by its address and what it holds.
            if let Some(ripple) = app.ripple_shown().filter(|_| app.selection.is_none()) {
                place.truncate(1);
                place.append(&mut contents);
                contents = ripples::parts(app, ripple);
            }
            [place, contents]
        }
        (None, None) => return,
    };
    let lines = parts.into_iter().filter_map(|parts| joined(" ", parts, width));
    f.render_widget(Paragraph::new(lines.collect::<Vec<_>>()), area);
}

/// A part that says `what` in plain words, after the `name` of what it is.
pub(super) fn part(rank: u8, name: &str, what: impl Into<String>) -> Part {
    let name = Span::styled(if name.is_empty() { String::new() } else { format!("{name} ") }, dim());
    (rank, vec![name, Span::raw(what.into())])
}

fn address(at: u64) -> Part {
    (0, vec![Span::raw(format!("{at:#x}")).bold()])
}

fn name_of(v: &mlv_core::Vma) -> String {
    clip(mapping_name(v, true), NAME)
}

/// Where the cell at `cursor` is: its address, the functions and variables
/// there, its mapping, and that one's size, its permissions, and how much of it
/// is in RAM, or of a core file's, how much is not known.
fn cell_place(app: &App, cursor: u64, width: usize) -> Vec<Part> {
    let view = app.view();
    let end = cursor.saturating_add(app.geometry().bytes_per_cell);
    let mut parts = vec![address(cursor)];
    parts.extend(named::part(app, cursor, end, width.saturating_sub(BESIDE_NAMES)));
    match view.vma_at(cursor).or_else(|| view.overlapping(cursor, end).next()) {
        Some(v) => {
            let more = match view.overlapping(cursor, end).count() {
                0 | 1 => String::new(),
                n => format!(" and {} more", n - 1),
            };
            parts.push(part(1, "", name_of(v) + &more));
            parts.push(part(2, "", format!("{} {}", format_size(v.len()), app.access_text(v))));
            let core = app.core.as_ref().and_then(|c| c.mapping(v.start));
            if let Some(m) = core.filter(|m| !m.no_access() && m.unknown() > 0) {
                parts.push(part(3, "", format!("{} not known", format_size_short(m.unknown()))));
            }
            let pages = view.residency().counts(v.start, v.end);
            if pages.known > 0 {
                parts.push(part(3, "", format!("{} in RAM", format_size_short(pages.resident() * PAGE_SIZE))));
            }
            parts.push(part(4, "", view.label_of(v)));
        }
        None => parts.push(part(1, "", format!("nothing is {} in this cell", app.mapped()))),
    }
    if app.cursor_fold().is_some() {
        parts.push(part(2, "", "folded (u: unfold)"));
    }
    parts
}

/// What the cell at `cursor` looks like and holds: the wrong free in it, if
/// there was one; else the selection's totals; else the cell's color, shade
/// and bar in words, and its blocks. Where nothing is mapped, what lies
/// before and after.
fn cell_contents(app: &App, cursor: u64, seen: &Seen, width: usize) -> Vec<Part> {
    let view = app.view();
    let heap = view.heap();
    let end = cursor.saturating_add(app.geometry().bytes_per_cell);
    if let Some(e) = settled_errors(heap, app.errors_now()).filter(|e| (cursor..end).contains(&e.addr)).last() {
        return vec![(0, vec![Span::styled(clip(&error_summary(e), width.saturating_sub(1)), ERROR)])];
    }
    if let Some((start, end)) = app.selected_range() {
        let mark = Style::new().fg(to_color(CURSOR_RGB, app.truecolor)).bold();
        let mut parts = vec![(0, vec![Span::styled("selected ", mark), Span::raw(format_size(end - start))])];
        let [mapped, in_ram, blocks] = selection_totals(app, start, end);
        for (rank, total) in [(1, mapped), (3, in_ram), (2, blocks)] {
            parts.extend(total.map(|total| part(rank, "", total)));
        }
        parts.push(part(4, "", "Z: fit, B: history, p: pointers into it"));
        return parts;
    }
    if app.shows_no_cell_at(cursor) {
        let why = format!("{}, so this view has no cell for it (U: whole address space)", app.left_out());
        return vec![part(0, "", why)];
    }
    let Some(look) = &seen.cursor else {
        let before = view.prev_vma(cursor).map(|v| (3, name_of(v), "ends", cursor.saturating_sub(v.end), "below"));
        let after = view.next_vma(cursor).map(|v| (2, name_of(v), "starts", v.start - cursor, "above"));
        let near = before.into_iter().chain(after);
        return near
            .map(|(rank, name, does, far, where_)| {
                part(rank, "", format!("{name} {does} {} {where_}", format_size(far)))
            })
            .collect();
    };
    let label = names::short(&legend::hue_label(app, &look.hue), NAME);
    let mut parts =
        vec![(0, vec![Span::styled("looks ", dim()), look_swatch(app, look), Span::raw(format!(" {label}"))])];
    let [contents, in_ram, fill] = look_reasons(app, look);
    for (rank, reason) in [(1, contents), (1, in_ram), (3, fill)] {
        parts.extend(reason.map(|reason| part(rank, "", reason)));
    }
    if let Some((name, which, functions)) = frames_in_short(app, cursor, end) {
        parts.push(part(1, name, clip(&which, NAME)));
        parts.extend(functions.map(|functions| part(2, "", functions)));
    }
    if heap.since_ns.is_none() {
        return parts;
    }
    if end - cursor <= BLOCK_LIST_MAX_CELL {
        let blocks = cell_blocks(heap, cursor, end);
        let picked = app.picked_block(cursor, &blocks);
        if let Some(b) = blocks.get(picked) {
            let which =
                if blocks.len() > 1 { format!("block {} of {} (i)", picked + 1, blocks.len()) } else { "block".into() };
            let mut what = format_size_short(b.size);
            // Who allocated it is in no core file.
            if app.core.is_none() || b.stack != WALKED {
                what += &format!(" {}", names::short(&site_text(heap, b.stack), NAME));
            }
            parts.push(part(2, &which, what));
        }
    } else {
        let s = heap.summary(cursor, end);
        if s.allocated > 0 {
            parts.push(part(2, "heap", format!("{} in {}", format_size_short(s.allocated), counted(s.count, "block"))));
            parts.extend(mostly(app, cursor, end).map(|who| part(4, "mostly", clip(&who, NAME + 6))));
        }
    }
    parts
}

/// Where the byte at `cursor` is: its address, the block, function or variable
/// that holds it, and its mapping.
fn byte_place(app: &App, cursor: u64, width: usize) -> Vec<Part> {
    let mut parts = vec![address(cursor)];
    parts.extend(named::part(app, cursor, cursor.saturating_add(1), width.saturating_sub(BESIDE_NAMES)));
    let in_block = app.view().heap().at(cursor).is_some();
    if let Some((_, what)) = app.pointer_target(cursor).filter(|_| in_block) {
        parts.push(part(1, "in", clip(&what, 2 * NAME)));
    }
    if let Some((name, whose, _)) = frames_in_short(app, cursor, cursor.saturating_add(1)) {
        parts.push(part(1, name, clip(&whose, NAME)));
    }
    match app.view().vma_at(cursor) {
        Some(v) => {
            parts.push(part(2, "", name_of(v)));
            parts.push(part(3, "", format!("{} {}", format_size(v.len()), app.access_text(v))));
        }
        None => parts.push(part(1, "", format!("nothing is {} here", app.mapped()))),
    }
    parts
}

/// The values that start at the byte at `cursor`, as the inspector reads
/// them. The line under the bytes gives the 8-byte word, so that one goes
/// first. Without bytes, why there are none.
fn byte_values(app: &App, cursor: u64, seen: &Seen) -> Vec<Part> {
    let bytes = &seen.hex_bytes;
    if app.view().vma_at(cursor).is_none() {
        return Vec::new();
    }
    if bytes.is_empty() {
        let why = match &app.core {
            Some(core) => core.why_not_known(cursor),
            None => page_state(app, cursor - cursor % PAGE_SIZE),
        };
        return vec![part(0, "page", why)];
    }
    let mut parts = Vec::new();
    for (rank, n) in [(1, 1), (4, 2), (3, 4), (6, 8)] {
        let Some(v) = little_endian(bytes, n) else { break };
        let character = match v as u8 {
            c if n == 1 && c.is_ascii_graphic() => format!(" '{}'", c as char),
            _ => String::new(),
        };
        parts.push(part(rank, &format!("u{}", 8 * n), format!("{v}{character}")));
    }
    if let Some(v) = little_endian(bytes, 8) {
        parts.push(part(5, "f64", super::hex::float(v)));
    }
    if bytes[0] != 0 {
        parts.push(part(2, "string", clip(&super::hex::c_string(bytes), NAME)));
    }
    parts
}
